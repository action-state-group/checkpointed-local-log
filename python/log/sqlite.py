# SPDX-License-Identifier: Apache-2.0
"""SQLite CLL backend implementing ``cll.log.Backend`` with the stdlib
``sqlite3`` module.

The tables are docs/backend-contract.md ("Relational schema"), byte for byte
the DDL Go and TypeScript run, so one database file opens in every language.
Several logs share a database, keyed by ``log_id``. Writers serialize per
database with ``BEGIN IMMEDIATE`` and a bounded busy wait; contention left
after the wait is ``contention``.

``init(path, log_id)`` provisions the file (WAL mode), the tables and the
log's metadata, preserving existing data. ``open(path, log_id)`` requires all
of them and never writes. This is the only module of ``cll.log`` that imports
``sqlite3``.

``SqliteStore.transaction()`` is the contract's transaction capability.
``open_read_only`` is a Python-only addition that reads a log without write
access.
"""
from __future__ import annotations

import os
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime
from typing import Iterator
from urllib.parse import quote

from . import (
    AppendInput,
    AppendResult,
    ClosedError,
    CllState,
    ContentionError,
    CorruptError,
    Entry,
    InvalidError,
    UnsupportedError,
    WitnessState,
    validate_identifier,
)
from . import sql

__all__ = ["SCHEMA", "SqliteStore", "database_identity", "init", "open", "open_read_only"]

SCHEMA = """CREATE TABLE IF NOT EXISTS cll_meta (
  log_id TEXT PRIMARY KEY,
  state BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS cll_entries (
  log_id TEXT NOT NULL,
  seq INTEGER NOT NULL,
  value BLOB NOT NULL,
  appended_at TEXT NOT NULL,
  PRIMARY KEY(log_id, seq),
  UNIQUE(log_id, value)
);
CREATE TABLE IF NOT EXISTS cll_nodes (
  log_id TEXT NOT NULL,
  position INTEGER NOT NULL,
  node BLOB NOT NULL,
  PRIMARY KEY(log_id, position)
);
CREATE TABLE IF NOT EXISTS cll_witnesses (
  log_id TEXT NOT NULL,
  witness_id TEXT NOT NULL,
  checkpoint_size TEXT NOT NULL,
  attempts INTEGER NOT NULL,
  witness BLOB NOT NULL,
  PRIMARY KEY(log_id, witness_id, checkpoint_size)
);"""

#: Seconds a writer waits for another writer before ``contention``.
BUSY_TIMEOUT = 5.0


#: Guards the logs in the mmr-profile-01 leaf format, which their stored state
#: names. A release that knows only the older leaf rewrites the state without
#: the name; refusing that keeps it from signing a checkpoint over leaves of
#: both formats. The first such log's commit creates it.
LEAF_TRIGGER = """CREATE TRIGGER IF NOT EXISTS cll_meta_leaf BEFORE UPDATE OF state ON cll_meta
WHEN instr(CAST(OLD.state AS BLOB),x'226c656166223a226d6d722d70726f66696c652d303122')>0 AND instr(CAST(NEW.state AS BLOB),x'226c656166223a226d6d722d70726f66696c652d303122')=0
BEGIN SELECT RAISE(ABORT,'log is in the mmr-profile-01 leaf format: this checkpointed-local-log release cannot write it'); END"""


def init(path: str | os.PathLike, log_id: str) -> None:
    """Provision the database file, tables and the log's metadata. Existing
    entries are preserved; retrying after a partial failure is safe."""
    SqliteStore._open(path, log_id, initialize=True).close()


def open(path: str | os.PathLike, log_id: str, *, validate: bool = True) -> SqliteStore:
    """Open an existing log without schema or data writes. ``validate`` runs the
    full verification of the stored state; ``False`` checks only that the log's
    metadata row exists, and each read still rejects a malformed row it
    returns."""
    return SqliteStore._open(path, log_id, initialize=False, validate=validate)


def open_read_only(path: str | os.PathLike, log_id: str, *, immutable: bool = False) -> SqliteStore:
    """Open an existing log for reading only (SQLite ``mode=ro``), without the
    full verification (``open`` runs it). Python only.

    Reads see committed data, also while another connection holds a write
    transaction, and take no writer lock. Every write operation raises
    ``UnsupportedError``.

    SQLite cannot open a WAL database that has no ``-wal`` and ``-shm`` files
    in a directory this process cannot write, such as a copy on read-only
    media. Pass ``immutable=True`` for such a copy: it is your promise that
    nothing changes the file while the handle is open, because SQLite then
    neither locks nor detects changes and may return wrong results. It is
    ``invalid`` when a ``-wal`` or ``-journal`` file exists, which it would
    ignore."""
    absolute = _absolute(path, log_id)
    query = "mode=ro"
    if immutable:
        # SQLite names those files after the target of a symbolic link.
        absolute = os.path.realpath(absolute)
        if any(os.path.exists(absolute + suffix) for suffix in ("-wal", "-journal")):
            raise InvalidError("an immutable open would ignore the -wal or -journal file")
        query += "&immutable=1"
    connection = _connect(absolute, query)
    store = SqliteStore(connection, log_id)
    store._read_only = True
    try:
        connection.execute(f"PRAGMA busy_timeout={int(BUSY_TIMEOUT * 1000)}")
        with store._read() as cursor:
            _refuse_sha384(cursor, log_id)
            _require_log(cursor, log_id)
    except BaseException:
        connection.close()
        raise
    return store


def database_identity(connection: sqlite3.Connection) -> tuple:
    """Which database file ``connection`` is on, to compare with ``==`` with
    that of another connection or of a ``SqliteStore``. The value is opaque and
    holds a local path: do not store or log it. It names the path of the
    ``main`` database with symbolic links resolved, so two hard links to one
    file differ, and a file replaced at that path is not noticed. A database
    without a file (in memory) is ``invalid``. Takes no write lock."""
    with _classified():
        cursor = connection.cursor()
        try:
            cursor.row_factory = None
            cursor.execute("PRAGMA database_list")
            databases = cursor.fetchall()
        finally:
            cursor.close()
    for _, schema, path in databases:
        # The caller's text_factory may return bytes.
        if schema in ("main", b"main") and path:
            return sql.DatabaseIdentity("sqlite", os.path.realpath(os.fsdecode(path)))
    raise InvalidError("an in-memory or temporary database has no identity")


def _absolute(path: str | os.PathLike, log_id: str) -> str:
    if not os.fspath(path) or not validate_identifier(log_id):
        raise InvalidError("database path and log ID are required")
    return os.path.abspath(os.fspath(path))


def _connect(absolute: str, query: str) -> sqlite3.Connection:
    return sqlite3.connect(
        f"file:{quote(absolute)}?{query}", uri=True, timeout=BUSY_TIMEOUT, isolation_level=None,
        check_same_thread=False,
    )


def _refuse_text_value(cursor: sqlite3.Cursor, log_id: str, value: bytes) -> None:
    """A lookup by BLOB does not match the same bytes stored as TEXT, so an
    append would store the identity a second time. The unique index serves
    this query."""
    cursor.execute("SELECT 1 FROM cll_entries WHERE log_id=? AND value=CAST(? AS TEXT)", (log_id, value))
    if cursor.fetchone() is not None:
        raise CorruptError("stored entry value is not binary")


def _guard_leaf(cursor: sqlite3.Cursor) -> None:
    cursor.execute(LEAF_TRIGGER)


def _refuse_sha384(cursor: sqlite3.Cursor, log_id: str) -> None:
    def exists(name: str) -> bool:
        cursor.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,))
        return cursor.fetchone() is not None

    sql.refuse_sha384_log(cursor, log_id, exists)


def _require_log(cursor: sqlite3.Cursor, log_id: str) -> None:
    cursor.execute("SELECT 1 FROM cll_meta WHERE log_id=?", (log_id,))
    if cursor.fetchone() is None:
        raise CorruptError("missing CLL metadata")


@contextmanager
def _classified() -> Iterator[None]:
    try:
        yield
    except sqlite3.Error as exc:
        # First: this message quotes the stored bytes, which may say "busy".
        if isinstance(exc, sqlite3.OperationalError) and str(exc).startswith("Could not decode to UTF-8"):
            raise CorruptError(f"stored text is not UTF-8: {exc}") from exc
        if _contention(exc):
            raise ContentionError(f"SQLite database is busy: {exc}") from exc
        raise


def _contention(exc: sqlite3.Error) -> bool:
    message = str(exc).lower()
    return isinstance(exc, sqlite3.OperationalError) and ("locked" in message or "busy" in message)


class SqliteStore:
    """A SQLite ``Backend`` for one log. Use ``open`` or ``init``."""

    #: A new log gets the mmr-profile-01 leaf when its runner names no format.
    defaults_to_mmr01 = True

    def __init__(self, connection: sqlite3.Connection, log_id: str) -> None:
        self._connection = connection
        self._log_id = log_id
        self._lock = threading.RLock()
        self._closed = False
        self._read_only = False
        self._in_transaction = False

    @property
    def log_id(self) -> str:
        """The log this handle reads and writes."""
        return self._log_id

    def database_identity(self) -> tuple:
        """``database_identity`` of the connection this handle is on, without
        the database write lock.
        It probes the connection as it is now: to attribute a read to it,
        keep other users of this handle out between the read and this call.
        Inside ``transaction()`` it is ``invalid``: pass the transaction's
        ``connection`` to the module's ``database_identity`` instead."""
        with self._lock:
            self._check_usable(write=False)
            return database_identity(self._connection)

    @classmethod
    def _open(cls, path: str | os.PathLike, log_id: str, initialize: bool, validate: bool = True) -> SqliteStore:
        absolute = _absolute(path, log_id)
        connection = _connect(absolute, "mode=rwc" if initialize else "mode=rw")
        store = cls(connection, log_id)
        try:
            connection.execute("PRAGMA foreign_keys=ON")
            # A returned commit survives power loss; builds differ in the
            # default for WAL, and it cannot change inside a transaction.
            connection.execute("PRAGMA synchronous=FULL")
            connection.execute(f"PRAGMA busy_timeout={int(BUSY_TIMEOUT * 1000)}")
            if initialize:
                with _classified():
                    # Before any write: init never creates a log under an ID an
                    # MMR_SHA384 log uses.
                    _refuse_sha384(connection.cursor(), log_id)
                    connection.execute("PRAGMA journal_mode=WAL")
                    connection.executescript(SCHEMA)
                    connection.execute(
                        "INSERT OR IGNORE INTO cll_meta(log_id,state) VALUES(?,?)",
                        (log_id, sql.metadata(CllState())),
                    )
            with store._transaction("BEGIN") as cursor:
                _refuse_sha384(cursor, log_id)
                if validate:
                    # SQLite stores TEXT in a BLOB column, and its length() counts characters.
                    sql.validate_entries(
                        cursor, log_id, "length", "CASE typeof(value) WHEN 'blob' THEN length(value) ELSE -1 END"
                    )
                    sql.load_state(cursor, log_id)
                else:
                    _require_log(cursor, log_id)
        except BaseException:
            connection.close()
            raise
        return store

    def _check_usable(self, write: bool) -> None:
        if self._closed:
            raise ClosedError("backend is closed")
        if self._in_transaction:
            raise InvalidError("this handle is inside transaction(); use the transaction or another handle")
        if write and self._read_only:
            raise UnsupportedError("backend is read-only")

    @contextmanager
    def _transaction(self, begin: str) -> Iterator[sqlite3.Cursor]:
        with self._lock:
            self._check_usable(write=begin != "BEGIN")
            with _classified():
                cursor = self._connection.cursor()
                cursor.execute(begin)
                try:
                    yield cursor
                except BaseException:
                    cursor.execute("ROLLBACK")
                    raise
                cursor.execute("COMMIT")

    @contextmanager
    def transaction(self) -> Iterator[sql.Transaction]:
        """Begin a transaction that holds the database's write lock
        (``BEGIN IMMEDIATE``), commit it when the block ends and roll it back
        when the block raises. Write anything else that must commit with the
        log through ``transaction.connection``, only inside the block, and let
        a failed statement of yours propagate out of it."""
        with self._lock:
            self._check_usable(write=True)
            connection = self._connection
            with _classified():
                connection.execute("BEGIN IMMEDIATE")
            self._in_transaction = True
            transaction = sql.Transaction(
                connection, self._log_id, self._cursor, lambda: connection.in_transaction, for_update=False,
                before_lookup=_refuse_text_value, guard_leaf=_guard_leaf,
            )
            try:
                with _classified():
                    _require_log(connection.cursor(), self._log_id)
                yield transaction
                transaction.check()
                with _classified():
                    connection.execute("COMMIT")
            finally:
                transaction.end()
                self._in_transaction = False
                if connection.in_transaction:
                    connection.execute("ROLLBACK")

    @contextmanager
    def _cursor(self) -> Iterator[sqlite3.Cursor]:
        with _classified():
            cursor = self._connection.cursor()
            try:
                # A row factory the caller set must not change the queries.
                cursor.row_factory = None
                yield cursor
            finally:
                cursor.close()

    def _read(self):
        return self._transaction("BEGIN")

    def _write(self):
        return self._transaction("BEGIN IMMEDIATE")

    def append(self, input: AppendInput) -> AppendResult:
        with self._write() as cursor:
            return sql.append(cursor, self._log_id, input, before_lookup=_refuse_text_value)

    def get_entry(self, value: bytes) -> Entry:
        with self._read() as cursor:
            return sql.get_entry(cursor, self._log_id, value, before_lookup=_refuse_text_value)

    def entry_count(self) -> int:
        with self._read() as cursor:
            return sql.entry_count(cursor, self._log_id)

    def scan_entries(self, after_seq: int, limit: int) -> list:
        with self._read() as cursor:
            return sql.scan_entries(cursor, self._log_id, after_seq, limit)

    def load_cll(self) -> CllState:
        with self._read() as cursor:
            return sql.load_state(cursor, self._log_id)

    def commit_cll(self, expected_size: int, expected_checkpoint: bytes | None, next: CllState) -> None:
        with self._write() as cursor:
            sql.commit_cll(cursor, self._log_id, expected_size, expected_checkpoint, next, for_update=False,
                           guard_leaf=_guard_leaf)

    def pending_witnesses(self, now: datetime, limit: int) -> list:
        with self._read() as cursor:
            return sql.pending_witnesses(cursor, self._log_id, now, limit)

    def pending_witnesses_for(self, witness_id: str, now: datetime, limit: int) -> list:
        with self._read() as cursor:
            return sql.pending_witnesses_for(cursor, self._log_id, witness_id, now, limit)

    def get_witness(self, witness_id: str, checkpoint_size: int) -> WitnessState | None:
        with self._read() as cursor:
            return sql.get_witness(cursor, self._log_id, witness_id, checkpoint_size)

    def commit_witness(self, expected_attempts: int, next: WitnessState) -> None:
        with self._write() as cursor:
            sql.commit_witness(cursor, self._log_id, expected_attempts, next)

    def close(self) -> None:
        """Close the connection. Repeating it is harmless."""
        with self._lock:
            if self._closed:
                return
            if self._in_transaction:
                raise InvalidError("close() inside transaction()")
            self._closed = True
            self._connection.close()
