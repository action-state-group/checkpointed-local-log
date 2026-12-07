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

Two functions are a Python-only reference extension of the SQLite backend, not
part of the backend contract: ``append_in_transaction`` appends inside a
transaction on the caller's own connection, and ``open_read_only`` reads a log
without write access and without validating it first.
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
from .engine import check_append

__all__ = ["SCHEMA", "SqliteStore", "append_in_transaction", "init", "open", "open_read_only"]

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


def init(path: str | os.PathLike, log_id: str) -> None:
    """Provision the database file, tables and the log's metadata. Existing
    entries are preserved; retrying after a partial failure is safe."""
    SqliteStore._open(path, log_id, initialize=True).close()


def open(path: str | os.PathLike, log_id: str) -> SqliteStore:
    """Open and validate an existing log without schema or data writes."""
    return SqliteStore._open(path, log_id, initialize=False)


def open_read_only(path: str | os.PathLike, log_id: str, *, immutable: bool = False) -> SqliteStore:
    """Open an existing log for reading only (SQLite ``mode=ro``). Python-only
    reference extension.

    Unlike ``open``, this does **not** verify the log: it checks only that the
    log's metadata row exists, and neither validates the entries nor loads the
    MMR nodes. Each read still rejects a malformed row it returns. Use ``open``
    for the full verification. Reads see committed data, also while another
    connection holds a write transaction, and take no writer lock. Every write
    operation raises ``UnsupportedError``.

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
            _require_log(cursor, log_id)
    except BaseException:
        connection.close()
        raise
    return store


def append_in_transaction(connection: sqlite3.Connection, log_id: str, input: AppendInput) -> AppendResult:
    """Append to ``log_id`` inside the transaction open on ``connection``, so
    the entry commits or rolls back together with the caller's own writes.
    Python-only reference extension.

    The log must already exist in the database (``init``). This never begins,
    commits or rolls back, and raises ``InvalidError`` when no transaction is
    active. Begin with ``BEGIN IMMEDIATE``: a deferred transaction that has
    already read can fail with ``ContentionError`` when another writer got
    there first. After ``ContentionError``, roll back and retry the whole
    transaction. The result is durable only once the caller commits.

    The log is the one in the connection's ``main`` database: without its
    tables there it is ``corrupt``. A temporary table that hides them, or a
    ``text_factory`` other than ``str``, is ``invalid``."""
    if not validate_identifier(log_id):
        raise InvalidError("log ID is invalid")
    check_append(input)
    if not connection.in_transaction:
        raise InvalidError("append_in_transaction needs an active transaction")
    if connection.text_factory is not str:
        raise InvalidError("append_in_transaction needs the str text_factory")
    with _classified():
        cursor = connection.cursor()
        try:
            # The caller's row factory must not change what the queries return.
            cursor.row_factory = None
            cursor.execute(
                "SELECT 1 FROM sqlite_temp_master WHERE lower(name) IN ('cll_meta','cll_entries')"
            )
            if cursor.fetchone() is not None:
                raise InvalidError("a temporary table hides the CLL tables")
            # With both in main and neither in temp, unqualified names mean
            # main's tables, never an attached database's.
            cursor.execute(
                "SELECT COUNT(*) FROM main.sqlite_master "
                "WHERE type='table' AND lower(name) IN ('cll_meta','cll_entries')"
            )
            if cursor.fetchone()[0] != 2:
                raise CorruptError("missing CLL tables")
            _require_log(cursor, log_id)
            return sql.append(cursor, log_id, input)
        finally:
            cursor.close()


def _absolute(path: str | os.PathLike, log_id: str) -> str:
    if not os.fspath(path) or not validate_identifier(log_id):
        raise InvalidError("database path and log ID are required")
    return os.path.abspath(os.fspath(path))


def _connect(absolute: str, query: str) -> sqlite3.Connection:
    return sqlite3.connect(
        f"file:{quote(absolute)}?{query}", uri=True, timeout=BUSY_TIMEOUT, isolation_level=None,
        check_same_thread=False,
    )


def _require_log(cursor: sqlite3.Cursor, log_id: str) -> None:
    cursor.execute("SELECT 1 FROM main.cll_meta WHERE log_id=?", (log_id,))
    if cursor.fetchone() is None:
        raise CorruptError("missing CLL metadata")


@contextmanager
def _classified() -> Iterator[None]:
    try:
        yield
    except sqlite3.Error as exc:
        if _contention(exc):
            raise ContentionError(f"SQLite database is busy: {exc}") from exc
        raise


def _contention(exc: sqlite3.Error) -> bool:
    message = str(exc).lower()
    return isinstance(exc, sqlite3.OperationalError) and ("locked" in message or "busy" in message)


class SqliteStore:
    """A SQLite ``Backend`` for one log. Use ``open`` or ``init``."""

    def __init__(self, connection: sqlite3.Connection, log_id: str) -> None:
        self._connection = connection
        self._log_id = log_id
        self._lock = threading.RLock()
        self._closed = False
        self._read_only = False

    @classmethod
    def _open(cls, path: str | os.PathLike, log_id: str, initialize: bool) -> SqliteStore:
        absolute = _absolute(path, log_id)
        connection = _connect(absolute, "mode=rwc" if initialize else "mode=rw")
        store = cls(connection, log_id)
        try:
            connection.execute("PRAGMA foreign_keys=ON")
            connection.execute(f"PRAGMA busy_timeout={int(BUSY_TIMEOUT * 1000)}")
            if initialize:
                with _classified():
                    connection.execute("PRAGMA journal_mode=WAL")
                    connection.executescript(SCHEMA)
                    connection.execute(
                        "INSERT OR IGNORE INTO cll_meta(log_id,state) VALUES(?,?)",
                        (log_id, sql.metadata(CllState())),
                    )
            with store._transaction("BEGIN") as cursor:
                sql.validate_entries(cursor, log_id, "length")
                sql.load_state(cursor, log_id)
        except BaseException:
            connection.close()
            raise
        return store

    @contextmanager
    def _transaction(self, begin: str) -> Iterator[sqlite3.Cursor]:
        with self._lock:
            if self._closed:
                raise ClosedError("backend is closed")
            if self._read_only and begin != "BEGIN":
                raise UnsupportedError("backend is read-only")
            with _classified():
                cursor = self._connection.cursor()
                cursor.execute(begin)
                try:
                    yield cursor
                except BaseException:
                    cursor.execute("ROLLBACK")
                    raise
                cursor.execute("COMMIT")

    def _read(self):
        return self._transaction("BEGIN")

    def _write(self):
        return self._transaction("BEGIN IMMEDIATE")

    def append(self, input: AppendInput) -> AppendResult:
        with self._write() as cursor:
            return sql.append(cursor, self._log_id, input)

    def get_entry(self, value: bytes) -> Entry:
        with self._read() as cursor:
            return sql.get_entry(cursor, self._log_id, value)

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
            sql.commit_cll(cursor, self._log_id, expected_size, expected_checkpoint, next, for_update=False)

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
            self._closed = True
            self._connection.close()
