# SPDX-License-Identifier: Apache-2.0
"""MySQL 8 CLL backend implementing ``cll.log.Backend`` with PyMySQL.

Install the ``mysql`` extra (``pip install 'checkpointed-local-log[mysql]'``).
The tables are docs/backend-contract.md ("Relational schema"), byte for byte
the DDL Go and TypeScript run, so one database serves every language. Several
logs share a database, keyed by ``log_id``. Writers serialize per log by
locking its ``cll_meta`` row with ``SELECT ... FOR UPDATE``; ``commit_witness``
relies on its ``attempts`` compare-and-set instead. Duplicate keys, lock wait
timeouts and deadlocks are ``contention``; other driver errors, such as a lost
connection or a refused login, propagate as ``pymysql`` exceptions because the
contract has no code for them.

Each handle owns one connection and serializes its operations on it. An
operation first pings the server and reconnects if the connection dropped; a
drop during a transaction fails that operation, which the caller may retry.
Open several handles for parallel work.

``init(url, log_id)`` provisions the tables and the log's metadata, preserving
existing data. ``open(url, log_id)`` requires both and never writes. Both
refuse as ``corrupt`` a ``cll_*`` table that is not on InnoDB. ``url`` is
``mysql://user:password@host:port/database`` (user and password
percent-encoded). This is the only module of ``cll.log`` that imports
``pymysql``.
"""
from __future__ import annotations

import threading
from contextlib import contextmanager
from datetime import datetime
from typing import Any, Callable, Iterator
from urllib.parse import unquote, urlsplit

import pymysql
import pymysql.cursors
from pymysql.constants import CLIENT, SERVER_STATUS

from . import (
    AppendInput,
    AppendResult,
    ClosedError,
    CllState,
    ContentionError,
    CorruptError,
    Entry,
    InvalidError,
    WitnessState,
    validate_identifier,
)
from . import sql

__all__ = ["SCHEMA_STATEMENTS", "MysqlStore", "database_identity", "init", "open", "connect_args"]

SCHEMA_STATEMENTS = (
    """CREATE TABLE IF NOT EXISTS cll_meta (
  log_id VARCHAR(191) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin PRIMARY KEY,
  state LONGBLOB NOT NULL
) ENGINE=InnoDB""",
    """CREATE TABLE IF NOT EXISTS cll_entries (
  log_id VARCHAR(191) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
  seq BIGINT UNSIGNED NOT NULL,
  value BINARY(32) NOT NULL,
  appended_at VARCHAR(32) NOT NULL,
  PRIMARY KEY(log_id, seq),
  UNIQUE KEY uq_cll_entry(log_id, value)
) ENGINE=InnoDB""",
    """CREATE TABLE IF NOT EXISTS cll_nodes (
  log_id VARCHAR(191) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
  position BIGINT UNSIGNED NOT NULL,
  node BINARY(32) NOT NULL,
  PRIMARY KEY(log_id, position)
) ENGINE=InnoDB""",
    """CREATE TABLE IF NOT EXISTS cll_witnesses (
  log_id VARCHAR(191) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
  witness_id VARCHAR(191) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
  checkpoint_size VARCHAR(32) NOT NULL,
  attempts INT UNSIGNED NOT NULL,
  witness LONGBLOB NOT NULL,
  PRIMARY KEY(log_id, witness_id, checkpoint_size)
) ENGINE=InnoDB""",
)

#: MySQL error numbers reported as ``contention``: duplicate key, lock wait
#: timeout, deadlock.
_CONTENTION = {1062, 1205, 1213}


def connect_args(url: str) -> dict:
    """PyMySQL connection arguments for a ``mysql://`` URL."""
    if not isinstance(url, str):
        raise InvalidError("MySQL URL must be a string")
    parts = urlsplit(url)
    database = unquote(parts.path.lstrip("/"))
    if parts.scheme != "mysql" or not parts.hostname or not database or "/" in database or parts.query:
        raise InvalidError("MySQL URL must be mysql://user:password@host:port/database")
    try:
        port = parts.port  # ValueError for a non-numeric or out-of-range port
    except ValueError as exc:
        raise InvalidError("MySQL URL port must be a number in 0..65535") from exc
    return {
        "host": parts.hostname,
        "port": port or 3306,
        "user": unquote(parts.username or ""),
        "password": unquote(parts.password or ""),
        "database": database,
    }


def init(url: str, log_id: str) -> None:
    """Provision the tables and the log's metadata. MySQL DDL is not
    transactional, so retrying after a partial failure is supported."""
    MysqlStore._open(url, log_id, initialize=True).close()


def open(url: str, log_id: str, *, validate: bool = True) -> MysqlStore:
    """Open an existing log without DDL or data writes. ``validate`` runs the
    full verification of the stored state; ``False`` checks only the tables'
    engine and that the log's metadata row exists, and each read still rejects
    a malformed row it returns."""
    return MysqlStore._open(url, log_id, initialize=False, validate=validate)


def database_identity(connection: Any) -> tuple:
    """Which server and database ``connection`` (PyMySQL) is on, to compare
    with ``==`` with that of another connection or of a ``MysqlStore``. The
    value is opaque and names the server: do not store or log it. It is the
    server's ``server_uuid`` and the selected database, so a replica differs
    from its source; a connection with no database selected is ``invalid``.
    Runs one ``SELECT``, which locks nothing; driver errors propagate."""
    with connection.cursor(pymysql.cursors.Cursor) as cursor:
        # Hex, so no connection character set can change the name.
        cursor.execute("SELECT @@server_uuid, HEX(CONVERT(DATABASE() USING utf8mb4))")
        server, database = cursor.fetchone()
    if database is None:
        raise InvalidError("the connection has no database selected")
    return sql.DatabaseIdentity("mysql", server, database)


_TABLES = ("cll_meta", "cll_entries", "cll_nodes", "cll_witnesses")


def _refuse_sha384(cursor: Any, log_id: str) -> None:
    def exists(name: str) -> bool:
        cursor.execute("SELECT 1 FROM information_schema.tables WHERE table_schema=DATABASE() AND table_name=?", (name,))
        return cursor.fetchone() is not None

    sql.refuse_sha384_log(cursor, log_id, exists)


def _check_spelling(cursor: Any, log_id: str) -> None:
    """Refuse a log ID whose stored row differs from it: tables made before
    their ID columns took ``utf8mb4_bin`` compare IDs without case, so
    ``"DEMO"`` would read and write the log ``"demo"``."""
    cursor.execute("SELECT log_id FROM cll_meta WHERE log_id=?", (log_id,))
    row = cursor.fetchone()
    if row is not None and row[0] != log_id:
        raise InvalidError(f"log ID {log_id!r} matches the stored log {row[0]!r} only without case")


def _check_schema(cursor: Any, *, require_all: bool) -> None:
    """Refuse a ``cll_*`` table that is not on InnoDB, whose transactions and
    ``REPEATABLE READ`` snapshots the backend relies on. ``require_all`` also
    refuses a missing table."""
    cursor.execute(
        "SELECT table_name,engine FROM information_schema.tables "
        "WHERE table_schema=DATABASE() AND table_name IN (?,?,?,?)",
        _TABLES,
    )
    found = set()
    for name, engine in cursor.fetchall():
        if engine != "InnoDB":  # None for a view
            raise CorruptError(f"table {name} has engine {engine or 'none'}, not InnoDB")
        found.add(name.lower())
    missing = [name for name in _TABLES if name not in found]
    if require_all and missing:
        raise CorruptError(f"missing table {missing[0]}")


class _Cursor:
    """Runs the shared ``?``-placeholder SQL on a PyMySQL cursor."""

    def __init__(self, cursor: Any) -> None:
        self._cursor = cursor

    def execute(self, query: str, params: tuple = ()) -> None:
        self._cursor.execute(query.replace("?", "%s"), params)

    def fetchone(self) -> Any:
        return self._cursor.fetchone()

    def fetchall(self) -> Any:
        return self._cursor.fetchall()

    @property
    def rowcount(self) -> int:
        return self._cursor.rowcount


class MysqlStore:
    """A MySQL ``Backend`` for one log. Use ``open`` or ``init``."""

    #: A new log gets the mmr-profile-01 leaf when its runner names no format.
    defaults_to_mmr01 = True

    def __init__(self, connect: Callable[[], Any], log_id: str) -> None:
        self._connect = connect
        self._connection = connect()
        self._log_id = log_id
        self._lock = threading.RLock()
        self._closed = False
        self._in_transaction = False

    @property
    def log_id(self) -> str:
        """The log this handle reads and writes."""
        return self._log_id

    def database_identity(self) -> tuple:
        """``database_identity`` of the connection this handle is on, without
        the database write lock,
        and without reconnecting: on a dropped connection the driver error
        propagates, and the next log operation reconnects.
        It probes the connection as it is now: to attribute a read to it,
        keep other users of this handle out between the read and this call.
        Inside ``transaction()`` it is ``invalid``: pass the transaction's
        ``connection`` to the module's ``database_identity`` instead."""
        with self._lock:
            self._check_usable()
            with self._classified():
                return database_identity(self._connection)

    @classmethod
    def _open(cls, url: str, log_id: str, initialize: bool, validate: bool = True) -> MysqlStore:
        if not validate_identifier(log_id):
            raise InvalidError("log ID is required")
        arguments = connect_args(url)

        def connect() -> Any:
            return pymysql.connect(
                **arguments,
                charset="utf8mb4",
                autocommit=True,
                binary_prefix=True,
                # UPDATE reports matched rows, so committing an unchanged
                # witness row still satisfies the compare-and-set.
                client_flag=CLIENT.FOUND_ROWS,
            # A server default of CHAIN would open a transaction after every
            # commit, and RELEASE would drop the connection.
            init_command="SET SESSION completion_type='NO_CHAIN'",
            )

        store = cls(connect, log_id)
        connection = store._connection
        try:
            if initialize:
                with store._classified():
                    with connection.cursor() as cursor:
                        _refuse_sha384(_Cursor(cursor), log_id)
                        # Refuse a table of another engine before creating the
                        # missing ones.
                        _check_schema(_Cursor(cursor), require_all=False)
                        for statement in SCHEMA_STATEMENTS:
                            cursor.execute(statement)
                        _check_schema(_Cursor(cursor), require_all=True)
                        cursor.execute(
                            "INSERT IGNORE INTO cll_meta(log_id,state) VALUES(%s,%s)",
                            (log_id, sql.metadata(CllState())),
                        )
            with store._transaction("START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY") as cursor:
                _refuse_sha384(cursor, log_id)
                _check_schema(cursor, require_all=True)
                _check_spelling(cursor, log_id)
                if validate:
                    sql.validate_entries(cursor, log_id, "OCTET_LENGTH")
                    sql.load_state(cursor, log_id)
                else:
                    cursor.execute("SELECT 1 FROM cll_meta WHERE log_id=?", (log_id,))
                    if cursor.fetchone() is None:
                        raise CorruptError("missing CLL metadata")
        except BaseException:
            connection.close()
            raise
        return store

    @contextmanager
    def _classified(self) -> Iterator[None]:
        try:
            yield
        except pymysql.MySQLError as exc:
            if exc.args and exc.args[0] in _CONTENTION:
                raise ContentionError(f"MySQL contention: {exc}") from exc
            raise

    @contextmanager
    def _transaction(self, begin: str | None) -> Iterator[_Cursor]:
        """``begin`` opens a transaction; ``None`` runs autocommit reads."""
        with self._lock:
            self._check_usable()
            with self._classified():
                self._ensure_connected()
                with self._connection.cursor() as raw:
                    cursor = _Cursor(raw)
                    if begin is None:
                        yield cursor
                        return
                    raw.execute(begin)
                    try:
                        yield cursor
                    except BaseException:
                        self._rollback()
                        raise
                    self._connection.commit()

    def _check_usable(self) -> None:
        if self._closed:
            raise ClosedError("backend is closed")
        # START TRANSACTION would silently commit the open one.
        if self._in_transaction:
            raise InvalidError("this handle is inside transaction(); use the transaction or another handle")

    @contextmanager
    def transaction(self) -> Iterator[sql.Transaction]:
        """Begin a ``READ COMMITTED`` transaction that holds the log's
        ``cll_meta`` row lock, commit it when the block ends and roll it back
        when the block raises. Write anything else that must commit with the
        log through ``transaction.connection``, only inside the block, and let
        a failed statement of yours propagate out of it."""
        with self._lock:
            self._check_usable()
            with self._classified():
                self._ensure_connected()
                connection = self._connection
                with connection.cursor() as cursor:
                    # Applies to the next transaction only.
                    cursor.execute("SET TRANSACTION ISOLATION LEVEL READ COMMITTED")
                    cursor.execute("START TRANSACTION")
            self._in_transaction = True
            transaction = sql.Transaction(
                connection, self._log_id, self._cursor, self._server_in_transaction, for_update=True
            )
            committed = False
            try:
                with self._cursor() as cursor:
                    cursor.execute("SELECT 1 FROM cll_meta WHERE log_id=? FOR UPDATE", (self._log_id,))
                    if cursor.fetchone() is None:
                        raise CorruptError("missing CLL metadata")
                yield transaction
                transaction.check()
                with self._classified():
                    connection.commit()
                committed = True
            finally:
                transaction.end()
                self._in_transaction = False
                if not committed:
                    self._rollback()

    @contextmanager
    def _cursor(self) -> Iterator[_Cursor]:
        with self._classified():
            with self._connection.cursor() as raw:
                yield _Cursor(raw)

    def _server_in_transaction(self) -> bool:
        """PyMySQL's status flag is stale after an error packet, so ask first."""
        with self._classified():
            with self._connection.cursor() as cursor:
                cursor.execute("DO 0")
        return bool(self._connection.server_status & SERVER_STATUS.SERVER_STATUS_IN_TRANS)

    def _ensure_connected(self) -> None:
        """Replace a connection the server dropped (idle timeout, restart)
        with a new one before an operation starts. PyMySQL deprecates
        ``ping(reconnect=True)`` in favour of a new connection. A drop
        inside a transaction still fails that operation."""
        try:
            self._connection.ping()
        except pymysql.MySQLError:
            try:
                self._connection.close()
            except pymysql.MySQLError:
                pass
            self._connection = self._connect()

    def _rollback(self) -> None:
        """Roll back after a failure without masking it: a rollback that
        itself fails (for example on a dropped connection) is discarded, as
        the server rolls back an unfinished transaction when the session
        ends."""
        try:
            self._connection.rollback()
        except pymysql.MySQLError:
            pass

    def _write(self):
        return self._transaction("START TRANSACTION")

    def append(self, input: AppendInput) -> AppendResult:
        with self._write() as cursor:
            return sql.append(cursor, self._log_id, input, lock=True)

    def get_entry(self, value: bytes) -> Entry:
        with self._transaction(None) as cursor:
            return sql.get_entry(cursor, self._log_id, value)

    def entry_count(self) -> int:
        with self._transaction(None) as cursor:
            return sql.entry_count(cursor, self._log_id)

    def scan_entries(self, after_seq: int, limit: int) -> list:
        with self._transaction(None) as cursor:
            return sql.scan_entries(cursor, self._log_id, after_seq, limit)

    def load_cll(self) -> CllState:
        with self._transaction("START TRANSACTION WITH CONSISTENT SNAPSHOT, READ ONLY") as cursor:
            return sql.load_state(cursor, self._log_id)

    def commit_cll(self, expected_size: int, expected_checkpoint: bytes | None, next: CllState) -> None:
        with self._write() as cursor:
            sql.commit_cll(cursor, self._log_id, expected_size, expected_checkpoint, next, for_update=True)

    def pending_witnesses(self, now: datetime, limit: int) -> list:
        with self._transaction(None) as cursor:
            return sql.pending_witnesses(cursor, self._log_id, now, limit)

    def pending_witnesses_for(self, witness_id: str, now: datetime, limit: int) -> list:
        with self._transaction(None) as cursor:
            return sql.pending_witnesses_for(cursor, self._log_id, witness_id, now, limit)

    def get_witness(self, witness_id: str, checkpoint_size: int) -> WitnessState | None:
        with self._transaction(None) as cursor:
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
            try:
                self._connection.close()
            except pymysql.MySQLError:
                pass  # already dropped by the server: nothing left to close
