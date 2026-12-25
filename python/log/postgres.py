# SPDX-License-Identifier: Apache-2.0
"""PostgreSQL CLL backend implementing ``cll.log.Backend`` with psycopg 3.

Install the ``postgres`` extra
(``pip install 'checkpointed-local-log[postgres]'``). The tables are
docs/backend-contract.md ("Relational schema"), the same DDL every language
runs, so one database serves every language. Several logs share a database,
keyed by ``log_id``. Every write runs at ``READ COMMITTED`` and locks the
log's ``cll_meta`` row with ``SELECT ... FOR UPDATE`` before it reads, waiting
at most 50 seconds unless the session sets its own ``lock_timeout``. Lock
timeouts, deadlocks, serialization failures and a duplicate key of the log's
own tables are ``contention``; a missing table or column is ``corrupt``; other
driver errors propagate as ``psycopg`` exceptions.

Each handle owns one connection and serializes its operations on it. An
operation first pings the server and reconnects if the connection dropped; a
drop during a transaction fails that operation, which the caller may retry.
Open several handles for parallel work.

``init(url, log_id)`` provisions the tables and the log's metadata in one
transaction, preserving existing data. ``open(url, log_id)`` requires both and
never writes. ``url`` is ``postgresql://user:password@host:port/database`` or
any other libpq connection string. This is the only module of ``cll.log`` that
imports ``psycopg``.
"""
from __future__ import annotations

import threading
from contextlib import contextmanager
from datetime import datetime
from typing import Any, Callable, Iterator

import psycopg
from psycopg.conninfo import conninfo_to_dict
from psycopg.pq import TransactionStatus
from psycopg.rows import tuple_row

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
from .engine import check_append, check_expected_attempts, validate_witness

__all__ = ["SCHEMA_STATEMENTS", "PostgresStore", "database_identity", "init", "open"]

SCHEMA_STATEMENTS = (
    """CREATE TABLE IF NOT EXISTS cll_meta (
  log_id VARCHAR(191) PRIMARY KEY,
  state BYTEA NOT NULL
)""",
    """CREATE TABLE IF NOT EXISTS cll_entries (
  log_id VARCHAR(191) NOT NULL,
  seq BIGINT NOT NULL,
  value BYTEA NOT NULL,
  appended_at VARCHAR(32) NOT NULL,
  PRIMARY KEY(log_id, seq),
  UNIQUE(log_id, value)
)""",
    """CREATE TABLE IF NOT EXISTS cll_nodes (
  log_id VARCHAR(191) NOT NULL,
  position BIGINT NOT NULL,
  node BYTEA NOT NULL,
  PRIMARY KEY(log_id, position)
)""",
    """CREATE TABLE IF NOT EXISTS cll_witnesses (
  log_id VARCHAR(191) NOT NULL,
  witness_id VARCHAR(191) NOT NULL,
  checkpoint_size VARCHAR(32) NOT NULL,
  attempts BIGINT NOT NULL,
  witness BYTEA NOT NULL,
  PRIMARY KEY(log_id, witness_id, checkpoint_size)
)""",
)

#: The advisory lock every language's ``init`` holds while it reads and creates
#: the tables.
_SCHEMA_LOCK = 1668050015
#: Bounds one transaction's lock waits, unless the session already does.
_LOCK_TIMEOUT = "SELECT set_config('lock_timeout','50s',true) WHERE current_setting('lock_timeout')='0'"
#: Serialization failure, deadlock, lock timeout.
_CONTENTION = {"40001", "40P01", "55P03"}
_BEGIN = "BEGIN ISOLATION LEVEL READ COMMITTED"
_SNAPSHOT = "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY"


def init(url: str, log_id: str) -> None:
    """Provision the tables and the log's metadata."""
    PostgresStore._open(url, log_id, initialize=True).close()


def open(url: str, log_id: str, *, validate: bool = True) -> PostgresStore:
    """Open an existing log without DDL or data writes. ``validate`` runs the
    full verification of the stored state; ``False`` checks only the tables
    and the log's metadata row, and each read still rejects a malformed row it
    returns."""
    return PostgresStore._open(url, log_id, initialize=False, validate=validate)


def database_identity(connection: Any) -> tuple:
    """Which server and database ``connection`` (psycopg) is on, to compare
    with ``==`` with that of another connection or of a ``PostgresStore``. The
    value is opaque and names the server: do not store or log it. It holds the
    cluster's system identifier, the address (for a Unix socket, the socket
    directory) and port that accepted the connection, and the database name,
    all of which survive a restart.

    Equal values do not prove the same data. A physical replica or clone
    shares the system identifier, so it differs only by address or port, and
    one that takes over its source's address is not told apart. One database
    can also resolve other CLL tables through ``search_path``. Unequal values
    can be one server reached two ways (a Unix socket and TCP, two socket
    directories, or two addresses).

    Runs one ``SELECT``, which locks no table or row, in the connection's
    current transaction; without ``autocommit`` psycopg opens one for it."""
    with connection.cursor(row_factory=tuple_row) as cursor:
        # The name in hex, so no client encoding can change it.
        cursor.execute(
            "SELECT s.system_identifier::pg_catalog.text,"
            " COALESCE(pg_catalog.host(pg_catalog.inet_server_addr()),''),"
            " pg_catalog.current_setting('port'),"
            " pg_catalog.encode(pg_catalog.convert_to("
            "pg_catalog.current_database()::pg_catalog.text,'UTF8'),'hex')"
            " FROM pg_catalog.pg_control_system() AS s"
        )
        system, address, port, database = cursor.fetchone()
    # A Unix socket has no server address. Instances on one port listen in
    # different directories, which only the client knows without privileges.
    return sql.DatabaseIdentity("postgres", system, address or connection.info.host, port, database)


def _refuse_sha384(cursor: Any, log_id: str) -> None:
    def exists(name: str) -> bool:
        cursor.execute("SELECT to_regclass(?) IS NOT NULL", (name,))
        return bool(cursor.fetchone()[0])

    sql.refuse_sha384_log(cursor, log_id, exists)


def _check_schema(cursor: Any) -> int:
    """How many cll_* tables the search path resolves. A view has no row to
    lock and PostgreSQL empties an unlogged table after a crash, so either is
    ``corrupt``, as are tables in different schemas, where two search paths
    would lock different rows."""
    cursor.execute(
        "SELECT t.name,c.relkind::text,c.relpersistence::text,c.relnamespace::bigint"
        " FROM (VALUES ('cll_meta'),('cll_entries'),('cll_nodes'),('cll_witnesses')) AS t(name)"
        " JOIN pg_catalog.pg_class c ON c.oid=to_regclass(t.name)"
    )
    rows = cursor.fetchall()
    if len({row[3] for row in rows}) > 1:
        raise CorruptError("the CLL tables are in different schemas")
    for name, kind, persistence, _ in rows:
        if kind != "r" or persistence != "p":
            raise CorruptError(f"{name} is not an ordinary logged table")
    return len(rows)


def _lock_log(cursor: Any, log_id: str) -> None:
    cursor.execute(_LOCK_TIMEOUT)
    cursor.execute("SELECT 1 FROM cll_meta WHERE log_id=? FOR UPDATE", (log_id,))
    if cursor.fetchone() is None:
        raise CorruptError("missing CLL metadata")


class _Cursor:
    """Runs the shared ``?``-placeholder SQL on a psycopg cursor."""

    def __init__(self, cursor: Any) -> None:
        self._cursor = cursor

    def execute(self, query: str, params: tuple = ()) -> None:
        if params:
            self._cursor.execute(query.replace("?", "%s"), params)
        else:
            self._cursor.execute(query)

    def fetchone(self) -> Any:
        return self._cursor.fetchone()

    def fetchall(self) -> Any:
        return self._cursor.fetchall()

    @property
    def rowcount(self) -> int:
        return self._cursor.rowcount


class PostgresStore:
    """A PostgreSQL ``Backend`` for one log. Use ``open`` or ``init``."""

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

    def session(self) -> Any:
        """The psycopg connection this handle runs every log operation on, for
        a caller that must share the log's one session (to keep its own tables
        on the same server and database), usable outside ``transaction()``
        and without the database write lock.

        It never reconnects: on a connection the server dropped it returns
        that object, which reports ``closed`` or raises on use, and the next
        log operation replaces it. A reconnect therefore shows as a different
        object: keep the one you got and compare with ``is not`` on the next
        call. The handle's own lock is released when this returns, so keep
        other users of this handle (including its own ``transaction()``) out
        for as long as you use the connection; a concurrent operation would
        otherwise run your statements inside its transaction. Inside
        ``transaction()`` it is ``invalid``: use the transaction's
        ``connection``. The handle still owns and closes the connection."""
        with self._lock:
            self._check_usable()
            return self._connection

    @classmethod
    def _open(cls, url: str, log_id: str, initialize: bool, validate: bool = True) -> PostgresStore:
        if not validate_identifier(log_id):
            raise InvalidError("log ID is required")
        if not isinstance(url, str) or not url:
            raise InvalidError("PostgreSQL URL must be a non-empty string")
        try:
            conninfo_to_dict(url)
        except psycopg.ProgrammingError:
            # The driver's message may quote the password.
            raise InvalidError("invalid PostgreSQL connection string") from None

        def connect() -> Any:
            return psycopg.connect(url, autocommit=True)

        store = cls(connect, log_id)
        try:
            if initialize:
                store._provision()
            with store._transaction(_SNAPSHOT) as cursor:
                _refuse_sha384(cursor, log_id)
                if _check_schema(cursor) != len(SCHEMA_STATEMENTS):
                    raise CorruptError("missing CLL tables")
                if validate:
                    sql.validate_entries(cursor, log_id, "octet_length")
                    sql.load_state(cursor, log_id)
                else:
                    cursor.execute("SELECT 1 FROM cll_meta WHERE log_id=?", (log_id,))
                    if cursor.fetchone() is None:
                        raise CorruptError("missing CLL metadata")
        except BaseException:
            store._connection.close()
            raise
        return store

    def _provision(self) -> None:
        """Create all four tables or none: PostgreSQL DDL is transactional, so
        a database holding only some of them is damaged."""
        with self._transaction(_BEGIN) as cursor:
            cursor.execute(_LOCK_TIMEOUT)
            cursor.execute("SELECT pg_advisory_xact_lock(?)", (_SCHEMA_LOCK,))
            _refuse_sha384(cursor, self._log_id)
            found = _check_schema(cursor)
            if found == 0:
                for statement in SCHEMA_STATEMENTS:
                    cursor.execute(statement)
            elif found != len(SCHEMA_STATEMENTS):
                raise CorruptError(f"only {found} of the CLL tables exist")
            cursor.execute(
                "INSERT INTO cll_meta(log_id,state) VALUES(?,?) ON CONFLICT DO NOTHING",
                (self._log_id, sql.metadata(CllState())),
            )

    @contextmanager
    def _classified(self) -> Iterator[None]:
        try:
            yield
        except psycopg.Error as exc:
            state = exc.sqlstate
            # A duplicate key only of the log's own tables: an application's
            # deferred constraint can fail at COMMIT.
            if state in _CONTENTION or (state == "23505" and (exc.diag.table_name or "").startswith("cll_")):
                raise ContentionError(f"PostgreSQL contention: {exc}") from exc
            if state in ("42P01", "42703"):
                raise CorruptError(f"missing or incompatible CLL table: {exc}") from exc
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
                        self._connection.commit()
                    except BaseException:
                        self._rollback()
                        raise

    @contextmanager
    def _write(self) -> Iterator[_Cursor]:
        """A write transaction holding the log's row lock."""
        with self._transaction(_BEGIN) as cursor:
            _lock_log(cursor, self._log_id)
            yield cursor

    def _check_usable(self) -> None:
        if self._closed:
            raise ClosedError("backend is closed")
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
                connection.execute(_BEGIN)
            self._in_transaction = True
            transaction = sql.Transaction(
                connection, self._log_id, self._cursor, self._server_in_transaction, for_update=False
            )
            committed = False
            try:
                with self._cursor() as cursor:
                    _lock_log(cursor, self._log_id)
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
        """False once the transaction ended or failed. PostgreSQL answers
        ``COMMIT`` in a failed transaction by rolling back without an error.
        A lost connection is not reported here: its next statement raises."""
        return self._connection.info.transaction_status in (TransactionStatus.INTRANS, TransactionStatus.UNKNOWN)

    def _ensure_connected(self) -> None:
        """Replace a connection the server dropped (idle timeout, restart)
        before an operation starts."""
        try:
            self._connection.execute("SELECT 1")
        except psycopg.Error:
            self._connection.close()
            self._connection = self._connect()

    def _rollback(self) -> None:
        """Roll back after a failure without masking it. A connection that
        cannot roll back is closed, which ends the transaction."""
        try:
            self._connection.rollback()
        except psycopg.Error:
            self._connection.close()

    def append(self, input: AppendInput) -> AppendResult:
        with self._lock:
            self._check_usable()
            check_append(input)
            with self._write() as cursor:
                return sql.append(cursor, self._log_id, input)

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
        with self._transaction(_SNAPSHOT) as cursor:
            return sql.load_state(cursor, self._log_id)

    def commit_cll(self, expected_size: int, expected_checkpoint: bytes | None, next: CllState) -> None:
        with self._write() as cursor:
            sql.commit_cll(cursor, self._log_id, expected_size, expected_checkpoint, next, for_update=False)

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
        with self._lock:
            self._check_usable()
            validate_witness(next)
            check_expected_attempts(expected_attempts)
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
