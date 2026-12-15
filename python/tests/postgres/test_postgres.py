# SPDX-License-Identifier: Apache-2.0
"""The PostgreSQL backend's schema, row lock and transaction capability."""
from __future__ import annotations

import threading
import time
import uuid
from contextlib import closing, nullcontext
from datetime import datetime, timezone

import pytest

from cll.log import (
    AppendInput,
    ClosedError,
    ContentionError,
    CorruptError,
    InvalidError,
    NotFoundError,
    WitnessState,
)
from tests.postgres.conftest import postgres_url, unique_log_id

NOW = datetime(2026, 9, 1, 12, 0, tzinfo=timezone.utc)


def entry(n: int) -> AppendInput:
    return AppendInput(bytes([n]) * 32, NOW)


@pytest.mark.parametrize(
    "ci, outcome", [("1", pytest.fail.Exception), ("", pytest.skip.Exception)]
)
def test_missing_server_fails_in_ci_and_skips_locally(monkeypatch, ci, outcome):
    monkeypatch.delenv("CLL_POSTGRES_URL", raising=False)
    monkeypatch.setenv("CI", ci)
    with pytest.raises(outcome, match="CLL_POSTGRES_URL"):
        postgres_url()


@pytest.fixture
def log():
    url = postgres_url()
    from cll.log import postgres

    log_id = unique_log_id()
    postgres.init(url, log_id)
    return postgres, url, log_id


@pytest.fixture
def store(log):
    postgres, url, log_id = log
    with closing(postgres.open(url, log_id)) as store:
        yield store


@pytest.fixture
def admin(log):
    import psycopg

    with psycopg.connect(log[1], autocommit=True) as connection:
        yield connection


def value(connection, statement, params=()):
    return connection.execute(statement, params).fetchone()[0]


def wait_blocked(admin, holder: int) -> None:
    """Until some backend waits for a lock ``holder`` has."""
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        if value(admin, "SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE %s=ANY(pg_blocking_pids(pid)))", (holder,)):
            return
        time.sleep(0.02)
    raise AssertionError("no writer is waiting for the lock")


def test_a_waiting_writer_reads_the_committed_sequence(log, store, admin):
    postgres, url, log_id = log
    results = []
    with closing(postgres.open(url, log_id)) as other:
        # The backend sets its own isolation level, whatever the session's is.
        other._connection.execute("SET default_transaction_isolation='serializable'")
        with store.transaction() as transaction:
            assert transaction.append(entry(1)).entry.seq == 1
            writer = threading.Thread(target=lambda: results.append(other.append(entry(2))))
            writer.start()
            wait_blocked(admin, value(transaction.connection, "SELECT pg_backend_pid()"))
        writer.join(10)
    assert [result.entry.seq for result in results] == [2]


def test_commit_witness_waits_for_the_row_lock_too(log, store, admin):
    postgres, url, log_id = log
    raised = []

    def commit(other):
        try:
            other.commit_witness(0, WitnessState(witness_id="primary", checkpoint_size=1, checkpoint=b"c", attempts=0,
                                                 next_attempt_at=NOW, permanent=False))
        except ContentionError as exc:
            raised.append(str(exc))

    with closing(postgres.open(url, log_id)) as other:
        with store.transaction() as transaction:
            writer = threading.Thread(target=commit, args=(other,))
            writer.start()
            wait_blocked(admin, value(transaction.connection, "SELECT pg_backend_pid()"))
        writer.join(10)
    assert raised == ["witness state changed"]


def test_it_is_read_committed_and_the_lock_wait_is_bounded(log, store):
    postgres, url, log_id = log
    with closing(postgres.open(url, log_id)) as other:
        other._connection.execute("SET lock_timeout='200ms'")
        with store.transaction() as transaction:
            assert value(transaction.connection, "SHOW transaction_isolation") == "read committed"
            assert value(transaction.connection, "SHOW lock_timeout") == "50s"
            with pytest.raises(ContentionError):
                other.append(entry(2))
            with pytest.raises(ContentionError):
                with other.transaction():
                    pass
            transaction.append(entry(1))
        assert other.append(entry(2)).entry.seq == 2


@pytest.mark.parametrize("fail", [False, True])
def test_the_callers_row_commits_and_rolls_back_with_the_log(log, store, admin, fail):
    from cll.checkpoint import core
    from cll.log import CheckpointState, CllState

    postgres, url, log_id = log
    admin.execute("CREATE TABLE IF NOT EXISTS caller_rows (log_id VARCHAR(191) NOT NULL)")
    node = core.leaf_hash(entry(1).value)
    state = CllState(
        size=1, nodes=(node,), indexed_seq=1, checkpoint=CheckpointState(b"checkpoint", 1, 1, (node,))
    )

    def counts(reader):
        rows = value(admin, "SELECT COUNT(*) FROM caller_rows WHERE log_id=%s", (log_id,))
        return rows, reader.entry_count(), reader.load_cll().size

    with closing(postgres.open(url, log_id)) as reader:
        try:
            with store.transaction() as transaction:
                transaction.connection.execute("INSERT INTO caller_rows VALUES(%s)", (log_id,))
                transaction.append(entry(1))
                transaction.commit_cll(0, None, state)
                assert counts(reader) == (0, 0, 0)
                if fail:
                    raise KeyError("caller")
        except KeyError:
            pass
        assert counts(reader) == ((0, 0, 0) if fail else (1, 1, 1))


@pytest.mark.parametrize("statement", ["SELECT 1/0", "ROLLBACK", "COMMIT"])
def test_a_transaction_the_server_ended_or_failed_cannot_commit(store, statement):
    # PostgreSQL answers COMMIT in a failed transaction with a silent rollback.
    import psycopg

    with pytest.raises(ContentionError):
        with store.transaction() as transaction:
            try:
                transaction.connection.execute(statement)
            except psycopg.errors.DivisionByZero:
                pass
            transaction.append(entry(1))
    assert store.entry_count() == 0


def test_an_application_constraint_failing_at_commit_keeps_its_error(store, admin):
    import psycopg

    admin.execute("CREATE TABLE IF NOT EXISTS deferred (n INTEGER, UNIQUE(n) DEFERRABLE INITIALLY DEFERRED)")
    with pytest.raises(psycopg.errors.UniqueViolation):
        with store.transaction() as transaction:
            transaction.connection.execute("INSERT INTO deferred VALUES(1),(1)")
            transaction.append(entry(1))
    assert store.entry_count() == 0


def test_the_handle_refuses_other_work_inside_a_transaction(store):
    with store.transaction() as transaction:
        transaction.append(entry(1))
        for operation in (lambda: store.append(entry(2)), store.entry_count, store.load_cll, store.close):
            with pytest.raises(InvalidError):
                operation()
    assert store.entry_count() == 1


def test_concurrent_appends_and_reconnect(log, admin):
    postgres, url, log_id = log
    with closing(postgres.open(url, log_id)) as first, closing(postgres.open(url, log_id)) as second:
        threads = [
            threading.Thread(target=lambda n=n: (first if n % 2 else second).append(entry(n))) for n in range(1, 21)
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(30)
        assert [item.seq for item in first.scan_entries(0, 100)] == list(range(1, 21))
        admin.execute("SELECT pg_terminate_backend(%s)", (first._connection.info.backend_pid,))
        assert first.entry_count() == 20


def test_open_without_validation_skips_the_verification(log, store, admin):
    postgres, url, log_id = log
    for n in (1, 2, 3):
        store.append(entry(n))
    admin.execute("UPDATE cll_entries SET appended_at='bad' WHERE log_id=%s AND seq=2", (log_id,))
    with pytest.raises(CorruptError):
        postgres.open(url, log_id)
    with closing(postgres.open(url, log_id, validate=False)) as unvalidated:
        assert unvalidated.append(entry(4)).entry.seq == 4
    with pytest.raises(CorruptError):
        postgres.open(url, "never-provisioned", validate=False)


@pytest.fixture
def empty_database(log):
    """A URL of a database that holds no tables yet."""
    import psycopg
    from psycopg.conninfo import make_conninfo

    name = "cll_schema_" + unique_log_id().rsplit("-", 1)[1]
    with psycopg.connect(log[1], autocommit=True) as connection:
        connection.execute(f"CREATE DATABASE {name}")
        yield make_conninfo(log[1], dbname=name)
        connection.execute(f"DROP DATABASE {name} WITH (FORCE)")


def test_schema(empty_database):
    import psycopg
    from cll.log import postgres
    from psycopg.conninfo import make_conninfo

    url = empty_database
    with psycopg.connect(url, autocommit=True) as admin:

        def tables():
            return value(admin, "SELECT COUNT(*) FROM pg_tables WHERE tablename LIKE 'cll\\_%%'", ())

        for validate in (True, False):
            with pytest.raises(CorruptError):
                postgres.open(url, "log", validate=validate)
            assert tables() == 0

        failures = []

        def initialize():
            try:
                postgres.init(url, "log")
            except Exception as exc:  # reported below
                failures.append(exc)

        threads = [threading.Thread(target=initialize) for _ in range(8)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(30)
        assert not failures and tables() == 4

        admin.execute("ALTER TABLE cll_nodes SET UNLOGGED")
        for operation in (postgres.init, postgres.open):
            with pytest.raises(CorruptError):
                operation(url, "log")
        admin.execute("ALTER TABLE cll_nodes SET LOGGED")
        admin.execute("ALTER TABLE cll_witnesses RENAME TO set_aside")
        with pytest.raises(CorruptError):
            postgres.init(url, "log")
        assert tables() == 3

        admin.execute("ALTER TABLE set_aside RENAME TO cll_witnesses")
        admin.execute("CREATE SCHEMA first")
        admin.execute("CREATE TABLE first.cll_meta (LIKE cll_meta INCLUDING ALL)")
        with pytest.raises(CorruptError, match="different schemas"):
            postgres.open(make_conninfo(url, options="-c search_path=first,public"), "log")


def test_a_bad_connection_string_does_not_echo_the_password():
    pytest.importorskip("psycopg")
    from cll.log import postgres

    with pytest.raises(InvalidError) as raised:
        postgres.open("postgresql://user:secret@host:port/db?nonsense=1", "log")
    assert "secret" not in str(raised.value)


def test_database_identity_matches_the_callers_connection_without_the_lock(log, store, admin):
    postgres, url, log_id = log
    from psycopg.rows import dict_row

    admin.row_factory = dict_row
    expected = postgres.database_identity(admin)
    with closing(postgres.open(url, log_id)) as writer, writer.transaction() as transaction:
        assert store.database_identity() == expected
        assert postgres.database_identity(transaction.connection) == expected
        with pytest.raises(NotFoundError):
            store.get_entry(bytes(32))
        assert store.database_identity() == expected
        transaction.append(entry(1))
    assert store.log_id == log_id
    assert store.entry_count() == 1
    admin.execute("SET client_encoding='SQL_ASCII'")
    assert postgres.database_identity(admin) == expected


def test_database_identity_ignores_the_search_path(log, admin):
    postgres = log[0]
    name = f"identity_{uuid.uuid4().hex[:12]}"
    expected = postgres.database_identity(admin)
    admin.execute(f"CREATE SCHEMA {name}")
    try:
        admin.execute(f"CREATE FUNCTION {name}.current_database() RETURNS text LANGUAGE sql AS $$SELECT 'x'$$")
        admin.execute(f"SET search_path={name},pg_catalog")
        assert postgres.database_identity(admin) == expected
    finally:
        admin.execute("RESET search_path")
        admin.execute(f"DROP SCHEMA {name} CASCADE")


def test_database_identity_needs_no_privilege(log, admin):
    import psycopg

    postgres = log[0]
    name = f"identity_{uuid.uuid4().hex[:12]}"
    expected = postgres.database_identity(admin)
    created = False
    try:
        try:
            admin.execute(f"CREATE ROLE {name}")
            created = True
            admin.execute(f"SET ROLE {name}")
        except psycopg.errors.InsufficientPrivilege:
            pytest.skip("the test user cannot create and become a role")
        assert postgres.database_identity(admin) == expected
    finally:
        admin.execute("RESET ROLE")
        if created:
            admin.execute(f"DROP ROLE {name}")


def test_database_identity_of_a_non_ascii_name_ignores_the_client_encoding(log, admin):
    postgres, url, _ = log
    import psycopg
    from psycopg.conninfo import make_conninfo

    name = f"identit\u00e9_{uuid.uuid4().hex[:12]}"
    # A LATIN1 database, so SQL_ASCII would hand over bytes that are not UTF-8.
    admin.execute(f"CREATE DATABASE \"{name}\" TEMPLATE template0 ENCODING 'LATIN1' LC_COLLATE 'C' LC_CTYPE 'C'")
    try:
        identities = []
        for encoding in ("UTF8", "LATIN1", "SQL_ASCII"):
            with psycopg.connect(make_conninfo(url, dbname=name), autocommit=True) as connection:
                connection.execute(f"SET client_encoding='{encoding}'")
                identities.append(postgres.database_identity(connection))
        assert identities[0] == identities[1] == identities[2] != postgres.database_identity(admin)
    finally:
        admin.execute(f'DROP DATABASE "{name}" WITH (FORCE)')


def test_database_identity_tells_unix_socket_directories_apart():
    pytest.importorskip("psycopg")
    from types import SimpleNamespace

    from cll.log import postgres

    def connection(directory):
        cursor = SimpleNamespace(execute=lambda query: None, fetchone=lambda: ("1", "", "5432", "db"))
        return SimpleNamespace(cursor=lambda **_: nullcontext(cursor), info=SimpleNamespace(host=directory))

    assert postgres.database_identity(connection("/a")) == postgres.database_identity(connection("/a"))
    assert postgres.database_identity(connection("/a")) != postgres.database_identity(connection("/b"))


@pytest.mark.parametrize("elsewhere", [False, True])
def test_database_identity_follows_a_reconnect_and_never_makes_one(log, store, admin, elsewhere):
    postgres, url, log_id = log
    import psycopg
    from psycopg.conninfo import make_conninfo

    other = f"identity_{uuid.uuid4().hex[:12]}"
    before = store.database_identity()
    try:
        if elsewhere:
            admin.execute(f"CREATE DATABASE {other}")
            other_url = make_conninfo(url, dbname=other)
            postgres.init(other_url, log_id)
            store._connect = lambda: psycopg.connect(other_url, autocommit=True)
        admin.execute("SELECT pg_terminate_backend(%s,5000)", (store._connection.info.backend_pid,))
        with pytest.raises(psycopg.Error):
            store.database_identity()
        assert store.entry_count() == 0  # reconnects
        assert (store.database_identity() != before) == elsewhere
    finally:
        if elsewhere:
            admin.execute(f"DROP DATABASE IF EXISTS {other} WITH (FORCE)")


def test_database_identity_needs_an_open_handle_outside_its_transaction(store):
    with store.transaction():
        with pytest.raises(InvalidError):
            store.database_identity()
    store.close()
    with pytest.raises(ClosedError):
        store.database_identity()


def test_session_is_the_live_connection_and_follows_a_reconnect_without_making_one(store, admin):
    import psycopg

    session = store.session()
    assert value(session, "SELECT 1") == 1
    assert store.session() is session
    assert store.entry_count() == 0
    assert store.session() is session
    admin.execute("SELECT pg_terminate_backend(%s,5000)", (session.info.backend_pid,))
    with pytest.raises(psycopg.Error):
        value(session, "SELECT 1")
    assert store.session() is session  # the accessor never reconnects
    assert store.entry_count() == 0  # reconnects
    replaced = store.session()
    assert replaced is not session
    assert value(replaced, "SELECT 1") == 1


def test_session_takes_no_write_lock(log, store):
    postgres, url, log_id = log
    with closing(postgres.open(url, log_id)) as writer, writer.transaction():
        done = threading.Event()
        threading.Thread(target=lambda: (store.session(), done.set()), daemon=True).start()
        assert done.wait(5)


def test_session_needs_an_open_handle_outside_its_transaction(store):
    with store.transaction():
        with pytest.raises(InvalidError):
            store.session()
    store.close()
    with pytest.raises(ClosedError):
        store.session()
