# SPDX-License-Identifier: Apache-2.0
"""The MySQL transaction capability and the unvalidated ``open``."""
from __future__ import annotations

from contextlib import closing
from datetime import datetime, timezone

import pytest

from cll.log import AppendInput, ContentionError, CorruptError, InvalidError
from tests.log.conftest import mysql_url, unique_log_id

NOW = datetime(2026, 9, 1, 12, 0, tzinfo=timezone.utc)


def entry(n: int) -> AppendInput:
    return AppendInput(bytes([n]) * 32, NOW)


@pytest.fixture
def log():
    url = mysql_url()
    from cll.log import mysql

    log_id = unique_log_id("transaction")
    mysql.init(url, log_id)
    return mysql, url, log_id


@pytest.fixture
def store(log):
    mysql, url, log_id = log
    with closing(mysql.open(url, log_id)) as store:
        yield store


def query(connection, statement, params=()):
    with connection.cursor() as cursor:
        cursor.execute(statement, params)
        return cursor.fetchall()


@pytest.mark.parametrize("fail", [False, True])
def test_the_callers_row_commits_and_rolls_back_with_the_log(log, store, fail):
    mysql, url, log_id = log
    with closing(mysql.open(url, log_id)) as reader:
        query(store._connection, "CREATE TABLE IF NOT EXISTS caller_rows (log_id VARCHAR(191) NOT NULL)")

        def rows():
            return query(reader._connection, "SELECT COUNT(*) FROM caller_rows WHERE log_id=%s", (log_id,))[0][0]

        try:
            with store.transaction() as transaction:
                query(transaction.connection, "INSERT INTO caller_rows VALUES(%s)", (log_id,))
                transaction.append(entry(1))
                assert (rows(), reader.entry_count()) == (0, 0)
                if fail:
                    raise KeyError("caller")
        except KeyError:
            pass
        assert (rows(), reader.entry_count()) == ((0, 0) if fail else (1, 1))


def test_it_is_read_committed_and_holds_the_log_lock(log, store):
    mysql, url, log_id = log
    query(store._connection, "SET SESSION TRANSACTION ISOLATION LEVEL REPEATABLE READ")
    with closing(mysql.open(url, log_id)) as other:
        query(other._connection, "SET SESSION innodb_lock_wait_timeout=1")
        with store.transaction() as transaction:
            # A read before another connection commits does not pin a snapshot.
            count = "SELECT COUNT(*) FROM cll_meta WHERE log_id=%s"
            added = log_id + "-added"
            assert query(transaction.connection, count, (added,))[0][0] == 0
            mysql.init(url, added)
            assert query(transaction.connection, count, (added,))[0][0] == 1
            with pytest.raises(ContentionError):
                other.append(entry(2))
            transaction.append(entry(1))
        assert other.append(entry(2)).entry.seq == 2


def test_a_swallowed_failure_cannot_commit(store):
    with pytest.raises(InvalidError):
        with store.transaction() as transaction:
            transaction.append(entry(1))
            with pytest.raises(InvalidError):
                transaction.append(AppendInput(b"short", NOW))
    assert store.entry_count() == 0


def test_a_transaction_the_server_already_ended_writes_nothing(store):
    # As after a deadlock the caller swallowed: the connection is back in
    # autocommit, where an append would commit on its own.
    with pytest.raises(ContentionError):
        with store.transaction() as transaction:
            query(transaction.connection, "ROLLBACK")
            transaction.append(entry(1))
    assert store.entry_count() == 0


def test_the_handle_refuses_other_work_inside_a_transaction(store):
    with store.transaction() as transaction:
        transaction.append(entry(1))
        for operation in (lambda: store.append(entry(2)), store.entry_count, store.load_cll, store.close):
            with pytest.raises(InvalidError):
                operation()
    assert store.entry_count() == 1


def test_open_without_validation_skips_the_verification(log, store):
    mysql, url, log_id = log
    for n in (1, 2, 3):
        store.append(entry(n))
    query(store._connection, "UPDATE cll_entries SET appended_at='bad' WHERE log_id=%s AND seq=2", (log_id,))
    with pytest.raises(CorruptError):
        mysql.open(url, log_id)
    with closing(mysql.open(url, log_id, validate=False)) as unvalidated:
        assert unvalidated.append(entry(4)).entry.seq == 4
    with pytest.raises(CorruptError):
        mysql.open(url, "never-provisioned", validate=False)


def test_a_stale_status_flag_is_refreshed_before_writing(store):
    # PyMySQL keeps the old flag after an error packet such as a deadlock.
    from pymysql.constants import SERVER_STATUS

    with pytest.raises(ContentionError):
        with store.transaction() as transaction:
            query(transaction.connection, "ROLLBACK")
            transaction.connection.server_status |= SERVER_STATUS.SERVER_STATUS_IN_TRANS
            transaction.append(entry(1))
    assert store.entry_count() == 0


def test_a_failed_probe_is_not_reported_as_an_ended_transaction(store):
    import pymysql

    with pytest.raises(pymysql.MySQLError):
        with store.transaction() as transaction:
            transaction.connection.close()
            transaction.append(entry(1))


def test_the_session_never_chains_transactions(store):
    assert query(store._connection, "SELECT @@session.completion_type")[0][0] == "NO_CHAIN"


def test_a_probe_that_fails_dooms_a_live_transaction(store, monkeypatch):
    import pymysql

    with pytest.raises(InvalidError):
        with store.transaction() as transaction:
            transaction.append(entry(1))
            with monkeypatch.context() as patch:
                def fail():
                    raise pymysql.err.OperationalError(2013, "lost")

                patch.setattr(transaction, "_active", fail)
                with pytest.raises(pymysql.MySQLError):
                    transaction.append(entry(2))
    assert store.entry_count() == 0
