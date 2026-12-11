# SPDX-License-Identifier: Apache-2.0
"""The SQLite transaction capability, the unvalidated ``open`` and the
Python-only ``open_read_only``."""
from __future__ import annotations

import os
import subprocess
import sys
import threading
from contextlib import closing, nullcontext
from datetime import datetime, timezone
from pathlib import Path

import pytest

from cll.log import (
    INSERTED,
    AppendInput,
    ClosedError,
    CllState,
    ContentionError,
    CorruptError,
    InvalidError,
    UnsupportedError,
    WitnessState,
    sqlite,
)

NOW = datetime(2026, 9, 1, 12, 0, tzinfo=timezone.utc)
LOG = "log"


def entry(n: int) -> AppendInput:
    return AppendInput(bytes([n]) * 32, NOW)


@pytest.fixture
def path(tmp_path):
    """A provisioned log beside a table the caller owns."""
    database = str(tmp_path / "shared.db")
    sqlite.init(database, LOG)
    with closing(connect(database)) as connection:
        connection.execute("CREATE TABLE caller_rows (n INTEGER NOT NULL)")
    return database


def connect(database, **kwargs):
    kwargs.setdefault("isolation_level", None)
    return sqlite.sqlite3.connect(database, **kwargs)


def counts(connection) -> tuple:
    """``(caller rows, log entries)`` as ``connection`` sees them."""
    return tuple(
        connection.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
        for table in ("caller_rows", "cll_entries")
    )


@pytest.fixture
def store(path):
    with closing(sqlite.open(path, LOG)) as store:
        yield store


@pytest.mark.parametrize("fail, expected", [(False, (1, 1)), (True, (0, 0))])
def test_the_callers_row_commits_and_rolls_back_with_the_log(path, store, fail, expected):
    with closing(connect(path)) as reader:
        with pytest.raises(KeyError) if fail else nullcontext():
            with store.transaction() as transaction:
                transaction.connection.execute("INSERT INTO caller_rows VALUES(1)")
                result = transaction.append(entry(1))
                assert (result.entry.seq, result.outcome) == (1, INSERTED)
                assert counts(reader) == (0, 0)
                if fail:
                    raise KeyError("caller")
        assert counts(reader) == expected
    assert store.entry_count() == expected[1]


def test_the_write_lock_is_held_before_any_operation(path, store):
    with closing(connect(path, timeout=0.05)) as other, store.transaction():
        with pytest.raises(sqlite.sqlite3.OperationalError):
            other.execute("BEGIN IMMEDIATE")


def test_a_held_write_lock_is_contention(path, monkeypatch):
    monkeypatch.setattr(sqlite, "BUSY_TIMEOUT", 0.05)
    with closing(sqlite.open(path, LOG)) as blocked, closing(connect(path)) as holder:
        holder.execute("BEGIN IMMEDIATE")
        with pytest.raises(ContentionError), blocked.transaction():
            pass
        holder.execute("ROLLBACK")
        with blocked.transaction() as transaction:
            transaction.append(entry(1))
        assert blocked.entry_count() == 1


def test_a_swallowed_failure_cannot_commit(store):
    with pytest.raises(InvalidError):
        with store.transaction() as transaction:
            transaction.append(entry(1))
            with pytest.raises(InvalidError):
                transaction.append(AppendInput(b"short", NOW))
    assert store.entry_count() == 0


def test_a_transaction_the_database_already_ended_writes_nothing(store):
    with pytest.raises(ContentionError):
        with store.transaction() as transaction:
            transaction.connection.execute("ROLLBACK")
            transaction.append(entry(1))
    assert store.entry_count() == 0


def test_the_handle_refuses_other_work_inside_a_transaction(store):
    with store.transaction() as transaction:
        for operation in (lambda: store.append(entry(2)), store.entry_count, store.close,
                          lambda: store.transaction().__enter__()):
            with pytest.raises(InvalidError):
                operation()
        transaction.append(entry(1))
    assert store.entry_count() == 1
    with pytest.raises(InvalidError):
        transaction.append(entry(2))


def test_transaction_needs_an_open_writable_log(path):
    with closing(sqlite.open_read_only(path, LOG)) as reader:
        with pytest.raises(UnsupportedError), reader.transaction():
            pass
    store = sqlite.open(path, LOG)
    store.close()
    with pytest.raises(ClosedError), store.transaction():
        pass


def test_open_without_validation_appends_to_a_log_the_verification_rejects(path):
    with closing(sqlite.open(path, LOG)) as store:
        for n in (1, 2, 3):
            store.append(entry(n))
    with closing(connect(path)) as connection:
        connection.execute("UPDATE cll_entries SET value=x'00' WHERE seq=2")
    with pytest.raises(CorruptError):
        sqlite.open(path, LOG)
    with closing(sqlite.open(path, LOG, validate=False)) as store:
        assert store.append(entry(4)).entry.seq == 4
    with pytest.raises(CorruptError):
        sqlite.open(path, "other", validate=False)


def test_writable_handles_use_synchronous_full(store):
    with store.transaction() as transaction:
        assert transaction.connection.execute("PRAGMA synchronous").fetchone() == (2,)


@pytest.mark.parametrize("stored", ["ff", b"locked busy".hex() + "ff"])
def test_text_that_is_not_utf8_is_corrupt_on_read(path, stored):
    with closing(sqlite.open(path, LOG)) as store:
        store.append(entry(1))
    with closing(connect(path)) as connection:
        connection.execute("UPDATE cll_entries SET appended_at=CAST(x'" + stored + "' AS TEXT)")
    with closing(sqlite.open(path, LOG, validate=False)) as store:
        with pytest.raises(CorruptError):
            store.get_entry(entry(1).value)


@pytest.mark.parametrize("seq", [-1, 1.5])
def test_a_bad_last_seq_is_corrupt_without_a_full_verification(path, seq):
    with closing(connect(path)) as connection:
        connection.execute(
            "INSERT INTO cll_entries VALUES(?,?,?,?)", (LOG, seq, bytes(32), "2026-09-01T12:00:00.000Z")
        )
    with closing(sqlite.open(path, LOG, validate=False)) as store:
        with pytest.raises(CorruptError):
            store.append(entry(1))
        with pytest.raises(CorruptError):
            store.entry_count()
    with closing(connect(path)) as connection:
        assert counts(connection) == (0, 1)


def test_read_only_reads_committed_data_during_a_write(path):
    with closing(sqlite.open(path, LOG)) as store:
        store.append(entry(1))
    with closing(sqlite.open(path, LOG)) as writer:
        context = writer.transaction()
        context.__enter__().append(entry(2))
        with closing(sqlite.open_read_only(path, LOG)) as reader:
            assert reader.entry_count() == 1
            assert [e.seq for e in reader.scan_entries(0, 10)] == [1]
            assert reader.get_entry(entry(1).value).seq == 1
            assert reader.load_cll() == CllState()
            context.__exit__(None, None, None)
            assert reader.entry_count() == 2


def test_read_only_refuses_writes(path):
    witness = WitnessState("w", 1, b"checkpoint", 0, NOW)
    reader = sqlite.open_read_only(path, LOG)
    for write in (
        lambda: reader.append(entry(1)),
        lambda: reader.commit_cll(0, None, CllState()),
        lambda: reader.commit_witness(0, witness),
    ):
        with pytest.raises(UnsupportedError):
            write()
    # The connection itself is mode=ro, not only the methods.
    with pytest.raises(sqlite.sqlite3.OperationalError):
        reader._connection.execute("DELETE FROM cll_meta")
    reader.close()
    with pytest.raises(ClosedError):
        reader.append(entry(1))


def test_read_only_requires_an_existing_log(tmp_path, path):
    missing = tmp_path / "missing.db"
    with pytest.raises(sqlite.sqlite3.OperationalError):
        sqlite.open_read_only(missing, LOG)
    assert not missing.exists()
    with pytest.raises(CorruptError):
        sqlite.open_read_only(path, "other")
    with pytest.raises(InvalidError):
        sqlite.open_read_only(path, "bad id")


def test_read_only_does_not_verify_the_whole_log(path):
    with closing(sqlite.open(path, LOG)) as store:
        for n in (1, 2, 3):
            store.append(entry(n))
    with closing(connect(path)) as connection:
        connection.execute("UPDATE cll_entries SET value=x'00' WHERE seq=2")
    with pytest.raises(CorruptError):
        sqlite.open(path, LOG)
    with closing(sqlite.open_read_only(path, LOG)) as reader:
        assert [e.seq for e in reader.scan_entries(2, 10)] == [3]
        with pytest.raises(CorruptError):
            reader.scan_entries(0, 10)


@pytest.fixture
def lock_directory():
    """Make a database and its directory unwritable until the test ends."""
    if not hasattr(os, "geteuid") or os.geteuid() == 0:
        pytest.skip("needs a user that file permissions restrict")
    locked = []

    def lock(database):
        directory = os.path.dirname(database)
        locked.append(directory)
        os.chmod(database, 0o400)
        os.chmod(directory, 0o500)

    yield lock
    for directory in locked:
        os.chmod(directory, 0o700)


def test_read_only_opens_a_copy_on_read_only_media(path, lock_directory):
    with closing(sqlite.open(path, LOG)) as store:
        store.append(entry(1))
    assert not os.path.exists(path + "-wal")
    lock_directory(path)
    with pytest.raises(sqlite.sqlite3.OperationalError):
        sqlite.open_read_only(path, LOG)
    with closing(sqlite.open_read_only(path, LOG, immutable=True)) as reader:
        assert reader.entry_count() == 1


def test_immutable_is_refused_beside_a_wal_file(tmp_path, path):
    link = tmp_path / "link.db"
    link.symlink_to(path)
    with closing(sqlite.open(path, LOG)) as store:
        store.append(entry(1))
        assert os.path.exists(path + "-wal")
        for database in (path, link):
            with pytest.raises(InvalidError):
                sqlite.open_read_only(database, LOG, immutable=True)


def test_immutable_is_refused_beside_a_journal_file(path):
    Path(path + "-journal").touch()
    with pytest.raises(InvalidError):
        sqlite.open_read_only(path, LOG, immutable=True)


_CHILD = """
import sys
from contextlib import closing
from datetime import datetime, timezone
from cll.log import AppendInput, sqlite

now = datetime(2026, 9, 1, 12, 0, tzinfo=timezone.utc)
with closing(sqlite.open(sys.argv[1], sys.argv[2], validate=False)) as store:
    for line in sys.stdin:
        with store.transaction() as transaction:
            transaction.connection.execute("INSERT INTO caller_rows VALUES(?)", (int(line),))
            result = transaction.append(AppendInput(bytes([int(line)]) * 32, now))
        print(result.entry.seq, flush=True)
"""


def test_two_processes_write_in_turns(path):
    child = subprocess.Popen(
        [sys.executable, "-c", _CHILD, path, LOG], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True
    )
    # A child that never answers ends the readline below instead of hanging it.
    watchdog = threading.Timer(60, child.kill)
    watchdog.start()
    try:
        seqs = []
        with closing(sqlite.open(path, LOG)) as store:
            for turn in range(3):
                seqs.append(store.append(entry(2 * turn + 1)).entry.seq)
                child.stdin.write(f"{2 * turn + 2}\n")
                child.stdin.flush()
                seqs.append(int(child.stdout.readline()))
        child.stdin.close()
        assert child.wait(timeout=30) == 0
    finally:
        watchdog.cancel()
        child.kill()
        child.wait()
        child.stdin.close()
        child.stdout.close()
    assert seqs == [1, 2, 3, 4, 5, 6]
    with closing(sqlite.open(path, LOG)) as store:
        assert [e.value for e in store.scan_entries(0, 10)] == [entry(n).value for n in range(1, 7)]


def test_database_identity_matches_the_callers_connection(tmp_path, path, store):
    from cll.log import NotFoundError

    link = tmp_path / "link.db"
    link.symlink_to(path)
    with closing(connect(link)) as same, closing(connect(tmp_path / "other.db")) as other:
        same.row_factory = sqlite.sqlite3.Row
        expected = sqlite.database_identity(same)
        assert store.database_identity() == expected
        assert sqlite.database_identity(other) != expected
        assert str(expected) == repr(expected) == "DatabaseIdentity(...)"
        same.text_factory = bytes
        assert sqlite.database_identity(same) == expected
        with pytest.raises(NotFoundError):
            store.get_entry(bytes(32))
        assert store.database_identity() == expected
    assert store.log_id == LOG


def test_database_identity_does_not_take_the_write_lock(path, store):
    with closing(sqlite.open(path, LOG)) as writer, writer.transaction() as transaction:
        transaction.append(entry(1))
        assert store.database_identity() == sqlite.database_identity(transaction.connection)
    with closing(sqlite.open_read_only(path, LOG)) as reader:
        assert reader.database_identity() == store.database_identity()


def test_database_identity_needs_an_open_handle_outside_its_transaction(store):
    with store.transaction() as transaction:
        with pytest.raises(InvalidError):
            store.database_identity()
        assert sqlite.database_identity(transaction.connection)[0] == "sqlite"
        transaction.append(entry(1))
    store.close()
    with pytest.raises(ClosedError):
        store.database_identity()


def test_an_in_memory_database_has_no_identity():
    with closing(sqlite.sqlite3.connect(":memory:")) as connection, pytest.raises(InvalidError):
        sqlite.database_identity(connection)


@pytest.mark.parametrize("blob_twin", [False, True])
def test_an_entry_value_stored_as_text_is_corrupt(path, blob_twin):
    identity = b"a" * 32
    at = "2026-09-01T12:00:00.000Z"
    with closing(connect(path)) as connection:
        connection.execute("INSERT INTO cll_entries VALUES(?,1,CAST(? AS TEXT),?)", (LOG, identity, at))
        if blob_twin:
            connection.execute("INSERT INTO cll_entries VALUES(?,2,?,?)", (LOG, identity, at))
        before = counts(connection)
    with pytest.raises(CorruptError):
        sqlite.open(path, LOG)
    with closing(sqlite.open(path, LOG, validate=False)) as store:
        with pytest.raises(CorruptError):
            store.scan_entries(0, 10)
        with pytest.raises(CorruptError):
            store.get_entry(identity)
        with pytest.raises(CorruptError):
            store.append(AppendInput(identity, NOW))
        with pytest.raises(CorruptError):
            with store.transaction() as transaction:
                transaction.append(AppendInput(identity, NOW))
    with closing(connect(path)) as connection:
        assert counts(connection) == before
