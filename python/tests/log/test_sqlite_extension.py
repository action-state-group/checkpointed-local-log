# SPDX-License-Identifier: Apache-2.0
"""The Python-only SQLite extension: ``append_in_transaction`` and
``open_read_only``."""
from __future__ import annotations

import os
import subprocess
import sys
import threading
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

import pytest

from cll.log import (
    IDEMPOTENT,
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


@pytest.mark.parametrize("end, expected", [("COMMIT", (1, 1)), ("ROLLBACK", (0, 0))])
def test_append_commits_and_rolls_back_with_the_callers_row(path, end, expected):
    with closing(connect(path)) as writer, closing(connect(path)) as reader:
        writer.execute("BEGIN IMMEDIATE")
        writer.execute("INSERT INTO caller_rows VALUES(1)")
        result = sqlite.append_in_transaction(writer, LOG, entry(1))
        assert (result.entry.seq, result.outcome) == (1, INSERTED)
        assert writer.in_transaction
        assert counts(reader) == (0, 0)
        writer.execute(end)
        assert counts(reader) == expected
    with closing(sqlite.open(path, LOG)) as store:
        assert store.entry_count() == expected[1]


def test_resend_is_idempotent_and_a_new_value_takes_the_next_seq(path):
    with closing(connect(path)) as writer:
        writer.execute("BEGIN IMMEDIATE")
        first = sqlite.append_in_transaction(writer, LOG, entry(1))
        again = sqlite.append_in_transaction(writer, LOG, entry(1))
        writer.execute("COMMIT")
        writer.execute("BEGIN IMMEDIATE")
        later = sqlite.append_in_transaction(writer, LOG, entry(1))
        second = sqlite.append_in_transaction(writer, LOG, entry(2))
        writer.execute("COMMIT")
        assert counts(writer) == (0, 2)
    assert (again.entry, again.outcome) == (first.entry, IDEMPOTENT)
    assert (later.entry, later.outcome) == (first.entry, IDEMPOTENT)
    assert (second.entry.seq, second.outcome) == (2, INSERTED)


@pytest.mark.parametrize("isolation_level", [None, "", "IMMEDIATE"])
def test_append_without_a_transaction_is_refused(path, isolation_level):
    with closing(connect(path, isolation_level=isolation_level)) as connection:
        with pytest.raises(InvalidError):
            sqlite.append_in_transaction(connection, LOG, entry(1))
        assert not connection.in_transaction
        assert counts(connection) == (0, 0)


@pytest.mark.parametrize("log_id, input, error", [
    ("bad id", entry(1), InvalidError),
    (LOG, AppendInput(b"short", NOW), InvalidError),
    (LOG, AppendInput(bytes(32), datetime(2026, 1, 1)), InvalidError),
    ("never-provisioned", entry(1), CorruptError),
])
def test_append_rejects_bad_input_and_unknown_logs(path, log_id, input, error):
    with closing(connect(path)) as connection:
        connection.execute("BEGIN IMMEDIATE")
        with pytest.raises(error):
            sqlite.append_in_transaction(connection, log_id, input)
        assert connection.in_transaction
        assert counts(connection) == (0, 0)


def test_append_ignores_the_callers_row_factory(path):
    with closing(connect(path)) as connection:
        connection.row_factory = lambda cursor, row: {"wrong": row}
        connection.execute("BEGIN IMMEDIATE")
        sqlite.append_in_transaction(connection, LOG, entry(1))
        assert sqlite.append_in_transaction(connection, LOG, entry(1)).outcome == IDEMPOTENT
        assert connection.execute("SELECT 1").fetchone() == {"wrong": (1,)}
        connection.execute("COMMIT")


def test_append_against_another_writer_is_contention(path):
    with closing(connect(path, timeout=0.05)) as blocked, closing(connect(path)) as holder:
        holder.execute("BEGIN IMMEDIATE")
        blocked.execute("BEGIN")
        with pytest.raises(ContentionError):
            sqlite.append_in_transaction(blocked, LOG, entry(1))
        holder.execute("COMMIT")
        blocked.execute("ROLLBACK")


def test_append_on_a_stale_snapshot_is_contention(path):
    with closing(connect(path)) as stale, closing(sqlite.open(path, LOG)) as other:
        stale.execute("BEGIN")
        assert counts(stale) == (0, 0)
        other.append(entry(1))
        with pytest.raises(ContentionError):
            sqlite.append_in_transaction(stale, LOG, entry(2))
        stale.execute("ROLLBACK")
        stale.execute("BEGIN IMMEDIATE")
        assert sqlite.append_in_transaction(stale, LOG, entry(2)).entry.seq == 2
        stale.execute("COMMIT")


@pytest.mark.parametrize("setup", [
    lambda c: c.execute("CREATE TEMP TABLE cll_entries (log_id, seq, value, appended_at)"),
    lambda c: c.execute("CREATE TEMP TABLE CLL_META (log_id, state)"),
    lambda c: setattr(c, "text_factory", bytes),
])
def test_append_refuses_a_connection_that_would_misread_or_misplace_the_log(path, setup):
    with closing(connect(path)) as connection:
        setup(connection)
        connection.execute("BEGIN IMMEDIATE")
        with pytest.raises(InvalidError):
            sqlite.append_in_transaction(connection, LOG, entry(1))
        connection.execute("COMMIT")
    with closing(connect(path)) as connection:
        assert counts(connection) == (0, 0)


def test_append_refuses_a_main_database_missing_a_table(tmp_path, path):
    other = str(tmp_path / "attached.db")
    sqlite.init(other, LOG)
    with closing(connect(path)) as connection:
        connection.execute("DROP TABLE cll_entries")
        connection.execute("ATTACH DATABASE ? AS other", (other,))
        connection.execute("BEGIN IMMEDIATE")
        with pytest.raises(CorruptError):
            sqlite.append_in_transaction(connection, LOG, entry(1))
        connection.execute("COMMIT")
        assert connection.execute("SELECT COUNT(*) FROM other.cll_entries").fetchone()[0] == 0


def test_append_ignores_the_callers_converters(path):
    converters = dict(sqlite.sqlite3.converters)
    try:
        for declared in ("INTEGER", "BLOB", "TEXT"):
            sqlite.sqlite3.register_converter(declared, lambda raw: "converted")
        with closing(connect(path, detect_types=sqlite.sqlite3.PARSE_DECLTYPES)) as connection:
            connection.execute("BEGIN IMMEDIATE")
            first = sqlite.append_in_transaction(connection, LOG, entry(1))
            again = sqlite.append_in_transaction(connection, LOG, entry(1))
            connection.execute("COMMIT")
    finally:
        sqlite.sqlite3.converters.clear()
        sqlite.sqlite3.converters.update(converters)
    assert (again.entry, again.outcome) == (first.entry, IDEMPOTENT)


@pytest.mark.parametrize("seq", [-1, 1.5])
def test_a_bad_last_seq_is_corrupt_without_a_full_verification(path, seq):
    with closing(connect(path)) as connection:
        connection.execute(
            "INSERT INTO cll_entries VALUES(?,?,?,?)", (LOG, seq, bytes(32), "2026-09-01T12:00:00.000Z")
        )
        connection.execute("BEGIN IMMEDIATE")
        with pytest.raises(CorruptError):
            sqlite.append_in_transaction(connection, LOG, entry(1))
        connection.execute("COMMIT")
        assert counts(connection) == (0, 1)
    with closing(sqlite.open_read_only(path, LOG)) as reader, pytest.raises(CorruptError):
        reader.entry_count()


def test_read_only_reads_committed_data_during_a_write(path):
    with closing(sqlite.open(path, LOG)) as store:
        store.append(entry(1))
    with closing(connect(path)) as writer:
        writer.execute("BEGIN IMMEDIATE")
        sqlite.append_in_transaction(writer, LOG, entry(2))
        with closing(sqlite.open_read_only(path, LOG)) as reader:
            assert reader.entry_count() == 1
            assert [e.seq for e in reader.scan_entries(0, 10)] == [1]
            assert reader.get_entry(entry(1).value).seq == 1
            assert reader.load_cll() == CllState()
            writer.execute("COMMIT")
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
with closing(sqlite.sqlite3.connect(sys.argv[1], isolation_level=None)) as connection:
    for line in sys.stdin:
        connection.execute("BEGIN IMMEDIATE")
        connection.execute("INSERT INTO caller_rows VALUES(?)", (int(line),))
        result = sqlite.append_in_transaction(connection, sys.argv[2], AppendInput(bytes([int(line)]) * 32, now))
        connection.execute("COMMIT")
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
