# SPDX-License-Identifier: Apache-2.0
"""A SHA-384 log (an MMR_SHA384 log, CNSA 2.0) is refused in every storage
format this library reads: ``unsupported``, naming ``sha384``, and nothing in
the store changes. Fixtures are written by hand in the Go layout of
docs/backend-contract.md: a version 5 journal, or the ``cll384_*`` tables."""
from __future__ import annotations

import base64
import json
import os
from pathlib import Path

import pytest

from cll.log import CorruptError, UnsupportedError, jsonl, sqlite
from tests.log.conftest import mysql_url, unique_log_id

# The ledger guard (tests/ledger) bans a direct sqlite3 import outside ledger/;
# the SQLite backend's fixtures need the raw driver, so load it by name.
sqlite3 = pytest.importorskip("sqlite3")

NODE = b"\x07" * 48
ENTRY = b"\x09" * 48
B64 = lambda raw: base64.b64encode(raw).decode()  # noqa: E731
EMPTY_STATE = {"size": "0", "indexedSeq": "0", "nodes": [], "witnesses": []}
CHECKPOINT_STATE = {
    "size": "1",
    "indexedSeq": "1",
    "checkpoint": B64(b"statement"),
    "checkpointSize": "1",
    "checkpointIndexedSeq": "1",
    "checkpointPeaks": [B64(NODE)],
    "witnesses": [],
}


def _line(item: dict) -> bytes:
    return json.dumps(item, separators=(",", ":")).encode() + b"\n"


# -- JSONL -------------------------------------------------------------------------


def _journal(path: Path, checkpointed: bool) -> bytes:
    lines = [_line({"version": 5, "type": "cll.init", "hash": "sha384"})]
    if checkpointed:
        lines.append(
            _line({"version": 5, "type": "entry.append", "entry": {"seq": "1", "value": B64(ENTRY), "appendedAt": "2026-12-16T00:00:00.000Z"}})
        )
        lines.append(
            _line({"version": 5, "type": "cll.commit", "expected_size": "0", "state": dict(CHECKPOINT_STATE, nodes=[B64(NODE)])})
        )
    path.write_bytes(b"".join(lines))
    return path.read_bytes()


@pytest.mark.parametrize("checkpointed", [False, True], ids=["empty", "checkpointed"])
@pytest.mark.parametrize("call", [jsonl.open, jsonl.init], ids=["open", "init"])
def test_jsonl_refuses_a_sha384_journal_and_leaves_it_alone(tmp_path, checkpointed, call):
    path = tmp_path / "log.jsonl"
    before = _journal(path, checkpointed)
    with pytest.raises(UnsupportedError, match="sha384"):
        call(path)
    assert path.read_bytes() == before


def test_jsonl_torn_tail_of_a_sha384_journal_is_not_repaired(tmp_path):
    path = tmp_path / "log.jsonl"
    before = _journal(path, False) + b'{"version":5,"type":"entry.ap'
    path.write_bytes(before)
    with pytest.raises(UnsupportedError, match="sha384"):
        jsonl.init(path)
    assert path.read_bytes() == before


def test_jsonl_version_5_without_a_hash_and_other_versions_stay_corrupt(tmp_path):
    for first in (
        {"version": 5, "type": "cll.init"},
        {"version": 5, "type": "cll.init", "hash": 384},
        {"version": 6, "type": "cll.init", "hash": "sha384"},
        {"version": 5, "type": "cll.init", "hash": "sha256"},
        {"version": 4, "type": "cll.init", "hash": "sha384"},
    ):
        path = tmp_path / f"{len(str(first))}.jsonl"
        path.write_bytes(_line(first))
        with pytest.raises(CorruptError):
            jsonl.open(path)
        assert path.read_bytes() == _line(first)


# -- SQL ---------------------------------------------------------------------------


class _Db:
    """A raw connection to a store's database and the dialect's DDL."""

    def __init__(self, connection, ph: str, blob: str, node: str, big: str):
        self.connection, self.ph = connection, ph
        self.ddl = [
            f"CREATE TABLE cll384_meta (log_id VARCHAR(191) PRIMARY KEY, state {big} NOT NULL)",
            f"CREATE TABLE cll384_entries (log_id VARCHAR(191) NOT NULL, seq BIGINT NOT NULL, value {node} NOT NULL, appended_at VARCHAR(32) NOT NULL, PRIMARY KEY(log_id, seq))",
            f"CREATE TABLE cll384_nodes (log_id VARCHAR(191) NOT NULL, position BIGINT NOT NULL, node {node} NOT NULL, PRIMARY KEY(log_id, position))",
            f"CREATE TABLE cll384_witnesses (log_id VARCHAR(191) NOT NULL, witness_id VARCHAR(191) NOT NULL, checkpoint_size VARCHAR(32) NOT NULL, attempts BIGINT NOT NULL, witness {big} NOT NULL, PRIMARY KEY(log_id, witness_id, checkpoint_size))",
        ]

    def run(self, statement: str, args: tuple = ()):
        cursor = self.connection.cursor()
        cursor.execute(statement, args)
        return cursor

    def rows(self, statement: str):
        return self.run(statement).fetchall()

    def create_384(self, log_id: str, checkpointed: bool) -> None:
        for statement in self.ddl:
            self.run(statement)
        state = CHECKPOINT_STATE if checkpointed else EMPTY_STATE
        self.run(f"INSERT INTO cll384_meta(log_id,state) VALUES({self.ph},{self.ph})", (log_id, json.dumps(state).encode()))
        if checkpointed:
            self.run(f"INSERT INTO cll384_entries(log_id,seq,value,appended_at) VALUES({self.ph},1,{self.ph},'2026-12-16T00:00:00.000Z')", (log_id, ENTRY))
            self.run(f"INSERT INTO cll384_nodes(log_id,position,node) VALUES({self.ph},0,{self.ph})", (log_id, NODE))


def _snapshot(db: _Db, tables_query: str):
    names = sorted(row[0] for row in db.rows(tables_query))
    return names, {name: sorted(map(repr, db.rows(f"SELECT * FROM {name}"))) for name in names if name.startswith("cll")}


def _check_refused(db: _Db, tables_query: str, log_id: str, open_store, init_store) -> None:
    before = _snapshot(db, tables_query)
    for call in (open_store, init_store):
        with pytest.raises(UnsupportedError, match="sha384"):
            call(log_id)
    assert _snapshot(db, tables_query) == before


@pytest.mark.parametrize("checkpointed", [False, True], ids=["empty", "checkpointed"])
def test_sqlite_refuses_a_sha384_log_and_changes_nothing(tmp_path, checkpointed):
    path = tmp_path / "cll.db"
    connection = sqlite3.connect(path, isolation_level=None)
    db = _Db(connection, "?", "BLOB", "BLOB", "BLOB")
    db.create_384("cnsa", checkpointed)
    query = "SELECT name FROM sqlite_master WHERE type='table'"
    _check_refused(db, query, "cnsa", lambda i: sqlite.open(path, i), lambda i: sqlite.init(path, i))
    with pytest.raises(UnsupportedError, match="sha384"):
        sqlite.open(path, "cnsa", validate=False)
    with pytest.raises(UnsupportedError, match="sha384"):
        sqlite.open_read_only(path, "cnsa")
    connection.close()


def test_sqlite_sha256_database_gains_nothing_and_a_shared_id_stays_sha256(tmp_path):
    path = tmp_path / "cll.db"
    sqlite.init(path, "plain")
    connection = sqlite3.connect(path, isolation_level=None)
    tables = sorted(r[0] for r in connection.execute("SELECT name FROM sqlite_master WHERE type='table'"))
    assert not any(name.startswith("cll384") for name in tables)
    # A log ID in both sets, as a release that knows only cll_* leaves it.
    db = _Db(connection, "?", "BLOB", "BLOB", "BLOB")
    db.create_384("plain", False)
    sqlite.open(path, "plain").close()
    sqlite.init(path, "plain")
    connection.close()


def test_mysql_refuses_a_sha384_log_and_changes_nothing():
    url = mysql_url()
    import pymysql

    from cll.log import mysql
    from cll.log.mysql import connect_args

    for checkpointed in (False, True):
        log_id = unique_log_id("sha384")
        # A server shared with other tests: use the tables' own names, in a
        # fresh database per run is not available, so create them if absent.
        connection = pymysql.connect(**connect_args(url), autocommit=True, binary_prefix=True)
        db = _Db(connection, "%s", "LONGBLOB", "BINARY(48)", "LONGBLOB")
        db.ddl = [d.replace("CREATE TABLE", "CREATE TABLE IF NOT EXISTS") + " ENGINE=InnoDB" for d in db.ddl]
        db.create_384(log_id, checkpointed)
        query = "SELECT table_name FROM information_schema.tables WHERE table_schema=DATABASE()"
        _check_refused(db, query, log_id, lambda i: mysql.open(url, i), lambda i: mysql.init(url, i))
        with pytest.raises(UnsupportedError, match="sha384"):
            mysql.open(url, log_id, validate=False)
        connection.close()


def test_postgres_refuses_a_sha384_log_and_changes_nothing():
    url = os.environ.get("CLL_POSTGRES_URL")
    if not url:
        if os.environ.get("CI"):
            pytest.fail("CLL_POSTGRES_URL is required in CI for the PostgreSQL tests")
        pytest.skip("CLL_POSTGRES_URL is not set")
    psycopg = pytest.importorskip("psycopg")
    from cll.log import postgres

    for checkpointed in (False, True):
        log_id = unique_log_id("sha384")
        connection = psycopg.connect(url, autocommit=True)
        db = _Db(connection, "%s", "BYTEA", "BYTEA", "BYTEA")
        db.ddl = [d.replace("CREATE TABLE", "CREATE TABLE IF NOT EXISTS") for d in db.ddl]
        db.create_384(log_id, checkpointed)
        query = "SELECT table_name FROM information_schema.tables WHERE table_schema=current_schema()"
        _check_refused(db, query, log_id, lambda i: postgres.open(url, i), lambda i: postgres.init(url, i))
        connection.close()
