# SPDX-License-Identifier: Apache-2.0
"""The MySQL backend opens only a log whose tables are on InnoDB."""
from __future__ import annotations

from contextlib import closing
from datetime import datetime, timezone
from urllib.parse import urlsplit

import pytest

from cll.log import ContentionError, CorruptError, InvalidError, WitnessState
from tests.log.conftest import mysql_url, unique_log_id


class Database:
    """A new, empty database on the same server."""

    def __init__(self, url: str) -> None:
        import pymysql

        from cll.log import mysql

        name = unique_log_id("engine").replace("-", "_")
        self.url = urlsplit(url)._replace(path=f"/{name}").geturl()
        self.name = name
        self.server = pymysql.connect(**mysql.connect_args(url), autocommit=True)
        self.query(f"CREATE DATABASE `{name}`")
        self.server.select_db(name)

    def query(self, statement: str):
        with self.server.cursor() as cursor:
            cursor.execute(statement)
            return cursor.fetchall()

    def drop(self) -> None:
        self.query(f"DROP DATABASE `{self.name}`")
        self.server.close()


@pytest.fixture
def database():
    url = mysql_url()
    database = Database(url)
    yield database
    database.drop()


def refused(url: str, message: str) -> None:
    from cll.log import mysql

    for validate in (True, False):
        with pytest.raises(CorruptError, match=message):
            mysql.open(url, "default", validate=validate)


def test_innodb_tables_open_on_both_paths(database):
    from cll.log import mysql

    mysql.init(database.url, "default")
    for validate in (True, False):
        with closing(mysql.open(database.url, "default", validate=validate)) as store:
            assert store.entry_count() == 0


def test_a_myisam_table_is_refused_with_nothing_written(database):
    from cll.log import mysql

    mysql.init(database.url, "default")
    database.query("ALTER TABLE cll_nodes ENGINE=MyISAM")
    message = "table cll_nodes has engine MyISAM"
    refused(database.url, message)
    with pytest.raises(CorruptError, match=message):
        mysql.init(database.url, "another")
    assert database.query("SELECT COUNT(*) FROM cll_meta") == ((1,),)

    database.query("DROP TABLE cll_nodes")
    refused(database.url, "missing table cll_nodes")
    database.query("CREATE VIEW cll_nodes AS SELECT 1 AS position")
    refused(database.url, "table cll_nodes has engine none")


def test_only_a_myisam_table_creates_and_writes_nothing(database):
    from cll.log import mysql

    database.query(mysql.SCHEMA_STATEMENTS[0].replace("InnoDB", "MyISAM"))
    message = "table cll_meta has engine MyISAM"
    refused(database.url, message)
    with pytest.raises(CorruptError, match=message):
        mysql.init(database.url, "default")
    assert database.query("SHOW TABLES") == (("cll_meta",),)
    assert database.query("SELECT COUNT(*) FROM cll_meta") == ((0,),)


def test_another_engine_after_creation_writes_no_metadata(database, monkeypatch):
    from cll.log import mysql

    statements = list(mysql.SCHEMA_STATEMENTS)
    statements[2] = statements[2].replace("InnoDB", "MyISAM")
    monkeypatch.setattr(mysql, "SCHEMA_STATEMENTS", tuple(statements))
    with pytest.raises(CorruptError, match="table cll_nodes has engine MyISAM"):
        mysql.init(database.url, "default")
    assert database.query("SELECT COUNT(*) FROM cll_meta") == ((0,),)


@pytest.mark.parametrize("validate", [True, False])
def test_a_failed_metadata_query_is_a_driver_error(database, monkeypatch, validate):
    import pymysql

    from cll.log import mysql

    mysql.init(database.url, "default")
    execute = mysql._Cursor.execute

    def fail(self, query, params=()):
        if "information_schema" in query:
            # The server drops the session, so the real query fails.
            database.query(f"KILL {self._cursor.connection.thread_id()}")
        execute(self, query, params)

    monkeypatch.setattr(mysql._Cursor, "execute", fail)
    with pytest.raises(pymysql.OperationalError):
        mysql.open(database.url, "default", validate=validate)


@pytest.mark.parametrize("case_blind", [True, False])
def test_ids_are_compared_with_case(database, case_blind):
    from cll.log import mysql

    if case_blind:  # an earlier release's tables
        for statement in mysql.SCHEMA_STATEMENTS:
            database.query(statement.replace(" CHARACTER SET utf8mb4 COLLATE utf8mb4_bin", ""))
    mysql.init(database.url, "demo")
    if case_blind:
        for call in (mysql.init, mysql.open):
            with pytest.raises(InvalidError, match="only without case"):
                call(database.url, "DEMO")
        with pytest.raises(InvalidError, match="only without case"):
            mysql.open(database.url, "DEMO", validate=False)
    else:
        mysql.init(database.url, "DEMO")
    database.query(
        "INSERT INTO cll_witnesses(log_id,witness_id,checkpoint_size,attempts,witness) VALUES('demo','primary','1',0,'{}')"
    )
    now = datetime.now(timezone.utc)
    with closing(mysql.open(database.url, "demo", validate=False)) as store:
        assert store.get_witness("PRIMARY", 1) is None
        assert store.pending_witnesses_for("PRIMARY", now, 10) == []
        with pytest.raises(ContentionError):
            store.commit_witness(0, WitnessState("PRIMARY", 1, b"\x01", 1, now))
