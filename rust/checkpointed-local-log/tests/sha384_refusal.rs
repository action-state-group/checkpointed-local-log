//! A SHA-384 log (docs/backend-contract.md, "Log hash") is refused as
//! `unsupported`, naming the hash, in every storage format this crate reads,
//! empty and after a checkpoint, and nothing in the store changes.

#![allow(dead_code)]

use cll::log::ErrorCode;

fn refused(error: &cll::log::Error) {
    assert_eq!(error.code(), ErrorCode::Unsupported, "{error}");
    assert!(error.to_string().contains("sha384"), "{error}");
}

#[cfg(unix)]
mod jsonl {
    use super::*;
    use cll::log::jsonl::JsonlStore;

    fn value(byte: u8) -> String {
        use std::fmt::Write;
        (0..48).fold(String::new(), |mut s, _| {
            write!(s, "{byte:02x}").unwrap();
            s
        })
    }

    fn journals() -> Vec<(&'static str, String)> {
        let header = "{\"version\":5,\"type\":\"cll.init\",\"hash\":\"sha384\"}\n";
        let entry = "{\"version\":5,\"type\":\"entry.append\",\"entry\":{\"seq\":\"1\",\"value\":\"VALUE\",\"appendedAt\":\"2026-12-16T12:00:00.000Z\"}}\n";
        let commit = "{\"version\":5,\"type\":\"cll.commit\",\"expected_size\":\"0\",\"state\":{\"size\":\"1\",\"indexedSeq\":\"1\",\"nodes\":[\"NODE\"],\"checkpoint\":\"Y3A=\",\"checkpointSize\":\"1\",\"checkpointIndexedSeq\":\"1\",\"checkpointPeaks\":[\"NODE\"],\"witnesses\":[]}}\n";
        let _ = value(1);
        let b64 = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB";
        vec![
            ("empty", header.to_owned()),
            (
                "after a checkpoint",
                format!(
                    "{header}{}{}",
                    entry.replace("VALUE", b64),
                    commit.replace("NODE", b64)
                ),
            ),
        ]
    }

    #[test]
    fn a_version_5_journal_is_unsupported_and_never_written() {
        for (name, journal) in journals() {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("log.jsonl");
            std::fs::write(&path, &journal).unwrap();
            refused(&JsonlStore::open(&path).expect_err(name));
            refused(&JsonlStore::init(&path).unwrap_err());
            assert_eq!(std::fs::read_to_string(&path).unwrap(), journal, "{name}");
        }
    }

    #[test]
    fn a_torn_tail_is_not_repaired_in_a_version_5_journal() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("log.jsonl");
        let journal =
            "{\"version\":5,\"type\":\"cll.init\",\"hash\":\"sha384\"}\n{\"version\":5,\"ty";
        std::fs::write(&path, journal).unwrap();
        refused(&JsonlStore::init(&path).unwrap_err());
        assert_eq!(std::fs::read_to_string(&path).unwrap(), journal);
    }

    #[test]
    fn a_version_5_header_without_a_hash_and_other_versions_stay_corrupt() {
        for header in [
            "{\"version\":5,\"type\":\"cll.init\"}\n",
            "{\"version\":5,\"type\":\"cll.init\",\"hash\":384}\n",
            "{\"version\":6,\"type\":\"cll.init\",\"hash\":\"sha384\"}\n",
            "{\"version\":5,\"type\":\"cll.init\",\"hash\":\"sha256\"}\n",
            "{\"version\":4,\"type\":\"cll.init\",\"hash\":\"sha384\"}\n",
            "{\"version\":3,\"type\":\"cll.init\"}\n",
        ] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("log.jsonl");
            std::fs::write(&path, header).unwrap();
            assert_eq!(
                JsonlStore::open(&path).err().unwrap().code(),
                ErrorCode::Corrupt,
                "{header}"
            );
            assert_eq!(std::fs::read_to_string(&path).unwrap(), header);
        }
    }
}

#[cfg(feature = "sqlite")]
mod sqlite {
    use super::*;
    use cll::log::sqlite::SqliteStore;
    use rusqlite::{types::ValueRef, Connection};

    const FIXTURE: &str = "
        CREATE TABLE cll384_meta (log_id TEXT PRIMARY KEY, state BLOB NOT NULL);
        CREATE TABLE cll384_entries (log_id TEXT NOT NULL, seq INTEGER NOT NULL, value BLOB NOT NULL, appended_at TEXT NOT NULL, PRIMARY KEY(log_id, seq));
        CREATE TABLE cll384_nodes (log_id TEXT NOT NULL, position INTEGER NOT NULL, node BLOB NOT NULL, PRIMARY KEY(log_id, position));
        CREATE TABLE cll384_witnesses (log_id TEXT NOT NULL, witness_id TEXT NOT NULL, checkpoint_size TEXT NOT NULL, attempts INTEGER NOT NULL, witness BLOB NOT NULL, PRIMARY KEY(log_id, witness_id, checkpoint_size));
        INSERT INTO cll384_meta VALUES ('cnsa', x'7b7d');";
    const CHECKPOINT: &str = "
        INSERT INTO cll384_entries VALUES ('cnsa', 1, zeroblob(48), '2026-12-16T12:00:00.000Z');
        INSERT INTO cll384_nodes VALUES ('cnsa', 0, zeroblob(48));
        UPDATE cll384_meta SET state = x'7b2273697a65223a2231227d' WHERE log_id = 'cnsa';";

    /// Every table and row, in a stable order.
    fn snapshot(path: &std::path::Path) -> Vec<String> {
        let conn = Connection::open(path).unwrap();
        let tables: Vec<String> = conn
            .prepare("SELECT name FROM sqlite_master WHERE type='table' ORDER BY name")
            .unwrap()
            .query_map([], |row| row.get(0))
            .unwrap()
            .map(Result::unwrap)
            .collect();
        let mut out = tables.clone();
        for table in tables {
            let mut statement = conn.prepare(&format!("SELECT * FROM {table}")).unwrap();
            let columns = statement.column_count();
            let mut rows = statement.query([]).unwrap();
            while let Some(row) = rows.next().unwrap() {
                let cells: Vec<String> = (0..columns)
                    .map(|i| match row.get_ref(i).unwrap() {
                        ValueRef::Blob(b) => format!("{b:?}"),
                        other => format!("{other:?}"),
                    })
                    .collect();
                out.push(format!("{table}: {}", cells.join("|")));
            }
        }
        out
    }

    #[test]
    fn a_sha384_log_is_unsupported_and_nothing_changes() {
        for (name, extra) in [("empty", ""), ("after a checkpoint", CHECKPOINT)] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("db.sqlite");
            Connection::open(&path)
                .unwrap()
                .execute_batch(&format!("{FIXTURE}{extra}"))
                .unwrap();
            let before = snapshot(&path);
            refused(&SqliteStore::open(&path, "cnsa").expect_err(name));
            refused(&SqliteStore::open_unvalidated(&path, "cnsa").expect_err(name));
            refused(&SqliteStore::init(&path, "cnsa").unwrap_err());
            assert_eq!(snapshot(&path), before, "{name}");
        }
    }

    #[test]
    fn a_sha256_database_gains_nothing_and_an_id_in_both_is_the_sha256_log() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite");
        SqliteStore::init(&path, "plain").unwrap();
        let before = snapshot(&path);
        SqliteStore::open(&path, "plain").unwrap();
        SqliteStore::init(&path, "plain").unwrap();
        assert_eq!(snapshot(&path), before);
        assert!(!before.iter().any(|line| line.contains("cll384")));
        Connection::open(&path)
            .unwrap()
            .execute_batch(FIXTURE)
            .unwrap();
        Connection::open(&path)
            .unwrap()
            .execute(
                "INSERT INTO cll_meta SELECT 'cnsa', state FROM cll_meta WHERE log_id='plain'",
                [],
            )
            .unwrap();
        SqliteStore::open(&path, "plain").unwrap();
        SqliteStore::open(&path, "cnsa").unwrap();
    }
}

#[cfg(feature = "mysql")]
mod mysql {
    use super::*;
    use ::mysql::prelude::Queryable;
    use cll::log::mysql::MysqlStore;

    fn server() -> Option<String> {
        match std::env::var("CLL_MYSQL_URL") {
            Ok(url) if !url.is_empty() => Some(url),
            _ if std::env::var_os("CI").is_some() => panic!("CI requires CLL_MYSQL_URL"),
            _ => {
                eprintln!("skipping: CLL_MYSQL_URL is unset");
                None
            }
        }
    }

    struct Scratch {
        url: String,
        name: String,
        server: ::mysql::Pool,
    }

    impl Scratch {
        fn new(url: &str) -> Self {
            let server = ::mysql::Pool::new(url).unwrap();
            static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let name = format!(
                "rs_sha384_{}_{}",
                std::process::id(),
                NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            );
            let mut conn = server.get_conn().unwrap();
            conn.query_drop(format!("DROP DATABASE IF EXISTS `{name}`"))
                .unwrap();
            conn.query_drop(format!("CREATE DATABASE `{name}`"))
                .unwrap();
            let (base, _) = url.rsplit_once('/').unwrap();
            Self {
                url: format!("{base}/{name}"),
                name,
                server,
            }
        }

        fn conn(&self) -> ::mysql::PooledConn {
            ::mysql::Pool::new(self.url.as_str())
                .unwrap()
                .get_conn()
                .unwrap()
        }

        fn snapshot(&self) -> Vec<String> {
            let mut conn = self.conn();
            let tables: Vec<String> = conn
                .query("SELECT table_name FROM information_schema.tables WHERE table_schema=DATABASE() ORDER BY table_name")
                .unwrap();
            let mut out = tables.clone();
            for table in tables {
                let rows: Vec<::mysql::Row> =
                    conn.query(format!("SELECT * FROM `{table}`")).unwrap();
                out.extend(rows.iter().map(|row| format!("{table}: {row:?}")));
            }
            out
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            if let Ok(mut conn) = self.server.get_conn() {
                let _ = conn.query_drop(format!("DROP DATABASE `{}`", self.name));
            }
        }
    }

    #[test]
    fn a_sha384_log_is_unsupported_and_nothing_changes() {
        let Some(url) = server() else { return };
        for (name, checkpoint) in [("empty", false), ("after a checkpoint", true)] {
            let db = Scratch::new(&url);
            let mut conn = db.conn();
            for statement in [
                "CREATE TABLE cll384_meta (log_id VARCHAR(191) PRIMARY KEY, state LONGBLOB NOT NULL) ENGINE=InnoDB",
                "CREATE TABLE cll384_entries (log_id VARCHAR(191) NOT NULL, seq BIGINT UNSIGNED NOT NULL, value BINARY(48) NOT NULL, appended_at VARCHAR(32) NOT NULL, PRIMARY KEY(log_id, seq)) ENGINE=InnoDB",
                "CREATE TABLE cll384_nodes (log_id VARCHAR(191) NOT NULL, position BIGINT UNSIGNED NOT NULL, node BINARY(48) NOT NULL, PRIMARY KEY(log_id, position)) ENGINE=InnoDB",
                "CREATE TABLE cll384_witnesses (log_id VARCHAR(191) NOT NULL, witness_id VARCHAR(191) NOT NULL, checkpoint_size VARCHAR(32) NOT NULL, attempts INT UNSIGNED NOT NULL, witness LONGBLOB NOT NULL, PRIMARY KEY(log_id, witness_id, checkpoint_size)) ENGINE=InnoDB",
                "INSERT INTO cll384_meta VALUES ('cnsa', '{}')",
            ] {
                conn.query_drop(statement).unwrap();
            }
            if checkpoint {
                conn.query_drop("INSERT INTO cll384_entries VALUES ('cnsa', 1, REPEAT('a', 48), '2026-12-16T12:00:00.000Z')").unwrap();
                conn.query_drop("INSERT INTO cll384_nodes VALUES ('cnsa', 0, REPEAT('a', 48))")
                    .unwrap();
                conn.query_drop(
                    "UPDATE cll384_meta SET state='{\"size\":\"1\"}' WHERE log_id='cnsa'",
                )
                .unwrap();
            }
            let before = db.snapshot();
            refused(&MysqlStore::open(&db.url, "cnsa").expect_err(name));
            refused(&MysqlStore::open_unvalidated(&db.url, "cnsa").expect_err(name));
            refused(&MysqlStore::init(&db.url, "cnsa").unwrap_err());
            assert_eq!(db.snapshot(), before, "{name}");
        }
    }

    #[test]
    fn a_sha256_database_gains_nothing() {
        let Some(url) = server() else { return };
        let db = Scratch::new(&url);
        MysqlStore::init(&db.url, "plain").unwrap();
        let before = db.snapshot();
        MysqlStore::open(&db.url, "plain").unwrap();
        MysqlStore::init(&db.url, "plain").unwrap();
        assert_eq!(db.snapshot(), before);
        assert!(!before.iter().any(|line| line.contains("cll384")));
    }
}

#[cfg(feature = "postgres")]
mod postgres {
    use super::*;
    use ::postgres::{Client, NoTls};
    use cll::log::postgres::PostgresStore;

    fn server() -> Option<String> {
        match std::env::var("CLL_POSTGRES_URL") {
            Ok(url) if !url.is_empty() => Some(url),
            _ if std::env::var_os("CI").is_some() => panic!("CI requires CLL_POSTGRES_URL"),
            _ => {
                eprintln!("skipping: CLL_POSTGRES_URL is unset");
                None
            }
        }
    }

    struct Scratch {
        url: String,
        name: String,
        server: String,
    }

    impl Scratch {
        fn new(url: &str) -> Self {
            static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let name = format!(
                "rs_sha384_{}_{}",
                std::process::id(),
                NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            );
            let mut client = Client::connect(url, NoTls).unwrap();
            client
                .batch_execute(&format!("DROP DATABASE IF EXISTS {name}"))
                .unwrap();
            client
                .batch_execute(&format!("CREATE DATABASE {name}"))
                .unwrap();
            let (base, _) = url.rsplit_once('/').unwrap();
            Self {
                url: format!("{base}/{name}"),
                name,
                server: url.to_owned(),
            }
        }

        fn client(&self) -> Client {
            Client::connect(&self.url, NoTls).unwrap()
        }

        fn snapshot(&self) -> Vec<String> {
            let mut client = self.client();
            let tables: Vec<String> = client
                .query("SELECT table_name::text FROM information_schema.tables WHERE table_schema='public' ORDER BY 1", &[])
                .unwrap()
                .iter()
                .map(|row| row.get(0))
                .collect();
            let mut out = tables.clone();
            for table in tables {
                for row in client
                    .query(&format!("SELECT t::text FROM {table} t ORDER BY 1"), &[])
                    .unwrap()
                {
                    out.push(format!("{table}: {}", row.get::<_, String>(0)));
                }
            }
            out
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            if let Ok(mut client) = Client::connect(&self.server, NoTls) {
                let _ = client.batch_execute(&format!("DROP DATABASE {}", self.name));
            }
        }
    }

    #[test]
    fn a_sha384_log_is_unsupported_and_nothing_changes() {
        let Some(url) = server() else { return };
        for (name, checkpoint) in [("empty", false), ("after a checkpoint", true)] {
            let db = Scratch::new(&url);
            let mut client = db.client();
            client
                .batch_execute(
                    "CREATE TABLE cll384_meta (log_id VARCHAR(191) PRIMARY KEY, state BYTEA NOT NULL);
                     CREATE TABLE cll384_entries (log_id VARCHAR(191) NOT NULL, seq BIGINT NOT NULL, value BYTEA NOT NULL, appended_at VARCHAR(32) NOT NULL, PRIMARY KEY(log_id, seq));
                     CREATE TABLE cll384_nodes (log_id VARCHAR(191) NOT NULL, position BIGINT NOT NULL, node BYTEA NOT NULL, PRIMARY KEY(log_id, position));
                     CREATE TABLE cll384_witnesses (log_id VARCHAR(191) NOT NULL, witness_id VARCHAR(191) NOT NULL, checkpoint_size VARCHAR(32) NOT NULL, attempts BIGINT NOT NULL, witness BYTEA NOT NULL, PRIMARY KEY(log_id, witness_id, checkpoint_size));
                     INSERT INTO cll384_meta VALUES ('cnsa', '{}');",
                )
                .unwrap();
            if checkpoint {
                client
                    .batch_execute(
                        "INSERT INTO cll384_entries VALUES ('cnsa', 1, decode(repeat('aa', 48), 'hex'), '2026-12-16T12:00:00.000Z');
                         INSERT INTO cll384_nodes VALUES ('cnsa', 0, decode(repeat('aa', 48), 'hex'));
                         UPDATE cll384_meta SET state='{\"size\":\"1\"}' WHERE log_id='cnsa';",
                    )
                    .unwrap();
            }
            drop(client);
            let before = db.snapshot();
            refused(&PostgresStore::open(&db.url, "cnsa").expect_err(name));
            refused(&PostgresStore::open_unvalidated(&db.url, "cnsa").expect_err(name));
            refused(&PostgresStore::init(&db.url, "cnsa").unwrap_err());
            assert_eq!(db.snapshot(), before, "{name}");
        }
    }

    #[test]
    fn a_sha256_database_gains_nothing() {
        let Some(url) = server() else { return };
        let db = Scratch::new(&url);
        PostgresStore::init(&db.url, "plain").unwrap();
        let before = db.snapshot();
        PostgresStore::open(&db.url, "plain").unwrap();
        PostgresStore::init(&db.url, "plain").unwrap();
        assert_eq!(db.snapshot(), before);
        assert!(!before.iter().any(|line| line.contains("cll384")));
    }
}
