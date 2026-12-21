//! A SHA-384 log (docs/backend-contract.md, "Log hash"; MMR_SHA384, the
//! CNSA 2.0 profile's log) in every backend this crate has: it is created
//! with `init_with_hash`, read back with its hash from the store, holds
//! 48-byte entries, nodes and peaks and 96-digit witness tip roots, refuses
//! values of the other width and a commit that changes the hash, and never
//! shares tables or a journal format with a sha256 log.

#![allow(dead_code)]

use cll::log::{
    AppendInput, Backend, CheckpointState, CheckpointStateStore, EntryStore, ErrorCode, LogHash,
    State, StateAppend, Timestamp, WitnessMarks, WitnessState, WitnessTip,
};
use cll::mmr::LogNodes;

/// 2026-12-16T12:00:00.000Z
const BASE_MILLIS: i64 = 1_797_422_400_000;

fn at(n: u8) -> Timestamp {
    Timestamp::from_unix_millis(BASE_MILLIS + i64::from(n) * 1000)
}

fn entry(n: u8) -> Vec<u8> {
    vec![n + 1; 48]
}

fn witness(size: u64, root_width: usize) -> WitnessState {
    WitnessState {
        witness_id: "w".into(),
        checkpoint_size: size,
        checkpoint: vec![0xc0],
        attempts: 0,
        next_attempt_at: at(0),
        receipt: None,
        permanent: false,
        last_error: None,
        marks: WitnessMarks {
            tip: Some(WitnessTip {
                size,
                root: "ab".repeat(root_width),
            }),
            ..WitnessMarks::default()
        },
    }
}

fn code(result: cll::log::Result<impl std::fmt::Debug>) -> ErrorCode {
    result.unwrap_err().code()
}

fn unsupported(error: &cll::log::Error, hash: &str) {
    assert_eq!(error.code(), ErrorCode::Unsupported, "{error}");
    assert!(error.to_string().contains(hash), "{error}");
}

/// Appends `count` 48-byte entries and commits a checkpointed state over
/// them, checking every refusal of a value of the other width on the way.
/// Returns the state committed.
fn exercise(store: &dyn Backend, count: u8) -> State {
    let empty = store.load_cll().unwrap();
    assert_eq!(empty.hash, LogHash::Sha384);
    assert_eq!(
        code(store.append(&AppendInput {
            value: vec![1; 32],
            appended_at: at(0),
        })),
        ErrorCode::Invalid
    );
    assert_eq!(code(store.get_entry(&[1; 32])), ErrorCode::Invalid);
    let mut tree = LogNodes::new(LogHash::Sha384);
    for n in 0..count {
        store
            .append(&AppendInput {
                value: entry(n),
                appended_at: at(n),
            })
            .unwrap();
        tree.append(&entry(n)).unwrap();
    }
    assert_eq!(store.get_entry(&entry(0)).unwrap().seq, 1);

    let size = tree.size();
    let next = State {
        size,
        nodes: tree.nodes().to_vec(),
        indexed_seq: u64::from(count),
        first_pending_at: None,
        checkpoint: Some(CheckpointState {
            bytes: vec![0xc0],
            size,
            indexed_seq: u64::from(count),
            peaks: tree.peaks_at(size).unwrap(),
        }),
        witnesses: vec![witness(size, 48)],
        hash: LogHash::Sha384,
    };
    // The other hash, a node, a peak or a tip root of the other width.
    let refused = [
        State {
            hash: LogHash::Sha256,
            ..next.clone()
        },
        State {
            nodes: [&next.nodes[..1], &[vec![0; 32]], &next.nodes[2..]].concat(),
            ..next.clone()
        },
        State {
            checkpoint: next.checkpoint.clone().map(|c| CheckpointState {
                peaks: vec![vec![0; 32]; c.peaks.len()],
                ..c
            }),
            ..next.clone()
        },
        State {
            witnesses: vec![witness(size, 32)],
            ..next.clone()
        },
    ];
    for state in &refused {
        assert_eq!(code(store.commit_cll(0, None, state)), ErrorCode::Invalid);
    }
    assert_eq!(
        code(store.append_cll(
            0,
            None,
            &StateAppend {
                nodes: vec![vec![0; 32]; next.nodes.len()],
                indexed_seq: next.indexed_seq,
                ..StateAppend::default()
            },
        )),
        ErrorCode::Invalid
    );
    store.commit_cll(0, None, &next).unwrap();
    let loaded = store.load_cll().unwrap();
    assert_eq!(loaded.hash, LogHash::Sha384);
    assert_eq!(loaded.nodes, next.nodes);
    assert_eq!(loaded.checkpoint, next.checkpoint);
    assert_eq!(loaded.witnesses[0].marks.tip, next.witnesses[0].marks.tip);

    // A witness commit of a 64-digit tip root is refused; 96 digits pass.
    let mut row = loaded.witnesses[0].clone();
    row.attempts = 1;
    row.marks.tip = Some(WitnessTip {
        size,
        root: "cd".repeat(32),
    });
    assert_eq!(code(store.commit_witness(0, &row)), ErrorCode::Invalid);
    row.marks.tip = Some(WitnessTip {
        size,
        root: "cd".repeat(48),
    });
    store.commit_witness(0, &row).unwrap();
    store.load_cll().unwrap()
}

#[test]
fn memory() {
    let store = cll::log::memory::MemoryStore::with_hash(LogHash::Sha384);
    exercise(&store, 5);
    // The default store is a sha256 log and refuses 48-byte entries.
    let plain = cll::log::memory::MemoryStore::new();
    assert_eq!(plain.load_cll().unwrap().hash, LogHash::Sha256);
    assert_eq!(
        code(plain.append(&AppendInput {
            value: entry(0),
            appended_at: at(0),
        })),
        ErrorCode::Invalid
    );
}

#[cfg(unix)]
mod jsonl {
    use super::*;
    use cll::log::jsonl::JsonlStore;

    const HEADER: &str = "{\"version\":5,\"type\":\"cll.init\",\"hash\":\"sha384\"}\n";
    /// Base64 of 48 bytes of 0x01.
    const ONES: &str = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB";

    /// The journal Go writes for one entry and a checkpoint at size 1.
    fn go_journal() -> String {
        let entry = "{\"version\":5,\"type\":\"entry.append\",\"entry\":{\"seq\":\"1\",\"value\":\"VALUE\",\"appendedAt\":\"2026-12-16T12:00:00.000Z\"}}\n";
        let commit = "{\"version\":5,\"type\":\"cll.commit\",\"expected_size\":\"0\",\"state\":{\"size\":\"1\",\"indexedSeq\":\"1\",\"nodes\":[\"NODE\"],\"checkpoint\":\"Y3A=\",\"checkpointSize\":\"1\",\"checkpointIndexedSeq\":\"1\",\"checkpointPeaks\":[\"NODE\"],\"witnesses\":[]}}\n";
        format!(
            "{HEADER}{}{}",
            entry.replace("VALUE", ONES),
            commit.replace("NODE", ONES)
        )
    }

    #[test]
    fn a_sha384_journal_is_version_5_and_reads_back() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("log.jsonl");
        JsonlStore::init_with_hash(&path, LogHash::Sha384).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), HEADER);
        let store = JsonlStore::open(&path).unwrap();
        assert_eq!(store.hash().unwrap(), LogHash::Sha384);
        let state = exercise(&store, 5);
        store.close().unwrap();
        let journal = std::fs::read_to_string(&path).unwrap();
        assert!(journal
            .lines()
            .all(|line| line.starts_with("{\"version\":5,\"type\":\"")));
        assert_eq!(journal.matches("\"hash\"").count(), 1);

        // Reopened, with the hash read from the header or asked for.
        assert_eq!(JsonlStore::open(&path).unwrap().load_cll().unwrap(), state);
        let store = JsonlStore::open_with_hash(&path, LogHash::Sha384).unwrap();
        assert_eq!(store.load_cll().unwrap(), state);
        store.close().unwrap();
        // init keeps an existing journal's hash.
        JsonlStore::init(&path).unwrap();
        JsonlStore::init_with_hash(&path, LogHash::Sha384).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), journal);
        // Asking for the other hash is unsupported and writes nothing.
        unsupported(
            &JsonlStore::open_with_hash(&path, LogHash::Sha256).unwrap_err(),
            "sha384",
        );
        unsupported(
            &JsonlStore::init_with_hash(&path, LogHash::Sha256).unwrap_err(),
            "sha384",
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), journal);
    }

    #[test]
    fn a_go_journal_reads_and_the_same_events_write_it_byte_for_byte() {
        let dir = tempfile::tempdir().unwrap();
        let go = dir.path().join("go.jsonl");
        std::fs::write(&go, go_journal()).unwrap();
        let state = JsonlStore::open(&go).unwrap().load_cll().unwrap();
        assert_eq!(state.hash, LogHash::Sha384);
        assert_eq!(state.nodes, vec![vec![1; 48]]);

        let path = dir.path().join("rust.jsonl");
        JsonlStore::init_with_hash(&path, LogHash::Sha384).unwrap();
        let store = JsonlStore::open(&path).unwrap();
        store
            .append(&AppendInput {
                value: vec![1; 48],
                appended_at: at(0),
            })
            .unwrap();
        store.commit_cll(0, None, &state).unwrap();
        store.close().unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), go_journal());
    }

    #[test]
    fn a_sha256_journal_stays_version_4_and_refuses_sha384() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("log.jsonl");
        JsonlStore::init(&path).unwrap();
        let header = "{\"version\":4,\"type\":\"cll.init\"}\n";
        assert_eq!(std::fs::read_to_string(&path).unwrap(), header);
        unsupported(
            &JsonlStore::init_with_hash(&path, LogHash::Sha384).unwrap_err(),
            "sha256",
        );
        unsupported(
            &JsonlStore::open_with_hash(&path, LogHash::Sha384).unwrap_err(),
            "sha256",
        );
        assert_eq!(std::fs::read_to_string(&path).unwrap(), header);
        let store = JsonlStore::open_with_hash(&path, LogHash::Sha256).unwrap();
        assert_eq!(store.hash().unwrap(), LogHash::Sha256);
    }

    #[test]
    fn a_torn_tail_of_a_version_5_journal_is_repaired_only_by_init() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("log.jsonl");
        let journal = format!("{HEADER}{{\"version\":5,\"ty");
        std::fs::write(&path, &journal).unwrap();
        assert_eq!(code(JsonlStore::open(&path)), ErrorCode::Corrupt);
        assert_eq!(std::fs::read_to_string(&path).unwrap(), journal);
        JsonlStore::init(&path).unwrap();
        assert_eq!(std::fs::read_to_string(&path).unwrap(), HEADER);
    }

    #[test]
    fn mixed_versions_and_bad_headers_are_corrupt_or_unsupported() {
        let entry4 = "{\"version\":4,\"type\":\"entry.append\",\"entry\":{\"seq\":\"1\",\"value\":\"VALUE\",\"appendedAt\":\"2026-12-16T12:00:00.000Z\"}}\n".replace("VALUE", ONES);
        for (journal, expected) in [
            (
                "{\"version\":5,\"type\":\"cll.init\"}\n".to_owned(),
                ErrorCode::Corrupt,
            ),
            (
                "{\"version\":5,\"type\":\"cll.init\",\"hash\":384}\n".to_owned(),
                ErrorCode::Corrupt,
            ),
            (
                "{\"version\":6,\"type\":\"cll.init\",\"hash\":\"sha384\"}\n".to_owned(),
                ErrorCode::Corrupt,
            ),
            (
                "{\"version\":5,\"type\":\"cll.init\",\"hash\":\"sha256\"}\n".to_owned(),
                ErrorCode::Corrupt,
            ),
            (
                "{\"version\":4,\"type\":\"cll.init\",\"hash\":\"sha384\"}\n".to_owned(),
                ErrorCode::Corrupt,
            ),
            (
                "{\"version\":3,\"type\":\"cll.init\"}\n".to_owned(),
                ErrorCode::Corrupt,
            ),
            (
                "{\"version\":5,\"type\":\"cll.init\",\"hash\":\"sha512\"}\n".to_owned(),
                ErrorCode::Unsupported,
            ),
            // A version 4 event in a version 5 journal.
            (format!("{HEADER}{entry4}"), ErrorCode::Corrupt),
            // A second cll.init naming another hash.
            (
                format!("{HEADER}{{\"version\":5,\"type\":\"cll.init\",\"hash\":\"sha512\"}}\n"),
                ErrorCode::Corrupt,
            ),
            // A 32-byte entry in a sha384 journal.
            (
                format!(
                    "{HEADER}{}",
                    entry4
                        .replace("\"version\":4", "\"version\":5")
                        .replace(ONES, "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=")
                ),
                ErrorCode::Corrupt,
            ),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("log.jsonl");
            std::fs::write(&path, &journal).unwrap();
            assert_eq!(code(JsonlStore::open(&path)), expected, "{journal}");
            assert_eq!(code(JsonlStore::init(&path)), expected, "{journal}");
            assert_eq!(std::fs::read_to_string(&path).unwrap(), journal);
        }
    }
}

#[cfg(feature = "sqlite")]
mod sqlite {
    use super::*;
    use cll::log::sqlite::SqliteStore;
    use rusqlite::{types::ValueRef, Connection};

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
            let mut statement = conn
                .prepare(&format!("SELECT * FROM {table} ORDER BY 1, 2"))
                .unwrap();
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
    fn a_sha384_log_lives_in_its_own_tables() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite");
        SqliteStore::init(&path, "plain").unwrap();
        let plain = snapshot(&path);
        SqliteStore::init_with_hash(&path, "cnsa", LogHash::Sha384).unwrap();
        let store = SqliteStore::open(&path, "cnsa").unwrap();
        assert_eq!(store.hash(), LogHash::Sha384);
        let state = exercise(&store, 5);
        store.close().unwrap();
        let after = snapshot(&path);
        // The sha256 log's rows are untouched; the sha384 one is in cll384_*.
        for line in &plain {
            assert!(after.contains(line), "{line}");
        }
        assert!(after
            .iter()
            .filter(|line| line.contains("cnsa"))
            .all(|line| line.starts_with("cll384_")));
        assert!(after.iter().any(|line| line.starts_with("cll384_nodes: ")));

        assert_eq!(
            SqliteStore::open_unvalidated(&path, "cnsa")
                .unwrap()
                .load_cll()
                .unwrap(),
            state
        );
        let store = SqliteStore::open_with_hash(&path, "cnsa", LogHash::Sha384).unwrap();
        assert_eq!(store.load_cll().unwrap(), state);
        store.close().unwrap();
        SqliteStore::init_with_hash(&path, "cnsa", LogHash::Sha384).unwrap();
        // Init and open of the other hash refuse, naming the one found, and
        // change nothing.
        unsupported(&SqliteStore::init(&path, "cnsa").unwrap_err(), "sha384");
        unsupported(
            &SqliteStore::open_with_hash(&path, "cnsa", LogHash::Sha256).unwrap_err(),
            "sha384",
        );
        unsupported(
            &SqliteStore::init_with_hash(&path, "plain", LogHash::Sha384).unwrap_err(),
            "sha256",
        );
        assert_eq!(snapshot(&path), after);
        assert_eq!(
            SqliteStore::open(&path, "plain").unwrap().hash(),
            LogHash::Sha256
        );
    }

    #[test]
    fn an_id_in_both_hashes_opens_only_with_its_hash() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite");
        SqliteStore::init(&path, "both").unwrap();
        SqliteStore::init_with_hash(&path, "other", LogHash::Sha384).unwrap();
        // Written by a release that did not know cll384_*: the ID in both.
        Connection::open(&path)
            .unwrap()
            .execute(
                "INSERT INTO cll384_meta SELECT 'both', state FROM cll384_meta WHERE log_id='other'",
                [],
            )
            .unwrap();
        let before = snapshot(&path);
        let error = SqliteStore::open(&path, "both").unwrap_err();
        unsupported(&error, "sha384");
        assert!(
            error.to_string().contains("both a sha256 and a sha384"),
            "{error}"
        );
        unsupported(
            &SqliteStore::open_unvalidated(&path, "both").unwrap_err(),
            "sha384",
        );
        assert_eq!(
            SqliteStore::open_with_hash(&path, "both", LogHash::Sha256)
                .unwrap()
                .hash(),
            LogHash::Sha256
        );
        assert_eq!(
            SqliteStore::open_with_hash(&path, "both", LogHash::Sha384)
                .unwrap()
                .hash(),
            LogHash::Sha384
        );
        assert_eq!(snapshot(&path), before);
    }

    #[test]
    fn a_32_byte_row_in_a_sha384_log_is_corrupt() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite");
        SqliteStore::init_with_hash(&path, "cnsa", LogHash::Sha384).unwrap();
        Connection::open(&path)
            .unwrap()
            .execute(
                "INSERT INTO cll384_entries VALUES ('cnsa', 1, zeroblob(32), '2026-12-16T12:00:00.000Z')",
                [],
            )
            .unwrap();
        assert_eq!(code(SqliteStore::open(&path, "cnsa")), ErrorCode::Corrupt);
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
                let rows: Vec<::mysql::Row> = conn
                    .query(format!("SELECT * FROM `{table}` ORDER BY 1, 2"))
                    .unwrap();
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
    fn a_sha384_log_lives_in_its_own_tables() {
        let Some(url) = server() else { return };
        let db = Scratch::new(&url);
        MysqlStore::init(&db.url, "plain").unwrap();
        MysqlStore::init_with_hash(&db.url, "cnsa", LogHash::Sha384).unwrap();
        let store = MysqlStore::open(&db.url, "cnsa").unwrap();
        assert_eq!(store.hash(), LogHash::Sha384);
        let state = exercise(&store, 5);
        store.close().unwrap();
        let width: Vec<(String, String)> = db
            .conn()
            .query("SELECT table_name, column_type FROM information_schema.columns WHERE table_schema=DATABASE() AND column_name IN ('value','node') ORDER BY 1")
            .unwrap();
        assert_eq!(
            width,
            [
                ("cll384_entries".into(), "binary(48)".into()),
                ("cll384_nodes".into(), "binary(48)".into()),
                ("cll_entries".into(), "binary(32)".into()),
                ("cll_nodes".into(), "binary(32)".into()),
            ]
        );
        assert_eq!(
            MysqlStore::open_with_hash(&db.url, "cnsa", LogHash::Sha384)
                .unwrap()
                .load_cll()
                .unwrap(),
            state
        );
        let before = db.snapshot();
        unsupported(&MysqlStore::init(&db.url, "cnsa").unwrap_err(), "sha384");
        unsupported(
            &MysqlStore::open_with_hash(&db.url, "cnsa", LogHash::Sha256).unwrap_err(),
            "sha384",
        );
        unsupported(
            &MysqlStore::init_with_hash(&db.url, "plain", LogHash::Sha384).unwrap_err(),
            "sha256",
        );
        db.conn()
            .query_drop(
                "INSERT INTO cll384_meta SELECT 'plain', state FROM cll384_meta WHERE log_id='cnsa'",
            )
            .unwrap();
        unsupported(&MysqlStore::open(&db.url, "plain").unwrap_err(), "sha384");
        assert_eq!(
            MysqlStore::open_with_hash(&db.url, "plain", LogHash::Sha256)
                .unwrap()
                .hash(),
            LogHash::Sha256
        );
        db.conn()
            .query_drop("DELETE FROM cll384_meta WHERE log_id='plain'")
            .unwrap();
        assert_eq!(db.snapshot(), before);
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
    fn a_sha384_log_lives_in_its_own_tables() {
        let Some(url) = server() else { return };
        let db = Scratch::new(&url);
        PostgresStore::init(&db.url, "plain").unwrap();
        let plain = db.snapshot();
        PostgresStore::init_with_hash(&db.url, "cnsa", LogHash::Sha384).unwrap();
        let store = PostgresStore::open(&db.url, "cnsa").unwrap();
        assert_eq!(store.hash(), LogHash::Sha384);
        let state = exercise(&store, 5);
        store.close().unwrap();
        let after = db.snapshot();
        for line in &plain {
            assert!(after.contains(line), "{line}");
        }
        assert!(after
            .iter()
            .filter(|line| line.contains("cnsa"))
            .all(|line| line.starts_with("cll384_")));
        assert_eq!(
            PostgresStore::open_with_hash(&db.url, "cnsa", LogHash::Sha384)
                .unwrap()
                .load_cll()
                .unwrap(),
            state
        );
        unsupported(&PostgresStore::init(&db.url, "cnsa").unwrap_err(), "sha384");
        unsupported(
            &PostgresStore::open_with_hash(&db.url, "cnsa", LogHash::Sha256).unwrap_err(),
            "sha384",
        );
        unsupported(
            &PostgresStore::init_with_hash(&db.url, "plain", LogHash::Sha384).unwrap_err(),
            "sha256",
        );
        assert_eq!(db.snapshot(), after);
        db.client()
            .batch_execute(
                "INSERT INTO cll384_meta SELECT 'plain', state FROM cll384_meta WHERE log_id='cnsa'",
            )
            .unwrap();
        unsupported(
            &PostgresStore::open(&db.url, "plain").unwrap_err(),
            "sha384",
        );
        assert_eq!(
            PostgresStore::open_with_hash(&db.url, "plain", LogHash::Sha256)
                .unwrap()
                .hash(),
            LogHash::Sha256
        );
    }
}
