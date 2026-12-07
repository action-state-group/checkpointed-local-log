// SPDX-License-Identifier: Apache-2.0

//! The SQL backends' transaction capability and unvalidated open, beyond the
//! shared `transaction/*` vectors (docs/backend-contract.md).

#![cfg(any(feature = "sqlite", feature = "mysql"))]

use cll::log::{
    AppendInput, AppendOutcome, Backend, CheckpointState, CheckpointStateStore, EntryStore,
    ErrorCode, LogTransaction, Result, State, Timestamp, Transactional,
};
use std::fmt::Debug;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

fn input(byte: u8) -> AppendInput {
    AppendInput {
        value: vec![byte; 32],
        appended_at: Timestamp::parse("2026-09-01T12:00:00.000Z").unwrap(),
    }
}

/// A first checkpoint over one entry.
fn checkpointed() -> State {
    State {
        size: 1,
        nodes: vec![vec![0x30; 32]],
        indexed_seq: 1,
        checkpoint: Some(CheckpointState {
            bytes: b"checkpoint-1".to_vec(),
            size: 1,
            indexed_seq: 1,
            peaks: vec![vec![0x30; 32]],
        }),
        ..State::default()
    }
}

fn code<T: Debug>(result: Result<T>) -> ErrorCode {
    result.unwrap_err().code()
}

/// `first` holds a transaction; nothing else on that handle may run on this
/// thread, and `second` cannot write until it ends. `locked` tries, without
/// waiting, to take the write lock on another connection, and says whether it
/// is held: it is from the start, before any log operation.
fn excludes_other_writers<S>(first: &S, second: &S, locked: impl Fn() -> bool)
where
    S: Backend + Transactional + Sync,
{
    assert!(!locked());
    let transaction = first.transaction().unwrap();
    assert!(locked());
    assert_eq!(code(first.append(&input(9))), ErrorCode::Invalid);
    assert_eq!(code(first.load_cll()), ErrorCode::Invalid);
    assert_eq!(code(first.transaction().map(drop)), ErrorCode::Invalid);
    assert_eq!(code(first.close()), ErrorCode::Invalid);

    let (same_handle, other_handle) = (AtomicBool::new(false), AtomicBool::new(false));
    std::thread::scope(|scope| {
        let waiting = scope.spawn(|| {
            let found = first.load_cll();
            same_handle.store(true, Ordering::SeqCst);
            found
        });
        let writing = scope.spawn(|| {
            let appended = second.append(&input(8));
            other_handle.store(true, Ordering::SeqCst);
            appended
        });
        std::thread::sleep(Duration::from_millis(500));
        assert!(!same_handle.load(Ordering::SeqCst));
        assert!(!other_handle.load(Ordering::SeqCst));
        // Dropping rolls back and releases both.
        drop(transaction);
        waiting.join().unwrap().unwrap();
        assert_eq!(
            writing.join().unwrap().unwrap().outcome,
            AppendOutcome::Inserted
        );
    });
}

/// After the transaction ended, the handle is free although the value lives.
fn ends_once<S: Backend + Transactional>(store: &S) {
    let mut transaction = store.transaction().unwrap();
    transaction.rollback().unwrap();
    assert_eq!(code(transaction.rollback()), ErrorCode::Invalid);
    assert_eq!(code(transaction.commit()), ErrorCode::Invalid);
    assert_eq!(code(transaction.append(&input(1))), ErrorCode::Invalid);
    store.load_cll().unwrap();
    store.close().unwrap();
    assert_eq!(code(store.transaction().map(drop)), ErrorCode::Closed);
}

#[cfg(feature = "sqlite")]
mod sqlite {
    use super::*;
    use cll::log::sqlite::rusqlite::{self, Connection};
    use cll::log::sqlite::SqliteStore;
    use std::path::PathBuf;

    fn setup() -> (tempfile::TempDir, PathBuf, SqliteStore) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("log.sqlite");
        SqliteStore::init(&path, "log").unwrap();
        raw(&path)
            .execute_batch("CREATE TABLE app (id INTEGER PRIMARY KEY)")
            .unwrap();
        let store = SqliteStore::open(&path, "log").unwrap();
        (dir, path, store)
    }

    fn raw(path: &PathBuf) -> Connection {
        Connection::open(path).unwrap()
    }

    fn app_rows(path: &PathBuf) -> i64 {
        raw(path)
            .query_row("SELECT COUNT(*) FROM app", [], |row| row.get(0))
            .unwrap()
    }

    #[test]
    fn application_rows_commit_and_roll_back_with_the_log() {
        let (_dir, path, store) = setup();
        for commit in [false, true] {
            let mut transaction = store.transaction().unwrap();
            transaction
                .connection()
                .unwrap()
                .execute("INSERT INTO app(id) VALUES(1)", [])
                .unwrap();
            transaction.append(&input(1)).unwrap();
            transaction.commit_cll(0, None, &checkpointed()).unwrap();
            assert_eq!(app_rows(&path), 0);
            if commit {
                transaction.commit().unwrap();
            } else {
                transaction.rollback().unwrap();
            }
            assert_eq!(code(transaction.connection().map(drop)), ErrorCode::Invalid);
            drop(transaction);
            assert_eq!(app_rows(&path), i64::from(commit));
            assert_eq!(store.get_entry(&[1; 32]).is_ok(), commit);
            assert_eq!(store.load_cll().unwrap().size, u64::from(commit));
        }
    }

    #[test]
    fn a_failed_operation_discards_the_application_rows() {
        let (_dir, path, store) = setup();
        let mut transaction = store.transaction().unwrap();
        transaction
            .connection()
            .unwrap()
            .execute("INSERT INTO app(id) VALUES(1)", [])
            .unwrap();
        assert_eq!(
            code(transaction.commit_cll(7, None, &checkpointed())),
            ErrorCode::Contention
        );
        assert_eq!(code(transaction.append(&input(1))), ErrorCode::Invalid);
        assert_eq!(code(transaction.commit()), ErrorCode::Invalid);
        drop(transaction);
        assert_eq!(app_rows(&path), 0);
    }

    #[test]
    fn a_transaction_the_database_ended_is_contention() {
        let (_dir, path, store) = setup();
        raw(&path)
            .execute("INSERT INTO app(id) VALUES(1)", [])
            .unwrap();
        for commit in [false, true] {
            let mut transaction = store.transaction().unwrap();
            transaction.append(&input(1)).unwrap();
            // A conflict that rolls the whole transaction back.
            transaction
                .connection()
                .unwrap()
                .execute("INSERT OR ROLLBACK INTO app(id) VALUES(1)", [])
                .unwrap_err();
            if commit {
                assert_eq!(code(transaction.commit()), ErrorCode::Contention);
            } else {
                assert_eq!(code(transaction.append(&input(2))), ErrorCode::Contention);
                assert_eq!(code(transaction.commit()), ErrorCode::Invalid);
            }
            drop(transaction);
            assert_eq!(code(store.get_entry(&[1; 32])), ErrorCode::NotFound);
            assert_eq!(code(store.get_entry(&[2; 32])), ErrorCode::NotFound);
        }
    }

    #[test]
    fn the_application_may_use_its_own_savepoints() {
        let (_dir, _path, store) = setup();
        let mut transaction = store.transaction().unwrap();
        transaction
            .connection()
            .unwrap()
            .execute_batch("SAVEPOINT mine")
            .unwrap();
        transaction.append(&input(1)).unwrap();
        transaction
            .connection()
            .unwrap()
            .execute_batch("ROLLBACK TO mine")
            .unwrap();
        transaction.append(&input(2)).unwrap();
        transaction.commit().unwrap();
        assert_eq!(code(store.get_entry(&[1; 32])), ErrorCode::NotFound);
        store.get_entry(&[2; 32]).unwrap();
    }

    #[test]
    fn the_write_lock_is_held_from_the_start() {
        let (_dir, path, store) = setup();
        let second = SqliteStore::open(&path, "log").unwrap();
        let other = raw(&path);
        other.busy_timeout(Duration::ZERO).unwrap();
        excludes_other_writers(&store, &second, || {
            let taken = other.execute_batch("BEGIN IMMEDIATE; ROLLBACK");
            match taken {
                Ok(()) => false,
                Err(error) => {
                    assert_eq!(
                        error.sqlite_error_code(),
                        Some(rusqlite::ErrorCode::DatabaseBusy)
                    );
                    true
                }
            }
        });
        ends_once(&store);
    }

    #[test]
    fn an_unvalidated_open_reads_and_appends_past_a_bad_old_row() {
        let (_dir, path, store) = setup();
        store.append(&input(1)).unwrap();
        store.append(&input(2)).unwrap();
        store.append(&input(3)).unwrap();
        store.close().unwrap();
        raw(&path)
            .execute("DELETE FROM cll_entries WHERE seq=1", [])
            .unwrap();
        assert_eq!(
            code(SqliteStore::open(&path, "log").map(drop)),
            ErrorCode::Corrupt
        );

        let store = SqliteStore::open_unvalidated(&path, "log").unwrap();
        assert_eq!(store.get_entry(&[2; 32]).unwrap().seq, 2);
        assert_eq!(store.append(&input(4)).unwrap().entry.seq, 4);
        // A malformed row an operation reads is still rejected.
        for bad in ["'never'", "CAST(x'ff' AS TEXT)"] {
            raw(&path)
                .execute(
                    &format!("UPDATE cll_entries SET appended_at={bad} WHERE seq=2"),
                    [],
                )
                .unwrap();
            assert_eq!(code(store.get_entry(&[2; 32])), ErrorCode::Corrupt);
        }
        raw(&path)
            .execute("UPDATE cll_entries SET seq=-seq", [])
            .unwrap();
        assert_eq!(code(store.append(&input(5))), ErrorCode::Corrupt);

        // Opening and beginning check only that the metadata row exists.
        raw(&path)
            .execute_batch("DELETE FROM cll_entries; UPDATE cll_meta SET state=42")
            .unwrap();
        let store = SqliteStore::open_unvalidated(&path, "log").unwrap();
        let mut transaction = store.transaction().unwrap();
        transaction.append(&input(6)).unwrap();
        transaction.commit().unwrap();
        drop(transaction);
        assert_eq!(code(store.load_cll()), ErrorCode::Corrupt);

        assert_eq!(
            code(SqliteStore::open_unvalidated(&path, "absent").map(drop)),
            ErrorCode::Corrupt
        );
    }
}

#[cfg(feature = "mysql")]
mod mysql {
    use super::*;
    // Through the re-export, as an application would.
    use cll::log::mysql::mysql::prelude::Queryable;
    use cll::log::mysql::mysql::{self, Conn, Opts};
    use cll::log::mysql::MysqlStore;

    /// `CLL_MYSQL_URL`, or `None` to skip locally. In CI a missing URL fails.
    fn url() -> Option<String> {
        match std::env::var("CLL_MYSQL_URL") {
            Ok(url) if !url.is_empty() => Some(url),
            _ if std::env::var_os("CI").is_some() => panic!("CI requires CLL_MYSQL_URL"),
            _ => {
                eprintln!("skipping: CLL_MYSQL_URL is unset");
                None
            }
        }
    }

    struct Setup {
        url: String,
        log: String,
        table: String,
        store: MysqlStore,
    }

    impl Setup {
        fn new(name: &str) -> Option<Self> {
            let url = url()?;
            let unique = format!(
                "{name}_{}_{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_millis()
            );
            let (log, table) = (format!("rs-txn-{unique}"), format!("app_{unique}"));
            MysqlStore::init(&url, &log).unwrap();
            let store = MysqlStore::open(&url, &log).unwrap();
            let setup = Self {
                url,
                log,
                table,
                store,
            };
            setup
                .raw()
                .query_drop(format!(
                    "CREATE TABLE {} (id INT PRIMARY KEY, n INT NOT NULL) ENGINE=InnoDB",
                    setup.table
                ))
                .unwrap();
            Some(setup)
        }

        fn raw(&self) -> Conn {
            Conn::new(Opts::from_url(&self.url).unwrap()).unwrap()
        }

        fn app_rows(&self) -> u64 {
            self.raw()
                .query_first(format!("SELECT COUNT(*) FROM {}", self.table))
                .unwrap()
                .unwrap()
        }
    }

    impl Drop for Setup {
        fn drop(&mut self) {
            // Never panics: a failure here must not hide the test's own.
            let Ok(mut conn) = Opts::from_url(&self.url)
                .map_err(mysql::Error::from)
                .and_then(Conn::new)
            else {
                return;
            };
            let _ = conn.query_drop(format!("DROP TABLE {}", self.table));
            for table in ["cll_meta", "cll_entries", "cll_nodes", "cll_witnesses"] {
                let _ = conn.exec_drop(format!("DELETE FROM {table} WHERE log_id=?"), (&self.log,));
            }
        }
    }

    #[test]
    fn application_rows_commit_and_roll_back_with_the_log() {
        let Some(setup) = Setup::new("commit") else {
            return;
        };
        let store = &setup.store;
        for commit in [false, true] {
            let mut transaction = store.transaction().unwrap();
            transaction
                .connection()
                .unwrap()
                .query_drop(format!("INSERT INTO {} VALUES(1,0)", setup.table))
                .unwrap();
            transaction.append(&input(1)).unwrap();
            transaction.commit_cll(0, None, &checkpointed()).unwrap();
            assert_eq!(setup.app_rows(), 0);
            if commit {
                transaction.commit().unwrap();
            } else {
                transaction.rollback().unwrap();
            }
            assert_eq!(code(transaction.connection().map(drop)), ErrorCode::Invalid);
            drop(transaction);
            assert_eq!(setup.app_rows(), u64::from(commit));
            assert_eq!(store.get_entry(&[1; 32]).is_ok(), commit);
            assert_eq!(store.load_cll().unwrap().size, u64::from(commit));
        }
    }

    #[test]
    fn a_deadlock_victim_is_contention_and_writes_nothing() {
        let Some(setup) = Setup::new("deadlock") else {
            return;
        };
        let table = &setup.table;
        let rows: Vec<String> = (1..=500).map(|id| format!("({id},0)")).collect();
        setup
            .raw()
            .query_drop(format!("INSERT INTO {table} VALUES{}", rows.join(",")))
            .unwrap();
        for commit in [false, true] {
            let mut transaction = setup.store.transaction().unwrap();
            transaction.append(&input(1)).unwrap();
            let mine = transaction.connection().unwrap();
            mine.query_drop(format!("UPDATE {table} SET n=n+1 WHERE id=1"))
                .unwrap();
            // The other transaction changes far more rows, so InnoDB picks
            // this one as the victim whichever of the two closes the cycle.
            let mut other = setup.raw();
            other.query_drop("START TRANSACTION").unwrap();
            other
                .query_drop(format!("UPDATE {table} SET n=n+1 WHERE id>1"))
                .unwrap();
            std::thread::scope(|scope| {
                let blocked = scope.spawn(|| {
                    other
                        .query_drop(format!("UPDATE {table} SET n=n+1 WHERE id=1"))
                        .unwrap();
                    other.query_drop("ROLLBACK").unwrap();
                });
                std::thread::sleep(Duration::from_millis(300));
                mine.query_drop(format!("UPDATE {table} SET n=n+1 WHERE id=2"))
                    .unwrap_err();
                blocked.join().unwrap();
            });
            if commit {
                assert_eq!(code(transaction.commit()), ErrorCode::Contention);
            } else {
                assert_eq!(code(transaction.append(&input(2))), ErrorCode::Contention);
                assert_eq!(code(transaction.commit()), ErrorCode::Invalid);
            }
            drop(transaction);
            assert_eq!(code(setup.store.get_entry(&[1; 32])), ErrorCode::NotFound);
            assert_eq!(code(setup.store.get_entry(&[2; 32])), ErrorCode::NotFound);
        }
    }

    #[test]
    fn reads_committed_data_and_leaves_savepoints_alone() {
        let Some(setup) = Setup::new("savepoint") else {
            return;
        };
        let count = format!("SELECT COUNT(*) FROM {}", setup.table);
        let mut transaction = setup.store.transaction().unwrap();
        let mine = transaction.connection().unwrap();
        assert_eq!(mine.query_first::<u64, _>(&count).unwrap(), Some(0));
        setup
            .raw()
            .query_drop(format!("INSERT INTO {} VALUES(1,0)", setup.table))
            .unwrap();
        assert_eq!(mine.query_first::<u64, _>(&count).unwrap(), Some(1));
        mine.query_drop("SAVEPOINT mine").unwrap();
        transaction.append(&input(1)).unwrap();
        transaction
            .connection()
            .unwrap()
            .query_drop("ROLLBACK TO SAVEPOINT mine")
            .unwrap();
        transaction.append(&input(2)).unwrap();
        transaction.commit().unwrap();
        assert_eq!(code(setup.store.get_entry(&[1; 32])), ErrorCode::NotFound);
        setup.store.get_entry(&[2; 32]).unwrap();
    }

    #[test]
    fn the_write_lock_is_held_from_the_start() {
        let Some(setup) = Setup::new("lock") else {
            return;
        };
        let second = MysqlStore::open(&setup.url, &setup.log).unwrap();
        excludes_other_writers(&setup.store, &second, || {
            let taken = setup.raw().exec_first::<u8, _, _>(
                "SELECT 1 FROM cll_meta WHERE log_id=? FOR UPDATE NOWAIT",
                (&setup.log,),
            );
            match taken {
                Ok(_) => false,
                // ER_LOCK_NOWAIT
                Err(mysql::Error::MySqlError(error)) if error.code == 3572 => true,
                Err(error) => panic!("{error}"),
            }
        });
        ends_once(&setup.store);
    }

    #[test]
    fn an_unvalidated_open_reads_and_appends_past_a_bad_old_row() {
        let Some(setup) = Setup::new("open") else {
            return;
        };
        let (url, log) = (&setup.url, &setup.log);
        for byte in 1..=3 {
            setup.store.append(&input(byte)).unwrap();
        }
        setup
            .raw()
            .exec_drop("DELETE FROM cll_entries WHERE log_id=? AND seq=1", (log,))
            .unwrap();
        assert_eq!(
            code(MysqlStore::open(url, log).map(drop)),
            ErrorCode::Corrupt
        );

        let store = MysqlStore::open_unvalidated(url, log).unwrap();
        assert_eq!(store.get_entry(&[2; 32]).unwrap().seq, 2);
        assert_eq!(store.append(&input(4)).unwrap().entry.seq, 4);
        setup
            .raw()
            .exec_drop(
                "UPDATE cll_entries SET appended_at='never' WHERE log_id=? AND seq=2",
                (log,),
            )
            .unwrap();
        assert_eq!(code(store.get_entry(&[2; 32])), ErrorCode::Corrupt);
        assert_eq!(
            code(MysqlStore::open_unvalidated(url, &format!("{log}-absent")).map(drop)),
            ErrorCode::Corrupt
        );
    }
}
