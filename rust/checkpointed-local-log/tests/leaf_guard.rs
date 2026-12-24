// SPDX-License-Identifier: Apache-2.0
//! A log in the mmr-profile-01 leaf format is marked so that a release that
//! knows only the older leaf refuses it (docs/backend-contract.md): its journal
//! moves to version 6, and its SQLite state names the format.

use cll::log::{AppendInput, CheckpointStore, EntryStore, Timestamp};
use cll::mmr::LeafFormat;
use cll::runner::{CheckpointRunner, RunnerConfig};
use std::sync::Arc;

const NEWER: LeafFormat = LeafFormat::Mmr01;
const OLDER: LeafFormat = LeafFormat::Cll02;

fn entry<B: EntryStore + CheckpointStore + 'static>(store: B, format: LeafFormat, seq: u8) {
    let now = Timestamp::from_unix_millis(1_798_000_000_000);
    let store = Arc::new(store);
    store
        .append(&AppendInput {
            value: vec![seq; 32],
            appended_at: now,
        })
        .unwrap();
    let mut config = RunnerConfig::new("log");
    config.cadence_entries = 1;
    config.leaf_format = Some(format);
    let key = ed25519_dalek::SigningKey::from_bytes(&[0; 32]);
    let runner = CheckpointRunner::new(config, store, key).unwrap();
    assert!(runner.run_once(now).unwrap());
}

#[cfg(unix)]
mod journal {
    use super::*;
    use cll::log::jsonl::JsonlStore;
    use cll::log::ErrorCode;
    use std::path::{Path, PathBuf};

    fn journal(dir: &Path, name: &str, formats: [LeafFormat; 2]) -> PathBuf {
        let path = dir.join(name);
        JsonlStore::init(&path).unwrap();
        for (format, seq) in formats.into_iter().zip(1..) {
            entry(JsonlStore::open(&path).unwrap(), format, seq);
        }
        path
    }

    fn versions(path: &Path) -> Vec<i64> {
        let text = std::fs::read_to_string(path).unwrap();
        text.lines()
            .map(|line| {
                let line: serde_json::Value = serde_json::from_str(line).unwrap();
                line["version"].as_i64().unwrap()
            })
            .collect()
    }

    #[test]
    fn a_newer_log_moves_to_version_6() {
        let dir = tempfile::tempdir().unwrap();
        let newer = journal(dir.path(), "newer", [NEWER, OLDER]);
        assert_eq!(versions(&newer), [4, 4, 6, 6, 6]);
        let older = journal(dir.path(), "older", [OLDER, NEWER]);
        assert_eq!(versions(&older), [4, 4, 4, 4, 4]);
    }

    #[test]
    fn an_unmarked_newer_journal_moves_at_its_next_commit() {
        let dir = tempfile::tempdir().unwrap();
        let path = journal(dir.path(), "log", [NEWER, NEWER]);
        let text = std::fs::read_to_string(&path).unwrap();
        let unmarked = text.replace("{\"version\":6,", "{\"version\":4,");
        std::fs::write(&path, unmarked).unwrap();
        entry(JsonlStore::open(&path).unwrap(), OLDER, 3);
        assert_eq!(versions(&path), [4, 4, 4, 4, 4, 4, 6]);
    }

    #[test]
    fn version_6_is_for_a_newer_log_only() {
        let dir = tempfile::tempdir().unwrap();
        for (name, format, index, version) in [
            ("a version 6 commit in an older log", OLDER, 2, 6),
            ("version 6 before the first commit", NEWER, 1, 6),
            ("version 6 in the header", NEWER, 0, 6),
            ("version 4 after version 6", NEWER, 3, 4),
        ] {
            let path = journal(dir.path(), name, [format, format]);
            let text = std::fs::read_to_string(&path).unwrap();
            let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
            let rest = lines[index]["{\"version\":4".len()..].to_owned();
            lines[index] = format!("{{\"version\":{version}{rest}");
            let changed = lines.join("\n") + "\n";
            std::fs::write(&path, &changed).unwrap();
            let refused = JsonlStore::open(&path).map(|_| ()).unwrap_err();
            assert_eq!(refused.code(), ErrorCode::Corrupt, "{name}");
            assert!(JsonlStore::init(&path).is_err(), "{name}");
            assert_eq!(std::fs::read_to_string(&path).unwrap(), changed, "{name}");
        }
    }
}

/// `append_cll`, the commit of a caller that holds only the change, marks the
/// log with its first leaf and keeps the mark, also after a reopen.
#[cfg(feature = "sqlite")]
#[test]
fn an_append_marks_the_log_and_keeps_the_mark() {
    use cll::log::{sqlite::SqliteStore, CheckpointStateStore, StateAppend};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("log.db");
    SqliteStore::init(&path, "log").unwrap();
    for (seq, size) in [(1u8, 0u64), (2, 1)] {
        let store = SqliteStore::open(&path, "log").unwrap();
        let value = [seq; 32];
        store
            .append(&AppendInput {
                value: value.to_vec(),
                appended_at: Timestamp::from_unix_millis(1_798_000_000_000),
            })
            .unwrap();
        let mut nodes = vec![NEWER.leaf(size, &value).unwrap().to_vec()];
        if seq == 2 {
            // The parent; its value is not checked here.
            nodes.push(vec![7; 32]);
        }
        let change = StateAppend {
            nodes,
            indexed_seq: u64::from(seq),
            ..StateAppend::default()
        };
        store.append_cll(size, None, &change).unwrap();
        drop(store);
        let db = rusqlite::Connection::open(&path).unwrap();
        let state: String = db
            .query_row("SELECT CAST(state AS TEXT) FROM cll_meta", [], |row| {
                row.get(0)
            })
            .unwrap();
        assert!(
            state.ends_with(",\"leaf\":\"mmr-profile-01\"}"),
            "commit {seq}: {state}"
        );
        let unmarked = state.replace(",\"leaf\":\"mmr-profile-01\"", "");
        db.execute("UPDATE cll_meta SET state=?", [unmarked.into_bytes()])
            .unwrap_err();
    }
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_refuses_a_state_that_drops_the_leaf_format() {
    use cll::log::sqlite::SqliteStore;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("log.db");
    for (id, format) in [("newer", NEWER), ("older", OLDER)] {
        SqliteStore::init(&path, id).unwrap();
        entry(SqliteStore::open(&path, id).unwrap(), format, 1);
        entry(SqliteStore::open(&path, id).unwrap(), OLDER, 2);
    }
    let db = rusqlite::Connection::open(&path).unwrap();
    let state = |id: &str| -> String {
        db.query_row(
            "SELECT CAST(state AS TEXT) FROM cll_meta WHERE log_id=?",
            [id],
            |row| row.get(0),
        )
        .unwrap()
    };
    let update = |id: &str, state: String| {
        db.execute(
            "UPDATE cll_meta SET state=? WHERE log_id=?",
            (state.into_bytes(), id),
        )
    };
    let leaf = ",\"leaf\":\"mmr-profile-01\"}";
    assert!(state("newer").ends_with(leaf));
    assert!(!state("older").contains("leaf"));
    update("older", state("older")).unwrap();
    let refused = update("newer", state("newer").replace(leaf, "}")).unwrap_err();
    assert!(refused.to_string().contains("mmr-profile-01 leaf format"));
}
