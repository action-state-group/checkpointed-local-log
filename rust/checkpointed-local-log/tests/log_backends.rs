//! Backend behavior the conformance vectors do not cover
//! (docs/backend-contract.md, "Checks outside the vectors"): concurrency,
//! cross-handle visibility, copies, reopen, corrupt durable data, JSONL
//! writer exclusion and torn tails, and SQL coexistence.

use cll::log::{
    AppendInput, AppendOutcome, Backend, CheckpointState, CheckpointStateStore, EntrySource,
    EntryStore, ErrorCode, State, StateAppend, Timestamp, WitnessState, WitnessStateStore,
};
use std::sync::Arc;

fn input(byte: u8, millis: i64) -> AppendInput {
    AppendInput {
        value: vec![byte; 32],
        appended_at: Timestamp::from_unix_millis(millis),
    }
}

fn wide_input(index: u32) -> AppendInput {
    let mut value = vec![0; 32];
    value[..4].copy_from_slice(&index.to_be_bytes());
    AppendInput {
        value,
        appended_at: Timestamp::from_unix_millis(1_788_264_000_000 + i64::from(index)),
    }
}

fn witness(id: &str, size: u64) -> WitnessState {
    WitnessState {
        witness_id: id.into(),
        checkpoint_size: size,
        checkpoint: b"checkpoint".to_vec(),
        attempts: 0,
        next_attempt_at: Timestamp::from_unix_millis(0),
        receipt: None,
        permanent: false,
        last_error: None,
    }
}

fn one_leaf_state() -> State {
    State {
        size: 1,
        nodes: vec![vec![7; 32]],
        indexed_seq: 1,
        witnesses: vec![witness("primary", 1)],
        ..State::default()
    }
}

/// Concurrent appends on one shared handle get distinct dense sequences.
fn concurrent_appends(store: Arc<dyn Backend + Send + Sync>) {
    let threads: Vec<_> = (0..4u32)
        .map(|thread| {
            let store = Arc::clone(&store);
            std::thread::spawn(move || {
                for index in 0..10 {
                    let result = store.append(&wide_input(thread * 100 + index)).unwrap();
                    assert_eq!(result.outcome, AppendOutcome::Inserted);
                }
            })
        })
        .collect();
    for thread in threads {
        thread.join().unwrap();
    }
    let entries = store.scan_entries(0, 1000).unwrap();
    assert_eq!(entries.len(), 40);
    for (index, entry) in entries.iter().enumerate() {
        assert_eq!(entry.seq, index as u64 + 1);
        assert_eq!(store.get_entry(&entry.value).unwrap(), *entry);
    }
}

/// Mutating a returned value never changes stored state.
fn results_are_copies(store: &dyn Backend) {
    let mut entry = store.append(&input(1, 0)).unwrap().entry;
    entry.value[0] = 0xff;
    assert_eq!(store.get_entry(&[1; 32]).unwrap().value, vec![1; 32]);
    store.commit_cll(0, None, &one_leaf_state()).unwrap();
    let mut state = store.load_cll().unwrap();
    state.nodes[0][0] = 0;
    state.witnesses[0].checkpoint.clear();
    assert_eq!(store.load_cll().unwrap(), one_leaf_state());
}

/// Two handles on one persistent log see each other's writes.
#[cfg(any(feature = "sqlite", feature = "mysql"))]
fn cross_handle(first: &dyn Backend, second: &dyn Backend) {
    first.append(&input(1, 0)).unwrap();
    assert_eq!(second.get_entry(&[1; 32]).unwrap().seq, 1);
    let again = second.append(&input(1, 99)).unwrap();
    assert_eq!(again.outcome, AppendOutcome::Idempotent);
    assert_eq!(second.append(&input(2, 0)).unwrap().entry.seq, 2);
    assert_eq!(first.scan_entries(0, 10).unwrap().len(), 2);
    first.commit_cll(0, None, &one_leaf_state()).unwrap();
    // The second handle's view is stale only until it reads again.
    assert_eq!(
        second
            .commit_cll(0, None, &one_leaf_state())
            .unwrap_err()
            .code(),
        ErrorCode::Contention
    );
    let mut next = witness("primary", 1);
    next.attempts = 1;
    second.commit_witness(0, &next).unwrap();
    assert_eq!(
        first.commit_witness(0, &next).unwrap_err().code(),
        ErrorCode::Contention
    );
    assert_eq!(first.get_witness("primary", 1).unwrap(), Some(next));
}

/// A commit rewriting an identical witness row succeeds.
fn identical_witness_commit(store: &dyn Backend) {
    store.commit_cll(0, None, &one_leaf_state()).unwrap();
    let row = witness("primary", 1);
    store.commit_witness(0, &row).unwrap();
    assert_eq!(store.get_witness("primary", 1).unwrap(), Some(row));
}

fn node(byte: u8) -> Vec<u8> {
    vec![byte; 32]
}

fn checkpoint(size: u64, indexed_seq: u64) -> CheckpointState {
    CheckpointState {
        bytes: vec![size as u8; 8],
        size,
        indexed_seq,
        peaks: vec![node(9)],
    }
}

/// `append_cll` is `commit_cll` for a caller holding only the change: the
/// same compare-and-set and transition rules, and failed calls change nothing.
fn append_cll_checks(store: &dyn Backend) {
    let first = StateAppend {
        nodes: vec![node(1)],
        indexed_seq: 1,
        ..StateAppend::default()
    };
    store.append_cll(0, None, &first).unwrap();
    let mut second = StateAppend {
        nodes: vec![node(2), node(3)],
        indexed_seq: 2,
        checkpoint: Some(checkpoint(3, 2)),
        witnesses: vec![witness("primary", 3)],
        ..StateAppend::default()
    };
    store.append_cll(1, None, &second).unwrap();
    let expected = State {
        size: 3,
        nodes: vec![node(1), node(2), node(3)],
        indexed_seq: 2,
        checkpoint: Some(checkpoint(3, 2)),
        witnesses: vec![witness("primary", 3)],
        ..State::default()
    };
    assert_eq!(store.load_cll().unwrap(), expected);

    let cp = checkpoint(3, 2).bytes;
    let grown = |nodes: Vec<Vec<u8>>, indexed_seq: u64| StateAppend {
        nodes,
        indexed_seq,
        checkpoint: Some(checkpoint(3, 2)),
        ..StateAppend::default()
    };
    // Compare-and-set: a stale size or checkpoint is contention.
    let one = grown(vec![node(4)], 3);
    for (size, bytes) in [
        (1, Some(cp.as_slice())),
        (3, None),
        (3, Some(&b"other"[..])),
    ] {
        assert_eq!(
            store.append_cll(size, bytes, &one).unwrap_err().code(),
            ErrorCode::Contention
        );
    }
    // Invalid changes: a node of the wrong width, a size that is not an MMR
    // of indexedSeq leaves, indexedSeq moving backward.
    for (bad, code) in [
        (grown(vec![vec![4; 31]], 3), ErrorCode::Invalid),
        (grown(vec![node(4), node(5)], 3), ErrorCode::Invalid),
        (grown(vec![], 1), ErrorCode::Invalid),
    ] {
        assert_eq!(
            store.append_cll(3, Some(&cp), &bad).unwrap_err().code(),
            code
        );
    }
    // Checkpoint rules: it cannot be removed, move back or change in place.
    let mut removed = grown(vec![node(4)], 3);
    removed.checkpoint = None;
    let mut backward = grown(vec![node(4)], 3);
    backward.checkpoint = Some(checkpoint(1, 1));
    let mut changed = grown(vec![node(4)], 3);
    changed.checkpoint = Some(CheckpointState {
        bytes: b"other".to_vec(),
        ..checkpoint(3, 2)
    });
    for bad in [removed, backward, changed] {
        assert_eq!(
            store.append_cll(3, Some(&cp), &bad).unwrap_err().code(),
            ErrorCode::Contention
        );
    }
    // A witness key that exists with different checkpoint bytes is contention.
    let mut conflicting = grown(vec![node(4)], 3);
    let mut row = witness("primary", 3);
    row.checkpoint = b"different".to_vec();
    conflicting.witnesses = vec![row];
    assert_eq!(
        store
            .append_cll(3, Some(&cp), &conflicting)
            .unwrap_err()
            .code(),
        ErrorCode::Contention
    );
    // Two rows for one key in a single change are invalid, whether or not
    // the key is stored.
    for key_size in [3, 4] {
        let mut duplicated = grown(vec![node(4)], 3);
        duplicated.witnesses = vec![witness("dup", key_size), witness("dup", key_size)];
        assert_eq!(
            store
                .append_cll(3, Some(&cp), &duplicated)
                .unwrap_err()
                .code(),
            ErrorCode::Invalid
        );
    }
    let mut duplicated = grown(vec![node(4)], 3);
    duplicated.witnesses = vec![witness("primary", 3), witness("primary", 3)];
    assert_eq!(
        store
            .append_cll(3, Some(&cp), &duplicated)
            .unwrap_err()
            .code(),
        ErrorCode::Invalid
    );
    assert_eq!(store.load_cll().unwrap(), expected);

    // The same key with identical checkpoint bytes keeps the stored row; a
    // new key is added with the new node.
    let mut attempted = witness("primary", 3);
    attempted.attempts = 5;
    second = grown(vec![node(4)], 3);
    second.witnesses = vec![attempted, witness("secondary", 3)];
    store.append_cll(3, Some(&cp), &second).unwrap();
    let loaded = store.load_cll().unwrap();
    assert_eq!(loaded.size, 4);
    assert_eq!(loaded.nodes.len(), 4);
    assert_eq!(loaded.indexed_seq, 3);
    assert_eq!(loaded.witnesses.len(), 2);
    assert_eq!(
        store.get_witness("primary", 3).unwrap(),
        Some(witness("primary", 3))
    );
    assert_eq!(
        store.get_witness("secondary", 3).unwrap(),
        Some(witness("secondary", 3))
    );
    // commit_cll still accepts the grown state it produced.
    store.commit_cll(4, Some(&cp), &loaded).unwrap();
}

#[test]
fn memory_backend() {
    use cll::log::memory::MemoryStore;
    concurrent_appends(Arc::new(MemoryStore::new()));
    results_are_copies(&MemoryStore::new());
    identical_witness_commit(&MemoryStore::new());
    append_cll_checks(&MemoryStore::new());
}

#[cfg(unix)]
mod jsonl {
    use super::*;
    use cll::log::jsonl::JsonlStore;
    use std::io::Write;
    use std::path::{Path, PathBuf};

    fn fresh(dir: &Path, name: &str) -> PathBuf {
        let path = dir.join(name);
        JsonlStore::init(&path).unwrap();
        path
    }

    fn open_code(path: &Path) -> ErrorCode {
        JsonlStore::open(path).unwrap_err().code()
    }

    #[test]
    fn shared_checks() {
        let dir = tempfile::tempdir().unwrap();
        concurrent_appends(Arc::new(JsonlStore::open(fresh(dir.path(), "a")).unwrap()));
        results_are_copies(&JsonlStore::open(fresh(dir.path(), "b")).unwrap());
        identical_witness_commit(&JsonlStore::open(fresh(dir.path(), "c")).unwrap());
        append_cll_checks(&JsonlStore::open(fresh(dir.path(), "e")).unwrap());
    }

    #[test]
    fn init_writes_the_header_and_open_never_creates() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("log.jsonl");
        assert_eq!(open_code(&path), ErrorCode::Storage);
        assert!(!path.exists());
        JsonlStore::init(&path).unwrap();
        JsonlStore::init(&path).unwrap();
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "{\"version\":4,\"type\":\"cll.init\"}\n"
        );
        std::fs::write(&path, "").unwrap();
        assert_eq!(open_code(&path), ErrorCode::Corrupt);
        assert_eq!(JsonlStore::open("").unwrap_err().code(), ErrorCode::Invalid);
    }

    #[test]
    fn writes_the_portable_events() {
        let dir = tempfile::tempdir().unwrap();
        let path = fresh(dir.path(), "log.jsonl");
        let store = JsonlStore::open(&path).unwrap();
        store.append(&input(0, 1_788_264_000_000)).unwrap();
        store.append(&input(0, 0)).unwrap(); // idempotent: no event
        store.commit_cll(0, None, &one_leaf_state()).unwrap();
        let mut next = witness("primary", 1);
        next.attempts = 1;
        store.commit_witness(0, &next).unwrap();
        store.close().unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(
            lines,
            [
                r#"{"version":4,"type":"cll.init"}"#,
                r#"{"version":4,"type":"entry.append","entry":{"seq":"1","value":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","appendedAt":"2026-09-01T12:00:00.000Z"}}"#,
                r#"{"version":4,"type":"cll.commit","expected_size":"0","state":{"size":"1","indexedSeq":"1","nodes":["BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc="],"witnesses":[{"witnessId":"primary","checkpointSize":"1","checkpoint":"Y2hlY2twb2ludA==","attempts":0,"nextAttemptAt":"1970-01-01T00:00:00.000Z","permanent":false}]}}"#,
                r#"{"version":4,"type":"witness.commit","expected_attempts":0,"witness":{"witnessId":"primary","checkpointSize":"1","checkpoint":"Y2hlY2twb2ludA==","attempts":1,"nextAttemptAt":"1970-01-01T00:00:00.000Z","permanent":false}}"#,
            ]
        );
        // A second commit carries only the rows it adds.
        let store = JsonlStore::open(&path).unwrap();
        let mut grown = store.load_cll().unwrap();
        grown.witnesses = vec![witness("secondary", 1)];
        store.commit_cll(1, None, &grown).unwrap();
        store.close().unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.lines().last().unwrap().ends_with(
            r#""state":{"size":"1","indexedSeq":"1","nodes":[],"witnesses":[{"witnessId":"secondary","checkpointSize":"1","checkpoint":"Y2hlY2twb2ludA==","attempts":0,"nextAttemptAt":"1970-01-01T00:00:00.000Z","permanent":false}]}}"#
        ));
        let reopened = JsonlStore::open(&path).unwrap();
        assert_eq!(reopened.load_cll().unwrap().witnesses.len(), 2);
    }

    #[test]
    fn a_second_writer_is_contention_until_the_first_closes() {
        let dir = tempfile::tempdir().unwrap();
        let path = fresh(dir.path(), "log.jsonl");
        let first = JsonlStore::open(&path).unwrap();
        assert_eq!(open_code(&path), ErrorCode::Contention);
        assert_eq!(
            JsonlStore::init(&path).unwrap_err().code(),
            ErrorCode::Contention
        );
        first.close().unwrap();
        let second = JsonlStore::open(&path).unwrap();
        drop(second); // dropping also releases the lock
        JsonlStore::open(&path).unwrap();
    }

    #[test]
    fn open_rejects_a_torn_tail_and_init_repairs_it() {
        let dir = tempfile::tempdir().unwrap();
        let path = fresh(dir.path(), "log.jsonl");
        let store = JsonlStore::open(&path).unwrap();
        store.append(&input(1, 0)).unwrap();
        store.close().unwrap();
        let durable = std::fs::read(&path).unwrap();
        let mut file = std::fs::OpenOptions::new()
            .append(true)
            .open(&path)
            .unwrap();
        file.write_all(br#"{"version":4,"type":"entry.app"#)
            .unwrap();
        drop(file);
        let torn = std::fs::read(&path).unwrap();
        assert_eq!(open_code(&path), ErrorCode::Corrupt);
        assert_eq!(std::fs::read(&path).unwrap(), torn, "open never writes");
        JsonlStore::init(&path).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), durable);
        let store = JsonlStore::open(&path).unwrap();
        assert_eq!(store.scan_entries(0, 10).unwrap().len(), 1);
    }

    #[test]
    fn malformed_complete_lines_are_corrupt_and_never_removed() {
        let dir = tempfile::tempdir().unwrap();
        let init = r#"{"version":4,"type":"cll.init"}"#;
        let entry = |seq: &str| {
            format!(
                r#"{{"version":4,"type":"entry.append","entry":{{"seq":"{seq}","value":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","appendedAt":"2026-09-01T12:00:00.000Z"}}}}"#
            )
        };
        // A one-node commit, with `state_extra` spliced into its state and
        // `event_extra` into the event.
        let commit_with = |state_extra: &str, event_extra: &str| {
            format!(
                r#"{{"version":4,"type":"cll.commit","expected_size":"0"{event_extra},"state":{{"size":"1","indexedSeq":"1","nodes":["BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc="]{state_extra},"witnesses":[]}}}}"#
            )
        };
        let cases = [
            ("not json", vec![init.to_string(), "{".into()]),
            ("v3", vec![r#"{"v":3,"type":"entry"}"#.into()]),
            ("v3 version", vec![r#"{"version":3,"type":"cll.init"}"#.into()]),
            ("v5", vec![r#"{"version":5,"type":"cll.init"}"#.into()]),
            ("no init", vec![entry("1")]),
            ("unknown type", vec![init.into(), r#"{"version":4,"type":"cll.other"}"#.into()]),
            ("gap", vec![init.into(), entry("2")]),
            ("duplicate", vec![init.into(), entry("1"), entry("1")]),
            ("late init", vec![init.into(), entry("1"), init.into()]),
            ("missing entry", vec![init.into(), r#"{"version":4,"type":"entry.append"}"#.into()]),
            (
                "bad commit",
                vec![
                    init.into(),
                    r#"{"version":4,"type":"cll.commit","expected_size":"0","state":{"size":"2","indexedSeq":"1","nodes":[],"witnesses":[]}}"#.into(),
                ],
            ),
            // The contract encodes an optional value as an absent field,
            // never null.
            ("null checkpoint", vec![init.into(), commit_with(r#","checkpoint":null"#, "")]),
            ("null pending time", vec![init.into(), commit_with(r#","firstPendingAt":null"#, "")]),
            ("null expected checkpoint", vec![init.into(), commit_with("", r#","expected_checkpoint":null"#)]),
            (
                "null receipt",
                vec![
                    init.into(),
                    r#"{"version":4,"type":"cll.commit","expected_size":"0","state":{"size":"1","indexedSeq":"1","nodes":["BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc="],"witnesses":[{"witnessId":"w","checkpointSize":"1","checkpoint":"AQ==","attempts":0,"nextAttemptAt":"2026-09-01T12:00:00.000Z","receipt":null,"permanent":false}]}}"#.into(),
                ],
            ),
            (
                "witness without row",
                vec![
                    init.into(),
                    r#"{"version":4,"type":"witness.commit","expected_attempts":0,"witness":{"witnessId":"w","checkpointSize":"1","checkpoint":"AQ==","attempts":1,"nextAttemptAt":"2026-09-01T12:00:00.000Z","permanent":false}}"#.into(),
                ],
            ),
        ];
        for (name, lines) in cases {
            let path = dir.path().join(format!("{name}.jsonl"));
            let text = lines.join("\n") + "\n";
            std::fs::write(&path, &text).unwrap();
            assert_eq!(open_code(&path), ErrorCode::Corrupt, "{name}");
            assert_eq!(
                JsonlStore::init(&path).unwrap_err().code(),
                ErrorCode::Corrupt,
                "{name}"
            );
            assert_eq!(std::fs::read_to_string(&path).unwrap(), text, "{name}");
        }
        // The same commit without the null opens.
        let path = dir.path().join("valid commit.jsonl");
        std::fs::write(&path, format!("{init}\n{}\n", commit_with("", ""))).unwrap();
        assert_eq!(JsonlStore::open(&path).unwrap().load_cll().unwrap().size, 1);
        // Unknown additive fields are accepted.
        let path = dir.path().join("additive.jsonl");
        std::fs::write(
            &path,
            format!("{}\n", r#"{"version":4,"type":"cll.init","note":"x"}"#),
        )
        .unwrap();
        JsonlStore::open(&path).unwrap();
    }

    #[test]
    fn an_oversized_event_is_invalid_and_changes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let path = fresh(dir.path(), "log.jsonl");
        let store = JsonlStore::open(&path).unwrap();
        let leaves = 1u64 << 16;
        let size = 2 * leaves - 1;
        let next = State {
            size,
            nodes: (0..size).map(|_| vec![9; 32]).collect(),
            indexed_seq: leaves,
            ..State::default()
        };
        let before = std::fs::read(&path).unwrap();
        assert_eq!(
            store.commit_cll(0, None, &next).unwrap_err().code(),
            ErrorCode::Invalid
        );
        assert_eq!(store.load_cll().unwrap(), State::default());
        assert_eq!(std::fs::read(&path).unwrap(), before);
    }
}

#[cfg(feature = "sqlite")]
mod sqlite {
    use super::*;
    use cll::log::sqlite::SqliteStore;
    use rusqlite::Connection;

    #[test]
    fn shared_checks() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite");
        for log in ["a", "b", "c", "d", "e"] {
            SqliteStore::init(&path, log).unwrap();
        }
        concurrent_appends(Arc::new(SqliteStore::open(&path, "a").unwrap()));
        results_are_copies(&SqliteStore::open(&path, "b").unwrap());
        cross_handle(
            &SqliteStore::open(&path, "c").unwrap(),
            &SqliteStore::open(&path, "c").unwrap(),
        );
        identical_witness_commit(&SqliteStore::open(&path, "d").unwrap());
        append_cll_checks(&SqliteStore::open(&path, "e").unwrap());
        // Other logs are untouched.
        assert_eq!(
            SqliteStore::open(&path, "c")
                .unwrap()
                .scan_entries(0, 1000)
                .unwrap()
                .len(),
            2
        );
    }

    /// One cut: a leaf, a checkpoint at the new size and two witness rows.
    fn cut(store: &SqliteStore, leaves: u64) {
        let size = cll::mmr::node_count(leaves);
        let before = cll::mmr::node_count(leaves - 1);
        let held = (leaves > 1).then(|| checkpoint(before, leaves - 1).bytes);
        let update = StateAppend {
            nodes: (before..size).map(|i| node(i as u8)).collect(),
            indexed_seq: leaves,
            checkpoint: Some(checkpoint(size, leaves)),
            witnesses: ["a", "b"].map(|id| witness(id, size)).to_vec(),
            ..StateAppend::default()
        };
        store.append_cll(before, held.as_deref(), &update).unwrap();
    }

    /// The cost of a commit does not grow with history: the last cuts of a
    /// log ten times longer take about as long as those of a short one. The
    /// full-state read this replaced grew linearly (about tenfold here).
    #[test]
    fn append_cll_cost_does_not_grow_with_history() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite");
        SqliteStore::init(&path, "cuts").unwrap();
        let store = SqliteStore::open(&path, "cuts").unwrap();
        let mut leaves = 0;
        // Extends the log by `cuts` and returns the time taken.
        let mut run = |cuts: u64| {
            let started = std::time::Instant::now();
            for _ in 0..cuts {
                leaves += 1;
                cut(&store, leaves);
            }
            started.elapsed()
        };
        // The fastest of five 20-cut windows, so one stalled disk write or
        // scheduler pause does not decide the result.
        let fastest = |run: &mut dyn FnMut(u64) -> std::time::Duration| {
            (0..5).map(|_| run(20)).min().unwrap()
        };
        fastest(&mut run);
        let short = fastest(&mut run);
        run(3_000);
        let long = fastest(&mut run);
        assert!(
            long < short * 3,
            "20 cuts took {short:?} early in the log and {long:?} after 3,000 more"
        );
    }

    /// A failure after the metadata row and the nodes were written rolls the
    /// whole change back: a trigger makes the last insert (the witness row)
    /// fail.
    #[test]
    fn a_failed_append_cll_rolls_back() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite");
        SqliteStore::init(&path, "rollback").unwrap();
        let store = SqliteStore::open(&path, "rollback").unwrap();
        let update = StateAppend {
            nodes: vec![node(1)],
            indexed_seq: 1,
            witnesses: vec![witness("primary", 1)],
            ..StateAppend::default()
        };
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch(
            "CREATE TRIGGER fail_witness BEFORE INSERT ON cll_witnesses
             BEGIN SELECT RAISE(ABORT, 'injected'); END",
        )
        .unwrap();
        assert_eq!(
            store.append_cll(0, None, &update).unwrap_err().code(),
            ErrorCode::Storage
        );
        conn.execute_batch("DROP TRIGGER fail_witness").unwrap();
        // Nothing of the failed change remains, and the log accepts it now.
        assert_eq!(store.load_cll().unwrap(), State::default());
        store.append_cll(0, None, &update).unwrap();
        assert_eq!(store.load_cll().unwrap().witnesses.len(), 1);
    }

    /// The cheap header checks report a missing node row as `corrupt`, as
    /// loading the whole state does.
    #[test]
    fn append_cll_reports_a_missing_node_row_as_corrupt() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite");
        SqliteStore::init(&path, "gap").unwrap();
        let store = SqliteStore::open(&path, "gap").unwrap();
        let first = StateAppend {
            nodes: vec![node(1)],
            indexed_seq: 1,
            ..StateAppend::default()
        };
        store.append_cll(0, None, &first).unwrap();
        Connection::open(&path)
            .unwrap()
            .execute("DELETE FROM cll_nodes WHERE log_id='gap'", [])
            .unwrap();
        let second = StateAppend {
            nodes: vec![node(2), node(3)],
            indexed_seq: 2,
            ..StateAppend::default()
        };
        assert_eq!(
            store.append_cll(1, None, &second).unwrap_err().code(),
            ErrorCode::Corrupt
        );
        assert_eq!(store.load_cll().unwrap_err().code(), ErrorCode::Corrupt);
    }

    #[test]
    fn open_requires_init_and_coexists_with_application_tables() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite");
        assert_eq!(
            SqliteStore::open(&path, "default").unwrap_err().code(),
            ErrorCode::Storage
        );
        assert!(!path.exists());
        let conn = Connection::open(&path).unwrap();
        conn.execute_batch("CREATE TABLE app_records(id INTEGER PRIMARY KEY, body TEXT); INSERT INTO app_records(body) VALUES('kept');")
            .unwrap();
        SqliteStore::init(&path, "default").unwrap();
        // A log that was never initialized has no metadata row.
        assert_eq!(
            SqliteStore::open(&path, "other").unwrap_err().code(),
            ErrorCode::Corrupt
        );
        assert_eq!(
            SqliteStore::open(&path, "bad id").unwrap_err().code(),
            ErrorCode::Invalid
        );
        let store = SqliteStore::open(&path, "default").unwrap();
        store.append(&input(1, 0)).unwrap();
        let body: String = conn
            .query_row("SELECT body FROM app_records", [], |row| row.get(0))
            .unwrap();
        assert_eq!(body, "kept");
        let mode: String = conn
            .query_row("PRAGMA journal_mode", [], |row| row.get(0))
            .unwrap();
        assert_eq!(mode, "wal");
    }

    #[test]
    fn an_incompatible_table_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite");
        Connection::open(&path)
            .unwrap()
            .execute_batch("CREATE TABLE cll_meta(log_id TEXT PRIMARY KEY, other TEXT)")
            .unwrap();
        assert!(SqliteStore::init(&path, "default").is_err());
    }

    #[test]
    fn corrupt_rows_fail_to_open() {
        let corruptions = [
            "UPDATE cll_meta SET state='{' WHERE log_id='default'",
            "UPDATE cll_entries SET seq=5 WHERE log_id='default'",
            "UPDATE cll_entries SET appended_at='2026-09-01' WHERE log_id='default'",
            "UPDATE cll_entries SET value=x'01' WHERE log_id='default'",
            "UPDATE cll_nodes SET position=4 WHERE log_id='default'",
            "UPDATE cll_witnesses SET attempts=9 WHERE log_id='default'",
            "DELETE FROM cll_nodes WHERE log_id='default'",
            "DELETE FROM cll_meta WHERE log_id='default'",
            // A present null where the contract wants an absent field.
            r#"UPDATE cll_meta SET state='{"size":"1","indexedSeq":"1","nodes":[],"checkpoint":null,"witnesses":[]}'"#,
            "UPDATE cll_witnesses SET witness=json_set(CAST(witness AS TEXT),'$.lastError',NULL)",
            // Values of the wrong SQL type.
            "UPDATE cll_meta SET state=123",
            "UPDATE cll_nodes SET node=5",
            "UPDATE cll_entries SET seq='abc'",
            "UPDATE cll_witnesses SET attempts='x'",
            // A dropped table.
            "DROP TABLE cll_witnesses",
        ];
        for corruption in corruptions {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("db.sqlite");
            SqliteStore::init(&path, "default").unwrap();
            let store = SqliteStore::open(&path, "default").unwrap();
            store.append(&input(1, 0)).unwrap();
            store.commit_cll(0, None, &one_leaf_state()).unwrap();
            store.close().unwrap();
            Connection::open(&path)
                .unwrap()
                .execute_batch(corruption)
                .unwrap();
            assert_eq!(
                SqliteStore::open(&path, "default").unwrap_err().code(),
                ErrorCode::Corrupt,
                "{corruption}"
            );
        }
    }

    #[test]
    fn a_database_without_the_schema_is_corrupt() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite");
        // An existing, empty database: never initialized.
        Connection::open(&path)
            .unwrap()
            .execute_batch("CREATE TABLE app_records(id INTEGER PRIMARY KEY)")
            .unwrap();
        assert_eq!(
            SqliteStore::open(&path, "default").unwrap_err().code(),
            ErrorCode::Corrupt
        );
        SqliteStore::init(&path, "default").unwrap();
        SqliteStore::open(&path, "default").unwrap();
    }

    #[test]
    fn invalid_pending_arguments_win_over_a_corrupt_row() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite");
        SqliteStore::init(&path, "default").unwrap();
        let store = SqliteStore::open(&path, "default").unwrap();
        store.commit_cll(0, None, &one_leaf_state()).unwrap();
        Connection::open(&path)
            .unwrap()
            .execute_batch("UPDATE cll_witnesses SET witness='{'")
            .unwrap();
        let now = Timestamp::from_unix_millis(0);
        assert_eq!(
            store.pending_witnesses(now, 0).unwrap_err().code(),
            ErrorCode::Invalid
        );
        assert_eq!(
            store.pending_witnesses(now, 1).unwrap_err().code(),
            ErrorCode::Corrupt
        );
    }

    #[test]
    fn reads_json_columns_written_as_text() {
        // TypeScript stores the metadata and witness JSON as TEXT.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite");
        SqliteStore::init(&path, "default").unwrap();
        let store = SqliteStore::open(&path, "default").unwrap();
        store.commit_cll(0, None, &one_leaf_state()).unwrap();
        Connection::open(&path)
            .unwrap()
            .execute_batch("UPDATE cll_meta SET state=CAST(state AS TEXT); UPDATE cll_witnesses SET witness=CAST(witness AS TEXT);")
            .unwrap();
        assert_eq!(store.load_cll().unwrap(), one_leaf_state());
        assert!(store.get_witness("primary", 1).unwrap().is_some());
    }

    #[test]
    fn a_held_write_lock_is_contention_after_the_busy_wait() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("db.sqlite");
        SqliteStore::init(&path, "default").unwrap();
        let store = SqliteStore::open(&path, "default").unwrap();
        let holder = Connection::open(&path).unwrap();
        holder.execute_batch("BEGIN IMMEDIATE").unwrap();
        let started = std::time::Instant::now();
        assert_eq!(
            store.append(&input(1, 0)).unwrap_err().code(),
            ErrorCode::Contention
        );
        assert!(started.elapsed() >= std::time::Duration::from_secs(4));
        holder.execute_batch("ROLLBACK").unwrap();
        store.append(&input(1, 0)).unwrap();
    }
}

#[cfg(feature = "mysql")]
mod mysql {
    use super::*;
    use ::mysql::prelude::Queryable;
    use cll::log::mysql::MysqlStore;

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

    /// A name no other test uses on the shared server: the process id and
    /// start time separate runs, and the counter separates this run's
    /// concurrent tests (macOS's clock has only microsecond resolution, so two
    /// tests could read the same time; issue #152).
    fn log_id(name: &str) -> String {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        format!(
            "rs-backend-{name}-{}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        )
    }

    /// A new, empty database on the same server, dropped when it goes out of
    /// scope, for cases that need a schema no other test shares.
    struct ScratchDatabase {
        url: String,
        name: String,
        server: ::mysql::Pool,
    }

    impl ScratchDatabase {
        fn new(url: &str) -> Self {
            let server = ::mysql::Pool::new(url).unwrap();
            let name = log_id("db").replace('-', "_");
            server
                .get_conn()
                .unwrap()
                .query_drop(format!("CREATE DATABASE `{name}`"))
                .unwrap();
            let (base, _) = url.rsplit_once('/').unwrap();
            Self {
                url: format!("{base}/{name}"),
                name,
                server,
            }
        }

        fn exec(&self, statement: &str) {
            let pool = ::mysql::Pool::new(self.url.as_str()).unwrap();
            pool.get_conn().unwrap().query_drop(statement).unwrap();
        }
    }

    impl Drop for ScratchDatabase {
        fn drop(&mut self) {
            if let Ok(mut conn) = self.server.get_conn() {
                let _ = conn.query_drop(format!("DROP DATABASE `{}`", self.name));
            }
        }
    }

    fn open_code(url: &str, log_id: &str) -> ErrorCode {
        MysqlStore::open(url, log_id).unwrap_err().code()
    }

    #[test]
    fn a_database_without_the_schema_is_corrupt() {
        let Some(url) = url() else { return };
        let db = ScratchDatabase::new(&url);
        assert_eq!(open_code(&db.url, "default"), ErrorCode::Corrupt);
        MysqlStore::init(&db.url, "default").unwrap();
        MysqlStore::open(&db.url, "default").unwrap();
        assert_eq!(open_code(&db.url, "other"), ErrorCode::Corrupt);
        db.exec("DROP TABLE cll_nodes");
        assert_eq!(open_code(&db.url, "default"), ErrorCode::Corrupt);
    }

    /// Both open paths refuse as `corrupt`, naming the table.
    fn refused(url: &str, message: &str) {
        for error in [
            MysqlStore::open(url, "default").unwrap_err(),
            MysqlStore::open_unvalidated(url, "default").unwrap_err(),
        ] {
            assert_eq!(error.code(), ErrorCode::Corrupt);
            assert!(error.to_string().contains(message), "{error}");
        }
    }

    fn count(db: &ScratchDatabase, query: &str) -> u64 {
        let pool = ::mysql::Pool::new(db.url.as_str()).unwrap();
        let count = pool.get_conn().unwrap().query_first(query).unwrap();
        count.unwrap()
    }

    #[test]
    fn a_table_that_is_not_innodb_is_refused_with_nothing_written() {
        let Some(url) = url() else { return };
        let db = ScratchDatabase::new(&url);
        MysqlStore::init(&db.url, "default").unwrap();
        MysqlStore::open(&db.url, "default").unwrap();
        MysqlStore::open_unvalidated(&db.url, "default").unwrap();
        db.exec("ALTER TABLE cll_nodes ENGINE=MyISAM");
        let message = "table cll_nodes has engine MyISAM";
        refused(&db.url, message);
        let error = MysqlStore::init(&db.url, "another").unwrap_err();
        assert_eq!(error.code(), ErrorCode::Corrupt);
        assert_eq!(count(&db, "SELECT COUNT(*) FROM cll_meta"), 1);

        db.exec("DROP TABLE cll_nodes");
        refused(&db.url, "missing table cll_nodes");
        db.exec("CREATE VIEW cll_nodes AS SELECT 1 AS position");
        refused(&db.url, "table cll_nodes has engine none");
    }

    #[test]
    fn only_a_myisam_table_creates_and_writes_nothing() {
        let Some(url) = url() else { return };
        let db = ScratchDatabase::new(&url);
        db.exec(&cll::log::mysql::SCHEMA[0].replace("InnoDB", "MyISAM"));
        let message = "table cll_meta has engine MyISAM";
        refused(&db.url, message);
        let error = MysqlStore::init(&db.url, "default").unwrap_err();
        assert_eq!(error.code(), ErrorCode::Corrupt);
        assert!(error.to_string().contains(message), "{error}");
        let tables = "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=DATABASE()";
        assert_eq!(count(&db, tables), 1);
        assert_eq!(count(&db, "SELECT COUNT(*) FROM cll_meta"), 0);
    }

    #[test]
    fn values_of_the_wrong_type_are_corrupt() {
        let Some(url) = url() else { return };
        for (alter, update) in [
            (
                "ALTER TABLE cll_nodes MODIFY position BIGINT NOT NULL",
                "UPDATE cll_nodes SET position=-1",
            ),
            (
                "ALTER TABLE cll_witnesses MODIFY attempts VARCHAR(10) NOT NULL",
                "UPDATE cll_witnesses SET attempts='x'",
            ),
            (
                "ALTER TABLE cll_entries MODIFY seq BIGINT NOT NULL",
                "UPDATE cll_entries SET seq=-1",
            ),
        ] {
            let db = ScratchDatabase::new(&url);
            MysqlStore::init(&db.url, "default").unwrap();
            let store = MysqlStore::open(&db.url, "default").unwrap();
            store.append(&input(1, 0)).unwrap();
            store.commit_cll(0, None, &one_leaf_state()).unwrap();
            store.close().unwrap();
            db.exec(alter);
            db.exec(update);
            assert_eq!(
                open_code(&db.url, "default"),
                ErrorCode::Corrupt,
                "{update}"
            );
        }
    }

    #[test]
    fn invalid_pending_arguments_win_over_a_corrupt_row() {
        let Some(url) = url() else { return };
        let (store, id) = fresh(&url, "pending");
        store.commit_cll(0, None, &one_leaf_state()).unwrap();
        let pool = ::mysql::Pool::new(url.as_str()).unwrap();
        pool.get_conn()
            .unwrap()
            .exec_drop(
                "UPDATE cll_witnesses SET witness='{' WHERE log_id=?",
                (&id,),
            )
            .unwrap();
        let now = Timestamp::from_unix_millis(0);
        assert_eq!(
            store.pending_witnesses(now, 0).unwrap_err().code(),
            ErrorCode::Invalid
        );
        assert_eq!(
            store.pending_witnesses(now, 1).unwrap_err().code(),
            ErrorCode::Corrupt
        );
    }

    fn fresh(url: &str, name: &str) -> (MysqlStore, String) {
        let id = log_id(name);
        MysqlStore::init(url, &id).unwrap();
        (MysqlStore::open(url, &id).unwrap(), id)
    }

    #[test]
    fn shared_checks() {
        let Some(url) = url() else { return };
        concurrent_appends(Arc::new(fresh(&url, "concurrent").0));
        results_are_copies(&fresh(&url, "copies").0);
        let (first, id) = fresh(&url, "cross");
        cross_handle(&first, &MysqlStore::open(&url, &id).unwrap());
        identical_witness_commit(&fresh(&url, "identical").0);
        append_cll_checks(&fresh(&url, "append").0);
    }

    #[test]
    fn open_requires_init_and_rejects_bad_targets() {
        let Some(url) = url() else { return };
        assert_eq!(
            MysqlStore::open(&url, &log_id("absent"))
                .unwrap_err()
                .code(),
            ErrorCode::Corrupt
        );
        assert_eq!(
            MysqlStore::open("postgres://x", "default")
                .unwrap_err()
                .code(),
            ErrorCode::Invalid
        );
        assert_eq!(
            MysqlStore::open(&url, "bad id").unwrap_err().code(),
            ErrorCode::Invalid
        );
    }

    #[test]
    fn corrupt_rows_fail_to_open() {
        let Some(url) = url() else { return };
        let pool = ::mysql::Pool::new(url.as_str()).unwrap();
        let mut conn = pool.get_conn().unwrap();
        for corruption in [
            "UPDATE cll_meta SET state='{' WHERE log_id=?",
            "UPDATE cll_entries SET seq=5 WHERE log_id=?",
            "UPDATE cll_entries SET appended_at='2026-09-01' WHERE log_id=?",
            "UPDATE cll_nodes SET position=4 WHERE log_id=?",
            "UPDATE cll_witnesses SET attempts=9 WHERE log_id=?",
            "DELETE FROM cll_nodes WHERE log_id=?",
            // A present null where the contract wants an absent field.
            r#"UPDATE cll_meta SET state='{"size":"1","indexedSeq":"1","nodes":[],"firstPendingAt":null,"witnesses":[]}' WHERE log_id=?"#,
            "UPDATE cll_witnesses SET witness=JSON_SET(CAST(witness AS CHAR),'$.lastError',CAST('null' AS JSON)) WHERE log_id=?",
        ] {
            let (store, id) = fresh(&url, "corrupt");
            store.append(&input(1, 0)).unwrap();
            store.commit_cll(0, None, &one_leaf_state()).unwrap();
            store.close().unwrap();
            conn.exec_drop(corruption, (&id,)).unwrap();
            assert_eq!(
                MysqlStore::open(&url, &id).unwrap_err().code(),
                ErrorCode::Corrupt,
                "{corruption}"
            );
        }
    }
}
