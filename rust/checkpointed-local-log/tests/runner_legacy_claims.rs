// SPDX-License-Identifier: Apache-2.0
//! `CheckpointRunner::with_legacy_claims`: the runner signs its checkpoints
//! in the draft -01 claim form, continues over them, and a runner without it
//! keeps the current form.

use cll::checkpoint::{encode_checkpoint_claims, encode_checkpoint_claims_v01};
use cll::log::memory::MemoryStore;
use cll::log::{AppendInput, CheckpointStateStore, EntryStore, Timestamp};
use cll::runner::{CheckpointRunner, RunnerConfig};
use coset::{CoseSign1, TaggedCborSerializable};
use ed25519_dalek::SigningKey;
use std::sync::Arc;

/// The statement as whichever read takes it: the default one, or for the -01
/// form the named one.
fn read(statement: &[u8]) -> cll::checkpoint::CoseCheckpointVerification {
    let result = cll::checkpoint::verify_checkpoint_cose_offline(statement);
    if result.reason != Some(cll::checkpoint::EARLIER_FORM) {
        return result;
    }
    cll::checkpoint::verify_earlier_form_checkpoint_cose(
        statement,
        None,
        cll::checkpoint::SignatureProfile::Default,
    )
}

fn time(text: &str) -> Timestamp {
    Timestamp::parse(text).unwrap()
}

fn append(store: &MemoryStore, byte: u8, at: &str) {
    store
        .append(&AppendInput {
            value: vec![byte; 32],
            appended_at: time(at),
        })
        .unwrap();
}

fn runner(store: &Arc<MemoryStore>, legacy: bool) -> CheckpointRunner<MemoryStore, SigningKey> {
    let config = RunnerConfig {
        cadence_entries: 1,
        ..RunnerConfig::new("log-a")
    };
    let runner =
        CheckpointRunner::new(config, store.clone(), SigningKey::from_bytes(&[7; 32])).unwrap();
    if legacy {
        runner.with_legacy_claims()
    } else {
        runner
    }
}

/// The stored checkpoint, and whether its claims are the -01 form: they
/// equal the -01 encoding of what it verifies to, else the current one.
fn stored(store: &MemoryStore) -> (Vec<u8>, bool) {
    let bytes = store.load_cll().unwrap().checkpoint.unwrap().bytes;
    let result = read(&bytes);
    assert!(result.ok, "{:?}", result.errors);
    let decoded = result.decoded.unwrap();
    let record = decoded.to_checkpoint_record();
    let prev = (decoded.prev_size > 0).then_some(decoded.prev_peak_hashes.as_slice());
    let args = (
        &record,
        decoded.new_peak_hashes.as_slice(),
        prev,
        decoded.consistency_proof.as_ref(),
        None,
    );
    let v01 = encode_checkpoint_claims_v01(args.0, args.1, args.2, args.3, args.4).unwrap();
    let current = encode_checkpoint_claims(args.0, args.1, args.2, args.3, args.4).unwrap();
    let payload = CoseSign1::from_tagged_slice(&bytes)
        .unwrap()
        .payload
        .unwrap();
    assert!(payload == v01 || payload == current);
    (bytes, payload == v01)
}

/// The same log cut by both runners: first and grown checkpoints in the
/// form each was asked for, the same checkpoint otherwise.
#[test]
fn a_legacy_runner_signs_01_claims_and_the_default_does_not() {
    let legacy = Arc::new(MemoryStore::new());
    let current = Arc::new(MemoryStore::new());
    let (a, b) = (runner(&legacy, true), runner(&current, false));
    for (bytes, at) in [
        (1u8, "2026-12-21T12:00:00.000Z"),
        (2, "2026-12-21T12:01:00.000Z"),
    ] {
        append(&legacy, bytes, at);
        append(&current, bytes, at);
        let now = time("2026-12-21T12:30:00.000Z");
        a.catch_up(now).unwrap();
        b.catch_up(now).unwrap();
        let (legacy_bytes, legacy_v01) = stored(&legacy);
        let (current_bytes, current_v01) = stored(&current);
        assert!(legacy_v01, "entry {bytes}");
        assert!(!current_v01, "entry {bytes}");
        assert_ne!(legacy_bytes, current_bytes);
        let (l, c) = (
            read(&legacy_bytes).decoded.unwrap(),
            read(&current_bytes).decoded.unwrap(),
        );
        assert_eq!(l.to_checkpoint_record(), c.to_checkpoint_record());
        assert_eq!(l.consistency_proof, c.consistency_proof);
    }
    let decoded = read(&stored(&legacy).0).decoded.unwrap();
    assert!(decoded.prev_size > 0 && decoded.consistency_proof.is_some());
}

/// A legacy runner reopened over its own -01 checkpoints continues in -01;
/// a default runner over them continues in the current form.
#[test]
fn runners_continue_over_01_checkpoints() {
    let store = Arc::new(MemoryStore::new());
    append(&store, 1, "2026-12-21T12:00:00.000Z");
    runner(&store, true)
        .catch_up(time("2026-12-21T12:00:01.000Z"))
        .unwrap();
    assert!(stored(&store).1);

    append(&store, 2, "2026-12-21T12:00:02.000Z");
    let reopened = runner(&store, true);
    assert!(reopened.run_once(time("2026-12-21T12:00:03.000Z")).unwrap());
    let (bytes, v01) = stored(&store);
    assert!(v01);
    let decoded = read(&bytes).decoded.unwrap();
    assert_eq!((decoded.prev_size, decoded.mmr_size), (1, 3));

    append(&store, 3, "2026-12-21T12:00:04.000Z");
    let default = runner(&store, false);
    assert!(default.run_once(time("2026-12-21T12:00:05.000Z")).unwrap());
    let (bytes, v01) = stored(&store);
    assert!(!v01);
    let decoded = read(&bytes).decoded.unwrap();
    assert_eq!((decoded.prev_size, decoded.mmr_size), (3, 4));
}
