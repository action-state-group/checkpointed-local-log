// SPDX-License-Identifier: Apache-2.0
//! Real receipts: the verifier holds only the public inputs, and refuses
//! every negative case of issue #271. Proving is slow, so these are ignored
//! by default: `cargo test --release --test receipt -- --ignored`.
mod common;
use cll_interval_proof::checker::Predicate;
use cll_interval_proof::{prove, verify, Refused};
use common::*;

#[test]
#[ignore = "proves in the zkVM"]
fn the_verifier_accepts_the_proof_and_refuses_other_public_inputs() {
    let records = good_records(8);
    let (c1, c2) = log_with(7, &records);
    let digest = allowed().digest();
    let receipt = prove(&log_id(), &c1, &c2, &allowed(), &records, false).unwrap();

    verify(&receipt, &log_id(), &c1, &c2, &digest).unwrap();

    // Wrong log identity.
    let mut other_log = log_id();
    other_log.sub = "log-2".into();
    assert!(matches!(
        verify(&receipt, &other_log, &c1, &c2, &digest),
        Err(Refused::LogId)
    ));
    // Wrong predicate digest.
    let other = Predicate::KindIn(vec![b"read".to_vec()]).digest();
    assert!(matches!(
        verify(&receipt, &log_id(), &c1, &c2, &other),
        Err(Refused::PredicateDigest)
    ));
    // Other checkpoints: the proof is about C1 and C2 and no others.
    let (d1, d2) = log_with(8, &records);
    assert!(matches!(
        verify(&receipt, &log_id(), &d1, &c2, &digest),
        Err(Refused::C1)
    ));
    assert!(matches!(
        verify(&receipt, &log_id(), &c1, &d2, &digest),
        Err(Refused::C2)
    ));

    // A journal changed after proving no longer verifies.
    let mut forged = receipt.clone();
    let last = forged.journal.bytes.len() - 1;
    forged.journal.bytes[last] ^= 1;
    assert!(matches!(
        verify(&forged, &log_id(), &c1, &c2, &digest),
        Err(Refused::Receipt(_))
    ));
}

#[test]
#[ignore = "proves in the zkVM"]
fn an_entry_that_fails_the_predicate_is_refused() {
    let mut records = good_records(8);
    records[3] = record(b"delete", 3);
    let (c1, c2) = log_with(7, &records);
    // The prover can prove what is true: result = false.
    let receipt = prove(&log_id(), &c1, &c2, &allowed(), &records, false).unwrap();
    assert!(matches!(
        verify(&receipt, &log_id(), &c1, &c2, &allowed().digest()),
        Err(Refused::ResultFalse)
    ));
}

#[test]
#[ignore = "runs the zkVM prover"]
fn a_c2_that_does_not_extend_c1_has_no_proof() {
    let records = good_records(8);
    let (c1, _) = log_with(7, &records);
    let (_, other) = log_with(8, &records[1..]);
    let e = prove(&log_id(), &c1, &other, &allowed(), &records, false).unwrap_err();
    assert!(e.contains("no proof for these inputs"), "{e}");
}
