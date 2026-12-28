// SPDX-License-Identifier: Apache-2.0
//! What the verifier refuses, without proving anything: each comparison of
//! the journal with the public inputs, and a receipt that is not a proof.
mod common;
use cll_interval_checker::{check, Journal, Predicate};
use cll_interval_methods::INTERVAL_ID;
use cll_interval_proof::{check_journal, verify, Refused, IMAGE_ID};
use common::*;
use risc0_zkvm::{FakeReceipt, InnerReceipt, Receipt, ReceiptClaim};

/// The guest, as this build made it, is the program `verify` checks
/// receipts against. A change to the guest or the checker changes the ID:
/// `cargo run --release --example image_id` prints the value for `IMAGE_ID`.
#[test]
fn the_guest_builds_to_the_committed_image_id() {
    assert_eq!(INTERVAL_ID, IMAGE_ID);
}

/// The journal an honest prover commits for a good interval.
fn journal() -> Journal {
    let records = good_records(8);
    let (c1, c2) = log_with(7, &records);
    check(log_id(), c1, c2, &allowed(), &records).unwrap()
}

#[test]
fn the_journal_must_be_exactly_the_public_inputs() {
    let j = journal();
    let digest = allowed().digest();
    check_journal(&j, &j.log_id, &j.c1, &j.c2, &digest).unwrap();

    let mut other_log = log_id();
    other_log.iss = "https://other.example".into();
    assert!(matches!(
        check_journal(&j, &other_log, &j.c1, &j.c2, &digest),
        Err(Refused::LogId)
    ));
    let mut other_log = log_id();
    other_log.sub = "log-2".into();
    assert!(matches!(
        check_journal(&j, &other_log, &j.c1, &j.c2, &digest),
        Err(Refused::LogId)
    ));

    // Another C1: the size alone, another log's checkpoint, then a peak.
    let mut size = j.c1.clone();
    size.size += 1;
    assert!(matches!(
        check_journal(&j, &j.log_id, &size, &j.c2, &digest),
        Err(Refused::C1)
    ));
    let mut size = j.c2.clone();
    size.size += 1;
    assert!(matches!(
        check_journal(&j, &j.log_id, &j.c1, &size, &digest),
        Err(Refused::C2)
    ));
    let (d1, d2) = log_with(8, &good_records(8));
    assert!(matches!(
        check_journal(&j, &j.log_id, &d1, &j.c2, &digest),
        Err(Refused::C1)
    ));
    let mut peak = j.c1.clone();
    peak.peaks[0][31] ^= 1;
    assert!(matches!(
        check_journal(&j, &j.log_id, &peak, &j.c2, &digest),
        Err(Refused::C1)
    ));
    // Another C2.
    assert!(matches!(
        check_journal(&j, &j.log_id, &j.c1, &d2, &digest),
        Err(Refused::C2)
    ));
    let mut peak = j.c2.clone();
    peak.peaks[0][0] ^= 1;
    assert!(matches!(
        check_journal(&j, &j.log_id, &j.c1, &peak, &digest),
        Err(Refused::C2)
    ));

    let other = Predicate::KindIn(vec![b"read".to_vec()]).digest();
    assert!(matches!(
        check_journal(&j, &j.log_id, &j.c1, &j.c2, &other),
        Err(Refused::PredicateDigest)
    ));
}

#[test]
fn result_false_is_refused() {
    let mut j = journal();
    j.result = false;
    let digest = allowed().digest();
    assert!(matches!(
        check_journal(&j, &j.log_id, &j.c1, &j.c2, &digest),
        Err(Refused::ResultFalse)
    ));
}

/// A fake receipt carries the right image ID and journal and no proof. It is
/// what RISC Zero's dev mode makes, and what a forger can write down.
/// `verify` never accepts it: this crate builds risc0-zkvm with
/// `disable-dev-mode`, so with `RISC0_DEV_MODE` set where the verifier runs
/// the zkVM stops with a panic rather than accept it.
#[test]
fn a_fake_receipt_is_never_accepted() {
    let j = journal();
    let words = risc0_zkvm::serde::to_vec(&j).unwrap();
    let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_le_bytes()).collect();
    let claim = ReceiptClaim::ok(IMAGE_ID, bytes.clone());
    let fake = Receipt::new(InnerReceipt::Fake(FakeReceipt::new(claim)), bytes);
    // The journal alone would pass.
    let decoded: Journal = fake.journal.decode().unwrap();
    check_journal(&decoded, &j.log_id, &j.c1, &j.c2, &j.predicate_digest).unwrap();

    let try_verify = || verify(&fake, &j.log_id, &j.c1, &j.c2, &j.predicate_digest);
    // No other test in this binary reads the variable.
    std::env::remove_var("RISC0_DEV_MODE");
    assert!(matches!(try_verify(), Err(Refused::Receipt(_))));
    std::env::set_var("RISC0_DEV_MODE", "1");
    let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(try_verify));
    std::env::remove_var("RISC0_DEV_MODE");
    assert!(
        !matches!(outcome, Ok(Ok(()))),
        "accepted a fake receipt in dev mode"
    );
    assert!(
        outcome.is_err(),
        "expected the zkVM to refuse to run in dev mode"
    );
}
