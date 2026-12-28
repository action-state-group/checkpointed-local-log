// SPDX-License-Identifier: Apache-2.0
//! The guest program run in the zkVM executor, without proving: what it
//! commits, and what it refuses.
mod common;
use cll_interval_proof::execute;
use common::*;

#[test]
fn commits_the_public_inputs_with_result_true() {
    let records = good_records(20);
    let (c1, c2) = log_with(7, &records);
    let (journal, _) = execute(&log_id(), &c1, &c2, &allowed(), &records).unwrap();
    assert_eq!(journal.log_id, log_id());
    assert_eq!((journal.c1, journal.c2), (c1, c2));
    assert_eq!(journal.predicate_digest, allowed().digest());
    assert!(journal.result);
}

#[test]
fn an_entry_that_fails_the_predicate_gives_result_false() {
    let mut records = good_records(20);
    records[11] = record(b"delete", 11);
    let (c1, c2) = log_with(7, &records);
    let (journal, _) = execute(&log_id(), &c1, &c2, &allowed(), &records).unwrap();
    assert!(!journal.result);
}

#[test]
fn a_c2_that_does_not_extend_c1_has_no_execution() {
    let records = good_records(20);
    let (c1, c2) = log_with(7, &records);
    // C2 of another log of the same size.
    let (_, other) = log_with(8, &records[1..]);
    assert_eq!(other.size, c2.size);
    let refused = |r: Result<_, String>| {
        let e = r.map(|_: (_, u64)| ()).unwrap_err();
        assert!(e.contains("no proof for these inputs"), "{e}");
    };
    refused(execute(&log_id(), &c1, &other, &allowed(), &records));
    // The right C2, with one record withheld.
    refused(execute(&log_id(), &c1, &c2, &allowed(), &records[1..]));
}

#[test]
fn a_thousand_entries_execute() {
    let records = good_records(1000);
    let (c1, c2) = log_with(337, &records);
    let (journal, cycles) = execute(&log_id(), &c1, &c2, &allowed(), &records).unwrap();
    assert!(journal.result);
    println!("1000 entries: {cycles} cycles");
}
