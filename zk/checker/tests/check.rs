// SPDX-License-Identifier: Apache-2.0
//! The checker against the repository's MMR (`cll::mmr`), and the negative
//! cases of issue #271.

use cll::mmr::{LogHash, LogNodes};
use cll_interval_checker::{check, record_digest, Checkpoint, Error, LogId, Predicate};

fn log_id() -> LogId {
    LogId {
        iss: "https://log.example".into(),
        sub: "log-1".into(),
    }
}

fn record(kind: &[u8], body: u32) -> Vec<u8> {
    let mut r = vec![kind.len() as u8];
    r.extend_from_slice(kind);
    r.extend_from_slice(&body.to_be_bytes());
    r
}

fn allowed() -> Predicate {
    Predicate::KindIn(vec![b"read".to_vec(), b"write".to_vec()])
}

/// The checkpoint of `log` at its current size, from `cll::mmr`.
fn checkpoint(log: &LogNodes) -> Checkpoint {
    let peaks = log.peaks_at(log.size()).unwrap();
    Checkpoint {
        size: log.size(),
        peaks: peaks
            .iter()
            .map(|p| p.as_slice().try_into().unwrap())
            .collect(),
    }
}

/// A log of `before` records, then `added` more: both checkpoints and the
/// added records.
fn interval(before: u32, added: u32) -> (Checkpoint, Checkpoint, Vec<Vec<u8>>) {
    let mut log = LogNodes::new(LogHash::Sha256);
    for i in 0..before {
        log.append(&record_digest(&record(b"read", i))).unwrap();
    }
    let c1 = checkpoint(&log);
    let records: Vec<Vec<u8>> = (before..before + added)
        .map(|i| record(if i % 2 == 0 { b"read" } else { b"write" }, i))
        .collect();
    for r in &records {
        log.append(&record_digest(r)).unwrap();
    }
    (c1, checkpoint(&log), records)
}

#[test]
fn agrees_with_the_repository_mmr_for_every_small_interval() {
    for before in 0..40 {
        for added in 0..40 {
            let (c1, c2, records) = interval(before, added);
            let journal = check(log_id(), c1.clone(), c2.clone(), &allowed(), &records)
                .unwrap_or_else(|e| panic!("{before}+{added}: {e:?}"));
            assert!(journal.result, "{before}+{added}");
            assert_eq!((journal.c1, journal.c2), (c1, c2));
            assert_eq!(journal.predicate_digest, allowed().digest());
        }
    }
}

#[test]
fn a_thousand_entries() {
    let (c1, c2, records) = interval(337, 1000);
    assert!(
        check(log_id(), c1, c2, &allowed(), &records)
            .unwrap()
            .result
    );
}

#[test]
fn an_entry_that_fails_the_predicate_gives_result_false() {
    let (c1, _, mut records) = interval(5, 9);
    records[4] = record(b"delete", 4);
    // The log really holds the failing record: recompute C2 over it.
    let mut log = LogNodes::new(LogHash::Sha256);
    for i in 0..5 {
        log.append(&record_digest(&record(b"read", i))).unwrap();
    }
    for r in &records {
        log.append(&record_digest(r)).unwrap();
    }
    let journal = check(log_id(), c1, checkpoint(&log), &allowed(), &records).unwrap();
    assert!(!journal.result);
}

#[test]
fn a_c2_that_does_not_extend_c1_is_refused() {
    let (c1, c2, records) = interval(5, 9);
    // Another log of the same size.
    let (_, other, _) = interval(6, 8);
    assert_eq!(other.size, c2.size);
    assert_eq!(
        check(log_id(), c1.clone(), other, &allowed(), &records),
        Err(Error::NotAnExtension)
    );
    // A changed record, a dropped record, an extra record, a changed peak.
    let mut changed = records.clone();
    changed[0] = record(b"write", 999);
    assert_eq!(
        check(log_id(), c1.clone(), c2.clone(), &allowed(), &changed),
        Err(Error::NotAnExtension)
    );
    assert_eq!(
        check(log_id(), c1.clone(), c2.clone(), &allowed(), &records[1..]),
        Err(Error::NotAnExtension)
    );
    let mut extra = records.clone();
    extra.push(record(b"read", 1));
    assert_eq!(
        check(log_id(), c1.clone(), c2.clone(), &allowed(), &extra),
        Err(Error::NotAnExtension)
    );
    let mut bad = c2.clone();
    bad.peaks[0][0] ^= 1;
    assert_eq!(
        check(log_id(), c1, bad, &allowed(), &records),
        Err(Error::NotAnExtension)
    );
}

#[test]
fn a_c1_that_is_no_checkpoint_is_refused() {
    let (c1, c2, records) = interval(5, 9);
    // 5 entries are 8 nodes; 9 nodes is no MMR's size.
    let mut bad = c1.clone();
    bad.size = 9;
    assert_eq!(
        check(log_id(), bad, c2.clone(), &allowed(), &records),
        Err(Error::InvalidSize)
    );
    let mut bad = c1.clone();
    bad.peaks.pop();
    assert_eq!(
        check(log_id(), bad, c2.clone(), &allowed(), &records),
        Err(Error::PeakCount)
    );
    let mut bad = c1;
    bad.size = 1 << 50;
    assert_eq!(
        check(log_id(), bad, c2, &allowed(), &records),
        Err(Error::InvalidSize)
    );
}

#[test]
fn the_journal_names_the_predicate_and_the_log() {
    let (c1, c2, records) = interval(3, 4);
    let journal = check(log_id(), c1, c2, &allowed(), &records).unwrap();
    // A verifier that expects another predicate or another log sees it.
    let other = Predicate::KindIn(vec![b"write".to_vec(), b"read".to_vec()]);
    assert_ne!(journal.predicate_digest, other.digest());
    assert_eq!(journal.log_id, log_id());
}

#[test]
fn predicate_eval_on_malformed_records() {
    let p = allowed();
    assert!(!p.eval(&[]));
    assert!(!p.eval(&[9, b'r', b'e']));
    assert!(p.eval(&record(b"read", 0)));
    assert!(!p.eval(&record(b"rea", 0)));
}
