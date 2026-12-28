// SPDX-License-Identifier: Apache-2.0
//! Logs built with the reference MMR of the checker's tests, for the tests
//! and the examples.
#![allow(dead_code)]
#[path = "../../../checker/tests/common/mod.rs"]
mod reference;
use cll_interval_checker::{record_digest, Checkpoint, LogId, Predicate};
use reference::RefMmr;

pub fn log_id() -> LogId {
    LogId {
        iss: "https://log.example".into(),
        sub: "log-1".into(),
    }
}

/// A record `len || kind || body`.
pub fn record(kind: &[u8], body: u32) -> Vec<u8> {
    let mut r = vec![kind.len() as u8];
    r.extend_from_slice(kind);
    r.extend_from_slice(&body.to_be_bytes());
    r
}

pub fn allowed() -> Predicate {
    Predicate::KindIn(vec![b"read".to_vec(), b"write".to_vec()])
}

/// A log of `before` records, then `records` appended: both checkpoints.
pub fn log_with(before: u32, records: &[Vec<u8>]) -> (Checkpoint, Checkpoint) {
    let mut log = RefMmr::default();
    for i in 0..before {
        log.append(&record_digest(&record(b"read", i)));
    }
    let c1 = log.checkpoint();
    for r in records {
        log.append(&record_digest(r));
    }
    (c1, log.checkpoint())
}

/// `n` records that all satisfy [`allowed`].
pub fn good_records(n: u32) -> Vec<Vec<u8>> {
    (0..n)
        .map(|i| record(if i % 2 == 0 { b"read" } else { b"write" }, 1_000_000 + i))
        .collect()
}
