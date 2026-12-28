// SPDX-License-Identifier: Apache-2.0
//! The guest: reads the public inputs and the private records, runs the
//! checker, and commits the journal. If appending the records to C1 does
//! not give C2 it panics, so no receipt exists.
//!
//! The records come as one framed byte string, read with `read_slice`:
//! decoding them as a list cost about a third of all cycles.
use cll_interval_checker::{check, unframe_records, Checkpoint, LogId, Predicate};
use risc0_zkvm::guest::env;

fn main() {
    let (log_id, c1, c2, predicate, framed_len): (LogId, Checkpoint, Checkpoint, Predicate, u32) =
        env::read();
    let mut framed = vec![0u8; framed_len as usize];
    env::read_slice(&mut framed);
    let journal = unframe_records(&framed)
        .and_then(|records| check(log_id, c1, c2, &predicate, &records))
        .expect("no proof for these inputs");
    env::commit(&journal);
}
