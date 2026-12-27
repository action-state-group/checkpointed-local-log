// SPDX-License-Identifier: Apache-2.0
//! The guest: reads the public inputs and the private records, runs the
//! checker, and commits the journal. If appending the records to C1 does
//! not give C2 it panics, so no receipt exists.
use cll_interval_checker::{check, Checkpoint, LogId, Predicate};
use risc0_zkvm::guest::env;

fn main() {
    let (log_id, c1, c2, predicate, records): (
        LogId,
        Checkpoint,
        Checkpoint,
        Predicate,
        Vec<Vec<u8>>,
    ) = env::read();
    let journal = check(log_id, c1, c2, &predicate, &records).expect("no proof for these inputs");
    env::commit(&journal);
}
