// SPDX-License-Identifier: Apache-2.0
//! Proves an interval of N entries (default 1,000) and reports proving time,
//! proof size and verify time:
//! `cargo run --release --example prove_interval [N] [succinct]`.
#[path = "../tests/common/mod.rs"]
mod common;
use cll_interval_proof::{execute, prove, verify};
use common::*;
use std::time::Instant;

fn main() {
    let n: u32 = std::env::args()
        .nth(1)
        .map_or(1000, |a| a.parse().expect("N"));
    let succinct = std::env::args().nth(2).is_some_and(|a| a == "succinct");
    let records = good_records(n);
    let (c1, c2) = log_with(337, &records);
    let predicate = allowed();

    let (_, cycles) = execute(&log_id(), &c1, &c2, &predicate, &records).expect("execute");
    println!("entries: {n}");
    println!("cycles: {cycles}");

    let t = Instant::now();
    let receipt = prove(&log_id(), &c1, &c2, &predicate, &records, succinct).expect("prove");
    println!(
        "receipt: {}",
        if succinct { "succinct" } else { "composite" }
    );
    println!("proving time: {:.1} s", t.elapsed().as_secs_f64());
    println!(
        "proof size: {} bytes",
        bincode::serialize(&receipt).expect("serialize").len()
    );

    // The verifier: public inputs only.
    let t = Instant::now();
    verify(&receipt, &log_id(), &c1, &c2, &predicate.digest()).expect("verify");
    println!("verify time: {:.1} ms", t.elapsed().as_secs_f64() * 1e3);
}
