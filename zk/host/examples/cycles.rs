// SPDX-License-Identifier: Apache-2.0
//! Prints the zkVM cycles the guest takes for intervals of several sizes,
//! without proving: `cargo run --release --example cycles`.
#[path = "../tests/common/mod.rs"]
mod common;
use cll_interval_proof::execute;
use common::*;

fn main() {
    for n in [0u32, 1, 10, 100, 1000] {
        let records = good_records(n);
        let (c1, c2) = log_with(337, &records);
        let (_, cycles) = execute(&log_id(), &c1, &c2, &allowed(), &records).expect("execute");
        println!("{n} entries: {cycles} cycles");
    }
}
