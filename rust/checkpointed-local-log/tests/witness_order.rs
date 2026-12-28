// SPDX-License-Identifier: Apache-2.0
//! A witnessed checkpoint record has one `entry_digest` in Rust and Python
//! (checkpointed-local-log#478). python/tests/checkpoint/test_witness_order.py
//! holds the same record and digest.

use cll::checkpoint::CheckpointRecord;

#[test]
fn entry_digest_of_a_witnessed_record_is_pythons() {
    let record: CheckpointRecord = serde_json::from_str(
        r#"{"v":1,"kind":"checkpoint","log_id":"l","mmr_size":1,"root":"00","prev_size":0,"prev_root":"","timestamp":"2026-01-01T00:00:00Z","key_id":"k","signature":"s","witnesses":[
            {"ts_url":"https://w.example","entry_hash":"aa","receipt_b64":"AA==","leaf_index":0,"tree_size":1},
            {"ts_url":"stub://w","entry_hash":"aa","receipt_b64":"AA==","leaf_index":0,"tree_size":1,"is_stub":true}]}"#,
    )
    .unwrap();
    assert_eq!(
        record.entry_digest(),
        "237ad43c0e47a8c732f0202bea87e471901c620d661addf3aaff9f384fc4409e"
    );
}
