// SPDX-License-Identifier: Apache-2.0
//! One well-signed checkpoint in other encodings
//! (checkpoint-conformance-vectors/encoding-vectors.json): every reader refuses
//! each form that breaks the rule and takes each control.

use cll::checkpoint::{checkpoint_outcome, verify_checkpoint_cose_offline, CheckpointOutcome};
use cll::wire02::verify_wire02_checkpoint;
use serde_json::Value;

#[test]
fn every_reader_answers_as_the_vectors_say() {
    let path = format!(
        "{}/../../checkpoint-conformance-vectors/encoding-vectors.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let key = hex::decode(doc["public_key_hex"].as_str().unwrap()).unwrap();
    let cases = doc["cases"].as_array().unwrap();
    assert!(!cases.is_empty());
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let statement = hex::decode(case["statement_hex"].as_str().unwrap()).unwrap();
        let verified = case["expected"] == "verified";
        let expected = if verified {
            CheckpointOutcome::Verified
        } else {
            CheckpointOutcome::Malformed
        };
        assert_eq!(checkpoint_outcome(&statement, None), expected, "{name}");
        assert_eq!(
            verify_checkpoint_cose_offline(&statement).ok,
            verified,
            "{name}"
        );
        assert_eq!(
            verify_wire02_checkpoint(&statement, &key).is_ok(),
            verified,
            "{name}"
        );
    }
}
