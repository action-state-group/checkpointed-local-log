// SPDX-License-Identifier: Apache-2.0
//! One well-signed checkpoint in other encodings
//! (checkpoint-conformance-vectors/encoding-vectors.json): every reader refuses
//! each form that breaks the rule and takes each control.

use cll::checkpoint::{checkpoint_outcome, verify_checkpoint_cose_offline, CheckpointOutcome};
use cll::continuity::{count_receipts, ContinuityPolicy, ContinuityReceipt, ContinuityService};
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
        let expected = match case["expected"].as_str().unwrap() {
            "verified" => CheckpointOutcome::Verified,
            "claims-not-deterministic" => CheckpointOutcome::ClaimsNotDeterministic,
            "malformed" => CheckpointOutcome::Malformed,
            other => panic!("{name}: unknown expected {other}"),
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

#[test]
fn a_checkpoint_with_claims_out_of_order_is_not_counted() {
    let path = format!(
        "{}/../../checkpoint-conformance-vectors/encoding-vectors.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let key = hex::decode(doc["public_key_hex"].as_str().unwrap()).unwrap();
    let case = doc["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["name"] == "payload claims out of order")
        .unwrap();
    let statement = hex::decode(case["statement_hex"].as_str().unwrap()).unwrap();
    let result = count_receipts(
        &statement,
        &[ContinuityReceipt {
            service_id: "ts-a",
            receipt: b"r",
        }],
        &[ContinuityService {
            service_id: "ts-a".to_string(),
            public_key: key.clone(),
        }],
        &ContinuityPolicy {
            allowance: 0,
            max_cadence: 0,
            default_cadence: 0,
        },
        &key,
        0,
    );
    let result = result.unwrap();
    assert!(result.counted.is_empty());
    assert_eq!(
        result.refused,
        vec![(
            "ts-a".to_string(),
            "not counted: claims out of order".to_string()
        )]
    );
    // A second fault keeps its own reason.
    let both = doc["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["name"] == "claims out of order and a wrong issued_at")
        .unwrap();
    let both = hex::decode(both["statement_hex"].as_str().unwrap()).unwrap();
    assert_eq!(
        verify_wire02_checkpoint(&both, &key).unwrap_err().0,
        "issued_at"
    );
}
