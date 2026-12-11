// SPDX-License-Identifier: Apache-2.0
//! `checkpoint_outcome` says why a statement does or does not verify, over
//! checkpoint-conformance-vectors/outcome-vectors.json.

use cll::checkpoint::{
    checkpoint_outcome, verify_checkpoint_cose_offline, verify_checkpoint_cose_with_keys,
    CheckpointOutcome, TrustedKey,
};
use serde_json::Value;

fn vectors() -> Value {
    let path = format!(
        "{}/../../checkpoint-conformance-vectors/outcome-vectors.json",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn unhex(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().unwrap()).unwrap()
}

#[test]
fn every_vector_gives_its_outcome() {
    let doc = vectors();
    let cases = doc["cases"].as_array().unwrap();
    assert!(!cases.is_empty());
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let statement = unhex(&doc["statements"][case["statement"].as_str().unwrap()]);
        let keys: Option<Vec<TrustedKey>> = case["keys"].as_array().map(|names| {
            names
                .iter()
                .map(|n| {
                    let key = &doc["keys"][n.as_str().unwrap()];
                    TrustedKey {
                        log_id: key["log_id"].as_str().unwrap().to_string(),
                        public_key: unhex(&key["public_key_hex"]),
                    }
                })
                .collect()
        });
        let expected = match case["expected"].as_str().unwrap() {
            "verified" => CheckpointOutcome::Verified,
            "no-covering-key" => CheckpointOutcome::NoCoveringKey,
            "signature-invalid" => CheckpointOutcome::SignatureInvalid,
            "malformed" => CheckpointOutcome::Malformed,
            other => panic!("unknown outcome {other}"),
        };
        assert_eq!(
            checkpoint_outcome(&statement, keys.as_deref()),
            expected,
            "{name}"
        );
        // The outcome only names the reason: it is `Verified` exactly when the
        // verifier accepts.
        let verified = match &keys {
            Some(keys) => verify_checkpoint_cose_with_keys(&statement, keys),
            None => verify_checkpoint_cose_offline(&statement),
        };
        assert_eq!(
            verified.ok,
            expected == CheckpointOutcome::Verified,
            "{name}: {:?}",
            verified.errors
        );
    }
}

#[test]
fn input_that_is_not_a_statement_is_malformed() {
    assert_eq!(checkpoint_outcome(&[], None), CheckpointOutcome::Malformed);
    assert_eq!(
        checkpoint_outcome(&[], Some(&[])),
        CheckpointOutcome::Malformed
    );
}
