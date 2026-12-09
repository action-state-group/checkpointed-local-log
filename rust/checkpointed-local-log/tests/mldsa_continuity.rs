// SPDX-License-Identifier: Apache-2.0
//! ML-DSA producer and Transparency Service keys in the draft-form checkpoint
//! verifier and Counting Receipts, over the checkpoints and Receipts the Go
//! library signed: data/mldsa_continuity.json, a copy of
//! go/witness/testdata/mldsa_continuity.json that a Go test keeps current.

use cll::continuity::{count_receipts, ContinuityPolicy, ContinuityReceipt, ContinuityService};
use cll::wire02::verify_wire02_checkpoint;
use serde_json::Value;

fn doc() -> Value {
    let path = format!(
        "{}/tests/data/mldsa_continuity.json",
        env!("CARGO_MANIFEST_DIR")
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap()
}

fn unhex(value: &Value) -> Vec<u8> {
    hex::decode(text(value)).unwrap()
}

fn flip(mut data: Vec<u8>) -> Vec<u8> {
    *data.last_mut().unwrap() ^= 1;
    data
}

#[test]
fn wire02_accepts_the_producer_key_only() {
    let doc = doc();
    let producers = doc["producers"].as_object().unwrap();
    assert_eq!(producers.len(), 2);
    for (name, key) in producers {
        let key = unhex(key);
        let cose = unhex(&doc["checkpoints"][name]["cose_hex"]);
        let checkpoint = verify_wire02_checkpoint(&cose, &key).unwrap();
        assert_eq!(
            hex::encode(checkpoint.digest),
            text(&doc["checkpoints"][name]["digest"])
        );
        assert!(verify_wire02_checkpoint(&flip(cose.clone()), &key).is_err());
        assert!(verify_wire02_checkpoint(&cose, &key[..key.len() - 1]).is_err());
        for (other, other_key) in producers {
            if other != name {
                assert!(verify_wire02_checkpoint(&cose, &unhex(other_key)).is_err());
            }
        }
    }
}

#[test]
fn wire02_refuses() {
    let doc = doc();
    let refused = doc["refused_checkpoints"].as_array().unwrap();
    assert_eq!(refused.len(), 12);
    for case in refused {
        let key = unhex(&doc["producers"][text(&case["producer"])]);
        assert!(
            verify_wire02_checkpoint(&unhex(&case["cose_hex"]), &key).is_err(),
            "{} {}",
            case["producer"],
            case["why"]
        );
    }
}

#[test]
fn counting() {
    let doc = doc();
    let services: Vec<ContinuityService> = doc["services"]
        .as_object()
        .unwrap()
        .iter()
        .map(|(id, key)| ContinuityService {
            service_id: id.clone(),
            public_key: unhex(key),
        })
        .collect();
    let policy = ContinuityPolicy {
        allowance: doc["policy"]["allowance"].as_u64().unwrap(),
        max_cadence: doc["policy"]["max_cadence"].as_u64().unwrap(),
        default_cadence: doc["policy"]["default_cadence"].as_u64().unwrap(),
    };
    let receipts = doc["receipts"].as_array().unwrap();
    assert_eq!(receipts.len(), 24);
    // A bad key for a service no Receipt names still counts nothing.
    let first = &receipts[0];
    let mut misconfigured = services.clone();
    misconfigured.push(ContinuityService {
        service_id: "unrelated".into(),
        public_key: vec![0; 31],
    });
    let receipt = unhex(&first["receipt_hex"]);
    let one = [ContinuityReceipt {
        service_id: text(&first["service"]),
        receipt: &receipt,
    }];
    // The empty batch fails too.
    for batch in [&one[..], &[]] {
        let error = count_receipts(
            &unhex(&doc["checkpoints"][text(&first["producer"])]["cose_hex"]),
            batch,
            &misconfigured,
            &policy,
            &unhex(&doc["producers"][text(&first["producer"])]),
            doc["now"].as_i64().unwrap(),
        )
        .unwrap_err();
        assert!(error.contains("unrelated"), "{error}");
    }
    for case in receipts {
        let producer = text(&case["producer"]);
        let service = text(&case["service"]);
        let count = |receipt: &[u8]| {
            count_receipts(
                &unhex(&doc["checkpoints"][producer]["cose_hex"]),
                &[ContinuityReceipt {
                    service_id: service,
                    receipt,
                }],
                &services,
                &policy,
                &unhex(&doc["producers"][producer]),
                doc["now"].as_i64().unwrap(),
            )
            .unwrap()
            .counted
            .contains(service)
        };
        let receipt = unhex(&case["receipt_hex"]);
        let counted = case["counted"].as_bool().unwrap();
        assert_eq!(count(&receipt), counted, "{producer} {}", case["why"]);
        if counted {
            assert!(
                !count(&flip(receipt)),
                "tampered {producer} {}",
                case["why"]
            );
        }
    }
}

#[test]
fn wire02_encodings() {
    let doc = doc();
    let key = unhex(&doc["encoding_producer"]);
    let cases = doc["encodings"].as_array().unwrap();
    assert_eq!(cases.len(), 19);
    for case in cases {
        let got = verify_wire02_checkpoint(&unhex(&case["cose_hex"]), &key);
        assert_eq!(
            got.is_ok(),
            case["accepted"].as_bool().unwrap(),
            "{}: {:?}",
            case["why"],
            got.err().map(|e| e.to_string())
        );
    }
}
