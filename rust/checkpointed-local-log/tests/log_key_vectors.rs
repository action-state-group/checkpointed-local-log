//! The log id and issuer of a checkpoint, by its CWT `iss` and `sub`.

use cll::checkpoint::{
    verify_checkpoint_cose_offline, verify_checkpoint_cose_with_keys, TrustedKey,
};
use serde_json::Value;

fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn log_key_vectors() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../checkpoint-conformance-vectors/log-key-vectors.json"
    );
    let vectors: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let public_key = unhex(vectors["public_key_hex"].as_str().unwrap());
    let cases = vectors["cases"].as_array().unwrap();
    assert!(!cases.is_empty());
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let cose = unhex(case["cose_hex"].as_str().unwrap());
        // The trusted key is the issuer's, whichever log of it this names.
        let keys = [TrustedKey {
            log_id: case["iss"].as_str().unwrap().to_string(),
            public_key: public_key.clone(),
        }];
        for result in [
            verify_checkpoint_cose_offline(&cose),
            verify_checkpoint_cose_with_keys(&cose, &keys),
        ] {
            assert!(result.ok, "{name}: {:?}", result.errors);
            let decoded = result.decoded.unwrap();
            assert_eq!(
                decoded.issuer,
                case["expected"]["issuer"].as_str().unwrap(),
                "{name}"
            );
            assert_eq!(
                decoded.log_id,
                case["expected"]["log_id"].as_str().unwrap(),
                "{name}"
            );
        }
    }
    let log = |name: &Value| {
        let case = cases.iter().find(|c| c["name"] == *name).unwrap();
        case["expected"].clone()
    };
    for pair in vectors["different_logs"].as_array().unwrap() {
        assert_ne!(log(&pair[0]), log(&pair[1]), "{pair}");
    }
}
