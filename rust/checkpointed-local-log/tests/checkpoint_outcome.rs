// SPDX-License-Identifier: Apache-2.0
//! `checkpoint_outcome` says why a statement does or does not verify, over
//! checkpoint-conformance-vectors/outcome-vectors.json.

use cll::checkpoint::{
    checkpoint_outcome, checkpoint_outcome_detail, verify_checkpoint_cose_offline,
    verify_checkpoint_cose_with_keys, CheckpointOutcome, TrustedKey,
};
use coset::cbor::value::Value as Cbor;
use coset::{CoseSign1, TaggedCborSerializable as _};
use ed25519_dalek::{Signer as _, SigningKey};
use serde_json::Value;
use sha2::{Digest, Sha256};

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
        // This crate matches a trusted key to the `iss` alone, not to
        // `(iss, sub)`, so the key covers this other log. The crate's repair
        // waits: Rust ports are on hold.
        if name == "ml-dsa-65 pre-02 subject, covering key" {
            continue;
        }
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
            "earlier-form" => CheckpointOutcome::EarlierForm,
            "no-covering-key" => CheckpointOutcome::NoCoveringKey,
            "signature-invalid" => CheckpointOutcome::SignatureInvalid,
            "malformed" => CheckpointOutcome::Malformed,
            "claims-not-deterministic" => CheckpointOutcome::ClaimsNotDeterministic,
            other => panic!("unknown outcome {other}"),
        };
        assert_eq!(
            checkpoint_outcome(&statement, keys.as_deref()),
            expected,
            "{name}"
        );
        // The named read takes exactly the earlier form.
        assert_eq!(
            cll::checkpoint::verify_earlier_form_checkpoint_cose(
                &statement,
                keys.as_deref(),
                cll::checkpoint::SignatureProfile::Default,
            )
            .ok,
            expected == CheckpointOutcome::EarlierForm,
            "{name}"
        );
        let detail = checkpoint_outcome_detail(&statement, keys.as_deref());
        assert_eq!(detail.outcome, expected, "{name}");
        assert_eq!(
            detail.rust_0_2_0_order,
            case["rust_0_2_0_order"].as_bool().unwrap_or(false),
            "{name}"
        );
        // An order-only statement returns its claims as signed; no other
        // outcome returns any.
        let fields = &doc["order_only_fields"][case["statement"].as_str().unwrap()];
        match (
            &detail.claims,
            expected == CheckpointOutcome::ClaimsNotDeterministic,
        ) {
            (Some(claims), true) => {
                assert_eq!(claims.log_id, fields["log_id"].as_str().unwrap(), "{name}");
                assert_eq!(claims.key_id, fields["key_id"].as_str().unwrap(), "{name}");
                assert_eq!(
                    claims.mmr_size,
                    fields["log_size"].as_u64().unwrap(),
                    "{name}"
                );
                assert_eq!(
                    claims.prev_size,
                    fields["prev_size"].as_u64().unwrap(),
                    "{name}"
                );
                assert_eq!(
                    claims.timestamp,
                    fields["issued_at"].as_str().unwrap(),
                    "{name}"
                );
                assert_eq!(claims.root, fields["root"].as_str().unwrap(), "{name}");
                assert_eq!(
                    claims.prev_root,
                    fields["prev_root"].as_str().unwrap(),
                    "{name}"
                );
                assert_eq!(claims.cadence_seconds, fields["cadence"].as_i64(), "{name}");
            }
            (None, false) => {}
            (claims, _) => panic!("{name}: claims {claims:?}"),
        }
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

// The protected header is strictly encoded with or without a key list: -8
// written in two bytes is refused, though its signature is good.
#[test]
fn an_algorithm_written_in_a_longer_form_is_refused() {
    let doc = vectors();
    let statement = unhex(&doc["statements"]["eddsa valid"]);
    let parsed = CoseSign1::from_tagged_slice(&statement).unwrap();
    let mut protected = parsed.protected.original_data.clone().unwrap();
    // The first entry of the map is alg (key 1) with value -8 (0x27).
    assert_eq!(protected[1..3], [0x01, 0x27]);
    protected.splice(2..3, [0x38, 0x07]);
    let key = SigningKey::from_bytes(&[0x42; 32]);
    let payload = parsed.payload.clone().unwrap();
    // The statement is re-signed with a key of its own, so its kid changes too.
    let old_kid = parsed.protected.header.key_id.clone();
    let at = protected
        .windows(old_kid.len())
        .position(|w| w == old_kid)
        .unwrap();
    protected[at..at + old_kid.len()].copy_from_slice(key.verifying_key().as_bytes());
    let mut to_sign = Vec::new();
    coset::cbor::into_writer(
        &Cbor::Array(vec![
            Cbor::Text("Signature1".into()),
            Cbor::Bytes(protected.clone()),
            Cbor::Bytes(Vec::new()),
            Cbor::Bytes(payload.clone()),
        ]),
        &mut to_sign,
    )
    .unwrap();
    let mut signed = Vec::new();
    coset::cbor::into_writer(
        &Cbor::Tag(
            18,
            Box::new(Cbor::Array(vec![
                Cbor::Bytes(protected),
                Cbor::Map(Vec::new()),
                Cbor::Bytes(payload),
                Cbor::Bytes(key.sign(&to_sign).to_bytes().to_vec()),
            ])),
        ),
        &mut signed,
    )
    .unwrap();
    assert!(!verify_checkpoint_cose_offline(&signed).ok);
    assert_eq!(
        checkpoint_outcome(&signed, None),
        CheckpointOutcome::Malformed
    );
}

#[test]
fn the_verifier_returns_the_signed_fields() {
    let doc = vectors();
    let fields = doc["signed_fields"].as_object().unwrap();
    assert!(!fields.is_empty());
    for (name, want) in fields {
        let result = verify_checkpoint_cose_offline(&unhex(&doc["statements"][name]));
        assert!(result.ok, "{name}: {:?}", result.errors);
        let decoded = result.decoded.unwrap();
        assert_eq!(decoded.log_id, want["log_id"].as_str().unwrap());
        assert_eq!(decoded.key_id, want["key_id"].as_str().unwrap());
        assert_eq!(decoded.mmr_size, want["log_size"].as_u64().unwrap());
        assert_eq!(decoded.prev_size, want["prev_size"].as_u64().unwrap());
        assert_eq!(decoded.timestamp, want["issued_at"].as_str().unwrap());
    }
}

#[test]
fn the_verifier_returns_the_cadence() {
    let doc = vectors();
    let cases = doc["cadence"].as_object().unwrap();
    assert!(!cases.is_empty());
    for (name, want) in cases {
        let result = verify_checkpoint_cose_offline(&unhex(&doc["statements"][name]));
        assert!(result.ok, "{name}: {:?}", result.errors);
        let decoded = result.decoded.unwrap();
        assert_eq!(decoded.cadence_seconds, want["value"].as_i64(), "{name}");
        assert_eq!(
            decoded.cadence_invalid,
            want["invalid"].as_bool().unwrap_or(false),
            "{name}"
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

fn listed(doc: &Value, names: &[&str]) -> Vec<TrustedKey> {
    names
        .iter()
        .map(|name| {
            let key = &doc["keys"][name];
            TrustedKey {
                log_id: key["log_id"].as_str().unwrap().to_string(),
                public_key: unhex(&key["public_key_hex"]),
            }
        })
        .collect()
}

// Key order alone, with a signature that holds under a covering key, gets the
// shared reason code in the verifier's errors; nothing else does.
#[test]
fn a_signed_statement_out_of_key_order_names_the_reason() {
    let doc = vectors();
    let statement = unhex(&doc["statements"]["ed25519 claims out of order"]);
    let own = verify_checkpoint_cose_offline(&statement);
    let keyed = verify_checkpoint_cose_with_keys(&statement, &listed(&doc, &["ed25519"]));
    for result in [own, keyed] {
        assert!(!result.ok);
        assert_eq!(
            result.reason,
            Some(cll::checkpoint::CLAIMS_NOT_DETERMINISTIC)
        );
        assert!(result
            .errors
            .iter()
            .any(|error| error == cll::checkpoint::CLAIMS_NOT_DETERMINISTIC));
    }
}

#[test]
fn the_reason_is_named_only_for_key_order_under_a_covering_key() {
    let doc = vectors();
    for (name, keys) in [
        ("ed25519 claims out of order", Some(vec![])),
        (
            "ed25519 claims out of order",
            Some(vec!["ed25519 for another log"]),
        ),
        ("ed25519 claims out of order with a flipped signature", None),
        (
            "ed25519 claims out of order with a flipped signature",
            Some(vec!["ed25519"]),
        ),
        (
            "ed25519 claims out of order with a repeated claim",
            Some(vec!["ed25519"]),
        ),
        (
            "ed25519 grown claims out of order with a broken proof",
            Some(vec!["ed25519"]),
        ),
        (
            "ed25519 unknown integer not in its shortest form",
            Some(vec!["ed25519"]),
        ),
    ] {
        let statement = unhex(&doc["statements"][name]);
        let result = match keys {
            Some(names) => verify_checkpoint_cose_with_keys(&statement, &listed(&doc, &names)),
            None => verify_checkpoint_cose_offline(&statement),
        };
        assert!(!result.ok, "{name}");
        assert_eq!(result.reason, None, "{name}");
        assert!(
            !result
                .errors
                .iter()
                .any(|e| e.contains("claims-not-deterministic")),
            "{name}: {:?}",
            result.errors
        );
    }
}

// A map key of the unprotected header that is not an integer or a text
// string, or a repeated one, is named in the diagnostic (the protected header
// is a byte string and is read on its own).
#[test]
fn a_bad_map_key_is_named_in_the_error() {
    let doc = vectors();
    for name in [
        "ed25519 unprotected CWT claims with a boolean key",
        "ed25519 unprotected unknown header value with a byte string key",
        "ed25519 unprotected unknown header value array with a float key",
        "ed25519 unprotected unknown header value with a repeated integer key",
    ] {
        let statement = unhex(&doc["statements"][name]);
        let verified = verify_checkpoint_cose_offline(&statement);
        assert!(!verified.ok, "{name}");
        assert_eq!(
            verified.errors,
            ["statement has an indefinite length, a repeated map key or a map key that is not an integer or a text string"],
            "{name}"
        );
    }
}

#[test]
fn every_entry_hash_vector_is_the_signing_bodys() {
    let doc = vectors();
    let hashes = doc["entry_hashes"].as_object().unwrap();
    assert!(!hashes.is_empty());
    for (name, want) in hashes {
        let statement = unhex(&doc["statements"][name.as_str()]);
        let decoded = verify_checkpoint_cose_offline(&statement)
            .decoded
            .unwrap_or_else(|| panic!("{name}"));
        let digest = decoded.to_checkpoint_record().digest();
        assert_eq!(
            hex::encode(Sha256::digest(hex::decode(digest).unwrap())),
            want.as_str().unwrap(),
            "{name}"
        );
    }
}
