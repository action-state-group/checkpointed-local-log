//! Counting Receipts and the current checkpoint wire form
//! (receipt-continuity-vectors, cll-02-vectors).

use cll::continuity::{
    count_receipts, ContinuityPolicy, ContinuityReceipt, ContinuityService, CLL_CONTINUITY_LABEL,
};
use cll::wire02::verify_wire02_checkpoint;
use serde_json::Value;

fn read(name: &str) -> Value {
    let path = format!("{}/../../{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn vectors() -> Value {
    read("receipt-continuity-vectors/vectors.json")
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap()
}

fn unhex(value: &Value) -> Vec<u8> {
    hex::decode(text(value)).unwrap()
}

fn key(value: &Value) -> [u8; 32] {
    unhex(value).try_into().unwrap()
}

fn services(v: &Value) -> Vec<ContinuityService> {
    v["services"]
        .as_object()
        .unwrap()
        .iter()
        .filter(|(_, s)| s["configured"].as_bool().unwrap())
        .map(|(id, s)| ContinuityService {
            service_id: id.clone(),
            public_key: unhex(&s["public_key"]),
        })
        .collect()
}

fn policy(v: &Value, case: &Value) -> ContinuityPolicy {
    let p = case.get("policy").unwrap_or(&v["policy"]);
    ContinuityPolicy {
        allowance: p["allowance"].as_u64().unwrap(),
        max_cadence: p["max_cadence"].as_u64().unwrap(),
        default_cadence: p["default_cadence"].as_u64().unwrap(),
    }
}

fn cose(v: &Value, name: &Value) -> Vec<u8> {
    unhex(&v["checkpoints"][text(name)]["cose_hex"])
}

#[test]
fn counting_vectors() {
    let v = vectors();
    let producer = key(&v["conventions"]["producer_key"]);
    let cases = v["counting"].as_array().unwrap();
    assert_eq!(cases.len(), 48);
    for case in cases {
        let (service, receipt) = (text(&case["service"]), unhex(&case["receipt_hex"]));
        let result = count_receipts(
            &cose(&v, &case["checkpoint"]),
            &[ContinuityReceipt {
                service_id: service,
                receipt: &receipt,
            }],
            &services(&v),
            &policy(&v, case),
            &producer,
            case["now"].as_i64().unwrap(),
        )
        .unwrap();
        let counted = case["counted"].as_bool().unwrap();
        assert_eq!(
            result.counted.contains(service),
            counted,
            "{}: {:?}",
            case["id"],
            result.refused
        );
        assert_eq!(result.refused.is_empty(), counted, "{}", case["id"]);
    }
}

#[test]
fn counting_sets() {
    let v = vectors();
    let producer = key(&v["conventions"]["producer_key"]);
    let cases = v["sets"].as_array().unwrap();
    assert!(!cases.is_empty());
    for case in cases {
        let bytes: Vec<(String, Vec<u8>)> = case["receipts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| (text(&r["service"]).to_string(), unhex(&r["receipt_hex"])))
            .collect();
        let receipts: Vec<ContinuityReceipt> = bytes
            .iter()
            .map(|(id, receipt)| ContinuityReceipt {
                service_id: id,
                receipt,
            })
            .collect();
        let result = count_receipts(
            &cose(&v, &case["checkpoint"]),
            &receipts,
            &services(&v),
            &policy(&v, case),
            &producer,
            case["now"].as_i64().unwrap(),
        )
        .unwrap();
        let mut want: Vec<&str> = case["counted_services"]
            .as_array()
            .unwrap()
            .iter()
            .map(text)
            .collect();
        want.sort_unstable();
        assert_eq!(
            result
                .counted
                .iter()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            want,
            "{}",
            case["id"]
        );
    }
}

#[test]
fn label_is_the_vectors_placeholder() {
    assert!(text(&vectors()["conventions"]["label"]).contains(&CLL_CONTINUITY_LABEL.to_string()));
}

#[test]
fn wire02_accepts_and_rejects_the_continuity_checkpoints() {
    let v = vectors();
    let producer = key(&v["conventions"]["producer_key"]);
    for name in ["cp1", "cp2", "cp4"] {
        let cp = verify_wire02_checkpoint(&cose(&v, &name.into()), &producer).unwrap();
        assert_eq!(
            hex::encode(cp.digest),
            text(&v["checkpoints"][name]["digest"])
        );
    }
    let case = v["counting"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "neg-checkpoint-fails-its-checks")
        .unwrap();
    let error = verify_wire02_checkpoint(&cose(&v, &case["checkpoint"]), &producer).unwrap_err();
    assert!(error.to_string().contains("consistency_proof"), "{error}");
    assert!(verify_wire02_checkpoint(&cose(&v, &"cp1".into()), &[0u8; 32]).is_err());
}

#[test]
fn wire02_cll02_vectors() {
    let v = read("cll-02-vectors/vectors.json");
    let producer = key(&v["kid"]);
    let checkpoints = v["checkpoints"].as_array().unwrap();
    assert_eq!(checkpoints.len(), 4);
    for cp in checkpoints {
        verify_wire02_checkpoint(&unhex(&cp["cose_hex"]), &producer)
            .unwrap_or_else(|e| panic!("{}: {e}", cp["id"]));
    }
    // The other two negatives are the service's continuity state.
    let single: Vec<&Value> = v["negative"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|n| {
            n["id"] != "fail-registration-not-continuous"
                && n["id"] != "sub-per-checkpoint-is-first-seen"
        })
        .collect();
    assert_eq!(single.len(), 13);
    for case in single {
        assert!(
            verify_wire02_checkpoint(&unhex(&case["cose_hex"]), &producer).is_err(),
            "{}",
            case["id"]
        );
    }
}

#[test]
fn wire02_ignores_an_unknown_float_claim() {
    // cp1 with one more claim, signed again with the vectors' producer key, a
    // public fixture of their generator.
    use coset::cbor::value::Value as Cbor;
    use ed25519_dalek::{Signer, SigningKey};

    let v = vectors();
    let statement = cose(&v, &"cp1".into());
    let Cbor::Tag(18, body) = coset::cbor::de::from_reader(statement.as_slice()).unwrap() else {
        panic!("not a COSE_Sign1")
    };
    let mut parts = body.into_array().unwrap();
    let protected = parts[0].as_bytes().unwrap().clone();
    let claims: Cbor =
        coset::cbor::de::from_reader(parts[2].as_bytes().unwrap().as_slice()).unwrap();
    let mut claims = claims.into_map().unwrap();
    // The shortest name, so first in deterministic order.
    claims.insert(0, (Cbor::Text("x".into()), Cbor::Float(1.5)));
    let mut payload = Vec::new();
    coset::cbor::ser::into_writer(&Cbor::Map(claims), &mut payload).unwrap();
    let mut signed = Vec::new();
    coset::cbor::ser::into_writer(
        &Cbor::Array(vec![
            Cbor::Text("Signature1".into()),
            Cbor::Bytes(protected),
            Cbor::Bytes(Vec::new()),
            Cbor::Bytes(payload.clone()),
        ]),
        &mut signed,
    )
    .unwrap();
    let signature = SigningKey::from_bytes(&[7; 32]).sign(&signed);
    parts[2] = Cbor::Bytes(payload);
    parts[3] = Cbor::Bytes(signature.to_bytes().to_vec());
    let mut changed = Vec::new();
    coset::cbor::ser::into_writer(&Cbor::Tag(18, Box::new(Cbor::Array(parts))), &mut changed)
        .unwrap();
    verify_wire02_checkpoint(&changed, &key(&v["conventions"]["producer_key"])).unwrap();
}

/// The -04 form judges the unprotected header as the -01 form does
/// (checkpointed-local-log#346); the statement verifies whatever it holds.
#[test]
fn wire02_unprotected_header_vectors() {
    let v = vectors();
    let producer = key(&v["conventions"]["producer_key"]);
    let cases = v["unprotected_header"].as_array().unwrap();
    assert!(!cases.is_empty());
    for case in cases {
        let verdict = verify_wire02_checkpoint(&unhex(&case["statement_hex"]), &producer);
        assert_eq!(
            verdict.is_ok(),
            case["accepted"].as_bool().unwrap(),
            "{}: {verdict:?}",
            case["id"]
        );
    }
}
