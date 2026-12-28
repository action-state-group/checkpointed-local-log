//! The CNSA 2.0 counting cases of receipt-continuity-vectors, and every
//! checkpoint of cll-03-signature-vectors on the wire-form path under its
//! profile.
use cll::checkpoint::SignatureProfile;
use cll::continuity::{
    count_receipts_with_profile, ContinuityPolicy, ContinuityReceipt, ContinuityService,
};
use cll::wire02::verify_wire02_checkpoint_with_profile;
use serde_json::Value;

fn read(path: &str) -> Value {
    let path = format!("{}/../../{path}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn bytes(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

fn profile(v: &Value) -> SignatureProfile {
    match v.as_str().unwrap() {
        "cnsa2" => SignatureProfile::Cnsa2,
        "default" => SignatureProfile::Default,
        other => panic!("profile {other}"),
    }
}

#[test]
fn cnsa2_counting_vectors() {
    let v = read("receipt-continuity-vectors/vectors.json");
    let services: Vec<ContinuityService> = v["services"]
        .as_object()
        .unwrap()
        .iter()
        .filter(|(_, s)| s["configured"] == true)
        .map(|(id, s)| ContinuityService {
            service_id: id.clone(),
            public_key: bytes(&s["public_key"]),
        })
        .collect();
    let number = |name: &str| v["policy"][name].as_u64().unwrap();
    let policy = ContinuityPolicy {
        allowance: number("allowance"),
        max_cadence: number("max_cadence"),
        default_cadence: number("default_cadence"),
    };
    let cases = v["cnsa2_counting"].as_array().unwrap();
    assert_eq!(cases.len(), 9);
    for case in cases {
        let id = case["id"].as_str().unwrap();
        let raw: Vec<(String, Vec<u8>)> = case["receipts"]
            .as_array()
            .unwrap()
            .iter()
            .map(|r| {
                (
                    r["service"].as_str().unwrap().into(),
                    bytes(&r["receipt_hex"]),
                )
            })
            .collect();
        let receipts: Vec<ContinuityReceipt<'_>> = raw
            .iter()
            .map(|(service_id, receipt)| ContinuityReceipt {
                service_id,
                receipt,
            })
            .collect();
        let result = count_receipts_with_profile(
            &bytes(&case["checkpoint_hex"]),
            &receipts,
            &services,
            &policy,
            &bytes(&case["producer_key"]),
            case["now"].as_i64().unwrap(),
            profile(&case["profile"]),
        )
        .unwrap();
        let counted: Vec<&str> = result.counted.iter().map(String::as_str).collect();
        let expected: Vec<&str> = case["counted"]
            .as_array()
            .unwrap()
            .iter()
            .map(|c| c.as_str().unwrap())
            .collect();
        assert_eq!(counted, expected, "{id}: {:?}", result.refused);
        let refused = case["refused"].as_array().unwrap();
        assert_eq!(result.refused.len(), refused.len(), "{id}");
        for ((service, reason), want) in result.refused.iter().zip(refused) {
            assert_eq!(service, want[0].as_str().unwrap(), "{id}");
            assert!(
                reason.starts_with(want[1].as_str().unwrap()),
                "{id}: {reason}"
            );
        }
    }
}

#[test]
fn signature_vectors_on_the_wire_form_path() {
    let v = read("cll-03-signature-vectors/vectors.json");
    for case in v["cases"].as_array().unwrap() {
        let key = &case["key"];
        let key = bytes(key.get("pub").unwrap_or(&key["x"]));
        let result = verify_wire02_checkpoint_with_profile(
            &bytes(&case["cose_hex"]),
            &key,
            profile(&case["profile"]),
        );
        assert_eq!(
            result.is_ok(),
            case["expect"] == "valid",
            "{}: {:?}",
            case["id"],
            result.err().map(|e| e.to_string())
        );
    }
}
