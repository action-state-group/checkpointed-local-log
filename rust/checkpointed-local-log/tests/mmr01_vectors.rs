//! Runs `mmr-profile-01-vectors/vectors.json` (draft-ietf-scitt-receipts-mmr-profile-01)
//! against this crate. Every log is rebuilt with `mmr::add_leaf` over
//! `profile01::leaf_value`, and every recorded byte is compared: leaf values,
//! node values, peaks, the accumulator, inclusion paths and their CBOR, the
//! peak each path implies, and the consistency paths and right-peaks.

use cll::mmr::{
    add_leaf, consistency_proof, inclusion_proof, leaf_count, leaf_hash, peaks, Hash,
    MemoryNodeStore, MmrError, NodeReader,
};
use cll::profile01::{
    decode_inclusion_proof, encode_inclusion_proof, included_peak, leaf_value,
    InclusionProofContent,
};
use serde_json::Value;
use std::path::Path;

fn vectors() -> Value {
    let path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../mmr-profile-01-vectors/vectors.json");
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn hex32(s: &str) -> Hash {
    hex::decode(s).unwrap().try_into().unwrap()
}

fn bytes(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array()
        .unwrap()
        .iter()
        .map(|x| x.as_str().unwrap().to_string())
        .collect()
}

fn hashes(v: &Value) -> Vec<Hash> {
    strings(v).iter().map(|s| hex32(s)).collect()
}

fn u(v: &Value) -> u64 {
    v.as_u64().unwrap()
}

fn build(log: &Value) -> MemoryNodeStore {
    let mut store = MemoryNodeStore::new();
    for leaf in log["leaves"].as_array().unwrap() {
        let index = store.size();
        assert_eq!(index, u(&leaf["index"]));
        let value = leaf_value(
            index,
            &bytes(&leaf["ts_leaf_data"]),
            &hex32(leaf["entry_digest"].as_str().unwrap()),
        )
        .unwrap();
        assert_eq!(hex::encode(value), leaf["leaf_value"].as_str().unwrap());
        add_leaf(&mut store, value).unwrap();
    }
    store
}

fn logs(v: &Value) -> &Vec<Value> {
    v["logs"].as_array().unwrap()
}

#[test]
fn appendix_a_leaf_values() {
    let v = vectors();
    let cases = v["appendix_a"].as_array().unwrap();
    assert!(!cases.is_empty());
    for case in cases {
        let got = leaf_value(
            u(&case["index"]),
            &bytes(&case["ts_leaf_data"]),
            &hex32(case["entry_digest"].as_str().unwrap()),
        )
        .unwrap();
        assert_eq!(hex::encode(got), case["leaf_value"].as_str().unwrap());
    }
}

#[test]
fn log_nodes_peaks_and_accumulator() {
    let v = vectors();
    for log in logs(&v) {
        let name = log["name"].as_str().unwrap();
        let store = build(log);
        let size = store.size();
        assert_eq!(size, u(&log["mmr_size"]), "{name}");
        let nodes: Vec<String> = (0..size).map(|i| hex::encode(store.node(i))).collect();
        assert_eq!(nodes, strings(&log["nodes"]), "{name}");
        let pks = if size > 0 {
            peaks(size).unwrap()
        } else {
            vec![]
        };
        let want_peaks: Vec<u64> = log["peaks"].as_array().unwrap().iter().map(u).collect();
        assert_eq!(pks, want_peaks, "{name}");
        let acc: Vec<Hash> = pks.iter().map(|&p| store.node(p)).collect();
        let acc_hex: Vec<String> = acc.iter().map(hex::encode).collect();
        assert_eq!(acc_hex, strings(&log["accumulator"]), "{name}");
        assert_eq!(
            hex::encode(acc.concat()),
            log["commitment"].as_str().unwrap(),
            "{name}"
        );
        let lc = if size > 0 {
            leaf_count(size).unwrap()
        } else {
            0
        };
        assert_eq!(lc, u(&log["leaf_count"]), "{name}");
        if let Some(root) = log.get("root") {
            assert_eq!(acc_hex, vec![root.as_str().unwrap().to_string()], "{name}");
        }
    }
}

#[test]
fn inclusion_paths_cbor_and_peaks() {
    let v = vectors();
    let mut checked = 0;
    for log in logs(&v) {
        let name = log["name"].as_str().unwrap();
        let store = build(log);
        let leaves = log["leaves"].as_array().unwrap();
        for want in log["inclusion"].as_array().unwrap() {
            let index = u(&want["index"]);
            let leaf = leaves.iter().find(|l| u(&l["index"]) == index).unwrap();
            let proof = inclusion_proof(&store, u(&leaf["leaf"]), u(&log["mmr_size"])).unwrap();
            assert_eq!(proof.witness, strings(&want["inclusion_path"]), "{name}");
            let path = hashes(&want["inclusion_path"]);
            let ts = bytes(&leaf["ts_leaf_data"]);
            let content = encode_inclusion_proof(index, &path, &ts).unwrap();
            assert_eq!(
                hex::encode(&content),
                want["inclusion_proof_content"].as_str().unwrap(),
                "{name} index {index}"
            );
            assert_eq!(
                decode_inclusion_proof(&content).unwrap(),
                InclusionProofContent {
                    index,
                    path: path.clone(),
                    ts_leaf_data: ts,
                }
            );
            let peak =
                included_peak(index, &hex32(leaf["leaf_value"].as_str().unwrap()), &path).unwrap();
            assert_eq!(hex::encode(peak), want["peak"].as_str().unwrap(), "{name}");
            assert_eq!(peak, store.node(u(&want["peak_index"])), "{name}");
            checked += 1;
        }
    }
    assert!(checked > 0);
}

#[test]
fn consistency_paths_and_right_peaks() {
    let v = vectors();
    let mut checked = 0;
    for log in logs(&v) {
        let name = log["name"].as_str().unwrap();
        let store = build(log);
        let accumulator = strings(&log["accumulator"]);
        for want in log["consistency"].as_array().unwrap() {
            let (a, b) = (u(&want["tree_size_1"]), u(&want["tree_size_2"]));
            let proof = consistency_proof(&store, a, b).unwrap();
            let paths: Vec<Vec<String>> = want["consistency_paths"]
                .as_array()
                .unwrap()
                .iter()
                .map(strings)
                .collect();
            assert_eq!(proof.witness, paths, "{name} {a}->{b}");
            let right = strings(&want["right_peaks"]);
            assert_eq!(
                proof.new_peaks[proof.new_peaks.len() - right.len()..].to_vec(),
                right,
                "{name} {a}->{b}"
            );
            // Each origin peak reaches a target peak along its consistency path.
            let old = hashes(&want["accumulator_1"]);
            let origin = peaks(a).unwrap();
            assert_eq!(origin.len(), old.len());
            assert_eq!(origin.len(), paths.len());
            for ((&peak_index, value), path) in origin.iter().zip(&old).zip(&paths) {
                let path: Vec<Hash> = path.iter().map(|s| hex32(s)).collect();
                let reached = included_peak(peak_index, value, &path).unwrap();
                assert!(
                    accumulator.contains(&hex::encode(reached)),
                    "{name} {a}->{b}"
                );
            }
            checked += 1;
        }
    }
    assert!(checked > 0);
}

#[test]
fn leaf_value_commits_position_and_ts_leaf_data() {
    let digest = [0u8; 32];
    let base = leaf_value(0, b"", &digest).unwrap();
    assert_ne!(base, leaf_value(1, b"", &digest).unwrap());
    assert_ne!(base, leaf_value(0, b"\x00", &digest).unwrap());
    // Not the CLL-03 leaf (no position, no ts-leaf-data digest).
    assert_ne!(base, leaf_hash(&digest));
}

fn is_invalid<T: std::fmt::Debug>(r: Result<T, MmrError>) -> bool {
    matches!(r, Err(MmrError::InvalidArgument(_)))
}

#[test]
fn argument_errors() {
    let zero = [0u8; 32];
    // Negative, bool, short and text arguments are excluded by the types.
    assert!(is_invalid(leaf_value(u64::MAX, b"", &zero)));
    assert!(is_invalid(included_peak(u64::MAX, &zero, &[])));
    assert!(is_invalid(included_peak(0, &zero, &[zero; 63])));
    assert!(is_invalid(encode_inclusion_proof(u64::MAX, &[], b"")));
    // A path the bound allows whose parent index would pass u64::MAX.
    assert!(is_invalid(included_peak(u64::MAX - 1, &zero, &[zero])));
}

#[test]
fn decode_refuses() {
    let z31 = "00".repeat(31);
    let cases: Vec<(&str, String)> = vec![
        ("path-not-an-array", "8200".into()),
        ("trailing-byte", "82008000".into()),
        ("one-element", "8100".into()),
        ("four-elements", "84008041aa41bb".into()),
        ("negative-index", "822080".into()),
        ("non-shortest-index", "82180080".into()),
        ("non-shortest-array", "98020080".into()),
        ("truncated-sibling", format!("8200815820{z31}")),
        ("31-byte-sibling", format!("820081581f{z31}")),
        ("empty-ts-leaf-data-present", "83008040".into()),
        ("text-ts-leaf-data", "83008060".into()),
        ("map", "a0".into()),
        ("indefinite-array", "9f0080ff".into()),
        ("empty", "".into()),
        ("path-too-long", "8200983f".into()),
    ];
    for (id, blob) in cases {
        let blob = hex::decode(&blob).unwrap();
        assert!(is_invalid(decode_inclusion_proof(&blob)), "{id}");
    }
}

#[test]
fn decode_refuses_path_longer_than_the_index_allows() {
    // Index 6 has height 2, so 61 siblings exceed 62 even though 61 alone fits.
    let mut blob = hex::decode("8206983d").unwrap();
    for _ in 0..61 {
        blob.extend_from_slice(&[0x58, 0x20]);
        blob.extend_from_slice(&[0u8; 32]);
    }
    assert!(is_invalid(decode_inclusion_proof(&blob)));
    // The same path at a leaf index (height 0) is within the bound.
    blob[1] = 0x00;
    assert_eq!(decode_inclusion_proof(&blob).unwrap().path.len(), 61);
}

#[test]
fn decode_accepts_ts_leaf_data() {
    let blob = hex::decode("83078049010102030405060708").unwrap();
    assert_eq!(
        decode_inclusion_proof(&blob).unwrap(),
        InclusionProofContent {
            index: 7,
            path: vec![],
            ts_leaf_data: hex::decode("010102030405060708").unwrap(),
        }
    );
}
