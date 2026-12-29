//! `mmr-sha384-vectors/`: the MMR_SHA384 log (CLL -05, "The Log Structure")
//! rebuilt with `LogNodes`, node for node, and every inclusion and
//! consistency proof of it verified; a SHA-256 accumulator never verifies in
//! its place.

use cll::mmr::{
    pos_to_leaf_index, verify_consistency_with, verify_inclusion_with, LeafFormat, LogHash,
    LogNodes,
};
use serde_json::Value;

fn vectors() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../mmr-sha384-vectors/vectors.json"
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn bytes(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().unwrap()).unwrap()
}

fn built() -> (Value, LogNodes) {
    let vectors = vectors();
    let mut tree = LogNodes::new(LogHash::Sha384);
    for leaf in vectors["log"]["leaves"].as_array().unwrap() {
        let added = tree.append(&bytes(&leaf["entry_digest"])).unwrap();
        assert_eq!(added[0], bytes(&leaf["leaf_value"]), "{leaf}");
    }
    (vectors, tree)
}

#[test]
fn the_log_is_rebuilt_node_for_node() {
    let (vectors, tree) = built();
    let log = &vectors["log"];
    assert_eq!(vectors["hash"]["name"], "SHA-384");
    assert_eq!(tree.size(), log["mmr_size"].as_u64().unwrap());
    let nodes: Vec<Vec<u8>> = log["nodes"].as_array().unwrap().iter().map(bytes).collect();
    assert_eq!(tree.nodes(), nodes.as_slice());
    let peaks = tree.peaks_at(tree.size()).unwrap();
    let accumulator: Vec<Vec<u8>> = log["accumulator"]
        .as_array()
        .unwrap()
        .iter()
        .map(bytes)
        .collect();
    assert_eq!(peaks, accumulator);
    assert_eq!(peaks.concat(), bytes(&log["commitment"]));
    assert_eq!(
        LogHash::Sha384
            .split_commitment(&bytes(&log["commitment"]))
            .unwrap(),
        accumulator
    );
    // The stored nodes make the same tree, and a changed one is refused.
    assert_eq!(
        LogNodes::from_nodes(LogHash::Sha384, nodes.clone()).unwrap(),
        tree
    );
    let mut tampered = nodes.clone();
    tampered[2][0] ^= 1;
    assert!(LogNodes::from_nodes(LogHash::Sha384, tampered).is_err());
    let mut narrow = nodes;
    narrow[0].truncate(32);
    assert!(LogNodes::from_nodes(LogHash::Sha384, narrow).is_err());
}

#[test]
fn every_inclusion_and_consistency_proof_verifies() {
    let (vectors, tree) = built();
    let size = tree.size();
    let root = LogHash::Sha384.root_from_peaks(&tree.peaks_at(size).unwrap());
    for leaf in vectors["log"]["leaves"].as_array().unwrap() {
        let index = leaf["leaf"].as_u64().unwrap();
        let entry = bytes(&leaf["entry_digest"]);
        let proof = tree.inclusion_proof(index, size).unwrap();
        assert!(verify_inclusion_with(
            LogHash::Sha384,
            LeafFormat::Mmr01,
            &root,
            size,
            index,
            &entry,
            &proof
        ));
        // An MMR_SHA384 log has no cll-02 leaf.
        assert!(!verify_inclusion_with(
            LogHash::Sha384,
            LeafFormat::Cll02,
            &root,
            size,
            index,
            &entry,
            &proof
        ));
        // The same proof does not hold for another entry, or as SHA-256.
        let mut other = entry.clone();
        other[0] ^= 1;
        assert!(!verify_inclusion_with(
            LogHash::Sha384,
            LeafFormat::Mmr01,
            &root,
            size,
            index,
            &other,
            &proof
        ));
        assert!(!verify_inclusion_with(
            LogHash::Sha256,
            LeafFormat::Mmr01,
            &root,
            size,
            index,
            &entry,
            &proof
        ));
    }
    for case in vectors["log"]["consistency"].as_array().unwrap() {
        let old = case["tree_size_1"].as_u64().unwrap();
        assert_eq!(case["tree_size_2"].as_u64().unwrap(), size);
        let old_peaks: Vec<Vec<u8>> = case["accumulator_1"]
            .as_array()
            .unwrap()
            .iter()
            .map(bytes)
            .collect();
        assert_eq!(tree.peaks_at(old).unwrap(), old_peaks);
        let proof = tree.consistency_proof(old, size).unwrap();
        let old_root = LogHash::Sha384.root_from_peaks(&old_peaks);
        assert!(verify_consistency_with(
            LogHash::Sha384,
            &old_root,
            old,
            &root,
            size,
            &proof
        ));
        assert!(!verify_consistency_with(
            LogHash::Sha256,
            &old_root,
            old,
            &root,
            size,
            &proof
        ));
    }
}

/// The negatives that swap in a SHA-256 accumulator: each fails on node size.
#[test]
fn a_sha256_accumulator_never_verifies_as_sha384() {
    let (vectors, tree) = built();
    let size = tree.size();
    let root = LogHash::Sha384.root_from_peaks(&tree.peaks_at(size).unwrap());
    let mut seen = 0;
    for case in vectors["negatives"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        let (field, old) = match id {
            "fail-mixed-accumulator-1-sha256" => ("accumulator_1", true),
            "fail-sha256-trusted-accumulator-2" => ("trusted_accumulator_2", false),
            _ => continue,
        };
        seen += 1;
        let old_size = case["tree_size_1"].as_u64().unwrap();
        let mut proof = tree.consistency_proof(old_size, size).unwrap();
        let peaks: Vec<String> = case[field]
            .as_array()
            .unwrap()
            .iter()
            .map(|peak| peak.as_str().unwrap().to_owned())
            .collect();
        assert!(peaks.iter().all(|peak| peak.len() == 64), "{id}");
        let old_root = LogHash::Sha384.root_from_peaks(&tree.peaks_at(old_size).unwrap());
        if old {
            proof.old_peaks = peaks;
        } else {
            proof.new_peaks = peaks;
        }
        assert!(
            !verify_consistency_with(LogHash::Sha384, &old_root, old_size, &root, size, &proof),
            "{id}"
        );
    }
    assert_eq!(seen, 2);
}

/// Leaf 20 of 21 is a peak by itself (node 38): its proof has no path, so only
/// computing the leaf value from the entry and the index refuses a wrong one.
#[test]
fn an_empty_path_does_not_take_a_supplied_leaf_value() {
    let (vectors, tree) = built();
    let size = tree.size();
    let root = LogHash::Sha384.root_from_peaks(&tree.peaks_at(size).unwrap());
    let proof = tree.inclusion_proof(20, size).unwrap();
    assert!(proof.witness.is_empty());
    let entry = bytes(&vectors["log"]["leaves"][20]["entry_digest"]);
    let leaf = bytes(&vectors["log"]["leaves"][20]["leaf_value"]);
    let verify = |index: u64, value: &[u8]| {
        let mut claimed = proof.clone();
        claimed.leaf_index = index;
        verify_inclusion_with(
            LogHash::Sha384,
            LeafFormat::Mmr01,
            &root,
            size,
            index,
            value,
            &claimed,
        )
    };
    assert!(verify(20, &entry));
    assert!(!verify(20, &leaf));
    assert!((0..20).all(|index| !verify(index, &entry)));
}

/// The vectors' two negatives with an empty path: the supplied `leaf_value`
/// reaches the accumulator, and the one computed from `entry_digest` and
/// `index` does not. With no path the included value is the leaf value itself.
#[test]
fn the_supplied_leaf_negatives_are_refused() {
    let (vectors, tree) = built();
    let size = tree.size();
    let root = LogHash::Sha384.root_from_peaks(&tree.peaks_at(size).unwrap());
    let mut seen = 0;
    for case in vectors["negatives"].as_array().unwrap() {
        if case["entry_digest"].is_null() {
            continue;
        }
        seen += 1;
        let id = case["id"].as_str().unwrap();
        let index = case["index"].as_u64().unwrap();
        // `[index, []]`: the proof has no path.
        let content = bytes(&case["inclusion_proof_content"]);
        assert_eq!(
            (content[0], content[content.len() - 1]),
            (0x82, 0x80),
            "{id}"
        );
        let accumulator: Vec<Vec<u8>> = case["trusted_accumulator"]
            .as_array()
            .unwrap()
            .iter()
            .map(bytes)
            .collect();
        assert!(accumulator.contains(&bytes(&case["leaf_value"])), "{id}");
        let leaf = LogHash::Sha384.entry_leaf(index, &bytes(&case["entry_digest"]));
        assert!(!accumulator.contains(&leaf), "{id}");
        // Where the case's node index is a leaf (38), the library refuses the
        // same entry there, with the proof of that leaf, which has no path.
        // Index 37 is an interior node: the library's proofs name leaves only.
        match pos_to_leaf_index(index) {
            Ok(leaf_index) => {
                assert_eq!(leaf_index, 20, "{id}");
                let proof = tree.inclusion_proof(leaf_index, size).unwrap();
                assert!(proof.witness.is_empty(), "{id}");
                assert!(
                    !verify_inclusion_with(
                        LogHash::Sha384,
                        LeafFormat::Mmr01,
                        &root,
                        size,
                        leaf_index,
                        &bytes(&case["entry_digest"]),
                        &proof,
                    ),
                    "{id}"
                );
            }
            Err(_) => assert_eq!(index, 37, "{id}"),
        }
        assert_eq!(case["expect"], "inclusion-mismatch", "{id}");
    }
    assert_eq!(seen, 2);
}
