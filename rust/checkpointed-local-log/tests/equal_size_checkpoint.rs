//! A checkpoint whose log did not grow (`prev_size == log_size`), CLL -02
//! check 7: it carries no `consistency_proof`, and its `commitment` equals its
//! `prev_commitment`. Also the size and peak-count checks (3 and 4) the
//! verifier applies to every checkpoint, which a proof-free checkpoint does
//! not get from the proof check.

use cll::checkpoint::{
    checkpoint_to_cose, cut_checkpoint, encode_checkpoint_claims, verify_checkpoint_cose_offline,
    CheckpointRecord,
};
use cll::mmr::{
    add_leaf, commitment_object, consistency_proof, leaf_hash, node_count, peaks, root_from_peaks,
    Hash, MemoryNodeStore, NodeReader,
};
use coset::cbor::value::Value as CborValue;
use coset::{CoseSign1, CoseSign1Builder, TaggedCborSerializable};
use ed25519_dalek::SigningKey;

const AT: &str = "2026-12-01T00:00:00Z";

fn store(leaves: u64, salt: u8) -> MemoryNodeStore {
    let mut nodes = MemoryNodeStore::default();
    for i in 0..leaves {
        add_leaf(&mut nodes, leaf_hash(&[i as u8 ^ salt; 32])).unwrap();
    }
    nodes
}

fn peak_hashes(nodes: &MemoryNodeStore, size: u64) -> Vec<Hash> {
    peaks(size)
        .unwrap()
        .into_iter()
        .map(|p| nodes.node(p))
        .collect()
}

fn key() -> SigningKey {
    SigningKey::from_bytes(&[7; 32])
}

fn claims(statement: &[u8]) -> Vec<(CborValue, CborValue)> {
    let payload = CoseSign1::from_tagged_slice(statement)
        .unwrap()
        .payload
        .unwrap();
    coset::cbor::de::from_reader::<CborValue, _>(payload.as_slice())
        .unwrap()
        .into_map()
        .unwrap()
}

fn claim<'a>(claims: &'a [(CborValue, CborValue)], name: &str) -> Option<&'a CborValue> {
    claims
        .iter()
        .find_map(|(k, v)| (k.as_text() == Some(name)).then_some(v))
}

/// `statement` with its payload replaced and re-signed under the same
/// protected header, so only the claims can make the verifier refuse it.
fn with_payload(statement: &[u8], payload: Vec<u8>) -> Vec<u8> {
    let sign1 = CoseSign1::from_tagged_slice(statement).unwrap();
    CoseSign1Builder::new()
        .protected(sign1.protected.header)
        .payload(payload)
        .create_signature(b"", |tbs| {
            ed25519_dalek::Signer::sign(&key(), tbs).to_bytes().to_vec()
        })
        .build()
        .to_tagged_vec()
        .unwrap()
}

/// `statement` with each named claim set to its value (added when absent)
/// or, for `None`, removed; then re-signed.
fn with_claims(statement: &[u8], edits: &[(&str, Option<CborValue>)]) -> Vec<u8> {
    let mut map = claims(statement);
    for (name, value) in edits {
        map.retain(|(k, _)| k.as_text() != Some(name));
        if let Some(v) = value {
            map.push((CborValue::from(*name), v.clone()));
        }
    }
    let mut payload = Vec::new();
    coset::cbor::ser::into_writer(&CborValue::Map(map), &mut payload).unwrap();
    with_payload(statement, payload)
}

fn equal_size_record(nodes: &MemoryNodeStore, size: u64) -> CheckpointRecord {
    cut_checkpoint(nodes, size, size, "log-a", AT, &key())
        .unwrap()
        .record
}

fn refused(statement: &[u8], why: &str) {
    let result = verify_checkpoint_cose_offline(statement);
    assert!(!result.ok, "accepted a checkpoint that {why}");
    assert!(result.decoded.is_none());
    assert_eq!(result.errors.len(), 1, "{:?}", result.errors);
}

#[test]
fn an_equal_size_cut_carries_no_proof_and_repeats_its_commitment() {
    let nodes = store(7, 0);
    let size = node_count(3);
    let cut = cut_checkpoint(&nodes, size, size, "log-a", AT, &key()).unwrap();
    assert_eq!(cut.record.prev_root, cut.record.root);
    let statement = cut.statement.unwrap();

    let map = claims(&statement);
    assert!(claim(&map, "consistency_proof").is_none());
    assert_eq!(
        claim(&map, "commitment").unwrap().as_bytes(),
        claim(&map, "prev_commitment").unwrap().as_bytes()
    );

    let result = verify_checkpoint_cose_offline(&statement);
    assert!(result.ok, "{:?}", result.errors);
    let decoded = result.decoded.unwrap();
    assert_eq!((decoded.prev_size, decoded.mmr_size), (size, size));
    assert!(decoded.consistency_proof.is_none());
    assert_eq!(decoded.new_peak_hashes, peak_hashes(&nodes, size));
    assert_eq!(decoded.prev_peak_hashes, decoded.new_peak_hashes);
}

/// The empty log, cut against itself: both rule 6 (`prev_size` 0) and rule 7
/// apply, and the two empty accumulators are equal although the crate
/// encodes `commitment` as an empty array and `prev_commitment` as empty
/// bytes.
#[test]
fn the_empty_log_cut_against_itself_verifies() {
    let nodes = MemoryNodeStore::default();
    let cut = cut_checkpoint(&nodes, 0, 0, "log-a", AT, &key()).unwrap();
    let result = verify_checkpoint_cose_offline(&cut.statement.unwrap());
    assert!(result.ok, "{:?}", result.errors);
    let decoded = result.decoded.unwrap();
    assert!(decoded.consistency_proof.is_none());
    assert!(decoded.new_peak_hashes.is_empty());
}

#[test]
fn a_growing_cut_still_carries_its_proof() {
    let nodes = store(7, 0);
    let cut = cut_checkpoint(&nodes, node_count(7), node_count(3), "log-a", AT, &key()).unwrap();
    let statement = cut.statement.unwrap();
    assert!(claim(&claims(&statement), "consistency_proof").is_some());
    let result = verify_checkpoint_cose_offline(&statement);
    assert!(result.ok, "{:?}", result.errors);

    // And the verifier still refuses one with the proof stripped.
    refused(
        &with_claims(&statement, &[("consistency_proof", None)]),
        "grew but carries no proof",
    );
}

#[test]
fn serializing_refuses_a_proof_on_a_checkpoint_that_did_not_grow() {
    let nodes = store(7, 0);
    let size = node_count(3);
    let record = equal_size_record(&nodes, size);
    let peaks = peak_hashes(&nodes, size);
    let proof = consistency_proof(&nodes, size, size).unwrap();
    let err = checkpoint_to_cose(&record, &key(), &peaks, Some(&peaks), Some(&proof), None)
        .unwrap_err()
        .to_string();
    assert!(err.contains("did not grow"), "{err}");
    // Without the proof the same checkpoint serializes.
    assert!(checkpoint_to_cose(&record, &key(), &peaks, Some(&peaks), None, None).is_ok());
}

#[test]
fn serializing_refuses_an_equal_size_checkpoint_whose_peaks_changed() {
    let (nodes, other) = (store(7, 0), store(7, 0xff));
    let size = node_count(3);
    let (peaks, other_peaks) = (peak_hashes(&nodes, size), peak_hashes(&other, size));
    let mut record = equal_size_record(&nodes, size);
    record.prev_root = hex::encode(root_from_peaks(&other_peaks));
    let err = encode_checkpoint_claims(&record, &peaks, Some(&other_peaks), None, None)
        .unwrap_err()
        .to_string();
    assert!(err.contains("peaks differ"), "{err}");
    assert!(checkpoint_to_cose(&record, &key(), &peaks, Some(&other_peaks), None, None).is_err());
}

#[test]
fn verifying_refuses_a_proof_on_a_checkpoint_that_did_not_grow() {
    // The shape capsules-plugin's corpus code produced before this fix: an
    // equal-size checkpoint signed with a (trivially valid) proof.
    let nodes = store(7, 0);
    let size = node_count(3);
    let record = equal_size_record(&nodes, size);
    let peaks = peak_hashes(&nodes, size);
    let proof = consistency_proof(&nodes, size, size).unwrap();
    let payload =
        encode_checkpoint_claims(&record, &peaks, Some(&peaks), Some(&proof), None).unwrap();
    let honest = cut_checkpoint(&nodes, size, size, "log-a", AT, &key())
        .unwrap()
        .statement
        .unwrap();
    refused(
        &with_payload(&honest, payload),
        "did not grow but carries a proof",
    );
}

#[test]
fn verifying_refuses_an_equal_size_checkpoint_whose_commitment_changed() {
    let (nodes, other) = (store(7, 0), store(7, 0xff));
    let size = node_count(3);
    let honest = cut_checkpoint(&nodes, size, size, "log-a", AT, &key())
        .unwrap()
        .statement
        .unwrap();
    let changed = commitment_object(&peak_hashes(&other, size));
    refused(
        &with_claims(&honest, &[("commitment", Some(CborValue::Bytes(changed)))]),
        "did not grow but changed its commitment",
    );
}

/// Without a proof there is no proof check to catch a size that is not a
/// complete MMR size, or a commitment with the wrong number of peaks.
#[test]
fn verifying_checks_sizes_and_peak_counts_without_a_proof() {
    let nodes = store(7, 0);
    let size = node_count(3); // 4 nodes, 2 peaks
    let honest = cut_checkpoint(&nodes, size, size, "log-a", AT, &key())
        .unwrap()
        .statement
        .unwrap();

    // 2 is not a complete MMR size.
    refused(
        &with_claims(
            &honest,
            &[
                ("log_size", Some(CborValue::from(2))),
                ("prev_size", Some(CborValue::from(2))),
            ],
        ),
        "claims an incomplete size",
    );

    // Equal commitments, but one peak where size 4 has two.
    let one_peak = CborValue::Bytes(commitment_object(&peak_hashes(&nodes, size)[..1]));
    refused(
        &with_claims(
            &honest,
            &[
                ("commitment", Some(one_peak.clone())),
                ("prev_commitment", Some(one_peak)),
            ],
        ),
        "has the wrong number of peaks",
    );

    // prev_size past log_size.
    refused(
        &with_claims(
            &honest,
            &[("prev_size", Some(CborValue::from(node_count(7))))],
        ),
        "has prev_size past log_size",
    );

    // A first checkpoint gets the same checks: one peak where size 4 has two.
    let first = cut_checkpoint(&nodes, size, 0, "log-a", AT, &key())
        .unwrap()
        .statement
        .unwrap();
    assert!(verify_checkpoint_cose_offline(&first).ok);
    refused(
        &with_claims(
            &first,
            &[(
                "commitment",
                Some(CborValue::Bytes(commitment_object(
                    &peak_hashes(&nodes, size)[..1],
                ))),
            )],
        ),
        "is a first checkpoint with the wrong number of peaks",
    );
}
