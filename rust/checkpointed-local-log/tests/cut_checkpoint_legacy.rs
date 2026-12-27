// SPDX-License-Identifier: Apache-2.0
//! `cut_checkpoint_legacy`: `cut_checkpoint`'s cut, its statement in the
//! draft -01 claim form that `checkpoint_to_cose_legacy` writes.

use cll::checkpoint::{
    checkpoint_to_cose_legacy, cut_checkpoint, cut_checkpoint_legacy, encode_checkpoint_claims_v01,
    CheckpointSigner, MlDsaAlgorithm, MlDsaSigner, Signature, SignerError,
};
use cll::mmr::{
    add_leaf, consistency_proof, leaf_hash, node_count, peaks, Hash, MemoryNodeStore, NodeReader,
};
use coset::{CoseSign1, TaggedCborSerializable};
use ed25519_dalek::SigningKey;

const LOG: &str = "log-a";
const AT: &str = "2026-12-21T00:00:00Z";

/// The statement as whichever read takes it: the default one, or for the -01
/// form the named one.
fn read(statement: &[u8]) -> cll::checkpoint::CoseCheckpointVerification {
    let result = cll::checkpoint::verify_checkpoint_cose_offline(statement);
    if result.reason != Some(cll::checkpoint::EARLIER_FORM) {
        return result;
    }
    cll::checkpoint::verify_earlier_form_checkpoint_cose(
        statement,
        None,
        cll::checkpoint::SignatureProfile::Default,
    )
}

fn key() -> SigningKey {
    SigningKey::from_bytes(&[7; 32])
}

fn store(leaves: u64) -> MemoryNodeStore {
    let mut nodes = MemoryNodeStore::default();
    for i in 0..leaves {
        add_leaf(&mut nodes, leaf_hash(&[i as u8; 32])).unwrap();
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

fn payload(statement: &[u8]) -> Vec<u8> {
    CoseSign1::from_tagged_slice(statement)
        .unwrap()
        .payload
        .unwrap()
}

/// The -01 claims of the cut at `size` over `prev`, built from its parts.
fn v01_claims(
    nodes: &MemoryNodeStore,
    record: &cll::checkpoint::CheckpointRecord,
    size: u64,
    prev: u64,
) -> Vec<u8> {
    let prev_peaks = (prev > 0).then(|| peak_hashes(nodes, prev));
    let proof = (prev > 0 && prev < size).then(|| consistency_proof(nodes, prev, size).unwrap());
    encode_checkpoint_claims_v01(
        record,
        &peak_hashes(nodes, size),
        prev_peaks.as_deref(),
        proof.as_ref(),
        None,
    )
    .unwrap()
}

/// First (prev 0), grown and not-grown cuts: the record is `cut_checkpoint`'s,
/// the statement is `checkpoint_to_cose_legacy` over the same parts byte for
/// byte, its claims are the -01 form, and it verifies.
#[test]
fn the_legacy_cut_is_the_legacy_writer_over_the_cut() {
    let nodes = store(7);
    let (n3, n4, n7) = (node_count(3), node_count(4), node_count(7));
    for (size, prev) in [(n3, 0), (n7, n3), (n7, n4), (n7, n7)] {
        let legacy = cut_checkpoint_legacy(&nodes, size, prev, LOG, AT, &key()).unwrap();
        let current = cut_checkpoint(&nodes, size, prev, LOG, AT, &key()).unwrap();
        assert_eq!(legacy.record, current.record, "({size}, {prev})");
        let statement = legacy.statement.unwrap();
        assert_ne!(&statement, current.statement.as_ref().unwrap());

        let prev_peaks = (prev > 0).then(|| peak_hashes(&nodes, prev));
        let proof =
            (prev > 0 && prev < size).then(|| consistency_proof(&nodes, prev, size).unwrap());
        let want = checkpoint_to_cose_legacy(
            &legacy.record,
            &key(),
            &peak_hashes(&nodes, size),
            prev_peaks.as_deref(),
            proof.as_ref(),
            None,
        )
        .unwrap();
        assert_eq!(statement, want, "({size}, {prev})");
        assert_eq!(
            payload(&statement),
            v01_claims(&nodes, &legacy.record, size, prev)
        );

        let result = read(&statement);
        assert!(result.ok, "({size}, {prev}): {:?}", result.errors);
        let decoded = result.decoded.unwrap();
        assert_eq!(decoded.root, legacy.record.root);
        assert_eq!(decoded.consistency_proof.is_some(), prev > 0 && prev < size);
    }
}

/// An ML-DSA-65 legacy cut that grew carries -01 claims (a trusted-key
/// verification alone accepts either form) and verifies under its key only.
#[test]
fn an_ml_dsa_65_legacy_cut_carries_01_claims_and_verifies() {
    let nodes = store(7);
    let (size, prev) = (node_count(7), node_count(3));
    let signer = MlDsaSigner::from_seed(MlDsaAlgorithm::MlDsa65, &[9; 32]).unwrap();
    let cut = cut_checkpoint_legacy(&nodes, size, prev, LOG, AT, &signer).unwrap();
    let statement = cut.statement.unwrap();
    assert_eq!(
        payload(&statement),
        v01_claims(&nodes, &cut.record, size, prev)
    );
    let named = |key| {
        cll::checkpoint::verify_earlier_form_checkpoint_cose(
            &statement,
            Some(std::slice::from_ref(&key)),
            cll::checkpoint::SignatureProfile::Default,
        )
    };
    let result = named(signer.trusted_key(LOG));
    assert!(result.ok, "{:?}", result.errors);
    assert!(result.decoded.unwrap().consistency_proof.is_some());
    let other = MlDsaSigner::from_seed(MlDsaAlgorithm::MlDsa65, &[8; 32]).unwrap();
    assert!(!named(other.trusted_key(LOG)).ok);
}

/// A statement that cannot be built still gives the record, with the
/// statement's error, as `cut_checkpoint` does.
#[test]
fn a_statement_failure_keeps_the_record() {
    struct Failing;
    impl CheckpointSigner for Failing {
        fn sign(&self, _: &[u8]) -> Result<Signature, SignerError> {
            Err(SignerError::Failed("the key is out of reach".into()))
        }
        fn key_id(&self) -> String {
            key().key_id()
        }
    }
    let nodes = store(7);
    let (size, prev) = (node_count(7), node_count(3));
    let cases: [(&str, &dyn CheckpointSigner); 2] = [
        ("2026-12-21", &key()),
        (AT, &Failing as &dyn CheckpointSigner),
    ];
    for (at, signer) in cases {
        let legacy = cut_checkpoint_legacy(&nodes, size, prev, LOG, at, signer).unwrap();
        let current = cut_checkpoint(&nodes, size, prev, LOG, at, signer).unwrap();
        assert_eq!(legacy.record, current.record);
        assert!(legacy.statement.is_err(), "{at}");
        assert!(current.statement.is_err(), "{at}");
    }
}

/// A size the store does not hold and a previous size past the new one are
/// refused, as by `cut_checkpoint`.
#[test]
fn the_legacy_cut_refuses_what_the_cut_refuses() {
    let nodes = store(3);
    for (size, prev) in [(node_count(4), 0), (node_count(2), node_count(3)), (2, 0)] {
        assert!(cut_checkpoint_legacy(&nodes, size, prev, LOG, AT, &key()).is_err());
        assert!(cut_checkpoint(&nodes, size, prev, LOG, AT, &key()).is_err());
    }
}
