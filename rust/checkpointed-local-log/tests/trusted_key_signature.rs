// SPDX-License-Identifier: Apache-2.0
//! `TrustedKey::key_id` and `TrustedKey::verify_signature`: the signature
//! check alone, for a caller that reads its own statement form. Each key
//! gives the kid its cut statements carry and verifies their signature, and
//! nothing else verifies.

use cll::checkpoint::{
    cut_checkpoint, CheckpointSigner, MlDsaAlgorithm, MlDsaSigner, TrustedKey, ALG_ED25519,
    ALG_EDDSA, ALG_ML_DSA_65, ALG_ML_DSA_87,
};
use cll::mmr::{add_leaf, leaf_hash, node_count, MemoryNodeStore};
use coset::{CoseSign1, TaggedCborSerializable};
use ed25519_dalek::SigningKey;

const LOG: &str = "log-a";
const AT: &str = "2026-12-21T00:00:00Z";

/// An Ed25519 signer writing `alg` (-8 or -19).
struct Ed25519(SigningKey, i64);

impl CheckpointSigner for Ed25519 {
    fn sign(
        &self,
        digest: &[u8],
    ) -> Result<cll::checkpoint::Signature, cll::checkpoint::SignerError> {
        self.0.sign(digest)
    }
    fn key_id(&self) -> String {
        self.0.key_id()
    }
    fn algorithm(&self) -> i64 {
        self.1
    }
}

fn store(leaves: u64) -> MemoryNodeStore {
    let mut nodes = MemoryNodeStore::default();
    for i in 0..leaves {
        add_leaf(&mut nodes, leaf_hash(&[i as u8; 32])).unwrap();
    }
    nodes
}

/// A grown cut signed by `signer`: its trusted key, alg, kid, Sig_structure
/// and signature, read from the COSE_Sign1 as a caller with its own reader
/// would.
fn signed(signer: &dyn CheckpointSigner) -> (TrustedKey, i64, Vec<u8>, Vec<u8>, Vec<u8>) {
    let nodes = store(7);
    let cut = cut_checkpoint(&nodes, node_count(7), node_count(3), LOG, AT, signer).unwrap();
    let sign1 = CoseSign1::from_tagged_slice(&cut.statement.unwrap()).unwrap();
    let message = sign1.tbs_data(b"");
    let key = TrustedKey {
        log_id: LOG.into(),
        public_key: signer.public_key(),
    };
    (
        key,
        signer.algorithm(),
        sign1.protected.header.key_id.clone(),
        message,
        sign1.signature,
    )
}

fn signers() -> Vec<Box<dyn CheckpointSigner>> {
    vec![
        Box::new(Ed25519(SigningKey::from_bytes(&[7; 32]), ALG_EDDSA)),
        Box::new(Ed25519(SigningKey::from_bytes(&[7; 32]), ALG_ED25519)),
        Box::new(MlDsaSigner::from_seed(MlDsaAlgorithm::MlDsa65, &[7; 32]).unwrap()),
        Box::new(MlDsaSigner::from_seed(MlDsaAlgorithm::MlDsa87, &[7; 32]).unwrap()),
    ]
}

#[test]
fn each_key_gives_its_statements_kid_and_verifies_their_signature() {
    for signer in signers() {
        let (key, alg, kid, message, signature) = signed(signer.as_ref());
        assert_eq!(key.key_id(alg), Some(kid.clone()), "alg {alg}");
        assert_eq!(hex::encode(&kid), signer.key_id(), "alg {alg}");
        assert!(key.verify_signature(alg, &message, &signature), "alg {alg}");
    }
}

#[test]
fn ed25519_keys_carry_the_raw_key_under_both_identifiers() {
    let key = TrustedKey {
        log_id: LOG.into(),
        public_key: SigningKey::from_bytes(&[7; 32])
            .verifying_key()
            .to_bytes()
            .to_vec(),
    };
    assert_eq!(key.key_id(ALG_EDDSA), Some(key.public_key.clone()));
    assert_eq!(key.key_id(ALG_ED25519), Some(key.public_key.clone()));
}

#[test]
fn a_changed_message_another_key_or_a_wrong_length_does_not_verify() {
    let others = signers();
    for (i, signer) in signers().iter().enumerate() {
        let (key, alg, _, message, signature) = signed(signer.as_ref());
        let mut changed = message.clone();
        let last = changed.len() - 1;
        changed[last] ^= 1;
        assert!(
            !key.verify_signature(alg, &changed, &signature),
            "alg {alg}"
        );
        let mut flipped = signature.clone();
        flipped[0] ^= 1;
        assert!(!key.verify_signature(alg, &message, &flipped), "alg {alg}");
        assert!(
            !key.verify_signature(alg, &message, &signature[..signature.len() - 1]),
            "alg {alg}"
        );
        let mut longer = signature.clone();
        longer.push(0);
        assert!(!key.verify_signature(alg, &message, &longer), "alg {alg}");
        // A key of another seed or family.
        let other = TrustedKey {
            log_id: LOG.into(),
            public_key: MlDsaSigner::from_seed(MlDsaAlgorithm::MlDsa65, &[8; 32])
                .unwrap()
                .public_key(),
        };
        assert!(
            !other.verify_signature(alg, &message, &signature),
            "alg {alg}"
        );
        for (j, other) in others.iter().enumerate() {
            let (other_key, ..) = signed(other.as_ref());
            if other_key.public_key != key.public_key {
                assert!(
                    !other_key.verify_signature(alg, &message, &signature),
                    "{i} under {j}"
                );
            }
        }
    }
}

/// An alg the key's length does not sign with, or no accepted alg at all,
/// gives no kid and verifies nothing, without a panic.
#[test]
fn an_alg_the_key_does_not_sign_with_is_refused() {
    for signer in signers() {
        let (key, alg, _, message, signature) = signed(signer.as_ref());
        for wrong in [
            ALG_EDDSA,
            ALG_ED25519,
            ALG_ML_DSA_65,
            ALG_ML_DSA_87,
            0,
            -7,
            -48,
            7,
        ] {
            if key.key_id(wrong).is_some() {
                // The statement's own alg, or Ed25519's other identifier.
                assert!(matches!((alg, wrong), (-8 | -19, -8 | -19)) || alg == wrong);
                continue;
            }
            assert!(
                !key.verify_signature(wrong, &message, &signature),
                "{alg} as {wrong}"
            );
        }
    }
    // A key of no accepted length.
    let key = TrustedKey {
        log_id: LOG.into(),
        public_key: vec![1; 33],
    };
    for alg in [ALG_EDDSA, ALG_ED25519, ALG_ML_DSA_65, ALG_ML_DSA_87, 0] {
        assert_eq!(key.key_id(alg), None);
        assert!(!key.verify_signature(alg, b"m", &[0; 64]));
    }
}
