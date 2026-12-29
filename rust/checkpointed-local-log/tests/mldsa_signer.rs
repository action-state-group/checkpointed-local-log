// SPDX-License-Identifier: Apache-2.0
//! ML-DSA checkpoint signing (`MlDsaSigner`, draft -04 "Signature Algorithms
//! and Key Identifiers"): COSE and JSON records verify under the signer's key
//! by thumbprint and under no other, keys persist as PKCS#8, a signer whose
//! algorithm and signature disagree is refused, and the default-profile
//! cases of `cll-03-signature-vectors/` read as their `expect` says.

use cll::checkpoint::{
    checkpoint_outcome, checkpoint_to_cose, cut_checkpoint, try_sign_checkpoint_digest,
    verify_checkpoint_cose_offline, verify_checkpoint_cose_with_keys, CheckpointOutcome,
    CheckpointRecord, CheckpointSigner, MlDsaAlgorithm, MlDsaSigner, Signature, SignerError,
    TrustedKey, ALG_ED25519, ALG_ML_DSA_65, ALG_ML_DSA_87,
};
use cll::mmr::{add_leaf, leaf_hash, node_count, MemoryNodeStore};
use cll::wire02::verify_wire02_checkpoint;
use ed25519_dalek::SigningKey;
use serde_json::Value;

const LOG: &str = "log-a";
const AT: &str = "2026-12-21T00:00:00Z";
const ALGS: [(MlDsaAlgorithm, i64, usize, usize); 2] = [
    (MlDsaAlgorithm::MlDsa65, ALG_ML_DSA_65, 1952, 3309),
    (MlDsaAlgorithm::MlDsa87, ALG_ML_DSA_87, 2592, 4627),
];

fn store(leaves: u64) -> MemoryNodeStore {
    let mut nodes = MemoryNodeStore::default();
    for i in 0..leaves {
        add_leaf(&mut nodes, leaf_hash(&[i as u8; 32])).unwrap();
    }
    nodes
}

/// A grown checkpoint (3 to 7 leaves, with a consistency proof) signed by
/// `signer`: its record, signed in the JSON form, and its statement.
fn cut(signer: &dyn CheckpointSigner) -> (CheckpointRecord, Vec<u8>) {
    let nodes = store(7);
    let cut = cut_checkpoint(&nodes, node_count(7), node_count(3), LOG, AT, signer).unwrap();
    let mut record = cut.record;
    record.signature = try_sign_checkpoint_digest(&record, signer).unwrap();
    (record, cut.statement.unwrap())
}

#[test]
fn new_keys_are_ml_dsa_65() {
    let signer = MlDsaSigner::generate().unwrap();
    assert_eq!(signer.ml_dsa_algorithm(), MlDsaAlgorithm::MlDsa65);
    assert_eq!(signer.algorithm(), ALG_ML_DSA_65);
    assert_eq!(signer.public_key().len(), 1952);
    assert_eq!(MlDsaAlgorithm::default(), MlDsaAlgorithm::MlDsa65);
    let signer = MlDsaSigner::generate_with(MlDsaAlgorithm::MlDsa87).unwrap();
    assert_eq!(signer.algorithm(), ALG_ML_DSA_87);
    assert_eq!(signer.public_key().len(), 2592);
    // Two new keys differ.
    assert_ne!(
        MlDsaSigner::generate().unwrap().key_id(),
        MlDsaSigner::generate().unwrap().key_id()
    );
}

/// Ed25519 signers write Ed25519 (-19, RFC 9864) under their raw key.
#[test]
fn ed25519_signers_write_the_fully_specified_algorithm() {
    let key = SigningKey::from_bytes(&[7; 32]);
    assert_eq!(key.algorithm(), ALG_ED25519);
    assert_eq!(key.public_key(), key.verifying_key().to_bytes());
    let (record, statement) = cut(&key);
    assert!(record.verify_signature_offline());
    assert!(verify_checkpoint_cose_offline(&statement).ok);
    let trusted = TrustedKey {
        log_id: LOG.into(),
        public_key: key.public_key(),
    };
    assert!(record.verify_signature_with_keys(std::slice::from_ref(&trusted)));
    assert!(verify_checkpoint_cose_with_keys(&statement, &[trusted]).ok);
}

#[test]
fn ml_dsa_statements_verify_under_their_key_only() {
    for (alg, cose_alg, _, signature_len) in ALGS {
        let signer = MlDsaSigner::from_seed(alg, &[7; 32]).unwrap();
        let (record, statement) = cut(&signer);
        let trusted = signer.trusted_key(LOG);

        let verified = verify_checkpoint_cose_with_keys(&statement, std::slice::from_ref(&trusted));
        assert!(verified.ok, "{:?}", verified.errors);
        let decoded = verified.decoded.unwrap();
        assert_eq!(decoded.key_id, signer.key_id());
        assert_eq!(decoded.key_id, record.key_id);
        assert_eq!(
            (decoded.prev_size, decoded.mmr_size),
            (node_count(3), node_count(7))
        );
        assert_eq!(
            checkpoint_outcome(&statement, Some(std::slice::from_ref(&trusted))),
            CheckpointOutcome::Verified
        );
        // The protected header names the algorithm; the signature has its length.
        let sign1 =
            <coset::CoseSign1 as coset::TaggedCborSerializable>::from_tagged_slice(&statement)
                .unwrap();
        let Some(coset::RegisteredLabelWithPrivate::Assigned(header_alg)) =
            sign1.protected.header.alg
        else {
            panic!("no registered alg");
        };
        assert_eq!(coset::iana::EnumI64::to_i64(&header_alg), cose_alg);
        assert_eq!(sign1.signature.len(), signature_len);
        assert_eq!(hex::encode(&sign1.protected.header.key_id), signer.key_id());

        // A thumbprint kid names no key: the keyless verifier cannot check it.
        assert!(!verify_checkpoint_cose_offline(&statement).ok);
        assert_eq!(
            checkpoint_outcome(&statement, None),
            CheckpointOutcome::NoCoveringKey
        );
        // Another log, another key, the same seed under the other parameter
        // set, or no key at all.
        let other_level = match alg {
            MlDsaAlgorithm::MlDsa65 => MlDsaAlgorithm::MlDsa87,
            MlDsaAlgorithm::MlDsa87 => MlDsaAlgorithm::MlDsa65,
        };
        for keys in [
            vec![signer.trusted_key("log-b")],
            vec![MlDsaSigner::from_seed(alg, &[8; 32])
                .unwrap()
                .trusted_key(LOG)],
            vec![MlDsaSigner::from_seed(other_level, &[7; 32])
                .unwrap()
                .trusted_key(LOG)],
            vec![],
        ] {
            assert!(!verify_checkpoint_cose_with_keys(&statement, &keys).ok);
        }
        // Several candidates: the one whose thumbprint is the kid verifies.
        let candidates = [
            MlDsaSigner::from_seed(alg, &[8; 32])
                .unwrap()
                .trusted_key(LOG),
            TrustedKey {
                log_id: LOG.into(),
                public_key: SigningKey::from_bytes(&[7; 32])
                    .verifying_key()
                    .to_bytes()
                    .to_vec(),
            },
            trusted.clone(),
        ];
        assert!(verify_checkpoint_cose_with_keys(&statement, &candidates).ok);

        // A flipped signature bit fails.
        let mut tampered = statement.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        assert!(!verify_checkpoint_cose_with_keys(&tampered, &[trusted]).ok);
    }
}

/// Two signatures of one checkpoint differ (hedged signing) and both verify.
#[test]
fn ml_dsa_signing_is_hedged() {
    let signer = MlDsaSigner::from_seed(MlDsaAlgorithm::MlDsa65, &[7; 32]).unwrap();
    let (_, first) = cut(&signer);
    let (_, second) = cut(&signer);
    assert_ne!(first, second);
    for statement in [first, second] {
        assert!(verify_checkpoint_cose_with_keys(&statement, &[signer.trusted_key(LOG)]).ok);
    }
}

#[test]
fn ml_dsa_json_records_verify_with_keys() {
    for (alg, _, _, signature_len) in ALGS {
        let signer = MlDsaSigner::from_seed(alg, &[7; 32]).unwrap();
        let (record, _) = cut(&signer);
        assert_eq!(record.signature.len(), 2 * signature_len);
        assert!(record.verify_signature_with_keys(&[signer.trusted_key(LOG)]));
        // The key id is a thumbprint, so no key can be read from the record.
        assert!(!record.verify_signature_offline());
        assert!(!record.verify_signature_with_keys(&[]));
        assert!(!record.verify_signature_with_keys(&[signer.trusted_key("log-b")]));
        assert!(
            !record.verify_signature_with_keys(&[MlDsaSigner::from_seed(alg, &[8; 32])
                .unwrap()
                .trusted_key(LOG)])
        );
        let mut changed = record.clone();
        changed.mmr_size += 1;
        assert!(!changed.verify_signature_with_keys(&[signer.trusted_key(LOG)]));
        let mut bad = record.clone();
        bad.signature = "zz".into();
        assert!(!bad.verify_signature_with_keys(&[signer.trusted_key(LOG)]));
    }
}

#[test]
fn ml_dsa_keys_persist_as_pkcs8() {
    for (alg, _, _, _) in ALGS {
        let signer = MlDsaSigner::from_seed(alg, &[7; 32]).unwrap();
        let der = signer.to_pkcs8().unwrap();
        let read = MlDsaSigner::from_pkcs8(&der).unwrap();
        assert_eq!(read.ml_dsa_algorithm(), alg);
        assert_eq!(read.key_id(), signer.key_id());
        let (_, statement) = cut(&read);
        assert!(verify_checkpoint_cose_with_keys(&statement, &[signer.trusted_key(LOG)]).ok);
    }
    // Not an ML-DSA-65 or ML-DSA-87 key.
    let ed25519 = {
        use ed25519_dalek::pkcs8::EncodePrivateKey;
        SigningKey::from_bytes(&[7; 32])
            .to_pkcs8_der()
            .unwrap()
            .as_bytes()
            .to_vec()
    };
    let ml_dsa_44 = aws_lc_rs::signature::PqdsaKeyPair::from_seed(
        &aws_lc_rs::signature::ML_DSA_44_SIGNING,
        &[7; 32],
    )
    .unwrap()
    .to_pkcs8v1()
    .unwrap();
    for der in [&ed25519[..], ml_dsa_44.as_ref(), b"not a key", &[]] {
        assert!(MlDsaSigner::from_pkcs8(der).is_err());
    }
}

/// A key read in the expanded form signs, but has no seed to write back.
#[test]
fn an_expanded_ml_dsa_key_signs_but_cannot_be_written() {
    use aws_lc_rs::encoding::AsRawBytes;
    use aws_lc_rs::signature::{PqdsaKeyPair, ML_DSA_65_SIGNING};
    let seeded = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &[7; 32]).unwrap();
    let raw = seeded.private_key().as_raw_bytes().unwrap();
    let raw = raw.as_ref();
    assert_eq!(raw.len(), 4032);
    // RFC 9881 OneAsymmetricKey: version 0, id-ml-dsa-65
    // (2.16.840.1.101.3.4.3.18), privateKey holding the expandedKey choice.
    let mut der = vec![0x30, 0x82, 0x0f, 0xd8, 0x02, 0x01, 0x00];
    der.extend_from_slice(&[
        0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x03, 0x12,
    ]);
    der.extend_from_slice(&[0x04, 0x82, 0x0f, 0xc4, 0x04, 0x82, 0x0f, 0xc0]);
    der.extend_from_slice(raw);
    assert_eq!(der.len(), 4 + 0x0fd8);
    let signer = MlDsaSigner::from_pkcs8(&der).unwrap();
    let reference = MlDsaSigner::from_seed(MlDsaAlgorithm::MlDsa65, &[7; 32]).unwrap();
    assert_eq!(signer.key_id(), reference.key_id());
    let (_, statement) = cut(&signer);
    assert!(verify_checkpoint_cose_with_keys(&statement, &[reference.trusted_key(LOG)]).ok);
    let error = signer.to_pkcs8().unwrap_err();
    assert!(error.to_string().contains("no seed"), "{error}");
}

/// A signer whose algorithm is not accepted, or whose signature length is
/// not the one its algorithm fixes, makes no statement and no JSON signature.
#[test]
fn a_signer_that_disagrees_with_its_algorithm_is_refused() {
    struct Lying {
        alg: i64,
        inner: SigningKey,
    }
    impl CheckpointSigner for Lying {
        fn sign(&self, digest: &[u8]) -> Result<Signature, SignerError> {
            self.inner.sign(digest)
        }
        fn key_id(&self) -> String {
            self.inner.key_id()
        }
        fn algorithm(&self) -> i64 {
            self.alg
        }
    }
    let nodes = store(3);
    for alg in [ALG_ML_DSA_65, ALG_ML_DSA_87, -48, 7, 0] {
        let signer = Lying {
            alg,
            inner: SigningKey::from_bytes(&[7; 32]),
        };
        let cut = cut_checkpoint(&nodes, node_count(3), 0, LOG, AT, &signer).unwrap();
        assert!(cut.statement.is_err(), "alg {alg}");
        assert!(try_sign_checkpoint_digest(&cut.record, &signer).is_err());
        assert!(checkpoint_to_cose(&cut.record, &signer, &[], None, None, None).is_err());
    }
    // -19 is Ed25519 too: an Ed25519 signer may name it.
    let signer = Lying {
        alg: ALG_ED25519,
        inner: SigningKey::from_bytes(&[7; 32]),
    };
    let cut = cut_checkpoint(&nodes, node_count(3), 0, LOG, AT, &signer).unwrap();
    assert!(verify_checkpoint_cose_offline(&cut.statement.unwrap()).ok);
}

/// The default-profile cases of `cll-03-signature-vectors/`, under the raw
/// public key each names, through `verify_wire02_checkpoint` (the -03
/// statements carry no content type, which the record-level verifiers
/// require). The assertions are these, not the vector suite's profile
/// verifier: a `valid` case verifies and every other one does not.
/// Not checked: `fail-akp-key-alg-label`, whose key differs from a valid one
/// only by its AKP `alg` label, which a raw-key [`TrustedKey`] does not
/// carry (the key's length gives its algorithm). The `cnsa2` cases are
/// checked under the CNSA 2.0 profile in `tests/cnsa2_profile.rs`.
#[test]
fn cll03_signature_vectors_default_profile() {
    let path = format!(
        "{}/../../cll-03-signature-vectors/vectors.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let mut checked = 0;
    for case in doc["cases"].as_array().unwrap() {
        let id = case["id"].as_str().unwrap();
        if case["profile"] != "default" || id == "fail-akp-key-alg-label" {
            continue;
        }
        let key = hex::decode(case["key"]["pub"].as_str().unwrap()).unwrap();
        let statement = hex::decode(case["cose_hex"].as_str().unwrap()).unwrap();
        let verified = verify_wire02_checkpoint(&statement, &key);
        let valid = case["expect"] == "valid";
        assert_eq!(verified.is_ok(), valid, "{id}: {verified:?}");
        // Checks 1 and 2 of "Checking a Checkpoint": refused for that reason,
        // not an earlier one (the signature is valid in both).
        let reason = match case["expect"].as_str().unwrap() {
            "claims-missing" => Some("CWT claims are missing"),
            // The claims reader refuses a non-shortest head while decoding and
            // reports any decoding failure this way.
            "payload-not-deterministic" => Some("payload is not a map"),
            _ => None,
        };
        if let Some(reason) = reason {
            let err = verified.unwrap_err().to_string();
            assert!(err.contains(reason), "{id}: {err}");
        }
        checked += 1;
    }
    assert_eq!(checked, 23);

    // The signer derives the vectors' keys and kids from the same seed.
    for (alg, cose_alg, _, _) in ALGS {
        let case = doc["cases"]
            .as_array()
            .unwrap()
            .iter()
            .find(|case| case["profile"] == "default" && case["alg"] == cose_alg)
            .unwrap();
        let signer = MlDsaSigner::from_seed(alg, &[7; 32]).unwrap();
        assert_eq!(
            hex::encode(signer.public_key()),
            case["key"]["pub"].as_str().unwrap()
        );
        assert_eq!(signer.key_id(), case["kid"].as_str().unwrap());
    }
}
