//! The CNSA 2.0 checkpoint profile (CLL -05, "Signature Algorithms and Key
//! Identifiers" and "The Log Structure"): ML-DSA-87 only, a 48-byte SHA-384
//! thumbprint `kid`, over an MMR_SHA384 log. Checked against the `cnsa2`
//! cases of `cll-03-signature-vectors/`, the Go-written log and statements of
//! `cnsa2-log-vectors/`, and statements this crate signs.

use cll::checkpoint::{
    checkpoint_to_cose_peaks, cut_checkpoint, cut_checkpoint_legacy, try_sign_checkpoint_digest,
    verify_checkpoint_cose_with_keys, verify_checkpoint_cose_with_profile, CheckpointRecord,
    CheckpointSigner, MlDsaAlgorithm, MlDsaSigner, Signature, SignatureProfile, SignerError,
};
use cll::mmr::{add_leaf, leaf_hash, LogHash, LogNodes, MemoryNodeStore};
use cll::wire02::{verify_wire02_checkpoint, verify_wire02_checkpoint_with_profile};
use serde_json::Value;
use std::cell::Cell;

const AT: &str = "2026-12-21T12:00:00Z";

fn read(dir: &str) -> Value {
    let path = format!("{}/../../{dir}/vectors.json", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn bytes(value: &Value) -> Vec<u8> {
    hex::decode(value.as_str().unwrap()).unwrap()
}

fn cnsa2_signer(seed: u8) -> MlDsaSigner {
    MlDsaSigner::from_seed(MlDsaAlgorithm::MlDsa87, &[seed; 32])
        .unwrap()
        .with_profile(SignatureProfile::Cnsa2)
        .unwrap()
}

/// A signer that counts its calls, to show a refusal comes before signing.
struct Counting<S> {
    inner: S,
    calls: Cell<u32>,
}

impl<S> Counting<S> {
    fn new(inner: S) -> Self {
        Self {
            inner,
            calls: Cell::new(0),
        }
    }
}

impl<S: CheckpointSigner> CheckpointSigner for Counting<S> {
    fn sign(&self, digest: &[u8]) -> Result<Signature, SignerError> {
        self.calls.set(self.calls.get() + 1);
        self.inner.sign(digest)
    }
    fn key_id(&self) -> String {
        self.inner.key_id()
    }
    fn algorithm(&self) -> i64 {
        self.inner.algorithm()
    }
    fn public_key(&self) -> Vec<u8> {
        self.inner.public_key()
    }
    fn profile(&self) -> SignatureProfile {
        self.inner.profile()
    }
}

fn sha384_log(entries: u8) -> LogNodes {
    let mut nodes = LogNodes::new(LogHash::Sha384);
    for n in 0..entries {
        nodes.append(&[n; 48]).unwrap();
    }
    nodes
}

/// Every `cnsa2` case of `cll-03-signature-vectors/` decides as it says under
/// the CNSA 2.0 profile, and a valid one is refused under the default one.
#[test]
fn cll03_signature_vectors_cnsa2_profile() {
    let doc = read("cll-03-signature-vectors");
    let mut checked = 0;
    for case in doc["cases"].as_array().unwrap() {
        if case["profile"] != "cnsa2" {
            continue;
        }
        let id = case["id"].as_str().unwrap();
        let key = bytes(&case["key"]["pub"]);
        let statement = bytes(&case["cose_hex"]);
        let verified =
            verify_wire02_checkpoint_with_profile(&statement, &key, SignatureProfile::Cnsa2);
        let valid = case["expect"] == "valid";
        assert_eq!(verified.is_ok(), valid, "{id}: {verified:?}");
        if valid {
            assert!(verify_wire02_checkpoint(&statement, &key).is_err(), "{id}");
        }
        checked += 1;
    }
    assert_eq!(checked, 7);

    // The signer derives the vectors' CNSA 2.0 key and kid from the seed.
    let case = doc["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["id"] == "cnsa2-ml-dsa-87-cp1")
        .unwrap();
    let signer = cnsa2_signer(7);
    assert_eq!(signer.public_key(), bytes(&case["key"]["pub"]));
    assert_eq!(signer.key_id(), case["kid"].as_str().unwrap());
    assert_eq!(signer.key_id().len(), 96);
}

/// The Go runner's MMR_SHA384 log and its two checkpoints: the log rebuilds
/// node for node, and both statements verify through both verifiers under
/// the CNSA 2.0 profile only, with the Go nodes as their peaks.
#[test]
fn the_go_cnsa2_log_verifies() {
    let doc = read("cnsa2-log-vectors");
    let log_id = doc["log_id"].as_str().unwrap();
    let mut tree = LogNodes::new(LogHash::Sha384);
    for entry in doc["entries"].as_array().unwrap() {
        tree.append(&bytes(entry)).unwrap();
    }
    let nodes: Vec<Vec<u8>> = doc["nodes"].as_array().unwrap().iter().map(bytes).collect();
    assert_eq!(tree.nodes(), nodes.as_slice());

    let signer = cnsa2_signer(7);
    assert_eq!(signer.public_key(), bytes(&doc["key"]["pub"]));
    assert_eq!(signer.key_id(), doc["key"]["kid"].as_str().unwrap());
    let key = signer.trusted_key(log_id);

    for checkpoint in doc["checkpoints"].as_array().unwrap() {
        let size = checkpoint["mmr_size"].as_u64().unwrap();
        let prev = checkpoint["prev_size"].as_u64().unwrap();
        let statement = bytes(&checkpoint["cose_hex"]);
        let verified = verify_checkpoint_cose_with_profile(
            &statement,
            std::slice::from_ref(&key),
            SignatureProfile::Cnsa2,
        );
        assert!(verified.ok, "{size}: {:?}", verified.errors);
        let decoded = verified.decoded.unwrap();
        assert_eq!(decoded.log_hash, LogHash::Sha384);
        assert_eq!(decoded.mmr_size, size);
        assert_eq!(decoded.prev_size, prev);
        assert_eq!(decoded.peaks, tree.peaks_at(size).unwrap());
        assert_eq!(decoded.peaks.concat(), bytes(&checkpoint["commitment"]));
        assert_eq!(decoded.prev_peaks, tree.peaks_at(prev).unwrap());
        assert!(decoded.new_peak_hashes.is_empty());
        assert_eq!(decoded.consistency_proof.is_some(), prev > 0);
        assert_eq!(
            decoded.root,
            hex::encode(LogHash::Sha384.root_from_peaks(&decoded.peaks))
        );
        assert_eq!(decoded.key_id, signer.key_id());
        let wire = verify_wire02_checkpoint_with_profile(
            &statement,
            &key.public_key,
            SignatureProfile::Cnsa2,
        )
        .unwrap();
        assert_eq!(wire.log_size, size);
        assert_eq!(wire.prev_size, prev);
        assert_eq!(wire.commitment, bytes(&checkpoint["commitment"]));
        // Never under the default profile, by either verifier.
        assert!(!verify_checkpoint_cose_with_keys(&statement, std::slice::from_ref(&key)).ok);
        assert!(verify_wire02_checkpoint(&statement, &key.public_key).is_err());
    }
}

/// A CNSA 2.0 signer cuts checkpoints of an MMR_SHA384 log, first and
/// grown, in the current and the -01 form; each verifies under the profile.
#[test]
fn rust_signs_cnsa2_checkpoints() {
    let signer = cnsa2_signer(9);
    let key = signer.trusted_key("cnsa-log");
    let tree = sha384_log(21);
    for legacy in [false, true] {
        let cut = if legacy {
            cut_checkpoint_legacy
        } else {
            cut_checkpoint
        };
        for (size, prev) in [(11, 0), (39, 11), (39, 39)] {
            let made = cut(&tree, size, prev, "cnsa-log", AT, &signer).unwrap();
            assert_eq!(made.record.root.len(), 96);
            assert_eq!(made.record.key_id, signer.key_id());
            let statement = made.statement.unwrap();
            let verified = if legacy {
                cll::checkpoint::verify_earlier_form_checkpoint_cose(
                    &statement,
                    Some(std::slice::from_ref(&key)),
                    SignatureProfile::Cnsa2,
                )
            } else {
                verify_checkpoint_cose_with_profile(
                    &statement,
                    std::slice::from_ref(&key),
                    SignatureProfile::Cnsa2,
                )
            };
            assert!(verified.ok, "{legacy} {size}: {:?}", verified.errors);
            assert_eq!(
                verified.decoded.unwrap().peaks,
                tree.peaks_at(size).unwrap()
            );
            if !legacy {
                assert!(verify_wire02_checkpoint_with_profile(
                    &statement,
                    &key.public_key,
                    SignatureProfile::Cnsa2
                )
                .is_ok());
            }
            // A key trusted for another log does not cover it.
            let other = signer.trusted_key("other-log");
            assert!(
                !verify_checkpoint_cose_with_profile(&statement, &[other], SignatureProfile::Cnsa2)
                    .ok
            );
        }
    }
}

/// Peaks of the other log hash are refused before the signer is called, in
/// both directions, and so is a record whose roots are not the profile's.
#[test]
fn the_other_log_hash_is_refused_before_signing() {
    // A CNSA 2.0 signer over a SHA-256 tree.
    let mut sha256 = MemoryNodeStore::new();
    for n in 0..7u8 {
        add_leaf(&mut sha256, leaf_hash(&[n; 32])).unwrap();
    }
    let counting = Counting::new(cnsa2_signer(9));
    let cut = cut_checkpoint(&sha256, 11, 0, "cnsa-log", AT, &counting).unwrap();
    let error = cut.statement.unwrap_err().to_string();
    assert!(error.contains("commitment-length"), "{error}");
    assert_eq!(counting.calls.get(), 0);

    // A default-profile ML-DSA-87 signer over a SHA-384 tree.
    let tree = sha384_log(7);
    let counting =
        Counting::new(MlDsaSigner::from_seed(MlDsaAlgorithm::MlDsa87, &[9; 32]).unwrap());
    let cut = cut_checkpoint(&tree, 11, 0, "cnsa-log", AT, &counting).unwrap();
    let error = cut.statement.unwrap_err().to_string();
    assert!(error.contains("commitment-length"), "{error}");
    assert_eq!(counting.calls.get(), 0);

    // checkpoint_to_cose_peaks with 32-byte prev peaks and 48-byte new ones.
    let counting = Counting::new(cnsa2_signer(9));
    let made = cut_checkpoint(&tree, 11, 0, "cnsa-log", AT, &cnsa2_signer(9)).unwrap();
    let mixed = checkpoint_to_cose_peaks(
        &made.record,
        &counting,
        &tree.peaks_at(11).unwrap(),
        Some(&[vec![0; 32]]),
        None,
        None,
    );
    assert!(mixed.unwrap_err().to_string().contains("commitment-length"));
    assert_eq!(counting.calls.get(), 0);

    // The JSON record form: a SHA-256 root is refused before signing; the
    // CNSA 2.0 record signs and verifies under the profile only.
    let mut record: CheckpointRecord = made.record.clone();
    let counting = Counting::new(cnsa2_signer(9));
    let narrow = CheckpointRecord {
        root: "ab".repeat(32),
        ..record.clone()
    };
    assert!(try_sign_checkpoint_digest(&narrow, &counting).is_err());
    assert_eq!(counting.calls.get(), 0);
    record.signature = try_sign_checkpoint_digest(&record, &counting).unwrap();
    let key = cnsa2_signer(9).trusted_key("cnsa-log");
    assert!(
        record.verify_signature_with_profile(std::slice::from_ref(&key), SignatureProfile::Cnsa2)
    );
    assert!(!record.verify_signature_with_keys(std::slice::from_ref(&key)));
}

/// CNSA 2.0 signs with ML-DSA-87 only.
#[test]
fn the_cnsa2_profile_needs_ml_dsa_87() {
    let ml_dsa_65 = MlDsaSigner::from_seed(MlDsaAlgorithm::MlDsa65, &[7; 32]).unwrap();
    assert!(ml_dsa_65.with_profile(SignatureProfile::Cnsa2).is_err());
    let default = MlDsaSigner::from_seed(MlDsaAlgorithm::MlDsa87, &[7; 32]).unwrap();
    assert_eq!(default.profile(), SignatureProfile::Default);
    assert_eq!(default.key_id().len(), 64);
    let cnsa2 = default.with_profile(SignatureProfile::Cnsa2).unwrap();
    assert_eq!(cnsa2.profile(), SignatureProfile::Cnsa2);
    assert_eq!(cnsa2.key_id().len(), 96);
    assert_eq!(SignatureProfile::Cnsa2.log_hash(), LogHash::Sha384);
    assert!(SignatureProfile::Cnsa2.accepts(-50));
    assert!(!SignatureProfile::Cnsa2.accepts(-49));
    assert!(!SignatureProfile::Cnsa2.accepts(-19));
}

/// A first CNSA 2.0 statement from `checkpoint_to_cose_peaks` is the one
/// `cut_checkpoint` writes for the same record.
#[test]
fn checkpoint_to_cose_peaks_signs_a_cut_record() {
    let signer = cnsa2_signer(9);
    let tree = sha384_log(7);
    let made = cut_checkpoint(&tree, 11, 0, "cnsa-log", AT, &signer).unwrap();
    let statement = checkpoint_to_cose_peaks(
        &made.record,
        &signer,
        &tree.peaks_at(11).unwrap(),
        None,
        None,
        None,
    )
    .unwrap();
    let key = signer.trusted_key("cnsa-log");
    let verified = verify_checkpoint_cose_with_profile(&statement, &[key], SignatureProfile::Cnsa2);
    assert!(verified.ok, "{:?}", verified.errors);
}

mod runner {
    use super::*;
    use cll::log::memory::MemoryStore;
    use cll::log::{AppendInput, CheckpointStateStore, EntryStore, ErrorCode, Timestamp};
    use cll::runner::{CheckpointRunner, RunnerConfig};
    use std::sync::Arc;

    fn append(store: &MemoryStore, count: u8) {
        let base = store.load_cll().unwrap().indexed_seq as u8;
        for n in base..base + count {
            store
                .append(&AppendInput {
                    value: vec![n + 1; store.load_cll().unwrap().hash.size()],
                    appended_at: Timestamp::from_unix_millis(1_797_422_400_000 + i64::from(n)),
                })
                .unwrap();
        }
    }

    fn config(witnesses: &[&str]) -> RunnerConfig {
        RunnerConfig {
            cadence_entries: 1,
            witness_ids: witnesses.iter().map(|id| (*id).to_owned()).collect(),
            ..RunnerConfig::new("cnsa-log")
        }
    }

    fn now() -> Timestamp {
        Timestamp::parse("2026-12-21T12:00:00.000Z").unwrap()
    }

    /// A CNSA 2.0 runner over a sha384 log signs checkpoints that verify
    /// under the profile, and checks them again on every later pass.
    #[test]
    fn a_cnsa2_runner_checkpoints_a_sha384_log() {
        let store = Arc::new(MemoryStore::with_hash(LogHash::Sha384));
        let runner = CheckpointRunner::new(config(&[]), store.clone(), cnsa2_signer(9)).unwrap();
        let key = cnsa2_signer(9).trusted_key("cnsa-log");
        let mut tree = LogNodes::new(LogHash::Sha384);
        let mut previous = 0;
        for count in [7u8, 14] {
            append(&store, count);
            runner.catch_up(now()).unwrap();
            let state = store.load_cll().unwrap();
            while tree.size() < state.size {
                let seq = cll::mmr::leaf_count(tree.size()).unwrap() as u8;
                tree.append(&[seq + 1; 48]).unwrap();
            }
            assert_eq!(state.nodes, tree.nodes());
            let checkpoint = state.checkpoint.unwrap();
            assert_eq!(checkpoint.peaks, tree.peaks_at(state.size).unwrap());
            let verified = verify_checkpoint_cose_with_profile(
                &checkpoint.bytes,
                std::slice::from_ref(&key),
                SignatureProfile::Cnsa2,
            );
            assert!(verified.ok, "{:?}", verified.errors);
            let decoded = verified.decoded.unwrap();
            assert_eq!(decoded.prev_size, previous);
            assert_eq!(decoded.peaks, checkpoint.peaks);
            assert!(verify_wire02_checkpoint_with_profile(
                &checkpoint.bytes,
                &key.public_key,
                SignatureProfile::Cnsa2
            )
            .is_ok());
            previous = state.size;
        }
        // A pass with nothing to do still checks the stored checkpoint.
        assert!(!runner.run_once(now()).unwrap());
    }

    /// The signer's profile and the store's log hash must agree, and a sha384
    /// log takes no witnesses: each refusal is `unsupported`, naming the log's
    /// hash, and nothing is written.
    #[test]
    fn mismatches_are_refused_before_anything_is_written() {
        let check = |store: Arc<MemoryStore>, outcome: cll::log::Result<bool>, hash: &str| {
            let before = store.load_cll().unwrap();
            let error = outcome.unwrap_err();
            assert_eq!(error.code(), ErrorCode::Unsupported, "{error}");
            assert!(error.to_string().contains(hash), "{error}");
            assert_eq!(store.load_cll().unwrap(), before);
            assert_eq!(before.size, 0);
        };

        // A CNSA 2.0 signer over a sha256 log.
        let store = Arc::new(MemoryStore::new());
        append(&store, 3);
        let runner = CheckpointRunner::new(config(&[]), store.clone(), cnsa2_signer(9)).unwrap();
        check(store.clone(), runner.run_once(now()), "sha256");

        // A default-profile signer over a sha384 log.
        let store = Arc::new(MemoryStore::with_hash(LogHash::Sha384));
        append(&store, 3);
        let signer = MlDsaSigner::from_seed(MlDsaAlgorithm::MlDsa87, &[9; 32]).unwrap();
        let runner = CheckpointRunner::new(config(&[]), store.clone(), signer).unwrap();
        check(store.clone(), runner.run_once(now()), "sha384");

        // Witnesses on a sha384 log.
        let runner =
            CheckpointRunner::new(config(&["w-a"]), store.clone(), cnsa2_signer(9)).unwrap();
        let error = runner.run_once(now()).unwrap_err();
        assert!(error.to_string().contains("witness"), "{error}");
        check(store, runner.run_once(now()), "sha384");
    }

    /// A stored interior node that is not the hash of its children is
    /// `corrupt` before the runner signs, as in Go: no stored checkpoint
    /// covers the unsigned tail, so only this check keeps a wrong root from
    /// being signed.
    #[test]
    fn a_wrong_interior_node_is_corrupt_before_signing() {
        let store = Arc::new(MemoryStore::with_hash(LogHash::Sha384));
        append(&store, 2);
        let mut tree = LogNodes::new(LogHash::Sha384);
        tree.append(&[1; 48]).unwrap();
        tree.append(&[2; 48]).unwrap();
        let mut nodes = tree.nodes().to_vec();
        nodes[2] = vec![0xee; 48];
        let mut next = store.load_cll().unwrap();
        next.size = 3;
        next.indexed_seq = 2;
        next.nodes = nodes;
        store.commit_cll(0, None, &next).unwrap();

        let runner = CheckpointRunner::new(config(&[]), store.clone(), cnsa2_signer(9)).unwrap();
        let error = runner.run_once(now()).unwrap_err();
        assert_eq!(error.code(), ErrorCode::Corrupt, "{error}");
        assert_eq!(store.load_cll().unwrap(), next);
    }
}

/// The new width-generic API leaves the MMR_SHA256 one as it was: with both
/// node-reader traits in scope a `NodeReader` call is not ambiguous, and an
/// empty `commitment_object` still infers its element type.
mod sha256_api {
    #[allow(unused_imports)]
    use cll::mmr::*;

    #[test]
    fn existing_calls_still_compile() {
        assert_eq!(MemoryNodeStore::new().size(), 0);
        assert_eq!(commitment_object(&[]), vec![0x80]);
    }
}
