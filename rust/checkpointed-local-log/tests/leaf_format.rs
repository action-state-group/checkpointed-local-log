// SPDX-License-Identifier: Apache-2.0
//! The two leaf formats: the MMR profile -01 leaf of a new log in a store
//! that declares it, and the -02 leaf of other and older logs. Detection reads a
//! log's node 0; inclusion and range verification take the format.

use cll::checkpoint::{MlDsaAlgorithm, MlDsaSigner, SignatureProfile};
use cll::log::memory::MemoryStore;
use cll::log::{
    AppendInput, CheckpointStateStore, Entry, EntrySource, EntryStore, ErrorCode, LogHash, Result,
    State, Timestamp, WitnessState, WitnessStateStore,
};
use cll::mmr::LogNodes;
use cll::mmr::{
    add_leaf, detect_leaf_format, inclusion_proof, leaf_hash, peaks, root_from_peaks,
    verify_inclusion, verify_inclusion_with_format, Hash, LeafFormat, MemoryNodeStore, NodeReader,
};
use cll::range_proof::{range_proof, verify_range, verify_range_with_format};
use cll::runner::{CheckpointRunner, RunnerConfig};
use std::sync::Arc;

/// MMR profile -01 Appendix A: an entry digest and its leaf value at index
/// 0 and at index 7, with empty ts-leaf-data.
const KAT_ENTRY: &str = "1ef0ae7bbe4ce6c99ab744fe8c27582178d69c660538ef6a4b201cf5a944e17a";
const KAT_LEAF: &str = "60221d6ea9c3744053e7d4d82925dfef8c95e2dc23b89a19000b83a020a34823";
const KAT_LEAF_AT_7: &str = "3c3d7e81366a85002245413041b304e7fa4e9f4b2b1909bed538b85484848293";

fn hex32(text: &str) -> Hash {
    hex::decode(text).unwrap().try_into().unwrap()
}

fn entry(n: u8) -> Hash {
    [n; 32]
}

/// A log of `count` entries in `format`, and its root.
fn log(format: LeafFormat, count: u8) -> (MemoryNodeStore, Hash) {
    let mut nodes = MemoryNodeStore::new();
    for n in 1..=count {
        let leaf = format.leaf(nodes.size(), &entry(n)).unwrap();
        add_leaf(&mut nodes, leaf).unwrap();
    }
    let size = nodes.size();
    let peak_values: Vec<Hash> = peaks(size)
        .unwrap()
        .iter()
        .map(|&p| nodes.node(p))
        .collect();
    (nodes, root_from_peaks(&peak_values))
}

#[test]
fn default_is_mmr01_and_names_are_stable() {
    assert_eq!(LeafFormat::default(), LeafFormat::Mmr01);
    assert_eq!(LeafFormat::Mmr01.as_str(), "mmr-profile-01");
    assert_eq!(LeafFormat::Cll02.as_str(), "cll-02");
}

#[test]
fn leaves_are_the_appendix_a_known_answers() {
    let leaf = LeafFormat::Mmr01.leaf(0, &hex32(KAT_ENTRY)).unwrap();
    assert_eq!(hex::encode(leaf), KAT_LEAF);
    let at_7 = LeafFormat::Mmr01.leaf(7, &hex32(KAT_ENTRY)).unwrap();
    assert_eq!(hex::encode(at_7), KAT_LEAF_AT_7);
    assert_eq!(
        LeafFormat::Cll02.leaf(0, &hex32(KAT_ENTRY)).unwrap(),
        leaf_hash(&hex32(KAT_ENTRY))
    );
}

#[test]
fn detection_reads_node_0() {
    let e = hex32(KAT_ENTRY);
    assert_eq!(
        detect_leaf_format(&hex32(KAT_LEAF), &e).unwrap(),
        LeafFormat::Mmr01
    );
    assert_eq!(
        detect_leaf_format(&leaf_hash(&e), &e).unwrap(),
        LeafFormat::Cll02
    );
    // Node 0 of another entry, in either format, is neither.
    let other = entry(9);
    assert!(detect_leaf_format(&hex32(KAT_LEAF), &other).is_err());
    assert!(detect_leaf_format(&leaf_hash(&e), &other).is_err());
}

#[test]
fn inclusion_verifies_only_under_the_log_format() {
    for format in [LeafFormat::Mmr01, LeafFormat::Cll02] {
        let other = match format {
            LeafFormat::Mmr01 => LeafFormat::Cll02,
            LeafFormat::Cll02 => LeafFormat::Mmr01,
        };
        let (nodes, root) = log(format, 7);
        let size = nodes.size();
        for index in 0..7u64 {
            let proof = inclusion_proof(&nodes, index, size).unwrap();
            let e = entry(index as u8 + 1);
            assert!(verify_inclusion_with_format(
                format, &root, size, index, &e, &proof
            ));
            assert!(!verify_inclusion_with_format(
                other, &root, size, index, &e, &proof
            ));
            assert_eq!(
                verify_inclusion(LeafFormat::Cll02, &root, size, index, &e, &proof),
                format == LeafFormat::Cll02
            );
        }
    }
}

#[test]
fn range_verifies_only_under_the_log_format() {
    for format in [LeafFormat::Mmr01, LeafFormat::Cll02] {
        let other = match format {
            LeafFormat::Mmr01 => LeafFormat::Cll02,
            LeafFormat::Cll02 => LeafFormat::Mmr01,
        };
        let (nodes, root) = log(format, 7);
        let size = nodes.size();
        let (from, to) = (1u64, 5u64);
        let proof = range_proof(&nodes, from, to, size).unwrap();
        let digests: Vec<Hash> = (from..=to).map(|i| entry(i as u8 + 1)).collect();
        assert!(verify_range_with_format(
            format, &root, size, from, to, &digests, &proof
        ));
        assert!(!verify_range_with_format(
            other, &root, size, from, to, &digests, &proof
        ));
        assert_eq!(
            verify_range(LeafFormat::Cll02, &root, size, from, to, &digests, &proof),
            format == LeafFormat::Cll02
        );
    }
}

#[test]
fn a_sha384_log_has_no_cll02_leaf() {
    assert!(LogNodes::new(LogHash::Sha384)
        .with_leaf_format(LeafFormat::Cll02)
        .is_err());

    let store = Arc::new(MemoryStore::with_hash(LogHash::Sha384));
    store
        .append(&AppendInput {
            value: vec![1; 48],
            appended_at: Timestamp::from_unix_millis(1_788_436_800_000),
        })
        .unwrap();
    let signer = MlDsaSigner::from_seed(MlDsaAlgorithm::MlDsa87, &[9; 32])
        .unwrap()
        .with_profile(SignatureProfile::Cnsa2)
        .unwrap();
    let config = RunnerConfig {
        leaf_format: Some(LeafFormat::Cll02),
        ..RunnerConfig::new("generic-log")
    };
    let runner = CheckpointRunner::new(config, store.clone(), signer).unwrap();
    let error = runner
        .run_once(Timestamp::from_unix_millis(1_788_436_900_000))
        .unwrap_err();
    assert_eq!(error.code(), ErrorCode::Invalid, "{error}");
    assert!(store.load_cll().unwrap().nodes.is_empty());
}

#[test]
fn a_writer_that_names_no_format_follows_the_log_hash() {
    let e = entry(1);
    let positional = LeafFormat::Mmr01.leaf(0, &e).unwrap().to_vec();
    assert_eq!(LogHash::Sha256.entry_leaf(0, &e), positional);
    let mut sha256 = LogNodes::new(LogHash::Sha256);
    sha256.append(&e).unwrap();
    assert_eq!(sha256.nodes()[0], positional);

    // MMR_SHA384 logs have the -01 leaf only, and its CNSA 2.0 runner starts.
    let store = Arc::new(MemoryStore::with_hash(LogHash::Sha384));
    store
        .append(&AppendInput {
            value: vec![1; 48],
            appended_at: Timestamp::from_unix_millis(1_788_436_800_000),
        })
        .unwrap();
    let signer = MlDsaSigner::from_seed(MlDsaAlgorithm::MlDsa87, &[9; 32])
        .unwrap()
        .with_profile(SignatureProfile::Cnsa2)
        .unwrap();
    let config = RunnerConfig {
        cadence_entries: 1,
        ..RunnerConfig::new("generic-log")
    };
    let runner = CheckpointRunner::new(config, store.clone(), signer).unwrap();
    assert!(runner
        .run_once(Timestamp::from_unix_millis(1_788_436_900_000))
        .unwrap());
    assert_eq!(
        store.load_cll().unwrap().nodes[0],
        LogHash::Sha384.entry_leaf(0, &[1; 48])
    );
}

/// A wrapper that does not forward `defaults_to_mmr01`.
struct Silent(Arc<MemoryStore>);

impl EntrySource for Silent {
    fn scan_entries(&self, after_seq: u64, limit: usize) -> Result<Vec<Entry>> {
        self.0.scan_entries(after_seq, limit)
    }
}

impl CheckpointStateStore for Silent {
    fn load_cll(&self) -> Result<State> {
        self.0.load_cll()
    }

    fn commit_cll(
        &self,
        expected_size: u64,
        expected_checkpoint: Option<&[u8]>,
        next: &State,
    ) -> Result<()> {
        self.0.commit_cll(expected_size, expected_checkpoint, next)
    }
}

impl WitnessStateStore for Silent {
    fn pending_witnesses(&self, now: Timestamp, limit: usize) -> Result<Vec<WitnessState>> {
        self.0.pending_witnesses(now, limit)
    }

    fn pending_witnesses_for(
        &self,
        witness_id: &str,
        now: Timestamp,
        limit: usize,
    ) -> Result<Vec<WitnessState>> {
        self.0.pending_witnesses_for(witness_id, now, limit)
    }

    fn get_witness(&self, witness_id: &str, checkpoint_size: u64) -> Result<Option<WitnessState>> {
        self.0.get_witness(witness_id, checkpoint_size)
    }

    fn commit_witness(&self, expected_attempts: u32, next: &WitnessState) -> Result<()> {
        self.0.commit_witness(expected_attempts, next)
    }
}

#[test]
fn a_store_that_declares_nothing_gets_the_cll02_leaf() {
    let store = Arc::new(MemoryStore::new());
    store
        .append(&AppendInput {
            value: entry(1).to_vec(),
            appended_at: Timestamp::from_unix_millis(1_788_436_800_000),
        })
        .unwrap();
    let signer = MlDsaSigner::from_seed(MlDsaAlgorithm::MlDsa65, &[9; 32]).unwrap();
    let config = RunnerConfig {
        cadence_entries: 1,
        ..RunnerConfig::new("generic-log")
    };
    let runner = CheckpointRunner::new(config, Arc::new(Silent(store.clone())), signer).unwrap();
    assert!(runner
        .run_once(Timestamp::from_unix_millis(1_788_436_900_000))
        .unwrap());
    assert_eq!(
        store.load_cll().unwrap().nodes[0],
        LeafFormat::Cll02.leaf(0, &entry(1)).unwrap().to_vec()
    );
}

#[test]
fn the_memory_store_declares_the_newer_default() {
    assert!(MemoryStore::new().defaults_to_mmr01());
}

#[cfg(unix)]
#[test]
fn the_jsonl_store_declares_the_newer_default() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("log.jsonl");
    cll::log::jsonl::JsonlStore::init(&path).unwrap();
    let jsonl = cll::log::jsonl::JsonlStore::open(&path).unwrap();
    assert!(jsonl.defaults_to_mmr01());
}

#[cfg(feature = "sqlite")]
#[test]
fn the_sqlite_store_declares_the_newer_default() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("log.db");
    cll::log::sqlite::SqliteStore::init(&path, "leaf-default").unwrap();
    let sqlite = cll::log::sqlite::SqliteStore::open(&path, "leaf-default").unwrap();
    assert!(sqlite.defaults_to_mmr01());
}
