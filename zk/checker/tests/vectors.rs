// SPDX-License-Identifier: Apache-2.0
//! The checker against `mmr-profile-01-vectors/vectors.json`, which is made
//! from the MMR profile's own python and none of this repository's code.
//!
//! A vector log's `entries` are the records here: the log holds each one's
//! SHA-256 digest, the vector's `entry_digest`. Every checkpoint is read
//! from the vector's `nodes`.
mod common;
use cll_interval_checker::{check, record_digest, Checkpoint, Error, Hash, LogId, Predicate};
use common::{node_count, peak_indices, RefMmr};
use serde_json::Value;

struct Log {
    name: String,
    records: Vec<Vec<u8>>,
    nodes: Vec<Hash>,
    /// Whether every leaf has empty ts-leaf-data, as a CLL's do.
    cll: bool,
    final_checkpoint: Checkpoint,
}

fn hash(v: &Value) -> Hash {
    hex::decode(v.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}

fn logs() -> Vec<Log> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../mmr-profile-01-vectors/vectors.json"
    );
    let doc: Value = serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap();
    doc["logs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|l| Log {
            name: l["name"].as_str().unwrap().into(),
            records: l["entries"]
                .as_array()
                .unwrap()
                .iter()
                .map(|e| hex::decode(e.as_str().unwrap()).unwrap())
                .collect(),
            nodes: l["nodes"].as_array().unwrap().iter().map(hash).collect(),
            cll: l["leaves"]
                .as_array()
                .unwrap()
                .iter()
                .all(|leaf| leaf["ts_leaf_data"] == ""),
            final_checkpoint: Checkpoint {
                size: l["mmr_size"].as_u64().unwrap(),
                peaks: l["accumulator"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(hash)
                    .collect(),
            },
        })
        .collect()
}

impl Log {
    /// The checkpoint after the first `leaves` records, from the vector's
    /// node values.
    fn checkpoint(&self, leaves: usize) -> Checkpoint {
        let size = node_count(leaves as u64);
        Checkpoint {
            size,
            peaks: peak_indices(size)
                .iter()
                .map(|&p| self.nodes[p as usize])
                .collect(),
        }
    }
}

fn log_id() -> LogId {
    LogId {
        iss: "https://log.example".into(),
        sub: "vectors".into(),
    }
}

fn any() -> Predicate {
    Predicate::KindIn(vec![])
}

#[test]
fn every_interval_of_every_cll_vector_log_is_accepted() {
    let mut intervals = 0;
    for log in logs().iter().filter(|l| l.cll) {
        let n = log.records.len();
        // The vector's own accumulator is the last checkpoint.
        assert_eq!(log.checkpoint(n), log.final_checkpoint, "{}", log.name);
        for from in 0..=n {
            for to in from..=n {
                let (c1, c2) = (log.checkpoint(from), log.checkpoint(to));
                let journal = check(
                    log_id(),
                    c1.clone(),
                    c2.clone(),
                    &any(),
                    &log.records[from..to],
                )
                .unwrap_or_else(|e| panic!("{} {from}..{to}: {e:?}", log.name));
                assert_eq!((journal.c1, journal.c2), (c1, c2));
                intervals += 1;
            }
        }
    }
    // 21, 5, 0, 1, 2, 3, 4, 5 and 3 entries: (n + 1)(n + 2) / 2 intervals each.
    assert_eq!(intervals, 253 + 21 + 1 + 3 + 6 + 10 + 15 + 21 + 10);
}

/// The tests' reference MMR builds exactly the vectors' node arrays, so
/// checking the checker against it at sizes the vectors do not reach means
/// something.
#[test]
fn the_reference_mmr_builds_the_vector_nodes() {
    for log in logs().iter().filter(|l| l.cll) {
        let mut reference = RefMmr::default();
        for record in &log.records {
            reference.append(&record_digest(record));
        }
        assert_eq!(reference.nodes, log.nodes, "{}", log.name);
        assert_eq!(reference.checkpoint(), log.final_checkpoint, "{}", log.name);
    }
}

#[test]
fn a_log_whose_leaves_carry_ts_leaf_data_is_not_a_cll() {
    let all = logs();
    let log = all
        .iter()
        .find(|l| !l.cll)
        .expect("a vector log with ts-leaf-data");
    let n = log.records.len();
    assert_eq!(
        check(
            log_id(),
            log.checkpoint(0),
            log.checkpoint(n),
            &any(),
            &log.records
        ),
        Err(Error::NotAnExtension),
        "{}",
        log.name
    );
}

#[test]
fn a_c2_of_another_vector_log_and_a_dropped_entry_are_refused() {
    let all = logs();
    let a = all.iter().find(|l| l.name == "dfr-leaves_5").unwrap();
    let b = all
        .iter()
        .find(|l| l.name == "appendix-a-ts-empty")
        .unwrap();
    assert_eq!(a.final_checkpoint.size, b.final_checkpoint.size);
    assert_eq!(
        check(
            log_id(),
            a.checkpoint(2),
            b.final_checkpoint.clone(),
            &any(),
            &a.records[2..]
        ),
        Err(Error::NotAnExtension)
    );
    assert_eq!(
        check(
            log_id(),
            a.checkpoint(2),
            a.final_checkpoint.clone(),
            &any(),
            &a.records[3..]
        ),
        Err(Error::NotAnExtension)
    );
}
