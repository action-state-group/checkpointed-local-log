// SPDX-License-Identifier: Apache-2.0
//! The check a zero-knowledge proof over a log interval runs.
//!
//! It is `Target` of `formal/CLL/Interval.lean`: appending the digests of
//! some records to the peaks of checkpoint `c1` gives checkpoint `c2`, and
//! `result` says whether every one of those records satisfies the predicate.
//! The records are the private input. Everything in [`Journal`] is public.
//!
//! The leaf and node values are those of draft-mih-scitt-checkpointed-local-log
//! ("The Log Structure") with the MMR profile's `add_leaf_hash`, as
//! this repository's `cll::mmr::LogNodes::append` computes them for a SHA-256
//! log.
#![no_std]
#![forbid(unsafe_code)]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// A SHA-256 value.
pub type Hash = [u8; 32];

/// No MMR this size or larger is accepted, as in `cll::mmr`.
pub const MAX_MMR_SIZE: u64 = 1 << 50;

/// The log identity: the checkpoint's `iss` and `sub`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogId {
    pub iss: String,
    pub sub: String,
}

/// What a checkpoint commits: `log_size` and the peaks of `commitment`,
/// tallest first.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Checkpoint {
    pub size: u64,
    pub peaks: Vec<Hash>,
}

/// The public inputs of a proof: `(L, C1, C2, digest(P), result)`.
/// A verifier accepts only `result == true`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Journal {
    pub log_id: LogId,
    pub c1: Checkpoint,
    pub c2: Checkpoint,
    pub predicate_digest: Hash,
    pub result: bool,
}

/// The example predicate family: a record's kind is one of the listed
/// kinds. A record is `len || kind || body`, `len` one byte.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Predicate {
    KindIn(Vec<Vec<u8>>),
}

impl Predicate {
    /// The digest that identifies the predicate: SHA-256 over a tag and the
    /// kinds in the order given, each with its length. Two lists in
    /// different orders are different predicates.
    pub fn digest(&self) -> Hash {
        let Predicate::KindIn(kinds) = self;
        let mut h = Sha256::new();
        h.update(b"cll-interval-predicate/kind-in/v1\0");
        h.update((kinds.len() as u64).to_be_bytes());
        for kind in kinds {
            h.update((kind.len() as u64).to_be_bytes());
            h.update(kind);
        }
        h.finalize().into()
    }

    /// Whether the record satisfies the predicate. A record too short to
    /// hold the kind it announces does not.
    pub fn eval(&self, record: &[u8]) -> bool {
        let Predicate::KindIn(kinds) = self;
        let Some((&len, rest)) = record.split_first() else {
            return false;
        };
        let Some(kind) = rest.get(..len as usize) else {
            return false;
        };
        kinds.iter().any(|k| k == kind)
    }
}

/// The entry the log holds for a record: its SHA-256 digest.
pub fn record_digest(record: &[u8]) -> Hash {
    Sha256::digest(record).into()
}

/// Why no proof exists for the inputs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// `c1.size` is not the size of any MMR, or a size is too large.
    InvalidSize,
    /// `c1` does not carry one peak for each peak of its size.
    PeakCount,
    /// Appending the records to `c1` does not give `c2`.
    NotAnExtension,
    /// The private input is not a sequence of framed records.
    Framing,
}

/// The records as one byte string, each as its length (four bytes,
/// little-endian) and its bytes: how the prover hands them to the guest,
/// which reads bytes far more cheaply than a decoded list. `None`, before
/// anything is copied, when the framed records would not fit a four-byte
/// length, which is how the guest is told their size.
pub fn frame_records<R: AsRef<[u8]>>(records: &[R]) -> Option<Vec<u8>> {
    let total = records.iter().try_fold(0usize, |sum, r| {
        sum.checked_add(r.as_ref().len())?.checked_add(4)
    })?;
    u32::try_from(total).ok()?;
    let mut out = Vec::with_capacity(total);
    for record in records {
        let record = record.as_ref();
        out.extend_from_slice(&(record.len() as u32).to_le_bytes());
        out.extend_from_slice(record);
    }
    Some(out)
}

/// The records of [`frame_records`], borrowed from `framed`.
pub fn unframe_records(mut framed: &[u8]) -> Result<Vec<&[u8]>, Error> {
    let mut records = Vec::new();
    while !framed.is_empty() {
        let (len, rest) = framed.split_first_chunk::<4>().ok_or(Error::Framing)?;
        let len = u32::from_le_bytes(*len) as usize;
        if rest.len() < len {
            return Err(Error::Framing);
        }
        let (record, rest) = rest.split_at(len);
        records.push(record);
        framed = rest;
    }
    Ok(records)
}

/// The heights of the peaks of an MMR of `size` nodes, tallest first.
fn peak_heights(size: u64) -> Result<Vec<u32>, Error> {
    if size >= MAX_MMR_SIZE {
        return Err(Error::InvalidSize);
    }
    let mut heights = Vec::new();
    let mut remaining = size;
    while remaining > 0 {
        let mut h = 0u32;
        while (1u64 << (h + 2)) - 1 <= remaining {
            h += 1;
        }
        // Peak heights fall strictly, or `size` is no MMR's node count.
        if heights.last().is_some_and(|&prev| h >= prev) {
            return Err(Error::InvalidSize);
        }
        heights.push(h);
        remaining -= (1u64 << (h + 1)) - 1;
    }
    Ok(heights)
}

/// The peaks of a log, tallest first, each with its height: what appending
/// needs, and all a checkpoint gives.
struct Frontier {
    size: u64,
    peaks: Vec<(u32, Hash)>,
    /// SHA-256 of the empty ts-leaf-data, part of every leaf pre-image.
    empty: Hash,
}

impl Frontier {
    fn open(c: &Checkpoint) -> Result<Self, Error> {
        let heights = peak_heights(c.size)?;
        if heights.len() != c.peaks.len() {
            return Err(Error::PeakCount);
        }
        Ok(Frontier {
            size: c.size,
            peaks: heights.into_iter().zip(c.peaks.iter().copied()).collect(),
            empty: Sha256::digest([]).into(),
        })
    }

    /// The profile's `add_leaf_hash` on peak values only.
    fn append(&mut self, entry: &Hash) {
        // The leaf takes node index `size`; values commit the index plus 1.
        let mut h = Sha256::new();
        h.update([0x00u8]);
        h.update((self.size + 1).to_be_bytes());
        h.update(self.empty);
        h.update(entry);
        let mut current: Hash = h.finalize().into();
        let mut height = 0u32;
        let mut added = 1u64;
        while let Some(&(peak_height, left)) = self.peaks.last() {
            if peak_height != height {
                break;
            }
            self.peaks.pop();
            let mut h = Sha256::new();
            h.update((self.size + added + 1).to_be_bytes());
            h.update(left);
            h.update(current);
            current = h.finalize().into();
            height += 1;
            added += 1;
        }
        self.peaks.push((height, current));
        self.size += added;
    }

    fn matches(&self, c: &Checkpoint) -> bool {
        self.size == c.size
            && self.peaks.len() == c.peaks.len()
            && self.peaks.iter().zip(&c.peaks).all(|((_, a), b)| a == b)
    }
}

/// Checks that appending the digests of `records` to `c1` gives `c2`, and
/// returns the public inputs, `result` saying whether every record satisfies
/// `predicate`. An error means there is nothing to prove.
pub fn check<R: AsRef<[u8]>>(
    log_id: LogId,
    c1: Checkpoint,
    c2: Checkpoint,
    predicate: &Predicate,
    records: &[R],
) -> Result<Journal, Error> {
    // The bound holds for both checkpoints, not only the one opened.
    if c2.size >= MAX_MMR_SIZE {
        return Err(Error::InvalidSize);
    }
    let mut frontier = Frontier::open(&c1)?;
    let mut result = true;
    for record in records {
        let record = record.as_ref();
        frontier.append(&record_digest(record));
        result &= predicate.eval(record);
    }
    if !frontier.matches(&c2) {
        return Err(Error::NotAnExtension);
    }
    Ok(Journal {
        log_id,
        c1,
        c2,
        predicate_digest: predicate.digest(),
        result,
    })
}
