//! Merkle Mountain Range (MMR) core algorithm -- byte-for-byte port of the
//! Python reference's `cll.checkpoint.core` (see that module's docstring for
//! the full provenance/design rationale; this port carries only the wire
//! contract, not the essay).
//!
//! Classic flat-array MMR: 0-indexed node positions, grown strictly left to
//! right, interior nodes appear immediately after both of their children.
//!
//! Hashing scheme (MMRIVER-draft-compatible, position-committed):
//!   leaf value    = [`LeafFormat::leaf`]: by default the MMR profile -01
//!                   leaf, sha256(0x00 || be64(pos + 1) || sha256("") ||
//!                   body_digest) with `pos` the leaf's node index; in a
//!                   -02 log `leaf_hash` = sha256(0x00 || body_digest)
//!   interior_hash = sha256(be64(position + 1) || left || right)
//!   root          = bagged peaks, right-to-left, no domain-separator byte:
//!                   pop the two rightmost peak hashes, combine as
//!                   sha256(right || left), push the result back, repeat
//!                   until one hash remains
//!   root of an empty MMR = 32 zero bytes
//!
//! That is MMR_SHA256, the default log hash, which the `[u8; 32]` API below
//! ([`Hash`](type@Hash), [`add_leaf`], [`MemoryNodeStore`] and the proofs) builds. A log
//! of the CNSA 2.0 profile of CLL -05 ("The Log Structure") is MMR_SHA384:
//! 48-byte nodes, and the -01 positional leaf
//! `sha384(0x00 || be64(position + 1) || sha384("") || entry)`. [`LogHash`]
//! names the hash of a log and [`LogNodes`] builds an MMR of either.

use sha2::{Digest, Sha256};
use std::fmt;

/// The hash H of a log: the function behind its leaf values, interior nodes
/// and bagged root, and so the width of every node, entry and peak (32 bytes
/// for MMR_SHA256, 48 for MMR_SHA384). It is chosen when a log is created
/// and read from its store, never inferred from a width. Go's `mmr.Hash`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum LogHash {
    /// MMR_SHA256, the default.
    #[default]
    Sha256,
    /// MMR_SHA384, the log hash of the CNSA 2.0 profile.
    Sha384,
}

impl LogHash {
    /// The hash named `sha256` or `sha384`; `None` for any other name.
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "sha256" => Some(Self::Sha256),
            "sha384" => Some(Self::Sha384),
            _ => None,
        }
    }

    /// `sha256` or `sha384`, as stores record it.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Sha256 => "sha256",
            Self::Sha384 => "sha384",
        }
    }

    /// The width of a node, an entry and a peak, in bytes.
    pub const fn size(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
        }
    }

    fn sum(self, parts: &[&[u8]]) -> Vec<u8> {
        match self {
            Self::Sha256 => {
                let mut hasher = Sha256::new();
                parts.iter().for_each(|part| hasher.update(part));
                hasher.finalize().to_vec()
            }
            Self::Sha384 => {
                let mut hasher = sha2::Sha384::new();
                parts.iter().for_each(|part| hasher.update(part));
                hasher.finalize().to_vec()
            }
        }
    }

    /// The format of a tree or leaf made without a store:
    /// [`LeafFormat::default`] on SHA-256. A runner's default is its store's. MMR_SHA384 logs have the -01
    /// leaf only.
    pub(crate) fn default_leaf_format(self) -> LeafFormat {
        match self {
            Self::Sha256 => LeafFormat::default(),
            Self::Sha384 => LeafFormat::Mmr01,
        }
    }

    /// The mmr-profile-01 leaf value of `entry` appended at node `position`:
    /// `H(0x00 || be64(position + 1) || H("") || entry)`. A log whose leaves
    /// are `cll-02` takes [`LeafFormat::leaf`] instead.
    pub fn entry_leaf(self, position: u64, entry: &[u8]) -> Vec<u8> {
        match self.default_leaf_format() {
            LeafFormat::Cll02 => self.sum(&[&[0], entry]),
            LeafFormat::Mmr01 => self.positional_leaf(position, entry),
        }
    }

    fn positional_leaf(self, position: u64, entry: &[u8]) -> Vec<u8> {
        self.sum(&[&[0], &(position + 1).to_be_bytes(), &self.sum(&[]), entry])
    }

    /// The leaf value in `format`, or `None` for a format this hash does not
    /// have: MMR_SHA384 logs have the -01 leaf only.
    fn leaf_in(self, format: LeafFormat, position: u64, entry: &[u8]) -> Option<Vec<u8>> {
        match (format, self) {
            (LeafFormat::Mmr01, _) => Some(self.positional_leaf(position, entry)),
            (LeafFormat::Cll02, Self::Sha256) => Some(self.sum(&[&[0], entry])),
            (LeafFormat::Cll02, Self::Sha384) => None,
        }
    }

    /// The interior node at `position`: `H(be64(position + 1) || left ||
    /// right)`.
    pub fn interior(self, left: &[u8], right: &[u8], position: u64) -> Vec<u8> {
        self.sum(&[&(position + 1).to_be_bytes(), left, right])
    }

    /// The bagged root of `peaks`, as [`root_from_peaks`] bags them; the root
    /// of no peaks is [`Self::size`] zero bytes.
    pub fn root_from_peaks<P: AsRef<[u8]>>(self, peaks: &[P]) -> Vec<u8> {
        let mut hashes: Vec<Vec<u8>> = peaks.iter().map(|p| p.as_ref().to_vec()).collect();
        if hashes.is_empty() {
            return vec![0; self.size()];
        }
        while hashes.len() > 1 {
            let right = hashes.pop().unwrap();
            let left = hashes.pop().unwrap();
            hashes.push(self.sum(&[&right, &left]));
        }
        hashes.pop().unwrap()
    }

    /// The peaks of a draft -04 commitment, which must be a whole number of
    /// [`Self::size`]-byte peaks. The number a size has is the caller's to
    /// check.
    pub fn split_commitment(self, bytes: &[u8]) -> Result<Vec<Vec<u8>>, MmrError> {
        if !bytes.len().is_multiple_of(self.size()) {
            return Err(invalid(format!(
                "commitment: {} bytes is not a whole number of {}-byte peaks",
                bytes.len(),
                self.size()
            )));
        }
        Ok(bytes.chunks(self.size()).map(<[u8]>::to_vec).collect())
    }

    /// The node `hex` names: [`Self::size`] bytes, lowercase or not.
    fn parse_node(self, hex: &str) -> Result<Vec<u8>, ()> {
        let bytes = hex::decode(hex).map_err(|_| ())?;
        (bytes.len() == self.size()).then_some(bytes).ok_or(())
    }
}

impl fmt::Display for LogHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

pub const DIGEST_LEN: usize = 32;
pub const MAX_MMR_SIZE: u64 = 1 << 50;

pub type Hash = [u8; DIGEST_LEN];

#[derive(Debug, thiserror::Error)]
pub enum MmrError {
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
    #[error("integrity error: {0}")]
    Integrity(String),
}

pub(crate) fn invalid(msg: impl Into<String>) -> MmrError {
    MmrError::InvalidArgument(msg.into())
}

pub(crate) fn integrity(msg: impl Into<String>) -> MmrError {
    MmrError::Integrity(msg.into())
}

// -- hashing ------------------------------------------------------------

/// The -02 leaf value, sha256(0x00 || body_digest): [`LeafFormat::Cll02`].
pub fn leaf_hash(body_digest: &Hash) -> Hash {
    let mut hasher = Sha256::new();
    hasher.update([0x00u8]);
    hasher.update(body_digest);
    hasher.finalize().into()
}

/// How a log forms its leaf values from its entries.
///
/// A log keeps one format for its whole life: its leaf 0 shows which, and
/// [`detect_leaf_format`] reads it. A tree made without a store uses the
/// default, [`LeafFormat::Mmr01`]; a runner's default is its store's.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum LeafFormat {
    /// The leaf value of draft-ietf-scitt-receipts-mmr-profile-01 with empty
    /// ts-leaf-data, as CLL -03 specifies:
    /// [`leaf_value(pos, &[], entry)`](crate::profile01::leaf_value).
    #[default]
    Mmr01,
    /// The leaf value of CLL -02, sha256(0x00 || entry) ([`leaf_hash`]),
    /// which logs written before the -01 leaf became the default carry.
    Cll02,
}

impl LeafFormat {
    /// The format's identifier: `"mmr-profile-01"` or `"cll-02"`.
    pub fn as_str(self) -> &'static str {
        match self {
            LeafFormat::Mmr01 => "mmr-profile-01",
            LeafFormat::Cll02 => "cll-02",
        }
    }

    /// The leaf value of `entry` appended at node index `pos` (the MMR size
    /// before the append). `pos` is ignored by [`LeafFormat::Cll02`]; it is
    /// an error for [`LeafFormat::Mmr01`] only when it is `u64::MAX`.
    pub fn leaf(self, pos: u64, entry: &Hash) -> Result<Hash, MmrError> {
        match self {
            LeafFormat::Mmr01 => crate::profile01::leaf_value(pos, &[], entry),
            LeafFormat::Cll02 => Ok(leaf_hash(entry)),
        }
    }
}

impl fmt::Display for LeafFormat {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The format of a log whose node 0 is `node0` and whose first entry is
/// `entry1`. A node 0 that is neither format's leaf of `entry1` is an
/// integrity error: the log is not one this crate wrote.
pub fn detect_leaf_format(node0: &Hash, entry1: &Hash) -> Result<LeafFormat, MmrError> {
    for format in [LeafFormat::Mmr01, LeafFormat::Cll02] {
        if &format.leaf(0, entry1)? == node0 {
            return Ok(format);
        }
    }
    Err(integrity(
        "MMR node 0 is not the leaf of the first entry in any leaf format",
    ))
}

/// `position` is the 0-based array index the new interior node occupies.
pub fn interior_hash(left: &Hash, right: &Hash, position: u64) -> Hash {
    let mut hasher = Sha256::new();
    hasher.update((position + 1).to_be_bytes());
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().into()
}

/// Root = binary-tree bagging of the peaks, right-to-left pairwise folding
/// with NO domain-separator byte. Root of an empty MMR is 32 zero bytes.
pub fn root_from_peaks(peak_hashes: &[Hash]) -> Hash {
    if peak_hashes.is_empty() {
        return [0u8; DIGEST_LEN];
    }
    let mut hashes: Vec<Hash> = peak_hashes.to_vec();
    while hashes.len() > 1 {
        let right = hashes.pop().unwrap();
        let left = hashes.pop().unwrap();
        let mut hasher = Sha256::new();
        hasher.update(right);
        hasher.update(left);
        hashes.push(hasher.finalize().into());
    }
    hashes[0]
}

// -- conformant commitment object ----------------------------------------
//
// The MMRIVER / draft-bryce-cose-receipts-mmr-profile conformant commitment
// object for an MMR accumulator: canonical/deterministic CBOR array of
// 32-byte strings, `[ *bstr ]`, hand-rolled (RFC 8949 SS4.2 has exactly one
// valid encoding for this shape) rather than built on a CBOR library
// dependency -- see `commitment-conformance-vectors/` for pinned vectors.

fn cbor_uint_header(major_type: u8, n: u64) -> Vec<u8> {
    let prefix = major_type << 5;
    if n < 24 {
        vec![prefix | n as u8]
    } else if n < 1 << 8 {
        vec![prefix | 24, n as u8]
    } else if n < 1 << 16 {
        let mut v = vec![prefix | 25];
        v.extend_from_slice(&(n as u16).to_be_bytes());
        v
    } else if n < 1u64 << 32 {
        let mut v = vec![prefix | 26];
        v.extend_from_slice(&(n as u32).to_be_bytes());
        v
    } else {
        let mut v = vec![prefix | 27];
        v.extend_from_slice(&n.to_be_bytes());
        v
    }
}

/// The draft -04 `commitment` value: the peaks concatenated, tallest first.
pub fn commitment_concat(peak_hashes: &[Hash]) -> Vec<u8> {
    peak_hashes.concat()
}

/// Splits a draft -04 commitment into its peaks: a multiple of
/// [`DIGEST_LEN`] bytes. The number of peaks a size has is checked by the
/// caller.
pub fn decode_commitment_concat(bytes: &[u8]) -> Result<Vec<Hash>, MmrError> {
    if !bytes.len().is_multiple_of(DIGEST_LEN) {
        return Err(invalid(format!(
            "commitment: {} bytes is not a whole number of {DIGEST_LEN}-byte peaks",
            bytes.len()
        )));
    }
    Ok(bytes.as_chunks::<DIGEST_LEN>().0.to_vec())
}

/// How many of the new accumulator's peaks (of `size`) contain at least one
/// old peak (of `prev_size`): the peaks a consistency path reaches. The rest
/// are the draft -04 proof's right peaks. Several old peaks can share a new
/// peak, so this is not the number of paths.
pub fn covered_new_peaks(prev_size: u64, size: u64) -> Result<usize, MmrError> {
    let new = peaks(size)?;
    let last_old = *peaks(prev_size)?
        .last()
        .ok_or_else(|| invalid("covered_new_peaks: no old peaks"))?;
    // Old peaks are in ascending position order, so the last one is in the
    // highest new peak any of them reaches.
    find_containing_peak(last_old, &new)
        .map(|i| i + 1)
        .ok_or_else(|| invalid("covered_new_peaks: old peak lies outside the new log"))
}

/// The draft -01 commitment object of MMR_SHA256 peaks: a CBOR array of
/// byte strings. [`commitment_object_of`] takes peaks of any width.
pub fn commitment_object(peak_hashes: &[Hash]) -> Vec<u8> {
    commitment_object_of(peak_hashes)
}

/// [`commitment_object`] for peaks of any [`LogHash`] width. Kept separate so
/// that `commitment_object(&[])` still infers its element type.
pub fn commitment_object_of<P: AsRef<[u8]>>(peak_hashes: &[P]) -> Vec<u8> {
    let mut body = cbor_uint_header(4, peak_hashes.len() as u64);
    for p in peak_hashes {
        let p = p.as_ref();
        body.extend(cbor_uint_header(2, p.len() as u64));
        body.extend_from_slice(p);
    }
    body
}

/// Reads one CBOR header at `bytes[*pos..]`, advances `*pos` past it, and
/// returns the encoded length/value. Rejects indefinite-length headers
/// (additional info 31), any major type other than `expected_major`, and
/// any non-minimal argument encoding (RFC 8949 SS4.2.1 requires SS4.1
/// preferred serialization, e.g. `0x18 0x04` for 4) -- `commitment_object` only ever
/// emits minimal definite-length arrays (major 4) of definite-length byte
/// strings (major 2), so this is the inverse of that encoder, not a general
/// CBOR parser.
fn cbor_read_uint_header(
    bytes: &[u8],
    pos: &mut usize,
    expected_major: u8,
) -> Result<u64, MmrError> {
    let byte = *bytes
        .get(*pos)
        .ok_or_else(|| invalid("commitment object: truncated CBOR header"))?;
    let major = byte >> 5;
    let info = byte & 0x1f;
    if major != expected_major {
        return Err(invalid(format!(
            "commitment object: expected CBOR major type {expected_major}, got {major}"
        )));
    }
    *pos += 1;
    // `min` is the smallest value this additional-info width may carry
    // under RFC 8949 SS4.2.1; anything below it has a shorter encoding.
    let (value, min) = match info {
        0..=23 => (info as u64, 0),
        24 => {
            let b = *bytes
                .get(*pos)
                .ok_or_else(|| invalid("commitment object: truncated 1-byte length"))?;
            *pos += 1;
            (b as u64, 24)
        }
        25 => {
            let s = bytes
                .get(*pos..*pos + 2)
                .ok_or_else(|| invalid("commitment object: truncated 2-byte length"))?;
            *pos += 2;
            (u16::from_be_bytes(s.try_into().unwrap()) as u64, 1 << 8)
        }
        26 => {
            let s = bytes
                .get(*pos..*pos + 4)
                .ok_or_else(|| invalid("commitment object: truncated 4-byte length"))?;
            *pos += 4;
            (u32::from_be_bytes(s.try_into().unwrap()) as u64, 1 << 16)
        }
        27 => {
            let s = bytes
                .get(*pos..*pos + 8)
                .ok_or_else(|| invalid("commitment object: truncated 8-byte length"))?;
            *pos += 8;
            (u64::from_be_bytes(s.try_into().unwrap()), 1 << 32)
        }
        31 => {
            return Err(invalid(
                "commitment object: indefinite-length CBOR encoding is not conformant",
            ))
        }
        _ => {
            return Err(invalid(format!(
                "commitment object: reserved CBOR additional info {info}"
            )))
        }
    };
    if value < min {
        return Err(invalid(format!(
            "commitment object: non-minimal CBOR encoding of {value} (additional info {info})"
        )));
    }
    Ok(value)
}

/// Decodes a `commitment_object` byte string back into its peak hashes.
/// Rejects (typed error, never panics) any encoding that is not exactly
/// this module's own canonical form: a definite-length CBOR array (major
/// 4) of definite-length 32-byte strings (major 2), with no trailing
/// bytes.
pub fn decode_commitment_object(bytes: &[u8]) -> Result<Vec<Hash>, MmrError> {
    Ok(decode_commitment_object_with(LogHash::Sha256, bytes)?
        .into_iter()
        .map(|peak| peak.try_into().expect("a 32-byte peak"))
        .collect())
}

/// [`decode_commitment_object`] in a log of the hash `hash`: every peak is a
/// [`LogHash::size`]-byte string.
pub fn decode_commitment_object_with(
    hash: LogHash,
    bytes: &[u8],
) -> Result<Vec<Vec<u8>>, MmrError> {
    let width = hash.size();
    let mut pos = 0usize;
    let count = cbor_read_uint_header(bytes, &mut pos, 4)?;
    // Each peak is at least a 2-byte bstr header plus its width, so a count
    // the remaining input cannot hold is rejected before it sizes an
    // allocation -- a hostile header must not reserve memory it never fills.
    let min_peak_encoded_len = 2 + width as u64;
    if count > (bytes.len() - pos) as u64 / min_peak_encoded_len {
        return Err(invalid(format!(
            "commitment object: array count {count} exceeds what the remaining {} bytes can hold",
            bytes.len() - pos
        )));
    }
    let mut peak_hashes = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let len = cbor_read_uint_header(bytes, &mut pos, 2)?;
        if len != width as u64 {
            return Err(invalid(format!(
                "commitment object: peak byte string length {len} != {width}"
            )));
        }
        let end = pos + width;
        let slice = bytes
            .get(pos..end)
            .ok_or_else(|| invalid("commitment object: truncated peak bytes"))?;
        peak_hashes.push(slice.to_vec());
        pos = end;
    }
    if pos != bytes.len() {
        return Err(invalid(
            "commitment object: trailing bytes after decoding the peak array",
        ));
    }
    Ok(peak_hashes)
}

/// Decodes `bytes` as a commitment object and checks it against the true
/// accumulator's peak hashes. Rejects (typed error) any encoding that
/// fails to decode at all, or that decodes to a different peak list --
/// wrong order, a dropped/duplicated peak, or a single tampered byte all
/// reject here, not just a malformed CBOR structure.
pub fn verify_commitment_object(bytes: &[u8], expected_peaks: &[Hash]) -> Result<(), MmrError> {
    let decoded = decode_commitment_object(bytes)?;
    if decoded != expected_peaks {
        return Err(integrity(
            "commitment object: decoded peaks do not match the true accumulator",
        ));
    }
    Ok(())
}

// -- position math ---------------------------------------------------------

/// Height of the node at 0-indexed position `pos` (0 = leaf level).
pub fn height_at(pos: u64) -> u32 {
    let mut pos1 = pos + 1;
    let mut h: u32 = 0;
    while (1u64 << (h + 1)) - 1 < pos1 {
        h += 1;
    }
    loop {
        if h == 0 {
            return 0;
        }
        let size = (1u64 << (h + 1)) - 1;
        if pos1 == size {
            return h;
        }
        let left_size = (1u64 << h) - 1;
        if pos1 > left_size {
            pos1 -= left_size;
        }
        h -= 1;
    }
}

/// nodeCount(f) = 2f - popcount(f): total node count for `f` leaves.
pub fn node_count(leaf_count_: u64) -> u64 {
    2 * leaf_count_ - leaf_count_.count_ones() as u64
}

/// Peak positions (left to right) of an MMR with `size` nodes.
pub fn peaks(size: u64) -> Result<Vec<u64>, MmrError> {
    if size >= MAX_MMR_SIZE {
        return Err(invalid(format!("invalid MMR size: {size}")));
    }
    let mut result = Vec::new();
    let mut remaining = size;
    let mut offset: u64 = 0;
    let mut prev_height: i64 = i64::MAX;
    while remaining > 0 {
        let mut h: u32 = 0;
        while (1u64 << (h + 2)) - 1 <= remaining {
            h += 1;
        }
        if h as i64 >= prev_height {
            return Err(invalid(format!(
                "invalid MMR size (not a valid node count): {size}"
            )));
        }
        let m_size = (1u64 << (h + 1)) - 1;
        offset += m_size;
        result.push(offset - 1);
        remaining -= m_size;
        prev_height = h as i64;
    }
    Ok(result)
}

/// Number of leaves in an MMR of `size` nodes.
pub fn leaf_count(size: u64) -> Result<u64, MmrError> {
    let pks = peaks(size)?;
    Ok(pks.iter().map(|&p| 1u64 << height_at(p)).sum())
}

/// Position of the nth (0-indexed) leaf.
pub fn leaf_index_to_pos(leaf_index: u64) -> Result<u64, MmrError> {
    let pos = node_count(leaf_index);
    if pos >= MAX_MMR_SIZE {
        return Err(invalid(format!("leaf_index too large: {leaf_index}")));
    }
    Ok(pos)
}

/// Inverse of `leaf_index_to_pos`. Errors if `pos` is not a leaf position.
pub fn pos_to_leaf_index(pos: u64) -> Result<u64, MmrError> {
    if height_at(pos) != 0 {
        return Err(invalid(format!("position {pos} is not a leaf")));
    }
    leaf_count(pos)
}

// -- node storage ------------------------------------------------------------

pub trait NodeReader {
    fn size(&self) -> u64;
    fn node(&self, pos: u64) -> Hash;
}

pub trait NodeAppender: NodeReader {
    fn append_nodes(&mut self, hashes: &[Hash]);
}

#[derive(Default, Clone)]
pub struct MemoryNodeStore {
    nodes: Vec<Hash>,
}

impl MemoryNodeStore {
    pub fn new() -> Self {
        Self::default()
    }
}

impl NodeReader for MemoryNodeStore {
    fn size(&self) -> u64 {
        self.nodes.len() as u64
    }

    fn node(&self, pos: u64) -> Hash {
        self.nodes[pos as usize]
    }
}

impl NodeAppender for MemoryNodeStore {
    fn append_nodes(&mut self, hashes: &[Hash]) {
        self.nodes.extend_from_slice(hashes);
    }
}

/// Append `leaf` (already a leaf hash) to the MMR exposed by `nodes`.
/// Returns the leaf's position and all nodes appended (leaf first, then
/// parents), in append order.
pub fn add_leaf(nodes: &mut impl NodeAppender, leaf: Hash) -> Result<(u64, Vec<Hash>), MmrError> {
    let size = nodes.size();
    let leaf_pos = size;
    let mut new_nodes: Vec<Hash> = vec![leaf];

    let existing_peaks = if size == 0 { Vec::new() } else { peaks(size)? };
    let mut peak_idx = existing_peaks.len() as i64 - 1;

    let mut height: u32 = 0;
    let mut cur_hash = leaf;

    while peak_idx >= 0 && height_at(existing_peaks[peak_idx as usize]) == height {
        let left_pos = existing_peaks[peak_idx as usize];
        let left_hash = nodes.node(left_pos);
        let parent_pos = leaf_pos + new_nodes.len() as u64;
        let parent_hash = interior_hash(&left_hash, &cur_hash, parent_pos);
        new_nodes.push(parent_hash);
        cur_hash = parent_hash;
        height += 1;
        peak_idx -= 1;
    }

    nodes.append_nodes(&new_nodes);
    Ok((leaf_pos, new_nodes))
}

// -- proof paths -------------------------------------------------------------

#[derive(Debug, Clone, Copy)]
struct PathStep {
    sibling_pos: u64,
    /// True if the node on the path-so-far is the RIGHT child here.
    target_is_right: bool,
    parent_pos: u64,
}

/// Index of the peak whose mountain contains `pos`, or `None`.
fn find_containing_peak(pos: u64, peak_positions: &[u64]) -> Option<usize> {
    for (i, &peak_pos) in peak_positions.iter().enumerate() {
        let h = height_at(peak_pos);
        let m_size = (1u64 << (h + 1)) - 1;
        let start = peak_pos + 1 - m_size;
        if start <= pos && pos <= peak_pos {
            return Some(i);
        }
    }
    None
}

/// Bottom-up sibling path from `target_pos` up to (but excluding) the
/// mountain root at `root_pos` (height `height`).
fn locate_path(root_pos: u64, height: u32, target_pos: u64) -> Vec<PathStep> {
    let mut top_down = Vec::new();
    let mut cur_root = root_pos;
    let mut cur_height = height;
    while cur_height > 0 && cur_root != target_pos {
        let parent_pos = cur_root;
        let left_size = (1u64 << cur_height) - 1;
        let left_child_root = cur_root - left_size - 1;
        let right_child_root = cur_root - 1;
        if target_pos <= left_child_root {
            top_down.push(PathStep {
                sibling_pos: right_child_root,
                target_is_right: false,
                parent_pos,
            });
            cur_root = left_child_root;
        } else {
            top_down.push(PathStep {
                sibling_pos: left_child_root,
                target_is_right: true,
                parent_pos,
            });
            cur_root = right_child_root;
        }
        cur_height -= 1;
    }
    top_down.reverse();
    top_down
}

pub(crate) fn parse_digest_hex(h: &str) -> Result<Hash, ()> {
    let bytes = hex::decode(h).map_err(|_| ())?;
    bytes.try_into().map_err(|_| ())
}

// -- inclusion ---------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InclusionProof {
    pub v: u32,
    pub kind: String,
    pub size: u64,
    pub leaf_index: u64,
    pub witness: Vec<String>,
    pub peaks_left: Vec<String>,
    pub peaks_right: Vec<String>,
}

impl fmt::Display for InclusionProof {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "InclusionProof(size={}, leaf_index={})",
            self.size, self.leaf_index
        )
    }
}

pub fn inclusion_proof(
    reader: &impl NodeReader,
    leaf_index: u64,
    size: u64,
) -> Result<InclusionProof, MmrError> {
    inclusion_proof_of(
        &|pos| reader.node(pos).to_vec(),
        reader.size(),
        leaf_index,
        size,
    )
}

/// The inclusion proof of `leaf_index` in the MMR of `size` nodes, reading
/// nodes with `node` from a store holding `held` of them.
fn inclusion_proof_of(
    node: &dyn Fn(u64) -> Vec<u8>,
    held: u64,
    leaf_index: u64,
    size: u64,
) -> Result<InclusionProof, MmrError> {
    let lc = leaf_count(size)?;
    if leaf_index >= lc {
        return Err(invalid(format!("leaf_index out of range: {leaf_index}")));
    }
    if held < size {
        return Err(integrity(format!(
            "reader size {held} is smaller than requested size {size}"
        )));
    }

    let leaf_pos = leaf_index_to_pos(leaf_index)?;
    let pks = peaks(size)?;
    let peak_idx = find_containing_peak(leaf_pos, &pks)
        .ok_or_else(|| integrity(format!("leaf position {leaf_pos} not found under any peak")))?;
    let peak_pos = pks[peak_idx];
    let peak_height = height_at(peak_pos);
    let path = locate_path(peak_pos, peak_height, leaf_pos);

    let witness = path
        .iter()
        .map(|s| hex::encode(node(s.sibling_pos)))
        .collect();
    let peaks_left = pks[..peak_idx]
        .iter()
        .map(|&p| hex::encode(node(p)))
        .collect();
    let peaks_right = pks[peak_idx + 1..]
        .iter()
        .map(|&p| hex::encode(node(p)))
        .collect();

    Ok(InclusionProof {
        v: 1,
        kind: "inclusion".to_string(),
        size,
        leaf_index,
        witness,
        peaks_left,
        peaks_right,
    })
}

/// Pure, total inclusion verification of a [`LeafFormat::Cll02`] leaf. Name
/// the format the log was written with to [`verify_inclusion_with_format`]: this
/// call returns false for a log in [`LeafFormat::Mmr01`], the default for a
/// new log in this crate's stores.
/// Never panics on malformed proof data.
pub fn verify_inclusion(
    root: &Hash,
    size: u64,
    leaf_index: u64,
    body_digest: &Hash,
    proof: &InclusionProof,
) -> bool {
    verify_inclusion_with_format(
        LeafFormat::Cll02,
        root,
        size,
        leaf_index,
        body_digest,
        proof,
    )
}

/// [`verify_inclusion`] for a log whose leaves are in `format`.
pub fn verify_inclusion_with_format(
    format: LeafFormat,
    root: &Hash,
    size: u64,
    leaf_index: u64,
    body_digest: &Hash,
    proof: &InclusionProof,
) -> bool {
    verify_inclusion_in(
        LogHash::Sha256,
        format,
        root,
        size,
        leaf_index,
        body_digest,
        proof,
    )
}

/// [`verify_inclusion`] in a log of the hash `hash`: `root`, `entry` and
/// every node of the proof are [`LogHash::size`] bytes. The leaf is the
/// [`LeafFormat::Cll02`] one for SHA-256, as in [`verify_inclusion`], and
/// [`LogHash::entry_leaf`] for SHA-384. For a SHA-256 log in
/// [`LeafFormat::Mmr01`], the default for a new log in this crate's stores, it returns false: use
/// [`verify_inclusion_with_format`]. Never panics.
pub fn verify_inclusion_with(
    hash: LogHash,
    root: &[u8],
    size: u64,
    leaf_index: u64,
    entry: &[u8],
    proof: &InclusionProof,
) -> bool {
    let format = match hash {
        LogHash::Sha256 => LeafFormat::Cll02,
        _ => LeafFormat::Mmr01,
    };
    verify_inclusion_in(hash, format, root, size, leaf_index, entry, proof)
}

fn verify_inclusion_in(
    hash: LogHash,
    format: LeafFormat,
    root: &[u8],
    size: u64,
    leaf_index: u64,
    entry: &[u8],
    proof: &InclusionProof,
) -> bool {
    (|| -> Result<bool, ()> {
        if proof.v != 1 || proof.kind != "inclusion" {
            return Ok(false);
        }
        if proof.size != size || proof.leaf_index != leaf_index {
            return Ok(false);
        }
        if size >= MAX_MMR_SIZE || root.len() != hash.size() || entry.len() != hash.size() {
            return Ok(false);
        }

        let lc = leaf_count(size).map_err(|_| ())?;
        if leaf_index >= lc {
            return Ok(false);
        }

        let leaf_pos = leaf_index_to_pos(leaf_index).map_err(|_| ())?;
        let pks = peaks(size).map_err(|_| ())?;
        let peak_idx = match find_containing_peak(leaf_pos, &pks) {
            Some(i) => i,
            None => return Ok(false),
        };
        let peak_pos = pks[peak_idx];
        let peak_height = height_at(peak_pos);
        let path = locate_path(peak_pos, peak_height, leaf_pos);

        if proof.witness.len() != path.len() {
            return Ok(false);
        }
        if proof.peaks_left.len() != peak_idx {
            return Ok(false);
        }
        if proof.peaks_right.len() != pks.len() - peak_idx - 1 {
            return Ok(false);
        }

        let parse = |hexes: &[String]| -> Result<Vec<Vec<u8>>, ()> {
            hexes.iter().map(|w| hash.parse_node(w)).collect()
        };
        let witness_bytes = parse(&proof.witness)?;
        let peaks_left_bytes = parse(&proof.peaks_left)?;
        let peaks_right_bytes = parse(&proof.peaks_right)?;

        let leaf = hash.leaf_in(format, leaf_pos, entry).ok_or(())?;
        let acc = fold_path(hash, leaf, &path, &witness_bytes);

        let mut all_peaks = peaks_left_bytes;
        all_peaks.push(acc);
        all_peaks.extend(peaks_right_bytes);
        Ok(hash.root_from_peaks(&all_peaks) == root)
    })()
    .unwrap_or(false)
}

/// Climbs `path` from `acc` with the sibling `witness` at each step.
fn fold_path(hash: LogHash, mut acc: Vec<u8>, path: &[PathStep], witness: &[Vec<u8>]) -> Vec<u8> {
    for (step, sib) in path.iter().zip(witness) {
        acc = if step.target_is_right {
            hash.interior(sib, &acc, step.parent_pos)
        } else {
            hash.interior(&acc, sib, step.parent_pos)
        };
    }
    acc
}

// -- consistency ---------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsistencyProof {
    pub v: u32,
    pub kind: String,
    pub size_a: u64,
    pub size_b: u64,
    pub old_peaks: Vec<String>,
    pub witness: Vec<Vec<String>>,
    pub new_peaks: Vec<String>,
}

pub fn consistency_proof(
    reader: &impl NodeReader,
    size_a: u64,
    size_b: u64,
) -> Result<ConsistencyProof, MmrError> {
    consistency_proof_of(
        &|pos| reader.node(pos).to_vec(),
        reader.size(),
        size_a,
        size_b,
    )
}

/// The consistency proof from `size_a` to `size_b`, reading nodes with `node`
/// from a store holding `held` of them.
fn consistency_proof_of(
    node: &dyn Fn(u64) -> Vec<u8>,
    held: u64,
    size_a: u64,
    size_b: u64,
) -> Result<ConsistencyProof, MmrError> {
    if size_b < size_a {
        return Err(invalid(format!(
            "invalid size_b: {size_b} (must be >= size_a={size_a})"
        )));
    }
    if held < size_b {
        return Err(integrity(format!(
            "reader size {held} is smaller than requested size_b {size_b}"
        )));
    }

    let old_peak_positions = peaks(size_a)?;
    let new_peak_positions = peaks(size_b)?;

    let mut old_peaks = Vec::new();
    let mut witness = Vec::new();

    for &p in &old_peak_positions {
        old_peaks.push(hex::encode(node(p)));

        let containing_idx = find_containing_peak(p, &new_peak_positions).ok_or_else(|| {
            integrity(format!(
                "old peak at position {p} not found in new MMR of size {size_b}"
            ))
        })?;
        let new_peak_pos = new_peak_positions[containing_idx];
        let new_peak_height = height_at(new_peak_pos);
        let path = locate_path(new_peak_pos, new_peak_height, p);

        let w: Vec<String> = path
            .iter()
            .map(|s| hex::encode(node(s.sibling_pos)))
            .collect();
        witness.push(w);
    }

    let new_peaks: Vec<String> = new_peak_positions
        .iter()
        .map(|&p| hex::encode(node(p)))
        .collect();

    Ok(ConsistencyProof {
        v: 1,
        kind: "consistency".to_string(),
        size_a,
        size_b,
        old_peaks,
        witness,
        new_peaks,
    })
}

/// Pure, total consistency verification. Never panics on malformed proof data.
pub fn verify_consistency(
    root_a: &Hash,
    size_a: u64,
    root_b: &Hash,
    size_b: u64,
    proof: &ConsistencyProof,
) -> bool {
    verify_consistency_with(LogHash::Sha256, root_a, size_a, root_b, size_b, proof)
}

/// [`verify_consistency`] in a log of the hash `hash`: both roots and every
/// node of the proof are [`LogHash::size`] bytes. Never panics.
pub fn verify_consistency_with(
    hash: LogHash,
    root_a: &[u8],
    size_a: u64,
    root_b: &[u8],
    size_b: u64,
    proof: &ConsistencyProof,
) -> bool {
    (|| -> Result<bool, ()> {
        if proof.v != 1 || proof.kind != "consistency" {
            return Ok(false);
        }
        if proof.size_a != size_a || proof.size_b != size_b {
            return Ok(false);
        }
        if size_b < size_a || root_a.len() != hash.size() || root_b.len() != hash.size() {
            return Ok(false);
        }

        let old_peak_positions = peaks(size_a).map_err(|_| ())?;
        let new_peak_positions = peaks(size_b).map_err(|_| ())?;

        if proof.old_peaks.len() != old_peak_positions.len() {
            return Ok(false);
        }
        if proof.new_peaks.len() != new_peak_positions.len() {
            return Ok(false);
        }
        if proof.witness.len() != old_peak_positions.len() {
            return Ok(false);
        }

        let parse = |hexes: &[String]| -> Result<Vec<Vec<u8>>, ()> {
            hexes.iter().map(|w| hash.parse_node(w)).collect()
        };
        let old_peaks_bytes = parse(&proof.old_peaks)?;
        let new_peaks_bytes = parse(&proof.new_peaks)?;

        if hash.root_from_peaks(&old_peaks_bytes) != root_a {
            return Ok(false);
        }
        if hash.root_from_peaks(&new_peaks_bytes) != root_b {
            return Ok(false);
        }

        for (i, &p) in old_peak_positions.iter().enumerate() {
            let containing_idx = match find_containing_peak(p, &new_peak_positions) {
                Some(idx) => idx,
                None => return Ok(false),
            };
            let new_peak_pos = new_peak_positions[containing_idx];
            let new_peak_height = height_at(new_peak_pos);
            let path = locate_path(new_peak_pos, new_peak_height, p);

            let w = &proof.witness[i];
            if w.len() != path.len() {
                return Ok(false);
            }
            let w_bytes = parse(w)?;
            let acc = fold_path(hash, old_peaks_bytes[i].clone(), &path, &w_bytes);
            if acc != new_peaks_bytes[containing_idx] {
                return Ok(false);
            }
        }

        Ok(true)
    })()
    .unwrap_or(false)
}

// -- an MMR of either log hash ------------------------------------------------

/// A node store of any [`LogHash`]: what a checkpoint cut reads
/// ([`crate::checkpoint::cut_checkpoint`]). Every [`NodeReader`] is one, of
/// MMR_SHA256; [`LogNodes`] is one of its own hash.
pub trait LogNodeReader {
    /// The log hash, which fixes the width of every node.
    fn log_hash(&self) -> LogHash;
    /// The node count. Not `size`, which would make a call of
    /// [`NodeReader::size`] ambiguous wherever both traits are in scope.
    fn node_count(&self) -> u64;
    /// The node at `pos`, below [`Self::node_count`].
    fn node_bytes(&self, pos: u64) -> Vec<u8>;
}

impl<T: NodeReader + ?Sized> LogNodeReader for T {
    fn log_hash(&self) -> LogHash {
        LogHash::Sha256
    }

    fn node_count(&self) -> u64 {
        NodeReader::size(self)
    }

    fn node_bytes(&self, pos: u64) -> Vec<u8> {
        self.node(pos).to_vec()
    }
}

impl LogNodeReader for LogNodes {
    fn log_hash(&self) -> LogHash {
        self.hash
    }

    fn node_count(&self) -> u64 {
        self.nodes.len() as u64
    }

    fn node_bytes(&self, pos: u64) -> Vec<u8> {
        self.nodes[pos as usize].clone()
    }
}

/// The consistency proof from `size_a` to `size_b` nodes of `nodes`.
pub fn consistency_proof_in(
    nodes: &(impl LogNodeReader + ?Sized),
    size_a: u64,
    size_b: u64,
) -> Result<ConsistencyProof, MmrError> {
    consistency_proof_of(
        &|pos| nodes.node_bytes(pos),
        nodes.node_count(),
        size_a,
        size_b,
    )
}

/// An MMR held in memory, of either [`LogHash`]: the counterpart of
/// [`MemoryNodeStore`] and [`add_leaf`] for a log whose nodes need not be 32
/// bytes. Every node is [`LogHash::size`] bytes. Go's `mmr.Tree`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LogNodes {
    hash: LogHash,
    format: LeafFormat,
    nodes: Vec<Vec<u8>>,
}

impl LogNodes {
    /// An empty MMR of the hash `hash`.
    pub fn new(hash: LogHash) -> Self {
        Self {
            hash,
            format: hash.default_leaf_format(),
            nodes: Vec::new(),
        }
    }

    /// The MMR whose nodes are `nodes`, in position order: a complete MMR
    /// size, every node [`LogHash::size`] bytes and every interior node the
    /// hash of its children, as Go's `mmr.NewWithHash` checks.
    pub fn from_nodes(hash: LogHash, nodes: Vec<Vec<u8>>) -> Result<Self, MmrError> {
        leaf_count(nodes.len() as u64)?;
        for (index, node) in nodes.iter().enumerate() {
            if node.len() != hash.size() {
                return Err(integrity(format!(
                    "node {index} has length {}, a {hash} node is {} bytes",
                    node.len(),
                    hash.size()
                )));
            }
            let pos = index as u64;
            let height = height_at(pos);
            if height > 0 {
                let right = pos - 1;
                let left = pos - (1u64 << height);
                if *node != hash.interior(&nodes[left as usize], &nodes[right as usize], pos) {
                    return Err(integrity(format!(
                        "node {index} is not the hash of its children"
                    )));
                }
            }
        }
        Ok(Self {
            hash,
            format: hash.default_leaf_format(),
            nodes,
        })
    }

    /// The same MMR, appending its leaves in `format`. An MMR_SHA384 log has
    /// the -01 leaf only, so it refuses [`LeafFormat::Cll02`]. Nodes already
    /// held are not checked against `format` (see [`detect_leaf_format`]).
    pub fn with_leaf_format(mut self, format: LeafFormat) -> Result<Self, MmrError> {
        if self.hash == LogHash::Sha384 && format != LeafFormat::Mmr01 {
            return Err(invalid(format!("a {} log has no {format} leaf", self.hash)));
        }
        self.format = format;
        Ok(self)
    }

    /// The log hash.
    pub fn hash(&self) -> LogHash {
        self.hash
    }

    /// The node count.
    pub fn size(&self) -> u64 {
        self.nodes.len() as u64
    }

    /// Every node, in position order.
    pub fn nodes(&self) -> &[Vec<u8>] {
        &self.nodes
    }

    /// The node at `pos`, which must be below [`Self::size`].
    pub fn node(&self, pos: u64) -> &[u8] {
        &self.nodes[pos as usize]
    }

    /// Appends `entry`, [`LogHash::size`] bytes, as a leaf
    /// ([`LogHash::entry_leaf`]) and returns the nodes it added, leaf first.
    pub fn append(&mut self, entry: &[u8]) -> Result<Vec<Vec<u8>>, MmrError> {
        if entry.len() != self.hash.size() {
            return Err(invalid(format!(
                "a {} entry is {} bytes, not {}",
                self.hash,
                self.hash.size(),
                entry.len()
            )));
        }
        let size = self.size();
        let existing_peaks = peaks(size)?;
        let mut current = self
            .hash
            .leaf_in(self.format, size, entry)
            .ok_or_else(|| invalid("leaf format does not fit the log hash"))?;
        let mut added = vec![current.clone()];
        // Merge with each peak of the new leaf's height, lowest first.
        for (height, &peak) in (0u32..).zip(existing_peaks.iter().rev()) {
            if height_at(peak) != height {
                break;
            }
            let parent = size + added.len() as u64;
            current = self
                .hash
                .interior(&self.nodes[peak as usize], &current, parent);
            added.push(current.clone());
        }
        self.nodes.extend(added.iter().cloned());
        Ok(added)
    }

    /// The peaks of the MMR of `size` nodes, tallest first.
    pub fn peaks_at(&self, size: u64) -> Result<Vec<Vec<u8>>, MmrError> {
        if size > self.size() {
            return Err(integrity(format!(
                "the MMR holds {} nodes, not {size}",
                self.size()
            )));
        }
        Ok(peaks(size)?
            .into_iter()
            .map(|p| self.nodes[p as usize].clone())
            .collect())
    }

    /// The inclusion proof of `leaf_index` at `size` nodes.
    pub fn inclusion_proof(&self, leaf_index: u64, size: u64) -> Result<InclusionProof, MmrError> {
        inclusion_proof_of(
            &|pos| self.node(pos).to_vec(),
            self.size(),
            leaf_index,
            size,
        )
    }

    /// The consistency proof from `size_a` to `size_b` nodes.
    pub fn consistency_proof(
        &self,
        size_a: u64,
        size_b: u64,
    ) -> Result<ConsistencyProof, MmrError> {
        consistency_proof_of(&|pos| self.node(pos).to_vec(), self.size(), size_a, size_b)
    }
}
