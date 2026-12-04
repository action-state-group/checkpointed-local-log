//! Leaf values and inclusion proofs of draft-ietf-scitt-receipts-mmr-profile-01,
//! a port of the Python reference's `cll.checkpoint.profile01`.
//!
//! The -01 profile fixes the leaf value (Section 4) and gives the inclusion
//! proof an optional third element, ts-leaf-data (Section 5). Interior node
//! values, tree sizes, accumulators and consistency proofs are unchanged from
//! what [`crate::mmr`] already computes.
//!
//! - [`leaf_value`] is the -01 leaf value. A CLL entry is the profile's
//!   entry-digest and a CLL leaf has empty ts-leaf-data, so a CLL leaf is
//!   `leaf_value(index, b"", entry)`. It is passed to [`crate::mmr::add_leaf`]
//!   as the leaf, with `index` the store's size before the append
//!   (Section 9.1).
//! - [`included_peak`] is the profile's `included_root` (Section 6.2): the
//!   peak an inclusion path implies for a node index and value.
//! - [`encode_inclusion_proof`] and [`decode_inclusion_proof`] are the
//!   `inclusion-proof-content` CBOR array `[index, inclusion-path,
//!   ? ts-leaf-data]`.
//!
//! The vectors in `mmr-profile-01-vectors/` pin every value these produce.

use crate::mmr::{interior_hash, invalid, Hash, MmrError, DIGEST_LEN};
use sha2::{Digest, Sha256};

/// The greatest height of a peak (Section 2); Section 6.1 step 2 bounds
/// `index_height(index) + len(path)` by it.
pub const MAX_PEAK_HEIGHT: u32 = 62;

/// A decoded `inclusion-proof-content`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InclusionProofContent {
    pub index: u64,
    pub path: Vec<Hash>,
    /// Empty when the proof omits ts-leaf-data.
    pub ts_leaf_data: Vec<u8>,
}

fn require_index(index: u64) -> Result<u64, MmrError> {
    if index == u64::MAX {
        return Err(invalid(format!(
            "index must be an integer in [0, 2^64 - 1): {index}"
        )));
    }
    Ok(index)
}

/// Height of the node at zero-based `index`, defined for every `u64`
/// (`mmr::height_at` overflows near `u64::MAX`, which a decoded proof may
/// carry).
fn index_height(index: u64) -> u32 {
    let mut pos = index as u128 + 1;
    // Jump left until `pos` is all ones; its bit length less one is the height.
    while pos.count_ones() != 128 - pos.leading_zeros() {
        let msb = 1u128 << (127 - pos.leading_zeros());
        pos -= msb - 1;
    }
    127 - pos.leading_zeros()
}

/// SHA-256(0x00 || be64(index + 1) || SHA-256(ts_leaf_data) || entry_digest).
///
/// `index` is the zero-based MMR node index the leaf occupies (Section 4.3).
pub fn leaf_value(index: u64, ts_leaf_data: &[u8], entry_digest: &Hash) -> Result<Hash, MmrError> {
    require_index(index)?;
    let ts_digest: Hash = Sha256::digest(ts_leaf_data).into();
    let mut hasher = Sha256::new();
    hasher.update([0x00u8]);
    hasher.update((index + 1).to_be_bytes());
    hasher.update(ts_digest);
    hasher.update(entry_digest);
    Ok(hasher.finalize().into())
}

/// The peak `path` implies for `node_value` at `index` (Section 6.2).
///
/// Errors when the path is longer than Section 6.1 step 2 allows or a parent
/// index would not fit in a `u64`.
pub fn included_peak(index: u64, node_value: &Hash, path: &[Hash]) -> Result<Hash, MmrError> {
    let mut i = require_index(index)?;
    let mut root = *node_value;
    let height = index_height(i);
    if height as usize + path.len() > MAX_PEAK_HEIGHT as usize {
        return Err(invalid("inclusion path is longer than any peak allows"));
    }
    let overflow = || invalid("inclusion path leads past the greatest node index");
    for (g, sibling) in (height..).zip(path) {
        if index_height(i.checked_add(1).ok_or_else(overflow)?) > g {
            // The parent of a right sibling is stored immediately after it.
            i = i.checked_add(1).ok_or_else(overflow)?;
            root = interior_hash(sibling, &root, require_index(i)?);
        } else {
            // The parent of a left sibling follows its right sibling.
            i = i.checked_add(2u64 << g).ok_or_else(overflow)?;
            root = interior_hash(&root, sibling, require_index(i)?);
        }
    }
    Ok(root)
}

fn cbor_head(out: &mut Vec<u8>, major: u8, n: u64) {
    let prefix = major << 5;
    if n < 24 {
        out.push(prefix | n as u8);
    } else if n < 1 << 8 {
        out.extend_from_slice(&[prefix | 24, n as u8]);
    } else if n < 1 << 16 {
        out.push(prefix | 25);
        out.extend_from_slice(&(n as u16).to_be_bytes());
    } else if n < 1 << 32 {
        out.push(prefix | 26);
        out.extend_from_slice(&(n as u32).to_be_bytes());
    } else {
        out.push(prefix | 27);
        out.extend_from_slice(&n.to_be_bytes());
    }
}

/// Deterministic CBOR `[index, inclusion-path, ? ts-leaf-data]`.
///
/// ts-leaf-data is omitted when empty, so the proof has one encoding
/// (Section 5). A receipt carries these bytes wrapped in a CBOR byte string.
pub fn encode_inclusion_proof(
    index: u64,
    path: &[Hash],
    ts_leaf_data: &[u8],
) -> Result<Vec<u8>, MmrError> {
    require_index(index)?;
    let mut out = Vec::with_capacity(16 + path.len() * (2 + DIGEST_LEN) + ts_leaf_data.len());
    cbor_head(&mut out, 4, if ts_leaf_data.is_empty() { 2 } else { 3 });
    cbor_head(&mut out, 0, index);
    cbor_head(&mut out, 4, path.len() as u64);
    for sibling in path {
        cbor_head(&mut out, 2, DIGEST_LEN as u64);
        out.extend_from_slice(sibling);
    }
    if !ts_leaf_data.is_empty() {
        cbor_head(&mut out, 2, ts_leaf_data.len() as u64);
        out.extend_from_slice(ts_leaf_data);
    }
    Ok(out)
}

/// Reads one definite-length, shortest-form CBOR head of major type `major`
/// at `blob[*pos..]` and returns its argument.
fn read_head(blob: &[u8], pos: &mut usize, major: u8, what: &str) -> Result<u64, MmrError> {
    let truncated = || invalid(format!("inclusion proof: {what} is truncated"));
    let initial = *blob.get(*pos).ok_or_else(truncated)?;
    if initial >> 5 != major {
        return Err(invalid(format!(
            "inclusion proof: {what} has CBOR major type {}, want {major}",
            initial >> 5
        )));
    }
    let info = initial & 0x1f;
    *pos += 1;
    if info < 24 {
        return Ok(info as u64);
    }
    if info > 27 {
        return Err(invalid(format!(
            "inclusion proof: {what} has an indefinite or reserved CBOR length"
        )));
    }
    let width = 1usize << (info - 24);
    let bytes = blob.get(*pos..*pos + width).ok_or_else(truncated)?;
    *pos += width;
    let arg = bytes.iter().fold(0u64, |acc, &b| (acc << 8) | b as u64);
    let min = [24u64, 1 << 8, 1 << 16, 1 << 32][(info - 24) as usize];
    if arg < min {
        return Err(invalid(format!(
            "inclusion proof: {what} is not in shortest CBOR form"
        )));
    }
    Ok(arg)
}

fn read_bstr<'a>(blob: &'a [u8], pos: &mut usize, what: &str) -> Result<&'a [u8], MmrError> {
    let len = read_head(blob, pos, 2, what)?;
    let end = usize::try_from(len)
        .ok()
        .and_then(|len| pos.checked_add(len))
        .filter(|&end| end <= blob.len())
        .ok_or_else(|| invalid(format!("inclusion proof: {what} is truncated")))?;
    let bytes = &blob[*pos..end];
    *pos = end;
    Ok(bytes)
}

/// Decodes `inclusion-proof-content`.
///
/// Refuses bytes that are not one deterministically encoded array of an
/// unsigned index, an array of 32-byte node values and, optionally, a
/// non-empty byte string. An empty ts-leaf-data element is refused because
/// the profile requires it to be omitted, which gives a proof one encoding.
pub fn decode_inclusion_proof(blob: &[u8]) -> Result<InclusionProofContent, MmrError> {
    let mut pos = 0usize;
    let count = read_head(blob, &mut pos, 4, "inclusion-proof-content")?;
    if count != 2 && count != 3 {
        return Err(invalid(
            "inclusion proof must be [index, inclusion-path, ? ts-leaf-data]",
        ));
    }
    let index = read_head(blob, &mut pos, 0, "index")?;
    let path_len = read_head(blob, &mut pos, 4, "inclusion-path")?;
    // Checked before the path is read, so a hostile count sizes no allocation.
    if index_height(index) as u64 + path_len > MAX_PEAK_HEIGHT as u64 {
        return Err(invalid("inclusion path is longer than any peak allows"));
    }
    let mut path = Vec::with_capacity(path_len as usize);
    for _ in 0..path_len {
        let sibling = read_bstr(blob, &mut pos, "inclusion-path element")?;
        path.push(sibling.try_into().map_err(|_| {
            invalid(format!(
                "every inclusion-path element must be {DIGEST_LEN} bytes"
            ))
        })?);
    }
    let mut ts_leaf_data = Vec::new();
    if count == 3 {
        ts_leaf_data = read_bstr(blob, &mut pos, "ts-leaf-data")?.to_vec();
        if ts_leaf_data.is_empty() {
            return Err(invalid("an empty ts-leaf-data must be omitted"));
        }
    }
    if pos != blob.len() {
        return Err(invalid(
            "inclusion proof: trailing bytes after the CBOR item",
        ));
    }
    Ok(InclusionProofContent {
        index,
        path,
        ts_leaf_data,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mmr::height_at;

    #[test]
    fn index_height_matches_mmr_height_at() {
        for i in 0..4096 {
            assert_eq!(index_height(i), height_at(i), "index {i}");
        }
        assert_eq!(index_height(u64::MAX - 1), 63);
        assert_eq!(index_height(u64::MAX), 0);
    }
}
