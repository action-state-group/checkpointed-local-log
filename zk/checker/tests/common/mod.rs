// SPDX-License-Identifier: Apache-2.0
//! A reference MMR for the tests: the whole node array, built with the MMR
//! profile's index arithmetic. It shares no code with the checker, which
//! keeps peaks only, and `vectors.rs` checks it against the node values of
//! `mmr-profile-01-vectors`.
#![allow(dead_code)]
use cll_interval_checker::{Checkpoint, Hash};
use sha2::{Digest, Sha256};

/// Height of the node at zero-based index `i`.
fn height(i: u64) -> u32 {
    let mut pos = i + 1;
    // Step left until `pos` is all ones, a leftmost node, whose height is
    // its bit length less one.
    while pos & (pos + 1) != 0 {
        let top = 1u64 << (63 - pos.leading_zeros());
        pos -= top - 1;
    }
    63 - pos.leading_zeros()
}

/// The indices of the peaks of an MMR of `size` nodes, tallest first.
pub fn peak_indices(size: u64) -> Vec<u64> {
    let (mut peaks, mut remaining, mut offset) = (Vec::new(), size, 0u64);
    while remaining > 0 {
        let mut tree = 1u64;
        while 2 * tree < remaining {
            tree = 2 * tree + 1;
        }
        offset += tree;
        peaks.push(offset - 1);
        remaining -= tree;
    }
    peaks
}

/// The node count of an MMR of `leaves` leaves.
pub fn node_count(leaves: u64) -> u64 {
    2 * leaves - leaves.count_ones() as u64
}

#[derive(Default)]
pub struct RefMmr {
    pub nodes: Vec<Hash>,
}

impl RefMmr {
    /// Appends an entry (a record's digest): the leaf, then each parent the
    /// next index calls for.
    pub fn append(&mut self, entry: &Hash) {
        let index = self.nodes.len() as u64;
        let mut h = Sha256::new();
        h.update([0x00u8]);
        h.update((index + 1).to_be_bytes());
        h.update(Sha256::digest([]));
        h.update(entry);
        self.nodes.push(h.finalize().into());
        let mut level = 0u32;
        while height(self.nodes.len() as u64) > level {
            let parent = self.nodes.len() as u64;
            let right = parent - 1;
            let left = right - ((1u64 << (level + 1)) - 1);
            let mut h = Sha256::new();
            h.update((parent + 1).to_be_bytes());
            h.update(self.nodes[left as usize]);
            h.update(self.nodes[right as usize]);
            self.nodes.push(h.finalize().into());
            level += 1;
        }
    }

    /// The checkpoint of the log as it stands.
    pub fn checkpoint(&self) -> Checkpoint {
        let size = self.nodes.len() as u64;
        Checkpoint {
            size,
            peaks: peak_indices(size)
                .iter()
                .map(|&p| self.nodes[p as usize])
                .collect(),
        }
    }
}
