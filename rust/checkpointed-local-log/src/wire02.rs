//! Verify-only support for the checkpoint wire form of
//! draft-mih-scitt-checkpointed-local-log-04 (in-tree, not yet posted),
//! "Checking a Checkpoint". This crate still signs and reads the -01 form
//! ([`crate::checkpoint`]).
//!
//! Only an Ed25519 producer key (COSE -19 or -8) is supported: an ML-DSA
//! checkpoint is refused.

use sha2::{Digest, Sha256};

use crate::checkpoint::verify_ed25519;
use crate::mmr::{leaf_count, root_from_peaks, verify_consistency, ConsistencyProof, Hash};
use crate::scrapi::{checkpoint_item, ReceiptItem as Item};

const MAX_BYTES: usize = 1 << 20;

/// The checkpoint fails the checkpoint checks.
#[derive(Debug, thiserror::Error)]
#[error("checkpoint {0}")]
pub struct Wire02Error(pub String);

/// A checkpoint in the current wire form that passed the checkpoint checks.
#[derive(Debug)]
pub struct Wire02Checkpoint {
    pub iss: String,
    pub sub: String,
    pub log_size: u64,
    pub prev_size: u64,
    pub commitment: Vec<u8>,
    pub prev_commitment: Vec<u8>,
    /// SHA-256 of the Sig_structure.
    pub digest: Hash,
    /// The `cadence` claim as signed, so its CBOR type is kept.
    pub(crate) cadence: Option<Item>,
}

fn fail<T>(reason: &str) -> Result<T, Wire02Error> {
    Err(Wire02Error(reason.into()))
}

fn int(value: i128) -> Item {
    Item::Int(value)
}

fn text(name: &str) -> Item {
    Item::Text(name.into())
}

fn uint(claims: &Item, name: &str) -> Result<u64, Wire02Error> {
    match claims.get(&text(name)) {
        Some(Item::Int(value)) => {
            u64::try_from(*value).or_else(|_| fail(&format!("{name} is not an unsigned integer")))
        }
        _ => fail(&format!("{name} is not an unsigned integer")),
    }
}

fn bytes<'a>(claims: &'a Item, name: &str) -> Result<&'a [u8], Wire02Error> {
    match claims.get(&text(name)) {
        Some(Item::Bytes(value)) => Ok(value),
        _ => fail(&format!("{name} is not a byte string")),
    }
}

fn head(out: &mut Vec<u8>, major: u8, len: usize) {
    let major = major << 5;
    let len = len as u64;
    match len {
        0..=23 => out.push(major | len as u8),
        24..=0xff => out.extend([major | 24, len as u8]),
        0x100..=0xffff => {
            out.push(major | 25);
            out.extend((len as u16).to_be_bytes());
        }
        _ => {
            out.push(major | 26);
            out.extend((len as u32).to_be_bytes());
        }
    }
}

/// RFC 9052 section 4.4 with an empty external_aad.
pub(crate) fn sig_structure(protected: &[u8], payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0x84, 0x6a];
    out.extend(b"Signature1");
    head(&mut out, 2, protected.len());
    out.extend(protected);
    out.push(0x40);
    head(&mut out, 2, payload.len());
    out.extend(payload);
    out
}

fn split(commitment: &[u8]) -> Result<Vec<Hash>, Wire02Error> {
    if !commitment.len().is_multiple_of(32) {
        return fail("commitment length");
    }
    Ok(commitment.as_chunks::<32>().0.to_vec())
}

/// The entry count of each peak of a log of `leaves` entries, tallest first.
fn mountains(leaves: u64) -> impl Iterator<Item = u64> {
    (0..64)
        .rev()
        .map(|bit| 1u64 << bit)
        .filter(move |size| leaves & size != 0)
}

fn nodes(value: &Item) -> Result<Vec<Hash>, Wire02Error> {
    let Item::Array(items) = value else {
        return fail("consistency_proof path is not an array");
    };
    items
        .iter()
        .map(|item| match item {
            Item::Bytes(node) => <Hash>::try_from(node.as_slice())
                .or_else(|_| fail("consistency_proof node is not 32 bytes")),
            _ => fail("consistency_proof node is not 32 bytes"),
        })
        .collect()
}

/// Check `statement` against `producer_key`, the raw Ed25519 key the caller
/// already trusts for the log.
pub fn verify_wire02_checkpoint(
    statement: &[u8],
    producer_key: &[u8; 32],
) -> Result<Wire02Checkpoint, Wire02Error> {
    if statement.len() > MAX_BYTES {
        return fail("is too large");
    }
    let Some(Item::Tag(18, body)) = checkpoint_item(statement, true) else {
        return fail("is not a tagged COSE_Sign1");
    };
    let Item::Array(parts) = *body else {
        return fail("is not a COSE_Sign1");
    };
    let [Item::Bytes(protected), Item::Map(_), Item::Bytes(payload), Item::Bytes(signature)] =
        parts.as_slice()
    else {
        return fail("is not a COSE_Sign1 with an attached payload");
    };
    let Some(headers @ Item::Map(_)) = checkpoint_item(protected, false) else {
        return fail("protected header is not a map");
    };
    if !matches!(headers.get(&int(1)), Some(Item::Int(-19 | -8))) {
        return fail("alg is not Ed25519");
    }
    if let Some(crit) = headers.get(&int(2)) {
        // Looked up once: crit may repeat a label many times.
        let present: Vec<i128> = [1, 3, 4, 15]
            .into_iter()
            .filter(|label| headers.get(&int(*label)).is_some())
            .collect();
        let understood = match crit {
            Item::Array(labels) if !labels.is_empty() => labels
                .iter()
                .all(|label| matches!(label, Item::Int(label) if present.contains(label))),
            _ => false,
        };
        if !understood {
            return fail("crit names a header this verifier does not understand");
        }
    }
    if headers.get(&int(4)) != Some(&Item::Bytes(producer_key.to_vec())) {
        return fail("kid is not the trusted producer key");
    }
    let signed = sig_structure(protected, payload);
    let Ok(signature) = <[u8; 64]>::try_from(signature.as_slice()) else {
        return fail("signature does not verify");
    };
    if !verify_ed25519(producer_key, &signed, &signature) {
        return fail("signature does not verify");
    }
    let Some(cwt) = headers.get(&int(15)) else {
        return fail("CWT claims are missing");
    };
    let (Some(Item::Text(iss)), Some(Item::Text(sub))) = (cwt.get(&int(1)), cwt.get(&int(2)))
    else {
        return fail("CWT claims lack a text iss and sub");
    };

    let Some(claims @ Item::Map(_)) = checkpoint_item(payload, false) else {
        return fail("payload is not a map");
    };
    if claims.get(&text("kind")) != Some(&text("cll-checkpoint")) {
        return fail("kind");
    }
    let log_size = uint(&claims, "log_size")?;
    let prev_size = uint(&claims, "prev_size")?;
    let commitment = bytes(&claims, "commitment")?;
    let prev_commitment = bytes(&claims, "prev_commitment")?;
    if !matches!(claims.get(&text("issued_at")), Some(Item::Text(_))) {
        return fail("issued_at");
    }
    let (Ok(leaves), Ok(prev_leaves)) = (leaf_count(log_size), leaf_count(prev_size)) else {
        return fail("size is not a complete MMR size");
    };
    if prev_size > log_size {
        return fail("prev_size is greater than log_size");
    }
    let peaks = split(commitment)?;
    let prev_peaks = split(prev_commitment)?;
    if peaks.len() != mountains(leaves).count()
        || prev_peaks.len() != mountains(prev_leaves).count()
    {
        return fail("commitment length does not match its size");
    }
    if claims.get(&text("leaf_count")).is_some() && uint(&claims, "leaf_count")? != leaves {
        return fail("leaf_count");
    }
    let proof = claims.get(&text("consistency_proof"));
    if prev_size == 0 || prev_size == log_size {
        if proof.is_some() {
            return fail("consistency_proof must be absent");
        }
        if prev_size == log_size && commitment != prev_commitment {
            return fail("commitment changed without growth");
        }
    } else {
        let Some(Item::Bytes(raw)) = proof else {
            return fail("consistency_proof is missing or not a byte string");
        };
        let Some(Item::Array(content)) = checkpoint_item(raw, false) else {
            return fail("consistency_proof shape");
        };
        let [size_1, size_2, Item::Array(paths), right] = content.as_slice() else {
            return fail("consistency_proof shape");
        };
        if *size_1 != int(prev_size.into()) || *size_2 != int(log_size.into()) {
            return fail("consistency_proof sizes");
        }
        let witness = paths.iter().map(nodes).collect::<Result<Vec<_>, _>>()?;
        let right = nodes(right)?;
        // The right peaks are the new peaks no path reaches. The paths cover a
        // prefix of the new accumulator (every new peak starting before the
        // old log ended), so they are its tail.
        let mut start = 0u64;
        let mut covered = 0usize;
        for size in mountains(leaves) {
            if start < prev_leaves {
                covered += 1;
            }
            start += size;
        }
        if peaks.get(covered..) != Some(right.as_slice()) {
            return fail("consistency_proof right-peaks");
        }
        let hexes = |nodes: &[Hash]| nodes.iter().map(hex::encode).collect::<Vec<_>>();
        let proof = ConsistencyProof {
            v: 1,
            kind: "consistency".into(),
            size_a: prev_size,
            size_b: log_size,
            old_peaks: hexes(&prev_peaks),
            witness: witness.iter().map(|path| hexes(path)).collect(),
            new_peaks: hexes(&peaks),
        };
        if !verify_consistency(
            &root_from_peaks(&prev_peaks),
            prev_size,
            &root_from_peaks(&peaks),
            log_size,
            &proof,
        ) {
            return fail("consistency_proof does not verify");
        }
    }
    Ok(Wire02Checkpoint {
        iss: iss.clone(),
        sub: sub.clone(),
        log_size,
        prev_size,
        commitment: commitment.to_vec(),
        prev_commitment: prev_commitment.to_vec(),
        digest: Sha256::digest(&signed).into(),
        cadence: claims.get(&text("cadence")).cloned(),
    })
}
