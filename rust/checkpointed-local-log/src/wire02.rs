//! Verify-only support for the checkpoint wire form of
//! draft-mih-scitt-checkpointed-local-log-04, "Checking a Checkpoint". This
//! crate still signs and reads the -01 form ([`crate::checkpoint`]).
//!
//! The producer key is a raw public key: Ed25519 (COSE -19 or -8),
//! ML-DSA-65 (-49) or ML-DSA-87 (-50), told apart by its length.

use aws_lc_rs::signature::{UnparsedPublicKey, ML_DSA_65, ML_DSA_87};
use sha2::{Digest, Sha256, Sha384};

use crate::checkpoint::{claim_entries, is_issued_at, verify_ed25519, SignatureProfile};
use crate::mmr::{leaf_count, verify_consistency_with, ConsistencyProof, Hash, LogHash};
use crate::scrapi::{checkpoint_claims_item, checkpoint_item, ReceiptItem as Item};

const MAX_BYTES: usize = 1 << 20;

/// The COSE algorithms a raw public key signs with, its length giving the key
/// type; `None` for any other length.
pub(crate) fn key_algs(public_key: &[u8]) -> Option<&'static [i128]> {
    match public_key.len() {
        32 => Some(&[-19, -8]),
        1952 => Some(&[-49]),
        2592 => Some(&[-50]),
        _ => None,
    }
}

/// The key's `kid` under `profile`: the raw Ed25519 key, or the COSE Key
/// Thumbprint (RFC 9679) of an ML-DSA key, with SHA-256, or SHA-384 under
/// the CNSA 2.0 profile.
pub(crate) fn key_id(public_key: &[u8], alg: i128, profile: SignatureProfile) -> Vec<u8> {
    if public_key.len() == 32 {
        return public_key.to_vec();
    }
    // {1: 7, 3: alg, -1: pub} in deterministic CBOR (RFC 9964 Section 6).
    let mut key = vec![0xa3, 0x01, 0x07, 0x03, 0x38];
    key.push(u8::try_from(-1 - alg).expect("an ML-DSA alg"));
    key.push(0x20);
    head(&mut key, 2, public_key.len());
    key.extend_from_slice(public_key);
    match profile {
        SignatureProfile::Default => Sha256::digest(&key).to_vec(),
        SignatureProfile::Cnsa2 => Sha384::digest(&key).to_vec(),
    }
}

/// Verify `signature` over `message` under `alg`, one of [`key_algs`]:
/// Ed25519 strictly, ML-DSA with the empty context.
pub(crate) fn verify_signature(
    public_key: &[u8],
    alg: i128,
    message: &[u8],
    signature: &[u8],
) -> bool {
    if !key_algs(public_key).is_some_and(|algs| algs.contains(&alg)) {
        return false;
    }
    let mldsa = match alg {
        -49 if signature.len() == 3309 => &ML_DSA_65,
        -50 if signature.len() == 4627 => &ML_DSA_87,
        -19 | -8 => {
            let (Ok(key), Ok(signature)) = (
                <&[u8; 32]>::try_from(public_key),
                <&[u8; 64]>::try_from(signature),
            ) else {
                return false;
            };
            return verify_ed25519(key, message, signature);
        }
        _ => return false,
    };
    UnparsedPublicKey::new(mldsa, public_key)
        .verify(message, signature)
        .is_ok()
}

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

/// The reason for a checkpoint whose only fault is the key order of its claims.
pub(crate) const CLAIMS_OUT_OF_ORDER: &str = "claims out of order";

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

fn split(hash: LogHash, commitment: &[u8]) -> Result<Vec<Vec<u8>>, Wire02Error> {
    hash.split_commitment(commitment)
        .or_else(|_| fail("commitment length"))
}

/// The entry count of each peak of a log of `leaves` entries, tallest first.
fn mountains(leaves: u64) -> impl Iterator<Item = u64> {
    (0..64)
        .rev()
        .map(|bit| 1u64 << bit)
        .filter(move |size| leaves & size != 0)
}

fn nodes(hash: LogHash, value: &Item) -> Result<Vec<Vec<u8>>, Wire02Error> {
    let Item::Array(items) = value else {
        return fail("consistency_proof path is not an array");
    };
    items
        .iter()
        .map(|item| match item {
            Item::Bytes(node) if node.len() == hash.size() => Ok(node.clone()),
            _ => fail("consistency_proof node is not a node of the log hash"),
        })
        .collect()
}

/// Check `statement` against `producer_key`, the raw Ed25519, ML-DSA-65 or
/// ML-DSA-87 public key the caller already trusts for the log, under the
/// default profile.
pub fn verify_wire02_checkpoint(
    statement: &[u8],
    producer_key: &[u8],
) -> Result<Wire02Checkpoint, Wire02Error> {
    verify_wire02_checkpoint_with_profile(statement, producer_key, SignatureProfile::Default)
}

/// [`verify_wire02_checkpoint`] under `profile`. The CNSA 2.0 profile (CLL
/// -05, "Signature Algorithms and Key Identifiers") accepts only ML-DSA-87
/// with a SHA-384 thumbprint `kid`, and its log is MMR_SHA384: every
/// commitment is 48 bytes per peak and the consistency proof is over
/// SHA-384 (check 4 of "Checking a Checkpoint").
pub fn verify_wire02_checkpoint_with_profile(
    statement: &[u8],
    producer_key: &[u8],
    profile: SignatureProfile,
) -> Result<Wire02Checkpoint, Wire02Error> {
    let hash = profile.log_hash();
    if statement.len() > MAX_BYTES {
        return fail("is too large");
    }
    let Some(algs) = key_algs(producer_key) else {
        return fail("producer key is not an Ed25519 or ML-DSA public key");
    };
    // The unprotected header is not signed. It is judged as the -01 form's is
    // (as an unknown claim's value is read, in any key order), and the rest of
    // the statement is checked with it empty.
    let Some(emptied) = crate::checkpoint::with_empty_unprotected(statement) else {
        return fail("is not a tagged COSE_Sign1 with a well-formed unprotected header");
    };
    let Some(Item::Tag(18, body)) = checkpoint_item(&emptied, true) else {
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
    let alg = match headers.get(&int(1)) {
        Some(Item::Int(alg)) if algs.contains(alg) && profile.accepts(*alg) => *alg,
        _ => return fail("alg does not fit the trusted producer key"),
    };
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
    if headers.get(&int(4)) != Some(&Item::Bytes(key_id(producer_key, alg, profile))) {
        return fail("kid is not the trusted producer key");
    }
    let signed = sig_structure(protected, payload);
    if !verify_signature(producer_key, alg, &signed, signature) {
        return fail("signature does not verify");
    }
    let Some(cwt) = headers.get(&int(15)) else {
        return fail("CWT claims are missing");
    };
    let (Some(Item::Text(iss)), Some(Item::Text(sub))) = (cwt.get(&int(1)), cwt.get(&int(2)))
    else {
        return fail("CWT claims lack a text iss and sub");
    };
    if iss.is_empty() || sub.is_empty() {
        return fail("CWT claims lack a non-empty iss and sub");
    }

    let Some(claims @ Item::Map(_)) = checkpoint_claims_item(payload) else {
        return fail("payload is not a map");
    };
    if matches!(&claims, Item::Map(entries) if entries.iter().any(|(k, _)| !matches!(k, Item::Text(_))))
    {
        return fail("payload claim name is not text");
    }
    if claims.get(&text("kind")) != Some(&text("cll-checkpoint")) {
        return fail("kind");
    }
    let log_size = uint(&claims, "log_size")?;
    let prev_size = uint(&claims, "prev_size")?;
    let commitment = bytes(&claims, "commitment")?;
    let prev_commitment = bytes(&claims, "prev_commitment")?;
    if !matches!(claims.get(&text("issued_at")), Some(Item::Text(at)) if is_issued_at(at)) {
        return fail("issued_at");
    }
    let (Ok(leaves), Ok(prev_leaves)) = (leaf_count(log_size), leaf_count(prev_size)) else {
        return fail("size is not a complete MMR size");
    };
    if prev_size > log_size {
        return fail("prev_size is greater than log_size");
    }
    let peaks = split(hash, commitment)?;
    let prev_peaks = split(hash, prev_commitment)?;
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
        let witness = paths
            .iter()
            .map(|path| nodes(hash, path))
            .collect::<Result<Vec<_>, _>>()?;
        let right = nodes(hash, right)?;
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
        let hexes = |nodes: &[Vec<u8>]| nodes.iter().map(hex::encode).collect::<Vec<_>>();
        let proof = ConsistencyProof {
            v: 1,
            kind: "consistency".into(),
            size_a: prev_size,
            size_b: log_size,
            old_peaks: hexes(&prev_peaks),
            witness: witness.iter().map(|path| hexes(path)).collect(),
            new_peaks: hexes(&peaks),
        };
        if !verify_consistency_with(
            hash,
            &hash.root_from_peaks(&prev_peaks),
            prev_size,
            &hash.root_from_peaks(&peaks),
            log_size,
            &proof,
        ) {
            return fail("consistency_proof does not verify");
        }
    }
    // Last, so that the message means key order is the only fault.
    if claim_entries(payload, true).is_none() {
        return match claim_entries(payload, false) {
            Some(_) => fail(CLAIMS_OUT_OF_ORDER),
            None => fail("claims map is not deterministically encoded"),
        };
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
