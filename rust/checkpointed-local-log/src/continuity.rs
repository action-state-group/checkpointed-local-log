//! "Counting Receipts" of draft-mih-scitt-checkpointed-local-log-04.

use std::collections::BTreeSet;

use sha2::{Digest, Sha256};

use crate::checkpoint::SignatureProfile;
use crate::log::MAX_WITNESS_RESPONSE_BYTES;
use crate::scrapi::{decode_receipt_parts_alg, InclusionProof, ReceiptItem as Item};
use crate::wire02::Wire02Error;
use crate::wire02::{
    key_algs, sig_structure, verify_signature, verify_wire02_checkpoint_with_profile,
    Wire02Checkpoint, CLAIMS_OUT_OF_ORDER,
};

/// The protected header label of `cll-continuity`: a private-use stand-in for
/// the draft's `TBD1`, to be replaced when IANA assigns a label.
pub const CLL_CONTINUITY_LABEL: i64 = -65538;

/// The verifier's policy, in seconds. No value has a default.
#[derive(Debug, Clone, Copy)]
pub struct ContinuityPolicy {
    pub allowance: u64,
    pub max_cadence: u64,
    /// The cadence of a checkpoint with no `cadence` claim.
    pub default_cadence: u64,
}

/// A Transparency Service the verifier counts Receipts from, and the raw
/// public key it configured for it: Ed25519 (Receipts under COSE -8 or -19),
/// ML-DSA-65 (-49) or ML-DSA-87 (-50), told apart by length; a key of any
/// other length makes [`count_receipts`] fail. Entries with one `service_id` are one
/// service. Configure only services known to apply a Consistency Registration
/// Policy.
#[derive(Debug, Clone)]
pub struct ContinuityService {
    pub service_id: String,
    pub public_key: Vec<u8>,
}

/// A Receipt and the service that issued it.
#[derive(Debug, Clone, Copy)]
pub struct ContinuityReceipt<'a> {
    pub service_id: &'a str,
    pub receipt: &'a [u8],
}

/// The services counted, each once, and the Receipts not counted with why.
#[derive(Debug, Default)]
pub struct ContinuityResult {
    pub counted: BTreeSet<String>,
    pub refused: Vec<(String, String)>,
}

/// Count `receipts` for `checkpoint`, a signed statement in the current wire
/// form, as of `now` (seconds). `producer_key` is the raw Ed25519 or ML-DSA
/// key the verifier trusts for the log. A checkpoint that fails the checkpoint checks counts
/// nothing. A service's log entry for a checkpoint is taken to be the SHA-256
/// of its signed COSE_Sign1 with the unprotected header emptied. A service key of another length is a
/// configuration error.
pub fn count_receipts(
    checkpoint: &[u8],
    receipts: &[ContinuityReceipt<'_>],
    services: &[ContinuityService],
    policy: &ContinuityPolicy,
    producer_key: &[u8],
    now: i64,
) -> Result<ContinuityResult, String> {
    count_receipts_with_profile(
        checkpoint,
        receipts,
        services,
        policy,
        producer_key,
        now,
        SignatureProfile::Default,
    )
}

/// [`count_receipts`] with the checkpoint checked under `profile`
/// ([`verify_wire02_checkpoint_with_profile`]). The profile does not change the
/// Receipts: a service's entry and the digest it names are SHA-256.
pub fn count_receipts_with_profile(
    checkpoint: &[u8],
    receipts: &[ContinuityReceipt<'_>],
    services: &[ContinuityService],
    policy: &ContinuityPolicy,
    producer_key: &[u8],
    now: i64,
    profile: SignatureProfile,
) -> Result<ContinuityResult, String> {
    if let Some(s) = services.iter().find(|s| key_algs(&s.public_key).is_none()) {
        return Err(format!(
            "service {} needs an Ed25519 or ML-DSA public key",
            s.service_id
        ));
    }
    let mut result = ContinuityResult::default();
    let decoded = verify_wire02_checkpoint_with_profile(checkpoint, producer_key, profile)
        .map_err(|e| e.to_string())
        .and_then(|cp| cadence(&cp, policy).map(|cadence| (cp, cadence)));
    let (decoded, cadence) = match decoded {
        Ok(ok) => ok,
        Err(reason) => {
            result.refused = receipts
                .iter()
                .map(|r| {
                    let out_of_order = Wire02Error(CLAIMS_OUT_OF_ORDER.into()).to_string();
                    let why = if reason == out_of_order {
                        format!("not counted: {CLAIMS_OUT_OF_ORDER}")
                    } else {
                        format!("checkpoint: {reason}")
                    };
                    (r.service_id.to_string(), why)
                })
                .collect();
            return Ok(result);
        }
    };
    // The log entry is the statement with its unprotected header emptied: that
    // header is not signed and may grow after registration (#348). The
    // checkpoint passed `verify_wire02_checkpoint`, so the header is well formed.
    let Some(statement) = crate::checkpoint::with_empty_unprotected(checkpoint) else {
        return Err("checkpoint has no well-formed unprotected header".to_string());
    };
    let entry: [u8; 32] = Sha256::digest(&statement).into();
    for receipt in receipts {
        let mut reason = Some("service not configured".to_string());
        for service in services
            .iter()
            .filter(|s| s.service_id == receipt.service_id)
        {
            reason = refusal(
                &decoded,
                receipt.receipt,
                &entry,
                &service.public_key,
                policy,
                cadence,
                now,
            )
            .map(str::to_string);
            if reason.is_none() {
                break;
            }
        }
        match reason {
            None => {
                result.counted.insert(receipt.service_id.to_string());
            }
            Some(reason) => result
                .refused
                .push((receipt.service_id.to_string(), reason)),
        }
    }
    Ok(result)
}

fn cadence(cp: &Wire02Checkpoint, policy: &ContinuityPolicy) -> Result<u64, String> {
    let cadence = match &cp.cadence {
        None => policy.default_cadence,
        Some(Item::Int(value)) => u64::try_from(*value)
            .map_err(|_| "cadence claim is not an unsigned integer".to_string())?,
        Some(_) => return Err("cadence claim is not an unsigned integer".into()),
    };
    Ok(cadence.min(policy.max_cadence))
}

/// Why this Receipt is not counted, or `None`.
fn refusal(
    cp: &Wire02Checkpoint,
    receipt: &[u8],
    entry: &[u8; 32],
    key: &[u8],
    policy: &ContinuityPolicy,
    cadence: u64,
    now: i64,
) -> Option<&'static str> {
    let Some(headers) = verified_headers(receipt, entry, key) else {
        return Some("receipt does not verify");
    };
    let value = headers.get(&Item::Int(CLL_CONTINUITY_LABEL.into()));
    let Some(Item::Array(value)) = value else {
        return Some("cll-continuity is absent or malformed");
    };
    let [Item::Int(status), Item::Bytes(named)] = value.as_slice() else {
        return Some("cll-continuity is absent or malformed");
    };
    if named.len() != 32 {
        return Some("cll-continuity is absent or malformed");
    }
    if !matches!(status, 0 | 1) || (*status == 0 && cp.prev_size != 0) {
        return Some("cll-continuity status does not apply");
    }
    if named.as_slice() != cp.digest.as_slice() {
        return Some("cll-continuity names another checkpoint");
    }
    let iat = headers
        .get(&Item::Int(15))
        .and_then(|cwt| cwt.get(&Item::Int(6)));
    let Some(Item::Int(iat)) = iat else {
        return Some("iat is absent or not an integer");
    };
    // i128 holds every value here, so none of these overflows.
    let (now, allowance) = (i128::from(now), i128::from(policy.allowance));
    if *iat < now - i128::from(cadence) - allowance {
        return Some("iat is stale");
    }
    if *iat > now + allowance {
        return Some("iat is in the future");
    }
    None
}

/// The protected header of a Receipt that verifies, under `key`, as proof of
/// inclusion of `entry`.
fn verified_headers(receipt: &[u8], entry: &[u8; 32], key: &[u8]) -> Option<Item> {
    if receipt.is_empty() || receipt.len() > MAX_WITNESS_RESPONSE_BYTES {
        return None;
    }
    let algs = key_algs(key)?;
    let parts = decode_receipt_parts_alg(receipt, |alg| algs.contains(&alg)).ok()?;
    let Some(&Item::Int(alg)) = parts.protected.get(&Item::Int(1)) else {
        return None;
    };
    parts
        .proofs
        .iter()
        .any(|proof| {
            inclusion_root(entry, proof).is_some_and(|root| {
                verify_signature(
                    key,
                    alg,
                    &sig_structure(&parts.protected_bytes, &root),
                    &parts.signature,
                )
            })
        })
        .then_some(parts.protected)
}

fn node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    Sha256::new()
        .chain_update([1])
        .chain_update(left)
        .chain_update(right)
        .finalize()
        .into()
}

/// RFC 9162 section 2.1.3.2.
fn inclusion_root(entry: &[u8; 32], proof: &InclusionProof) -> Option<[u8; 32]> {
    if proof.index >= proof.size {
        return None;
    }
    let (mut f, mut s) = (proof.index, proof.size - 1);
    let mut root: [u8; 32] = Sha256::new()
        .chain_update([0])
        .chain_update(entry)
        .finalize()
        .into();
    for sibling in &proof.path {
        if s == 0 {
            return None;
        }
        if f & 1 == 1 || f == s {
            root = node(sibling, &root);
            while f & 1 == 0 && f != 0 {
                f >>= 1;
                s >>= 1;
            }
        } else {
            root = node(&root, sibling);
        }
        f >>= 1;
        s >>= 1;
    }
    (s == 0).then_some(root)
}
