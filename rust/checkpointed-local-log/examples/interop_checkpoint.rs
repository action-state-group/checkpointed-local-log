//! The Rust side of `.github/scripts/check_checkpoint_interop.sh`: writes the
//! same checkpoint as the Go (`go/test/interop/checkpoint`) and TypeScript
//! (`ts/test/interop/checkpoint.mjs`) writers, or verifies one they wrote.
//!
//! - `write <path>`: the first checkpoint of a log of one leaf.
//! - `write-heartbeat <path>`: that log cut against itself, a checkpoint whose
//!   log did not grow (CLL -02 check 7: no proof, equal commitments).
//! - `write-legacy`, `write-heartbeat-legacy` and `write-grown-legacy <path>`:
//!   the same checkpoints in the draft -01 claim form (`checkpoint_to_cose_legacy`);
//!   the grown one cuts 3 leaves over the first leaf, with a consistency proof.
//! - `verify <path>`: `verify_checkpoint_cose_offline`, exiting non-zero on
//!   refusal.
//! - `write-mldsa65` and `write-mldsa87 <path>`: the grown checkpoint signed
//!   by `MlDsaSigner` from the fixture seed.
//! - `verify-mldsa65` and `verify-mldsa87 <path>`:
//!   `verify_checkpoint_cose_with_keys` under the fixture's key of that
//!   parameter set alone, exiting non-zero on refusal.
//! - `write-cnsa2 <path>`: the grown checkpoint of an MMR_SHA384 log (entries
//!   of 48 bytes of 0x11, then 0x12 and 0x13) signed by the fixture's
//!   ML-DSA-87 key under the CNSA 2.0 profile (`checkpoint_to_cose_peaks`).
//! - `verify-cnsa2 <path>`: `verify_checkpoint_cose_with_profile` and
//!   `verify_wire02_checkpoint_with_profile` under that key and the CNSA 2.0
//!   profile alone, exiting non-zero on refusal.
//!
//! Run: `cargo run --quiet --example interop_checkpoint -- <mode> <path>`.

use cll::checkpoint::{
    checkpoint_to_cose, checkpoint_to_cose_legacy, checkpoint_to_cose_peaks,
    verify_checkpoint_cose_offline, verify_checkpoint_cose_with_keys,
    verify_checkpoint_cose_with_profile, verify_earlier_form_checkpoint_cose, CheckpointRecord,
    CheckpointSigner, MlDsaAlgorithm, MlDsaSigner, SignatureProfile, EARLIER_FORM,
};
use cll::mmr::{
    add_leaf, consistency_proof, leaf_hash, peaks, root_from_peaks, MemoryNodeStore, NodeReader,
};
use cll::mmr::{Hash, LogHash, LogNodes};
use cll::wire02::verify_wire02_checkpoint_with_profile;
use ed25519_dalek::SigningKey;
use std::process::ExitCode;

// The fixture the Go and TypeScript writers share: seed bytes 0..31, one leaf
// of 32 bytes of 0x11, this log id and timestamp.
const LOG_ID: &str = "interop-log";
const TIMESTAMP: &str = "2026-08-27T12:34:56Z";

#[derive(Clone, Copy, PartialEq)]
enum Shape {
    First,
    Heartbeat,
    Grown,
}

const SEED: [u8; 32] = {
    let mut seed = [0; 32];
    let mut i = 0;
    while i < 32 {
        seed[i] = i as u8;
        i += 1;
    }
    seed
};

fn ml_dsa(algorithm: MlDsaAlgorithm) -> Result<MlDsaSigner, String> {
    MlDsaSigner::from_seed(algorithm, &SEED).map_err(|e| e.to_string())
}

fn write(
    path: &str,
    shape: Shape,
    legacy: bool,
    signer: &dyn CheckpointSigner,
) -> Result<(), String> {
    let mut nodes = MemoryNodeStore::new();
    // The -02 leaf SHA-256(0x00 || entry), as the Go and TypeScript programs
    // name it explicitly.
    add_leaf(&mut nodes, leaf_hash(&[0x11; 32])).map_err(|e| e.to_string())?;
    let first_size = nodes.size();
    if shape == Shape::Grown {
        for fill in [0x12u8, 0x13] {
            add_leaf(&mut nodes, leaf_hash(&[fill; 32])).map_err(|e| e.to_string())?;
        }
    }
    let size = nodes.size();
    let prev_size = match shape {
        Shape::First => 0,
        Shape::Heartbeat => size,
        Shape::Grown => first_size,
    };
    let peak_hashes = |size: u64| -> Result<Vec<Hash>, String> {
        Ok(peaks(size)
            .map_err(|e| e.to_string())?
            .into_iter()
            .map(|p| nodes.node(p))
            .collect())
    };
    let new_peaks = peak_hashes(size)?;
    let prev_peaks = if prev_size > 0 {
        Some(peak_hashes(prev_size)?)
    } else {
        None
    };
    let proof = if shape == Shape::Grown {
        Some(consistency_proof(&nodes, prev_size, size).map_err(|e| e.to_string())?)
    } else {
        None
    };
    let record = CheckpointRecord {
        v: 1,
        kind: "mmr_checkpoint".to_string(),
        log_id: LOG_ID.to_string(),
        mmr_size: size,
        root: hex::encode(root_from_peaks(&new_peaks)),
        prev_size,
        prev_root: prev_peaks
            .as_deref()
            .map_or_else(String::new, |p| hex::encode(root_from_peaks(p))),
        key_id: signer.key_id(),
        timestamp: TIMESTAMP.to_string(),
        signature: String::new(),
        witnesses: Vec::new(),
    };
    let to_cose = if legacy {
        checkpoint_to_cose_legacy
    } else {
        checkpoint_to_cose
    };
    let statement = to_cose(
        &record,
        signer,
        &new_peaks,
        prev_peaks.as_deref(),
        proof.as_ref(),
        None,
    )
    .map_err(|e| e.to_string())?;
    std::fs::write(path, statement).map_err(|e| format!("write {path}: {e}"))
}

/// The default read must refuse the earlier form; the named one accepts it.
fn verify_legacy(path: &str) -> Result<(), String> {
    let statement = std::fs::read(path).map_err(|e| format!("read {path}: {e}"))?;
    let default = verify_checkpoint_cose_offline(&statement);
    if default.ok || default.reason != Some(EARLIER_FORM) {
        return Err(format!(
            "Rust did not name the earlier form: {:?}",
            default.errors
        ));
    }
    let named = verify_earlier_form_checkpoint_cose(&statement, None, SignatureProfile::Default);
    if !named.ok {
        return Err(format!("Rust rejected checkpoint: {:?}", named.errors));
    }
    Ok(())
}

fn verify(path: &str, key: Option<MlDsaAlgorithm>) -> Result<(), String> {
    let statement = std::fs::read(path).map_err(|e| format!("read {path}: {e}"))?;
    let result = match key {
        None => verify_checkpoint_cose_offline(&statement),
        Some(algorithm) => {
            verify_checkpoint_cose_with_keys(&statement, &[ml_dsa(algorithm)?.trusted_key(LOG_ID)])
        }
    };
    let decoded = match (result.ok, result.decoded) {
        (true, Some(decoded)) => decoded,
        _ => return Err(format!("Rust rejected checkpoint: {:?}", result.errors)),
    };
    // The ML-DSA writers cut the grown checkpoint: 3 leaves over 1.
    if key.is_some() && (decoded.prev_size, decoded.mmr_size) != (1, 4) {
        return Err(format!(
            "sizes = ({}, {}), want the grown checkpoint (1, 4)",
            decoded.prev_size, decoded.mmr_size
        ));
    }
    if decoded.timestamp != TIMESTAMP {
        return Err(format!(
            "timestamp = {:?}, want {TIMESTAMP:?}",
            decoded.timestamp
        ));
    }
    println!(
        "log_id={} mmr_size={} prev_size={} timestamp={}",
        decoded.log_id, decoded.mmr_size, decoded.prev_size, decoded.timestamp
    );
    Ok(())
}

fn cnsa2() -> Result<MlDsaSigner, String> {
    ml_dsa(MlDsaAlgorithm::MlDsa87)?
        .with_profile(SignatureProfile::Cnsa2)
        .map_err(|e| e.to_string())
}

/// The fixture's MMR_SHA384 log: three 48-byte entries, the first checkpoint
/// after one.
fn cnsa2_log() -> Result<LogNodes, String> {
    let mut nodes = LogNodes::new(LogHash::Sha384);
    for fill in [0x11u8, 0x12, 0x13] {
        nodes.append(&[fill; 48]).map_err(|e| e.to_string())?;
    }
    Ok(nodes)
}

fn write_cnsa2(path: &str) -> Result<(), String> {
    let signer = cnsa2()?;
    let nodes = cnsa2_log()?;
    let (prev_size, size) = (1, nodes.size());
    let peaks = nodes.peaks_at(size).map_err(|e| e.to_string())?;
    let prev_peaks = nodes.peaks_at(prev_size).map_err(|e| e.to_string())?;
    let proof = nodes
        .consistency_proof(prev_size, size)
        .map_err(|e| e.to_string())?;
    let record = CheckpointRecord {
        v: 1,
        kind: "mmr_checkpoint".to_string(),
        log_id: LOG_ID.to_string(),
        mmr_size: size,
        root: hex::encode(LogHash::Sha384.root_from_peaks(&peaks)),
        prev_size,
        prev_root: hex::encode(LogHash::Sha384.root_from_peaks(&prev_peaks)),
        key_id: signer.key_id(),
        timestamp: TIMESTAMP.to_string(),
        signature: String::new(),
        witnesses: Vec::new(),
    };
    let statement = checkpoint_to_cose_peaks(
        &record,
        &signer,
        &peaks,
        Some(&prev_peaks),
        Some(&proof),
        None,
    )
    .map_err(|e| e.to_string())?;
    std::fs::write(path, statement).map_err(|e| format!("write {path}: {e}"))
}

fn verify_cnsa2(path: &str) -> Result<(), String> {
    let statement = std::fs::read(path).map_err(|e| format!("read {path}: {e}"))?;
    let signer = cnsa2()?;
    let key = signer.trusted_key(LOG_ID);
    let result = verify_checkpoint_cose_with_profile(
        &statement,
        std::slice::from_ref(&key),
        SignatureProfile::Cnsa2,
    );
    let decoded = match (result.ok, result.decoded) {
        (true, Some(decoded)) => decoded,
        _ => return Err(format!("Rust rejected checkpoint: {:?}", result.errors)),
    };
    verify_wire02_checkpoint_with_profile(&statement, &key.public_key, SignatureProfile::Cnsa2)
        .map_err(|e| format!("Rust rejected checkpoint: {e:?}"))?;
    let nodes = cnsa2_log()?;
    let root = hex::encode(
        LogHash::Sha384.root_from_peaks(&nodes.peaks_at(nodes.size()).map_err(|e| e.to_string())?),
    );
    if (decoded.prev_size, decoded.mmr_size) != (1, nodes.size()) || decoded.root != root {
        return Err(format!(
            "sizes ({}, {}) root {}, want the grown checkpoint (1, {}) root {root}",
            decoded.prev_size,
            decoded.mmr_size,
            decoded.root,
            nodes.size()
        ));
    }
    if decoded.key_id != signer.key_id() || decoded.timestamp != TIMESTAMP {
        return Err(format!(
            "kid {} timestamp {:?}, want {} {TIMESTAMP:?}",
            decoded.key_id,
            decoded.timestamp,
            signer.key_id()
        ));
    }
    println!(
        "log_id={} mmr_size={} prev_size={} kid={}",
        decoded.log_id, decoded.mmr_size, decoded.prev_size, decoded.key_id
    );
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let ed25519 = SigningKey::from_bytes(&SEED);
    let result = match args.as_slice() {
        [mode, path] if mode == "write" => write(path, Shape::First, false, &ed25519),
        [mode, path] if mode == "write-heartbeat" => {
            write(path, Shape::Heartbeat, false, &ed25519)
        }
        [mode, path] if mode == "write-legacy" => write(path, Shape::First, true, &ed25519),
        [mode, path] if mode == "write-heartbeat-legacy" => {
            write(path, Shape::Heartbeat, true, &ed25519)
        }
        [mode, path] if mode == "write-grown-legacy" => write(path, Shape::Grown, true, &ed25519),
        [mode, path] if mode == "verify" => verify(path, None),
        [mode, path] if mode == "verify-legacy" => verify_legacy(path),
        [mode, path] if mode == "write-mldsa65" => ml_dsa(MlDsaAlgorithm::MlDsa65)
            .and_then(|signer| write(path, Shape::Grown, false, &signer)),
        [mode, path] if mode == "write-mldsa87" => ml_dsa(MlDsaAlgorithm::MlDsa87)
            .and_then(|signer| write(path, Shape::Grown, false, &signer)),
        [mode, path] if mode == "verify-mldsa65" => verify(path, Some(MlDsaAlgorithm::MlDsa65)),
        [mode, path] if mode == "verify-mldsa87" => verify(path, Some(MlDsaAlgorithm::MlDsa87)),
        [mode, path] if mode == "write-cnsa2" => write_cnsa2(path),
        [mode, path] if mode == "verify-cnsa2" => verify_cnsa2(path),
        _ => {
            Err("usage: interop_checkpoint <write|write-heartbeat|write-legacy|write-heartbeat-legacy|write-grown-legacy|verify|write-mldsa65|write-mldsa87|verify-mldsa65|verify-mldsa87|write-cnsa2|verify-cnsa2> <checkpoint.cose>".into())
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
