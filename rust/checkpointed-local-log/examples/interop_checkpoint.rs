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
//!
//! Run: `cargo run --quiet --example interop_checkpoint -- <mode> <path>`.

use cll::checkpoint::{
    checkpoint_to_cose, checkpoint_to_cose_legacy, verify_checkpoint_cose_offline, CheckpointRecord,
};
use cll::mmr::Hash;
use cll::mmr::{
    add_leaf, consistency_proof, leaf_hash, peaks, root_from_peaks, MemoryNodeStore, NodeReader,
};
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

fn write(path: &str, shape: Shape, legacy: bool) -> Result<(), String> {
    let seed: [u8; 32] = std::array::from_fn(|i| i as u8);
    let signer = SigningKey::from_bytes(&seed);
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
        key_id: cll::checkpoint::CheckpointSigner::key_id(&signer),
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
        &signer,
        &new_peaks,
        prev_peaks.as_deref(),
        proof.as_ref(),
        None,
    )
    .map_err(|e| e.to_string())?;
    std::fs::write(path, statement).map_err(|e| format!("write {path}: {e}"))
}

fn verify(path: &str) -> Result<(), String> {
    let statement = std::fs::read(path).map_err(|e| format!("read {path}: {e}"))?;
    let result = verify_checkpoint_cose_offline(&statement);
    let decoded = match (result.ok, result.decoded) {
        (true, Some(decoded)) => decoded,
        _ => return Err(format!("Rust rejected checkpoint: {:?}", result.errors)),
    };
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

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.as_slice() {
        [mode, path] if mode == "write" => write(path, Shape::First, false),
        [mode, path] if mode == "write-heartbeat" => write(path, Shape::Heartbeat, false),
        [mode, path] if mode == "write-legacy" => write(path, Shape::First, true),
        [mode, path] if mode == "write-heartbeat-legacy" => write(path, Shape::Heartbeat, true),
        [mode, path] if mode == "write-grown-legacy" => write(path, Shape::Grown, true),
        [mode, path] if mode == "verify" => verify(path),
        _ => {
            Err("usage: interop_checkpoint <write|write-heartbeat|write-legacy|write-heartbeat-legacy|write-grown-legacy|verify> <checkpoint.cose>".into())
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
