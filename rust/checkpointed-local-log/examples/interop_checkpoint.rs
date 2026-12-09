//! The Rust side of `.github/scripts/check_checkpoint_interop.sh`: writes the
//! same checkpoint as the Go (`go/test/interop/checkpoint`) and TypeScript
//! (`ts/test/interop/checkpoint.mjs`) writers, or verifies one they wrote.
//!
//! - `write <path>`: the first checkpoint of a log of one leaf.
//! - `write-heartbeat <path>`: that log cut against itself, a checkpoint whose
//!   log did not grow (CLL -02 check 7: no proof, equal commitments).
//! - `verify <path>`: `verify_checkpoint_cose_offline`, exiting non-zero on
//!   refusal.
//!
//! Run: `cargo run --quiet --example interop_checkpoint -- <mode> <path>`.

use cll::checkpoint::{cut_checkpoint, verify_checkpoint_cose_offline};
use cll::mmr::{add_leaf, LeafFormat, MemoryNodeStore, NodeReader};
use ed25519_dalek::SigningKey;
use std::process::ExitCode;

// The fixture the Go and TypeScript writers share: seed bytes 0..31, one
// entry of 32 bytes of 0x11 appended with the default leaf format, this log
// id and timestamp.
const LOG_ID: &str = "interop-log";
const TIMESTAMP: &str = "2026-08-27T12:34:56Z";

fn write(path: &str, heartbeat: bool) -> Result<(), String> {
    let seed: [u8; 32] = std::array::from_fn(|i| i as u8);
    let signer = SigningKey::from_bytes(&seed);
    let mut nodes = MemoryNodeStore::new();
    let leaf = LeafFormat::default()
        .leaf(nodes.size(), &[0x11; 32])
        .map_err(|e| e.to_string())?;
    add_leaf(&mut nodes, leaf).map_err(|e| e.to_string())?;
    let size = nodes.size();
    let prev_size = if heartbeat { size } else { 0 };
    let statement = cut_checkpoint(&nodes, size, prev_size, LOG_ID, TIMESTAMP, &signer)
        .map_err(|e| e.to_string())?
        .statement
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
        [mode, path] if mode == "write" => write(path, false),
        [mode, path] if mode == "write-heartbeat" => write(path, true),
        [mode, path] if mode == "verify" => verify(path),
        _ => {
            Err("usage: interop_checkpoint <write|write-heartbeat|verify> <checkpoint.cose>".into())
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
