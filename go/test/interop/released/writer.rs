//! main.go in Rust: `writer <jsonl|sqlite> <target> <log-id>`.
use cll::log::{jsonl, sqlite, AppendInput, CheckpointStore, EntryStore, Timestamp};
use cll::runner::{CheckpointRunner, RunnerConfig};
use std::sync::Arc;

type Outcome = Result<(), Box<dyn std::error::Error>>;

fn write<B: EntryStore + CheckpointStore + 'static>(store: B, log_id: &str) -> Outcome {
    let store = Arc::new(store);
    let nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?;
    let mut value = vec![0xEE; 32];
    value[..16].copy_from_slice(&nanos.as_nanos().to_be_bytes());
    store.append(&AppendInput {
        value,
        appended_at: Timestamp::now(),
    })?;
    let mut config = RunnerConfig::new(log_id);
    config.cadence_entries = 1;
    let key = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
    CheckpointRunner::new(config, store, key)?.run_once(Timestamp::now())?;
    Ok(())
}

fn main() -> Outcome {
    let args: Vec<String> = std::env::args().collect();
    if args[1] == "jsonl" {
        write(jsonl::JsonlStore::open(&args[2])?, &args[3])
    } else {
        write(sqlite::SqliteStore::open(&args[2], &args[3])?, &args[3])
    }
}
