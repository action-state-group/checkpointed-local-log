// SPDX-License-Identifier: Apache-2.0
//! Prove and verify, in the RISC Zero zkVM, the statement of issue #271:
//! between checkpoint C1 and checkpoint C2 of log L the log grew by
//! appending, and every record added satisfies the predicate P.
//!
//! The prover holds the records. The verifier holds L, C1, C2 and digest(P).
//! From the receipt it learns the result; from the two sizes, how many
//! entries were added; and from a composite receipt, the number of segments
//! of the execution, which grows with the total size of the records. A
//! succinct receipt is one proof of constant size and does not show that.
use cll_interval_checker::{Checkpoint, Hash, Journal, LogId, Predicate};
use cll_interval_methods::INTERVAL_ELF;
use risc0_zkvm::{default_executor, default_prover, ExecutorEnv, ProverOpts, Receipt};

pub use cll_interval_checker as checker;

/// The image ID of the guest program: what a receipt must be a proof of.
///
/// It is committed here, not taken from the build, so that every verifier
/// checks against one value. The guest is built in RISC Zero's Docker image
/// (`methods/build.rs`), which gives this ID wherever it is built;
/// `tests/verify.rs` fails when the build and this value differ. After a
/// change to the guest or the checker, `cargo run --release --example
/// image_id` prints the new value.
pub const IMAGE_ID: [u32; 8] = [
    0x12836433, 0x20129657, 0xd4905bd3, 0x5dd1e454, 0x345aee85, 0x69304ce6, 0x849c1332, 0x6596620c,
];

/// Why a verifier refuses a receipt.
#[derive(Debug)]
pub enum Refused {
    /// The receipt is not a proof of this guest program.
    Receipt(String),
    /// The journal is not the public inputs the verifier holds.
    LogId,
    C1,
    C2,
    PredicateDigest,
    /// Some record added in the interval does not satisfy the predicate.
    ResultFalse,
}

fn env<'a>(
    log_id: &LogId,
    c1: &Checkpoint,
    c2: &Checkpoint,
    predicate: &Predicate,
    records: &[Vec<u8>],
) -> Result<ExecutorEnv<'a>, String> {
    let framed =
        checker::frame_records(records).ok_or("the records are longer than 4 GiB together")?;
    // `frame_records` refuses anything longer.
    let framed_len = framed.len() as u32;
    let mut builder = ExecutorEnv::builder();
    // The execution is proved in segments of at most 2^n cycles. Smaller
    // segments need less prover memory (a GPU with 8 GB cannot hold the
    // default) and make a composite receipt larger.
    if let Ok(po2) = std::env::var("CLL_ZK_SEGMENT_PO2") {
        builder.segment_limit_po2(
            po2.parse()
                .map_err(|_| "CLL_ZK_SEGMENT_PO2 is not a number")?,
        );
    }
    builder
        .write(&(log_id, c1, c2, predicate, framed_len))
        .map_err(|e| e.to_string())?
        .write_slice(&framed)
        .build()
        .map_err(|e| e.to_string())
}

/// Runs the guest without proving and returns its journal and the number of
/// zkVM cycles it took. An error when the guest refuses the inputs.
pub fn execute(
    log_id: &LogId,
    c1: &Checkpoint,
    c2: &Checkpoint,
    predicate: &Predicate,
    records: &[Vec<u8>],
) -> Result<(Journal, u64), String> {
    let session = default_executor()
        .execute(env(log_id, c1, c2, predicate, records)?, INTERVAL_ELF)
        .map_err(|e| e.to_string())?;
    let journal = session.journal.decode().map_err(|e| e.to_string())?;
    Ok((journal, session.cycles()))
}

/// Proves the statement. An error when appending the records to `c1` does
/// not give `c2`: the guest refuses, and there is no receipt.
///
/// With `succinct` the receipt is one constant-size STARK, at the cost of
/// more proving; without it the receipt holds one STARK per segment of the
/// execution and grows with the interval.
pub fn prove(
    log_id: &LogId,
    c1: &Checkpoint,
    c2: &Checkpoint,
    predicate: &Predicate,
    records: &[Vec<u8>],
    succinct: bool,
) -> Result<Receipt, String> {
    let opts = if succinct {
        ProverOpts::succinct()
    } else {
        ProverOpts::default()
    };
    default_prover()
        .prove_with_opts(
            env(log_id, c1, c2, predicate, records)?,
            INTERVAL_ELF,
            &opts,
        )
        .map(|info| info.receipt)
        .map_err(|e| e.to_string())
}

/// Verifies a receipt from public inputs only: the log identity, the two
/// checkpoints and the predicate's digest. Accepts only a proof of this
/// guest program whose journal is exactly those inputs with result `true`.
///
/// Dev mode is compiled out (`disable-dev-mode`): a fake receipt is refused,
/// and if `RISC0_DEV_MODE` is set in the environment the zkVM panics instead
/// of verifying.
pub fn verify(
    receipt: &Receipt,
    log_id: &LogId,
    c1: &Checkpoint,
    c2: &Checkpoint,
    predicate_digest: &Hash,
) -> Result<(), Refused> {
    receipt
        .verify(IMAGE_ID)
        .map_err(|e| Refused::Receipt(e.to_string()))?;
    let journal: Journal = receipt
        .journal
        .decode()
        .map_err(|e| Refused::Receipt(e.to_string()))?;
    check_journal(&journal, log_id, c1, c2, predicate_digest)
}

/// The second half of [`verify`]: the journal of a verified receipt is
/// exactly the public inputs the verifier holds, with result `true`.
pub fn check_journal(
    journal: &Journal,
    log_id: &LogId,
    c1: &Checkpoint,
    c2: &Checkpoint,
    predicate_digest: &Hash,
) -> Result<(), Refused> {
    if &journal.log_id != log_id {
        return Err(Refused::LogId);
    }
    if &journal.c1 != c1 {
        return Err(Refused::C1);
    }
    if &journal.c2 != c2 {
        return Err(Refused::C2);
    }
    if &journal.predicate_digest != predicate_digest {
        return Err(Refused::PredicateDigest);
    }
    if !journal.result {
        return Err(Refused::ResultFalse);
    }
    Ok(())
}
