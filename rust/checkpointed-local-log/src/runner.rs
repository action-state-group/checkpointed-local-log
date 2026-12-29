//! The checkpoint runner: indexes a [`CheckpointStore`]'s entries into its
//! MMR and signs a COSE checkpoint when the cadence says one is due -- a
//! port of Go's `checkpoint.Runner` (`go/checkpoint/runner.go`).
//!
//! A pass ([`CheckpointRunner::run_once`]) loads the durable state, checks
//! that its MMR and stored checkpoint are consistent and that the checkpoint
//! verifies under this runner's log and key, scans one batch of
//! `scan_limit` entries after the indexed sequence, appends their leaves,
//! and commits the result with [`CheckpointStateStore::commit_cll`]. When a
//! checkpoint is due it is signed in the same commit, and one
//! [`WitnessState`] row per configured witness is queued for a
//! [`DeliveryRunner`](crate::witness_delivery::DeliveryRunner).
//!
//! Leaves are appended in the log's own [`LeafFormat`]. A log with indexed
//! entries shows its format in its node 0, which the runner reads on every
//! load ([`mmr::detect_leaf_format`]) and keeps; no node is ever rewritten. Only a log with nothing indexed
//! yet takes [`RunnerConfig::leaf_format`].
//!
//! A checkpoint is due when entries are uncheckpointed and either
//! `cadence_entries` of them are, or the oldest has waited `cadence_age`.
//! Checkpoint statements are byte-identical to Go's and TypeScript's for the
//! same key, log, MMR and time; the shared runner vectors
//! (`runner-conformance-vectors/`) pin them.
//!
//! The log's hash is read from the store ([`State::hash`]) and must be the
//! one the signer's profile writes
//! ([`SignatureProfile::log_hash`](crate::checkpoint::SignatureProfile::log_hash)):
//! a CNSA 2.0 signer runs an MMR_SHA384 log, a default one an MMR_SHA256
//! log. Any other pairing is `unsupported`, naming the log's hash, before
//! anything is signed or written; moving a log to CNSA 2.0 is a new log with
//! a new identity, never a conversion. As in Go, a `sha384` log takes no
//! witness IDs: witness delivery reads only sha256 checkpoints.
//!
//! [`CheckpointStateStore::commit_cll`]: crate::log::CheckpointStateStore::commit_cll

use crate::checkpoint::{verify_either_form, CheckpointError, CheckpointSigner, TrustedKey};
use crate::log::{
    validate_identifier, CheckpointState, CheckpointStore, Error, ErrorCode, LogHash, Result,
    State, Timestamp, WitnessState, DEFAULT_SCAN_LIMIT, MAX_SCAN_LIMIT, MAX_WITNESSES,
};
use crate::mmr::{self, Hash, LeafFormat, LogNodes};
use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::Duration;

/// Configuration for a [`CheckpointRunner`] (Go `RunnerConfig` with its
/// `Cadence`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RunnerConfig {
    /// The checkpoint issuer: the CWT `iss` claim of every statement.
    pub log_id: String,
    /// Sign once this many entries are uncheckpointed (at least 1).
    pub cadence_entries: u64,
    /// Sign once the oldest uncheckpointed entry is this old (above zero).
    pub cadence_age: Duration,
    /// Entries indexed per pass, 1..=[`MAX_SCAN_LIMIT`].
    pub scan_limit: usize,
    /// How long [`CheckpointRunner::run`] waits between passes when it is
    /// not notified (above zero).
    pub poll_interval: Duration,
    /// Witnesses that get one delivery row per checkpoint: at most
    /// [`MAX_WITNESSES`] distinct identifiers.
    pub witness_ids: Vec<String>,
    /// The leaf format of a log with no indexed entry yet. A log that has
    /// indexed entries keeps the format its node 0 shows, whatever this
    /// says. `None` is the store's default: the mmr-profile-01 leaf where
    /// [`defaults_to_mmr01`](crate::log::CheckpointStateStore::defaults_to_mmr01) says so and for every
    /// MMR_SHA384 log, `cll-02` otherwise.
    pub leaf_format: Option<LeafFormat>,
}

impl RunnerConfig {
    /// The interoperable defaults for `log_id`: 100 entries or 15 minutes,
    /// [`DEFAULT_SCAN_LIMIT`] entries per pass, a one-minute poll, no
    /// witnesses, and no named leaf format: a new log gets its store's default
    /// ([`RunnerConfig::leaf_format`]).
    pub fn new(log_id: impl Into<String>) -> Self {
        Self {
            log_id: log_id.into(),
            cadence_entries: 100,
            cadence_age: Duration::from_secs(15 * 60),
            scan_limit: DEFAULT_SCAN_LIMIT,
            poll_interval: Duration::from_secs(60),
            witness_ids: Vec::new(),
            leaf_format: None,
        }
    }

    fn validate(&self) -> Result<()> {
        if validate_identifier(&self.log_id).is_err()
            || !(1..=MAX_SCAN_LIMIT).contains(&self.scan_limit)
            || self.poll_interval.is_zero()
        {
            return Err(Error::invalid("invalid runner configuration"));
        }
        if self.cadence_entries == 0 || self.cadence_age.is_zero() {
            return Err(Error::invalid("invalid checkpoint cadence"));
        }
        if self.witness_ids.len() > MAX_WITNESSES {
            return Err(Error::invalid("too many witnesses"));
        }
        let mut seen = HashSet::with_capacity(self.witness_ids.len());
        for id in &self.witness_ids {
            if validate_identifier(id).is_err() {
                return Err(Error::invalid("invalid witness ID"));
            }
            if !seen.insert(id.as_str()) {
                return Err(Error::invalid("duplicate witness ID"));
            }
        }
        Ok(())
    }

    /// Go `Config.Due`: whether `entries` uncheckpointed entries, the oldest
    /// appended at `first`, make a checkpoint due at `now`.
    fn due(&self, entries: u64, first: Timestamp, now: Timestamp) -> bool {
        if entries == 0 {
            return false;
        }
        if entries >= self.cadence_entries {
            return true;
        }
        let waited = i128::from(now.unix_millis()) - i128::from(first.unix_millis());
        waited >= 0
            && Duration::from_millis(u64::try_from(waited).unwrap_or(u64::MAX)) >= self.cadence_age
    }
}

/// The checkpoint timestamp form shared with Go and TypeScript: RFC 3339 in
/// UTC with the fraction's trailing zeros dropped, for example
/// `2026-08-27T12:34:56Z` or `2026-08-27T12:34:56.5Z` (Go's
/// `time.RFC3339Nano`). Unlike stored backend times it has no fixed
/// millisecond field. A year outside 0000..=9999 is `invalid`.
pub fn checkpoint_timestamp(time: Timestamp) -> Result<String> {
    let text = time.to_iso_string()?;
    if text.starts_with('+') || text.starts_with('-') {
        return Err(Error::invalid(
            "checkpoint timestamp year must be 0000..=9999",
        ));
    }
    // `to_iso_string` is always `YYYY-MM-DDTHH:MM:SS.mmmZ` here.
    let (whole, fraction) = text[..text.len() - 1]
        .split_once('.')
        .ok_or_else(|| Error::invalid("unexpected time form"))?;
    let fraction = fraction.trim_end_matches('0');
    Ok(if fraction.is_empty() {
        format!("{whole}Z")
    } else {
        format!("{whole}.{fraction}Z")
    })
}

/// Wakes a host loop: [`notify`](Wake::notify) never blocks, and a
/// notification sent while no one waits is kept for the next wait, like Go's
/// one-slot notify channel.
#[derive(Debug, Default)]
pub(crate) struct Wake {
    pending: Mutex<bool>,
    signal: Condvar,
}

impl Wake {
    pub(crate) fn notify(&self) {
        *self.pending.lock().unwrap_or_else(|e| e.into_inner()) = true;
        self.signal.notify_all();
    }

    /// Waits until notified or `timeout` passes, then clears the
    /// notification.
    pub(crate) fn wait(&self, timeout: Duration) {
        let pending = self.pending.lock().unwrap_or_else(|e| e.into_inner());
        let (mut pending, _) = self
            .signal
            .wait_timeout_while(pending, timeout, |pending| !*pending)
            .unwrap_or_else(|e| e.into_inner());
        *pending = false;
    }
}

/// The state a pass works from: the stored state, its MMR, and the leaf
/// format its leaves are appended in.
struct Loaded {
    state: State,
    nodes: LogNodes,
}

/// Advances durable CLL state when its host runs it (Go `checkpoint.Runner`).
///
/// `B` is the store, shared in an [`Arc`] so a
/// [`DeliveryRunner`](crate::witness_delivery::DeliveryRunner) can use the
/// same one; `S` signs the checkpoints with Ed25519 or ML-DSA, its
/// [`key_id`](CheckpointSigner::key_id) becomes each statement's `kid`, and a
/// stored checkpoint is checked under its
/// [`public_key`](CheckpointSigner::public_key). Passes are serialized: one
/// runner never runs two at once.
pub struct CheckpointRunner<B: ?Sized, S> {
    config: RunnerConfig,
    store: Arc<B>,
    signer: S,
    prior_keys: Vec<TrustedKey>,
    legacy_claims: bool,
    lock: Mutex<()>,
    wake: Wake,
}

impl<B, S> CheckpointRunner<B, S>
where
    B: CheckpointStore + ?Sized,
    S: CheckpointSigner,
{
    /// Validates `config` without starting background work: an invalid log
    /// or witness identifier, scan limit, cadence or poll interval, more
    /// than [`MAX_WITNESSES`] witnesses or a repeated one is `invalid`.
    pub fn new(config: RunnerConfig, store: Arc<B>, signer: S) -> Result<Self> {
        config.validate()?;
        Ok(Self {
            config,
            store,
            signer,
            prior_keys: Vec::new(),
            legacy_claims: false,
            lock: Mutex::new(()),
            wake: Wake::default(),
        })
    }

    /// Also accepts a stored checkpoint signed under one of `keys`, the keys
    /// this log signed with before (Go `RunnerConfig.PriorSigners`), so a
    /// log that moved to a new key or algorithm continues from the checkpoint
    /// the old key signed. New checkpoints are signed by the runner's signer
    /// alone. A key whose `log_id` is not this runner's is `invalid`.
    pub fn with_prior_keys(mut self, keys: Vec<TrustedKey>) -> Result<Self> {
        if keys.iter().any(|key| key.log_id != self.config.log_id) {
            return Err(Error::invalid("a prior key is for another log"));
        }
        self.prior_keys = keys;
        Ok(self)
    }

    /// Signs this log's checkpoints in the draft -01 claim form
    /// ([`crate::checkpoint::cut_checkpoint_legacy`]) instead of the current
    /// one. Only for a log that keeps writing -01 for a consumer that reads
    /// only -01 (the AAC interop profiles v0 to v2); a new log keeps the
    /// default. Stored checkpoints are read in either form.
    pub fn with_legacy_claims(mut self) -> Self {
        self.legacy_claims = true;
        self
    }

    /// The configuration.
    pub fn config(&self) -> &RunnerConfig {
        &self.config
    }

    /// Wakes a running [`run`](Self::run) loop without blocking the caller.
    pub fn notify(&self) {
        self.wake.notify();
    }

    /// Catches up until `stop` is set, then waits for
    /// [`notify`](Self::notify) or the poll interval. Contention is retried
    /// on the next wakeup; any other error ends the loop. To stop promptly,
    /// set `stop` and then call [`notify`](Self::notify).
    pub fn run(&self, stop: &AtomicBool) -> Result<()> {
        while !stop.load(Ordering::SeqCst) {
            match self.catch_up_until(Timestamp::now(), Some(stop)) {
                Err(error) if error.code() != ErrorCode::Contention => return Err(error),
                _ => {}
            }
            if stop.load(Ordering::SeqCst) {
                break;
            }
            self.wake.wait(self.config.poll_interval);
        }
        Ok(())
    }

    /// Advances durable state by at most one entry scan batch at `now`.
    /// Returns `true` when it commits nodes, a checkpoint, or both. A stored
    /// state whose MMR, indexed sequence or checkpoint is inconsistent, or
    /// whose checkpoint does not verify under this log and key, is
    /// `corrupt`; a lost compare-and-set is `contention`.
    pub fn run_once(&self, now: Timestamp) -> Result<bool> {
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let now = runner_time(now)?;
        let mut loaded = self.load()?;
        self.advance(now, &mut loaded)
    }

    /// Runs passes until one commits nothing, all at the one time `now`, so
    /// every checkpoint it signs shares one evaluation time. Contention
    /// reloads the state once; contention again right after the reload is
    /// returned.
    pub fn catch_up(&self, now: Timestamp) -> Result<()> {
        self.catch_up_until(now, None)
    }

    /// [`catch_up`](Self::catch_up) that also returns once `stop` is set,
    /// checked between batches, so a log that grows faster than it is
    /// indexed cannot keep [`run`](Self::run) from stopping.
    fn catch_up_until(&self, now: Timestamp, stop: Option<&AtomicBool>) -> Result<()> {
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let now = runner_time(now)?;
        let mut loaded = self.load()?;
        let mut reloaded = false;
        loop {
            match self.advance(now, &mut loaded) {
                Err(error) if error.code() == ErrorCode::Contention && !reloaded => {
                    loaded = self.load()?;
                    reloaded = true;
                }
                Err(error) => return Err(error),
                Ok(false) => return Ok(()),
                Ok(true) if stop.is_some_and(|stop| stop.load(Ordering::SeqCst)) => return Ok(()),
                Ok(true) => reloaded = false,
            }
        }
    }

    fn load(&self) -> Result<Loaded> {
        let state = self.store.load_cll()?;
        let signer_hash = self.signer.profile().log_hash();
        if state.hash != signer_hash {
            return Err(unsupported_hash(
                state.hash,
                &format!("the runner's signer writes {signer_hash} logs"),
            ));
        }
        if state.hash != LogHash::Sha256 && !self.config.witness_ids.is_empty() {
            // The witness delivery runner reads only SHA-256 checkpoints, so a
            // row queued for it could never be delivered.
            return Err(unsupported_hash(
                state.hash,
                "witness delivery reads only sha256 checkpoints in this library",
            ));
        }
        if state.size != state.nodes.len() as u64 {
            return Err(Error::corrupt("MMR size does not match indexed sequence"));
        }
        let leaves = mmr::leaf_count(state.size)
            .map_err(|_| Error::corrupt("MMR size is not a complete MMR"))?;
        if leaves != state.indexed_seq {
            return Err(Error::corrupt("MMR size does not match indexed sequence"));
        }
        // Every interior node is checked against its children, as Go's
        // runner does (mmr.NewWithHash): the unsigned tail is covered by no
        // stored checkpoint, and the next one signs a root over it.
        let nodes = LogNodes::from_nodes(state.hash, state.nodes.clone())
            .map_err(|e| Error::corrupt(format!("restore MMR: {e}")))?;
        let format = self.leaf_format(&state)?;
        let nodes = nodes
            .with_leaf_format(format)
            .map_err(|e| Error::with_source(ErrorCode::Invalid, "MMR leaf format", e))?;
        self.verify_checkpoint(&state, &nodes)?;
        Ok(Loaded { state, nodes })
    }

    /// The format to append `state`'s next leaves in: what node 0 shows for
    /// the first entry, or the configured format when nothing is indexed
    /// yet. An MMR_SHA384 log has the -01 leaf only.
    fn leaf_format(&self, state: &State) -> Result<LeafFormat> {
        if state.hash != LogHash::Sha256 {
            if self.config.leaf_format == Some(LeafFormat::Cll02) {
                return Err(Error::new(
                    ErrorCode::Invalid,
                    format!("a {} log has no {} leaf", state.hash, LeafFormat::Cll02),
                ));
            }
            return Ok(LeafFormat::Mmr01);
        }
        let Some(node0) = state.nodes.first() else {
            let declared = if self.store.defaults_to_mmr01() {
                LeafFormat::Mmr01
            } else {
                LeafFormat::Cll02
            };
            return Ok(self.config.leaf_format.unwrap_or(declared));
        };
        let node0: Hash = node0
            .as_slice()
            .try_into()
            .map_err(|_| Error::corrupt("MMR node 0 is not 32 bytes"))?;
        let first = self.store.scan_entries(0, 1)?;
        let entry = match first.first() {
            Some(entry) if entry.seq == 1 => entry,
            _ => return Err(Error::corrupt("indexed CLL entry 1 is missing")),
        };
        let value: Hash = entry
            .value
            .as_slice()
            .try_into()
            .map_err(|_| Error::corrupt("CLL entry value is not 32 bytes"))?;
        mmr::detect_leaf_format(&node0, &value)
            .map_err(|e| Error::with_source(ErrorCode::Corrupt, "MMR leaf format", e))
    }

    fn verify_checkpoint(&self, state: &State, nodes: &LogNodes) -> Result<()> {
        let Some(checkpoint) = &state.checkpoint else {
            return Ok(());
        };
        let position = || Error::corrupt("invalid stored checkpoint position");
        let leaves = mmr::leaf_count(checkpoint.size).map_err(|_| position())?;
        if checkpoint.size > state.size
            || leaves != checkpoint.indexed_seq
            || checkpoint.indexed_seq > state.indexed_seq
        {
            return Err(position());
        }
        let expected = peak_hashes(nodes, checkpoint.size)?;
        if expected != checkpoint.peaks {
            return Err(Error::corrupt("stored checkpoint peaks mismatch"));
        }
        self.check_statement(
            &checkpoint.bytes,
            checkpoint.size,
            &expected,
            &self.prior_keys,
        )
        .map_err(|reason| Error::corrupt(format!("stored checkpoint {reason}")))
    }

    /// Checks that `statement` verifies under this runner's signer key, or
    /// one of `prior`, and for its log (Ed25519 or ML-DSA) and is its checkpoint of
    /// `peaks` at `size`.
    fn check_statement(
        &self,
        statement: &[u8],
        size: u64,
        peaks: &[Vec<u8>],
        prior: &[TrustedKey],
    ) -> std::result::Result<(), &'static str> {
        let key = TrustedKey {
            log_id: self.config.log_id.clone(),
            public_key: self.signer.public_key(),
        };
        let profile = self.signer.profile();
        let mut keys = vec![key];
        keys.extend_from_slice(prior);
        let verified = verify_either_form(statement, &keys, profile);
        let decoded = match verified.decoded {
            Some(decoded) if verified.ok => decoded,
            _ => return Err("signature mismatch"),
        };
        if decoded.issuer != self.config.log_id
            || decoded.log_id != self.config.log_id
            || (prior.is_empty() && decoded.key_id != self.signer.key_id())
            || decoded.mmr_size != size
            || decoded.peaks != peaks
            || decoded.root != hex::encode(profile.log_hash().root_from_peaks(peaks))
        {
            return Err("metadata mismatch");
        }
        Ok(())
    }

    fn advance(&self, now: Timestamp, loaded: &mut Loaded) -> Result<bool> {
        let state = &loaded.state;
        let nodes = &mut loaded.nodes;
        let entries = self
            .store
            .scan_entries(state.indexed_seq, self.config.scan_limit)?;
        let mut first_pending = state.first_pending_at;
        let mut indexed = state.indexed_seq;
        let mut new_nodes: Vec<Vec<u8>> = Vec::new();
        for entry in &entries {
            if Some(entry.seq) != indexed.checked_add(1) || !entry.appended_at.is_portable() {
                return Err(Error::corrupt("CLL entry sequence or time is invalid"));
            }
            let appended = nodes.append(&entry.value).map_err(|_| {
                Error::corrupt(format!(
                    "CLL entry value is not {} bytes",
                    nodes.hash().size()
                ))
            })?;
            new_nodes.extend(appended);
            indexed = entry.seq;
            first_pending.get_or_insert(entry.appended_at);
        }
        let last_checkpointed = state.checkpoint.as_ref().map_or(0, |c| c.indexed_seq);
        let uncheckpointed = indexed - last_checkpointed;
        let due = first_pending.is_some_and(|first| self.config.due(uncheckpointed, first, now));
        let size = nodes.size();
        let mut next = State {
            size,
            nodes: state.nodes.iter().cloned().chain(new_nodes).collect(),
            indexed_seq: indexed,
            first_pending_at: first_pending,
            checkpoint: state.checkpoint.clone(),
            witnesses: state.witnesses.clone(),
            hash: state.hash,
        };
        if due {
            let statement = self.sign(now, state.checkpoint.as_ref(), nodes, size)?;
            let peaks = peak_hashes(nodes, size)?;
            next.checkpoint = Some(CheckpointState {
                bytes: statement.clone(),
                size,
                indexed_seq: indexed,
                peaks,
            });
            next.first_pending_at = None;
            next.witnesses
                .extend(self.config.witness_ids.iter().map(|id| WitnessState {
                    witness_id: id.clone(),
                    checkpoint_size: size,
                    checkpoint: statement.clone(),
                    attempts: 0,
                    next_attempt_at: now,
                    receipt: None,
                    permanent: false,
                    last_error: None,
                    marks: Default::default(),
                }));
        }
        if entries.is_empty() && !due {
            return Ok(false);
        }
        let expected = state.checkpoint.as_ref().map(|c| c.bytes.as_slice());
        self.store.commit_cll(state.size, expected, &next)?;
        loaded.state = next;
        Ok(true)
    }

    /// Signs the checkpoint of `nodes` at `size`, following `previous`
    /// ([`crate::checkpoint::cut_checkpoint`], or
    /// [`crate::checkpoint::cut_checkpoint_legacy`] after
    /// [`with_legacy_claims`](Self::with_legacy_claims)).
    fn sign(
        &self,
        now: Timestamp,
        previous: Option<&CheckpointState>,
        nodes: &LogNodes,
        size: u64,
    ) -> Result<Vec<u8>> {
        // A size the store does not hold is a corrupt store, as before.
        let peaks = peak_hashes(nodes, size)?;
        let prev_size = previous.map_or(0, |p| p.size);
        if prev_size > 0 {
            peak_hashes(nodes, prev_size)?;
        }
        let cut = if self.legacy_claims {
            crate::checkpoint::cut_checkpoint_legacy
        } else {
            crate::checkpoint::cut_checkpoint
        };
        let cut = cut(
            nodes,
            size,
            prev_size,
            &self.config.log_id,
            &checkpoint_timestamp(now)?,
            &self.signer,
        )
        // Signer failures come back in `statement`; the cut's own error is a
        // store that cannot prove the sizes, as before.
        .map_err(|e| Error::with_source(ErrorCode::Corrupt, "checkpoint cut", e))?;
        let statement = cut.statement.map_err(sign_error)?;
        // As in Go, a statement that does not verify is never committed.
        self.check_statement(&statement, size, &peaks, &[])
            .map_err(|reason| Error::invalid(format!("newly signed checkpoint {reason}")))?;
        Ok(statement)
    }
}

/// A signer failure is outside the contract's codes, so it is `storage`
/// (Rust's code for unclassified external failures); an encoding failure is
/// `invalid`.
fn sign_error(error: CheckpointError) -> Error {
    let code = match error {
        CheckpointError::Signer(_) => ErrorCode::Storage,
        _ => ErrorCode::Invalid,
    };
    Error::with_source(code, "sign checkpoint", error)
}

fn runner_time(now: Timestamp) -> Result<Timestamp> {
    if now.is_portable() {
        Ok(now)
    } else {
        Err(Error::invalid("invalid runner time"))
    }
}

/// `unsupported`, naming the log's hash (Go's `cll.UnsupportedHash`).
fn unsupported_hash(found: LogHash, reason: &str) -> Error {
    Error::new(
        ErrorCode::Unsupported,
        format!("log hash \"{found}\": {reason}"),
    )
}

fn peak_hashes(nodes: &LogNodes, size: u64) -> Result<Vec<Vec<u8>>> {
    mmr::peaks(size).map_err(|_| Error::corrupt("invalid MMR size"))?;
    if size > nodes.size() {
        return Err(Error::corrupt("MMR is smaller than the requested size"));
    }
    nodes
        .peaks_at(size)
        .map_err(|_| Error::corrupt("invalid MMR size"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::log::memory::MemoryStore;
    use crate::log::{
        AppendInput, CheckpointStateStore, Entry, EntrySource, EntryStore, WitnessStateStore,
    };
    use ed25519_dalek::SigningKey;
    use std::sync::atomic::AtomicUsize;

    fn at(text: &str) -> Timestamp {
        Timestamp::parse(text).unwrap()
    }

    fn key() -> SigningKey {
        SigningKey::from_bytes(&[7; 32])
    }

    fn config() -> RunnerConfig {
        RunnerConfig {
            cadence_entries: 2,
            witness_ids: vec!["w-a".into()],
            ..RunnerConfig::new("unit-log")
        }
    }

    fn append(store: &MemoryStore, byte: u8, time: &str) {
        store
            .append(&AppendInput {
                value: vec![byte; 32],
                appended_at: at(time),
            })
            .unwrap();
    }

    #[test]
    fn checkpoint_timestamps_drop_trailing_fraction_zeros() {
        for (text, expected) in [
            ("2026-08-27T12:34:56.000Z", "2026-08-27T12:34:56Z"),
            ("2026-08-27T12:34:56.500Z", "2026-08-27T12:34:56.5Z"),
            ("2026-08-27T12:34:56.120Z", "2026-08-27T12:34:56.12Z"),
            ("2026-08-27T12:34:56.123Z", "2026-08-27T12:34:56.123Z"),
            ("0000-01-01T00:00:00.000Z", "0000-01-01T00:00:00Z"),
        ] {
            assert_eq!(checkpoint_timestamp(at(text)).unwrap(), expected);
        }
        for text in ["+010000-01-01T00:00:00.000Z", "-000001-01-01T00:00:00.000Z"] {
            assert_eq!(
                checkpoint_timestamp(at(text)).unwrap_err().code(),
                ErrorCode::Invalid
            );
        }
    }

    #[test]
    fn configuration_is_validated() {
        let store = Arc::new(MemoryStore::new());
        let cases: Vec<(RunnerConfig, &str)> = vec![
            (RunnerConfig::new("bad id"), "invalid runner configuration"),
            (
                RunnerConfig {
                    scan_limit: 0,
                    ..config()
                },
                "invalid runner configuration",
            ),
            (
                RunnerConfig {
                    scan_limit: MAX_SCAN_LIMIT + 1,
                    ..config()
                },
                "invalid runner configuration",
            ),
            (
                RunnerConfig {
                    poll_interval: Duration::ZERO,
                    ..config()
                },
                "invalid runner configuration",
            ),
            (
                RunnerConfig {
                    cadence_entries: 0,
                    ..config()
                },
                "invalid checkpoint cadence",
            ),
            (
                RunnerConfig {
                    cadence_age: Duration::ZERO,
                    ..config()
                },
                "invalid checkpoint cadence",
            ),
            (
                RunnerConfig {
                    witness_ids: (0..=MAX_WITNESSES).map(|i| format!("w-{i}")).collect(),
                    ..config()
                },
                "too many witnesses",
            ),
            (
                RunnerConfig {
                    witness_ids: vec!["bad witness".into()],
                    ..config()
                },
                "invalid witness ID",
            ),
            (
                RunnerConfig {
                    witness_ids: vec!["w-a".into(), "w-a".into()],
                    ..config()
                },
                "duplicate witness ID",
            ),
        ];
        for (config, message) in cases {
            let error = CheckpointRunner::new(config, store.clone(), key())
                .err()
                .expect("configuration must be rejected");
            assert_eq!(error.code(), ErrorCode::Invalid);
            assert_eq!(error.message(), message);
        }
        let full = RunnerConfig {
            witness_ids: (0..MAX_WITNESSES).map(|i| format!("w-{i}")).collect(),
            scan_limit: MAX_SCAN_LIMIT,
            ..config()
        };
        CheckpointRunner::new(full, store, key()).unwrap();
    }

    #[test]
    fn invalid_times_are_rejected() {
        let runner = CheckpointRunner::new(config(), Arc::new(MemoryStore::new()), key()).unwrap();
        let late = Timestamp::from_unix_millis(crate::log::MAX_PORTABLE_UNIX_MILLIS + 1);
        assert_eq!(
            runner.run_once(late).unwrap_err().code(),
            ErrorCode::Invalid
        );
        assert_eq!(
            runner.catch_up(late).unwrap_err().code(),
            ErrorCode::Invalid
        );
    }

    #[test]
    fn indexes_signs_and_queues_witnesses() {
        let store = Arc::new(MemoryStore::new());
        let runner = CheckpointRunner::new(config(), store.clone(), key()).unwrap();
        assert!(!runner.run_once(at("2026-10-01T12:00:00.000Z")).unwrap());
        append(&store, 1, "2026-10-01T12:00:00.000Z");
        assert!(runner.run_once(at("2026-10-01T12:00:01.000Z")).unwrap());
        let state = store.load_cll().unwrap();
        assert_eq!((state.size, state.indexed_seq), (1, 1));
        assert!(state.checkpoint.is_none());
        assert_eq!(state.first_pending_at, Some(at("2026-10-01T12:00:00.000Z")));
        // Nothing new and not due yet: no commit.
        assert!(!runner.run_once(at("2026-10-01T12:00:02.000Z")).unwrap());
        // The age cadence makes the single entry due.
        assert!(runner.run_once(at("2026-10-01T12:15:00.000Z")).unwrap());
        let state = store.load_cll().unwrap();
        let checkpoint = state.checkpoint.clone().unwrap();
        assert_eq!((checkpoint.size, checkpoint.indexed_seq), (1, 1));
        assert!(state.first_pending_at.is_none());
        assert_eq!(state.witnesses.len(), 1);
        assert_eq!(
            state.witnesses[0].next_attempt_at,
            at("2026-10-01T12:15:00.000Z")
        );
        // The next checkpoint carries a consistency proof from the first.
        append(&store, 2, "2026-10-01T12:16:00.000Z");
        append(&store, 3, "2026-10-01T12:16:01.000Z");
        runner.catch_up(at("2026-10-01T12:17:00.000Z")).unwrap();
        let state = store.load_cll().unwrap();
        let decoded =
            crate::checkpoint::verify_checkpoint_cose_offline(&state.checkpoint.unwrap().bytes);
        assert!(decoded.ok, "{:?}", decoded.errors);
        let decoded = decoded.decoded.unwrap();
        assert_eq!((decoded.prev_size, decoded.mmr_size), (1, 4));
        assert_eq!(decoded.timestamp, "2026-10-01T12:17:00Z");
        assert!(decoded.consistency_proof.is_some());
        assert_eq!(state.witnesses.len(), 2);
    }

    #[test]
    fn catch_up_runs_one_batch_per_pass_until_idle() {
        let store = Arc::new(MemoryStore::new());
        let config = RunnerConfig {
            scan_limit: 2,
            cadence_entries: 3,
            ..config()
        };
        let runner = CheckpointRunner::new(config, store.clone(), key()).unwrap();
        for byte in 1..=5 {
            append(&store, byte, "2026-10-01T12:00:00.000Z");
        }
        assert!(runner.run_once(at("2026-10-01T12:00:01.000Z")).unwrap());
        assert_eq!(store.load_cll().unwrap().indexed_seq, 2);
        runner.catch_up(at("2026-10-01T12:00:01.000Z")).unwrap();
        let state = store.load_cll().unwrap();
        assert_eq!(state.indexed_seq, 5);
        assert_eq!(state.checkpoint.unwrap().indexed_seq, 4);
    }

    fn checkpointed_store() -> Arc<MemoryStore> {
        let store = Arc::new(MemoryStore::new());
        let runner = CheckpointRunner::new(config(), store.clone(), key()).unwrap();
        append(&store, 1, "2026-10-01T12:00:00.000Z");
        append(&store, 2, "2026-10-01T12:00:01.000Z");
        assert!(runner.run_once(at("2026-10-01T12:00:02.000Z")).unwrap());
        assert!(store.load_cll().unwrap().checkpoint.is_some());
        store
    }

    /// A store whose state is whatever the test put there, over a real
    /// entry log.
    struct Tampered {
        entries: MemoryStore,
        state: State,
    }

    impl EntrySource for Tampered {
        fn scan_entries(&self, after_seq: u64, limit: usize) -> Result<Vec<Entry>> {
            self.entries.scan_entries(after_seq, limit)
        }
    }

    impl CheckpointStateStore for Tampered {
        fn load_cll(&self) -> Result<State> {
            Ok(self.state.clone())
        }

        fn commit_cll(&self, _: u64, _: Option<&[u8]>, _: &State) -> Result<()> {
            panic!("a corrupt state must not be committed over");
        }
    }

    impl WitnessStateStore for Tampered {
        fn pending_witnesses_for(
            &self,
            _: &str,
            _: Timestamp,
            _: usize,
        ) -> Result<Vec<WitnessState>> {
            Ok(Vec::new())
        }

        fn pending_witnesses(&self, _: Timestamp, _: usize) -> Result<Vec<WitnessState>> {
            Ok(Vec::new())
        }

        fn get_witness(&self, _: &str, _: u64) -> Result<Option<WitnessState>> {
            Ok(None)
        }

        fn commit_witness(&self, _: u32, _: &WitnessState) -> Result<()> {
            Ok(())
        }
    }

    fn assert_corrupt(state: State, config: RunnerConfig, signer: impl CheckpointSigner) {
        let store = Arc::new(Tampered {
            entries: MemoryStore::new(),
            state,
        });
        let runner = CheckpointRunner::new(config, store, signer).unwrap();
        let error = runner.run_once(at("2026-10-01T12:01:00.000Z")).unwrap_err();
        assert_eq!(error.code(), ErrorCode::Corrupt, "{error}");
    }

    /// An ML-DSA runner signs, reloads and checks its own checkpoints under
    /// its key, and refuses them under another key of either parameter set.
    #[test]
    fn ml_dsa_runner_checks_its_own_checkpoints() {
        use crate::checkpoint::{
            verify_checkpoint_cose_with_keys, MlDsaAlgorithm, MlDsaSigner, ALG_ML_DSA_65,
            ALG_ML_DSA_87,
        };
        for (alg, other, cose_alg) in [
            (
                MlDsaAlgorithm::MlDsa65,
                MlDsaAlgorithm::MlDsa87,
                ALG_ML_DSA_65,
            ),
            (
                MlDsaAlgorithm::MlDsa87,
                MlDsaAlgorithm::MlDsa65,
                ALG_ML_DSA_87,
            ),
        ] {
            let signer = || MlDsaSigner::from_seed(alg, &[7; 32]).unwrap();
            assert_eq!(signer().algorithm(), cose_alg);
            let store = Arc::new(MemoryStore::new());
            let runner = CheckpointRunner::new(config(), store.clone(), signer()).unwrap();
            append(&store, 1, "2026-10-01T12:00:00.000Z");
            append(&store, 2, "2026-10-01T12:00:01.000Z");
            assert!(runner.run_once(at("2026-10-01T12:00:02.000Z")).unwrap());
            // The second pass reloads and checks the first checkpoint.
            append(&store, 3, "2026-10-01T12:00:03.000Z");
            append(&store, 4, "2026-10-01T12:00:04.000Z");
            runner.catch_up(at("2026-10-01T12:00:05.000Z")).unwrap();
            let state = store.load_cll().unwrap();
            let bytes = &state.checkpoint.as_ref().unwrap().bytes;
            let verified =
                verify_checkpoint_cose_with_keys(bytes, &[signer().trusted_key("unit-log")]);
            assert!(verified.ok, "{:?}", verified.errors);
            let decoded = verified.decoded.unwrap();
            assert_eq!((decoded.prev_size, decoded.mmr_size), (3, 7));
            assert_eq!(decoded.key_id, signer().key_id());
            // A new runner with the same key accepts the stored state.
            let again = CheckpointRunner::new(config(), store.clone(), signer()).unwrap();
            assert!(!again.run_once(at("2026-10-01T12:00:06.000Z")).unwrap());
            // Another key, or the same seed under the other parameter set.
            assert_corrupt(
                state.clone(),
                config(),
                MlDsaSigner::from_seed(alg, &[8; 32]).unwrap(),
            );
            assert_corrupt(
                state.clone(),
                config(),
                MlDsaSigner::from_seed(other, &[7; 32]).unwrap(),
            );
            assert_corrupt(state, config(), key());
        }
    }

    /// A log that moves to a new key or algorithm continues (draft -06,
    /// "Changing the signing key or algorithm").
    #[test]
    fn a_runner_continues_a_log_under_a_new_key_when_given_the_old_one() {
        use crate::checkpoint::{verify_checkpoint_cose_with_keys, MlDsaAlgorithm, MlDsaSigner};
        let new = || MlDsaSigner::from_seed(MlDsaAlgorithm::MlDsa65, &[9; 32]).unwrap();
        let old = TrustedKey {
            log_id: "unit-log".into(),
            public_key: key().verifying_key().to_bytes().to_vec(),
        };
        let store = checkpointed_store();
        let before = store.load_cll().unwrap();
        let before_size = before.checkpoint.as_ref().unwrap().size;

        // Without the old key the stored checkpoint is not this runner's.
        assert_corrupt(before.clone(), config(), new());
        // Nor with a key that did not sign it.
        let other = TrustedKey {
            public_key: SigningKey::from_bytes(&[8; 32])
                .verifying_key()
                .to_bytes()
                .to_vec(),
            ..old.clone()
        };
        let wrong = CheckpointRunner::new(config(), store.clone(), new())
            .unwrap()
            .with_prior_keys(vec![other])
            .unwrap();
        let error = wrong.run_once(at("2026-10-01T12:01:00.000Z")).unwrap_err();
        assert_eq!(error.code(), ErrorCode::Corrupt, "{error}");

        let runner = CheckpointRunner::new(config(), store.clone(), new())
            .unwrap()
            .with_prior_keys(vec![old.clone()])
            .unwrap();
        append(&store, 3, "2026-10-01T12:00:03.000Z");
        append(&store, 4, "2026-10-01T12:00:04.000Z");
        runner.catch_up(at("2026-10-01T12:00:05.000Z")).unwrap();
        let state = store.load_cll().unwrap();
        let bytes = &state.checkpoint.as_ref().unwrap().bytes;
        let verified = verify_checkpoint_cose_with_keys(bytes, &[new().trusted_key("unit-log")]);
        assert!(verified.ok, "{:?}", verified.errors);
        assert_eq!(verified.decoded.unwrap().prev_size, before_size);

        // A key of another log is not one of this log's prior keys.
        let foreign = TrustedKey {
            log_id: "other-log".into(),
            ..old
        };
        let error = CheckpointRunner::new(config(), store, new())
            .unwrap()
            .with_prior_keys(vec![foreign])
            .err()
            .unwrap();
        assert_eq!(error.code(), ErrorCode::Invalid, "{error}");
    }

    #[test]
    fn corrupt_stored_state_is_refused() {
        let good = checkpointed_store().load_cll().unwrap();

        let mut bad = good.clone();
        bad.size = 2;
        assert_corrupt(bad, config(), key());

        let mut bad = good.clone();
        bad.nodes.pop();
        assert_corrupt(bad, config(), key());

        let mut bad = good.clone();
        bad.indexed_seq = 1;
        assert_corrupt(bad, config(), key());

        // The checkpointed peak (node 2 of a 3-node MMR) no longer matches.
        let mut bad = good.clone();
        bad.nodes[2][0] ^= 1;
        assert_corrupt(bad, config(), key());

        let mut bad = good.clone();
        bad.checkpoint.as_mut().unwrap().indexed_seq = 1;
        assert_corrupt(bad, config(), key());

        let mut bad = good.clone();
        bad.checkpoint.as_mut().unwrap().peaks[0][0] ^= 1;
        assert_corrupt(bad, config(), key());

        // A flipped bit in the signed statement breaks its signature.
        let mut bad = good.clone();
        let bytes = &mut bad.checkpoint.as_mut().unwrap().bytes;
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        assert_corrupt(bad, config(), key());

        // A valid statement from another log or key is not this runner's.
        assert_corrupt(good.clone(), RunnerConfig::new("other-log"), key());
        assert_corrupt(good, config(), SigningKey::from_bytes(&[8; 32]));
    }

    #[test]
    fn a_gap_in_the_entry_log_is_corrupt() {
        struct Gappy(MemoryStore);
        impl EntrySource for Gappy {
            fn scan_entries(&self, after_seq: u64, limit: usize) -> Result<Vec<Entry>> {
                let mut entries = self.0.scan_entries(after_seq, limit)?;
                entries.iter_mut().for_each(|e| e.seq += 1);
                Ok(entries)
            }
        }
        impl CheckpointStateStore for Gappy {
            fn load_cll(&self) -> Result<State> {
                self.0.load_cll()
            }
            fn commit_cll(&self, s: u64, c: Option<&[u8]>, n: &State) -> Result<()> {
                self.0.commit_cll(s, c, n)
            }
        }
        impl WitnessStateStore for Gappy {
            fn pending_witnesses(&self, n: Timestamp, l: usize) -> Result<Vec<WitnessState>> {
                self.0.pending_witnesses(n, l)
            }
            fn pending_witnesses_for(
                &self,
                w: &str,
                n: Timestamp,
                l: usize,
            ) -> Result<Vec<WitnessState>> {
                self.0.pending_witnesses_for(w, n, l)
            }
            fn get_witness(&self, w: &str, s: u64) -> Result<Option<WitnessState>> {
                self.0.get_witness(w, s)
            }
            fn commit_witness(&self, a: u32, n: &WitnessState) -> Result<()> {
                self.0.commit_witness(a, n)
            }
        }
        let inner = MemoryStore::new();
        append(&inner, 1, "2026-10-01T12:00:00.000Z");
        let runner = CheckpointRunner::new(config(), Arc::new(Gappy(inner)), key()).unwrap();
        let error = runner.run_once(at("2026-10-01T12:00:01.000Z")).unwrap_err();
        assert_eq!(error.code(), ErrorCode::Corrupt);
    }

    /// A memory store whose next `fail` commits lose a race: another writer
    /// indexes the pending entries first, then the commit is `contention`.
    struct Racing {
        inner: Arc<MemoryStore>,
        fail: AtomicUsize,
        loads: AtomicUsize,
    }

    impl EntrySource for Racing {
        fn scan_entries(&self, after_seq: u64, limit: usize) -> Result<Vec<Entry>> {
            self.inner.scan_entries(after_seq, limit)
        }
    }

    impl CheckpointStateStore for Racing {
        fn load_cll(&self) -> Result<State> {
            self.loads.fetch_add(1, Ordering::SeqCst);
            self.inner.load_cll()
        }

        fn commit_cll(&self, size: u64, checkpoint: Option<&[u8]>, next: &State) -> Result<()> {
            // Commits are serialized by the runner, so load-then-store is
            // race-free here.
            let racing = self.fail.load(Ordering::SeqCst) > 0;
            if racing {
                self.fail.fetch_sub(1, Ordering::SeqCst);
            }
            if racing {
                // The other writer: a runner over the same store.
                let rival = CheckpointRunner::new(
                    RunnerConfig {
                        scan_limit: 1,
                        ..config()
                    },
                    self.inner.clone(),
                    key(),
                )
                .unwrap();
                rival.run_once(at("2026-10-01T12:00:05.000Z")).unwrap();
            }
            self.inner.commit_cll(size, checkpoint, next)
        }
    }

    impl WitnessStateStore for Racing {
        fn pending_witnesses(&self, n: Timestamp, l: usize) -> Result<Vec<WitnessState>> {
            self.inner.pending_witnesses(n, l)
        }
        fn pending_witnesses_for(
            &self,
            w: &str,
            n: Timestamp,
            l: usize,
        ) -> Result<Vec<WitnessState>> {
            self.inner.pending_witnesses_for(w, n, l)
        }
        fn get_witness(&self, w: &str, s: u64) -> Result<Option<WitnessState>> {
            self.inner.get_witness(w, s)
        }
        fn commit_witness(&self, a: u32, n: &WitnessState) -> Result<()> {
            self.inner.commit_witness(a, n)
        }
    }

    #[test]
    fn catch_up_reloads_once_after_contention() {
        let inner = Arc::new(MemoryStore::new());
        append(&inner, 1, "2026-10-01T12:00:00.000Z");
        append(&inner, 2, "2026-10-01T12:00:01.000Z");
        append(&inner, 3, "2026-10-01T12:00:02.000Z");
        let store = Arc::new(Racing {
            inner: inner.clone(),
            fail: AtomicUsize::new(1),
            loads: AtomicUsize::new(0),
        });
        let runner = CheckpointRunner::new(config(), store.clone(), key()).unwrap();
        runner.catch_up(at("2026-10-01T12:00:10.000Z")).unwrap();
        assert_eq!(store.loads.load(Ordering::SeqCst), 2);
        let state = inner.load_cll().unwrap();
        assert_eq!(state.indexed_seq, 3);
        assert_eq!(state.checkpoint.unwrap().indexed_seq, 3);

        // run_once never reloads: the lost race is the caller's to retry.
        let inner = Arc::new(MemoryStore::new());
        append(&inner, 1, "2026-10-01T12:00:00.000Z");
        let store = Arc::new(Racing {
            inner,
            fail: AtomicUsize::new(1),
            loads: AtomicUsize::new(0),
        });
        let runner = CheckpointRunner::new(config(), store, key()).unwrap();
        let error = runner.run_once(at("2026-10-01T12:00:10.000Z")).unwrap_err();
        assert_eq!(error.code(), ErrorCode::Contention);
    }

    #[test]
    fn catch_up_returns_contention_right_after_a_reload() {
        let inner = Arc::new(MemoryStore::new());
        for byte in 1..=4 {
            append(&inner, byte, "2026-10-01T12:00:00.000Z");
        }
        let store = Arc::new(Racing {
            inner,
            fail: AtomicUsize::new(2),
            loads: AtomicUsize::new(0),
        });
        let runner = CheckpointRunner::new(config(), store.clone(), key()).unwrap();
        let error = runner.catch_up(at("2026-10-01T12:00:10.000Z")).unwrap_err();
        assert_eq!(error.code(), ErrorCode::Contention);
        assert_eq!(store.loads.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn catch_up_stops_between_batches_once_asked() {
        let store = Arc::new(MemoryStore::new());
        for byte in 1..=5 {
            append(&store, byte, "2026-10-01T12:00:00.000Z");
        }
        let config = RunnerConfig {
            scan_limit: 2,
            ..config()
        };
        let runner = CheckpointRunner::new(config, store.clone(), key()).unwrap();
        let stop = AtomicBool::new(true);
        runner
            .catch_up_until(at("2026-10-01T12:00:01.000Z"), Some(&stop))
            .unwrap();
        assert_eq!(store.load_cll().unwrap().indexed_seq, 2);
    }

    #[test]
    fn run_stops_when_asked() {
        let store = Arc::new(MemoryStore::new());
        append(&store, 1, "2026-10-01T12:00:00.000Z");
        let config = RunnerConfig {
            poll_interval: Duration::from_secs(3600),
            ..config()
        };
        let runner = CheckpointRunner::new(config, store.clone(), key()).unwrap();
        let stop = AtomicBool::new(false);
        std::thread::scope(|scope| {
            let handle = scope.spawn(|| runner.run(&stop));
            while store.load_cll().unwrap().indexed_seq == 0 {
                std::thread::yield_now();
            }
            stop.store(true, Ordering::SeqCst);
            runner.notify();
            handle.join().unwrap().unwrap();
        });
    }

    /// Entry digest and leaf value of MMR profile -01 Appendix A at index 0.
    const KAT_ENTRY: &str = "1ef0ae7bbe4ce6c99ab744fe8c27582178d69c660538ef6a4b201cf5a944e17a";
    const KAT_LEAF: &str = "60221d6ea9c3744053e7d4d82925dfef8c95e2dc23b89a19000b83a020a34823";

    #[test]
    fn a_new_log_gets_mmr01_unless_cll02_is_named() {
        let entry = hex::decode(KAT_ENTRY).unwrap();
        let legacy = mmr::leaf_hash(&entry.clone().try_into().unwrap());
        for (leaf_format, want) in [
            (None, KAT_LEAF.to_string()),
            (Some(LeafFormat::Cll02), hex::encode(legacy)),
        ] {
            let store = Arc::new(MemoryStore::new());
            store
                .append(&AppendInput {
                    value: entry.clone(),
                    appended_at: at("2026-10-01T12:00:00.000Z"),
                })
                .unwrap();
            let config = RunnerConfig {
                leaf_format,
                ..config()
            };
            let runner = CheckpointRunner::new(config, store.clone(), key()).unwrap();
            assert!(runner.run_once(at("2026-10-01T12:00:01.000Z")).unwrap());
            let state = store.load_cll().unwrap();
            assert_eq!(hex::encode(&state.nodes[0]), want);
        }
    }

    #[test]
    fn an_unnamed_runner_keeps_an_mmr01_log_in_mmr01() {
        let store = Arc::new(MemoryStore::new());
        let named = RunnerConfig {
            leaf_format: Some(LeafFormat::Mmr01),
            ..config()
        };
        let runner = CheckpointRunner::new(named, store.clone(), key()).unwrap();
        append(&store, 1, "2026-10-01T12:00:00.000Z");
        append(&store, 2, "2026-10-01T12:00:01.000Z");
        assert!(runner.run_once(at("2026-10-01T12:00:02.000Z")).unwrap());
        let runner = CheckpointRunner::new(config(), store.clone(), key()).unwrap();
        append(&store, 3, "2026-10-01T12:00:03.000Z");
        append(&store, 4, "2026-10-01T12:00:04.000Z");
        assert!(runner.run_once(at("2026-10-01T12:00:05.000Z")).unwrap());
        let state = store.load_cll().unwrap();
        // Entry 4 sits at node index 4.
        assert_eq!(
            state.nodes[4],
            LeafFormat::Mmr01.leaf(4, &[4; 32]).unwrap().to_vec()
        );
    }

    /// The node values of a log of `entries` whose leaves are all the -02
    /// leaf, computed without the runner.
    fn cll02_nodes(entries: &[u8]) -> Vec<Vec<u8>> {
        let mut nodes = mmr::MemoryNodeStore::new();
        for &byte in entries {
            mmr::add_leaf(&mut nodes, mmr::leaf_hash(&[byte; 32])).unwrap();
        }
        use mmr::NodeReader;
        (0..nodes.size()).map(|p| nodes.node(p).to_vec()).collect()
    }

    #[test]
    fn a_pre_01_log_keeps_its_leaf_format() {
        // A log as the runner wrote it before the -01 leaf was the default:
        // every leaf sha256(0x00 || entry), checkpointed.
        let store = Arc::new(MemoryStore::new());
        let old = RunnerConfig {
            leaf_format: Some(LeafFormat::Cll02),
            ..config()
        };
        let runner = CheckpointRunner::new(old, store.clone(), key()).unwrap();
        append(&store, 1, "2026-10-01T12:00:00.000Z");
        append(&store, 2, "2026-10-01T12:00:01.000Z");
        assert!(runner.run_once(at("2026-10-01T12:00:02.000Z")).unwrap());
        let before = store.load_cll().unwrap();
        assert_eq!(before.nodes, cll02_nodes(&[1, 2]));
        let checkpoint = before.checkpoint.clone().unwrap();

        // The default runner opens it, verifies its checkpoint, and keeps
        // appending -02 leaves after the stored nodes, which it leaves as
        // they were.
        let runner = CheckpointRunner::new(config(), store.clone(), key()).unwrap();
        append(&store, 3, "2026-10-01T12:00:03.000Z");
        append(&store, 4, "2026-10-01T12:00:04.000Z");
        assert!(runner.run_once(at("2026-10-01T12:00:05.000Z")).unwrap());
        let after = store.load_cll().unwrap();
        assert_eq!(after.nodes, cll02_nodes(&[1, 2, 3, 4]));
        assert_eq!(after.nodes[..before.nodes.len()], before.nodes[..]);
        let next = after.checkpoint.unwrap();
        assert_eq!(next.indexed_seq, 4);
        assert_ne!(next.bytes, checkpoint.bytes);
        // The next pass loads and verifies the new checkpoint.
        assert!(!runner.run_once(at("2026-10-01T12:00:06.000Z")).unwrap());
    }

    #[test]
    fn a_node_0_in_no_leaf_format_is_corrupt() {
        let entries = MemoryStore::new();
        entries
            .append(&AppendInput {
                value: vec![1; 32],
                appended_at: at("2026-10-01T12:00:00.000Z"),
            })
            .unwrap();
        let state = State {
            hash: LogHash::Sha256,
            size: 1,
            nodes: vec![vec![0xee; 32]],
            indexed_seq: 1,
            first_pending_at: None,
            checkpoint: None,
            witnesses: Vec::new(),
        };
        let store = Arc::new(Tampered { entries, state });
        let runner = CheckpointRunner::new(config(), store, key()).unwrap();
        let error = runner.run_once(at("2026-10-01T12:01:00.000Z")).unwrap_err();
        assert_eq!(error.code(), ErrorCode::Corrupt, "{error}");
        assert!(error.to_string().contains("leaf format"), "{error}");
    }

    #[test]
    fn an_indexed_log_without_entry_1_is_corrupt() {
        let state = State {
            hash: LogHash::Sha256,
            size: 1,
            nodes: cll02_nodes(&[1]),
            indexed_seq: 1,
            first_pending_at: None,
            checkpoint: None,
            witnesses: Vec::new(),
        };
        let store = Arc::new(Tampered {
            entries: MemoryStore::new(),
            state,
        });
        let runner = CheckpointRunner::new(config(), store, key()).unwrap();
        let error = runner.run_once(at("2026-10-01T12:01:00.000Z")).unwrap_err();
        assert_eq!(error.code(), ErrorCode::Corrupt, "{error}");
        assert!(error.to_string().contains("entry 1 is missing"), "{error}");
    }
}
