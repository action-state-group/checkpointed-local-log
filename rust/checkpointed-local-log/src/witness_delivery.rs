//! Witness delivery: the [`DeliveryRunner`] delivers the witness rows a
//! [`CheckpointRunner`](crate::runner::CheckpointRunner) queues, and the
//! [`HttpWitnessClient`] posts a checkpoint statement to a witness's
//! `/checkpoints` route -- ports of Go's `witness.DeliveryRunner` and
//! `witness.Client` (`go/witness/`). [`ScrapiClient`](crate::scrapi::ScrapiClient)
//! is the [`Submitter`] for a SCITT Transparency Service's SCRAPI
//! `POST /entries` route.
//!
//! A [`Submitter`] returns a [`SubmitError`] that says whether the failure
//! is worth retrying ([`SubmitError::is_retryable`]: a transport failure,
//! HTTP 408, 429 or 5xx, or a SCRAPI registration still pending). A retryable failure backs the row off and ends
//! that witness's pass; a permanent one, or a receipt the [`Verifier`]
//! refuses, marks the row permanent. A row whose predecessor (the witness's
//! row for the checkpoint's `prev_size`) exists without a receipt is held:
//! that witness's pass ends with no submit and no state change.
//!
//! This crate has no SCITT receipt verifier yet: the host supplies the
//! [`Verifier`] that checks each receipt under the witness's pinned
//! authority key.

use crate::checkpoint::{verify_cose, TrustedKey, CLL_CHECKPOINT_CONTENT_TYPE};
use crate::log::{
    validate_identifier, Error, ErrorCode, Result, Timestamp, WitnessReceiptState, WitnessState,
    WitnessStateStore, MAX_PORTABLE_INTEGER, MAX_REASON_BYTES, MAX_WITNESSES,
    MAX_WITNESS_RESPONSE_BYTES,
};
use crate::runner::Wake;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use serde::Deserialize;
use std::collections::{BTreeMap, HashMap};
use std::io::Read;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// The witness protocol's label for a checkpoint digest registered as raw
/// bytes with the transparency log.
pub const ENTRY_HASH_SCHEME_CHECKPOINT_DIGEST: &str = "legacy";

/// How long one [`HttpWitnessClient`] request may take by default, so one
/// unavailable witness cannot hang its runner.
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// An optional witness request header: the ML-DSA public key of the
/// checkpoint being submitted, in unpadded base64url. An ML-DSA `kid` is a
/// thumbprint, so a witness holding no key for the log needs it to check the
/// statement. It is defined by the working draft -05 (not yet posted; -04 is the latest posted), section "The Checkpoint-Key Header
/// Field"; any witness may read it.
pub const CHECKPOINT_KEY_HEADER: &str = "Checkpoint-Key";

/// A witness receipt: the bounded response needed to verify the
/// registration offline.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Receipt {
    /// The receipt bytes (a COSE receipt).
    pub bytes: Vec<u8>,
    /// 64 lowercase hex digits.
    pub entry_hash: String,
    /// [`ENTRY_HASH_SCHEME_CHECKPOINT_DIGEST`] from a `/checkpoints`
    /// witness; empty from a SCRAPI service, whose entry is SHA-256 of the
    /// statement octets.
    pub entry_hash_scheme: String,
    pub leaf_index: i64,
    pub tree_size: i64,
}

/// Why a submission failed, and whether it is worth retrying.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum SubmitError {
    /// A non-2xx response. Retryable for 408, 429 and 5xx.
    #[error("witness returned HTTP {status}: {body}")]
    Http { status: u16, body: String },
    /// The request did not complete (connection, timeout, I/O). Retryable.
    #[error("witness request failed: {0}")]
    Transport(String),
    /// A permanent failure: an invalid checkpoint or witness response.
    #[error("{0}")]
    Rejected(String),
    /// A SCRAPI registration the service accepted but had not completed
    /// within the client's poll budget (Go `ErrSCRAPIPending`). Retryable.
    #[error("SCRAPI registration did not complete: {0}")]
    Pending(String),
    /// No trusted key covers the checkpoint's signature (an ML-DSA statement
    /// without one, or a key not listed for its log). Retryable:
    /// configuration fixes it.
    #[error("{0}")]
    Untrusted(String),
}

impl SubmitError {
    /// Go `IsRetryable`: transport failures, HTTP 408, 429 and 5xx, and a
    /// SCRAPI registration still pending after its poll budget.
    pub fn is_retryable(&self) -> bool {
        match self {
            Self::Http { status, .. } => *status == 408 || *status == 429 || *status >= 500,
            Self::Transport(_) | Self::Pending(_) | Self::Untrusted(_) => true,
            Self::Rejected(_) => false,
        }
    }
}

/// Sends a signed checkpoint statement to one witness.
pub trait Submitter: Send + Sync {
    fn submit(&self, checkpoint: &[u8]) -> std::result::Result<Receipt, SubmitError>;
}

/// The error a [`Verifier`] returns; its text is stored as the row's
/// `last_error`.
pub type VerifyError = Box<dyn std::error::Error + Send + Sync>;

/// Checks a receipt for `checkpoint` without trusting the witness that
/// returned it. Every failure is permanent, except
/// [`SubmitError::Untrusted`] returned as the error: a verifier that holds no
/// key for the checkpoint says so with it, and the row is retried.
pub trait Verifier: Send + Sync {
    fn verify(&self, checkpoint: &[u8], receipt: &Receipt) -> std::result::Result<(), VerifyError>;
}

/// Configuration for a [`DeliveryRunner`] (Go `DeliveryConfig`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeliveryConfig {
    /// How long [`DeliveryRunner::run`] waits between passes when it is not
    /// notified (above zero).
    pub poll_interval: Duration,
    /// The delay after a first failure (above zero); it doubles per earlier
    /// attempt up to `max_backoff` (at least `base_backoff`).
    pub base_backoff: Duration,
    pub max_backoff: Duration,
    /// Draws each delay uniformly below the computed one, so witnesses that
    /// failed together do not retry together.
    pub jitter: bool,
}

impl Default for DeliveryConfig {
    /// Go `DefaultDeliveryConfig`: a one-minute poll, 1 s doubling to 1 h,
    /// with jitter.
    fn default() -> Self {
        Self {
            poll_interval: Duration::from_secs(60),
            base_backoff: Duration::from_secs(1),
            max_backoff: Duration::from_secs(3600),
            jitter: true,
        }
    }
}

/// Delivers pending checkpoints independently per witness (Go
/// `witness.DeliveryRunner`). A pass handles witnesses concurrently, one
/// thread each, and one witness's rows in checkpoint order. Passes are
/// serialized: one runner never runs two at once. The store holds one log's
/// queue: the runner takes the `(issuer, log id)` of the first checkpoint that
/// verifies, and a checkpoint of another log stays retryable and is not sent.
pub struct DeliveryRunner<B: ?Sized> {
    config: DeliveryConfig,
    store: Arc<B>,
    clients: HashMap<String, Box<dyn Submitter>>,
    verifiers: HashMap<String, Box<dyn Verifier>>,
    trusted: Option<Vec<TrustedKey>>,
    /// The `(issuer, log id)` of the queue: that of the first checkpoint that
    /// verified. A queue holds one log, and a checkpoint of another stays
    /// retryable and is not sent.
    log: Mutex<Option<(String, String)>>,
    lock: Mutex<()>,
    wake: Wake,
}

impl<B: WitnessStateStore + Send + Sync + ?Sized> DeliveryRunner<B> {
    /// Validates the dependencies without starting background work. There
    /// must be 1..=[`MAX_WITNESSES`] clients, keyed by valid witness
    /// identifiers, each with a verifier under the same key; otherwise, or
    /// for a zero poll interval or base backoff or a `max_backoff` below
    /// `base_backoff`, it is `invalid`.
    pub fn new(
        config: DeliveryConfig,
        store: Arc<B>,
        clients: HashMap<String, Box<dyn Submitter>>,
        verifiers: HashMap<String, Box<dyn Verifier>>,
    ) -> Result<Self> {
        if config.poll_interval.is_zero()
            || config.base_backoff.is_zero()
            || config.max_backoff < config.base_backoff
            || clients.is_empty()
            || clients.len() > MAX_WITNESSES
            || verifiers.len() != clients.len()
        {
            return Err(Error::invalid("invalid witness delivery configuration"));
        }
        for id in clients.keys() {
            if validate_identifier(id).is_err() || !verifiers.contains_key(id) {
                return Err(Error::invalid(format!(
                    "invalid witness dependency for {id:?}"
                )));
            }
        }
        Ok(Self {
            config,
            store,
            clients,
            verifiers,
            trusted: None,
            log: Mutex::new(None),
            lock: Mutex::new(()),
            wake: Wake::default(),
        })
    }

    /// Verifies each stored checkpoint under these keys, as
    /// [`verify_checkpoint_cose_with_keys`](crate::checkpoint::verify_checkpoint_cose_with_keys)
    /// does, so an ML-DSA checkpoint can be delivered. Give the same keys to
    /// the client and the verifier. Without this call only an Ed25519
    /// checkpoint verifies, under the key its `kid` carries.
    pub fn with_trusted_keys(mut self, keys: Vec<TrustedKey>) -> Self {
        self.trusted = Some(keys);
        self
    }

    /// The configuration.
    pub fn config(&self) -> &DeliveryConfig {
        &self.config
    }

    /// Wakes a running [`run`](Self::run) loop without blocking the caller.
    pub fn notify(&self) {
        self.wake.notify();
    }

    /// Delivers until `stop` is set, up to [`MAX_WITNESSES`] rows per pass.
    /// Contention is retried on the next wakeup; any other error ends the
    /// loop. To stop promptly, set `stop` and then call
    /// [`notify`](Self::notify).
    pub fn run(&self, stop: &AtomicBool) -> Result<()> {
        while !stop.load(Ordering::SeqCst) {
            match self.run_once(Timestamp::now(), MAX_WITNESSES) {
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

    /// Delivers the rows due at `now`, at most `limit` per witness
    /// (1..=[`MAX_WITNESSES`]). Returns the number that received a verified
    /// receipt. A store error stops that witness's pass; the first one is
    /// returned once every witness's pass has ended. A row is released to a
    /// witness only when that witness's row for the checkpoint's `prev_size`
    /// has a receipt (or there is no such row, and the witness's own answer
    /// decides); until then that witness's pass stops, so a held row never
    /// starves the other witnesses.
    pub fn run_once(&self, now: Timestamp, limit: usize) -> Result<usize> {
        let _guard = self.lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut groups: BTreeMap<&str, Vec<WitnessState>> = BTreeMap::new();
        for id in self.clients.keys() {
            let items = self.store.pending_witnesses_for(id, now, limit)?;
            if !items.is_empty() {
                groups.insert(id.as_str(), items);
            }
        }
        let outcomes: Vec<(usize, Option<Error>)> = std::thread::scope(|scope| {
            let handles: Vec<_> = groups
                .into_values()
                .map(|items| scope.spawn(move || self.deliver_all(now, items)))
                .collect();
            handles
                .into_iter()
                .map(|handle| {
                    handle
                        .join()
                        .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
                })
                .collect()
        });
        let mut completed = 0;
        let mut first_error = None;
        for (count, error) in outcomes {
            completed += count;
            if first_error.is_none() {
                first_error = error;
            }
        }
        match first_error {
            Some(error) => Err(error),
            None => Ok(completed),
        }
    }

    fn deliver_all(&self, now: Timestamp, items: Vec<WitnessState>) -> (usize, Option<Error>) {
        let mut completed = 0;
        for item in items {
            match self.deliver(now, item) {
                Err(error) => return (completed, Some(error)),
                Ok((success, retryable)) => {
                    completed += usize::from(success);
                    if retryable {
                        break;
                    }
                }
            }
        }
        (completed, None)
    }

    /// One row: `(verified receipt, stop this witness's pass)`. The pass stops
    /// after a retryable failure, or while the row's predecessor on this
    /// witness has no receipt (a hold changes no state).
    fn deliver(&self, now: Timestamp, item: WitnessState) -> Result<(bool, bool)> {
        let (Some(client), Some(verifier)) = (
            self.clients.get(&item.witness_id),
            self.verifiers.get(&item.witness_id),
        ) else {
            return Err(Error::invalid(format!(
                "no configured client and verifier for witness {:?}",
                item.witness_id
            )));
        };
        let outcome = verify_cose(&item.checkpoint, self.trusted.as_deref());
        let decoded = Some(outcome.result)
            .filter(|v| v.ok)
            .and_then(|v| v.decoded);
        let Some(decoded) = decoded else {
            if outcome.uncovered {
                self.fail(
                    now,
                    item,
                    false,
                    "no trusted key covers the stored checkpoint",
                )?;
                return Ok((false, true));
            }
            self.fail(now, item, true, "stored checkpoint failed verification")?;
            return Ok((false, false));
        };
        let log = (decoded.issuer.clone(), decoded.log_id.clone());
        let same = *self
            .log
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .get_or_insert_with(|| log.clone())
            == log;
        if !same {
            // Retryable: the row is left for the host to move, and nothing is
            // lost if the runner took the wrong log as its own.
            self.fail(
                now,
                item,
                false,
                "stored checkpoint is of another log than this runner's queue",
            )?;
            return Ok((false, false));
        }
        if decoded.prev_size > 0 {
            if let Some(predecessor) = self
                .store
                .get_witness(&item.witness_id, decoded.prev_size)?
            {
                if predecessor.receipt.is_none() {
                    return Ok((false, true));
                }
            }
        }
        let receipt = match client.submit(&item.checkpoint) {
            Ok(receipt) => receipt,
            Err(error) => {
                let retryable = error.is_retryable();
                self.fail(now, item, !retryable, &error.to_string())?;
                return Ok((false, retryable));
            }
        };
        if let Err(error) = verifier.verify(&item.checkpoint, &receipt) {
            let retryable = matches!(
                error.downcast_ref::<SubmitError>(),
                Some(SubmitError::Untrusted(_))
            );
            self.fail(now, item, !retryable, &error.to_string())?;
            return Ok((false, retryable));
        }
        let expected = item.attempts;
        let next = WitnessState {
            attempts: next_attempts(expected)?,
            next_attempt_at: now,
            receipt: Some(WitnessReceiptState {
                bytes: receipt.bytes,
                entry_hash: Some(receipt.entry_hash).filter(|s| !s.is_empty()),
                entry_hash_scheme: Some(receipt.entry_hash_scheme).filter(|s| !s.is_empty()),
                leaf_index: Some(receipt.leaf_index),
                tree_size: Some(receipt.tree_size),
            }),
            permanent: false,
            last_error: None,
            ..item
        };
        self.store.commit_witness(expected, &next)?;
        Ok((true, false))
    }

    fn fail(
        &self,
        now: Timestamp,
        item: WitnessState,
        permanent: bool,
        reason: &str,
    ) -> Result<()> {
        let expected = item.attempts;
        let delay = i64::try_from(self.backoff(expected).as_millis()).unwrap_or(i64::MAX);
        let next = WitnessState {
            attempts: next_attempts(expected)?,
            permanent,
            last_error: Some(bounded_text(reason)),
            next_attempt_at: Timestamp::from_unix_millis(now.unix_millis().saturating_add(delay)),
            ..item
        };
        self.store.commit_witness(expected, &next)
    }

    /// `base_backoff` doubled per earlier attempt, capped at `max_backoff`,
    /// then drawn uniformly below that when `jitter` is set.
    fn backoff(&self, attempts: u32) -> Duration {
        let max = self.config.max_backoff;
        let mut delay = self.config.base_backoff;
        let mut count = 0;
        while count < attempts && delay < max {
            delay = delay.checked_mul(2).map_or(max, |doubled| doubled.min(max));
            count += 1;
        }
        if self.config.jitter && !delay.is_zero() {
            let nanos = u64::try_from(delay.as_nanos()).unwrap_or(u64::MAX);
            delay = Duration::from_nanos(random_u64() % nanos);
        }
        delay
    }
}

fn next_attempts(attempts: u32) -> Result<u32> {
    attempts
        .checked_add(1)
        .ok_or_else(|| Error::invalid("witness attempts overflow"))
}

/// A uniformly distributed `u64` for backoff jitter, which needs no
/// cryptographic strength. The crate has no RNG dependency, so it hashes a
/// counter with the standard library's randomly keyed SipHash.
fn random_u64() -> u64 {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let mut hasher = RandomState::new().build_hasher();
    hasher.write_u64(COUNTER.fetch_add(1, Ordering::Relaxed));
    hasher.finish()
}

/// Error text that stays within [`MAX_REASON_BYTES`] once stored, cut at a
/// character boundary (Go `boundedText`; Rust strings are already valid
/// UTF-8).
pub(crate) fn bounded_text(value: &str) -> String {
    if value.len() <= MAX_REASON_BYTES {
        return value.to_string();
    }
    let mut end = MAX_REASON_BYTES;
    while !value.is_char_boundary(end) {
        end -= 1;
    }
    value[..end].to_string()
}

/// Checks a witness client's base URL, timeout and response limit: the base
/// URL must be an `http` or `https` origin or path with no user information,
/// query or fragment, and the timeout and limit must be positive.
pub(crate) fn validate_client_options(
    base_url: &str,
    timeout: Duration,
    max_response_bytes: usize,
) -> Result<()> {
    let rest = base_url
        .strip_prefix("http://")
        .or_else(|| base_url.strip_prefix("https://"));
    let valid = rest.is_some_and(|rest| {
        let authority = rest.split('/').next().unwrap_or("");
        !authority.is_empty()
            && !authority.contains('@')
            && !rest.contains('?')
            && !rest.contains('#')
    });
    if !valid {
        return Err(Error::invalid("base URL must be an HTTP(S) origin or path"));
    }
    if timeout.is_zero() || max_response_bytes == 0 {
        return Err(Error::invalid(
            "witness timeout and response limit must be positive",
        ));
    }
    Ok(())
}

/// The URL of `path` under `base_url`, parsed as ureq 2 parsed a request URL:
/// through `url`, which turns a Unicode host name into ASCII and resolves dot
/// segments. ureq 3 reads the authority itself and is more lenient (it takes
/// an out-of-range port such as `:65536` for none and connects to port 80), so
/// a URL `url` refuses is refused here, before any connection. So is a scheme
/// other than `http` or `https` (ureq 3 also reads `socks5` and the like).
pub(crate) fn request_url(base_url: &str, path: &str) -> Option<String> {
    let joined = format!("{}{path}", base_url.trim_end_matches('/'));
    url::Url::parse(&joined)
        .ok()
        .filter(|parsed| matches!(parsed.scheme(), "http" | "https"))
        .map(String::from)
}

/// The settings every witness client shares. A redirect is never followed
/// (the statement goes to the URL the host chose and nowhere else, and a 3xx
/// answer is returned as is); a 4xx or 5xx answer is a response, not an
/// error, so its body can be read (ureq 3 drops it otherwise); and no proxy
/// is read from the environment, as in ureq 2's default build. `timeout`
/// bounds a whole request, name lookup and body read included. No
/// connection is kept for reuse: ureq 2 retried a GET whose pooled
/// connection the server had closed, ureq 3 does not retry, and these
/// clients send a request every few seconds at most, so a fresh connection
/// per request costs little and cannot fail as a stale one.
pub(crate) fn client_config(
    timeout: Duration,
) -> ureq::config::ConfigBuilder<ureq::typestate::AgentScope> {
    ureq::config::Config::builder()
        .timeout_global(Some(timeout))
        .max_redirects(0)
        .http_status_as_error(false)
        .proxy(None)
        .max_idle_connections(0)
}

/// An agent that never follows a redirect; see [`client_config`].
pub(crate) fn no_redirect_agent(timeout: Duration) -> ureq::Agent {
    client_config(timeout).build().into()
}

/// A response body as the clients read it. ureq decodes `gzip` but not its
/// alias `x-gzip` (RFC 9110 section 8.4.1.3), so that one is decoded here,
/// with the decoder ureq uses. Callers cap the decoded bytes. A 204 or 304
/// has no body whatever coding it names (RFC 9110 section 6.4.1), and either
/// decoder would fail on the missing gzip header, so it is not read.
pub(crate) fn body_reader(response: ureq::http::Response<ureq::Body>) -> Box<dyn Read> {
    if matches!(response.status().as_u16(), 204 | 304) {
        return Box::new(std::io::empty());
    }
    let x_gzip = response
        .headers()
        .get(ureq::http::header::CONTENT_ENCODING)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("x-gzip"));
    let reader = response.into_body().into_reader();
    if x_gzip {
        Box::new(flate2::read::MultiGzDecoder::new(reader))
    } else {
        Box::new(reader)
    }
}

/// Reads a response body of at most `max` bytes; a longer one is refused.
pub(crate) fn read_bounded(
    response: ureq::http::Response<ureq::Body>,
    max: usize,
) -> std::result::Result<Vec<u8>, SubmitError> {
    let mut raw = Vec::new();
    body_reader(response)
        .take(max as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(|e| SubmitError::Transport(e.to_string()))?;
    if raw.len() > max {
        return Err(SubmitError::Rejected(format!(
            "witness response exceeds {max} bytes"
        )));
    }
    Ok(raw)
}

/// Posts checkpoint statements to `{base_url}/checkpoints` (Go
/// `witness.Client`). Redirects are not followed, the response is bounded,
/// and every receipt field the runner stores is validated.
#[derive(Clone)]
pub struct HttpWitnessClient {
    endpoint: String,
    agent: ureq::Agent,
    max_response_bytes: usize,
    trusted: Option<Vec<TrustedKey>>,
}

impl std::fmt::Debug for HttpWitnessClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HttpWitnessClient")
            .field("endpoint", &self.endpoint)
            .field("max_response_bytes", &self.max_response_bytes)
            .finish()
    }
}

impl HttpWitnessClient {
    /// A client for `base_url` with [`DEFAULT_REQUEST_TIMEOUT`] and a
    /// [`MAX_WITNESS_RESPONSE_BYTES`] response limit.
    pub fn new(base_url: &str) -> Result<Self> {
        Self::with_options(
            base_url,
            DEFAULT_REQUEST_TIMEOUT,
            MAX_WITNESS_RESPONSE_BYTES,
        )
    }

    /// A client with its own request timeout and response limit. The base
    /// URL must be an `http` or `https` origin or path with no user
    /// information, query or fragment; it, a zero timeout or a zero limit
    /// is `invalid`.
    pub fn with_options(
        base_url: &str,
        timeout: Duration,
        max_response_bytes: usize,
    ) -> Result<Self> {
        validate_client_options(base_url, timeout, max_response_bytes)?;
        Ok(Self {
            endpoint: request_url(base_url, "/checkpoints")
                .ok_or_else(|| Error::invalid("base URL must be an HTTP(S) origin or path"))?,
            agent: no_redirect_agent(timeout),
            max_response_bytes,
            trusted: None,
        })
    }

    /// Verifies each checkpoint under these keys before sending it, so an
    /// ML-DSA checkpoint can be sent; its public key then goes in the optional
    /// [`CHECKPOINT_KEY_HEADER`].
    pub fn with_trusted_keys(mut self, keys: Vec<TrustedKey>) -> Self {
        self.trusted = Some(keys);
        self
    }

    /// The URL statements are posted to.
    pub fn endpoint(&self) -> &str {
        &self.endpoint
    }
}

impl Submitter for HttpWitnessClient {
    fn submit(&self, checkpoint: &[u8]) -> std::result::Result<Receipt, SubmitError> {
        let outcome = verify_cose(checkpoint, self.trusted.as_deref());
        if !outcome.result.ok {
            let message = format!(
                "signed checkpoint failed verification: {}",
                outcome.result.errors.join("; ")
            );
            return Err(if outcome.uncovered {
                SubmitError::Untrusted(message)
            } else {
                SubmitError::Rejected(message)
            });
        }
        let mut request = self
            .agent
            .post(&self.endpoint)
            .header("Content-Type", CLL_CHECKPOINT_CONTENT_TYPE)
            .header("Accept", "application/json");
        if let Some(key) = outcome.ml_dsa_key {
            request = request.header(CHECKPOINT_KEY_HEADER, URL_SAFE_NO_PAD.encode(key));
        }
        let response = request
            .send(checkpoint)
            .map_err(|error| SubmitError::Transport(error.to_string()))?;
        let status = response.status().as_u16();
        let raw = read_bounded(response, self.max_response_bytes)?;
        if !(200..300).contains(&status) {
            return Err(SubmitError::Http {
                status,
                body: bounded_text(String::from_utf8_lossy(&raw).trim()),
            });
        }
        parse_receipt(&raw)
    }
}

/// The fields of a witness response this client consumes. The response is
/// versioned additively, so unknown fields are allowed.
#[derive(Deserialize)]
struct WireReceipt {
    #[serde(default)]
    receipt_b64: String,
    #[serde(default)]
    entry_hash: String,
    #[serde(default)]
    entry_hash_scheme: String,
    #[serde(default)]
    leaf_index: i64,
    #[serde(default)]
    tree_size: i64,
}

fn parse_receipt(raw: &[u8]) -> std::result::Result<Receipt, SubmitError> {
    let wire: WireReceipt = serde_json::from_slice(raw)
        .map_err(|e| SubmitError::Rejected(format!("decode witness response: {e}")))?;
    if wire.entry_hash_scheme != ENTRY_HASH_SCHEME_CHECKPOINT_DIGEST {
        return Err(SubmitError::Rejected(format!(
            "unsupported entry hash scheme {:?}",
            wire.entry_hash_scheme
        )));
    }
    if wire.entry_hash.len() != 64
        || !wire
            .entry_hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(SubmitError::Rejected("invalid entry hash".into()));
    }
    let portable = |value: i64| u64::try_from(value).is_ok_and(|v| v <= MAX_PORTABLE_INTEGER);
    if wire.tree_size <= 0
        || wire.leaf_index < 0
        || wire.leaf_index >= wire.tree_size
        || !portable(wire.tree_size)
        || !portable(wire.leaf_index)
    {
        return Err(SubmitError::Rejected(
            "invalid transparency position".into(),
        ));
    }
    let bytes = STANDARD
        .decode(&wire.receipt_b64)
        .ok()
        .filter(|bytes| !bytes.is_empty())
        .ok_or_else(|| SubmitError::Rejected("invalid receipt base64".into()))?;
    Ok(Receipt {
        bytes,
        entry_hash: wire.entry_hash,
        entry_hash_scheme: wire.entry_hash_scheme,
        leaf_index: wire.leaf_index,
        tree_size: wire.tree_size,
    })
}

/// A local HTTPS server and test certificates, shared by the unit tests of
/// the three real clients (`HttpWitnessClient`, `scrapi::ScrapiClient`,
/// `witness::WitnessClient`). Each client takes only the test root
/// certificate through its own private test entry; the shipped build trusts
/// the webpki roots alone.
#[cfg(test)]
pub(crate) mod tls_test_support {
    use rcgen::{BasicConstraints, CertificateParams, CertifiedIssuer, IsCa, KeyPair, SanType};
    use std::io::{Read, Write};
    use std::net::{IpAddr, Ipv4Addr, TcpListener};
    use std::sync::{Arc, OnceLock};
    use ureq::tls::{Certificate, RootCerts, TlsConfig};

    /// The certificate the server presents.
    #[derive(Clone, Copy)]
    pub(crate) enum Presents {
        /// Signed by the trusted test root, valid for `127.0.0.1`.
        Good,
        /// Signed by the trusted test root, valid for another host name only.
        WrongHost,
        /// Valid for `127.0.0.1`, signed by a root no client trusts.
        UnknownRoot,
    }

    struct Pki {
        root_der: Vec<u8>,
        good: (Vec<u8>, Vec<u8>),
        wrong_host: (Vec<u8>, Vec<u8>),
        unknown_root: (Vec<u8>, Vec<u8>),
    }

    fn ca(name: &str) -> CertifiedIssuer<'static, KeyPair> {
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, name);
        CertifiedIssuer::self_signed(params, KeyPair::generate().unwrap()).unwrap()
    }

    fn leaf(issuer: &CertifiedIssuer<'static, KeyPair>, san: SanType) -> (Vec<u8>, Vec<u8>) {
        let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
        params.subject_alt_names = vec![san];
        let key = KeyPair::generate().unwrap();
        let cert = params.signed_by(&key, issuer).unwrap();
        (cert.der().to_vec(), key.serialize_der())
    }

    fn pki() -> &'static Pki {
        static PKI: OnceLock<Pki> = OnceLock::new();
        PKI.get_or_init(|| {
            let (trusted, other) = (ca("cll test root"), ca("cll untrusted root"));
            let loopback = || SanType::IpAddress(IpAddr::V4(Ipv4Addr::LOCALHOST));
            Pki {
                root_der: trusted.der().to_vec(),
                good: leaf(&trusted, loopback()),
                wrong_host: leaf(
                    &trusted,
                    SanType::DnsName("other.example".try_into().unwrap()),
                ),
                unknown_root: leaf(&other, loopback()),
            }
        })
    }

    /// A TLS configuration that trusts `root_der` and nothing else (not the
    /// webpki roots).
    pub(crate) fn trusting(root_der: &[u8]) -> TlsConfig {
        let root = Certificate::from_der(root_der).to_owned();
        TlsConfig::builder()
            .root_certs(RootCerts::new_with_certs(&[root]))
            .build()
    }

    /// The test root certificate (DER).
    pub(crate) fn root_der() -> Vec<u8> {
        pki().root_der.clone()
    }

    /// A complete HTTP/1.1 response.
    pub(crate) fn http_response(status: &str, content_type: &str, body: &[u8]) -> Vec<u8> {
        let mut out = format!(
            "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        out.extend_from_slice(body);
        out
    }

    /// Serves `response` to every request on a free loopback port, behind TLS
    /// with the certificate `presents`; returns the `https://127.0.0.1:<port>`
    /// base URL. A client that refuses the certificate ends the handshake and
    /// the server goes on to the next connection.
    pub(crate) fn serve(presents: Presents, response: Vec<u8>) -> String {
        let pki = pki();
        let (cert, key) = match presents {
            Presents::Good => &pki.good,
            Presents::WrongHost => &pki.wrong_host,
            Presents::UnknownRoot => &pki.unknown_root,
        };
        let config = Arc::new(
            rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::aws_lc_rs::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![rustls::pki_types::CertificateDer::from(cert.clone())],
                rustls::pki_types::PrivatePkcs8KeyDer::from(key.clone()).into(),
            )
            .unwrap(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let config = config.clone();
                let response = response.clone();
                std::thread::spawn(move || {
                    let Ok(conn) = rustls::ServerConnection::new(config) else {
                        return;
                    };
                    let mut tls = rustls::StreamOwned::new(conn, stream);
                    // Read the request head and its declared body, then answer.
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    loop {
                        match tls.read(&mut chunk) {
                            Ok(0) | Err(_) => return,
                            Ok(n) => buf.extend_from_slice(&chunk[..n]),
                        }
                        let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
                            continue;
                        };
                        let head = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
                        let length = head
                            .lines()
                            .find_map(|l| l.strip_prefix("content-length:"))
                            .and_then(|v| v.trim().parse::<usize>().ok())
                            .unwrap_or(0);
                        if buf.len() >= end + 4 + length {
                            break;
                        }
                    }
                    let _ = tls.write_all(&response);
                    let _ = tls.flush();
                    tls.conn.send_close_notify();
                    let _ = tls.flush();
                });
            }
        });
        format!("https://127.0.0.1:{port}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::log::memory::MemoryStore;
    use crate::log::{AppendInput, CheckpointStateStore, EntryStore};
    use crate::runner::{CheckpointRunner, RunnerConfig};
    use ed25519_dalek::SigningKey;
    use std::io::Write;
    use std::net::TcpListener;
    use std::sync::atomic::AtomicUsize;

    fn at(text: &str) -> Timestamp {
        Timestamp::parse(text).unwrap()
    }

    /// A store with one checkpoint queued for each of `witnesses`.
    fn queued(witnesses: &[&str]) -> (Arc<MemoryStore>, Vec<u8>) {
        let store = Arc::new(MemoryStore::new());
        store
            .append(&AppendInput {
                value: vec![1; 32],
                appended_at: at("2026-10-01T12:00:00.000Z"),
            })
            .unwrap();
        let config = RunnerConfig {
            cadence_entries: 1,
            witness_ids: witnesses.iter().map(|w| w.to_string()).collect(),
            ..RunnerConfig::new("unit-log")
        };
        let runner =
            CheckpointRunner::new(config, store.clone(), SigningKey::from_bytes(&[7; 32])).unwrap();
        runner.run_once(at("2026-10-01T12:00:00.000Z")).unwrap();
        let checkpoint = store.load_cll().unwrap().checkpoint.unwrap().bytes;
        (store, checkpoint)
    }

    struct Fixed(
        fn() -> std::result::Result<Receipt, SubmitError>,
        AtomicUsize,
    );
    impl Submitter for Fixed {
        fn submit(&self, _: &[u8]) -> std::result::Result<Receipt, SubmitError> {
            self.1.fetch_add(1, Ordering::SeqCst);
            (self.0)()
        }
    }

    struct Accept(bool);
    impl Verifier for Accept {
        fn verify(&self, _: &[u8], _: &Receipt) -> std::result::Result<(), VerifyError> {
            if self.0 {
                Ok(())
            } else {
                Err("receipt rejected".into())
            }
        }
    }

    fn receipt() -> std::result::Result<Receipt, SubmitError> {
        Ok(Receipt {
            bytes: b"receipt".to_vec(),
            entry_hash: "ab".repeat(32),
            entry_hash_scheme: "legacy".into(),
            leaf_index: 0,
            tree_size: 1,
        })
    }

    fn runner(
        store: Arc<MemoryStore>,
        submit: fn() -> std::result::Result<Receipt, SubmitError>,
        accept: bool,
        config: DeliveryConfig,
    ) -> DeliveryRunner<MemoryStore> {
        let clients: HashMap<String, Box<dyn Submitter>> = HashMap::from([(
            "w-a".to_string(),
            Box::new(Fixed(submit, AtomicUsize::new(0))) as _,
        )]);
        let verifiers: HashMap<String, Box<dyn Verifier>> =
            HashMap::from([("w-a".to_string(), Box::new(Accept(accept)) as _)]);
        DeliveryRunner::new(config, store, clients, verifiers).unwrap()
    }

    fn no_jitter() -> DeliveryConfig {
        DeliveryConfig {
            jitter: false,
            ..DeliveryConfig::default()
        }
    }

    #[test]
    fn configuration_is_validated() {
        let store = Arc::new(MemoryStore::new());
        let make = |config: DeliveryConfig, client_ids: &[&str], verifier_ids: &[&str]| {
            let clients: HashMap<String, Box<dyn Submitter>> = client_ids
                .iter()
                .map(|id| {
                    (
                        id.to_string(),
                        Box::new(Fixed(receipt, AtomicUsize::new(0))) as Box<dyn Submitter>,
                    )
                })
                .collect();
            let verifiers: HashMap<String, Box<dyn Verifier>> = verifier_ids
                .iter()
                .map(|id| (id.to_string(), Box::new(Accept(true)) as Box<dyn Verifier>))
                .collect();
            DeliveryRunner::new(config, store.clone(), clients, verifiers)
        };
        let ok = DeliveryConfig::default();
        make(ok.clone(), &["w-a"], &["w-a"]).unwrap();
        for (config, clients, verifiers) in [
            (
                DeliveryConfig {
                    poll_interval: Duration::ZERO,
                    ..ok.clone()
                },
                &["w-a"][..],
                &["w-a"][..],
            ),
            (
                DeliveryConfig {
                    base_backoff: Duration::ZERO,
                    ..ok.clone()
                },
                &["w-a"],
                &["w-a"],
            ),
            (
                DeliveryConfig {
                    max_backoff: Duration::from_millis(999),
                    ..ok.clone()
                },
                &["w-a"],
                &["w-a"],
            ),
            (ok.clone(), &[], &[]),
            (ok.clone(), &["w-a"], &[]),
            (ok.clone(), &["w-a"], &["w-b"]),
            (ok.clone(), &["bad id"], &["bad id"]),
        ] {
            let error = make(config, clients, verifiers)
                .err()
                .expect("must be rejected");
            assert_eq!(error.code(), ErrorCode::Invalid);
        }
        let many: Vec<String> = (0..=MAX_WITNESSES).map(|i| format!("w-{i}")).collect();
        let many: Vec<&str> = many.iter().map(String::as_str).collect();
        assert!(make(ok, &many, &many).is_err());
    }

    #[test]
    fn a_verified_receipt_completes_the_row() {
        let (store, _) = queued(&["w-a"]);
        let runner = runner(store.clone(), receipt, true, no_jitter());
        assert_eq!(
            runner.run_once(at("2026-10-01T12:00:01.000Z"), 32).unwrap(),
            1
        );
        let row = store.get_witness("w-a", 1).unwrap().unwrap();
        assert_eq!(row.attempts, 1);
        assert_eq!(row.next_attempt_at, at("2026-10-01T12:00:01.000Z"));
        assert!(!row.permanent && row.last_error.is_none());
        let stored = row.receipt.unwrap();
        assert_eq!(stored.bytes, b"receipt");
        assert_eq!(stored.entry_hash_scheme.as_deref(), Some("legacy"));
        assert_eq!((stored.leaf_index, stored.tree_size), (Some(0), Some(1)));
        assert_eq!(
            runner.run_once(at("2026-10-01T12:00:02.000Z"), 32).unwrap(),
            0
        );
    }

    /// The runner copies the whole row, so the marks a caller recorded
    /// survive a failed attempt and a delivered one, and `last_error` stays
    /// independent of them.
    #[test]
    fn marks_survive_retries_and_delivery() {
        use crate::log::{WitnessMarks, WitnessTip, WITNESS_MARKS_VERSION};
        let (store, _) = queued(&["w-a"]);
        let stored = store.get_witness("w-a", 1).unwrap().unwrap();
        assert_eq!(
            stored.marks.version, WITNESS_MARKS_VERSION,
            "a new row is stamped"
        );
        let marked = WitnessState {
            marks: WitnessMarks {
                names: vec!["slow".into(), "alpha".into()],
                http_status: 504,
                tip: Some(WitnessTip {
                    size: 1,
                    root: "ab".repeat(32),
                }),
                timed_out_at: Some(at("2026-10-01T12:00:00.000Z")),
                reason: "gateway timeout".into(),
                ..WitnessMarks::default()
            },
            ..stored
        };
        store.commit_witness(0, &marked).unwrap();
        let expected = WitnessMarks {
            version: WITNESS_MARKS_VERSION,
            names: vec!["alpha".into(), "slow".into()],
            ..marked.marks.clone()
        };
        let retry = runner(
            store.clone(),
            || {
                Err(SubmitError::Http {
                    status: 503,
                    body: "busy".into(),
                })
            },
            true,
            no_jitter(),
        );
        assert_eq!(
            retry.run_once(at("2026-10-01T12:00:00.000Z"), 32).unwrap(),
            0
        );
        let row = store.get_witness("w-a", 1).unwrap().unwrap();
        assert_eq!(row.attempts, 1);
        assert_eq!(row.marks, expected);
        assert_eq!(
            row.last_error.as_deref(),
            Some("witness returned HTTP 503: busy")
        );
        let deliver = runner(store.clone(), receipt, true, no_jitter());
        assert_eq!(
            deliver
                .run_once(at("2026-10-02T12:00:00.000Z"), 32)
                .unwrap(),
            1
        );
        let row = store.get_witness("w-a", 1).unwrap().unwrap();
        assert!(row.receipt.is_some());
        assert_eq!(row.marks, expected);
    }

    #[test]
    fn failures_back_off_or_become_permanent() {
        let (store, _) = queued(&["w-a"]);
        let retry = runner(
            store.clone(),
            || {
                Err(SubmitError::Http {
                    status: 503,
                    body: "busy".into(),
                })
            },
            true,
            DeliveryConfig {
                base_backoff: Duration::from_secs(1),
                max_backoff: Duration::from_secs(3),
                ..no_jitter()
            },
        );
        // 1 s, then 2 s, then capped at 3 s.
        for (now, next) in [
            ("2026-10-01T12:00:00.000Z", "2026-10-01T12:00:01.000Z"),
            ("2026-10-01T12:00:01.000Z", "2026-10-01T12:00:03.000Z"),
            ("2026-10-01T12:00:03.000Z", "2026-10-01T12:00:06.000Z"),
            ("2026-10-01T12:00:06.000Z", "2026-10-01T12:00:09.000Z"),
        ] {
            assert_eq!(retry.run_once(at(now), 32).unwrap(), 0);
            let row = store.get_witness("w-a", 1).unwrap().unwrap();
            assert_eq!(row.next_attempt_at, at(next));
            assert!(!row.permanent);
            assert_eq!(
                row.last_error.as_deref(),
                Some("witness returned HTTP 503: busy")
            );
        }

        let (store, _) = queued(&["w-a"]);
        let rejected = runner(store.clone(), receipt, false, no_jitter());
        assert_eq!(
            rejected
                .run_once(at("2026-10-01T12:00:00.000Z"), 32)
                .unwrap(),
            0
        );
        let row = store.get_witness("w-a", 1).unwrap().unwrap();
        assert!(row.permanent && row.receipt.is_none());
        assert_eq!(row.last_error.as_deref(), Some("receipt rejected"));

        let (store, _) = queued(&["w-a"]);
        let permanent = runner(
            store.clone(),
            || {
                Err(SubmitError::Http {
                    status: 400,
                    body: "no".into(),
                })
            },
            true,
            no_jitter(),
        );
        permanent
            .run_once(at("2026-10-01T12:00:00.000Z"), 32)
            .unwrap();
        assert!(store.get_witness("w-a", 1).unwrap().unwrap().permanent);
    }

    #[test]
    fn jitter_stays_below_the_backoff() {
        let (store, _) = queued(&["w-a"]);
        let runner = runner(store, receipt, true, DeliveryConfig::default());
        for attempts in 0..40 {
            let ceiling = Duration::from_secs(1 << attempts.min(12)).min(Duration::from_secs(3600));
            assert!(runner.backoff(attempts) < ceiling);
        }
    }

    /// A witness store holding one row, recording what is committed.
    struct OneRow(Mutex<WitnessState>);

    impl WitnessStateStore for OneRow {
        fn pending_witnesses(&self, _: Timestamp, _: usize) -> Result<Vec<WitnessState>> {
            Ok(vec![self.0.lock().unwrap().clone()])
        }

        fn pending_witnesses_for(
            &self,
            w: &str,
            _: Timestamp,
            _: usize,
        ) -> Result<Vec<WitnessState>> {
            let row = self.0.lock().unwrap().clone();
            Ok(if row.witness_id == w {
                vec![row]
            } else {
                Vec::new()
            })
        }

        fn get_witness(&self, _: &str, _: u64) -> Result<Option<WitnessState>> {
            Ok(Some(self.0.lock().unwrap().clone()))
        }

        fn commit_witness(&self, expected: u32, next: &WitnessState) -> Result<()> {
            let mut row = self.0.lock().unwrap();
            assert_eq!(row.attempts, expected);
            *row = next.clone();
            Ok(())
        }
    }

    #[test]
    fn a_tampered_stored_checkpoint_is_not_submitted() {
        let (store, _) = queued(&["w-a"]);
        let mut row = store.get_witness("w-a", 1).unwrap().unwrap();
        let last = row.checkpoint.len() - 1;
        row.checkpoint[last] ^= 1;
        let tampered = Arc::new(OneRow(Mutex::new(row)));
        let submitted = Arc::new(AtomicUsize::new(0));
        struct Counting(Arc<AtomicUsize>);
        impl Submitter for Counting {
            fn submit(&self, _: &[u8]) -> std::result::Result<Receipt, SubmitError> {
                self.0.fetch_add(1, Ordering::SeqCst);
                receipt()
            }
        }
        let clients: HashMap<String, Box<dyn Submitter>> = HashMap::from([(
            "w-a".to_string(),
            Box::new(Counting(submitted.clone())) as _,
        )]);
        let verifiers: HashMap<String, Box<dyn Verifier>> =
            HashMap::from([("w-a".to_string(), Box::new(Accept(true)) as _)]);
        let runner =
            DeliveryRunner::new(no_jitter(), tampered.clone(), clients, verifiers).unwrap();
        assert_eq!(
            runner.run_once(at("2026-10-01T12:00:00.000Z"), 32).unwrap(),
            0
        );
        assert_eq!(submitted.load(Ordering::SeqCst), 0);
        let row = tampered.0.lock().unwrap().clone();
        assert!(row.permanent && row.receipt.is_none());
        assert_eq!(row.attempts, 1);
        assert_eq!(row.next_attempt_at, at("2026-10-01T12:00:01.000Z"));
        assert_eq!(
            row.last_error.as_deref(),
            Some("stored checkpoint failed verification")
        );
    }

    /// A witness store holding the given rows.
    struct Rows(Mutex<Vec<WitnessState>>);

    impl WitnessStateStore for Rows {
        fn pending_witnesses(&self, _: Timestamp, _: usize) -> Result<Vec<WitnessState>> {
            Ok(self.0.lock().unwrap().clone())
        }

        fn pending_witnesses_for(
            &self,
            _: &str,
            _: Timestamp,
            _: usize,
        ) -> Result<Vec<WitnessState>> {
            let rows = self.0.lock().unwrap().clone();
            Ok(rows
                .into_iter()
                .filter(|row| row.receipt.is_none() && !row.permanent)
                .collect())
        }

        fn get_witness(&self, _: &str, _: u64) -> Result<Option<WitnessState>> {
            Ok(None)
        }

        fn commit_witness(&self, _: u32, next: &WitnessState) -> Result<()> {
            for row in self.0.lock().unwrap().iter_mut() {
                if row.checkpoint_size == next.checkpoint_size {
                    *row = next.clone();
                }
            }
            Ok(())
        }
    }

    // A queue holds one log (#516).
    #[test]
    fn a_checkpoint_of_another_log_is_not_sent_and_stays_retryable() {
        let queued_log = |log_id: &str, entries: u8| {
            let store = Arc::new(MemoryStore::new());
            for i in 1..=entries {
                store
                    .append(&AppendInput {
                        value: vec![i; 32],
                        appended_at: at("2026-10-01T12:00:00.000Z"),
                    })
                    .unwrap();
            }
            let config = RunnerConfig {
                cadence_entries: 1,
                witness_ids: vec!["w-a".to_string()],
                ..RunnerConfig::new(log_id)
            };
            CheckpointRunner::new(config, store.clone(), SigningKey::from_bytes(&[7; 32]))
                .unwrap()
                .run_once(at("2026-10-01T12:00:00.000Z"))
                .unwrap();
            store.load_cll().unwrap().witnesses.remove(0)
        };
        let mut tampered = queued_log("log-b", 1);
        *tampered.checkpoint.last_mut().unwrap() ^= 1;
        let rows = Arc::new(Rows(Mutex::new(vec![
            tampered,
            queued_log("log-a", 2),
            queued_log("log-b", 3),
            queued_log("log-a", 4),
        ])));
        let clients: HashMap<String, Box<dyn Submitter>> = HashMap::from([(
            "w-a".to_string(),
            Box::new(Fixed(receipt, AtomicUsize::new(0))) as _,
        )]);
        let verifiers: HashMap<String, Box<dyn Verifier>> =
            HashMap::from([("w-a".to_string(), Box::new(Accept(true)) as _)]);
        let runner = DeliveryRunner::new(no_jitter(), rows.clone(), clients, verifiers).unwrap();
        assert_eq!(
            runner.run_once(at("2026-10-01T12:00:00.000Z"), 32).unwrap(),
            2
        );
        assert_eq!(
            runner.run_once(at("2026-10-01T14:00:00.000Z"), 32).unwrap(),
            0
        );
        let rows = rows.0.lock().unwrap().clone();
        assert!(rows[0].permanent);
        assert!(rows[1].receipt.is_some() && rows[3].receipt.is_some());
        assert!(rows[2].receipt.is_none() && !rows[2].permanent);
        assert_eq!(rows[2].attempts, 2);
        assert!(rows[2]
            .last_error
            .as_deref()
            .unwrap()
            .contains("another log"));
    }

    #[test]
    fn a_retryable_failure_ends_that_witness_pass_only() {
        // Two checkpoints queued for w-a and w-b; w-a always fails
        // retryably, w-b always succeeds.
        let (store, _) = queued(&["w-a", "w-b"]);
        store
            .append(&AppendInput {
                value: vec![2; 32],
                appended_at: at("2026-10-01T12:00:00.000Z"),
            })
            .unwrap();
        let config = RunnerConfig {
            cadence_entries: 1,
            witness_ids: vec!["w-a".into(), "w-b".into()],
            ..RunnerConfig::new("unit-log")
        };
        CheckpointRunner::new(config, store.clone(), SigningKey::from_bytes(&[7; 32]))
            .unwrap()
            .run_once(at("2026-10-01T12:00:00.000Z"))
            .unwrap();
        let failing = Arc::new(Fixed(
            || Err(SubmitError::Transport("down".into())),
            AtomicUsize::new(0),
        ));
        struct Shared(Arc<Fixed>);
        impl Submitter for Shared {
            fn submit(&self, c: &[u8]) -> std::result::Result<Receipt, SubmitError> {
                self.0.submit(c)
            }
        }
        let clients: HashMap<String, Box<dyn Submitter>> = HashMap::from([
            ("w-a".to_string(), Box::new(Shared(failing.clone())) as _),
            (
                "w-b".to_string(),
                Box::new(Fixed(receipt, AtomicUsize::new(0))) as _,
            ),
        ]);
        let verifiers: HashMap<String, Box<dyn Verifier>> = HashMap::from([
            ("w-a".to_string(), Box::new(Accept(true)) as _),
            ("w-b".to_string(), Box::new(Accept(true)) as _),
        ]);
        let runner = DeliveryRunner::new(no_jitter(), store.clone(), clients, verifiers).unwrap();
        assert_eq!(
            runner.run_once(at("2026-10-01T12:00:00.000Z"), 32).unwrap(),
            2
        );
        assert_eq!(failing.1.load(Ordering::SeqCst), 1);
        assert_eq!(store.get_witness("w-a", 1).unwrap().unwrap().attempts, 1);
        assert_eq!(store.get_witness("w-a", 3).unwrap().unwrap().attempts, 0);
    }

    /// Mirrors Go `TestDeliveryRunnerChainOrder`: "a" has rows for checkpoints
    /// 1 and 3 (the second checkpoint's MMR size); "b" joined after checkpoint 1, so its checkpoint-2 row has a
    /// `prev_size` of 1 with no row to wait on and is sent, while "a"'s second
    /// row is held until its first has a receipt.
    #[test]
    fn chain_order_holds_behind_a_predecessor_but_not_behind_no_row() {
        use std::sync::atomic::AtomicBool;

        struct Counting(Arc<AtomicUsize>, Arc<AtomicBool>);
        impl Submitter for Counting {
            fn submit(&self, _: &[u8]) -> std::result::Result<Receipt, SubmitError> {
                self.0.fetch_add(1, Ordering::SeqCst);
                if self.1.load(Ordering::SeqCst) {
                    Err(SubmitError::Http {
                        status: 429,
                        body: String::new(),
                    })
                } else {
                    receipt()
                }
            }
        }

        let t0 = at("2026-10-01T12:00:00.000Z");
        let store = Arc::new(MemoryStore::new());
        let checkpoint_with = |value: u8, witnesses: &[&str]| {
            store
                .append(&AppendInput {
                    value: vec![value; 32],
                    appended_at: t0,
                })
                .unwrap();
            let config = RunnerConfig {
                cadence_entries: 1,
                witness_ids: witnesses.iter().map(|w| w.to_string()).collect(),
                ..RunnerConfig::new("unit-log")
            };
            CheckpointRunner::new(config, store.clone(), SigningKey::from_bytes(&[7; 32]))
                .unwrap()
                .run_once(t0)
                .unwrap();
        };
        checkpoint_with(1, &["a"]);
        checkpoint_with(2, &["a", "b"]);
        assert!(store.get_witness("b", 1).unwrap().is_none());
        assert!(store.get_witness("b", 3).unwrap().is_some());

        let (a_calls, b_calls) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
        let a_fails = Arc::new(AtomicBool::new(true));
        let clients: HashMap<String, Box<dyn Submitter>> = HashMap::from([
            (
                "a".to_string(),
                Box::new(Counting(a_calls.clone(), a_fails.clone())) as _,
            ),
            (
                "b".to_string(),
                Box::new(Counting(b_calls.clone(), Arc::new(AtomicBool::new(false)))) as _,
            ),
        ]);
        let verifiers: HashMap<String, Box<dyn Verifier>> = HashMap::from([
            ("a".to_string(), Box::new(Accept(true)) as _),
            ("b".to_string(), Box::new(Accept(true)) as _),
        ]);
        let runner = DeliveryRunner::new(no_jitter(), store.clone(), clients, verifiers).unwrap();

        // "a"'s first row fails retryably; "b" has no predecessor row, so its row is sent.
        assert_eq!(runner.run_once(t0, 32).unwrap(), 1);
        assert_eq!(a_calls.load(Ordering::SeqCst), 1);
        assert_eq!(b_calls.load(Ordering::SeqCst), 1);
        assert!(store
            .get_witness("b", 3)
            .unwrap()
            .unwrap()
            .receipt
            .is_some());
        // Inside "a"'s backoff its second row is due but held, not sent.
        assert_eq!(
            runner.run_once(at("2026-10-01T12:00:00.500Z"), 32).unwrap(),
            0
        );
        assert_eq!(a_calls.load(Ordering::SeqCst), 1);
        assert!(store
            .get_witness("a", 3)
            .unwrap()
            .unwrap()
            .receipt
            .is_none());
        // Once the first succeeds, the second follows in the same pass.
        a_fails.store(false, Ordering::SeqCst);
        assert_eq!(
            runner.run_once(at("2026-10-01T12:00:02.000Z"), 32).unwrap(),
            2
        );
        assert_eq!(a_calls.load(Ordering::SeqCst), 3);
        assert_eq!(b_calls.load(Ordering::SeqCst), 1);
        for (witness, size) in [("a", 1), ("a", 3), ("b", 3)] {
            assert!(store
                .get_witness(witness, size)
                .unwrap()
                .unwrap()
                .receipt
                .is_some());
        }
    }

    #[test]
    fn bounded_text_cuts_at_a_character_boundary() {
        assert_eq!(bounded_text("short"), "short");
        let long = format!("{}é", "a".repeat(MAX_REASON_BYTES - 1));
        let bounded = bounded_text(&long);
        assert_eq!(bounded.len(), MAX_REASON_BYTES - 1);
        assert_eq!(
            bounded_text(&"é".repeat(MAX_REASON_BYTES)).len(),
            MAX_REASON_BYTES
        );
    }

    // -- HTTP client ------------------------------------------------------

    /// The request one connection sent: its head and body.
    struct Request {
        head: String,
        body: Vec<u8>,
    }

    /// Serves `response` to one connection on a fresh port and hands back
    /// what the client sent.
    fn serve_once(response: Vec<u8>) -> (String, std::thread::JoinHandle<Option<Request>>) {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().ok()?;
            let mut raw = Vec::new();
            let mut chunk = [0u8; 4096];
            let head_end = loop {
                let n = stream.read(&mut chunk).ok()?;
                if n == 0 {
                    return None;
                }
                raw.extend_from_slice(&chunk[..n]);
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
            };
            let head = String::from_utf8_lossy(&raw[..head_end]).into_owned();
            let length: usize = head
                .lines()
                .find_map(|line| {
                    let lower = line.to_ascii_lowercase();
                    lower
                        .strip_prefix("content-length:")
                        .and_then(|v| v.trim().parse().ok())
                })
                .unwrap_or(0);
            while raw.len() < head_end + length {
                let n = stream.read(&mut chunk).ok()?;
                if n == 0 {
                    break;
                }
                raw.extend_from_slice(&chunk[..n]);
            }
            let _ = stream.write_all(&response);
            Some(Request {
                head,
                body: raw[head_end..].to_vec(),
            })
        });
        (url, handle)
    }

    fn http(status: &str, extra: &str, body: &str) -> Vec<u8> {
        format!(
            "HTTP/1.1 {status}\r\n{extra}Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        )
        .into_bytes()
    }

    fn json_body(scheme: &str, entry_hash: &str, receipt: &str) -> String {
        format!(
            r#"{{"receipt_b64":"{receipt}","entry_hash":"{entry_hash}","entry_hash_scheme":"{scheme}","leaf_index":2,"tree_size":5,"newer_field":true}}"#
        )
    }

    fn submit(response: Vec<u8>) -> (std::result::Result<Receipt, SubmitError>, Option<Request>) {
        let (_, checkpoint) = queued(&[]);
        let (url, server) = serve_once(response);
        let client = HttpWitnessClient::new(&format!("{url}/")).unwrap();
        let result = client.submit(&checkpoint);
        (result, server.join().unwrap())
    }

    #[test]
    fn a_valid_response_is_a_receipt() {
        let hash = "cd".repeat(32);
        let (result, request) = submit(http(
            "200 OK",
            "",
            &json_body("legacy", &hash, "cmVjZWlwdA=="),
        ));
        let receipt = result.unwrap();
        assert_eq!(receipt.bytes, b"receipt");
        assert_eq!(receipt.entry_hash, hash);
        assert_eq!((receipt.leaf_index, receipt.tree_size), (2, 5));
        let request = request.unwrap();
        assert!(
            request.head.starts_with("POST /checkpoints HTTP/1.1\r\n"),
            "{}",
            request.head
        );
        let head = request.head.to_ascii_lowercase();
        assert!(head.contains("content-type: application/cll-checkpoint+cbor\r\n"));
        assert!(head.contains("accept: application/json\r\n"));
        assert_eq!(request.body, queued(&[]).1);
    }

    fn x_gzip(coding: &str, body: &[u8]) -> Vec<u8> {
        let mut out = format!(
            "HTTP/1.1 200 OK\r\nContent-Encoding: {coding}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        )
        .into_bytes();
        out.extend_from_slice(body);
        out
    }

    #[test]
    fn an_x_gzip_response_is_decoded() {
        let hash = "cd".repeat(32);
        let body = gzip(json_body("legacy", &hash, "cmVjZWlwdA==").as_bytes());
        for coding in ["x-gzip", "X-Gzip"] {
            let (result, _) = submit(x_gzip(coding, &body));
            assert_eq!(result.unwrap().bytes, b"receipt", "{coding}");
        }
    }

    #[test]
    fn a_corrupt_x_gzip_response_is_a_transport_error() {
        let (result, _) = submit(x_gzip("x-gzip", b"not gzip"));
        assert!(
            matches!(result, Err(SubmitError::Transport(_))),
            "{result:?}"
        );
    }

    /// The cap counts decoded bytes, not those on the wire.
    #[test]
    fn an_x_gzip_response_over_the_cap_once_decoded_is_refused() {
        let body = gzip(&[b' '; 4096]);
        assert!(body.len() < 1024);
        let (_, checkpoint) = queued(&[]);
        let (url, server) = serve_once(x_gzip("x-gzip", &body));
        let client = HttpWitnessClient::with_options(&url, DEFAULT_REQUEST_TIMEOUT, 1024).unwrap();
        let result = client.submit(&checkpoint);
        server.join().unwrap();
        assert!(
            matches!(&result, Err(SubmitError::Rejected(m)) if m.contains("exceeds 1024 bytes")),
            "{result:?}"
        );
    }

    fn gzip(data: &[u8]) -> Vec<u8> {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), Default::default());
        encoder.write_all(data).unwrap();
        encoder.finish().unwrap()
    }

    #[test]
    fn error_statuses_are_classified() {
        for (status, retryable) in [
            ("503 Service Unavailable", true),
            ("500 Internal Server Error", true),
            ("429 Too Many Requests", true),
            ("408 Request Timeout", true),
            ("400 Bad Request", false),
            ("404 Not Found", false),
        ] {
            let (result, _) = submit(http(status, "", " overloaded \n"));
            let error = result.unwrap_err();
            assert_eq!(error.is_retryable(), retryable, "{status}");
            let code: u16 = status[..3].parse().unwrap();
            assert!(
                matches!(&error, SubmitError::Http { status, body } if *status == code && body == "overloaded"),
                "{error:?}"
            );
        }
    }

    #[test]
    fn invalid_responses_are_permanent() {
        let hash = "cd".repeat(32);
        for (body, message) in [
            ("not json".to_string(), "decode witness response"),
            ("[1]".to_string(), "decode witness response"),
            (
                json_body("rfc9162", &hash, "cmVjZWlwdA=="),
                "unsupported entry hash scheme",
            ),
            (
                json_body("", &hash, "cmVjZWlwdA=="),
                "unsupported entry hash scheme",
            ),
            (
                json_body("legacy", &"CD".repeat(32), "cmVjZWlwdA=="),
                "invalid entry hash",
            ),
            (
                json_body("legacy", "cd", "cmVjZWlwdA=="),
                "invalid entry hash",
            ),
            (json_body("legacy", &hash, ""), "invalid receipt base64"),
            (
                json_body("legacy", &hash, "cmVjZWlwdA"),
                "invalid receipt base64",
            ),
            (
                json_body("legacy", &hash, "cmVjZWlwdA==")
                    .replace(r#""leaf_index":2"#, r#""leaf_index":5"#),
                "invalid transparency position",
            ),
            (
                json_body("legacy", &hash, "cmVjZWlwdA==")
                    .replace(r#""tree_size":5"#, r#""tree_size":9007199254740992"#),
                "invalid transparency position",
            ),
        ] {
            let (result, _) = submit(http("200 OK", "", &body));
            let error = result.unwrap_err();
            assert!(!error.is_retryable(), "{body}");
            assert!(error.to_string().starts_with(message), "{body}: {error}");
        }
    }

    #[test]
    fn an_oversized_response_is_permanent() {
        let (_, checkpoint) = queued(&[]);
        let (url, server) = serve_once(http("503 Service Unavailable", "", &"x".repeat(65)));
        let client = HttpWitnessClient::with_options(&url, Duration::from_secs(5), 64).unwrap();
        let error = client.submit(&checkpoint).unwrap_err();
        server.join().unwrap();
        assert!(!error.is_retryable());
        assert_eq!(error.to_string(), "witness response exceeds 64 bytes");
    }

    #[test]
    fn a_redirect_is_not_followed() {
        let (target, target_server) = serve_once(http("200 OK", "", "{}"));
        let (result, _) = submit(http(
            "307 Temporary Redirect",
            &format!("Location: {target}/checkpoints\r\n"),
            "",
        ));
        let error = result.unwrap_err();
        assert!(
            matches!(error, SubmitError::Http { status: 307, .. }),
            "{error:?}"
        );
        assert!(!error.is_retryable());
        // Nothing ever connected to the redirect target; release it.
        drop(std::net::TcpStream::connect(
            target.trim_start_matches("http://"),
        ));
        let request = target_server.join().unwrap();
        assert!(request.is_none_or(|r| r.head.is_empty()));
    }

    #[test]
    fn transport_failures_are_retryable() {
        // The listener stays bound in this thread until the test ends, so no
        // parallel test's server can be handed this port. The client runs on a
        // worker; its own request timeout bounds the wait. The connection is
        // closed without a response, which the client reports as a transport
        // error.
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let (_, checkpoint) = queued(&[]);
        let client = std::thread::spawn(move || {
            HttpWitnessClient::new(&url)
                .unwrap()
                .submit(&checkpoint)
                .unwrap_err()
        });
        let mut accepted = false;
        while !client.is_finished() {
            match listener.accept() {
                Ok((stream, _)) => {
                    drop(stream);
                    accepted = true;
                    break;
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                }
                Err(e) => panic!("accept failed: {e}"),
            }
        }
        let error = client.join().unwrap();
        assert!(accepted, "the client never reached the server: {error:?}");
        assert!(matches!(error, SubmitError::Transport(_)), "{error:?}");
        assert!(error.is_retryable());
    }

    #[test]
    fn an_unverifiable_checkpoint_is_not_sent() {
        let client = HttpWitnessClient::new("http://127.0.0.1:9").unwrap();
        let error = client.submit(b"not a checkpoint").unwrap_err();
        assert!(matches!(error, SubmitError::Rejected(_)));
    }

    #[test]
    fn base_urls_are_validated() {
        for url in [
            "http://witness.example",
            "https://witness.example:8443/base/",
            "http://127.0.0.1:8080",
        ] {
            HttpWitnessClient::new(url).unwrap();
        }
        assert_eq!(
            HttpWitnessClient::new("https://w.example/base/")
                .unwrap()
                .endpoint(),
            "https://w.example/base/checkpoints"
        );
        for url in [
            "",
            "ftp://witness.example",
            "http://",
            "http:///path",
            "https://user@witness.example",
            "https://witness.example/?q=1",
            "https://witness.example/#frag",
            "witness.example",
        ] {
            assert_eq!(
                HttpWitnessClient::new(url).unwrap_err().code(),
                ErrorCode::Invalid,
                "{url}"
            );
        }
        assert!(HttpWitnessClient::with_options("http://w.example", Duration::ZERO, 1).is_err());
        assert!(
            HttpWitnessClient::with_options("http://w.example", Duration::from_secs(1), 0).is_err()
        );
    }

    /// The real client with only the test root certificate trusted: the
    /// private test entry for the TLS trust tests.
    fn trusting_client(url: &str) -> HttpWitnessClient {
        let mut client = HttpWitnessClient::new(url).unwrap();
        client.agent = client_config(DEFAULT_REQUEST_TIMEOUT)
            .tls_config(tls_test_support::trusting(&tls_test_support::root_der()))
            .build()
            .into();
        client
    }

    #[test]
    fn https_with_a_certificate_from_the_trusted_root_is_accepted() {
        use tls_test_support::{http_response, serve, Presents};
        let (_, checkpoint) = queued(&[]);
        let hash = "cd".repeat(32);
        let url = serve(
            Presents::Good,
            http_response(
                "200 OK",
                "application/json",
                json_body("legacy", &hash, "cmVjZWlwdA==").as_bytes(),
            ),
        );
        let receipt = trusting_client(&url).submit(&checkpoint).unwrap();
        assert_eq!(receipt.entry_hash, hash);
    }

    #[test]
    fn https_with_an_untrusted_or_wrong_host_certificate_is_refused() {
        use tls_test_support::{http_response, serve, Presents};
        let (_, checkpoint) = queued(&[]);
        let hash = "cd".repeat(32);
        for presents in [Presents::UnknownRoot, Presents::WrongHost] {
            let url = serve(
                presents,
                http_response(
                    "200 OK",
                    "application/json",
                    json_body("legacy", &hash, "cmVjZWlwdA==").as_bytes(),
                ),
            );
            let error = trusting_client(&url).submit(&checkpoint).unwrap_err();
            assert!(matches!(error, SubmitError::Transport(_)), "{error:?}");
        }
    }

    #[test]
    fn the_shipped_agent_trusts_no_test_root() {
        use tls_test_support::{http_response, serve, Presents};
        let (_, checkpoint) = queued(&[]);
        let url = serve(
            Presents::Good,
            http_response("200 OK", "application/json", b"{}"),
        );
        let error = HttpWitnessClient::new(&url)
            .unwrap()
            .submit(&checkpoint)
            .unwrap_err();
        assert!(matches!(error, SubmitError::Transport(_)), "{error:?}");
    }

    #[test]
    fn a_unicode_host_is_sent_as_ascii_and_the_shared_config_keeps_its_guards() {
        assert_eq!(
            HttpWitnessClient::new("https://bücher.example/base/")
                .unwrap()
                .endpoint(),
            "https://xn--bcher-kva.example/base/checkpoints"
        );
        assert_eq!(
            request_url("https://w.example/", "/x").as_deref(),
            Some("https://w.example/x")
        );
        // ureq 3 would connect to port 80 for this one.
        assert_eq!(request_url("http://w.example:65536", "/x"), None);
        // ureq 3 would reach a host directly for a proxy scheme.
        assert_eq!(request_url("socks5://w.example", "/x"), None);
        assert!(HttpWitnessClient::new("http://w.example:65536").is_err());
        // As ureq 2 sent it: the joined URL is parsed once, so empty path
        // segments stay and only dot segments resolve.
        assert_eq!(
            request_url("https://w.example/team//.", "/checkpoints").as_deref(),
            Some("https://w.example/team//checkpoints")
        );
        let config = client_config(Duration::from_secs(1)).build();
        assert_eq!(config.max_redirects(), 0);
        assert!(!config.http_status_as_error());
        assert!(config.proxy().is_none());
        assert_eq!(config.max_idle_connections(), 0);
    }
}
