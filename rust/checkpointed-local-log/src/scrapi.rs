//! Registration of signed checkpoints with a SCITT Transparency Service
//! through SCRAPI's `POST /entries` (draft-ietf-scitt-scrapi): a port of Go's
//! `witness.SCRAPIClient` (`go/witness/scrapi.go`).
//!
//! [`ScrapiClient`] is a [`Submitter`], so a
//! [`DeliveryRunner`](crate::witness_delivery::DeliveryRunner) delivers to a
//! SCRAPI service exactly as it delivers to a witness's `/checkpoints` route.
//! It sends the checkpoint's COSE statement with its unprotected header emptied
//! (the protected header, payload and signature as signed), so the
//! service's leaf entry is SHA-256 of those octets: the anchor digest that
//! agent-action-capsule interop profile v1 section 6.2.2 checks. The returned
//! [`Receipt`] has an empty `entry_hash_scheme`; the host tells it apart from
//! a `/checkpoints` receipt by the witness it came from, and its
//! [`Verifier`](crate::witness_delivery::Verifier) checks it under that
//! service's key (agent-action-capsule's `witness::verify_scrapi_receipt`).
//! This client checks the receipt's form but not its signature, which needs
//! the relying party's key for the service.

use crate::checkpoint::{verify_cose, TrustedKey};
use crate::log::{Result, MAX_PORTABLE_INTEGER, MAX_WITNESS_RESPONSE_BYTES};
use crate::witness_delivery::{
    bounded_text, client_config, read_bounded, request_url, validate_client_options, Receipt,
    SubmitError, Submitter, CHECKPOINT_KEY_HEADER, DEFAULT_REQUEST_TIMEOUT,
};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::time::{Duration, Instant};
use url::Url;

/// The media type of a SCRAPI registration request and of the COSE Receipt
/// it returns.
pub const SCRAPI_CONTENT_TYPE: &str = "application/cose";

/// How many `Location` responses one registration follows before it is
/// reported as still pending (Go `DefaultSCRAPIMaxPolls`).
pub const DEFAULT_SCRAPI_MAX_POLLS: u32 = 10;

/// The wait before re-reading a registration the service reported as
/// accepted but not yet complete (Go `DefaultSCRAPIPollInterval`).
pub const DEFAULT_SCRAPI_POLL_INTERVAL: Duration = Duration::from_secs(1);

/// Registers signed checkpoints with a SCITT Transparency Service through
/// SCRAPI's `POST /entries`. Redirects are never followed by the HTTP agent;
/// a `Location` the SCRAPI flow names is read only within the base URL's
/// origin (scheme, host and port). One registration, its name lookups and
/// polls included, takes at most the client's timeout.
#[derive(Clone)]
pub struct ScrapiClient {
    base: Url,
    entries: String,
    max_response_bytes: usize,
    timeout: Duration,
    max_polls: u32,
    poll_interval: Duration,
    trusted: Option<Vec<TrustedKey>>,
    /// A name lookup and trust anchors only the unit tests replace.
    #[cfg(test)]
    test_hooks: tests::Hooks,
}

impl std::fmt::Debug for ScrapiClient {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ScrapiClient")
            .field("entries", &self.entries)
            .field("max_response_bytes", &self.max_response_bytes)
            .field("timeout", &self.timeout)
            .field("max_polls", &self.max_polls)
            .field("poll_interval", &self.poll_interval)
            .finish()
    }
}

impl ScrapiClient {
    /// A client for the service at `base_url` with
    /// [`DEFAULT_REQUEST_TIMEOUT`], a [`MAX_WITNESS_RESPONSE_BYTES`] response
    /// limit and the default polling.
    pub fn new(base_url: &str) -> Result<Self> {
        Self::with_options(
            base_url,
            DEFAULT_REQUEST_TIMEOUT,
            MAX_WITNESS_RESPONSE_BYTES,
        )
    }

    /// A client with its own registration timeout and response limit. The
    /// base URL must be an `http` or `https` origin or path with no user
    /// information, query or fragment (so a configuration prefix such as
    /// `scrapi+https://` is the caller's to remove); it, a zero timeout or a
    /// zero limit is `invalid`.
    pub fn with_options(
        base_url: &str,
        timeout: Duration,
        max_response_bytes: usize,
    ) -> Result<Self> {
        validate_client_options(base_url, timeout, max_response_bytes)?;
        let base = Url::parse(base_url).map_err(|_| {
            crate::log::Error::invalid("base URL must be an HTTP(S) origin or path")
        })?;
        Ok(Self {
            base,
            entries: request_url(base_url, "/entries").ok_or_else(|| {
                crate::log::Error::invalid("base URL must be an HTTP(S) origin or path")
            })?,
            max_response_bytes,
            timeout,
            max_polls: DEFAULT_SCRAPI_MAX_POLLS,
            poll_interval: DEFAULT_SCRAPI_POLL_INTERVAL,
            trusted: None,
            #[cfg(test)]
            test_hooks: Default::default(),
        })
    }

    /// The same client with its own poll budget: at most `max_polls`
    /// `Location` reads, waiting `poll_interval` before each read of a 202
    /// or 302 answer. Polls never extend the registration's timeout.
    pub fn with_polling(mut self, max_polls: u32, poll_interval: Duration) -> Self {
        self.max_polls = max_polls;
        self.poll_interval = poll_interval;
        self
    }

    /// Verifies each checkpoint under these keys before sending it, so an
    /// ML-DSA checkpoint can be sent; its public key then goes in the
    /// `Checkpoint-Key` request header of the `POST /entries` (draft -05,
    /// section "The Checkpoint-Key Header Field"). Go `WithTrustedSigners`.
    pub fn with_trusted_keys(mut self, keys: Vec<TrustedKey>) -> Self {
        self.trusted = Some(keys);
        self
    }

    /// The URL statements are posted to.
    pub fn endpoint(&self) -> &str {
        &self.entries
    }

    /// An agent for one registration. It follows no redirect and returns
    /// every status as a response. The registration's deadline is set on each
    /// request (`send`), and ureq 3's global timeout covers the name lookup,
    /// the connection and the body read of that request.
    fn agent(&self) -> ureq::Agent {
        let config = client_config(self.timeout);
        #[cfg(test)]
        return self.test_hooks.agent(config);
        #[cfg(not(test))]
        config.build().into()
    }

    /// Sends one request (a POST of `body`, or a GET when there is none) with
    /// the time left before `deadline` and reads its status, `Location` and
    /// bounded body.
    fn send(
        &self,
        agent: &ureq::Agent,
        url: &str,
        body: Option<&[u8]>,
        key: Option<&[u8]>,
        deadline: Instant,
    ) -> std::result::Result<(u16, String, Vec<u8>), SubmitError> {
        let left = Some(time_left(deadline)?);
        let result = match body {
            Some(body) => {
                let mut request = agent
                    .post(url)
                    .config()
                    .timeout_global(left)
                    .build()
                    .header("Accept", SCRAPI_CONTENT_TYPE)
                    .header("Content-Type", SCRAPI_CONTENT_TYPE);
                if let Some(key) = key {
                    request = request.header(CHECKPOINT_KEY_HEADER, URL_SAFE_NO_PAD.encode(key));
                }
                request.send(body)
            }
            None => agent
                .get(url)
                .config()
                .timeout_global(left)
                .build()
                .header("Accept", SCRAPI_CONTENT_TYPE)
                .call(),
        };
        let response = result.map_err(|error| SubmitError::Transport(error.to_string()))?;
        let status = response.status().as_u16();
        let location = response
            .headers()
            .get("Location")
            .and_then(|value| value.to_str().ok())
            .unwrap_or("")
            .to_string();
        let raw = read_bounded(response, self.max_response_bytes)?;
        Ok((status, location, raw))
    }

    /// Reads `location` against `from`, the URL of the request that returned
    /// it (RFC 3986 reference resolution), and refuses one that leaves the
    /// base URL's origin or carries user information (Go
    /// `SCRAPIClient.resolve`). The fragment is dropped.
    fn resolve(&self, from: &str, location: &str) -> std::result::Result<String, SubmitError> {
        if location.is_empty() {
            return Err(SubmitError::Rejected(
                "SCRAPI response has no Location".into(),
            ));
        }
        let mut next = Url::parse(from)
            .and_then(|from| from.join(location))
            .map_err(|_| SubmitError::Rejected("SCRAPI Location is invalid".into()))?;
        next.set_fragment(None);
        // ureq 2 sent no `?` for an empty query and ureq 3 keeps it, so a
        // server matching the raw request target would see a different one.
        if next.query() == Some("") {
            next.set_query(None);
        }
        // The scheme is compared too: url gives `blob:https://host/...` the
        // origin of the URL inside it.
        if next.scheme() != self.base.scheme()
            || next.origin() != self.base.origin()
            || !next.username().is_empty()
            || next.password().is_some()
        {
            return Err(SubmitError::Rejected(
                "SCRAPI Location leaves the witness origin".into(),
            ));
        }
        Ok(next.into())
    }
}

impl Submitter for ScrapiClient {
    /// Registers `checkpoint` and returns the service's COSE Receipt. A 200
    /// or 201 answer carries the Receipt. A 202, 302 or 303 answer names a
    /// `Location` to read next; 202 and 302 mean the registration is still
    /// running and are re-read after the poll interval, 303 at once. A 204
    /// to a read of that `Location` also means it is still running
    /// (draft-ietf-scitt-scrapi-11 section 2.4.2), and the same `Location`
    /// is read again after the poll interval.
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
        // The registered entry is the statement with its unprotected header
        // emptied: that header is not signed and may grow after registration,
        // so neither the service's leaf nor the Receipt's entry hash may
        // depend on it. `verify_cose` accepted the header, so this holds.
        let Some(entry_statement) = crate::checkpoint::with_empty_unprotected(checkpoint) else {
            return Err(SubmitError::Rejected(
                "signed checkpoint has no well-formed unprotected header".into(),
            ));
        };
        let deadline = Instant::now() + self.timeout;
        let agent = self.agent();
        let mut current = self.entries.clone();
        let (mut status, mut location, mut raw) = self.send(
            &agent,
            &current,
            Some(&entry_statement),
            outcome.ml_dsa_key.as_deref(),
            deadline,
        )?;
        let mut polls = 0;
        // A 204 means "still running" only on a read of the Location; to the
        // POST it is an unexpected answer.
        while matches!(status, 202 | 302 | 303) || (polls > 0 && status == 204) {
            if polls >= self.max_polls {
                return Err(SubmitError::Pending(format!(
                    "after {polls} polls (HTTP {status})"
                )));
            }
            let next = if status == 204 {
                current.clone()
            } else {
                self.resolve(&current, &location)?
            };
            if status != 303 {
                let left = time_left(deadline)?;
                if left <= self.poll_interval {
                    std::thread::sleep(left);
                    return Err(timed_out());
                }
                std::thread::sleep(self.poll_interval);
            }
            (status, location, raw) = self.send(&agent, &next, None, None, deadline)?;
            current = next;
            polls += 1;
        }
        if status != 200 && status != 201 {
            return Err(SubmitError::Http {
                status,
                body: bounded_text(String::from_utf8_lossy(&raw).trim()),
            });
        }
        let (leaf_index, tree_size) = receipt_position(&raw)?;
        Ok(Receipt {
            bytes: raw,
            entry_hash: hex::encode(Sha256::digest(&entry_statement)),
            entry_hash_scheme: String::new(),
            leaf_index,
            tree_size,
        })
    }
}

fn timed_out() -> SubmitError {
    SubmitError::Transport("SCRAPI registration timed out".into())
}

/// The time left before `deadline`; none left is a retryable timeout.
fn time_left(deadline: Instant) -> std::result::Result<Duration, SubmitError> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
        .ok_or_else(timed_out)
}

/// Checks `raw` with [`decode_receipt`] and returns its first inclusion
/// proof's position (Go `scrapiReceiptPosition`). Every proof fits its tree;
/// which root the service signed needs the relying party's key for it.
fn receipt_position(raw: &[u8]) -> std::result::Result<(i64, i64), SubmitError> {
    if raw.is_empty() {
        return Err(SubmitError::Rejected(
            "SCRAPI response has no receipt".into(),
        ));
    }
    let proofs = decode_receipt(raw)
        .map_err(|e| SubmitError::Rejected(format!("decode SCRAPI receipt: {e}")))?;
    let first = &proofs[0];
    // The store refuses a position beyond the portable integer range; refuse
    // it here so delivery records a failure instead of erroring every pass.
    if first.size > MAX_PORTABLE_INTEGER {
        return Err(SubmitError::Rejected(
            "SCRAPI receipt tree size exceeds the portable integer range".into(),
        ));
    }
    // Both fit i64: index < size <= MAX_PORTABLE_INTEGER < 2^53.
    Ok((first.index as i64, first.size as i64))
}

const HEADER_ALG: i128 = 1;
const HEADER_CRIT: i128 = 2;
const HEADER_CWT_CLAIMS: i128 = 15;
const HEADER_VDS: i128 = 395;
const HEADER_VDP: i128 = 396;
const VDS_RFC9162: i128 = 1;
const VDP_INCLUSION: i128 = -1;
const ALG_EDDSA: i128 = -8;
/// COSE -19, Ed25519 as RFC 9864 fully specifies it; the same signature as
/// EdDSA (-8).
const ALG_ED25519: i128 = -19;
const ALG_ES256: i128 = -7;
const MAX_TREE_SIZE: u64 = 1 << 62;
const MAX_INCLUSION_PROOFS: usize = 16;
const MAX_AUDIT_PATH: usize = 64;
/// The deepest nesting the receipt encoding rule allows.
const MAX_RECEIPT_DEPTH: usize = 16;

/// The protected labels this decoder processes; a receipt marking any other
/// label critical is refused (Go `understoodLabels`).
const UNDERSTOOD_LABELS: [i128; 4] = [HEADER_ALG, HEADER_CRIT, HEADER_VDS, HEADER_CWT_CLAIMS];

/// One RFC 9162 inclusion proof: `[tree_size, leaf_index, [path...]]`.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct InclusionProof {
    pub(crate) size: u64,
    pub(crate) index: u64,
    pub(crate) path: Vec<[u8; 32]>,
}

/// Decodes a SCRAPI receipt under the receipt profile Go's `decodeSCRAPIReceipt`
/// applies: one CBOR item under the receipt encoding rule, a tag-18
/// COSE_Sign1 with a detached (null) payload, protected `vds` 1
/// (RFC9162_SHA256) and `alg` EdDSA, Ed25519 (-19) or ES256, `crit` naming only understood labels
/// present in the protected header, and 1 to 16 inclusion proofs, each
/// fitting its tree, all decoded before any is used. It returns the proofs;
/// the signature is not checked.
pub(crate) fn decode_receipt(raw: &[u8]) -> std::result::Result<Vec<InclusionProof>, String> {
    decode_receipt_parts(raw).map(|parts| parts.proofs)
}

/// A decoded Receipt: what [`decode_receipt`] checks, with the octets the
/// signature covers.
pub(crate) struct ReceiptParts {
    pub(crate) protected_bytes: Vec<u8>,
    pub(crate) protected: ReceiptItem,
    pub(crate) signature: Vec<u8>,
    pub(crate) proofs: Vec<InclusionProof>,
}

/// [`decode_receipt`], keeping the protected header and signature.
pub(crate) fn decode_receipt_parts(raw: &[u8]) -> std::result::Result<ReceiptParts, String> {
    // ES256 as well as EdDSA: SCRAPI -11's Receipt examples use ES256, and
    // the host's verifier (agent-action-capsule `verify_scrapi_receipt`)
    // accepts both. Go's `decodeSCRAPIReceipt` takes the same three algs
    // (-8, -19, -7); its keyed `ReceiptVerifier` takes -8 and -19.
    decode_receipt_parts_alg(raw, |alg| {
        matches!(alg, ALG_EDDSA | ALG_ED25519 | ALG_ES256)
    })
}

/// [`decode_receipt_parts`] with the caller's rule for the protected `alg`:
/// counting takes the algorithms its configured service key signs with.
pub(crate) fn decode_receipt_parts_alg(
    raw: &[u8],
    accepts: impl Fn(i128) -> bool,
) -> std::result::Result<ReceiptParts, String> {
    let item = strict_receipt_item(raw, true)
        .ok_or("receipt is not one CBOR item under the receipt encoding rule")?;
    let ReceiptItem::Tag(18, body) = item else {
        return Err("receipt is not a COSE_Sign1 message".into());
    };
    let ReceiptItem::Array(parts) = *body else {
        return Err("receipt is not a COSE_Sign1 message".into());
    };
    let [protected, unprotected, payload, signature] = parts.as_slice() else {
        return Err("receipt is not a COSE_Sign1 message".into());
    };
    let ReceiptItem::Bytes(protected_bytes) = protected else {
        return Err("receipt is not a COSE_Sign1 message".into());
    };
    // An attached payload binds nothing: the signature must cover the root
    // rebuilt from the proof.
    if *payload != ReceiptItem::Null {
        return Err("receipt payload is attached; a receipt's payload must be detached".into());
    }
    let ReceiptItem::Bytes(signature) = signature else {
        return Err("receipt signature is not a byte string".into());
    };
    let protected = if protected_bytes.is_empty() {
        ReceiptItem::Map(Vec::new())
    } else {
        let header = strict_receipt_item(protected_bytes, false)
            .ok_or("receipt protected header is not under the receipt encoding rule")?;
        if !matches!(header, ReceiptItem::Map(_)) {
            return Err("receipt protected header is not a map".into());
        }
        header
    };
    if protected.get(&ReceiptItem::Int(HEADER_VDS)) != Some(&ReceiptItem::Int(VDS_RFC9162)) {
        return Err("receipt protected header requires RFC9162 VDS".into());
    }
    if !matches!(
        protected.get(&ReceiptItem::Int(HEADER_ALG)),
        Some(ReceiptItem::Int(alg)) if accepts(*alg)
    ) {
        return Err("receipt alg is not accepted".into());
    }
    check_critical(&protected)?;
    if !matches!(unprotected, ReceiptItem::Map(_)) {
        return Err("receipt unprotected header is not a map".into());
    }
    let vdp = match unprotected.get(&ReceiptItem::Int(HEADER_VDP)) {
        Some(vdp @ ReceiptItem::Map(_)) => vdp,
        _ => return Err("receipt missing VDP".into()),
    };
    let blobs = match vdp.get(&ReceiptItem::Int(VDP_INCLUSION)) {
        Some(ReceiptItem::Array(blobs)) if !blobs.is_empty() => blobs,
        _ => return Err("receipt missing inclusion proof".into()),
    };
    if blobs.len() > MAX_INCLUSION_PROOFS {
        return Err(format!(
            "receipt has more than {MAX_INCLUSION_PROOFS} inclusion proofs"
        ));
    }
    // Decode every proof before using any: a valid proof must not hide a
    // malformed later entry in this unauthenticated array.
    let proofs = blobs
        .iter()
        .map(|blob| match blob {
            ReceiptItem::Bytes(blob) => decode_inclusion_proof(blob),
            _ => Err("receipt proof is not bytes".into()),
        })
        .collect::<std::result::Result<Vec<_>, String>>()?;
    Ok(ReceiptParts {
        protected_bytes: protected_bytes.clone(),
        signature: signature.clone(),
        proofs,
        protected,
    })
}

/// RFC 9052 section 3.1: `crit` is a non-empty array of labels that are
/// present in the protected header and understood here.
fn check_critical(protected: &ReceiptItem) -> std::result::Result<(), String> {
    let Some(crit) = protected.get(&ReceiptItem::Int(HEADER_CRIT)) else {
        return Ok(());
    };
    let labels = match crit {
        ReceiptItem::Array(labels) if !labels.is_empty() => labels,
        _ => return Err("receipt crit must be a non-empty array".into()),
    };
    // Which understood labels the header holds, found once: a label list
    // and a header both as long as the response allows must not cost a scan
    // of the header per label.
    let present = UNDERSTOOD_LABELS.map(|l| protected.get(&ReceiptItem::Int(l)).is_some());
    for label in labels {
        let understood = match label {
            ReceiptItem::Int(l) => UNDERSTOOD_LABELS.iter().position(|u| u == l),
            ReceiptItem::Text(_) => None,
            _ => return Err("receipt crit lists a label that is not an integer or text".into()),
        };
        match understood {
            Some(i) if !present[i] => {
                return Err("receipt crit lists a header absent from the protected header".into())
            }
            Some(_) => {}
            None => {
                return Err("receipt crit marks a header this verifier does not understand".into())
            }
        }
    }
    Ok(())
}

/// Decodes `[tree_size, leaf_index, [audit_path...]]` under the receipt
/// encoding rule, with unsigned integers for the sizes and 32-byte strings
/// for the path, refusing a proof that cannot fit its tree.
fn decode_inclusion_proof(blob: &[u8]) -> std::result::Result<InclusionProof, String> {
    let item = strict_receipt_item(blob, false)
        .ok_or("invalid inclusion proof: not under the receipt encoding rule")?;
    let ReceiptItem::Array(parts) = item else {
        return Err("inclusion proof must be [tree_size, leaf_index, [path]]".into());
    };
    let [size, index, nodes] = parts.as_slice() else {
        return Err("inclusion proof must be [tree_size, leaf_index, [path]]".into());
    };
    let (ReceiptItem::Int(size), ReceiptItem::Int(index)) = (size, index) else {
        return Err("inclusion proof tree_size and leaf_index must be unsigned integers".into());
    };
    let (Ok(size), Ok(index)) = (u64::try_from(*size), u64::try_from(*index)) else {
        return Err("inclusion proof tree_size and leaf_index must be unsigned integers".into());
    };
    let nodes = match nodes {
        ReceiptItem::Array(nodes) if nodes.len() <= MAX_AUDIT_PATH => nodes,
        _ => {
            return Err(format!(
                "inclusion proof path must be an array of at most {MAX_AUDIT_PATH} nodes"
            ))
        }
    };
    let path = nodes
        .iter()
        .map(|node| match node {
            ReceiptItem::Bytes(raw) => <[u8; 32]>::try_from(raw.as_slice()).ok(),
            _ => None,
        })
        .collect::<Option<Vec<_>>>()
        .ok_or("inclusion proof path node must be a 32-byte string")?;
    if index >= size || size > MAX_TREE_SIZE || path.len() != expected_path_length(size, index) {
        return Err("invalid inclusion proof position or path length".into());
    }
    Ok(InclusionProof { size, index, path })
}

/// The number of audit path nodes RFC 9162 gives leaf `index` of a tree of
/// `size` leaves.
fn expected_path_length(mut size: u64, mut index: u64) -> usize {
    let mut count = 0;
    while size > 1 {
        let k = 1u64 << (63 - (size - 1).leading_zeros());
        if index < k {
            size = k;
        } else {
            (size, index) = (size - k, index - k);
        }
        count += 1;
    }
    count
}

/// A CBOR item under the receipt encoding rule of agent-action-capsule
/// interop profile v1 section 6.2.2. The reader below is adapted from
/// agent-action-capsule's `rust/agent-action-capsule/src/witness.rs`
/// (`ReceiptItem`, `ReceiptReader`, `strict_receipt_item`), which this crate
/// cannot depend on: that crate depends on this one.
#[derive(Debug, PartialEq, Clone)]
pub(crate) enum ReceiptItem {
    Int(i128),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<ReceiptItem>),
    Map(Vec<(ReceiptItem, ReceiptItem)>),
    Tag(u64, Box<ReceiptItem>),
    Bool(bool),
    Null,
    /// A float, read only where [`checkpoint_item`] allows one; never used.
    Float,
    /// A simple value other than false, true and null, read only inside an
    /// unknown claim of [`checkpoint_claims_item`]; never used.
    Simple,
}

impl ReceiptItem {
    /// The value under `key` when this is a map.
    pub(crate) fn get(&self, key: &ReceiptItem) -> Option<&ReceiptItem> {
        match self {
            ReceiptItem::Map(pairs) => pairs.iter().find(|(k, _)| k == key).map(|(_, v)| v),
            _ => None,
        }
    }
}

struct ReceiptReader<'a> {
    data: &'a [u8],
    offset: usize,
    top_tag: bool,
    floats: bool,
    /// Array elements plus map entries still allowed, all levels together.
    items: u64,
    /// Whether this is a claims map, whose entries named by no claim the
    /// library reads are read opaque.
    claims: bool,
    /// Whether the item being read is inside such an entry: any tag and any
    /// simple value of 0 to 255 but 24 to 31 is accepted and a tag's content
    /// is not interpreted; every other encoding rule still applies.
    opaque: bool,
}

impl ReceiptReader<'_> {
    fn take(&mut self, n: u64) -> Option<&[u8]> {
        let end = self.offset.checked_add(usize::try_from(n).ok()?)?;
        let bytes = self.data.get(self.offset..end)?;
        self.offset = end;
        Some(bytes)
    }

    /// The major type and argument, refusing a longer argument than needed,
    /// an indefinite length and every float.
    fn head(&mut self) -> Option<(u8, u64)> {
        let first = self.take(1)?[0];
        let (major, info) = (first >> 5, first & 31);
        let width = match info {
            0..=23 => return Some((major, u64::from(info))),
            24..=27 if major != 7 => 1usize << (info - 24),
            _ => return None,
        };
        let arg = self
            .take(width as u64)?
            .iter()
            .fold(0u64, |arg, byte| arg << 8 | u64::from(*byte));
        (arg >= [24, 1 << 8, 1 << 16, 1 << 32][usize::from(info - 24)]).then_some((major, arg))
    }

    fn item(&mut self, depth: usize) -> Option<ReceiptItem> {
        if depth > MAX_RECEIPT_DEPTH {
            return None;
        }
        if self.floats && matches!(self.data.get(self.offset), Some(0xf9..=0xfb)) {
            let width = 1u64 << (self.take(1)?[0] - 0xf8);
            return crate::checkpoint::shortest_float(self.take(width)?)
                .then_some(ReceiptItem::Float);
        }
        if self.opaque && self.data.get(self.offset) == Some(&0xf8) {
            // An extended simple value below 32 is not allowed.
            self.take(1)?;
            return (self.take(1)?[0] >= 32).then_some(ReceiptItem::Simple);
        }
        let (major, arg) = self.head()?;
        Some(match major {
            0 => ReceiptItem::Int(i128::from(arg)),
            // The rule admits no integer below -2^63 where it is read.
            1 if self.opaque || arg <= i64::MAX as u64 => ReceiptItem::Int(-1 - i128::from(arg)),
            2 => ReceiptItem::Bytes(self.take(arg)?.to_vec()),
            3 => ReceiptItem::Text(String::from_utf8(self.take(arg)?.to_vec()).ok()?),
            4 => {
                self.items = self.items.checked_sub(arg)?;
                let mut items = Vec::new();
                for _ in 0..arg {
                    items.push(self.item(depth + 1)?);
                }
                ReceiptItem::Array(items)
            }
            5 => {
                self.items = self.items.checked_sub(arg)?;
                let mut pairs = Vec::new();
                // A set, not a scan of `pairs`, so a large map cannot make
                // the repeated-key check quadratic.
                let mut seen: BTreeSet<std::result::Result<i128, String>> = BTreeSet::new();
                for _ in 0..arg {
                    let key = self.item(depth + 1)?;
                    let fresh = match &key {
                        ReceiptItem::Int(i) => seen.insert(Ok(*i)),
                        ReceiptItem::Text(t) => seen.insert(Err(t.clone())),
                        _ => false,
                    };
                    if !fresh {
                        return None;
                    }
                    let was_opaque = self.opaque;
                    if depth == 0 && self.claims {
                        self.opaque = matches!(&key, ReceiptItem::Text(t)
                            if !crate::checkpoint::is_known_claim(t));
                    }
                    let value = self.item(depth + 1)?;
                    self.opaque = was_opaque;
                    pairs.push((key, value));
                }
                ReceiptItem::Map(pairs)
            }
            6 if (self.opaque
                && crate::checkpoint::minimal_bignum(arg, &self.data[self.offset..]))
                || (depth == 0 && self.top_tag && arg == 18) =>
            {
                ReceiptItem::Tag(arg, Box::new(self.item(depth + 1)?))
            }
            7 => match arg {
                20 => ReceiptItem::Bool(false),
                21 => ReceiptItem::Bool(true),
                22 => ReceiptItem::Null,
                _ if self.opaque && arg < 24 => ReceiptItem::Simple,
                _ => return None,
            },
            _ => return None,
        })
    }
}

/// One CBOR item under the receipt encoding rule, with no trailing octet:
/// definite lengths, shortest arguments, no repeated key, integer or text
/// keys, valid UTF-8, no float, no simple value but false, true and null, no
/// tag but an outer 18 when `top_tag`, and at most [`MAX_RECEIPT_DEPTH`]
/// levels. Map order is not checked, so a validly signed header whose keys
/// are not in canonical order is accepted.
fn strict_receipt_item(data: &[u8], top_tag: bool) -> Option<ReceiptItem> {
    read_item(data, top_tag, false, u64::MAX, false)
}

/// [`strict_receipt_item`] for a checkpoint, which may carry claims a
/// verifier must ignore, floats among them, and holds at most 10,000 array
/// elements and map entries in all, in every library.
pub(crate) fn checkpoint_item(data: &[u8], top_tag: bool) -> Option<ReceiptItem> {
    read_item(data, top_tag, true, 10_000, false)
}

/// [`checkpoint_item`] for a claims map: the value of a top-level claim the
/// library does not read may hold any tag and any simple value.
pub(crate) fn checkpoint_claims_item(data: &[u8]) -> Option<ReceiptItem> {
    read_item(data, false, true, 10_000, true)
}

fn read_item(
    data: &[u8],
    top_tag: bool,
    floats: bool,
    items: u64,
    claims: bool,
) -> Option<ReceiptItem> {
    let mut reader = ReceiptReader {
        data,
        offset: 0,
        top_tag,
        floats,
        items,
        claims,
        opaque: false,
    };
    let item = reader.item(0)?;
    (reader.offset == data.len()).then_some(item)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::witness_delivery::tls_test_support::{self, http_response, serve, Presents};
    use std::net::{SocketAddr, TcpListener};
    use std::sync::{Arc, Mutex};
    use ureq::unversioned::resolver::{ArrayVec, DefaultResolver, ResolvedSocketAddrs, Resolver};
    use ureq::unversioned::transport::{DefaultConnector, NextTimeout};

    /// Resolves a `host:port` to socket addresses.
    type Resolve = dyn Fn(&str) -> std::io::Result<Vec<SocketAddr>> + Send + Sync;

    /// What the unit tests replace in a client: its name lookup and the
    /// certificates it trusts. Production code sets neither.
    #[derive(Clone, Default)]
    pub(super) struct Hooks {
        resolve: Option<Arc<Resolve>>,
        /// The longest wait ureq allowed the last lookup.
        lookup_budget: Arc<Mutex<Option<Duration>>>,
        tls: Option<ureq::tls::TlsConfig>,
    }

    impl Hooks {
        pub(super) fn agent(
            &self,
            config: ureq::config::ConfigBuilder<ureq::typestate::AgentScope>,
        ) -> ureq::Agent {
            let config = match &self.tls {
                Some(tls) => config.tls_config(tls.clone()),
                None => config,
            };
            match &self.resolve {
                Some(resolve) => ureq::Agent::with_parts(
                    config.build(),
                    DefaultConnector::new(),
                    TestResolver {
                        resolve: resolve.clone(),
                        budget: self.lookup_budget.clone(),
                    },
                ),
                None => config.build().into(),
            }
        }
    }

    /// Runs `resolve` on its own thread and stops waiting at the timeout ureq
    /// hands the lookup, as ureq's own resolver does; records that timeout.
    struct TestResolver {
        resolve: Arc<Resolve>,
        budget: Arc<Mutex<Option<Duration>>>,
    }

    impl std::fmt::Debug for TestResolver {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("TestResolver")
        }
    }

    impl Resolver for TestResolver {
        fn resolve(
            &self,
            uri: &ureq::http::Uri,
            _config: &ureq::config::Config,
            timeout: NextTimeout,
        ) -> std::result::Result<ResolvedSocketAddrs, ureq::Error> {
            let after: Duration = *timeout.after;
            *self.budget.lock().unwrap() = Some(after);
            let netloc =
                DefaultResolver::host_and_port(uri.scheme().unwrap(), uri.authority().unwrap())
                    .unwrap();
            let (sender, receiver) = std::sync::mpsc::channel();
            let resolve = self.resolve.clone();
            std::thread::spawn(move || {
                let _ = sender.send(resolve(&netloc));
            });
            let addrs = receiver
                .recv_timeout(after)
                .map_err(|_| ureq::Error::Timeout(timeout.reason))??;
            let mut out: ResolvedSocketAddrs = ArrayVec::from_fn(|_| addrs[0]);
            out.truncate(0);
            addrs.into_iter().take(16).for_each(|a| out.push(a));
            Ok(out)
        }
    }

    /// The real client, trusting only the test root certificate: the private
    /// test entry for the TLS trust tests.
    fn trusting_client(url: &str) -> ScrapiClient {
        let mut client = ScrapiClient::new(url).unwrap();
        client.test_hooks.tls = Some(tls_test_support::trusting(&tls_test_support::root_der()));
        client
    }

    /// A shortest-form CBOR head.
    fn head(major: u8, arg: u64) -> Vec<u8> {
        let m = major << 5;
        match arg {
            0..=23 => vec![m | arg as u8],
            24..=0xff => vec![m | 24, arg as u8],
            0x100..=0xffff => {
                let mut v = vec![m | 25];
                v.extend_from_slice(&(arg as u16).to_be_bytes());
                v
            }
            0x1_0000..=0xffff_ffff => {
                let mut v = vec![m | 26];
                v.extend_from_slice(&(arg as u32).to_be_bytes());
                v
            }
            _ => {
                let mut v = vec![m | 27];
                v.extend_from_slice(&arg.to_be_bytes());
                v
            }
        }
    }

    fn int(value: i64) -> Vec<u8> {
        if value >= 0 {
            head(0, value as u64)
        } else {
            head(1, (-1 - value) as u64)
        }
    }

    fn bstr(bytes: &[u8]) -> Vec<u8> {
        let mut v = head(2, bytes.len() as u64);
        v.extend_from_slice(bytes);
        v
    }

    fn array(items: &[Vec<u8>]) -> Vec<u8> {
        let mut v = head(4, items.len() as u64);
        items.iter().for_each(|i| v.extend_from_slice(i));
        v
    }

    fn map(pairs: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
        let mut v = head(5, pairs.len() as u64);
        for (k, val) in pairs {
            v.extend_from_slice(k);
            v.extend_from_slice(val);
        }
        v
    }

    type Edit = Box<dyn FnOnce(&mut Parts)>;
    type Break = Box<dyn Fn(Vec<u8>) -> Vec<u8>>;
    type Layer = Box<dyn Fn(Vec<u8>) -> Parts>;

    /// The three layers of a receipt, each as raw CBOR, so a test can break
    /// the encoding rule in any one of them.
    struct Parts {
        protected: Vec<u8>,
        proofs: Vec<Vec<u8>>,
        unprotected: Option<Vec<u8>>,
        payload: Vec<u8>,
        signature: Vec<u8>,
        trailing: Vec<u8>,
    }

    fn protected_ok() -> Vec<u8> {
        map(&[(int(1), int(-8)), (int(395), int(1))])
    }

    fn proof(size: i64, index: i64, path_len: usize) -> Vec<u8> {
        array(&[
            int(size),
            int(index),
            array(&vec![bstr(&[2; 32]); path_len]),
        ])
    }

    fn parts() -> Parts {
        Parts {
            protected: protected_ok(),
            proofs: vec![proof(3, 2, 1)],
            unprotected: None,
            payload: vec![0xf6],
            signature: bstr(&[9; 64]),
            trailing: Vec::new(),
        }
    }

    fn encode(p: &Parts) -> Vec<u8> {
        let unprotected = p.unprotected.clone().unwrap_or_else(|| {
            let blobs: Vec<Vec<u8>> = p.proofs.iter().map(|b| bstr(b)).collect();
            map(&[(int(396), map(&[(int(-1), array(&blobs))]))])
        });
        let mut out = vec![0xd2];
        out.extend(array(&[
            bstr(&p.protected),
            unprotected,
            p.payload.clone(),
            p.signature.clone(),
        ]));
        out.extend_from_slice(&p.trailing);
        out
    }

    fn decoded(edit: impl FnOnce(&mut Parts)) -> std::result::Result<Vec<InclusionProof>, String> {
        let mut p = parts();
        edit(&mut p);
        decode_receipt(&encode(&p))
    }

    #[test]
    fn a_well_formed_receipt_gives_its_first_proof() {
        let proofs = decoded(|_| {}).unwrap();
        assert_eq!((proofs[0].index, proofs[0].size), (2, 3));
        let proofs = decoded(|p| p.proofs = vec![proof(2, 1, 1), proof(1, 0, 0)]).unwrap();
        assert_eq!(proofs.len(), 2);
        assert_eq!((proofs[0].index, proofs[0].size), (1, 2));
        // ES256, as in SCRAPI -11's Receipt examples.
        decoded(|p| p.protected = map(&[(int(1), int(-7)), (int(395), int(1))])).unwrap();
        // Ed25519 as RFC 9864 fully specifies it (-19), beside EdDSA (-8).
        decoded(|p| p.protected = map(&[(int(1), int(-19)), (int(395), int(1))])).unwrap();
        // An ML-DSA alg is a structure error here: the keyless client takes
        // EdDSA, Ed25519 and ES256 only.
        for alg in [-49, -50] {
            assert!(
                decoded(|p| p.protected = map(&[(int(1), int(alg)), (int(395), int(1))])).is_err()
            );
        }
        // Protected keys out of canonical order are accepted.
        decoded(|p| p.protected = map(&[(int(395), int(1)), (int(1), int(-8))])).unwrap();
        // crit naming an understood label present in the header.
        decoded(|p| {
            p.protected = map(&[
                (int(1), int(-8)),
                (int(2), array(&[int(395)])),
                (int(395), int(1)),
            ])
        })
        .unwrap();
        assert_eq!(
            receipt_position(&encode(&parts())).unwrap(),
            (2, 3),
            "the position comes from the first proof"
        );
    }

    #[test]
    fn the_cose_profile_is_enforced() {
        let not_sign1 = {
            let mut p = encode(&parts());
            p[0] = 0xd1; // tag 17
            p
        };
        assert!(decode_receipt(&not_sign1).is_err());
        let cases: Vec<(&str, Edit)> = vec![
            ("attached payload", Box::new(|p| p.payload = bstr(b"root"))),
            ("signature not bytes", Box::new(|p| p.signature = int(1))),
            (
                "empty protected header",
                Box::new(|p| p.protected = Vec::new()),
            ),
            (
                "protected not a map",
                Box::new(|p| p.protected = array(&[])),
            ),
            (
                "no VDS",
                Box::new(|p| p.protected = map(&[(int(1), int(-8))])),
            ),
            (
                "VDS 2",
                Box::new(|p| p.protected = map(&[(int(1), int(-8)), (int(395), int(2))])),
            ),
            (
                "ES384",
                Box::new(|p| p.protected = map(&[(int(1), int(-35)), (int(395), int(1))])),
            ),
            (
                "no alg",
                Box::new(|p| p.protected = map(&[(int(395), int(1))])),
            ),
            (
                "alg as text",
                Box::new(|p| {
                    p.protected = map(&[(int(1), vec![0x62, b'-', b'7']), (int(395), int(1))])
                }),
            ),
            (
                "crit unknown label",
                Box::new(|p| {
                    p.protected = map(&[
                        (int(1), int(-8)),
                        (int(2), array(&[int(99)])),
                        (int(99), vec![0xf5]),
                        (int(395), int(1)),
                    ])
                }),
            ),
            (
                "crit absent label",
                Box::new(|p| {
                    p.protected = map(&[
                        (int(1), int(-8)),
                        (int(2), array(&[int(15)])),
                        (int(395), int(1)),
                    ])
                }),
            ),
            (
                "crit empty",
                Box::new(|p| {
                    p.protected =
                        map(&[(int(1), int(-8)), (int(2), array(&[])), (int(395), int(1))])
                }),
            ),
            (
                "unprotected not a map",
                Box::new(|p| p.unprotected = Some(array(&[]))),
            ),
            ("no VDP", Box::new(|p| p.unprotected = Some(map(&[])))),
            ("no proof", Box::new(|p| p.proofs = Vec::new())),
            (
                "proof not bytes",
                Box::new(|p| {
                    p.unprotected = Some(map(&[(int(396), map(&[(int(-1), array(&[int(1)]))]))]))
                }),
            ),
            (
                "too many proofs",
                Box::new(|p| p.proofs = vec![proof(1, 0, 0); 17]),
            ),
            (
                "second proof malformed",
                Box::new(|p| p.proofs = vec![proof(1, 0, 0), vec![0xff]]),
            ),
            (
                "wrong path length",
                Box::new(|p| p.proofs = vec![proof(2, 0, 0)]),
            ),
            (
                "index beyond tree",
                Box::new(|p| p.proofs = vec![proof(2, 2, 1)]),
            ),
            (
                "negative size",
                Box::new(|p| p.proofs = vec![proof(-1, 0, 0)]),
            ),
            (
                "path node not 32 bytes",
                Box::new(|p| p.proofs = vec![array(&[int(2), int(0), array(&[bstr(&[2; 31])])])]),
            ),
            (
                "proof not a triple",
                Box::new(|p| p.proofs = vec![array(&[int(1), int(0)])]),
            ),
            (
                "tree beyond 2^62",
                Box::new(|p| p.proofs = vec![proof((1 << 62) + 1, 0, 63)]),
            ),
        ];
        for (name, edit) in cases {
            assert!(decoded(edit).is_err(), "{name} must be refused");
        }
        assert!(decode_receipt(&[]).is_err());
    }

    #[test]
    fn a_tree_beyond_the_portable_range_is_refused() {
        // Leaf 0 of a 2^53 tree has a 53-node path, so only the cap refuses it.
        let raw = encode(&Parts {
            proofs: vec![proof(1 << 53, 0, 53)],
            ..parts()
        });
        decode_receipt(&raw).unwrap();
        let error = receipt_position(&raw).unwrap_err();
        assert!(
            error.to_string().contains("portable integer range"),
            "{error}"
        );
        assert!(!error.is_retryable());
        assert!(matches!(
            receipt_position(&[]),
            Err(SubmitError::Rejected(_))
        ));
    }

    /// Each rule of the receipt encoding rule, broken in each of the three
    /// layers it governs: the message, the protected header and a proof.
    #[test]
    fn the_encoding_rule_is_enforced_at_every_layer() {
        // Each breaks one rule while keeping the item's meaning.
        let non_shortest_int = |v: u8| vec![0x18, v]; // v < 24 in a one-byte argument
        let breaks: Vec<(&str, Break)> = vec![
            (
                "trailing byte",
                Box::new(|mut b| {
                    b.push(0x00);
                    b
                }),
            ),
            (
                "indefinite length",
                Box::new(|b| {
                    // Re-encode the leading definite array or map as indefinite.
                    let major = b[0] >> 5;
                    assert!(major == 4 || major == 5);
                    let mut out = vec![(major << 5) | 31];
                    out.extend_from_slice(&b[1..]);
                    out.push(0xff);
                    out
                }),
            ),
        ];
        let layers: Vec<(&str, Layer)> = vec![
            (
                "protected",
                Box::new(|bytes| Parts {
                    protected: bytes,
                    ..parts()
                }),
            ),
            (
                "proof",
                Box::new(|bytes| Parts {
                    proofs: vec![bytes],
                    ..parts()
                }),
            ),
        ];
        for (layer, build) in &layers {
            let base = match *layer {
                "protected" => protected_ok(),
                _ => proof(3, 2, 1),
            };
            assert!(
                decode_receipt(&encode(&build(base.clone()))).is_ok(),
                "{layer} base"
            );
            for (rule, brk) in &breaks {
                assert!(
                    decode_receipt(&encode(&build(brk(base.clone())))).is_err(),
                    "{rule} in {layer} must be refused"
                );
            }
        }
        // Rules that need a hand-built item, per layer.
        let protected_cases: Vec<(&str, Vec<u8>)> = vec![
            ("non-shortest integer", {
                let mut v = head(5, 2);
                v.extend(int(1));
                v.extend(int(-8));
                v.extend(int(395));
                v.extend(non_shortest_int(1));
                v
            }),
            (
                "repeated key",
                map(&[(int(1), int(-8)), (int(395), int(1)), (int(1), int(-8))]),
            ),
            ("float key", {
                let mut v = map(&[(int(1), int(-8)), (int(395), int(1))]);
                v[0] = 0xa3;
                v.extend([0xf9, 0x3c, 0x00]); // half-float 1.0
                v.extend(int(0));
                v
            }),
            ("bytes key", {
                let mut v = map(&[(int(1), int(-8)), (int(395), int(1))]);
                v[0] = 0xa3;
                v.extend(bstr(b"k"));
                v.extend(int(0));
                v
            }),
            (
                "inner tag",
                map(&[
                    (int(1), int(-8)),
                    (int(395), int(1)),
                    (int(4), {
                        let mut t = vec![0xc0]; // tag 0
                        t.extend(bstr(b"x"));
                        t
                    }),
                ]),
            ),
            (
                "undefined value",
                map(&[(int(1), int(-8)), (int(395), int(1)), (int(4), vec![0xf7])]),
            ),
            (
                "float value",
                map(&[
                    (int(1), int(-8)),
                    (int(395), int(1)),
                    (int(4), vec![0xf9, 0x3c, 0x00]),
                ]),
            ),
            (
                "invalid UTF-8",
                map(&[
                    (int(1), int(-8)),
                    (int(395), int(1)),
                    (int(4), vec![0x61, 0xff]),
                ]),
            ),
            (
                "integer below -2^63",
                map(&[
                    (int(1), int(-8)),
                    (int(395), int(1)),
                    (int(4), {
                        let mut v = vec![0x3b];
                        v.extend_from_slice(&u64::MAX.to_be_bytes());
                        v
                    }),
                ]),
            ),
            (
                "nested too deep",
                map(&[
                    (int(1), int(-8)),
                    (int(395), int(1)),
                    (int(4), {
                        let mut v = vec![0x81; 16];
                        v.push(0x00);
                        v
                    }),
                ]),
            ),
        ];
        // The depth limit is exact: 15 nested arrays under a header value
        // reach depth 16, one more is refused above.
        decoded(|p| {
            p.protected = map(&[
                (int(1), int(-8)),
                (int(395), int(1)),
                (int(4), {
                    let mut v = vec![0x81; 15];
                    v.push(0x00);
                    v
                }),
            ])
        })
        .unwrap();
        for (rule, protected) in protected_cases {
            assert!(
                decoded(|p| p.protected = protected).is_err(),
                "{rule} in protected must be refused"
            );
        }
        let proof_cases: Vec<(&str, Vec<u8>)> = vec![
            ("non-shortest integer", {
                let mut v = head(4, 3);
                v.extend(non_shortest_int(3));
                v.extend(int(2));
                v.extend(array(&[bstr(&[2; 32])]));
                v
            }),
            ("tagged", {
                let mut v = vec![0xd2];
                v.extend(proof(3, 2, 1));
                v
            }),
            ("non-shortest length", {
                let mut v = head(4, 3);
                v.extend(int(3));
                v.extend(int(2));
                v.extend([0x98, 0x01]); // array of one in a one-byte argument
                v.extend(bstr(&[2; 32]));
                v
            }),
        ];
        for (rule, blob) in proof_cases {
            assert!(
                decoded(|p| p.proofs = vec![blob]).is_err(),
                "{rule} in a proof must be refused"
            );
        }
        // The message layer.
        let message_cases: Vec<(&str, Vec<u8>)> = vec![
            ("trailing byte", {
                let mut v = encode(&parts());
                v.push(0x00);
                v
            }),
            ("indefinite array", {
                let p = parts();
                let blobs: Vec<Vec<u8>> = p.proofs.iter().map(|b| bstr(b)).collect();
                let mut v = vec![0xd2, 0x9f];
                v.extend(bstr(&p.protected));
                v.extend(map(&[(int(396), map(&[(int(-1), array(&blobs))]))]));
                v.push(0xf6);
                v.extend(p.signature.clone());
                v.push(0xff);
                v
            }),
            ("non-shortest tag", {
                let mut v = encode(&parts());
                v[0] = 0xd8;
                v.insert(1, 18);
                v
            }),
            ("repeated unprotected key", {
                let blobs = vec![bstr(&proof(3, 2, 1))];
                let vdp = map(&[(int(-1), array(&blobs))]);
                let mut p = parts();
                p.unprotected = Some(map(&[(int(396), vdp.clone()), (int(396), vdp)]));
                encode(&p)
            }),
            ("untagged", encode(&parts())[1..].to_vec()),
        ];
        for (rule, raw) in message_cases {
            assert!(
                decode_receipt(&raw).is_err(),
                "{rule} in the message must be refused"
            );
        }
    }

    #[test]
    fn path_lengths_follow_rfc_9162() {
        assert_eq!(expected_path_length(1, 0), 0);
        assert_eq!(expected_path_length(3, 2), 1);
        assert_eq!(expected_path_length(3, 0), 2);
        assert_eq!(expected_path_length(8, 5), 3);
        assert_eq!(expected_path_length(1 << 53, 0), 53);
    }

    #[test]
    fn locations_stay_within_the_origin() {
        let client = ScrapiClient::new("https://w.example/base").unwrap();
        let from = "https://w.example/base/entries";
        for (from, location, want) in [
            (from, "/operations/1", "https://w.example/operations/1"),
            (from, "operations/1", "https://w.example/base/operations/1"),
            (from, "../x", "https://w.example/x"),
            (from, "//w.example/x", "https://w.example/x"),
            (from, "https://W.EXAMPLE:443/x#frag", "https://w.example/x"),
            (from, "https://w.example/x?y=1", "https://w.example/x?y=1"),
            (from, "/receipt?", "https://w.example/receipt"),
            // A query-only or fragment-only reference keeps the whole path.
            (
                "https://w.example/operations/1",
                "?poll=2",
                "https://w.example/operations/1?poll=2",
            ),
            (
                "https://w.example/operations/1",
                "#f",
                "https://w.example/operations/1",
            ),
        ] {
            assert_eq!(client.resolve(from, location).unwrap(), want, "{location}");
        }
        for location in [
            "https://w.example:8443/x",
            "http://w.example/x",
            "https://other.example/x",
            "https://user@w.example/x",
            "https://:pw@w.example/x",
            "//other.example/x",
            "ftp://w.example/x",
            "mailto:x@w.example",
            "https://w.example:99999/x",
            "http://[bad/x",
            "blob:https://w.example/id",
        ] {
            let error = client.resolve(from, location).unwrap_err();
            assert!(matches!(error, SubmitError::Rejected(_)), "{location}");
            assert!(!error.is_retryable(), "{location}");
        }
        assert!(client
            .resolve(from, "")
            .unwrap_err()
            .to_string()
            .contains("no Location"));

        let local = ScrapiClient::new("http://127.0.0.1:8080").unwrap();
        let from = "http://127.0.0.1:8080/entries";
        assert_eq!(
            local.resolve(from, "/e/1").unwrap(),
            "http://127.0.0.1:8080/e/1"
        );
        assert!(local.resolve(from, "http://127.0.0.1/e/1").is_err());
        assert!(local.resolve(from, "http://localhost:8080/e/1").is_err());
        let v6 = ScrapiClient::new("http://[::1]:8080").unwrap();
        assert!(v6.resolve("http://[::1]:8080/entries", "/e/1").is_ok());
        assert!(v6
            .resolve("http://[::1]:8080/entries", "http://[::1]/e/1")
            .is_err());
    }

    /// A checkpoint statement signed by the runner.
    fn statement() -> Vec<u8> {
        use crate::log::memory::MemoryStore;
        use crate::log::{AppendInput, CheckpointStateStore, EntryStore, Timestamp};
        use crate::runner::{CheckpointRunner, RunnerConfig};
        let at = Timestamp::parse("2026-12-01T12:00:00.000Z").unwrap();
        let store = Arc::new(MemoryStore::new());
        store
            .append(&AppendInput {
                value: vec![1; 32],
                appended_at: at,
            })
            .unwrap();
        let config = RunnerConfig {
            cadence_entries: 1,
            ..RunnerConfig::new("unit-log")
        };
        let signer = ed25519_dalek::SigningKey::from_bytes(&[7; 32]);
        CheckpointRunner::new(config, store.clone(), signer)
            .unwrap()
            .run_once(at)
            .unwrap();
        store.load_cll().unwrap().checkpoint.unwrap().bytes
    }

    /// A name lookup that does not answer ends at the registration's
    /// deadline, as a retryable timeout, and ureq is handed that deadline as
    /// the lookup's timeout.
    #[test]
    fn a_slow_name_lookup_ends_at_the_deadline() {
        let slow: Arc<Resolve> = Arc::new(|_: &str| {
            std::thread::sleep(Duration::from_secs(3));
            Err(std::io::Error::other("never answered"))
        });
        let mut client =
            ScrapiClient::with_options("http://ts.example", Duration::from_millis(100), 1 << 20)
                .unwrap();
        client.test_hooks.resolve = Some(slow);
        let started = Instant::now();
        let error = client.submit(&statement()).unwrap_err();
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "{:?}",
            started.elapsed()
        );
        assert!(matches!(error, SubmitError::Transport(_)), "{error:?}");
        assert!(error.is_retryable());
        let budget = client.test_hooks.lookup_budget.lock().unwrap().unwrap();
        assert!(
            !budget.is_zero() && budget <= Duration::from_millis(100),
            "{budget:?}"
        );
    }

    /// The deadline covers the body too: a service that sends the headers and
    /// part of the body and then stalls ends at the deadline, through the
    /// system resolver.
    #[test]
    fn a_stalled_body_ends_at_the_deadline() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            use std::io::{Read, Write};
            for stream in listener.incoming().flatten() {
                std::thread::spawn(move || {
                    let mut stream = stream;
                    let mut buf = [0u8; 8192];
                    let _ = stream.read(&mut buf);
                    let _ =
                        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\npartial");
                    std::thread::sleep(Duration::from_secs(5));
                });
            }
        });
        let client = ScrapiClient::with_options(&url, Duration::from_millis(300), 1 << 20).unwrap();
        let started = Instant::now();
        let error = client.submit(&statement()).unwrap_err();
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "{:?}",
            started.elapsed()
        );
        assert!(matches!(error, SubmitError::Transport(_)), "{error:?}");
        assert!(error.is_retryable());
    }

    #[test]
    fn https_with_a_certificate_from_the_trusted_root_is_accepted() {
        let url = serve(
            Presents::Good,
            http_response("201 Created", SCRAPI_CONTENT_TYPE, &encode(&parts())),
        );
        let receipt = trusting_client(&url).submit(&statement()).unwrap();
        assert!(!receipt.bytes.is_empty());
    }

    #[test]
    fn https_with_an_untrusted_or_wrong_host_certificate_is_refused() {
        for presents in [Presents::UnknownRoot, Presents::WrongHost] {
            let url = serve(
                presents,
                http_response("201 Created", SCRAPI_CONTENT_TYPE, &encode(&parts())),
            );
            let error = trusting_client(&url).submit(&statement()).unwrap_err();
            assert!(matches!(error, SubmitError::Transport(_)), "{error:?}");
        }
    }

    #[test]
    fn the_shipped_agent_trusts_no_test_root() {
        let url = serve(
            Presents::Good,
            http_response("201 Created", SCRAPI_CONTENT_TYPE, &encode(&parts())),
        );
        let error = ScrapiClient::new(&url)
            .unwrap()
            .submit(&statement())
            .unwrap_err();
        assert!(matches!(error, SubmitError::Transport(_)), "{error:?}");
    }

    /// `crit` costs one scan of the header however many labels it lists: a
    /// header and a label list each tens of thousands long decode at once.
    #[test]
    fn a_long_crit_list_is_checked_in_linear_time() {
        let n = 40_000i64;
        let mut pairs: Vec<(Vec<u8>, Vec<u8>)> =
            (1000..1000 + n).map(|l| (int(l), int(0))).collect();
        pairs.push((int(2), array(&vec![int(1); n as usize])));
        pairs.push((int(395), int(1)));
        pairs.push((int(1), int(-8)));
        let started = Instant::now();
        decoded(|p| p.protected = map(&pairs)).unwrap();
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "{:?}",
            started.elapsed()
        );
    }

    #[test]
    fn a_unicode_host_is_sent_as_ascii() {
        assert_eq!(
            ScrapiClient::new("https://bücher.example")
                .unwrap()
                .endpoint(),
            "https://xn--bcher-kva.example/entries"
        );
    }

    #[test]
    fn base_urls_are_validated() {
        for url in [
            "http://ts.example",
            "https://ts.example:8443/base/",
            "http://[::1]:8080",
        ] {
            let client = ScrapiClient::new(url).unwrap();
            assert!(client.endpoint().ends_with("/entries"));
        }
        assert_eq!(
            ScrapiClient::new("https://ts.example/").unwrap().endpoint(),
            "https://ts.example/entries"
        );
        for url in [
            "scrapi+https://ts.example",
            "ftp://ts.example",
            "https://user@ts.example",
            "https://ts.example/?q",
            "https://ts.example#f",
            "https://ts.example:65536",
            "https://",
        ] {
            assert!(ScrapiClient::new(url).is_err(), "{url}");
        }
        assert!(ScrapiClient::with_options("https://ts.example", Duration::ZERO, 1).is_err());
        assert!(
            ScrapiClient::with_options("https://ts.example", Duration::from_secs(1), 0).is_err()
        );
    }
}
