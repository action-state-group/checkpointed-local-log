//! `ScrapiClient` against a local SCITT Transparency Service that speaks
//! SCRAPI (`POST /entries`), ported from Go's `go/witness/scrapi_test.go`.
//! The service signs real RFC 9162 receipts with Ed25519, and the receipts
//! are checked here with an independent decoder (coset) and the service key,
//! the offline check a host's verifier makes.

use cll::log::memory::MemoryStore;
use cll::log::{AppendInput, CheckpointStateStore, EntryStore, Timestamp, WitnessStateStore};
use cll::runner::{CheckpointRunner, RunnerConfig};
use cll::scrapi::{ScrapiClient, SCRAPI_CONTENT_TYPE};
use cll::witness_delivery::{
    DeliveryConfig, DeliveryRunner, Receipt, SubmitError, Submitter, Verifier, VerifyError,
};
use coset::cbor::value::Value as CborValue;
use coset::{CoseSign1, Label, TaggedCborSerializable};
use ed25519_dalek::{Signer, SigningKey, Verifier as _, VerifyingKey};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

// --- a minimal HTTP/1.1 server -------------------------------------------

struct Request {
    method: String,
    path: String,
    headers: HashMap<String, String>,
    body: Vec<u8>,
}

#[derive(Default)]
struct Response {
    status: u16,
    headers: Vec<(&'static str, String)>,
    body: Vec<u8>,
    delay: Duration,
}

type Handler = dyn Fn(&Request) -> Response + Send + Sync;

/// Answers each connection's one request with `handler` and closes it.
struct Server {
    url: String,
    port: u16,
    stop: Arc<AtomicBool>,
    requests: Arc<AtomicUsize>,
}

impl Server {
    fn start(handler: Arc<Handler>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let stop = Arc::new(AtomicBool::new(false));
        let requests = Arc::new(AtomicUsize::new(0));
        let (flag, count) = (stop.clone(), requests.clone());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                if flag.load(Ordering::SeqCst) {
                    break;
                }
                let Ok(stream) = stream else { continue };
                let (handler, count) = (handler.clone(), count.clone());
                std::thread::spawn(move || serve(stream, &*handler, &count));
            }
        });
        Self {
            url: format!("http://127.0.0.1:{port}"),
            port,
            stop,
            requests,
        }
    }

    fn requests(&self) -> usize {
        self.requests.load(Ordering::SeqCst)
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = TcpStream::connect(("127.0.0.1", self.port));
    }
}

fn serve(mut stream: TcpStream, handler: &Handler, count: &AtomicUsize) {
    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        let Ok(n) = stream.read(&mut chunk) else {
            return;
        };
        if n == 0 {
            return;
        }
        raw.extend_from_slice(&chunk[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let head = String::from_utf8_lossy(&raw[..head_end]).into_owned();
    let mut lines = head.lines();
    let mut first = lines.next().unwrap_or("").split(' ');
    let (method, path) = (
        first.next().unwrap_or("").to_string(),
        first.next().unwrap_or("").to_string(),
    );
    let headers: HashMap<String, String> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(k, v)| (k.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    let length: usize = headers
        .get("content-length")
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);
    while raw.len() < head_end + length {
        let Ok(n) = stream.read(&mut chunk) else {
            return;
        };
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&chunk[..n]);
    }
    count.fetch_add(1, Ordering::SeqCst);
    let request = Request {
        method,
        path,
        headers,
        body: raw[head_end..].to_vec(),
    };
    let response = handler(&request);
    std::thread::sleep(response.delay);
    let mut out = format!(
        "HTTP/1.1 {} X\r\nContent-Length: {}\r\nConnection: close\r\n",
        response.status,
        response.body.len()
    );
    for (name, value) in &response.headers {
        out.push_str(&format!("{name}: {value}\r\n"));
    }
    out.push_str("\r\n");
    let _ = stream.write_all(out.as_bytes());
    let _ = stream.write_all(&response.body);
}

// --- RFC 9162 and the receipt --------------------------------------------

fn sha(parts: &[&[u8]]) -> [u8; 32] {
    let mut h = Sha256::new();
    parts.iter().for_each(|p| h.update(p));
    h.finalize().into()
}

/// RFC 9162 MTH over `entries`.
fn tree_hash(entries: &[[u8; 32]]) -> [u8; 32] {
    if entries.len() == 1 {
        return sha(&[&[0], &entries[0]]);
    }
    // The largest power of two below the entry count.
    let k = 1usize << (usize::BITS - 1 - (entries.len() - 1).leading_zeros());
    sha(&[&[1], &tree_hash(&entries[..k]), &tree_hash(&entries[k..])])
}

/// RFC 9162 section 2.1.3.2: the root an inclusion proof folds to.
fn root_from_proof(entry: &[u8], index: u64, size: u64, path: &[Vec<u8>]) -> Option<[u8; 32]> {
    if index >= size {
        return None;
    }
    let (mut f, mut s) = (index, size - 1);
    let mut r = sha(&[&[0], entry]);
    for p in path {
        if s == 0 {
            return None;
        }
        if f & 1 == 1 || f == s {
            r = sha(&[&[1], p, &r]);
            while f & 1 == 0 && f != 0 {
                f >>= 1;
                s >>= 1;
            }
        } else {
            r = sha(&[&[1], &r, p]);
        }
        f >>= 1;
        s >>= 1;
    }
    (s == 0).then_some(r)
}

fn cbor(value: CborValue) -> Vec<u8> {
    let mut out = Vec::new();
    coset::cbor::ser::into_writer(&value, &mut out).unwrap();
    out
}

/// Protected header {1: -8 (EdDSA), 395: 1 (RFC9162_SHA256)}.
const PROTECTED: [u8; 7] = [0xa2, 0x01, 0x27, 0x19, 0x01, 0x8b, 0x01];

/// The COSE Sig_structure for a detached payload with no external AAD.
fn sig_structure(protected: &[u8], payload: &[u8]) -> Vec<u8> {
    cbor(CborValue::Array(vec![
        CborValue::Text("Signature1".into()),
        CborValue::Bytes(protected.to_vec()),
        CborValue::Bytes(Vec::new()),
        CborValue::Bytes(payload.to_vec()),
    ]))
}

/// A receipt signed by `key` for `entry` at index 2 of a three-entry tree.
fn sign_receipt(key: &SigningKey, entry: [u8; 32]) -> Vec<u8> {
    let entries = [[0xa0; 32], [0xa1; 32], entry];
    let path = vec![CborValue::Bytes(tree_hash(&entries[..2]).to_vec())];
    let proof = cbor(CborValue::Array(vec![
        CborValue::Integer(3.into()),
        CborValue::Integer(2.into()),
        CborValue::Array(path),
    ]));
    let root = tree_hash(&entries);
    let signature = key.sign(&sig_structure(&PROTECTED, &root)).to_bytes();
    let unprotected = CborValue::Map(vec![(
        CborValue::Integer(396.into()),
        CborValue::Map(vec![(
            CborValue::Integer((-1).into()),
            CborValue::Array(vec![CborValue::Bytes(proof)]),
        )]),
    )]);
    cbor(CborValue::Tag(
        18,
        Box::new(CborValue::Array(vec![
            CborValue::Bytes(PROTECTED.to_vec()),
            unprotected,
            CborValue::Null,
            CborValue::Bytes(signature.to_vec()),
        ])),
    ))
}

/// The offline check a relying party makes: the receipt's signature, under
/// the service key, over the root its first proof folds to from `anchor`.
fn receipt_verifies(key: &VerifyingKey, anchor: &[u8], receipt: &[u8]) -> bool {
    let Ok(sign1) = CoseSign1::from_tagged_slice(receipt) else {
        return false;
    };
    let vdp = sign1
        .unprotected
        .rest
        .iter()
        .find(|(label, _)| *label == Label::Int(396))
        .and_then(|(_, v)| v.as_map());
    let blob = vdp
        .and_then(|m| {
            m.iter()
                .find(|(k, _)| *k == CborValue::Integer((-1).into()))
                .map(|(_, v)| v)
        })
        .and_then(|v| v.as_array())
        .and_then(|a| a.first())
        .and_then(|v| v.as_bytes());
    let Some(blob) = blob else { return false };
    let Ok(CborValue::Array(proof)) = coset::cbor::de::from_reader::<CborValue, _>(blob.as_slice())
    else {
        return false;
    };
    let [CborValue::Integer(size), CborValue::Integer(index), CborValue::Array(path)] =
        proof.as_slice()
    else {
        return false;
    };
    let (Ok(size), Ok(index)) = (u64::try_from(*size), u64::try_from(*index)) else {
        return false;
    };
    let path: Option<Vec<Vec<u8>>> = path.iter().map(|n| n.as_bytes().cloned()).collect();
    let Some(root) = path.and_then(|p| root_from_proof(anchor, index, size, &p)) else {
        return false;
    };
    sign1
        .verify_detached_signature(&root, b"", |sig, data| {
            let sig = ed25519_dalek::Signature::from_slice(sig).map_err(|_| ())?;
            key.verify(data, &sig).map_err(|_| ())
        })
        .is_ok()
}

// --- the test service -----------------------------------------------------

/// A SCRAPI service that appends SHA-256 of each registered statement to a
/// tree after two earlier entries and answers per mode: "created" returns
/// the Receipt with 201, "accepted" returns 202 then the Receipt from the
/// Location, "found" does the same with 302 while the registration runs,
/// "see-other" returns 303, "pending" never completes; "draft-11" returns
/// 202 and its Location answers 204 twice, then the Receipt, "running"
/// answers 204 forever, and "no-content" answers the POST with 204.
struct Service {
    key: SigningKey,
    server: Server,
    received: Arc<Mutex<Vec<Vec<u8>>>>,
}

fn service(mode: &'static str) -> Service {
    service_with(mode, Duration::ZERO, None)
}

fn service_with(mode: &'static str, delay: Duration, elsewhere: Option<String>) -> Service {
    let key = SigningKey::from_bytes(&[42; 32]);
    let received = Arc::new(Mutex::new(Vec::new()));
    let receipt = Arc::new(Mutex::new(Vec::new()));
    let polls = Arc::new(AtomicUsize::new(0));
    let (k, got) = (key.clone(), received.clone());
    let handler = move |r: &Request| -> Response {
        let cose = || ("Content-Type", SCRAPI_CONTENT_TYPE.to_string());
        let mut response = Response {
            delay,
            ..Response::default()
        };
        match (r.method.as_str(), r.path.as_str()) {
            ("POST", "/entries") => {
                assert_eq!(r.headers["content-type"], SCRAPI_CONTENT_TYPE);
                assert_eq!(r.headers["accept"], SCRAPI_CONTENT_TYPE);
                got.lock().unwrap().push(r.body.clone());
                *receipt.lock().unwrap() = sign_receipt(&k, sha(&[&r.body]));
                match mode {
                    "created" => {
                        response.status = 201;
                        response.headers.push(cose());
                        response.body = receipt.lock().unwrap().clone();
                    }
                    "x-gzip" => {
                        response.status = 201;
                        response.headers.push(cose());
                        response.headers.push(("Content-Encoding", "x-gzip".into()));
                        let mut encoder =
                            flate2::write::GzEncoder::new(Vec::new(), Default::default());
                        encoder.write_all(&receipt.lock().unwrap()).unwrap();
                        response.body = encoder.finish().unwrap();
                    }
                    "accepted" | "found" | "pending" => {
                        response.status = 202;
                        response.headers.push(("Location", "/operations/1".into()));
                    }
                    // draft-ietf-scitt-scrapi-11 section 2.4: the Location
                    // answers 204 while registration runs.
                    "draft-11" | "draft-11-gzip" | "draft-11-x-gzip" | "running" => {
                        response.status = 202;
                        response.headers.push(("Location", "/entries/1".into()));
                    }
                    "no-content" => response.status = 204,
                    "see-other" => {
                        response.status = 303;
                        response.headers.push(("Location", "/entries/1".into()));
                    }
                    "elsewhere" => {
                        response.status = 303;
                        response
                            .headers
                            .push(("Location", elsewhere.clone().unwrap()));
                    }
                    "no-location" => response.status = 202,
                    "malformed" => {
                        response.status = 201;
                        response.body = b"not a receipt".to_vec();
                    }
                    "empty" => response.status = 200,
                    "unavailable" => response.status = 503,
                    "refused" => {
                        response.status = 400;
                        response.body = b"bad statement".to_vec();
                    }
                    "redirect" => {
                        response.status = 307;
                        response.headers.push(("Location", "/redirected".into()));
                    }
                    _ => unreachable!(),
                }
            }
            ("GET", "/operations/1") => {
                if mode == "pending" || polls.fetch_add(1, Ordering::SeqCst) < 1 {
                    response.status = if mode == "found" { 302 } else { 202 };
                    response.headers.push(("Location", "/operations/1".into()));
                } else {
                    response.status = 303;
                    response.headers.push(("Location", "/entries/1".into()));
                }
            }
            ("GET", "/entries/1")
                if mode == "running"
                    || (mode.starts_with("draft-11")
                        && polls.fetch_add(1, Ordering::SeqCst) < 2) =>
            {
                response.status = 204;
                response.headers.push(("Retry-After", "1".into()));
                if let Some(coding) = mode.strip_prefix("draft-11-") {
                    response.headers.push(("Content-Encoding", coding.into()));
                }
            }
            ("GET", "/entries/1") => {
                assert_eq!(r.headers["accept"], SCRAPI_CONTENT_TYPE);
                response.status = 200;
                response.headers.push(cose());
                response.body = receipt.lock().unwrap().clone();
            }
            _ => response.status = 404,
        }
        response
    };
    Service {
        key,
        server: Server::start(Arc::new(handler)),
        received,
    }
}

impl Service {
    fn client(&self) -> ScrapiClient {
        ScrapiClient::new(&self.server.url)
            .unwrap()
            .with_polling(10, Duration::from_millis(1))
    }

    fn received(&self) -> Vec<Vec<u8>> {
        self.received.lock().unwrap().clone()
    }
}

// --- checkpoints ----------------------------------------------------------

fn at(text: &str) -> Timestamp {
    Timestamp::parse(text).unwrap()
}

/// A store with one checkpoint over `entries` entries queued for each of
/// `witnesses`, and its signed statement.
fn queued(witnesses: &[&str], entries: u8) -> (Arc<MemoryStore>, Vec<u8>) {
    let store = Arc::new(MemoryStore::new());
    for i in 0..entries {
        store
            .append(&AppendInput {
                value: vec![i; 32],
                appended_at: at("2026-12-01T12:00:00.000Z"),
            })
            .unwrap();
    }
    let config = RunnerConfig {
        cadence_entries: 1,
        witness_ids: witnesses.iter().map(|w| w.to_string()).collect(),
        ..RunnerConfig::new("scrapi-log")
    };
    let runner =
        CheckpointRunner::new(config, store.clone(), SigningKey::from_bytes(&[7; 32])).unwrap();
    runner.run_once(at("2026-12-01T12:00:00.000Z")).unwrap();
    let checkpoint = store.load_cll().unwrap().checkpoint.unwrap().bytes;
    (store, checkpoint)
}

fn statement() -> Vec<u8> {
    queued(&[], 1).1
}

// --- tests ----------------------------------------------------------------

/// `statement` with its unprotected header replaced by `{99: 0}`: a header
/// the signature does not cover, as a witness might add after registration.
fn with_unprotected_header(statement: &[u8]) -> Vec<u8> {
    let CborValue::Tag(18, body) = coset::cbor::de::from_reader(statement).unwrap() else {
        panic!("not a COSE_Sign1");
    };
    let mut parts = body.into_array().unwrap();
    parts[1] = CborValue::Map(vec![(CborValue::from(99), CborValue::from(0))]);
    cbor(CborValue::Tag(18, Box::new(CborValue::Array(parts))))
}

/// A statement whose unprotected header is not empty is registered with it
/// emptied, and the Receipt's entry hash is that statement's, so the same
/// Receipt covers the checkpoint before and after a header is added
/// (checkpointed-local-log#348). The service here hashes the request body.
#[test]
fn a_nonempty_unprotected_header_is_not_part_of_the_entry() {
    let plain = statement();
    let headed = with_unprotected_header(&plain);
    assert_ne!(plain, headed);
    let service = service("created");
    let receipt = service.client().submit(&headed).unwrap();

    assert_eq!(service.received(), vec![plain.clone()]);
    let anchor = sha(&[&plain]);
    assert_eq!(receipt.entry_hash, hex::encode(anchor));
    assert!(receipt_verifies(
        &service.key.verifying_key(),
        &anchor,
        &receipt.bytes
    ));
    assert!(!receipt_verifies(
        &service.key.verifying_key(),
        &sha(&[&headed]),
        &receipt.bytes
    ));
}

/// The Receipt covers SHA-256 of the statement octets, the anchor digest,
/// and verifies offline under the service key, and only for that statement.
#[test]
fn the_receipt_covers_the_anchor_digest() {
    let service = service("created");
    let statement = statement();
    let receipt = service.client().submit(&statement).unwrap();

    assert_eq!(service.received(), vec![statement.clone()]);
    let anchor = sha(&[&statement]);
    assert_eq!(receipt.entry_hash, hex::encode(anchor));
    assert_eq!(receipt.entry_hash_scheme, "");
    assert_eq!((receipt.leaf_index, receipt.tree_size), (2, 3));

    let key = service.key.verifying_key();
    assert!(receipt_verifies(&key, &anchor, &receipt.bytes));
    // Not under another key, for another statement, with a tampered
    // signature, or for a digest of the payload instead of the statement.
    let other_key = SigningKey::from_bytes(&[43; 32]).verifying_key();
    assert!(!receipt_verifies(&other_key, &anchor, &receipt.bytes));
    let other = queued(&[], 2).1;
    assert_ne!(other, statement);
    assert!(!receipt_verifies(&key, &sha(&[&other]), &receipt.bytes));
    let mut tampered = receipt.bytes.clone();
    *tampered.last_mut().unwrap() ^= 1;
    assert!(!receipt_verifies(&key, &anchor, &tampered));
    let payload = CoseSign1::from_tagged_slice(&statement)
        .unwrap()
        .payload
        .unwrap();
    assert!(!receipt_verifies(&key, &sha(&[&payload]), &receipt.bytes));
}

#[test]
fn an_x_gzip_receipt_is_decoded() {
    let service = service("x-gzip");
    let statement = statement();
    let receipt = service.client().submit(&statement).unwrap();
    assert!(receipt_verifies(
        &service.key.verifying_key(),
        &sha(&[&statement]),
        &receipt.bytes
    ));
}

/// A bodyless 204 naming a coding still means "running".
#[test]
fn a_204_naming_a_gzip_coding_is_polled_again() {
    for mode in ["draft-11-gzip", "draft-11-x-gzip"] {
        let service = service(mode);
        service.client().submit(&statement()).expect(mode);
    }
}

#[test]
fn polled_registrations_complete() {
    for mode in ["accepted", "found", "see-other", "draft-11"] {
        let service = service(mode);
        let statement = statement();
        let receipt = service.client().submit(&statement).unwrap();
        assert!(
            receipt_verifies(
                &service.key.verifying_key(),
                &sha(&[&statement]),
                &receipt.bytes
            ),
            "{mode}"
        );
    }
    // A 303 is read at once, without the poll interval.
    let service = service("see-other");
    let client = ScrapiClient::new(&service.server.url)
        .unwrap()
        .with_polling(10, Duration::from_secs(5));
    let started = Instant::now();
    client.submit(&statement()).unwrap();
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[test]
fn an_unsigned_or_altered_statement_is_refused_before_sending() {
    let service = service("created");
    let mut tampered = statement();
    *tampered.last_mut().unwrap() ^= 1;
    for bad in [tampered, b"checkpoint".to_vec()] {
        let error = service.client().submit(&bad).unwrap_err();
        assert!(matches!(error, SubmitError::Rejected(_)), "{error:?}");
    }
    assert_eq!(service.server.requests(), 0);
}

#[test]
fn failures_are_classified() {
    let statement = statement();

    let error = service("pending").client().submit(&statement).unwrap_err();
    assert!(matches!(error, SubmitError::Pending(_)), "{error:?}");
    assert!(error.is_retryable());

    let running = service("running");
    let error = running.client().submit(&statement).unwrap_err();
    assert!(matches!(error, SubmitError::Pending(_)), "{error:?}");
    assert!(error.is_retryable());
    // The POST, then one read per poll: max_polls is 10.
    assert_eq!(running.server.requests(), 11);

    // 204 is "still running" only on a read of the Location.
    let error = service("no-content")
        .client()
        .submit(&statement)
        .unwrap_err();
    assert!(
        matches!(error, SubmitError::Http { status: 204, .. }),
        "{error:?}"
    );
    assert!(!error.is_retryable());

    let error = service("unavailable")
        .client()
        .submit(&statement)
        .unwrap_err();
    assert!(
        matches!(error, SubmitError::Http { status: 503, .. }),
        "{error:?}"
    );
    assert!(error.is_retryable());

    match service("refused").client().submit(&statement).unwrap_err() {
        error @ SubmitError::Http { status: 400, .. } => {
            assert!(error.to_string().contains("bad statement"));
            assert!(!error.is_retryable());
        }
        error => panic!("{error:?}"),
    }

    for (mode, text) in [
        ("malformed", "decode SCRAPI receipt"),
        ("empty", "no receipt"),
        ("no-location", "no Location"),
    ] {
        let error = service(mode).client().submit(&statement).unwrap_err();
        assert!(error.to_string().contains(text), "{mode}: {error}");
        assert!(!error.is_retryable(), "{mode}");
    }

    let closed = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", closed.local_addr().unwrap());
    drop(closed);
    let error = ScrapiClient::new(&url)
        .unwrap()
        .submit(&statement)
        .unwrap_err();
    assert!(matches!(error, SubmitError::Transport(_)), "{error:?}");
    assert!(error.is_retryable());
}

/// The whole registration, polls included, stays within the client's
/// timeout, and running out of it is retryable.
#[test]
fn the_registration_has_one_deadline() {
    let statement = statement();

    // A deadline shorter than the poll interval.
    let service = service("pending");
    let client =
        ScrapiClient::with_options(&service.server.url, Duration::from_millis(100), 1 << 20)
            .unwrap()
            .with_polling(10, Duration::from_secs(2));
    let started = Instant::now();
    let error = client.submit(&statement).unwrap_err();
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "{:?}",
        started.elapsed()
    );
    assert!(matches!(error, SubmitError::Transport(_)), "{error:?}");
    assert!(error.is_retryable());

    // Slow answers use the budget up although each is within it.
    let service = service_with("pending", Duration::from_millis(60), None);
    let client =
        ScrapiClient::with_options(&service.server.url, Duration::from_millis(250), 1 << 20)
            .unwrap()
            .with_polling(100, Duration::from_millis(1));
    let started = Instant::now();
    let error = client.submit(&statement).unwrap_err();
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "{:?}",
        started.elapsed()
    );
    assert!(matches!(error, SubmitError::Transport(_)), "{error:?}");
    assert!(error.is_retryable());
    assert!(
        service.server.requests() >= 2,
        "the budget covered more than one request"
    );
}

#[test]
fn locations_never_leave_the_origin() {
    let statement = statement();
    let target = Server::start(Arc::new(|_: &Request| Response {
        status: 200,
        ..Response::default()
    }));
    // Another port on the same host, and another host name for this one.
    for elsewhere in [
        format!("{}/entries/1", target.url),
        format!("http://localhost:{}/entries/1", target.port),
        "https://other.example/entries/1".to_string(),
    ] {
        let error = service_with("elsewhere", Duration::ZERO, Some(elsewhere.clone()))
            .client()
            .submit(&statement)
            .unwrap_err();
        assert!(
            error.to_string().contains("leaves the witness origin"),
            "{elsewhere}: {error}"
        );
        assert!(!error.is_retryable());
    }
    assert_eq!(target.requests(), 0);
}

#[test]
fn responses_are_bounded_and_redirects_not_followed() {
    let statement = statement();
    let service = service("redirect");
    let error = service.client().submit(&statement).unwrap_err();
    assert!(
        matches!(error, SubmitError::Http { status: 307, .. }),
        "{error:?}"
    );
    assert!(!error.is_retryable());
    assert_eq!(service.server.requests(), 1, "the redirect is not followed");

    let big = self::service("created");
    let client = ScrapiClient::with_options(&big.server.url, Duration::from_secs(5), 64).unwrap();
    let error = client.submit(&statement).unwrap_err();
    assert!(error.to_string().contains("exceeds 64 bytes"), "{error}");
}

/// The host's verifier: the receipt verifies for the checkpoint under the
/// service key.
struct ServiceKey(VerifyingKey);

impl Verifier for ServiceKey {
    fn verify(&self, checkpoint: &[u8], receipt: &Receipt) -> Result<(), VerifyError> {
        if receipt_verifies(&self.0, &sha(&[checkpoint]), &receipt.bytes) {
            Ok(())
        } else {
            Err("receipt does not verify under the service key".into())
        }
    }
}

/// One delivery pass to `service`, checked under `key`; `verified` is how
/// many rows the pass should complete.
fn deliver(service: &Service, key: VerifyingKey, verified: usize) -> Arc<MemoryStore> {
    let (store, _) = queued(&["ts-a"], 1);
    let clients: HashMap<String, Box<dyn Submitter>> = HashMap::from([(
        "ts-a".to_string(),
        Box::new(service.client()) as Box<dyn Submitter>,
    )]);
    let verifiers: HashMap<String, Box<dyn Verifier>> = HashMap::from([(
        "ts-a".to_string(),
        Box::new(ServiceKey(key)) as Box<dyn Verifier>,
    )]);
    let config = DeliveryConfig {
        jitter: false,
        ..DeliveryConfig::default()
    };
    let runner = DeliveryRunner::new(config, store.clone(), clients, verifiers).unwrap();
    assert_eq!(
        runner.run_once(at("2026-12-01T12:00:01.000Z"), 32).unwrap(),
        verified
    );
    store
}

#[test]
fn delivery_stores_a_verified_receipt() {
    let service = service("accepted");
    let store = deliver(&service, service.key.verifying_key(), 1);
    let row = store.get_witness("ts-a", 1).unwrap().unwrap();
    assert!(!row.permanent && row.last_error.is_none());
    let stored = row.receipt.unwrap();
    assert_eq!(
        stored.entry_hash,
        Some(hex::encode(sha(&[&row.checkpoint])))
    );
    assert_eq!(stored.entry_hash_scheme, None);
    assert_eq!((stored.leaf_index, stored.tree_size), (Some(2), Some(3)));
    assert!(receipt_verifies(
        &service.key.verifying_key(),
        &sha(&[&row.checkpoint]),
        &stored.bytes
    ));
}

#[test]
fn delivery_stores_no_receipt_the_verifier_refuses() {
    let service = service("created");
    let store = deliver(
        &service,
        SigningKey::from_bytes(&[43; 32]).verifying_key(),
        0,
    );
    let row = store.get_witness("ts-a", 1).unwrap().unwrap();
    assert!(row.receipt.is_none());
    assert!(row.permanent);
    assert!(row.last_error.unwrap().contains("does not verify"));
}
