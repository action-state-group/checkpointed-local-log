// SPDX-License-Identifier: Apache-2.0
//! ML-DSA checkpoints under trusted keys: verification, witness delivery and
//! the optional `Checkpoint-Key` header, over the first and grown statements
//! the Go library signed (data/checkpoint_key.json, a copy of
//! go/witness/testdata/checkpoint_key.json that a Go test keeps current).

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine as _;
use cll::checkpoint::{
    verify_checkpoint_cose_offline, verify_checkpoint_cose_with_keys, TrustedKey,
    CLL_CHECKPOINT_CONTENT_TYPE,
};
use cll::log::{Result, Timestamp, WitnessState, WitnessStateStore};
use cll::scrapi::ScrapiClient;
use cll::witness_delivery::{
    DeliveryConfig, DeliveryRunner, HttpWitnessClient, Receipt, SubmitError, Submitter, Verifier,
    VerifyError,
};
use coset::cbor::value::Value as Cbor;
use ed25519_dalek::{Signer as _, SigningKey};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};

struct Log {
    alg: i64,
    log_id: String,
    public_key: Vec<u8>,
    statements: Vec<Vec<u8>>,
}

fn logs() -> Vec<Log> {
    let path = format!(
        "{}/tests/data/checkpoint_key.json",
        env!("CARGO_MANIFEST_DIR")
    );
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    doc["logs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|log| Log {
            alg: log["alg"].as_i64().unwrap(),
            log_id: log["log_id"].as_str().unwrap().to_string(),
            public_key: hex::decode(log["public_key_hex"].as_str().unwrap()).unwrap(),
            statements: log["statements_hex"]
                .as_array()
                .unwrap()
                .iter()
                .map(|s| hex::decode(s.as_str().unwrap()).unwrap())
                .collect(),
        })
        .collect()
}

fn key(log: &Log, log_id: &str) -> TrustedKey {
    TrustedKey {
        log_id: log_id.to_string(),
        public_key: log.public_key.clone(),
    }
}

#[test]
fn trusted_keys_verify_first_and_grown_statements_and_nothing_else() {
    let logs = logs();
    assert_eq!(logs.len(), 3);
    for log in &logs {
        let trusted = [key(log, &log.log_id)];
        let elsewhere = [key(log, "another-log")];
        let others: Vec<TrustedKey> = logs
            .iter()
            .filter(|other| other.alg != log.alg)
            .map(|other| key(other, &log.log_id))
            .collect();
        for statement in &log.statements {
            let result = verify_checkpoint_cose_with_keys(statement, &trusted);
            assert!(result.ok, "{} {:?}", log.log_id, result.errors);
            // No fallback to the statement's own kid, Ed25519 included.
            for keys in [&[][..], &elsewhere[..], &others[..]] {
                assert!(!verify_checkpoint_cose_with_keys(statement, keys).ok);
            }
            let mut tampered = statement.clone();
            *tampered.last_mut().unwrap() ^= 1;
            assert!(!verify_checkpoint_cose_with_keys(&tampered, &trusted).ok);
            // Without keys only Ed25519 verifies, as before.
            assert_eq!(verify_checkpoint_cose_offline(statement).ok, log.alg == -8);
        }
    }
}

fn cbor(value: &Cbor) -> Vec<u8> {
    let mut out = Vec::new();
    coset::cbor::ser::into_writer(value, &mut out).unwrap();
    out
}

fn int(value: i64) -> Cbor {
    Cbor::from(value)
}

/// An Ed25519 statement over `payload` whose protected header holds `header`
/// in the order given.
fn signed(signer: &SigningKey, header: Vec<(Cbor, Cbor)>, payload: &[u8]) -> Vec<u8> {
    let protected = cbor(&Cbor::Map(header));
    let tbs = cbor(&Cbor::Array(vec![
        Cbor::Text("Signature1".into()),
        Cbor::Bytes(protected.clone()),
        Cbor::Bytes(Vec::new()),
        Cbor::Bytes(payload.to_vec()),
    ]));
    cbor(&Cbor::Tag(
        18,
        Box::new(Cbor::Array(vec![
            Cbor::Bytes(protected),
            Cbor::Map(Vec::new()),
            Cbor::Bytes(payload.to_vec()),
            Cbor::Bytes(signer.sign(&tbs).to_bytes().to_vec()),
        ])),
    ))
}

#[test]
fn trusted_keys_accept_a_signed_header_in_any_order_and_refuse_an_unknown_crit() {
    let log = logs().into_iter().find(|log| log.alg == -8).unwrap();
    let Cbor::Tag(18, body) = coset::cbor::de::from_reader(log.statements[0].as_slice()).unwrap()
    else {
        panic!("not a COSE_Sign1");
    };
    let payload = body.as_array().unwrap()[2].as_bytes().unwrap().clone();
    let signer = SigningKey::from_bytes(&[9; 32]);
    let public = signer.verifying_key().to_bytes().to_vec();
    let trusted = [TrustedKey {
        log_id: log.log_id.clone(),
        public_key: public.clone(),
    }];
    let cwt = Cbor::Map(vec![
        (int(1), Cbor::Text(log.log_id.clone())),
        (int(2), Cbor::Text(log.log_id.clone())),
    ]);
    let alg = (int(1), int(-8));
    let content_type = (int(3), Cbor::Text(CLL_CHECKPOINT_CONTENT_TYPE.into()));
    let kid = (int(4), Cbor::Bytes(public));
    let claims = (int(15), cwt);

    let good = vec![
        alg.clone(),
        content_type.clone(),
        kid.clone(),
        claims.clone(),
    ];
    let result = verify_checkpoint_cose_with_keys(&signed(&signer, good, &payload), &trusted);
    assert!(result.ok, "{:?}", result.errors);

    let reordered = vec![
        content_type.clone(),
        alg.clone(),
        kid.clone(),
        claims.clone(),
    ];
    let critical = vec![
        alg,
        (int(2), Cbor::Array(vec![int(99)])),
        content_type,
        kid,
        claims,
        (int(99), int(1)),
    ];
    let result = verify_checkpoint_cose_with_keys(&signed(&signer, reordered, &payload), &trusted);
    assert!(result.ok, "{:?}", result.errors);
    assert!(!verify_checkpoint_cose_with_keys(&signed(&signer, critical, &payload), &trusted).ok);
}

/// The witness leaf of a checkpoint: SHA-256 of its digest's bytes.
fn entry_hash(statement: &[u8], keys: &[TrustedKey]) -> String {
    let decoded = verify_checkpoint_cose_with_keys(statement, keys)
        .decoded
        .unwrap();
    let digest = decoded.to_checkpoint_record().digest();
    hex::encode(Sha256::digest(hex::decode(digest).unwrap()))
}

/// Accepts a receipt that binds the checkpoint's own entry hash.
struct Binds(Vec<TrustedKey>);

impl Verifier for Binds {
    fn verify(&self, checkpoint: &[u8], receipt: &Receipt) -> std::result::Result<(), VerifyError> {
        (receipt.entry_hash == entry_hash(checkpoint, &self.0))
            .then_some(())
            .ok_or_else(|| "receipt does not bind the checkpoint".into())
    }
}

/// A witness that answers each request with a receipt for the next entry hash
/// of `replies`, and records the `Checkpoint-Key` of every request.
fn witness(replies: Vec<String>) -> (String, Arc<Mutex<Vec<Option<String>>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let record = seen.clone();
    std::thread::spawn(move || {
        for (mut stream, hash) in listener.incoming().flatten().zip(replies) {
            let mut request = Vec::new();
            let mut chunk = [0u8; 4096];
            let (head, length) = loop {
                let read = stream.read(&mut chunk).unwrap();
                request.extend_from_slice(&chunk[..read]);
                if let Some(end) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&request[..end]).into_owned();
                    let length: usize = head
                        .lines()
                        .filter_map(|line| line.split_once(':'))
                        .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                        .map(|(_, value)| value.trim().parse().unwrap())
                        .unwrap();
                    break (head, end + 4 + length);
                }
            };
            while request.len() < length {
                let read = stream.read(&mut chunk).unwrap();
                request.extend_from_slice(&chunk[..read]);
            }
            record.lock().unwrap().push(
                head.lines()
                    .filter_map(|line| line.split_once(':'))
                    .find(|(name, _)| name.eq_ignore_ascii_case("checkpoint-key"))
                    .map(|(_, value)| value.trim().to_string()),
            );
            let body = serde_json::json!({
                "receipt_b64": STANDARD.encode(b"receipt"),
                "entry_hash": hash,
                "entry_hash_scheme": "legacy",
                "leaf_index": 0,
                "tree_size": 1,
            })
            .to_string();
            let response = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            stream.write_all(response.as_bytes()).unwrap();
        }
    });
    (url, seen)
}

/// The witness rows of one checkpoint log, as a delivery runner reads them.
struct Rows(Mutex<Vec<WitnessState>>);

impl WitnessStateStore for Rows {
    fn pending_witnesses(&self, now: Timestamp, limit: usize) -> Result<Vec<WitnessState>> {
        self.pending_witnesses_for("w-a", now, limit)
    }

    fn pending_witnesses_for(
        &self,
        _witness_id: &str,
        now: Timestamp,
        limit: usize,
    ) -> Result<Vec<WitnessState>> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .iter()
            .filter(|row| row.receipt.is_none() && !row.permanent && row.next_attempt_at <= now)
            .take(limit)
            .cloned()
            .collect())
    }

    fn get_witness(&self, _witness_id: &str, size: u64) -> Result<Option<WitnessState>> {
        let rows = self.0.lock().unwrap();
        Ok(rows.iter().find(|row| row.checkpoint_size == size).cloned())
    }

    fn commit_witness(&self, _expected: u32, next: &WitnessState) -> Result<()> {
        let mut rows = self.0.lock().unwrap();
        let row = rows
            .iter_mut()
            .find(|row| row.checkpoint_size == next.checkpoint_size)
            .unwrap();
        *row = next.clone();
        Ok(())
    }
}

fn rows(log: &Log, keys: &[TrustedKey]) -> Arc<Rows> {
    Arc::new(Rows(Mutex::new(
        log.statements
            .iter()
            .map(|statement| WitnessState {
                witness_id: "w-a".into(),
                checkpoint_size: verify_checkpoint_cose_with_keys(statement, keys)
                    .decoded
                    .unwrap()
                    .mmr_size,
                checkpoint: statement.clone(),
                attempts: 0,
                next_attempt_at: Timestamp::from_unix_millis(0),
                receipt: None,
                permanent: false,
                last_error: None,
                marks: Default::default(),
            })
            .collect(),
    )))
}

fn delivery(
    store: Arc<Rows>,
    client: HttpWitnessClient,
    keys: &[TrustedKey],
    runner_keys: Option<Vec<TrustedKey>>,
) -> DeliveryRunner<Rows> {
    let clients: HashMap<String, Box<dyn Submitter>> =
        HashMap::from([("w-a".to_string(), Box::new(client) as _)]);
    let verifiers: HashMap<String, Box<dyn Verifier>> =
        HashMap::from([("w-a".to_string(), Box::new(Binds(keys.to_vec())) as _)]);
    let config = DeliveryConfig {
        jitter: false,
        ..DeliveryConfig::default()
    };
    let runner = DeliveryRunner::new(config, store, clients, verifiers).unwrap();
    match runner_keys {
        Some(keys) => runner.with_trusted_keys(keys),
        None => runner,
    }
}

#[test]
fn delivery_sends_checkpoint_key_for_ml_dsa_and_persists_the_receipts() {
    for log in logs() {
        let keys = vec![key(&log, &log.log_id)];
        let replies = log
            .statements
            .iter()
            .map(|s| entry_hash(s, &keys))
            .collect();
        let (url, seen) = witness(replies);
        let client = HttpWitnessClient::new(&url)
            .unwrap()
            .with_trusted_keys(keys.clone());
        let store = rows(&log, &keys);
        let runner = delivery(store.clone(), client, &keys, Some(keys.clone()));
        assert_eq!(
            runner.run_once(Timestamp::from_unix_millis(1), 8).unwrap(),
            2,
            "{}",
            log.log_id
        );
        let expected = (log.alg != -8).then(|| URL_SAFE_NO_PAD.encode(&log.public_key));
        assert_eq!(*seen.lock().unwrap(), vec![expected.clone(), expected]);
        assert!(store
            .0
            .lock()
            .unwrap()
            .iter()
            .all(|row| row.receipt.is_some()));
    }
}

#[test]
fn a_missing_key_is_retryable_and_sends_nothing_and_a_bad_signature_is_permanent() {
    for log in logs().into_iter().filter(|log| log.alg != -8) {
        let keys = vec![key(&log, &log.log_id)];
        let elsewhere = vec![key(&log, "another-log")];
        let (url, seen) = witness(vec![]);
        let client = || HttpWitnessClient::new(&url).unwrap();

        for trusted in [None, Some(elsewhere.clone())] {
            let submitter = match &trusted {
                Some(keys) => client().with_trusted_keys(keys.clone()),
                None => client(),
            };
            let error = submitter.submit(&log.statements[0]).unwrap_err();
            assert!(matches!(error, SubmitError::Untrusted(_)), "{error}");
            assert!(error.is_retryable());

            let store = rows(&log, &keys);
            let runner = delivery(store.clone(), client(), &keys, trusted);
            assert_eq!(
                runner.run_once(Timestamp::from_unix_millis(1), 8).unwrap(),
                0
            );
            let row = store.0.lock().unwrap()[0].clone();
            assert!(!row.permanent && row.attempts == 1, "{row:?}");
        }
        assert!(seen.lock().unwrap().is_empty());

        let store = rows(&log, &keys);
        *store.0.lock().unwrap()[0].checkpoint.last_mut().unwrap() ^= 1;
        let runner = delivery(store.clone(), client(), &keys, Some(keys.clone()));
        runner.run_once(Timestamp::from_unix_millis(1), 8).unwrap();
        assert!(store.0.lock().unwrap()[0].permanent);
    }
}

/// A verifier that has not been given the checkpoint's key.
struct NoKey;

impl Verifier for NoKey {
    fn verify(&self, _: &[u8], _: &Receipt) -> std::result::Result<(), VerifyError> {
        Err(Box::new(SubmitError::Untrusted("no key".into())))
    }
}

#[test]
fn a_verifier_without_the_key_leaves_the_row_retryable() {
    let log = logs().into_iter().find(|log| log.alg == -49).unwrap();
    let keys = vec![key(&log, &log.log_id)];
    let (url, _) = witness(vec![entry_hash(&log.statements[0], &keys)]);
    let client = HttpWitnessClient::new(&url)
        .unwrap()
        .with_trusted_keys(keys.clone());
    let store = rows(&log, &keys);
    let runner = DeliveryRunner::new(
        DeliveryConfig::default(),
        store.clone(),
        HashMap::from([("w-a".to_string(), Box::new(client) as Box<dyn Submitter>)]),
        HashMap::from([("w-a".to_string(), Box::new(NoKey) as Box<dyn Verifier>)]),
    )
    .unwrap()
    .with_trusted_keys(keys);
    assert_eq!(
        runner.run_once(Timestamp::from_unix_millis(1), 8).unwrap(),
        0
    );
    let row = store.0.lock().unwrap()[0].clone();
    assert!(!row.permanent && row.attempts == 1, "{row:?}");
}

#[test]
fn an_ml_dsa_statement_no_key_could_cover_is_refused_for_good() {
    for log in logs().into_iter().filter(|log| log.alg != -8) {
        let Cbor::Tag(18, body) =
            coset::cbor::de::from_reader(log.statements[0].as_slice()).unwrap()
        else {
            panic!("not a COSE_Sign1");
        };
        let parts = body.into_array().unwrap();
        let tagged = |parts: Vec<Cbor>| cbor(&Cbor::Tag(18, Box::new(Cbor::Array(parts))));

        let mut short = parts.clone();
        let Cbor::Bytes(signature) = &mut short[3] else {
            panic!("no signature");
        };
        signature.pop();
        let mut statements = vec![tagged(short)];
        // No kid, and the 48-byte kid of a profile no trusted key here covers.
        let Cbor::Map(header) =
            coset::cbor::de::from_reader(parts[0].as_bytes().unwrap().as_slice()).unwrap()
        else {
            panic!("no protected header");
        };
        for length in [0, 48] {
            let mut header = header.clone();
            for (label, value) in &mut header {
                if *label == int(4) {
                    *value = Cbor::Bytes(vec![0; length]);
                }
            }
            let mut changed = parts.clone();
            changed[0] = Cbor::Bytes(cbor(&Cbor::Map(header)));
            statements.push(tagged(changed));
        }

        let url = witness(vec![]).0;
        for statement in statements {
            for trusted in [None, Some(vec![key(&log, "another-log")])] {
                let client = HttpWitnessClient::new(&url).unwrap();
                let client = match trusted {
                    Some(keys) => client.with_trusted_keys(keys),
                    None => client,
                };
                let error = client.submit(&statement).unwrap_err();
                assert!(matches!(error, SubmitError::Rejected(_)), "{error}");
            }
        }
    }
}

/// A SCRAPI service that answers the POST with a 303 to `/r` and the read of
/// `/r` with a 500, and records each request's method and `Checkpoint-Key`.
/// The method and `Checkpoint-Key` value of each request the service saw.
type Seen = Arc<Mutex<Vec<(String, Option<String>)>>>;

fn scrapi_service() -> (String, Seen) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let seen = Arc::new(Mutex::new(Vec::new()));
    let record = seen.clone();
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            let mut request = Vec::new();
            let mut chunk = [0u8; 4096];
            let head = loop {
                let read = stream.read(&mut chunk).unwrap();
                request.extend_from_slice(&chunk[..read]);
                if let Some(end) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                    break String::from_utf8_lossy(&request[..end]).into_owned();
                }
            };
            let method = head.split(' ').next().unwrap().to_string();
            let length: usize = head
                .lines()
                .filter_map(|line| line.split_once(':'))
                .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                .map_or(0, |(_, value)| value.trim().parse().unwrap());
            let mut body = request.len() - (head.len() + 4);
            while body < length {
                body += stream.read(&mut chunk).unwrap();
            }
            record.lock().unwrap().push((
                method.clone(),
                head.lines()
                    .filter_map(|line| line.split_once(':'))
                    .find(|(name, _)| name.eq_ignore_ascii_case("checkpoint-key"))
                    .map(|(_, value)| value.trim().to_string()),
            ));
            let response = if method == "POST" {
                "HTTP/1.1 303 See Other\r\nLocation: /r\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            } else {
                "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            };
            stream.write_all(response.as_bytes()).unwrap();
        }
    });
    (url, seen)
}

#[test]
fn scrapi_sends_checkpoint_key_for_ml_dsa_on_the_post_only() {
    for log in logs() {
        let keys = vec![key(&log, &log.log_id)];
        for statement in &log.statements {
            let (url, seen) = scrapi_service();
            let error = ScrapiClient::new(&url)
                .unwrap()
                .with_trusted_keys(keys.clone())
                .submit(statement)
                .unwrap_err();
            assert!(
                matches!(error, SubmitError::Http { status: 500, .. }),
                "{error}"
            );
            let expected = (log.alg != -8).then(|| URL_SAFE_NO_PAD.encode(&log.public_key));
            assert_eq!(
                *seen.lock().unwrap(),
                vec![("POST".to_string(), expected), ("GET".to_string(), None)],
                "{}",
                log.log_id
            );
        }
    }
}

#[test]
fn scrapi_without_a_covering_key_sends_nothing_for_ml_dsa() {
    for log in logs().into_iter().filter(|log| log.alg != -8) {
        let (url, seen) = scrapi_service();
        for trusted in [None, Some(vec![key(&log, "another-log")])] {
            let client = ScrapiClient::new(&url).unwrap();
            let client = match trusted {
                Some(keys) => client.with_trusted_keys(keys),
                None => client,
            };
            let error = client.submit(&log.statements[0]).unwrap_err();
            assert!(matches!(error, SubmitError::Untrusted(_)), "{error}");
            assert!(error.is_retryable());
        }
        assert!(seen.lock().unwrap().is_empty());
    }
}
