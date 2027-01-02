//! Signed checkpoint emission and offline verification -- byte-for-byte
//! port of the Python reference's `cll.checkpoint.emit` (the
//! `CheckpointRecord` shape and its JSON signing body) and
//! `cll.checkpoint.cose_wire` (the COSE_Sign1 wire form, Decision 1,
//! 2026-08-24).
//!
//! A *checkpoint* is a signed, tamper-evident snapshot of one log's MMR
//! peak set: `{log_id, mmr_size, root, prev_size, prev_root, key_id,
//! timestamp}`. Two independent signed forms exist for it:
//!
//! - The internal JSON form (`CheckpointRecord::signing_body`/`digest`):
//!   a hex signature over the ASCII hex `digest()`, the SHA-256 of the
//!   canonical (sorted-key, compact) JSON of the fields above. It verifies
//!   with `CheckpointRecord::verify_signature_with_keys`, or for Ed25519
//!   alone with `verify_signature_offline`.
//! - The wire COSE_Sign1 form (`checkpoint_to_cose`/
//!   `verify_checkpoint_cose_with_keys`, or for Ed25519 alone
//!   `verify_checkpoint_cose_offline`): the shape that actually leaves the
//!   producer's process (witness registration, bundle embedding). The
//!   claims map uses the CLL I-D (draft-mih-scitt-checkpointed-local-log-00)
//!   field names, and carries the MMRIVER-conformant peak-list commitment
//!   (`core::commitment_object`) rather than the bagged root, plus an
//!   optional MMR consistency proof so continuity is independently
//!   checkable, not merely asserted by field equality.

use crate::mmr::{
    consistency_proof_in, decode_commitment_object_with, ConsistencyProof, Hash, LogHash,
    LogNodeReader, DIGEST_LEN,
};
use crate::scrapi::{checkpoint_item, ReceiptItem as Item};
use crate::wire02::{key_algs, key_id, verify_signature};
use coset::cbor::value::Value as CborValue;
use coset::{
    iana, CoseSign1, CoseSign1Builder, HeaderBuilder, Label, RegisteredLabel,
    TaggedCborSerializable,
};
use ed25519_dalek::{SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest as Sha2Digest, Sha256};
use std::collections::BTreeSet;

/// Whether a 32-byte point encoding has y < p (RFC 8032 section 5.1.3).
fn canonical_point(encoded: &[u8; 32]) -> bool {
    !(encoded[0] >= 0xed && encoded[1..31].iter().all(|&b| b == 0xff) && encoded[31] & 0x7f == 0x7f)
}

/// Ed25519 verification shared with every CLL implementation
/// (`checkpoint-conformance-vectors/ed25519-vectors.json`). dalek's `verify`
/// accepts a signature by a small-order public key, which anyone can make
/// without a private key, so this uses `verify_strict`, which refuses
/// small-order A and R, S >= L, and checks the cofactorless equation. It also
/// refuses non-canonical A and R (y >= p), which dalek decodes.
pub(crate) fn verify_ed25519(public_key: &[u8; 32], message: &[u8], signature: &[u8; 64]) -> bool {
    let r: &[u8; 32] = signature[..32].try_into().unwrap();
    if !canonical_point(public_key) || !canonical_point(r) {
        return false;
    }
    let Ok(verifying_key) = VerifyingKey::from_bytes(public_key) else {
        return false;
    };
    verifying_key
        .verify_strict(message, &ed25519_dalek::Signature::from_bytes(signature))
        .is_ok()
}

#[derive(Debug, thiserror::Error)]
pub enum CheckpointError {
    #[error("invalid checkpoint: {0}")]
    Invalid(String),
    #[error("cbor error: {0}")]
    Cbor(String),
    #[error("signer error: {0}")]
    Signer(#[from] SignerError),
}

// -- signer SPI -----------------------------------------------------------
//
// The mesh V3 host-native-principals decision (2026-09-22): a checkpoint
// producer never has to hand this crate a private key it holds directly --
// it hands over a `&dyn CheckpointSigner`, which may be backed by an
// in-process key (`ed25519_dalek::SigningKey` or [`MlDsaSigner`], below) or
// by whatever the host exposes (a Nostr extension, a COSE/KMS-backed key, a
// peer's remote signing endpoint). The signer names its COSE algorithm
// (draft -04 "Signature Algorithms and Key Identifiers": Ed25519 -8 or -19,
// ML-DSA-65 -49, ML-DSA-87 -50), and its `key_id` is the hex of the COSE
// `kid` that algorithm fixes: the raw 32-byte Ed25519 public key, or the
// SHA-256 COSE Key Thumbprint (RFC 9679) of an ML-DSA key.

#[derive(Debug, thiserror::Error)]
pub enum SignerError {
    #[error("signing failed: {0}")]
    Failed(String),
}

/// The signature bytes `CheckpointSigner::sign` produces: 64 bytes for
/// Ed25519, 3309 for ML-DSA-65, 4627 for ML-DSA-87. Not
/// `ed25519_dalek::Signature` directly so a signer backed by a different
/// library never needs that crate as a dependency to implement this trait.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature(pub Vec<u8>);

/// COSE algorithm EdDSA (RFC 9053), the one Ed25519 signers write.
pub const ALG_EDDSA: i64 = -8;
/// COSE algorithm Ed25519 (RFC 9864).
pub const ALG_ED25519: i64 = -19;
/// COSE algorithm ML-DSA-65 (RFC 9964), the signer default of draft -04.
pub const ALG_ML_DSA_65: i64 = -49;
/// COSE algorithm ML-DSA-87 (RFC 9964).
pub const ALG_ML_DSA_87: i64 = -50;

/// The checkpoint signature profile of CLL -05 ("Signature Algorithms and Key
/// Identifiers"): which algorithms a verifier accepts, the hash of an ML-DSA
/// key's thumbprint `kid`, and the log hash ("The Log Structure"). Go's
/// `checkpoint.SignatureProfile`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum SignatureProfile {
    /// Ed25519 (-8, -19), ML-DSA-65 (-49) and ML-DSA-87 (-50); an ML-DSA
    /// `kid` is its SHA-256 thumbprint; the log is MMR_SHA256.
    #[default]
    Default,
    /// CNSA 2.0: ML-DSA-87 (-50) only, with a SHA-384 thumbprint `kid`
    /// (48 bytes); the log is MMR_SHA384, so every peak is 48 bytes.
    Cnsa2,
}

impl SignatureProfile {
    /// The log hash the profile fixes: MMR_SHA384 under CNSA 2.0,
    /// MMR_SHA256 otherwise.
    pub const fn log_hash(self) -> LogHash {
        match self {
            Self::Default => LogHash::Sha256,
            Self::Cnsa2 => LogHash::Sha384,
        }
    }

    /// Whether a checkpoint signed with COSE algorithm `alg` is accepted.
    pub fn accepts(self, alg: impl Into<i128>) -> bool {
        let alg = alg.into();
        match self {
            Self::Default => matches!(alg, -8 | -19 | -49 | -50),
            Self::Cnsa2 => alg == i128::from(ALG_ML_DSA_87),
        }
    }
}

/// Host-native signing SPI: the one thing a checkpoint producer needs from
/// whatever holds its private key. `key_id` is the hex of the signer's COSE
/// `kid` under its algorithm and [`CheckpointSigner::profile`] (the raw Ed25519
/// public key; an ML-DSA key's SHA-256 COSE Key Thumbprint under the default
/// profile, its SHA-384 thumbprint under CNSA 2.0) -- returned by value since a
/// remote/KMS-backed signer has no `&str` to lend out.
pub trait CheckpointSigner {
    fn sign(&self, digest: &[u8]) -> Result<Signature, SignerError>;
    fn key_id(&self) -> String;

    /// The COSE algorithm the signer signs with: [`ALG_ED25519`] (the
    /// default for an Ed25519 signer, RFC 9864), [`ALG_EDDSA`] (what
    /// earlier releases wrote), [`ALG_ML_DSA_65`] or [`ALG_ML_DSA_87`].
    fn algorithm(&self) -> i64 {
        ALG_ED25519
    }

    /// The raw public key: 32 bytes Ed25519, 1952 ML-DSA-65, 2592
    /// ML-DSA-87. The default decodes `key_id`, which is the public key for
    /// Ed25519; an ML-DSA signer, whose `key_id` is a thumbprint, overrides
    /// it. A runner checks its own checkpoints under this key.
    fn public_key(&self) -> Vec<u8> {
        hex::decode(self.key_id()).unwrap_or_default()
    }

    /// The signature profile the signer writes under:
    /// [`SignatureProfile::Default`] unless it says otherwise. A CNSA 2.0
    /// signer ([`MlDsaSigner::with_profile`]) signs ML-DSA-87 checkpoints of
    /// MMR_SHA384 logs, and its `key_id` is the SHA-384 thumbprint.
    fn profile(&self) -> SignatureProfile {
        SignatureProfile::Default
    }
}

/// The default impl: a local `ed25519_dalek::SigningKey`, which never fails
/// to sign. `&SigningKey` coerces to `&dyn CheckpointSigner`, so every
/// existing caller of `sign_checkpoint_digest`/`checkpoint_to_cose` keeps
/// compiling unchanged.
impl CheckpointSigner for SigningKey {
    fn sign(&self, digest: &[u8]) -> Result<Signature, SignerError> {
        let sig = ed25519_dalek::Signer::sign(self, digest);
        Ok(Signature(sig.to_bytes().to_vec()))
    }

    fn key_id(&self) -> String {
        hex::encode(self.verifying_key().to_bytes())
    }
}

/// The ML-DSA parameter set an [`MlDsaSigner`] signs with. ML-DSA-65 is the
/// default (draft -04: "A signer SHOULD use ML-DSA-65 (-49)").
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MlDsaAlgorithm {
    #[default]
    MlDsa65,
    MlDsa87,
}

impl MlDsaAlgorithm {
    /// The COSE algorithm: -49 or -50.
    pub fn cose_alg(self) -> i64 {
        match self {
            Self::MlDsa65 => ALG_ML_DSA_65,
            Self::MlDsa87 => ALG_ML_DSA_87,
        }
    }

    fn signing(self) -> &'static aws_lc_rs::signature::PqdsaSigningAlgorithm {
        match self {
            Self::MlDsa65 => &aws_lc_rs::signature::ML_DSA_65_SIGNING,
            Self::MlDsa87 => &aws_lc_rs::signature::ML_DSA_87_SIGNING,
        }
    }
}

/// A local ML-DSA-65 or ML-DSA-87 checkpoint signer (pure ML-DSA, empty
/// context, RFC 9964), on aws-lc-rs. Its `key_id` is the hex SHA-256 COSE
/// Key Thumbprint of its AKP key under the default profile of draft -04, and
/// the SHA-384 thumbprint under the CNSA 2.0 profile of draft -05
/// ([`MlDsaSigner::with_profile`], ML-DSA-87 only, over an MMR_SHA384 log).
/// Signing is
/// hedged (FIPS 204 randomized), so two signatures of one checkpoint differ;
/// both verify. Use [`MlDsaSigner::trusted_key`] to give a verifier its key.
pub struct MlDsaSigner {
    algorithm: MlDsaAlgorithm,
    profile: SignatureProfile,
    key_pair: aws_lc_rs::signature::PqdsaKeyPair,
    public_key: Vec<u8>,
    key_id: String,
}

impl std::fmt::Debug for MlDsaSigner {
    /// The key id only: never the private key.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MlDsaSigner")
            .field("algorithm", &self.algorithm)
            .field("profile", &self.profile)
            .field("key_id", &self.key_id)
            .finish_non_exhaustive()
    }
}

impl MlDsaSigner {
    /// A new ML-DSA-65 key: the default for new checkpoint keys.
    pub fn generate() -> Result<Self, SignerError> {
        Self::generate_with(MlDsaAlgorithm::default())
    }

    /// A new key of `algorithm`.
    pub fn generate_with(algorithm: MlDsaAlgorithm) -> Result<Self, SignerError> {
        let key_pair = aws_lc_rs::signature::PqdsaKeyPair::generate(algorithm.signing())
            .map_err(|_| SignerError::Failed("ML-DSA key generation failed".to_string()))?;
        Ok(Self::from_key_pair(algorithm, key_pair))
    }

    /// The key FIPS 204 key generation derives from `seed`.
    pub fn from_seed(algorithm: MlDsaAlgorithm, seed: &[u8; 32]) -> Result<Self, SignerError> {
        let key_pair = aws_lc_rs::signature::PqdsaKeyPair::from_seed(algorithm.signing(), seed)
            .map_err(|e| SignerError::Failed(format!("ML-DSA seed refused: {e}")))?;
        Ok(Self::from_key_pair(algorithm, key_pair))
    }

    /// An ML-DSA-65 or ML-DSA-87 private key in PKCS#8 (RFC 5958) DER, in
    /// the seed or the expanded form; the parameter set is read from the
    /// key. Any other key is refused.
    pub fn from_pkcs8(der: &[u8]) -> Result<Self, SignerError> {
        for algorithm in [MlDsaAlgorithm::MlDsa65, MlDsaAlgorithm::MlDsa87] {
            if let Ok(key_pair) =
                aws_lc_rs::signature::PqdsaKeyPair::from_pkcs8(algorithm.signing(), der)
            {
                return Ok(Self::from_key_pair(algorithm, key_pair));
            }
        }
        Err(SignerError::Failed(
            "not an ML-DSA-65 or ML-DSA-87 PKCS#8 private key".to_string(),
        ))
    }

    /// The private key as PKCS#8 DER in the seed form, for storage; read it
    /// back with [`MlDsaSigner::from_pkcs8`]. A key read from the expanded
    /// form has no seed and cannot be written this way: that is an error.
    pub fn to_pkcs8(&self) -> Result<Vec<u8>, SignerError> {
        self.key_pair
            .to_pkcs8v1()
            .map(|doc| doc.as_ref().to_vec())
            .map_err(|_| {
                SignerError::Failed(
                    "ML-DSA key has no seed to write (it was read in the expanded form)"
                        .to_string(),
                )
            })
    }

    fn from_key_pair(
        algorithm: MlDsaAlgorithm,
        key_pair: aws_lc_rs::signature::PqdsaKeyPair,
    ) -> Self {
        use aws_lc_rs::signature::KeyPair as _;
        let public_key = key_pair.public_key().as_ref().to_vec();
        let key_id = hex::encode(key_id(
            &public_key,
            algorithm.cose_alg().into(),
            SignatureProfile::Default,
        ));
        Self {
            algorithm,
            profile: SignatureProfile::Default,
            key_pair,
            public_key,
            key_id,
        }
    }

    /// The same key signing under `profile`. The CNSA 2.0 profile needs an
    /// ML-DSA-87 key, and its `key_id` becomes the SHA-384 thumbprint; its
    /// checkpoints are of MMR_SHA384 logs only. Go's
    /// `NewMLDSASigner(private, ProfileCNSA2)`.
    pub fn with_profile(mut self, profile: SignatureProfile) -> Result<Self, SignerError> {
        if !profile.accepts(self.algorithm.cose_alg()) {
            return Err(SignerError::Failed(
                "the CNSA 2.0 profile signs with ML-DSA-87 only".to_string(),
            ));
        }
        self.key_id = hex::encode(key_id(
            &self.public_key,
            self.algorithm.cose_alg().into(),
            profile,
        ));
        self.profile = profile;
        Ok(self)
    }

    /// The parameter set.
    pub fn ml_dsa_algorithm(&self) -> MlDsaAlgorithm {
        self.algorithm
    }

    /// The key a verifier trusts for the log `log_id`.
    pub fn trusted_key(&self, log_id: impl Into<String>) -> TrustedKey {
        TrustedKey {
            log_id: log_id.into(),
            public_key: self.public_key.clone(),
        }
    }
}

impl CheckpointSigner for MlDsaSigner {
    fn sign(&self, digest: &[u8]) -> Result<Signature, SignerError> {
        let mut signature = vec![0; self.key_pair.algorithm().signature_len()];
        let len = self
            .key_pair
            .sign(digest, &mut signature)
            .map_err(|_| SignerError::Failed("ML-DSA signing failed".to_string()))?;
        signature.truncate(len);
        Ok(Signature(signature))
    }

    fn key_id(&self) -> String {
        self.key_id.clone()
    }

    fn algorithm(&self) -> i64 {
        self.algorithm.cose_alg()
    }

    fn public_key(&self) -> Vec<u8> {
        self.public_key.clone()
    }

    fn profile(&self) -> SignatureProfile {
        self.profile
    }
}

fn invalid(msg: impl Into<String>) -> CheckpointError {
    CheckpointError::Invalid(msg.into())
}

// -- canonical JSON (Python json.dumps(..., sort_keys=True, ensure_ascii=True,
// separators=(",", ":")) equivalent -- hand-rolled so the signing digest is
// byte-for-byte reproducible without depending on any JSON library's
// particular escaping/ordering defaults). ---------------------------------

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c if (c as u32) < 0x7f => out.push(c),
            c => {
                let cp = c as u32;
                if cp <= 0xffff {
                    out.push_str(&format!("\\u{cp:04x}"));
                } else {
                    // Surrogate pair (Python's ensure_ascii encodes non-BMP
                    // codepoints as a UTF-16 surrogate pair, same as here).
                    let v = cp - 0x10000;
                    let hi = 0xd800 + (v >> 10);
                    let lo = 0xdc00 + (v & 0x3ff);
                    out.push_str(&format!("\\u{hi:04x}\\u{lo:04x}"));
                }
            }
        }
    }
    out
}

pub(crate) fn json_str(s: &str) -> String {
    format!("\"{}\"", json_escape(s))
}

fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

// -- WitnessRecord ------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct WitnessRecord {
    pub ts_url: String,
    /// sha256(bytes.fromhex(checkpoint_digest)).hex() -- TS-derived.
    pub entry_hash: String,
    /// base64-encoded COSE Receipt (COSE_Sign1, CBOR tag 18).
    pub receipt_b64: String,
    pub leaf_index: i64,
    pub tree_size: i64,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub is_stub: bool,
}

impl WitnessRecord {
    /// Canonical JSON matching Python's `WitnessRecord.to_dict()` under
    /// `json.dumps(..., sort_keys=True, separators=(",", ":"))`.
    pub fn canonical_json(&self) -> String {
        let mut fields = vec![
            format!("\"entry_hash\":{}", json_str(&self.entry_hash)),
            format!("\"leaf_index\":{}", self.leaf_index),
            format!("\"receipt_b64\":{}", json_str(&self.receipt_b64)),
            format!("\"tree_size\":{}", self.tree_size),
            format!("\"ts_url\":{}", json_str(&self.ts_url)),
        ];
        if self.is_stub {
            fields.insert(1, "\"is_stub\":true".to_string());
        }
        format!("{{{}}}", fields.join(","))
    }
}

// -- CheckpointRecord ------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CheckpointRecord {
    pub v: u32,
    pub kind: String,
    pub log_id: String,
    pub mmr_size: u64,
    /// hex: root_from_peaks at mmr_size (32 bytes; 48 in an MMR_SHA384 log).
    pub root: String,
    /// 0 for the first checkpoint.
    pub prev_size: u64,
    /// hex root at prev_size; empty string for the first checkpoint.
    pub prev_root: String,
    /// signer's key id; doubles as peer id in a multi-peer deployment.
    pub key_id: String,
    /// ISO 8601 UTC.
    pub timestamp: String,
    /// hex signature over `digest()`, by the algorithm of the key `key_id`
    /// names (Ed25519, or ML-DSA-65/-87).
    pub signature: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub witnesses: Vec<WitnessRecord>,
}

impl CheckpointRecord {
    /// Canonical JSON over the fields covered by the signature -- matches
    /// Python's `CheckpointRecord.signing_body()` byte-for-byte.
    pub fn signing_body(&self) -> String {
        format!(
            "{{\"key_id\":{},\"kind\":{},\"log_id\":{},\"mmr_size\":{},\"prev_root\":{},\"prev_size\":{},\"root\":{},\"timestamp\":{},\"v\":{}}}",
            json_str(&self.key_id),
            json_str(&self.kind),
            json_str(&self.log_id),
            self.mmr_size,
            json_str(&self.prev_root),
            self.prev_size,
            json_str(&self.root),
            json_str(&self.timestamp),
            self.v,
        )
    }

    /// 64-char lowercase hex: sha256 of the signing body (UTF-8 encoded).
    /// This is what gets registered with the Transparency Service.
    pub fn digest(&self) -> String {
        sha256_hex(self.signing_body().as_bytes())
    }

    /// Canonical JSON of the FULL persisted entry (signing body fields,
    /// `signature`, and `witnesses` alike) -- matches Python's
    /// `CheckpointRecord.to_dict()` under sorted-key canonical JSON.
    pub fn canonical_json(&self) -> String {
        let mut fields = vec![
            format!("\"key_id\":{}", json_str(&self.key_id)),
            format!("\"kind\":{}", json_str(&self.kind)),
            format!("\"log_id\":{}", json_str(&self.log_id)),
            format!("\"mmr_size\":{}", self.mmr_size),
            format!("\"prev_root\":{}", json_str(&self.prev_root)),
            format!("\"prev_size\":{}", self.prev_size),
            format!("\"root\":{}", json_str(&self.root)),
            format!("\"signature\":{}", json_str(&self.signature)),
            format!("\"timestamp\":{}", json_str(&self.timestamp)),
            format!("\"v\":{}", self.v),
        ];
        if !self.witnesses.is_empty() {
            let ws: Vec<String> = self.witnesses.iter().map(|w| w.canonical_json()).collect();
            fields.push(format!("\"witnesses\":[{}]", ws.join(",")));
        }
        format!("{{{}}}", fields.join(","))
    }

    /// 64-char lowercase hex: sha256 of the FULL persisted entry. This --
    /// not `digest()` -- is the value a checkpoint's own ledger stamp
    /// commits to the MMR as (matches Python's `entry_digest()`).
    pub fn entry_digest(&self) -> String {
        sha256_hex(self.canonical_json().as_bytes())
    }

    /// Verify `signature` using ONLY this record -- no live signer, no
    /// network. Reconstructs the Ed25519 public key straight from `key_id`
    /// (raw public key, hex-encoded) and verifies `signature` over
    /// `digest()`. Never panics -- any malformed input is a verification
    /// failure. An ML-DSA record's `key_id` is a thumbprint, not a key, so
    /// it fails here: verify it with [`Self::verify_signature_with_keys`].
    pub fn verify_signature_offline(&self) -> bool {
        (|| -> Option<bool> {
            let key_bytes: [u8; 32] = hex::decode(&self.key_id).ok()?.try_into().ok()?;
            let sig_bytes: [u8; 64] = hex::decode(&self.signature).ok()?.try_into().ok()?;
            Some(verify_ed25519(
                &key_bytes,
                self.digest().as_bytes(),
                &sig_bytes,
            ))
        })()
        .unwrap_or(false)
    }

    /// Verify `signature` over `digest()` under a key the caller trusts for
    /// this record's `log_id` whose COSE `kid` under its algorithm (the raw
    /// Ed25519 key, or an ML-DSA key's SHA-256 thumbprint) is `key_id`, the
    /// same match [`verify_checkpoint_cose_with_keys`] makes. An empty
    /// slice trusts nothing. Never panics.
    pub fn verify_signature_with_keys(&self, keys: &[TrustedKey]) -> bool {
        self.verify_signature_with_profile(keys, SignatureProfile::Default)
    }

    /// [`Self::verify_signature_with_keys`] under `profile`: under CNSA 2.0
    /// only an ML-DSA-87 key whose SHA-384 thumbprint is `key_id` covers the
    /// record, and its `root` and `prev_root` are MMR_SHA384 roots (96 hex
    /// digits). Never panics.
    pub fn verify_signature_with_profile(
        &self,
        keys: &[TrustedKey],
        profile: SignatureProfile,
    ) -> bool {
        let (Ok(kid), Ok(signature)) = (hex::decode(&self.key_id), hex::decode(&self.signature))
        else {
            return false;
        };
        if profile != SignatureProfile::Default && check_record_widths(self, profile).is_err() {
            return false;
        }
        let digest = self.digest();
        keys.iter()
            .filter(|key| key.log_id == self.log_id)
            .any(|key| {
                key_algs(&key.public_key).is_some_and(|algs| {
                    algs.iter().any(|&alg| {
                        profile.accepts(alg)
                            && key_id(&key.public_key, alg, profile) == kid
                            && verify_signature(&key.public_key, alg, digest.as_bytes(), &signature)
                    })
                })
            })
    }
}

/// Sign `cp`'s digest with `signer` and return the hex signature to store
/// in `CheckpointRecord.signature` -- the producer-side counterpart to
/// [`CheckpointRecord::verify_signature_with_keys`] (or, for Ed25519 alone,
/// `verify_signature_offline`). Fallible: a host-backed signer (KMS, a
/// remote Nostr extension) can refuse or fail to reach the key.
pub fn try_sign_checkpoint_digest(
    cp: &CheckpointRecord,
    signer: &dyn CheckpointSigner,
) -> Result<String, SignerError> {
    let profile = signer.profile();
    if profile != SignatureProfile::Default {
        check_record_widths(cp, profile).map_err(SignerError::Failed)?;
        if !profile.accepts(signer.algorithm()) {
            return Err(SignerError::Failed(format!(
                "signer algorithm {} is not accepted by the {profile:?} profile",
                signer.algorithm()
            )));
        }
    }
    let sig = signer.sign(cp.digest().as_bytes())?;
    check_signature_len(signer.algorithm(), &sig)?;
    Ok(hex::encode(sig.0))
}

/// A record of a log under `profile` names its roots with the log hash's
/// width (96 hex digits under CNSA 2.0; `prev_root` empty for a first
/// checkpoint) and its `key_id` with the thumbprint's. The digest the record
/// signs stays SHA-256 of its signing body. The default profile keeps the
/// record rules it always had.
fn check_record_widths(cp: &CheckpointRecord, profile: SignatureProfile) -> Result<(), String> {
    let width = 2 * profile.log_hash().size();
    if cp.root.len() != width || !(cp.prev_root.is_empty() || cp.prev_root.len() == width) {
        return Err(format!(
            "commitment-length: a {} log's roots are {width} hexadecimal digits",
            profile.log_hash()
        ));
    }
    if cp.key_id.len() != width {
        return Err(format!(
            "the {profile:?} profile's key_id is {width} hexadecimal digits"
        ));
    }
    Ok(())
}

/// A checkpoint cut by [`cut_checkpoint`]: the record, with an empty
/// `signature` (a caller that keeps the JSON record signs it with
/// [`try_sign_checkpoint_digest`]; a record with an empty signature is never
/// to be stored or served), and its COSE wire statement, or why the
/// statement could not be built. Each caller decides what a statement
/// failure means for it (a runner refuses to commit; a store may keep the
/// JSON record and note the error).
#[derive(Debug)]
pub struct CutCheckpoint {
    pub record: CheckpointRecord,
    pub statement: Result<Vec<u8>, CheckpointError>,
}

/// Cut the checkpoint of the MMR held by `nodes` at `size` nodes, extending
/// the one at `prev_size` nodes (0 for the first): the record (`v` 1, kind
/// `mmr_checkpoint`, `log_id`, the root, the previous root, the signer's key
/// id, `timestamp`), and its COSE statement, signed by `signer`, with the
/// peaks, the previous peaks and, when the log grew (`0 < prev_size <
/// size`), the consistency proof from `prev_size`.
/// Whether `prev_size`'s root is the one the previous checkpoint recorded is
/// the caller's to check. The one implementation of the cut, over any node
/// store, for the runner here and for stores elsewhere.
pub fn cut_checkpoint(
    nodes: &(impl LogNodeReader + ?Sized),
    size: u64,
    prev_size: u64,
    log_id: &str,
    timestamp: &str,
    signer: &dyn CheckpointSigner,
) -> Result<CutCheckpoint, CheckpointError> {
    cut(nodes, size, prev_size, log_id, timestamp, signer, false)
}

/// [`cut_checkpoint`] writing its statement in the draft -01 claim form, as
/// [`checkpoint_to_cose_legacy`] does: each commitment a CBOR array of peaks
/// and the consistency proof a map. The record, the checks and the errors
/// are `cut_checkpoint`'s. Only for a writer that keeps the -01 form for a
/// consumer that reads only -01 (the AAC interop profiles v0 to v2); a new
/// writer uses `cut_checkpoint`, which writes the current form.
pub fn cut_checkpoint_legacy(
    nodes: &(impl LogNodeReader + ?Sized),
    size: u64,
    prev_size: u64,
    log_id: &str,
    timestamp: &str,
    signer: &dyn CheckpointSigner,
) -> Result<CutCheckpoint, CheckpointError> {
    cut(nodes, size, prev_size, log_id, timestamp, signer, true)
}

/// Draft -06: `iss` and `sub` are non-empty, and both are the log id.
const EMPTY_LOG_ID: &str =
    "the checkpoint log_id is empty: set a non-empty log_id (iss and sub are non-empty). \
     A log named after an empty one is a new log identity, with no continuity from the empty-named checkpoints, which stay malformed";

fn cut(
    nodes: &(impl LogNodeReader + ?Sized),
    size: u64,
    prev_size: u64,
    log_id: &str,
    timestamp: &str,
    signer: &dyn CheckpointSigner,
    legacy: bool,
) -> Result<CutCheckpoint, CheckpointError> {
    if log_id.is_empty() {
        return Err(CheckpointError::Invalid(EMPTY_LOG_ID.into()));
    }
    let hash = nodes.log_hash();
    let peak_hashes = |size: u64| -> Result<Vec<Vec<u8>>, CheckpointError> {
        if size > nodes.node_count() {
            return Err(CheckpointError::Invalid(format!(
                "the node store holds {} nodes, not {size}",
                nodes.node_count()
            )));
        }
        let positions = crate::mmr::peaks(size)
            .map_err(|e| CheckpointError::Invalid(format!("MMR size {size}: {e}")))?;
        Ok(positions.into_iter().map(|p| nodes.node_bytes(p)).collect())
    };
    if prev_size > size {
        return Err(CheckpointError::Invalid(format!(
            "the previous size {prev_size} is past {size}"
        )));
    }
    let peaks = peak_hashes(size)?;
    let prev_peaks = if prev_size > 0 {
        Some(peak_hashes(prev_size)?)
    } else {
        None
    };
    // -02 carries a proof only when the log grew from a non-empty prior; a
    // checkpoint that did not grow (`prev_size == size`) carries none.
    let proof = if prev_size > 0 && prev_size < size {
        Some(
            consistency_proof_in(nodes, prev_size, size)
                .map_err(|e| CheckpointError::Invalid(format!("consistency proof: {e}")))?,
        )
    } else {
        None
    };
    let record = CheckpointRecord {
        v: 1,
        kind: "mmr_checkpoint".to_string(),
        log_id: log_id.to_string(),
        mmr_size: size,
        root: hex::encode(hash.root_from_peaks(&peaks)),
        prev_size,
        prev_root: prev_peaks
            .as_deref()
            .map_or_else(String::new, |p| hex::encode(hash.root_from_peaks(p))),
        key_id: signer.key_id(),
        timestamp: timestamp.to_string(),
        signature: String::new(),
        witnesses: Vec::new(),
    };
    let statement = to_cose(
        &record,
        signer,
        &peaks,
        prev_peaks.as_deref(),
        proof.as_ref(),
        None,
        legacy,
    );
    Ok(CutCheckpoint { record, statement })
}

/// A signature whose length is not the one its algorithm fixes (64, 3309 or
/// 4627 bytes) is the signer's fault: refuse it rather than write a
/// statement no verifier accepts.
fn check_signature_len(alg: i64, signature: &Signature) -> Result<(), SignerError> {
    match signature_len(alg.into()) {
        Some(len) if len == signature.0.len() => Ok(()),
        Some(len) => Err(SignerError::Failed(format!(
            "signer algorithm {alg} needs a {len}-byte signature, not {} bytes",
            signature.0.len()
        ))),
        None => Err(SignerError::Failed(format!(
            "signer algorithm {alg} is not -8, -19, -49 or -50"
        ))),
    }
}

/// Back-compat convenience over `try_sign_checkpoint_digest` for the common
/// case -- a local `ed25519_dalek::SigningKey`, which never fails to sign.
/// Panics if `signer` does fail; callers of a fallible signer should use
/// `try_sign_checkpoint_digest` directly instead.
pub fn sign_checkpoint_digest(cp: &CheckpointRecord, signer: &dyn CheckpointSigner) -> String {
    try_sign_checkpoint_digest(cp, signer).expect("checkpoint signing failed")
}

// -- COSE wire form -----------------------------------------------------

/// Pending IANA media-type registration.
pub const CLL_CHECKPOINT_CONTENT_TYPE: &str = "application/cll-checkpoint+cbor";

/// The CBOR claims map's `kind` value -- the CLL I-D SS3 spec name, always
/// written on encode regardless of the internal `CheckpointRecord.kind`
/// value (which stays `"mmr_checkpoint"`).
pub const WIRE_KIND: &str = "cll-checkpoint";

const HDR_CWT_CLAIMS: i64 = 15; // RFC 9597 SS2 ("CWT Claims") -- NOT label 13 (kcwt)
const CWT_ISS: i64 = 1;
const CWT_SUB: i64 = 2;

/// The node `h` names in a log of the hash `hash`: [`LogHash::size`] bytes.
fn hex_node(hash: LogHash, h: &str, what: &str) -> Result<Vec<u8>, CheckpointError> {
    let bytes = hex::decode(h).map_err(|e| invalid(format!("{what} is not valid hex: {e}")))?;
    if bytes.len() != hash.size() {
        return Err(invalid(format!(
            "{what} must be {} bytes (a {hash} log)",
            hash.size()
        )));
    }
    Ok(bytes)
}

fn to_nodes<P: AsRef<[u8]>>(peaks: &[P]) -> Vec<Vec<u8>> {
    peaks.iter().map(|peak| peak.as_ref().to_vec()).collect()
}

fn consistency_proof_to_cbor(
    p: &ConsistencyProof,
    hash: LogHash,
) -> Result<CborValue, CheckpointError> {
    let old_peaks: Vec<CborValue> = p
        .old_peaks
        .iter()
        .map(|h| hex_node(hash, h, "old_peaks element").map(CborValue::from))
        .collect::<Result<_, _>>()?;
    let witness: Vec<CborValue> = p
        .witness
        .iter()
        .map(|w| -> Result<CborValue, CheckpointError> {
            let elems: Vec<CborValue> = w
                .iter()
                .map(|h| hex_node(hash, h, "witness element").map(CborValue::from))
                .collect::<Result<_, _>>()?;
            Ok(CborValue::Array(elems))
        })
        .collect::<Result<_, _>>()?;
    let new_peaks: Vec<CborValue> = p
        .new_peaks
        .iter()
        .map(|h| hex_node(hash, h, "new_peaks element").map(CborValue::from))
        .collect::<Result<_, _>>()?;

    Ok(CborValue::Map(vec![
        (CborValue::from("size_a"), CborValue::from(p.size_a)),
        (CborValue::from("size_b"), CborValue::from(p.size_b)),
        (CborValue::from("old_peaks"), CborValue::Array(old_peaks)),
        (CborValue::from("witness"), CborValue::Array(witness)),
        (CborValue::from("new_peaks"), CborValue::Array(new_peaks)),
    ]))
}

/// The draft -04 `consistency_proof` claim value: a byte string holding
/// `[size_a, size_b, consistency-paths, right-peaks]`. The paths are the
/// proof's per-old-peak witnesses and the right peaks the new peaks no path
/// reaches, so the package's own proof maps onto it without loss.
fn consistency_proof_to_wire(
    p: &ConsistencyProof,
    hash: LogHash,
) -> Result<Vec<u8>, CheckpointError> {
    let covered = crate::mmr::covered_new_peaks(p.size_a, p.size_b)
        .map_err(|e| invalid(format!("consistency_proof: {e}")))?;
    if covered > p.new_peaks.len() {
        return Err(invalid(
            "consistency_proof covers more peaks than the new log has",
        ));
    }
    let nodes = |hexes: &[String], what: &str| -> Result<Vec<CborValue>, CheckpointError> {
        hexes
            .iter()
            .map(|h| hex_node(hash, h, what).map(CborValue::from))
            .collect()
    };
    let paths = p
        .witness
        .iter()
        .map(|w| nodes(w, "witness element").map(CborValue::Array))
        .collect::<Result<Vec<_>, _>>()?;
    let right = nodes(&p.new_peaks[covered..], "new_peaks element")?;
    let mut out = Vec::new();
    coset::cbor::ser::into_writer(
        &CborValue::Array(vec![
            CborValue::from(p.size_a),
            CborValue::from(p.size_b),
            CborValue::Array(paths),
            CborValue::Array(right),
        ]),
        &mut out,
    )
    .map_err(|e| CheckpointError::Cbor(format!("{e:?}")))?;
    Ok(out)
}

/// Reads a draft -04 `consistency_proof` value back into the package's proof,
/// given the peaks of the two commitments it bridges. The bytes must be the
/// one deterministic encoding of the array, and the right peaks must be the
/// new peaks no path reaches.
fn consistency_proof_from_wire(
    bytes: &[u8],
    hash: LogHash,
    old_peaks: &[Vec<u8>],
    new_peaks: &[Vec<u8>],
) -> Result<ConsistencyProof, CheckpointError> {
    let value: CborValue = coset::cbor::de::from_reader(bytes)
        .map_err(|_| invalid("consistency_proof is not valid CBOR"))?;
    let mut again = Vec::new();
    coset::cbor::ser::into_writer(&value, &mut again)
        .map_err(|e| CheckpointError::Cbor(format!("{e:?}")))?;
    if again != bytes {
        return Err(invalid(
            "consistency_proof is not deterministically encoded",
        ));
    }
    let parts = value
        .as_array()
        .filter(|a| a.len() == 4)
        .ok_or_else(|| invalid("consistency_proof is not a four-element array"))?;
    let size = |v: &CborValue, what: &str| -> Result<u64, CheckpointError> {
        v.as_integer()
            .and_then(|i| u64::try_from(i).ok())
            .ok_or_else(|| {
                invalid(format!(
                    "consistency_proof {what} is not an unsigned integer"
                ))
            })
    };
    let node = |v: &CborValue| -> Result<Vec<u8>, CheckpointError> {
        v.as_bytes()
            .filter(|b| b.len() == hash.size())
            .cloned()
            .ok_or_else(|| {
                invalid(format!(
                    "consistency_proof node is not {} bytes (a {hash} log)",
                    hash.size()
                ))
            })
    };
    let paths = parts[2]
        .as_array()
        .ok_or_else(|| invalid("consistency_proof paths is not an array"))?;
    let witness = paths
        .iter()
        .map(|path| {
            path.as_array()
                .ok_or_else(|| invalid("consistency_proof path is not an array"))?
                .iter()
                .map(|n| node(n).map(hex::encode))
                .collect::<Result<Vec<_>, _>>()
        })
        .collect::<Result<Vec<_>, _>>()?;
    let right = parts[3]
        .as_array()
        .ok_or_else(|| invalid("consistency_proof right-peaks is not an array"))?
        .iter()
        .map(node)
        .collect::<Result<Vec<_>, _>>()?;
    let (size_a, size_b) = (size(&parts[0], "size_a")?, size(&parts[1], "size_b")?);
    let covered = crate::mmr::covered_new_peaks(size_a, size_b)
        .map_err(|e| invalid(format!("consistency_proof: {e}")))?;
    if covered > new_peaks.len() || right != new_peaks[covered..] {
        return Err(invalid(
            "consistency_proof right-peaks are not the new peaks no path reaches",
        ));
    }
    Ok(ConsistencyProof {
        v: 1,
        kind: "consistency".to_string(),
        size_a,
        size_b,
        old_peaks: old_peaks.iter().map(hex::encode).collect(),
        witness,
        new_peaks: new_peaks.iter().map(hex::encode).collect(),
    })
}

fn consistency_proof_from_cbor(v: &CborValue) -> Result<ConsistencyProof, CheckpointError> {
    let map = v
        .as_map()
        .ok_or_else(|| invalid("consistency_proof claim is not a map"))?;
    let get = |key: &str| -> Option<&CborValue> {
        map.iter()
            .find_map(|(k, v)| (k.as_text() == Some(key)).then_some(v))
    };
    let size_a = get("size_a")
        .and_then(CborValue::as_integer)
        .ok_or_else(|| invalid("consistency_proof missing size_a"))?;
    let size_b = get("size_b")
        .and_then(CborValue::as_integer)
        .ok_or_else(|| invalid("consistency_proof missing size_b"))?;
    let old_peaks_v = get("old_peaks")
        .and_then(CborValue::as_array)
        .ok_or_else(|| invalid("consistency_proof missing old_peaks"))?;
    let witness_v = get("witness")
        .and_then(CborValue::as_array)
        .ok_or_else(|| invalid("consistency_proof missing witness"))?;
    let new_peaks_v = get("new_peaks")
        .and_then(CborValue::as_array)
        .ok_or_else(|| invalid("consistency_proof missing new_peaks"))?;

    let to_hex = |v: &CborValue| -> Result<String, CheckpointError> {
        v.as_bytes()
            .map(hex::encode)
            .ok_or_else(|| invalid("expected a byte string"))
    };

    let old_peaks: Vec<String> = old_peaks_v.iter().map(to_hex).collect::<Result<_, _>>()?;
    let new_peaks: Vec<String> = new_peaks_v.iter().map(to_hex).collect::<Result<_, _>>()?;
    let witness: Vec<Vec<String>> = witness_v
        .iter()
        .map(|w| {
            w.as_array()
                .ok_or_else(|| invalid("witness element is not an array"))?
                .iter()
                .map(to_hex)
                .collect::<Result<Vec<_>, _>>()
        })
        .collect::<Result<_, _>>()?;

    Ok(ConsistencyProof {
        v: 1,
        kind: "consistency".to_string(),
        // A cast would wrap a negative integer onto a real size.
        size_a: u64::try_from(size_a)
            .map_err(|_| invalid("consistency_proof size_a is not an unsigned integer"))?,
        size_b: u64::try_from(size_b)
            .map_err(|_| invalid("consistency_proof size_b is not an unsigned integer"))?,
        old_peaks,
        witness,
        new_peaks,
    })
}

/// Build the CBOR claims map (I-D SS3 field names) for `cp` -- the payload
/// `checkpoint_to_cose` wraps in a COSE_Sign1 envelope. Pure translation,
/// no signing.
///
/// `new_peak_hashes` is the MMR's own peak-hash list at `cp.mmr_size` --
/// the `commitment` claim is `commitment_object(new_peak_hashes)`, NOT
/// `cp.root` (the wire form's commitment is the MMRIVER-conformant peak
/// list, independently reproducible by any conformant tool; the bagged
/// root is this crate's own internal fold, derived FROM it on both encode
/// and decode). `prev_peak_hashes` is the same for `cp.prev_size`
/// (required exactly when `cp.prev_size > 0`).
///
/// Errors if either peak list does not bag (`root_from_peaks`) to
/// `cp.root`/`cp.prev_root` respectively, if `consistency_proof` does
/// not span exactly `(cp.prev_size, cp.mmr_size)`, or if a checkpoint that
/// did not grow (`0 < cp.prev_size == cp.mmr_size`) has peaks that differ
/// from its previous peaks.
pub fn encode_checkpoint_claims(
    cp: &CheckpointRecord,
    new_peak_hashes: &[Hash],
    prev_peak_hashes: Option<&[Hash]>,
    consistency_proof: Option<&ConsistencyProof>,
    cadence_seconds: Option<i64>,
) -> Result<Vec<u8>, CheckpointError> {
    encode_claims(
        cp,
        LogHash::Sha256,
        &to_nodes(new_peak_hashes),
        prev_peak_hashes.map(to_nodes).as_deref(),
        consistency_proof,
        cadence_seconds,
        false,
    )
}

/// [`encode_checkpoint_claims`] in the draft -01 form (the commitment as a
/// CBOR array of peaks, the proof as a map). The default writers emit -04;
/// [`checkpoint_to_cose_legacy`] is the supported -01 writer, and this builds
/// its claims, and fixtures for statements stored before the -04 form.
#[doc(hidden)]
pub fn encode_checkpoint_claims_v01(
    cp: &CheckpointRecord,
    new_peak_hashes: &[Hash],
    prev_peak_hashes: Option<&[Hash]>,
    consistency_proof: Option<&ConsistencyProof>,
    cadence_seconds: Option<i64>,
) -> Result<Vec<u8>, CheckpointError> {
    encode_claims(
        cp,
        LogHash::Sha256,
        &to_nodes(new_peak_hashes),
        prev_peak_hashes.map(to_nodes).as_deref(),
        consistency_proof,
        cadence_seconds,
        true,
    )
}

#[allow(clippy::too_many_arguments)]
fn encode_claims(
    cp: &CheckpointRecord,
    hash: LogHash,
    new_peak_hashes: &[Vec<u8>],
    prev_peak_hashes: Option<&[Vec<u8>]>,
    consistency_proof: Option<&ConsistencyProof>,
    cadence_seconds: Option<i64>,
    legacy: bool,
) -> Result<Vec<u8>, CheckpointError> {
    let commit = |peaks: &[Vec<u8>]| {
        if legacy {
            crate::mmr::commitment_object_of(peaks)
        } else {
            peaks.concat()
        }
    };
    if let Some(p) = consistency_proof {
        if p.size_a != cp.prev_size || p.size_b != cp.mmr_size {
            return Err(invalid(format!(
                "consistency_proof spans ({}, {}) but checkpoint is (prev_size={}, mmr_size={})",
                p.size_a, p.size_b, cp.prev_size, cp.mmr_size
            )));
        }
    }

    let expected_root = hex_node(hash, &cp.root, "cp.root")?;
    if hash.root_from_peaks(new_peak_hashes) != expected_root {
        return Err(invalid(
            "new_peak_hashes do not bag (root_from_peaks) to cp.root -- pass the SAME peak set \
             this checkpoint's own root was computed from",
        ));
    }

    let prev_commitment: Vec<u8> = if cp.prev_size > 0 {
        let prev_peaks = prev_peak_hashes.ok_or_else(|| {
            invalid(format!(
                "checkpoint has prev_size={} > 0 but no prev_peak_hashes was supplied",
                cp.prev_size
            ))
        })?;
        let expected_prev_root = hex_node(hash, &cp.prev_root, "cp.prev_root")?;
        if hash.root_from_peaks(prev_peaks) != expected_prev_root {
            return Err(invalid(
                "prev_peak_hashes do not bag (root_from_peaks) to cp.prev_root -- pass the SAME \
                 peak set the prior checkpoint's own root was computed from",
            ));
        }
        // -02 check 7: a checkpoint that did not grow commits to the same
        // accumulator it extends.
        if cp.prev_size == cp.mmr_size && prev_peaks != new_peak_hashes {
            return Err(invalid(format!(
                "checkpoint has prev_size == mmr_size == {} but its peaks differ from the \
                 previous peaks",
                cp.mmr_size
            )));
        }
        commit(prev_peaks)
    } else {
        Vec::new()
    };

    let mut claims: Vec<(CborValue, CborValue)> = vec![
        (CborValue::from("kind"), CborValue::from(WIRE_KIND)),
        (CborValue::from("log_size"), CborValue::from(cp.mmr_size)),
        (
            CborValue::from("commitment"),
            CborValue::from(commit(new_peak_hashes)),
        ),
        (CborValue::from("prev_size"), CborValue::from(cp.prev_size)),
        (
            CborValue::from("prev_commitment"),
            CborValue::from(prev_commitment),
        ),
        (
            CborValue::from("issued_at"),
            CborValue::from(cp.timestamp.clone()),
        ),
    ];
    if let Some(c) = cadence_seconds {
        claims.push((CborValue::from("cadence"), CborValue::from(c)));
    }
    if let Some(p) = consistency_proof {
        claims.push((
            CborValue::from("consistency_proof"),
            if legacy {
                // The -01 map repeats both peak lists, so they must be the
                // checkpoint's own: a proof naming other peaks would sign a
                // statement that no verifier accepts.
                let peaks_of =
                    |hexes: &[String], what: &str| -> Result<Vec<Vec<u8>>, CheckpointError> {
                        hexes.iter().map(|h| hex_node(hash, h, what)).collect()
                    };
                if Some(peaks_of(&p.old_peaks, "old_peaks element")?.as_slice()) != prev_peak_hashes
                    || peaks_of(&p.new_peaks, "new_peaks element")?.as_slice() != new_peak_hashes
                {
                    return Err(invalid(
                        "consistency_proof old_peaks and new_peaks are not the checkpoint's own \
                         previous and new peaks",
                    ));
                }
                consistency_proof_to_cbor(p, hash)?
            } else {
                CborValue::from(consistency_proof_to_wire(p, hash)?)
            },
        ));
    }

    let mut out = Vec::new();
    coset::cbor::ser::into_writer(&canonical(CborValue::Map(claims))?, &mut out)
        .map_err(|e| CheckpointError::Cbor(format!("{e:?}")))?;
    Ok(out)
}

/// `value` in RFC 8949 §4.2.1 deterministic order: every map's entries,
/// at every depth, sorted by the bytewise order of their keys' encodings
/// (for the short text keys here: shorter first, then lexical). The claims
/// map is the signed payload, so its bytes must be the same in every
/// implementation; verifiers that require deterministic encoding (the
/// TypeScript one in `ts/`)
/// refuse any other order. Integers and lengths are already encoded in
/// their shortest form by the serializer.
fn canonical(value: CborValue) -> Result<CborValue, CheckpointError> {
    Ok(match value {
        CborValue::Map(entries) => {
            let mut keyed = entries
                .into_iter()
                .map(|(k, v)| {
                    let mut key_bytes = Vec::new();
                    coset::cbor::ser::into_writer(&k, &mut key_bytes)
                        .map_err(|e| CheckpointError::Cbor(format!("{e:?}")))?;
                    Ok((key_bytes, k, canonical(v)?))
                })
                .collect::<Result<Vec<_>, CheckpointError>>()?;
            keyed.sort_by(|a, b| a.0.cmp(&b.0));
            CborValue::Map(keyed.into_iter().map(|(_, k, v)| (k, v)).collect())
        }
        CborValue::Array(items) => {
            CborValue::Array(items.into_iter().map(canonical).collect::<Result<_, _>>()?)
        }
        CborValue::Tag(tag, inner) => CborValue::Tag(tag, Box::new(canonical(*inner)?)),
        other => other,
    })
}

/// Serialize `cp` as a COSE_Sign1 statement over the CBOR claims map,
/// signed by `signer` -- the wire form for the two stranger-facing moments
/// (witness registration, bundle embedding).
///
/// Follows CLL -02 checks 6-8: a `consistency_proof` is required exactly
/// when the log grew from a non-empty prior (`0 < prev_size < mmr_size`),
/// and refused on a first checkpoint (`prev_size == 0`) and on one that did
/// not grow (`prev_size == mmr_size`), whose peaks must equal the previous
/// peaks.
pub fn checkpoint_to_cose(
    cp: &CheckpointRecord,
    signer: &dyn CheckpointSigner,
    new_peak_hashes: &[Hash],
    prev_peak_hashes: Option<&[Hash]>,
    consistency_proof: Option<&ConsistencyProof>,
    cadence_seconds: Option<i64>,
) -> Result<Vec<u8>, CheckpointError> {
    to_cose(
        cp,
        signer,
        &to_nodes(new_peak_hashes),
        prev_peak_hashes.map(to_nodes).as_deref(),
        consistency_proof,
        cadence_seconds,
        false,
    )
}

/// [`checkpoint_to_cose`] with peaks of any log hash, for a signer of any
/// profile: under CNSA 2.0 each peak is 48 bytes (MMR_SHA384) and `cp.root`
/// and `cp.prev_root` are SHA-384 roots. Peaks that are not the width of the
/// signer's profile's log hash are refused before the signer is called
/// (`commitment-length`).
pub fn checkpoint_to_cose_peaks(
    cp: &CheckpointRecord,
    signer: &dyn CheckpointSigner,
    new_peaks: &[Vec<u8>],
    prev_peaks: Option<&[Vec<u8>]>,
    consistency_proof: Option<&ConsistencyProof>,
    cadence_seconds: Option<i64>,
) -> Result<Vec<u8>, CheckpointError> {
    to_cose(
        cp,
        signer,
        new_peaks,
        prev_peaks,
        consistency_proof,
        cadence_seconds,
        false,
    )
}

/// [`checkpoint_to_cose`] writing the draft -01 claim form: each commitment a
/// CBOR array of peaks and the consistency proof a map, as Python's
/// `checkpoint_to_cose(..., legacy=True)` does. The claims differ, and an
/// Ed25519 statement names EdDSA (-8) where [`checkpoint_to_cose`] writes -19;
/// the checks are the same. For a consumer that accepts only the -01 form (the
/// AAC interop profiles v0 to v2).
pub fn checkpoint_to_cose_legacy(
    cp: &CheckpointRecord,
    signer: &dyn CheckpointSigner,
    new_peak_hashes: &[Hash],
    prev_peak_hashes: Option<&[Hash]>,
    consistency_proof: Option<&ConsistencyProof>,
    cadence_seconds: Option<i64>,
) -> Result<Vec<u8>, CheckpointError> {
    to_cose(
        cp,
        signer,
        &to_nodes(new_peak_hashes),
        prev_peak_hashes.map(to_nodes).as_deref(),
        consistency_proof,
        cadence_seconds,
        true,
    )
}

fn to_cose(
    cp: &CheckpointRecord,
    signer: &dyn CheckpointSigner,
    new_peak_hashes: &[Vec<u8>],
    prev_peak_hashes: Option<&[Vec<u8>]>,
    consistency_proof: Option<&ConsistencyProof>,
    cadence_seconds: Option<i64>,
    legacy: bool,
) -> Result<Vec<u8>, CheckpointError> {
    if cp.log_id.is_empty() {
        return Err(invalid(EMPTY_LOG_ID));
    }
    // The signer's profile fixes the log hash: peaks of the other hash are
    // refused before anything is signed, as -05 check 4 refuses such a
    // statement (`commitment-length`), and so is an algorithm the profile
    // does not accept.
    let profile = signer.profile();
    let hash = profile.log_hash();
    if new_peak_hashes
        .iter()
        .chain(prev_peak_hashes.into_iter().flatten())
        .any(|peak| peak.len() != hash.size())
    {
        return Err(invalid(format!(
            "commitment-length: the signer's profile writes {hash} logs, whose peaks are {} bytes",
            hash.size()
        )));
    }
    if !profile.accepts(signer.algorithm()) {
        return Err(invalid(format!(
            "signer algorithm {} is not accepted by the {profile:?} profile",
            signer.algorithm()
        )));
    }
    if !is_issued_at(&cp.timestamp) {
        return Err(invalid("checkpoint timestamp is not an RFC 3339 date-time"));
    }
    let grew = cp.prev_size > 0 && cp.prev_size < cp.mmr_size;
    if grew && consistency_proof.is_none() {
        return Err(invalid(format!(
            "checkpoint at mmr_size={} has prev_size={} > 0 but no consistency_proof was supplied",
            cp.mmr_size, cp.prev_size
        )));
    }
    if consistency_proof.is_some() && cp.prev_size == 0 {
        return Err(invalid(
            "checkpoint has no prior (prev_size == 0) but a consistency_proof was supplied",
        ));
    }
    if consistency_proof.is_some() && cp.prev_size == cp.mmr_size {
        return Err(invalid(format!(
            "checkpoint did not grow (prev_size == mmr_size == {}) but a consistency_proof was \
             supplied",
            cp.mmr_size
        )));
    }

    let payload = encode_claims(
        cp,
        hash,
        new_peak_hashes,
        prev_peak_hashes,
        consistency_proof,
        cadence_seconds,
        legacy,
    )?;

    // -02: `sub` is one value per log, never per checkpoint.
    let subject = cp.log_id.clone();
    let claims_hdr = CborValue::Map(vec![
        (CborValue::from(CWT_ISS), CborValue::from(cp.log_id.clone())),
        (CborValue::from(CWT_SUB), CborValue::from(subject)),
    ]);

    let kid_bytes = hex::decode(signer.key_id())
        .map_err(|e| invalid(format!("signer key_id is not valid hex: {e}")))?;

    // The -01 form's consumers read nothing newer than EdDSA (-8), which names
    // the same Ed25519 signature.
    let alg = match signer.algorithm() {
        ALG_ED25519 if legacy => ALG_EDDSA,
        alg => alg,
    };
    let cose_alg = match alg {
        ALG_EDDSA => iana::Algorithm::EdDSA,
        ALG_ED25519 => iana::Algorithm::Ed25519,
        ALG_ML_DSA_65 => iana::Algorithm::ML_DSA_65,
        ALG_ML_DSA_87 => iana::Algorithm::ML_DSA_87,
        other => {
            return Err(invalid(format!(
                "signer algorithm {other} is not -8, -19, -49 or -50"
            )))
        }
    };
    let protected = HeaderBuilder::new()
        .algorithm(cose_alg)
        .content_type(CLL_CHECKPOINT_CONTENT_TYPE.to_string())
        .value(HDR_CWT_CLAIMS, claims_hdr)
        .key_id(kid_bytes)
        .build();

    let sign1 = CoseSign1Builder::new()
        .protected(protected)
        .payload(payload)
        .try_create_signature(b"", |tbs| {
            let signature = signer.sign(tbs)?;
            check_signature_len(alg, &signature)?;
            Ok::<_, SignerError>(signature.0)
        })?
        .build();

    let statement = sign1
        .to_tagged_vec()
        .map_err(|e| CheckpointError::Cbor(format!("{e:?}")))?;
    if statement.len() > MAX_STATEMENT_BYTES {
        return Err(invalid(format!(
            "checkpoint statement is larger than {MAX_STATEMENT_BYTES} bytes"
        )));
    }
    Ok(statement)
}

#[derive(Debug, Clone)]
pub struct DecodedCheckpointCose {
    /// The signed `iss` when the signed `sub` equals it (or has the pre-02
    /// form), otherwise `iss`, U+001F and `sub`. No character is refused, so
    /// two logs can give one `log_id`: compare `(issuer, log_id)`.
    pub log_id: String,
    /// The signed `iss`, whose trusted key signs every log of it.
    pub issuer: String,
    pub mmr_size: u64,
    pub root: String,
    /// The peaks of `commitment` in a MMR_SHA256 log; empty in an
    /// MMR_SHA384 log, whose peaks are in [`Self::peaks`].
    pub new_peak_hashes: Vec<Hash>,
    pub prev_size: u64,
    pub prev_root: String,
    /// The peaks of `prev_commitment` in a MMR_SHA256 log; empty in an
    /// MMR_SHA384 log, whose peaks are in [`Self::prev_peaks`].
    pub prev_peak_hashes: Vec<Hash>,
    /// The log hash the statement was read under: the verifying profile's.
    pub log_hash: LogHash,
    /// The peaks of `commitment`, [`LogHash::size`] bytes each.
    pub peaks: Vec<Vec<u8>>,
    /// The peaks of `prev_commitment`, [`LogHash::size`] bytes each.
    pub prev_peaks: Vec<Vec<u8>>,
    pub timestamp: String,
    pub key_id: String,
    pub cadence_seconds: Option<i64>,
    pub consistency_proof: Option<ConsistencyProof>,
    /// A `cadence` claim is present but is not an unsigned integer up to
    /// 2^53-1. The checkpoint still verifies; a verifier counting Receipts
    /// counts none for it.
    pub cadence_invalid: bool,
    /// The claims are in the draft -01 form, not the current one.
    pub earlier_form: bool,
}

impl DecodedCheckpointCose {
    /// Reconstruct a `CheckpointRecord` from these fields -- `kind` fixed
    /// back to the internal `"mmr_checkpoint"` convention, `signature`
    /// left empty (not recoverable from the COSE envelope alone; the wire
    /// signature is over the CBOR claims, a different message from the
    /// JSON signing body).
    pub fn to_checkpoint_record(&self) -> CheckpointRecord {
        CheckpointRecord {
            v: 1,
            kind: "mmr_checkpoint".to_string(),
            log_id: self.log_id.clone(),
            mmr_size: self.mmr_size,
            root: self.root.clone(),
            prev_size: self.prev_size,
            prev_root: self.prev_root.clone(),
            key_id: self.key_id.clone(),
            timestamp: self.timestamp.clone(),
            signature: String::new(),
            witnesses: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct CoseCheckpointVerification {
    pub ok: bool,
    pub decoded: Option<DecodedCheckpointCose>,
    pub errors: Vec<String>,
    /// [`CLAIMS_NOT_DETERMINISTIC`] when the statement was refused for that
    /// alone and its signature holds under a key that covers it.
    /// [`EARLIER_FORM`] when a default verifier refused a statement only for its
    /// -01 form, and on an `ok` named read of that form. Else `None`.
    pub reason: Option<&'static str>,
}

/// The reason code shared by every library: the signature holds, but the
/// claims map is not in the key order RFC 8949 Section 4.2.1 requires (the only
/// thing wrong with it).
pub const CLAIMS_NOT_DETERMINISTIC: &str = "claims-not-deterministic";

/// The outcome of a statement in the draft -01 claims form whose signature,
/// claims and proof check out: draft -06 does not define that form, so it is
/// not reported verified. [`verify_earlier_form_checkpoint_cose`] reads it.
pub const EARLIER_FORM: &str = "earlier-form";
/// The sentence a reader is shown for [`EARLIER_FORM`].
pub const EARLIER_FORM_SENTENCE: &str = "This checkpoint is in the earlier form of draft -01. Its signature, its claims and any consistency proof it carries are valid, but it is not verified under the current checkpoint format.";

/// What a default verifier reports for `result`: a statement in the -01 form
/// is not `ok` and returns no claims.
fn current_form_only(result: CoseCheckpointVerification) -> CoseCheckpointVerification {
    match &result.decoded {
        Some(decoded) if result.ok && decoded.earlier_form => CoseCheckpointVerification {
            errors: vec![EARLIER_FORM_SENTENCE.to_string()],
            reason: Some(EARLIER_FORM),
            ..Default::default()
        },
        _ => result,
    }
}

/// The named read of a stored checkpoint in the draft -01 form, outside draft
/// -06: every check [`verify_checkpoint_cose_offline`] (`keys` is `None`) or
/// [`verify_checkpoint_cose_with_profile`] makes. An `ok` result has `reason`
/// [`EARLIER_FORM`]; a statement in the current form is not `ok` here. Without
/// `keys`, `profile` must be the default.
pub fn verify_earlier_form_checkpoint_cose(
    cose_bytes: &[u8],
    keys: Option<&[TrustedKey]>,
    profile: SignatureProfile,
) -> CoseCheckpointVerification {
    let mut result = match keys {
        None if profile == SignatureProfile::Default => verify_cose(cose_bytes, None).result,
        keys => {
            let (mut uncovered, mut ml_dsa_key) = (false, None);
            verify_claims(
                cose_bytes,
                Some(keys.unwrap_or_default()),
                &mut uncovered,
                &mut ml_dsa_key,
                profile,
            )
        }
    };
    match &result.decoded {
        Some(decoded) if result.ok && decoded.earlier_form => {
            result.reason = Some(EARLIER_FORM);
            result
        }
        _ if result.ok => CoseCheckpointVerification {
            errors: vec!["the checkpoint is not in the draft -01 form".to_string()],
            ..Default::default()
        },
        _ => result,
    }
}

/// The statement with its unprotected header cut out and an empty one put in
/// its place, or `None` when the header is not one. The header is not signed,
/// so nothing in it is read or reported (the draft lets it carry a witness
/// countersignature), and the COSE decoder, which reads a `crit` or a simple
/// value there, sees it empty. It is read as sent, nesting as deep as the
/// other parts (its own map counted, the tag and array not), as an unknown
/// claim's value is (tags, simple values and integers of any size are accepted
/// and ignored), in any map order, with the map key rule and every encoding
/// rule.
pub(crate) fn with_empty_unprotected(cose_bytes: &[u8]) -> Option<Vec<u8>> {
    let body = cose_bytes.strip_prefix(&[0xd2, 0x84])?;
    let mut reader = Deterministic {
        data: body,
        offset: 0,
        left: 10_000,
        ordered: false,
        int64_only: false,
        opaque_unknown: false,
        opaque: false,
        top: Vec::new(),
    };
    reader.item(2)?;
    let start = reader.offset;
    if body.get(start)? >> 5 != 5 {
        return None;
    }
    reader.opaque = true;
    // The header nests as deep as the other parts, the tag and array not counted.
    reader.item(0)?;
    let mut out = vec![0xd2, 0x84];
    out.extend_from_slice(&body[..start]);
    out.push(0xa0);
    out.extend_from_slice(&body[reader.offset..]);
    Some(out)
}

/// The statement as a tagged COSE_Sign1 whose envelope heads are all in their
/// shortest form, as every library requires. The unprotected header is read
/// as `with_empty_unprotected` says.
fn read_statement(cose_bytes: &[u8]) -> Option<CoseSign1> {
    let emptied = with_empty_unprotected(cose_bytes)?;
    let cose_bytes = emptied.as_slice();
    let sign1 = CoseSign1::from_tagged_slice(cose_bytes).ok()?;
    let byte_string = |value: &[u8]| {
        let mut out = Vec::new();
        coset::cbor::ser::into_writer(&CborValue::Bytes(value.to_vec()), &mut out).ok()?;
        Some(out)
    };
    // Tag 18, then an array of four.
    let mut front = vec![0xd2, 0x84];
    front.extend(byte_string(sign1.protected.original_data.as_deref()?)?);
    let mut back = byte_string(sign1.payload.as_deref()?)?;
    back.extend(byte_string(&sign1.signature)?);
    let unprotected = cose_bytes
        .strip_prefix(front.as_slice())?
        .strip_suffix(back.as_slice())?;
    shortest_map_head(unprotected).then_some(sign1)
}

fn shortest_map_head(data: &[u8]) -> bool {
    let Some((&initial, rest)) = data.split_first() else {
        return false;
    };
    let info = initial & 31;
    match info {
        _ if initial >> 5 != 5 => false,
        0..=23 => true,
        24..=27 => rest.get(..1 << (info - 24)).is_some_and(|raw| {
            raw.iter()
                .fold(0u64, |sum, byte| (sum << 8) | u64::from(*byte))
                >= [24, 1 << 8, 1 << 16, 1 << 32][usize::from(info - 24)]
        }),
        _ => false,
    }
}

/// Verify a COSE-wire checkpoint statement using ONLY the bytes themselves
/// -- no registry, no network, no live MMR reader. Never panics.
///
/// The signing key is read straight from the envelope's own
/// protected-header `kid` (raw 32-byte Ed25519 public key) -- this proves
/// "the holder of this key signed this exact claims map", not who that key
/// belongs to.
///
/// CLL -02 checks 3, 4 and 6-8: `log_size` and `prev_size` must be complete
/// MMR sizes with `prev_size <= log_size`, and each commitment must hold
/// exactly that size's number of peaks. A checkpoint that grew from a
/// non-empty prior (`0 < prev_size < log_size`) must carry a
/// `consistency_proof`, independently re-verified against the claims' OWN
/// `commitment`/`prev_commitment` -- a REAL extension proof, not field
/// equality; without one, continuity would be asserted, not proven. A
/// checkpoint that did not grow (`prev_size == log_size`) must carry no
/// proof and commit to the same peaks as `prev_commitment`.
pub fn verify_checkpoint_cose_offline(cose_bytes: &[u8]) -> CoseCheckpointVerification {
    current_form_only(verify_cose(cose_bytes, None).result)
}

/// [`verify_checkpoint_cose_offline`] under public keys the caller already
/// trusts, Ed25519 (-8, -19) or ML-DSA-65/-87 (-49, -50). The statement
/// verifies only under a key trusted for its own log (the CWT `iss`) whose
/// identifier its `kid` is: there is no fallback to the `kid` itself, for
/// Ed25519 either, and an empty slice trusts nothing. The protected header
/// must be strictly encoded, in any map order: the signature covers its bytes
/// as sent.
pub fn verify_checkpoint_cose_with_keys(
    cose_bytes: &[u8],
    keys: &[TrustedKey],
) -> CoseCheckpointVerification {
    current_form_only(verify_cose(cose_bytes, Some(keys)).result)
}

/// [`verify_checkpoint_cose_with_keys`] under `profile`. Under CNSA 2.0
/// (CLL -05, "Signature Algorithms and Key Identifiers") only ML-DSA-87
/// (-50) is accepted, the `kid` is the key's 48-byte SHA-384 thumbprint, and
/// the log is MMR_SHA384: every commitment holds 48 bytes per peak
/// (`commitment-length`, -05 check 4) and the consistency proof is over
/// SHA-384. The decoded peaks are in [`DecodedCheckpointCose::peaks`].
pub fn verify_checkpoint_cose_with_profile(
    cose_bytes: &[u8],
    keys: &[TrustedKey],
    profile: SignatureProfile,
) -> CoseCheckpointVerification {
    current_form_only(verify_either_form(cose_bytes, keys, profile))
}

/// [] for either claims form: the read of
/// a log's own stored history.
pub(crate) fn verify_either_form(
    cose_bytes: &[u8],
    keys: &[TrustedKey],
    profile: SignatureProfile,
) -> CoseCheckpointVerification {
    let (mut uncovered, mut ml_dsa_key) = (false, None);
    verify_claims(
        cose_bytes,
        Some(keys),
        &mut uncovered,
        &mut ml_dsa_key,
        profile,
    )
}

/// Why a checkpoint statement does or does not verify.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckpointOutcome {
    /// It verifies.
    Verified,
    /// It would verify, but its claims are in the draft -01 form. Its code is
    /// [`EARLIER_FORM`].
    EarlierForm,
    /// It reads as a checkpoint, but no key given covers it, so its signature
    /// was not checked.
    NoCoveringKey,
    /// A covering key's signature does not verify.
    SignatureInvalid,
    /// It fails a check that needs no key (the COSE shape, the protected
    /// header, the claims), whatever keys are given.
    Malformed,
    /// The signature holds under a covering key (the statement's own `kid`
    /// for Ed25519 with no key list), but the claims map is not in the key
    /// order RFC 8949 Section 4.2.1 requires, and that is the only thing wrong
    /// with it. Without a covering key, or with a bad signature, such a
    /// statement is [`Malformed`](Self::Malformed). Its code is
    /// [`CLAIMS_NOT_DETERMINISTIC`].
    ClaimsNotDeterministic,
}

/// Why [`verify_checkpoint_cose_offline`] (`keys` is `None`) or
/// [`verify_checkpoint_cose_with_keys`] would or would not accept a
/// statement. Never panics.
///
/// A covering key is one trusted for the statement's log, for its algorithm,
/// with its `kid` as identifier. With `None`, an Ed25519 statement is checked
/// under the key its `kid` carries and an ML-DSA statement has no covering
/// key. Once a slice is given, even an empty one, the `kid` is never a key by
/// itself.
pub fn checkpoint_outcome(cose_bytes: &[u8], keys: Option<&[TrustedKey]>) -> CheckpointOutcome {
    use CheckpointOutcome::{
        ClaimsNotDeterministic, EarlierForm, Malformed, NoCoveringKey, SignatureInvalid, Verified,
    };
    if cose_bytes.len() > MAX_STATEMENT_BYTES || !is_well_formed(cose_bytes) {
        return Malformed;
    }
    let Some(sign1) = read_statement(cose_bytes) else {
        return Malformed;
    };
    // The algorithm as the offline verifier reads it.
    let Some(alg) = header_alg(&sign1) else {
        return Malformed;
    };
    let kid = &sign1.protected.header.key_id;
    if signature_len(alg) != Some(sign1.signature.len()) || kid.len() != DIGEST_LEN {
        return Malformed;
    }
    let claims = check_claims(&sign1, kid, LogHash::Sha256);
    let order_only = claims.reason.is_some();
    if !claims.ok && !order_only {
        return Malformed;
    }
    // Out of key order, only a statement whose signature holds is named for it;
    // every other outcome is what any statement refused on its claims is.
    let earlier_form = claims.decoded.as_ref().is_some_and(|d| d.earlier_form);
    let named = |outcome| match (order_only, outcome) {
        (false, Verified) if earlier_form => EarlierForm,
        (false, outcome) => outcome,
        (true, Verified) => ClaimsNotDeterministic,
        (true, _) => Malformed,
    };
    // Only a key list can verify ML-DSA, so its rules apply to such a statement
    // even when the caller gave none.
    let keys = match keys {
        Some(keys) => keys,
        None if matches!(alg, -49 | -50) => &[],
        None => {
            let offline = verify_cose(cose_bytes, None).result;
            return named(if offline.ok || offline.reason.is_some() {
                Verified
            } else {
                SignatureInvalid
            });
        }
    };
    // With no keys at all, a statement that passes every check not about a key
    // ends uncovered; one that does not is malformed.
    let mut uncovered = false;
    let _ = verify_trusted_signature(&sign1, &[], &mut uncovered, SignatureProfile::Default);
    if !uncovered {
        return Malformed;
    }
    uncovered = false;
    named(
        match verify_trusted_signature(&sign1, keys, &mut uncovered, SignatureProfile::Default) {
            Ok(_) => Verified,
            Err(_) if uncovered => NoCoveringKey,
            Err(_) => SignatureInvalid,
        },
    )
}

/// The top-level claim names, in wire order, that the Rust 0.2.0 writer
/// (`checkpoint_to_cose`) produced: the six it always writes, then `cadence`
/// when given, then `consistency_proof` when given. Rust 0.1.0 wrote the same
/// prefix, so the same lists cover it.
const RUST_0_2_0_CLAIM_ORDERS: [&[&str]; 4] = [
    &[
        "kind",
        "log_size",
        "commitment",
        "prev_size",
        "prev_commitment",
        "issued_at",
    ],
    &[
        "kind",
        "log_size",
        "commitment",
        "prev_size",
        "prev_commitment",
        "issued_at",
        "cadence",
    ],
    &[
        "kind",
        "log_size",
        "commitment",
        "prev_size",
        "prev_commitment",
        "issued_at",
        "consistency_proof",
    ],
    &[
        "kind",
        "log_size",
        "commitment",
        "prev_size",
        "prev_commitment",
        "issued_at",
        "cadence",
        "consistency_proof",
    ],
];

/// [`checkpoint_outcome`] and one fact more.
///
/// `rust_0_2_0_order` is true only when `outcome` is
/// [`CheckpointOutcome::ClaimsNotDeterministic`] and the claims map's
/// top-level keys are, in wire order, one of the four key lists the Rust 0.2.0
/// writer produced (and earlier Rust releases). True when the claims are in the
/// order the Rust 0.2.0 writer used. It does not show which software wrote the
/// statement, never makes a statement valid, and is not a check to use in
/// place of the outcome.
#[derive(Clone, Debug)]
pub struct CheckpointOutcomeDetail {
    /// What [`checkpoint_outcome`] returns.
    pub outcome: CheckpointOutcome,
    /// Whether a claims-not-deterministic statement's order is the Rust 0.2.0
    /// writer's.
    pub rust_0_2_0_order: bool,
    /// The claims as signed, for [`CheckpointOutcome::ClaimsNotDeterministic`]
    /// only (its signature holds under a covering key and claim order is its
    /// only fault): what a verified statement's reader returns, with
    /// `timestamp` the original signed text. `None` for every other outcome.
    pub claims: Option<DecodedCheckpointCose>,
}

/// [`checkpoint_outcome`], with whether a
/// [`CheckpointOutcome::ClaimsNotDeterministic`] statement's claim order is
/// one the Rust 0.2.0 writer produced. Never panics.
pub fn checkpoint_outcome_detail(
    cose_bytes: &[u8],
    keys: Option<&[TrustedKey]>,
) -> CheckpointOutcomeDetail {
    let outcome = checkpoint_outcome(cose_bytes, keys);
    let mut detail = CheckpointOutcomeDetail {
        outcome,
        rust_0_2_0_order: false,
        claims: None,
    };
    if outcome != CheckpointOutcome::ClaimsNotDeterministic {
        return detail;
    }
    let Some(sign1) = read_statement(cose_bytes) else {
        return detail;
    };
    if let Some(payload) = &sign1.payload {
        detail.rust_0_2_0_order = claim_entries(payload, false)
            .map(|entries| {
                let names: Vec<&str> = entries.into_iter().map(|(name, _)| name).collect();
                RUST_0_2_0_CLAIM_ORDERS.contains(&names.as_slice())
            })
            .unwrap_or(false);
    }
    // The signature held and only the order failed, so the claims read as they
    // do for a verified statement once the order check is dropped.
    detail.claims = check_claims_with(
        &sign1,
        &sign1.protected.header.key_id,
        false,
        LogHash::Sha256,
    )
    .decoded;
    detail
}

/// A public key trusted to sign the checkpoints of one log. Its length gives
/// its algorithm: 32 bytes Ed25519, 1952 ML-DSA-65, 2592 ML-DSA-87; a key of
/// any other length matches no statement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TrustedKey {
    pub log_id: String,
    pub public_key: Vec<u8>,
}

impl TrustedKey {
    /// The `kid` this key carries under COSE algorithm `alg`: the raw key for
    /// Ed25519 (-8 or -19), the SHA-256 COSE Key Thumbprint (RFC 9679) for
    /// ML-DSA-65 (-49) and ML-DSA-87 (-50). `None` when `alg` is not one
    /// this key's length signs with.
    pub fn key_id(&self, alg: i64) -> Option<Vec<u8>> {
        let alg = i128::from(alg);
        key_algs(&self.public_key)
            .is_some_and(|algs| algs.contains(&alg))
            .then(|| key_id(&self.public_key, alg, SignatureProfile::Default))
    }

    /// Whether `signature` over `message` verifies under this key with COSE
    /// algorithm `alg`: Ed25519 strictly, ML-DSA with the empty context.
    /// `message` is the caller's to-be-signed bytes (for a COSE_Sign1, its
    /// Sig_structure). False for an `alg` this key does not sign with or a
    /// signature of the wrong length.
    ///
    /// This checks the signature only. For a statement that names its
    /// signer, matching its issuer or log to this key's `log_id`, and its
    /// `alg` and `kid` to [`Self::key_id`], is the caller's: without that, a
    /// key trusted for another log would be accepted. A checkpoint in this
    /// crate's own -01 or -04 form is verified whole by
    /// [`verify_checkpoint_cose_with_keys`].
    pub fn verify_signature(&self, alg: i64, message: &[u8], signature: &[u8]) -> bool {
        verify_signature(&self.public_key, i128::from(alg), message, signature)
    }
}

/// What [`verify_cose`] found: the verification, whether it failed only for
/// want of a key that covers the statement (configuration fixes that, so
/// delivery retries it), and the ML-DSA public key it verified under.
pub(crate) struct CoseOutcome {
    pub(crate) result: CoseCheckpointVerification,
    pub(crate) uncovered: bool,
    pub(crate) ml_dsa_key: Option<Vec<u8>>,
}

pub(crate) fn verify_cose(cose_bytes: &[u8], keys: Option<&[TrustedKey]>) -> CoseOutcome {
    let mut uncovered = false;
    let mut ml_dsa_key = None;
    let result = verify_claims(
        cose_bytes,
        keys,
        &mut uncovered,
        &mut ml_dsa_key,
        SignatureProfile::Default,
    );
    // A malformed statement waits for no key: none would make it verify.
    uncovered = uncovered && checkpoint_outcome(cose_bytes, keys) != CheckpointOutcome::Malformed;
    CoseOutcome {
        result,
        uncovered,
        ml_dsa_key,
    }
}

const BAD_HEADER: &str =
    "protected header is not well formed or has a crit this verifier does not understand";

/// The largest signed statement this implementation reads, in every library.
/// It is a limit of the implementation, not a rule of the draft.
const MAX_STATEMENT_BYTES: usize = 1 << 16;

/// RFC 9052 Section 3.1: `crit`, when present, lists at least one label, each
/// present in the header and one the checkpoint verifier reads.
fn understands_critical(headers: &Item) -> bool {
    let Some(crit) = headers.get(&Item::Int(2)) else {
        return true;
    };
    // Looked up once: crit may repeat a label many times.
    let present: Vec<i128> = [1, 2, 3, 4, 15]
        .into_iter()
        .filter(|label| headers.get(&Item::Int(*label)).is_some())
        .collect();
    matches!(crit, Item::Array(labels) if !labels.is_empty()
        && labels.iter().all(|label| matches!(label, Item::Int(label)
            if present.contains(label))))
}

/// The header checks that need no key: the protected header is strictly
/// encoded, in any map order, and `crit` is understood. A header this verifier
/// does not read is ignored.
fn header_is_acceptable(sign1: &CoseSign1) -> bool {
    let Some(data) = sign1.protected.original_data.as_deref() else {
        return false;
    };
    let mut reader = Deterministic {
        data,
        offset: 0,
        left: 10_000,
        ordered: false,
        int64_only: true,
        opaque_unknown: false,
        opaque: false,
        top: Vec::new(),
    };
    reader.item(0).is_some()
        && reader.offset == data.len()
        && checkpoint_item(data, false)
            .is_some_and(|headers| acceptable_labels(&headers) && understands_critical(&headers))
}

/// The rule every library applies to the headers it does not read: no IV,
/// Partial IV or countersignature header (5, 6, 7, 9, 11, 12), and a `typ`
/// (RFC 9596) that is an unsigned integer or a `type/subtype` text.
fn acceptable_labels(headers: &Item) -> bool {
    let Item::Map(pairs) = headers else {
        return false;
    };
    pairs.iter().all(|(label, value)| match label {
        Item::Int(5..=7 | 9 | 11 | 12) => false,
        Item::Int(16) => match value {
            Item::Int(n) => *n >= 0,
            Item::Text(t) => {
                t.matches('/').count() == 1 && !t.starts_with(' ') && !t.ends_with(' ')
            }
            _ => false,
        },
        _ => true,
    })
}

/// Whether no length in `data` is indefinite and no map in it, at any depth,
/// has a key that is not an integer or a text string or repeats a key. The
/// COSE decoder joins an indefinite-length string and keeps the first of two
/// equal CWT claims, so this reads the bytes themselves.
fn is_well_formed(data: &[u8]) -> bool {
    walk_well_formed(data, &mut 0, 0, true).is_some()
}

/// Walk the item at `offset`, returning its major type, argument and, for a
/// string, its content. `statement` marks the outer tag and the array under it.
fn walk_well_formed<'a>(
    data: &'a [u8],
    offset: &mut usize,
    depth: usize,
    statement: bool,
) -> Option<(u8, u64, &'a [u8])> {
    let initial = *data.get(*offset)?;
    *offset += 1;
    let (major, info) = (initial >> 5, initial & 31);
    if depth > 16 || info > 27 {
        return None;
    }
    let mut argument = u64::from(info);
    if info >= 24 {
        let end = offset.checked_add(1 << (info - 24))?;
        argument = data
            .get(*offset..end)?
            .iter()
            .fold(0, |sum, byte| (sum << 8) | u64::from(*byte));
        *offset = end;
    }
    let mut content: &[u8] = &[];
    // Each item takes a byte, so a huge count ends at the end of the input.
    match major {
        2 | 3 => {
            let end = offset.checked_add(usize::try_from(argument).ok()?)?;
            content = data.get(*offset..end)?;
            *offset = end;
        }
        4 => {
            for index in 0..argument {
                // The unprotected header of a COSE_Sign1 counts its own
                // nesting, as the protected header and the payload do.
                let unprotected = statement && depth == 1 && index == 1;
                let inner = if unprotected { 0 } else { depth + 1 };
                walk_well_formed(data, offset, inner, false)?;
            }
        }
        5 => {
            let mut seen = BTreeSet::new();
            for _ in 0..argument {
                let (kind, number, text) = walk_well_formed(data, offset, depth + 1, false)?;
                if !matches!(kind, 0 | 1 | 3) {
                    return None;
                }
                // A string key is its content; any other key its number.
                let key = (kind, if matches!(kind, 2 | 3) { 0 } else { number }, text);
                if !seen.insert(key) {
                    return None;
                }
                walk_well_formed(data, offset, depth + 1, false)?;
            }
        }
        6 => {
            walk_well_formed(data, offset, depth + 1, statement && depth == 0)?;
        }
        _ => {}
    }
    Some((major, argument, content))
}

/// The protected header's `alg`, when it is an integer.
fn header_alg(sign1: &CoseSign1) -> Option<i128> {
    match &sign1.protected.header.alg {
        Some(coset::RegisteredLabelWithPrivate::Assigned(alg)) => {
            Some(i128::from(coset::iana::EnumI64::to_i64(alg)))
        }
        Some(coset::RegisteredLabelWithPrivate::PrivateUse(alg)) => Some(i128::from(*alg)),
        _ => None,
    }
}

/// Ed25519 under either of its COSE identifiers, -8 or -19.
fn is_ed25519(alg: Option<i128>) -> bool {
    matches!(alg, Some(-8 | -19))
}

/// The signature length of an accepted COSE algorithm. Another length, or
/// algorithm, makes a statement bad whatever keys the caller holds.
fn signature_len(alg: i128) -> Option<usize> {
    match alg {
        -8 | -19 => Some(64),
        -49 => Some(3309),
        -50 => Some(4627),
        _ => None,
    }
}

/// The signature step under trusted keys: the ML-DSA public key the statement
/// verified under (`None` for Ed25519), or why it did not.
fn verify_trusted_signature(
    sign1: &CoseSign1,
    keys: &[TrustedKey],
    uncovered: &mut bool,
    profile: SignatureProfile,
) -> Result<Option<Vec<u8>>, &'static str> {
    const MALFORMED: &str = "COSE protected header is not strictly encoded";
    let protected = sign1.protected.original_data.as_deref().ok_or(MALFORMED)?;
    let headers = checkpoint_item(protected, false).ok_or(MALFORMED)?;
    let int = |i: i128| Item::Int(i);
    let cwt = headers
        .get(&int(HDR_CWT_CLAIMS.into()))
        .ok_or("statement carries no CWT claims")?;
    if !understands_critical(&headers) {
        return Err("crit names a header this verifier does not understand");
    }
    let (Some(Item::Int(alg)), Some(Item::Text(issuer))) =
        (headers.get(&int(1)), cwt.get(&int(CWT_ISS.into())))
    else {
        return Err("statement carries no alg or CWT issuer");
    };
    if !profile.accepts(*alg) {
        return Err("statement's algorithm is not accepted by the signature profile");
    }
    if signature_len(*alg) != Some(sign1.signature.len()) {
        return Err("statement has an unaccepted algorithm or a wrong signature length");
    }
    let kid = &sign1.protected.header.key_id;
    // A raw Ed25519 key, or an ML-DSA thumbprint of the profile's hash.
    let kid_len = if is_ed25519(Some(*alg)) {
        DIGEST_LEN
    } else {
        profile.log_hash().size()
    };
    if kid.len() != kid_len {
        return Err("statement carries no kid of the length its algorithm and profile fix");
    }
    let key = keys.iter().find(|key| {
        key.log_id == *issuer
            && key_algs(&key.public_key).is_some_and(|algs| algs.contains(alg))
            && key_id(&key.public_key, *alg, profile) == *kid
    });
    let Some(key) = key else {
        *uncovered = true;
        return Err("no trusted key for the statement's log has its kid");
    };
    sign1
        .verify_signature(b"", |signature, tbs| {
            verify_signature(&key.public_key, *alg, tbs, signature)
                .then_some(())
                .ok_or(())
        })
        .map_err(|()| "COSE checkpoint signature does not verify under the trusted key")?;
    Ok((key.public_key.len() != 32).then(|| key.public_key.clone()))
}

fn verify_claims(
    cose_bytes: &[u8],
    keys: Option<&[TrustedKey]>,
    uncovered: &mut bool,
    ml_dsa_key: &mut Option<Vec<u8>>,
    profile: SignatureProfile,
) -> CoseCheckpointVerification {
    let mut result = CoseCheckpointVerification::default();

    if cose_bytes.len() > MAX_STATEMENT_BYTES {
        result.errors.push(format!(
            "statement is larger than {MAX_STATEMENT_BYTES} bytes"
        ));
        return result;
    }
    if !is_well_formed(cose_bytes) {
        result
            .errors
            .push(
                "statement has an indefinite length, a repeated map key or a map key that is not an integer or a text string"
                    .to_string(),
            );
        return result;
    }
    let Some(sign1) = read_statement(cose_bytes) else {
        result
            .errors
            .push("malformed COSE checkpoint statement".to_string());
        return result;
    };

    let kid = sign1.protected.header.key_id.clone();
    if let Some(keys) = keys {
        match verify_trusted_signature(&sign1, keys, uncovered, profile) {
            Ok(key) => *ml_dsa_key = key,
            Err(error) => {
                result.errors.push(error.to_string());
                return result;
            }
        }
    } else {
        if !header_is_acceptable(&sign1) {
            result.errors.push(BAD_HEADER.to_string());
            return result;
        }
        let ml_dsa = match sign1.protected.header.alg {
            Some(coset::RegisteredLabelWithPrivate::Assigned(iana::Algorithm::ML_DSA_65)) => {
                Some(-49)
            }
            Some(coset::RegisteredLabelWithPrivate::Assigned(iana::Algorithm::ML_DSA_87)) => {
                Some(-50)
            }
            _ => None,
        };
        if let Some(alg) = ml_dsa {
            if signature_len(alg) != Some(sign1.signature.len()) || kid.len() != DIGEST_LEN {
                result
                    .errors
                    .push("statement has a wrong kid or signature length".to_string());
                return result;
            }
            // An ML-DSA kid is a thumbprint: only a trusted key can check it.
            *uncovered = true;
            result
                .errors
                .push("an ML-DSA checkpoint statement needs trusted keys to verify".to_string());
            return result;
        }
        // The kid is an Ed25519 key, so no other algorithm can be checked
        // under it, whatever its signature bytes would verify as.
        if !is_ed25519(header_alg(&sign1)) {
            result
                .errors
                .push("statement names an algorithm that is not Ed25519".to_string());
            return result;
        }
        if kid.len() != DIGEST_LEN {
            result.errors.push("COSE checkpoint statement carries no 32-byte kid (label 4) -- cannot self-verify offline".to_string());
            return result;
        }
        let key_bytes: [u8; DIGEST_LEN] = kid.clone().try_into().unwrap();
        if let Err(e) = VerifyingKey::from_bytes(&key_bytes) {
            result
                .errors
                .push(format!("kid is not a valid Ed25519 public key: {e}"));
            return result;
        }

        let verify_result = sign1.verify_signature(b"", |sig, tbs| -> Result<(), ()> {
            let sig_bytes: [u8; 64] = sig.try_into().map_err(|_| ())?;
            verify_ed25519(&key_bytes, tbs, &sig_bytes)
                .then_some(())
                .ok_or(())
        });
        if verify_result.is_err() {
            result
                .errors
                .push("COSE checkpoint signature does not verify under its own kid".to_string());
            return result;
        }
    }

    check_claims(&sign1, &kid, profile.log_hash())
}

/// The claims this library reads, `cadence` aside. -04 says a verifier ignores
/// any other.
const KNOWN_CLAIMS: [&str; 7] = [
    "kind",
    "log_size",
    "commitment",
    "prev_size",
    "prev_commitment",
    "issued_at",
    "consistency_proof",
];

/// Whether `name` is a claim this library reads, `cadence` included; the value
/// of any other is read opaque.
pub(crate) fn is_known_claim(name: &str) -> bool {
    name == "cadence" || KNOWN_CLAIMS.contains(&name)
}
const MAX_CADENCE: u64 = (1 << 53) - 1;

/// The name and encoded value of each claim of a deterministically encoded
/// claims map, or `None`. Every library applies this rule: one CBOR map with
/// text claim names, definite lengths, every argument and float in its shortest
/// form, no tag, no simple value but false, true and null (except inside the
/// value of a claim this library does not read, where any tag and any simple
/// value of 0 to 255 but 24 to 31 is accepted and a tag's content is not
/// interpreted), valid UTF-8, integer
/// or text map keys in the order of RFC 8949 Section 4.2.1 (ascending by their
/// encoded bytes, so none repeated), at most 16 levels and 10,000 array
/// elements and map entries.
pub(crate) fn claim_entries(payload: &[u8], ordered: bool) -> Option<Vec<(&str, &[u8])>> {
    if payload.first()? >> 5 != 5 {
        return None;
    }
    let mut reader = Deterministic {
        data: payload,
        offset: 0,
        left: 10_000,
        ordered,
        int64_only: false,
        opaque_unknown: true,
        opaque: false,
        top: Vec::new(),
    };
    reader.item(0)?;
    if reader.offset != payload.len() {
        return None;
    }
    reader
        .top
        .into_iter()
        .map(|(key, value)| {
            let info = key.first()? & 31;
            if key[0] >> 5 != 3 {
                return None;
            }
            let start = if info < 24 { 1 } else { 1 + (1 << (info - 24)) };
            Some((std::str::from_utf8(key.get(start..)?).ok()?, value))
        })
        .collect()
}

/// Whether the encoded map key names a claim this library reads. A key that
/// is not text names none (and fails the claims map elsewhere).
fn is_known_claim_key(key: &[u8]) -> bool {
    let Some(info) = key.first().map(|byte| byte & 31) else {
        return false;
    };
    let start = if info < 24 { 1 } else { 1 + (1 << (info - 24)) };
    key[0] >> 5 == 3
        && key
            .get(start..)
            .and_then(|name| std::str::from_utf8(name).ok())
            .is_some_and(is_known_claim)
}

struct Deterministic<'a> {
    data: &'a [u8],
    offset: usize,
    left: u64,
    /// Whether map keys must ascend; otherwise they need only not repeat.
    ordered: bool,
    /// Whether an integer outside int64 is refused.
    int64_only: bool,
    /// Whether the value of a top-level entry whose key is not a claim this
    /// library reads is read in opaque mode.
    opaque_unknown: bool,
    /// Whether the item being read is inside such a value: any tag and any
    /// simple value are accepted and a tag's content is not interpreted, while
    /// the encoding rules (shortest form, order, UTF-8, depth) still apply.
    opaque: bool,
    /// The encoded key and value of each entry of the outermost map.
    top: Vec<(&'a [u8], &'a [u8])>,
}

impl<'a> Deterministic<'a> {
    fn take(&mut self, length: u64) -> Option<&'a [u8]> {
        let end = self.offset.checked_add(usize::try_from(length).ok()?)?;
        let out = self.data.get(self.offset..end)?;
        self.offset = end;
        Some(out)
    }

    fn item(&mut self, depth: usize) -> Option<()> {
        if depth > 16 {
            return None;
        }
        let initial = self.take(1)?[0];
        let (major, info) = (initial >> 5, initial & 31);
        if info > 27 {
            return None;
        }
        let mut argument = u64::from(info);
        if info >= 24 {
            let raw = self.take(1 << (info - 24))?;
            if major == 7 {
                if info == 24 {
                    // An extended simple value below 32 is not allowed.
                    return (self.opaque && raw[0] >= 32).then_some(());
                }
                return shortest_float(raw).then_some(());
            }
            argument = raw
                .iter()
                .fold(0, |sum, byte| (sum << 8) | u64::from(*byte));
            if argument < [24, 1 << 8, 1 << 16, 1 << 32][usize::from(info - 24)] {
                return None;
            }
        }
        match major {
            0 | 1 => (!self.int64_only || argument <= i64::MAX as u64).then_some(()),
            2 => self.take(argument).map(drop),
            3 => std::str::from_utf8(self.take(argument)?).ok().map(drop),
            4 => {
                self.left = self.left.checked_sub(argument)?;
                (0..argument).try_for_each(|_| self.item(depth + 1))
            }
            5 => {
                self.left = self.left.checked_sub(argument)?;
                let mut previous: Option<&[u8]> = None;
                let mut seen = BTreeSet::new();
                for _ in 0..argument {
                    let start = self.offset;
                    if !matches!(self.data.get(start)? >> 5, 0 | 1 | 3) {
                        return None;
                    }
                    self.item(depth + 1)?;
                    let key = &self.data[start..self.offset];
                    // Every argument is in its shortest form, so equal keys
                    // are equal bytes.
                    if (self.ordered && previous.is_some_and(|previous| previous >= key))
                        || !seen.insert(key)
                    {
                        return None;
                    }
                    previous = Some(key);
                    let start = self.offset;
                    let was_opaque = self.opaque;
                    if depth == 0 && self.opaque_unknown {
                        self.opaque = !is_known_claim_key(key);
                    }
                    self.item(depth + 1)?;
                    self.opaque = was_opaque;
                    if depth == 0 {
                        self.top.push((key, &self.data[start..self.offset]));
                    }
                }
                Some(())
            }
            // Tag content is one level deeper, as an array's elements are.
            6 => (self.opaque && minimal_bignum(argument, &self.data[self.offset..]))
                .then(|| self.item(depth + 1))
                .flatten(),
            7 => (self.opaque || matches!(info, 20..=22)).then_some(()),
            _ => None,
        }
    }
}

/// Whether `data`, what follows the head of `tag`, is not a bignum written
/// wider than preferred serialization allows (RFC 8949 Section 3.4.3): one
/// that major type 0 or 1 can carry, or one with a leading zero.
pub(crate) fn minimal_bignum(tag: u64, data: &[u8]) -> bool {
    let Some((&initial, rest)) = data.split_first() else {
        return true;
    };
    if !matches!(tag, 2 | 3) || initial >> 5 != 2 {
        return true;
    }
    let info = initial & 31;
    let width = match info {
        0..=23 => 0,
        24..=27 => 1usize << (info - 24),
        _ => return false,
    };
    let Some(wide) = rest.get(..width) else {
        return false;
    };
    let length = wide
        .iter()
        .fold(if width == 0 { u64::from(info) } else { 0 }, |sum, byte| {
            (sum << 8) | u64::from(*byte)
        });
    length > 8 && rest.get(width).is_some_and(|first| *first != 0)
}

/// Whether no narrower float holds the same value, with 0x7e00 the one NaN
/// (RFC 8949 Section 4.2.2).
pub(crate) fn shortest_float(raw: &[u8]) -> bool {
    if let Ok(bytes) = <[u8; 2]>::try_from(raw) {
        let bits = u16::from_be_bytes(bytes);
        bits & 0x7c00 != 0x7c00 || bits & 0x03ff == 0 || bits == 0x7e00
    } else if let Ok(bytes) = <[u8; 4]>::try_from(raw) {
        let value = f32::from_be_bytes(bytes);
        !value.is_nan() && !fits_half(f64::from(value))
    } else {
        <[u8; 8]>::try_from(raw).is_ok_and(|bytes| {
            let value = f64::from_be_bytes(bytes);
            !value.is_nan() && f64::from(value as f32) != value
        })
    }
}

fn fits_half(value: f64) -> bool {
    if value == 0.0 || value.is_infinite() {
        return true;
    }
    let size = value.abs();
    if size < 1.0 / 16384.0 {
        return (size * 16_777_216.0).fract() == 0.0;
    }
    // A half keeps 10 fraction bits of the 52.
    size <= 65504.0 && value.to_bits() & ((1 << 42) - 1) == 0
}

/// The rule every library applies to `issued_at`: an RFC 3339 date-time with a
/// real calendar date, upper-case T and Z, no leap second and an offset of at
/// most 23:59, whose UTC year is 0000 to 9999.
pub(crate) fn is_issued_at(text: &str) -> bool {
    let bytes = text.as_bytes();
    let number = |from: usize, length: usize| -> Option<i64> {
        bytes
            .get(from..from + length)?
            .iter()
            .try_fold(0, |sum, b| {
                b.is_ascii_digit().then(|| sum * 10 + i64::from(b - b'0'))
            })
    };
    let at = |index: usize, want: u8| bytes.get(index) == Some(&want);
    let (Some(year), Some(month), Some(day), Some(hour), Some(minute), Some(second)) = (
        number(0, 4),
        number(5, 2),
        number(8, 2),
        number(11, 2),
        number(14, 2),
        number(17, 2),
    ) else {
        return false;
    };
    if !(at(4, b'-') && at(7, b'-') && at(10, b'T') && at(13, b':') && at(16, b':')) {
        return false;
    }
    let mut end = 19;
    if at(end, b'.') {
        let digits = bytes[end + 1..]
            .iter()
            .take_while(|b| b.is_ascii_digit())
            .count();
        if digits == 0 {
            return false;
        }
        end += 1 + digits;
    }
    let offset = match bytes.get(end..) {
        Some(b"Z") => 0,
        Some([sign @ (b'+' | b'-'), _, _, b':', _, _]) => {
            let (Some(hours), Some(minutes)) = (number(end + 1, 2), number(end + 4, 2)) else {
                return false;
            };
            if hours > 23 || minutes > 59 {
                return false;
            }
            (hours * 60 + minutes) * if *sign == b'-' { -1 } else { 1 }
        }
        _ => return false,
    };
    let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0);
    let days = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => 28 + i64::from(leap),
        _ => return false,
    };
    if !(1..=days).contains(&day) || hour > 23 || minute > 59 || second > 59 {
        return false;
    }
    let utc_minute = hour * 60 + minute - offset;
    !((year, month, day) == (0, 1, 1) && utc_minute < 0
        || (year, month, day) == (9999, 12, 31) && utc_minute >= 24 * 60)
}

/// Every check that needs no key: the content type, the CWT claims, the
/// claims map and the consistency proof it carries.
///
/// A statement that fails only for the order of its claims (it passes every
/// check with that one dropped) carries `reason` [`CLAIMS_NOT_DETERMINISTIC`].
fn check_claims(sign1: &CoseSign1, kid: &[u8], hash: LogHash) -> CoseCheckpointVerification {
    let mut result = check_claims_with(sign1, kid, true, hash);
    if !result.ok && check_claims_with(sign1, kid, false, hash).ok {
        result.reason = Some(CLAIMS_NOT_DETERMINISTIC);
        result.errors.push(CLAIMS_NOT_DETERMINISTIC.to_string());
    }
    result
}

fn check_claims_with(
    sign1: &CoseSign1,
    kid: &[u8],
    ordered: bool,
    hash: LogHash,
) -> CoseCheckpointVerification {
    let mut result = CoseCheckpointVerification::default();

    if !header_is_acceptable(sign1) {
        result.errors.push(BAD_HEADER.to_string());
        return result;
    }

    // Draft -06 asks for no content type; one that is stated is the checkpoint's.
    if let Some(stated) = &sign1.protected.header.content_type {
        if !matches!(stated, RegisteredLabel::Text(s) if s == CLL_CHECKPOINT_CONTENT_TYPE) {
            result
                .errors
                .push(format!("unexpected content_type {stated:?}"));
            return result;
        }
    }

    let claims_hdr = sign1
        .protected
        .header
        .rest
        .iter()
        .find(|(label, _)| *label == Label::Int(HDR_CWT_CLAIMS))
        .map(|(_, v)| v.clone());
    let (issuer, subject) = match claims_hdr.as_ref().and_then(CborValue::as_map) {
        Some(entries) => {
            let get = |want: i64| {
                entries
                    .iter()
                    .find_map(|(k, v)| match (k.as_integer(), v.as_text()) {
                        (Some(i), Some(s)) if i128::from(i) == want as i128 => Some(s.to_string()),
                        _ => None,
                    })
            };
            (get(CWT_ISS), get(CWT_SUB))
        }
        None => (None, None),
    };
    let issuer = match issuer {
        Some(i) if !i.is_empty() => i,
        _ => {
            result
                .errors
                .push("statement carries no CWT issuer (log identity)".to_string());
            return result;
        }
    };

    let payload = match &sign1.payload {
        Some(p) => p.clone(),
        None => {
            result
                .errors
                .push("statement has no attached payload".to_string());
            return result;
        }
    };
    // A claim this library does not know is ignored, but the whole map must be
    // deterministically encoded.
    let Some(entries) = claim_entries(&payload, ordered) else {
        result
            .errors
            .push("claims payload is not a deterministically encoded map".to_string());
        return result;
    };
    let mut known = Vec::new();
    for &(name, value) in &entries {
        if !KNOWN_CLAIMS.contains(&name) {
            continue;
        }
        match coset::cbor::de::from_reader::<CborValue, _>(value) {
            Ok(value) => known.push((name, value)),
            Err(e) => {
                result
                    .errors
                    .push(format!("claim {name:?} is not valid CBOR: {e:?}"));
                return result;
            }
        }
    }
    let get = |key: &str| -> Option<&CborValue> {
        known
            .iter()
            .find_map(|(name, value)| (*name == key).then_some(value))
    };

    if get("kind").and_then(CborValue::as_text) != Some(WIRE_KIND) {
        result.errors.push(format!(
            "claims 'kind' is {:?}, expected {WIRE_KIND:?}",
            get("kind")
        ));
        return result;
    }

    let mmr_size = match get("log_size")
        .and_then(CborValue::as_integer)
        .map(i128::from)
    {
        Some(n) if n >= 0 => n as u64,
        _ => {
            result
                .errors
                .push("log_size must be a non-negative integer".to_string());
            return result;
        }
    };
    let prev_size = match get("prev_size")
        .and_then(CborValue::as_integer)
        .map(i128::from)
    {
        Some(n) if n >= 0 => n as u64,
        _ => {
            result
                .errors
                .push("prev_size must be a non-negative integer".to_string());
            return result;
        }
    };
    let commitment = match get("commitment").and_then(CborValue::as_bytes) {
        Some(b) => b,
        None => {
            result
                .errors
                .push("commitment must be a CBOR byte string".to_string());
            return result;
        }
    };
    // The form: a consistency_proof that is a map is the -01 form and one that
    // is a byte string the -04 form; without one, the commitment decides. It
    // is -01 only when it is a CBOR array holding exactly the peaks of
    // log_size: a canonical array of 31 peaks is also 33 concatenated peaks,
    // so a well-formed array alone does not settle it. Each form is then read
    // strictly as itself.
    let legacy = match get("consistency_proof") {
        Some(CborValue::Map(_)) => true,
        Some(_) => false,
        None => match (
            decode_commitment_object_with(hash, commitment),
            crate::mmr::peaks(mmr_size),
        ) {
            (Ok(array), Ok(positions)) => array.len() == positions.len(),
            (Ok(_), Err(_)) => true,
            (Err(_), _) => false,
        },
    };
    let decode_commitment = |raw: &[u8], what: &str| {
        let peaks = if legacy {
            decode_commitment_object_with(hash, raw)
        } else {
            hash.split_commitment(raw)
        };
        peaks.map_err(|e| invalid(format!("{what}: {e}")))
    };
    let new_peak_hashes = match decode_commitment(commitment, "commitment") {
        Ok(v) => v,
        Err(e) => {
            result.errors.push(e.to_string());
            return result;
        }
    };
    let root = hex::encode(hash.root_from_peaks(&new_peak_hashes));

    let Some(prev_commitment) = get("prev_commitment").and_then(CborValue::as_bytes) else {
        result.errors.push(
            "prev_commitment must be present, a CBOR byte string (empty for the first checkpoint)"
                .to_string(),
        );
        return result;
    };
    let (prev_peak_hashes, prev_root) = if prev_commitment.is_empty() {
        (Vec::new(), String::new())
    } else {
        match decode_commitment(prev_commitment, "prev_commitment") {
            // "Zero-length for the first" checkpoint: an encoded empty
            // array is not.
            Ok(v) if v.is_empty() => {
                result.errors.push(
                    "prev_commitment of a first checkpoint must be empty, not an empty array"
                        .to_string(),
                );
                return result;
            }
            Ok(v) => {
                let r = hex::encode(hash.root_from_peaks(&v));
                (v, r)
            }
            Err(e) => {
                result.errors.push(e.to_string());
                return result;
            }
        }
    };

    let issued_at = match get("issued_at").and_then(CborValue::as_text) {
        Some(s) if is_issued_at(s) => s.to_string(),
        _ => {
            result
                .errors
                .push("issued_at must be an RFC 3339 date-time".to_string());
            return result;
        }
    };

    // Writers sign sub equal to iss. Ed25519 checkpoints signed before -02
    // carry "<iss>#<size>", which names the same log. Any other sub is another
    // log of the same issuer.
    let Some(subject) = subject.filter(|s| !s.is_empty()) else {
        result
            .errors
            .push("statement carries no CWT subject".to_string());
        return result;
    };
    let same_log = subject == issuer
        || (is_ed25519(header_alg(sign1)) && subject == format!("{issuer}#{mmr_size}"));
    let log_id = if same_log {
        issuer.clone()
    } else {
        format!("{issuer}\u{1f}{subject}")
    };

    // A cadence never fails a checkpoint. Only major type 0 is an unsigned
    // integer; a float, null or negative integer is not one.
    let cadence = entries
        .iter()
        .find_map(|&(name, value)| (name == "cadence").then_some(value));
    let cadence_seconds = cadence
        .filter(|value| value.first().is_some_and(|byte| byte >> 5 == 0))
        .and_then(|value| coset::cbor::de::from_reader::<u64, _>(value).ok())
        .filter(|seconds| *seconds <= MAX_CADENCE)
        .map(|seconds| seconds as i64);
    let cadence_invalid = cadence.is_some() && cadence_seconds.is_none();

    let consistency_proof = match get("consistency_proof") {
        Some(raw) => {
            let proof = if legacy {
                consistency_proof_from_cbor(raw)
            } else {
                match raw.as_bytes() {
                    Some(bytes) => consistency_proof_from_wire(
                        bytes,
                        hash,
                        &prev_peak_hashes,
                        &new_peak_hashes,
                    ),
                    None => Err(invalid("consistency_proof claim is not a byte string")),
                }
            };
            match proof {
                Ok(p) => {
                    if p.size_a != prev_size || p.size_b != mmr_size {
                        result.errors.push("consistency_proof does not span this checkpoint's own prev_size/log_size".to_string());
                        return result;
                    }
                    Some(p)
                }
                Err(e) => {
                    result.errors.push(e.to_string());
                    return result;
                }
            }
        }
        None => None,
    };

    // The 32-byte view exists for a MMR_SHA256 log only.
    let sha256_view = |peaks: &[Vec<u8>]| -> Vec<Hash> {
        if hash == LogHash::Sha256 {
            peaks
                .iter()
                .map(|peak| peak.as_slice().try_into().expect("a 32-byte peak"))
                .collect()
        } else {
            Vec::new()
        }
    };
    let decoded = DecodedCheckpointCose {
        log_id,
        issuer,
        mmr_size,
        root,
        new_peak_hashes: sha256_view(&new_peak_hashes),
        prev_size,
        prev_root,
        prev_peak_hashes: sha256_view(&prev_peak_hashes),
        log_hash: hash,
        peaks: new_peak_hashes,
        prev_peaks: prev_peak_hashes,
        timestamp: issued_at,
        key_id: hex::encode(kid),
        cadence_seconds,
        consistency_proof,
        cadence_invalid,
        earlier_form: legacy,
    };

    // -02 checks 3 and 4: complete sizes, in order, and each commitment
    // holding exactly its size's number of peaks. The proof check below
    // re-checks these for a growing checkpoint; the first and equal-size
    // ones have no proof to do it.
    if decoded.prev_size > decoded.mmr_size {
        result.errors.push(format!(
            "prev_size={} is greater than log_size={}",
            decoded.prev_size, decoded.mmr_size
        ));
        return result;
    }
    for (size, peaks, what) in [
        (decoded.mmr_size, &decoded.peaks, "commitment"),
        (decoded.prev_size, &decoded.prev_peaks, "prev_commitment"),
    ] {
        match crate::mmr::peaks(size) {
            Ok(positions) if positions.len() == peaks.len() => {}
            Ok(positions) => {
                result.errors.push(format!(
                    "{what} holds {} peaks but size {size} has {}",
                    peaks.len(),
                    positions.len()
                ));
                return result;
            }
            Err(_) => {
                result
                    .errors
                    .push(format!("size {size} is not a complete MMR size"));
                return result;
            }
        }
    }

    // -02 check 5: a leaf_count, when present, is the log's leaf count. Any
    // value that is not that unsigned integer fails the checkpoint.
    if let Some(&(_, raw)) = entries.iter().find(|&&(name, _)| name == "leaf_count") {
        let leaves = crate::mmr::leaf_count(decoded.mmr_size).ok();
        // Major type 0 only: a tag (a bignum) is not an unsigned integer.
        let stated = Some(raw)
            .filter(|raw| raw.first().is_some_and(|byte| byte >> 5 == 0))
            .and_then(|raw| coset::cbor::de::from_reader::<CborValue, _>(raw).ok())
            .and_then(|value| value.as_integer().map(i128::from));
        if stated.is_none() || stated != leaves.map(i128::from) {
            result
                .errors
                .push("leaf_count is not the leaf count of log_size".to_string());
            return result;
        }
    }

    // -02 check 7: a checkpoint that did not grow carries no proof and
    // commits to the accumulator it extends.
    if decoded.prev_size == decoded.mmr_size {
        if decoded.consistency_proof.is_some() {
            result.errors.push(format!(
                "checkpoint did not grow (prev_size == log_size == {}) but carries a \
                 consistency_proof",
                decoded.mmr_size
            ));
            return result;
        }
        if decoded.peaks != decoded.prev_peaks {
            result.errors.push(format!(
                "checkpoint did not grow (prev_size == log_size == {}) but commitment differs \
                 from prev_commitment",
                decoded.mmr_size
            ));
            return result;
        }
        result.decoded = Some(decoded);
        result.ok = true;
        return result;
    }

    match &decoded.consistency_proof {
        Some(p) => {
            let root_a = match hex_node(hash, &decoded.prev_root, "prev_commitment") {
                Ok(r) => r,
                Err(e) => {
                    result.errors.push(e.to_string());
                    return result;
                }
            };
            let root_b = match hex_node(hash, &decoded.root, "commitment") {
                Ok(r) => r,
                Err(e) => {
                    result.errors.push(e.to_string());
                    return result;
                }
            };
            if !crate::mmr::verify_consistency_with(
                hash,
                &root_a,
                decoded.prev_size,
                &root_b,
                decoded.mmr_size,
                p,
            ) {
                result.errors.push(format!(
                    "consistency proof does not bridge prev_size={} to log_size={} -- checkpoint \
                     claims continuity it cannot cryptographically back",
                    decoded.prev_size, decoded.mmr_size
                ));
                return result;
            }
        }
        None => {
            if decoded.prev_size != 0 {
                result.errors.push(format!(
                    "checkpoint claims prev_size={} (not the log's first) but carries no \
                     consistency_proof -- continuity is asserted, not proven",
                    decoded.prev_size
                ));
                return result;
            }
        }
    }

    result.decoded = Some(decoded);
    result.ok = true;
    result
}

#[cfg(test)]
mod ed25519_tests {
    use super::verify_ed25519;
    use serde_json::Value;

    fn bytes<const N: usize>(case: &Value, field: &str) -> [u8; N] {
        hex::decode(case[field].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap()
    }

    #[test]
    fn decides_every_shared_raw_case() {
        let path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../checkpoint-conformance-vectors/ed25519-vectors.json"
        );
        let vectors: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let cases = vectors["ed25519_cases"].as_array().unwrap();
        assert!(!cases.is_empty());
        for case in cases {
            let message = hex::decode(case["message_hex"].as_str().unwrap()).unwrap();
            assert_eq!(
                verify_ed25519(
                    &bytes(case, "public_key_hex"),
                    &message,
                    &bytes(case, "signature_hex")
                ),
                case["valid"].as_bool().unwrap(),
                "{}",
                case["name"]
            );
        }
    }
}

#[cfg(test)]
mod delivery_tests {
    use super::*;

    // Delivery retries a statement only when a key could still make it verify.
    #[test]
    fn only_a_sound_statement_waits_for_a_key() {
        let path = format!(
            "{}/../../checkpoint-conformance-vectors/outcome-vectors.json",
            env!("CARGO_MANIFEST_DIR")
        );
        let doc: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        let unhex = |value: &serde_json::Value| hex::decode(value.as_str().unwrap()).unwrap();
        for case in doc["cases"].as_array().unwrap() {
            // As in `tests/checkpoint_outcome.rs`: this crate matches a trusted
            // key to the `iss` alone, and its repair waits.
            if case["name"] == "ml-dsa-65 pre-02 subject, covering key" {
                continue;
            }
            let statement = unhex(&doc["statements"][case["statement"].as_str().unwrap()]);
            let keys: Option<Vec<TrustedKey>> = case["keys"].as_array().map(|names| {
                names
                    .iter()
                    .map(|name| {
                        let key = &doc["keys"][name.as_str().unwrap()];
                        TrustedKey {
                            log_id: key["log_id"].as_str().unwrap().to_string(),
                            public_key: unhex(&key["public_key_hex"]),
                        }
                    })
                    .collect()
            });
            assert_eq!(
                verify_cose(&statement, keys.as_deref()).uncovered,
                case["expected"] == "no-covering-key",
                "{}",
                case["name"]
            );
        }
    }
}
