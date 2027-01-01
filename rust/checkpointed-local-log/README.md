# checkpointed-local-log (Rust)

A Rust implementation of the Checkpointed Local Log (CLL): an append-only log
committed by a Merkle Mountain Range (MMR), with signed COSE checkpoints,
per-record inclusion and range proofs, and witness registration. It follows
the checkpointed-local-log Python reference and is tested against the same
conformance vectors.

The crate is published as `checkpointed-local-log`; the library is named
`cll`:

```toml
[dependencies]
checkpointed-local-log = "0.19"
```

New in 0.14: the CNSA 2.0 profile and named leaf formats. **Breaking in 0.15:** a
new SHA-256 log in the memory, JSONL or SQLite store gets the `mmr-profile-01`
leaf when its writer names none; name `cll-02` to keep the old leaf.
**Breaking in 0.16:** so does a new SHA-256 log in the MySQL or PostgreSQL store,
and no earlier release can checkpoint such a log (see the [changelog](CHANGELOG.md)).
**Breaking in 0.17:** `verify_inclusion`, `verify_inclusion_with` and `verify_range`
take the leaf format the log was written with.
**Breaking in 0.19:** `verify_wire02_checkpoint` and Counting Receipts refuse more:
claims out of order, an empty `iss` or `sub`, a checkpoint in another encoding and
a claim name that is not text (see the CHANGELOG).

**Breaking in 0.18:** a checkpoint in the draft -01 form is no longer verified.

Check a proof with `mmr::verify_inclusion` or `range_proof::verify_range`,
naming the leaf format the log was written with: `LeafFormat::Mmr01`, the
default for a new log in this crate's stores, or `LeafFormat::Cll02` for an
older one. The format is a required argument. A SHA-384 log has the positional
leaf only, so name `LeafFormat::Mmr01` to `verify_inclusion_with`.

```rust
use cll::mmr::{add_leaf, MemoryNodeStore};
```

## Modules

- `mmr`: the Merkle Mountain Range: leaves, peaks, roots, and inclusion and
  consistency proofs.
- `checkpoint`: signed COSE checkpoints and their verification, over a
  pluggable signer: Ed25519 (`ed25519_dalek::SigningKey`), ML-DSA-65 or
  ML-DSA-87 (`MlDsaSigner`), or your own `CheckpointSigner`.
- `range_proof`: per-record inclusion proofs and range proofs.
- `store`, `node_store`: the log store and a durable, file-backed MMR node
  store.
- `witness`: witness registration of checkpoint digests (`/v1/digest`).
- `runner`: the checkpoint runner: indexes a `log` store's entries into its
  MMR and signs a COSE checkpoint on an entry-count or age cadence.
- `witness_delivery`: delivers queued checkpoints to witnesses'
  `/checkpoints` route with bounded exponential retry; the host supplies the
  receipt verifier.
- `scrapi`: `ScrapiClient`, the delivery client for a SCITT Transparency
  Service's SCRAPI `POST /entries` route. The client records SHA-256 of the
  checkpoint statement as the Receipt's `entry_hash`; the host's verifier
  checks the Receipt under the service key, so a service whose leaf is not
  that digest fails verification instead of passing.
- `log`: the storage interfaces shared with the Go, TypeScript and Python
  implementations (entry log, checkpoint state, witness state), with
  `memory` and `jsonl` backends, `sqlite`, `mysql` and `postgres` backends
  behind Cargo features of the same names, and a conformance runner for any
  backend. The SQLite, MySQL and PostgreSQL backends also offer a transaction, in which an application
  commits its own rows in the same database together with the log, and
  `open_unvalidated`, which skips the full validation.

### Signing ML-DSA checkpoints

Draft -04 ("Signature Algorithms and Key Identifiers") makes ML-DSA-65 the
signer default. `checkpoint::MlDsaSigner::generate()` makes a new ML-DSA-65
key, and `generate_with(MlDsaAlgorithm::MlDsa87)` makes an ML-DSA-87 key.
Store a key with `to_pkcs8()` and read it back with `from_pkcs8`. A key read
in the expanded PKCS#8 form signs, but `to_pkcs8()` cannot write it back,
because it has no seed. The signer's `key_id`, which is also the statement's
`kid`, is the key's SHA-256 COSE Key Thumbprint. Give a verifier
`signer.trusted_key(log_id)`. Signing is hedged, so two signatures of the same
checkpoint differ, and both verify.

A host-backed signer implements `CheckpointSigner`. It reports its COSE
algorithm with `algorithm()` (the default is `-8`, Ed25519) and its raw
public key with `public_key()`. A statement is refused when the signature's
length does not match the algorithm. The runner checks its stored checkpoints
under `public_key()`. A JSON `CheckpointRecord` signed with ML-DSA verifies
only with `verify_signature_with_keys`; `verify_signature_offline` reads the
key from `key_id`, so it handles Ed25519 only.

### The CNSA 2.0 profile

Draft -05 ("Signature Algorithms and Key Identifiers" and "The Log Structure")
adds the CNSA 2.0 profile: ML-DSA-87 only, a `kid` that is the key's SHA-384
COSE Key Thumbprint (96 hex digits), over an MMR_SHA384 log whose entries,
nodes and peaks are 48 bytes. `MlDsaSigner::with_profile(SignatureProfile::Cnsa2)`
makes a CNSA 2.0 signer (an ML-DSA-65 key is refused). Create its log with the
store's `init_with_hash(.., LogHash::Sha384)` (or
`MemoryStore::with_hash`): a `sha384` log is a JSONL version 5 journal or the
`cll384_*` tables, as Go writes them, and `open` reads the hash from the
store. The runner refuses a signer whose profile's hash is not the log's, and
witness IDs on a `sha384` log, before it writes anything. `mmr::LogNodes`
builds and proves either hash. Verify with
`verify_checkpoint_cose_with_profile` or
`wire02::verify_wire02_checkpoint_with_profile`; the default-profile
verifiers refuse a CNSA 2.0 statement, and the CNSA 2.0 ones refuse a default
statement. Moving a log to CNSA 2.0 is a new log, never a conversion.

### Delivering ML-DSA checkpoints

An ML-DSA-65 (COSE `-49`) or ML-DSA-87 (`-50`) checkpoint names its key by
thumbprint, so delivering one needs the public key. Give a
`checkpoint::TrustedKey { log_id, public_key }` list to both
`HttpWitnessClient::with_trusted_keys` and `DeliveryRunner::with_trusted_keys`.
Your `Verifier` still has to check the receipt itself: its signature under the
witness's pinned key, and that its inclusion proof binds this checkpoint's
entry hash at the returned position. To read an ML-DSA checkpoint there, use
`checkpoint::verify_checkpoint_cose_with_keys`, which checks only the
checkpoint, never the receipt. A `Verifier` that holds no key for a checkpoint
returns `SubmitError::Untrusted` so the row is retried. With keys, a checkpoint
verifies only under a key trusted for its log, Ed25519 checkpoints included,
and an empty list trusts nothing. A checkpoint no key covers is not sent and
its row is retried. `ScrapiClient` takes keys the same way (`with_trusted_keys`)
and sends the header on `POST /entries` only.

Unlike the Go, TypeScript and Python delivery runners, this one adds no
`not-countable` mark to a row: a stored Receipt may assert no continuity, which
Counting Receipts below decides.

For an ML-DSA checkpoint the client also sends the public key, in unpadded
base64url, in an optional `Checkpoint-Key` request header, which a witness
holding no key for the log needs. Any witness may read it. It is defined by
the working draft -05 (not yet posted; -04 is the latest posted), section "The Checkpoint-Key Header Field", and says nothing about
whether the key should be trusted: that is the witness's decision.

```toml
checkpointed-local-log = { version = "0.19", features = ["sqlite"] }
```

```rust
use cll::log::{memory::MemoryStore, AppendInput, EntryStore, Timestamp};

let log = MemoryStore::new();
let result = log
    .append(&AppendInput { value: vec![7; 32], appended_at: Timestamp::now() })
    .unwrap();
assert_eq!(result.entry.seq, 1);
```

## Counting continuity Receipts

`cll::continuity::count_receipts`, with the checkpoint verifier
`cll::wire02::verify_wire02_checkpoint`.

This implements "Counting Receipts" of draft-mih-scitt-checkpointed-local-log-04.
You pass the checkpoint, the Receipts, the services
you configured, your policy, the producer's key and the time, and get back the
services counted. Configure only services you know apply a Consistency
Registration Policy. The result is not a pass or fail: relying on continuity
takes counted Receipts from as many distinct services as you require, and your
code applies that number.

- The allowance, maximum cadence and default cadence (for a checkpoint with no
  `cadence` claim) are your policy; the library has no defaults.
- The producer's key and each service's key are raw public keys: Ed25519
  (32 bytes), ML-DSA-65 (1952) or ML-DSA-87 (2592), told apart by length. An
  ML-DSA checkpoint's `kid` is the key's SHA-256 COSE Key Thumbprint
  (RFC 9679). A service signs Receipts under COSE `-8` or `-19` (Ed25519),
  `-49` or `-50`, matching its key. The posted draft -03 does not
  report this ML-DSA support; the posted -04 does.
- For a CNSA 2.0 checkpoint (ML-DSA-87, a SHA-384 `kid`, an MMR_SHA384 log)
  call `verify_wire02_checkpoint_with_profile` or
  `count_receipts_with_profile` with `SignatureProfile::Cnsa2`. The profile does
  not change the Receipts: their entry and digest are SHA-256.
- The checkpoint verifier takes at most 16 levels of CBOR nesting and 10,000
  array elements and map entries in each separately encoded object. These are
  this library's limits, not rules of the draft.
- A service's log entry for a checkpoint is taken to be the SHA-256 of the
  signed COSE_Sign1 with its unprotected header replaced by an empty map (tag
  18, protected header, payload and signature as received; the draft leaves
  this to the service). A header added after registration, such as a witness
  countersignature or Receipts, does not change what a Receipt binds.
- `cll-continuity` is read under label -65538, a private-use stand-in for the
  draft's `TBD1`, to be replaced once IANA assigns a label. Do not pin it.
- The checkpoint must be in the form introduced in draft -02 and still current
  in -04 (the one `cll-02-vectors/` tests; "Wire02" in the names refers to it).
  This library emits that form and verifies it. A checkpoint in the older -01
  form (a CBOR array of peaks, a map-shaped proof) is not reported verified:
  one whose signature, claims and proof check out has the outcome
  `earlier-form`, and `verify_earlier_form_checkpoint_cose`
  read it. It counts nothing here.

## Tests

The tests read the conformance vectors at the root of the
[repository](https://github.com/action-state-group/checkpointed-local-log),
so they run from a checkout, not from the published package:

```
cargo test
CLL_MYSQL_URL=mysql://user:pass@127.0.0.1:3306/cll \
CLL_POSTGRES_URL=postgresql://user:pass@127.0.0.1:5432/cll cargo test --all-features
```

The MySQL tests skip when `CLL_MYSQL_URL` is unset, and the PostgreSQL tests
when `CLL_POSTGRES_URL` is unset; with `CI` set, both fail instead. The
`postgres` feature connects without TLS.

## Changes

See [CHANGELOG.md](CHANGELOG.md).
