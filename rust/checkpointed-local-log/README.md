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
checkpointed-local-log = "0.11"
```

```rust
use cll::mmr::{add_leaf, MemoryNodeStore};
```

## Modules

- `mmr`: the Merkle Mountain Range: leaves, peaks, roots, and inclusion and
  consistency proofs.
- `checkpoint`: signed COSE checkpoints and their verification, over a
  pluggable signer.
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
its row is retried. The checkpoint runner in this crate does not sign ML-DSA
checkpoints. `ScrapiClient` takes keys the same way (`with_trusted_keys`)
and sends the header on `POST /entries` only.

For an ML-DSA checkpoint the client also sends the public key, in unpadded
base64url, in an optional `Checkpoint-Key` request header, which a witness
holding no key for the log needs. Any witness may read it. It is defined by
the working draft -05 (not yet posted; -04 is the latest posted), section "The Checkpoint-Key Header Field", and says nothing about
whether the key should be trusted: that is the witness's decision.

```toml
checkpointed-local-log = { version = "0.11", features = ["sqlite"] }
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
  report this ML-DSA support; the posted -04 does. The CNSA 2.0 profile, whose
  `kid` is a SHA-384 thumbprint, is not supported here yet (checkpointed-local-log#273).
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
  form (a CBOR array of peaks, a map-shaped proof) is still read as a
  checkpoint but counts nothing here.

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
