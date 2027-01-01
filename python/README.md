# Python Checkpointed Local Log

```sh
pip install checkpointed-local-log
```

The installed package is `cll`, including `checkpoint`, `ledger`, `log`,
`revocation` and `signing`; the command is `cll`. The
[repository README](https://github.com/action-state-group/checkpointed-local-log#quickstart-python)
has a quickstart that appends records, signs a checkpoint, and verifies an
inclusion proof. The draft is
[draft-mih-scitt-checkpointed-local-log](https://datatracker.ietf.org/doc/draft-mih-scitt-checkpointed-local-log/),
an individual Internet-Draft.

To develop, install from a clone with `pip install -e "./python[dev,mysql,postgres]"`
from the repository root, and run the tests in `python/` with
`uv run --extra dev --extra mysql --extra postgres pytest`. The MySQL and
PostgreSQL tests run only when `CLL_MYSQL_URL` or `CLL_POSTGRES_URL` names a
server; see
[CONTRIBUTING.md](https://github.com/action-state-group/checkpointed-local-log/blob/main/CONTRIBUTING.md).

## Decoding untrusted CBOR

`cll.cbor.loads` decodes one CBOR data item like `cbor2.loads`, but refuses a
map whose keys are distinct in CBOR and equal in Python, such as `1` and
`true` or `0` and `false`, at any depth. `cbor2.loads` would keep only the
later entry. `verify_checkpoint_cose_offline` decodes every map it is handed
this way.

This departs from draft-mih-scitt-checkpointed-local-log-01, Section 3, in one
respect. Claims the verifier does not understand are refused when two of
their keys are such a pair, when a key holds a string-reference or
value-sharing tag (25, 28, 29, 256), or when a map inside one of them has such
keys, although the draft says verifiers MUST ignore claims they do not
understand. Go also refuses that statement, and more broadly: it refuses any
claim it does not define, which departs from the same sentence
([#99](https://github.com/action-state-group/checkpointed-local-log/issues/99)).

## ML-DSA producer envelopes

`cll.ledger.LedgerStore` verifies Ed25519 envelopes with no configuration. For
ML-DSA-65 (COSE `-49`) and ML-DSA-87 (`-50`) the envelope names its key by
thumbprint, so pass the producers' public keys with `candidate_keys`. They
resolve a signature; `signed` says the record verifies under one of them, not
that its producer is trusted. An ML-DSA record's `key_id` is the hex of its
envelope's `kid` (Ed25519 keeps the raw public key):

```python
from agent_action_capsule import cosekey
from cll.ledger import LedgerStore

store = LedgerStore(path, candidate_keys=[cosekey.parse(cose_key_bytes)])
```

Verifying them needs `cryptography>=48` and `agent-action-capsule>=0.20.0`,
which this package requires. The keys are not stored: `reindex()` or `recover()` without a
record's key indexes it as `unchecked`, and `reindex()` with the key restores
`signed`. `fetch()` and `scan()` return the
grade recorded by the last append or rebuild; a `by_*` lookup answered by the
lookup index verifies again with the keys the store was opened with, and one
that falls back to a scan (index missing or corrupt, or a hit that does not lead to the record
it names) returns the recorded grade.

A record's `authenticity` is one of (`unchecked` and `invalid` come only from a
re-grade; admission rejects instead):

| Grade | Meaning |
|---|---|
| `signed` | The envelope verified: at append, or at the last re-grade with the keys that reader held. |
| `unchecked` | A well-formed envelope bound to its `key_id` and `capsule_id` that this reader cannot check: no key supplied, or no ML-DSA backend. |
| `invalid` | A signature is present, and it fails or the content does not match the carried `capsule_id`. |
| `unsigned` | No signature: never signed, or stripped (the two cannot be told apart). The content is not checked against the `capsule_id`. |

Trust only `== "signed"`, never `!= "unsigned"`: `unchecked` establishes
nothing, since anyone can build an envelope that grades that way. This
vocabulary is not that of agent-action-capsule's `verify_record_signature`,
which grades an unresolved key `invalid`; the ledger grades it `unchecked`
because the ledger's caller chose which keys to supply. A store indexed by an
earlier release keeps its recorded grades until `reindex()`.

## Checkpoint signatures under a trusted key

A checkpoint signed with ML-DSA-65 (COSE `-49`) or ML-DSA-87 (`-50`) names its
key only by thumbprint, so a verifier needs the public key. Pass it as a
`TrustedKey` for the log it vouches for (`-8` or `-19` for an Ed25519 key). The
key identifier is the raw public key for Ed25519 and the RFC 9679 SHA-256 thumbprint
of the key for ML-DSA, the `key_id` and COSE `kid` a producer writes:

```python
from cll.checkpoint import TrustedKey, verify_bundle_log_integrity

key = TrustedKey("my-log", -49, ml_dsa_65_public_key_bytes)
ok, errors = verify_bundle_log_integrity(bundle, checkpoint_keys=[key])
```

That list holds non-fatal notices beside the errors.
`verify_bundle_log_integrity_detailed` takes the same arguments and returns them
apart, as `(ok, errors, notices)`. Check `ok`, not the error list: a bundle whose
`checkpoint_cose` is in the draft -01 form and otherwise passes has no errors
and is not `ok`, unless the call passes `accept_earlier_form=True`, the read of
stored history. Its notices hold the earlier-form sentence either way.

`checkpoint_keys` verifies the covering and the previous checkpoint's JSON
signatures and the attached COSE statement, each under a key trusted for that
log; a key trusted for another log, or an empty list, verifies nothing. A statement no supplied key covers, or an ML-DSA
statement with no keys, is `unverifiable` rather than invalid in
`verify_checkpoint_cose_offline`'s result (a configuration gap, not a bad
signature). The same
`trusted_keys=` is on `verify_checkpoint_signature_offline` and
`verify_checkpoint_cose_offline`, `checkpoint_keys=` on `CheckpointRunner` (a
restart then reloads a checkpoint signed by any trusted key, including one from
before a key or algorithm change; the runner's own signer must be one of them),
`HttpWitnessClient`, `ReceiptVerifier` and `WitnessDeliveryRunner`. Without keys
every function behaves as before: Ed25519 under the key the checkpoint carries.

`ReceiptVerifier` also reads a `ScrapiClient` (`POST /entries`) Receipt. A
Receipt that verifies is not one that counts: read `continuity` or
`count_receipts`. With a verifier that reads continuity, `WitnessDeliveryRunner`
marks a row whose Receipt asserts none `not-countable`; a row with eight mark
names loses its last one to make room.

The trusted-key path accepts `-8`, `-19`, `-49` and `-50` (the -03 default
profile) and refuses the others, ECDSA included. It also requires the protected
header strictly encoded (shortest-form integers, definite lengths), as Go's and
the vectors' signers write it; the order of its labels is not judged, since the
signature covers the bytes as sent. Verifying ML-DSA needs `cryptography>=48`.
Python has no ML-DSA checkpoint producer: a record's JSON signature is checked
as the bare signature over the ASCII checkpoint digest, the bytes capsule-emit's
signer signs.

### The CNSA 2.0 profile

Every checkpoint verifier takes `profile="default"` (the -03 default profile,
with an MMR_SHA256 log of 32-byte nodes) or `profile="cnsa2"` (CLL -05: ML-DSA-87
only, SHA-384 key thumbprints for `kid` and `key_id`, and an MMR_SHA384 log of
48-byte nodes). Any other name is a `ValueError`, checked before anything else,
never the default. The argument is on
`verify_checkpoint_cose_offline`, `checkpoint_outcome`,
`checkpoint_outcome_detail`, `checkpoint_key_header`,
`verify_checkpoint_signature_offline`, `verify_bundle_log_integrity` and its
`_detailed` form, `HttpWitnessClient`, `ReceiptVerifier` and
`WitnessDeliveryRunner` (constructor), `CheckpointRunner` (constructor),
`wire02.verify_wire02_checkpoint` and `continuity.count_receipts`. The
`sigprofile` functions `key_id`, `select_key`, `key_fits_alg`,
`verify_signature_profile` and `verify_record_signature` take it too, and the
MMR verifiers `verify_inclusion`, `verify_consistency` and `verify_range`
(`core` and `index`) take the log hash as `algo="sha384"`.

Pass `verify_inclusion` and `verify_range` the `leaf_format` the log was written
with. Naming none is deprecated: the call raises a `DeprecationWarning`, and a
later release requires the argument. Until then it checks the `cll-02` leaf under SHA-256, so it
returns False for a log in `mmr-profile-01`, the default for a new log in this
package's memory, JSONL, SQLite, MySQL and PostgreSQL stores.

```python
from cll.checkpoint import TrustedKey, verify_checkpoint_cose_offline

key = TrustedKey("my-log", -50, ml_dsa_87_public_key_bytes)
result = verify_checkpoint_cose_offline(statement, trusted_keys=[key], profile="cnsa2")
```

Under `"cnsa2"` a statement needs `trusted_keys` (Ed25519 and ML-DSA-65 are
refused, and a SHA-384 `kid` is a thumbprint, not a key), its commitments and
consistency-proof nodes must be 48 bytes (checks 4 and 8 of "Checking a
Checkpoint"), and a checkpoint over a SHA-256 tree, or one that mixes the two
widths, is refused. A bundle then carries 48-byte proofs and roots and a
48-byte `capsule_id` (the SHA-384 entry digest, whose leaf is the -01 positional
leaf). Digests that are not tree nodes stay SHA-256: the witness entry hash, a
receipt's entry, the checkpoint digest `cll-continuity` names, and a service's
Receipt signature policy.

The writers and the runner stay SHA-256: Python is verification-only for
SHA-384 and builds no MMR_SHA384 log, so a `CheckpointRunner(profile="cnsa2")`
only loads and verifies its stored state and then raises `InvalidError` from
`run_once` and `run`, without touching the store. Python's log stores hold
32-byte values, and a store that holds a SHA-384 log (the Go library writes
them: a version 5 JSONL journal or `cll384_*` tables) is refused with
`UnsupportedError`, whose message names `sha384`, without changing it. Python
verifies the CNSA 2.0 checkpoints Go writes over such a log
(`cnsa2-log-vectors/`).

### The `Checkpoint-Key` request header

A witness holding no key for a log cannot check that log's ML-DSA checkpoint
from its thumbprint `kid`. `HttpWitnessClient` (from its `checkpoint_keys`) and
`register_checkpoint(..., checkpoint_keys=[...])` (with `profile="cnsa2"` for a
CNSA 2.0 statement, whose `kid` is a SHA-384 thumbprint) therefore send the matching
public key, in unpadded base64url, in an optional `Checkpoint-Key` request
header on `POST /checkpoints`. Any witness may read it. It is defined by the working draft -05 (not yet posted; -04 is the latest posted),
section "The Checkpoint-Key Header Field", and says nothing about whether the
key should be trusted: that is the witness's decision. An Ed25519 statement
sends no header.

## Counting continuity Receipts

`cll.checkpoint.continuity.count_receipts`, with the checkpoint verifier
`cll.checkpoint.wire02.verify_wire02_checkpoint`.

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
  (RFC 9679), or its SHA-384 one with `profile="cnsa2"`. A service signs Receipts under COSE `-8` or `-19` (Ed25519),
  `-49` or `-50`, matching its key. The posted draft -03 does not
  report this ML-DSA support; the posted -04 does. Pass `profile="cnsa2"` to
  `count_receipts` for a CNSA 2.0 checkpoint (see "The CNSA 2.0 profile"); the
  Receipts are checked as before.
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
  reads it. It counts nothing here.

## CLL storage backends

`cll.log` implements the [CLL backend contract](https://github.com/action-state-group/checkpointed-local-log/blob/main/docs/backend-contract.md)
shared with Go, TypeScript and Rust: the `EntrySource`, `EntryStore`,
`CheckpointStateStore`, `WitnessStateStore`, `CheckpointStore` and `Backend`
protocols, their values and error classes, and five backends.

| Module | Backend | Lifecycle |
|---|---|---|
| `cll.log.memory` | `MemoryStore`, in process | constructor |
| `cll.log.jsonl` | JSONL v4 journal, single writer (POSIX `flock`) | `init(path)`, `open(path)` |
| `cll.log.sqlite` | shared SQLite schema, stdlib `sqlite3` | `init(path, log_id)`, `open(path, log_id)`, `open_read_only(path, log_id)`; [`transaction()`](https://github.com/action-state-group/checkpointed-local-log/blob/main/docs/backend-contract.md#transaction-capability) |
| `cll.log.mysql` | shared MySQL 8 schema, PyMySQL | `init(url, log_id)`, `open(url, log_id)`; `transaction()` |
| `cll.log.postgres` | shared PostgreSQL schema, psycopg 3 | `init(url, log_id)`, `open(url, log_id)`; `transaction()` |

```python
from datetime import datetime, timezone
from cll.log import AppendInput, jsonl

jsonl.init("cll.jsonl")
store = jsonl.open("cll.jsonl")
result = store.append(AppendInput(bytes(32), datetime.now(timezone.utc)))
store.close()
```

The JSONL, SQLite, MySQL and PostgreSQL formats interoperate with Go and TypeScript: a log
any of them writes opens, continues and verifies in the others. The MySQL
backend needs the `mysql` extra (`pip install "checkpointed-local-log[mysql]"`); its target is a
`mysql://user:password@host:port/database` URL. The PostgreSQL backend needs the
`postgres` extra; its target is a `postgresql://` URL or a libpq connection
string. Importing `cll` or `cll.log`
loads no database driver.

Each SQL store has `log_id` and `database_identity()`, and each SQL module has
`database_identity(connection)`. Compare the two to confirm your own connection
is on the same database as the store:

```python
from cll.log import sqlite

with store.transaction() as transaction:
    if sqlite.database_identity(transaction.connection) != sqlite.database_identity(my_connection):
        raise RuntimeError("the connection is on another database")
```

Writes on your connection are not part of the store's transaction; to commit rows
with a log append, write them on `transaction.connection`.

Outside a transaction, `store.database_identity()` is the shortcut. It probes the
connection the handle is on and never reconnects, so after a read it describes
the connection that served it, if no other thread used the handle in between.

Neither call takes the database's write lock. The value is opaque: compare it
with `==`, and do not store or log it, since it names the server or holds a local
file path. Equal values do not prove the same tables or data (a replica, a clone,
PostgreSQL's `search_path`). Unequal values can be one server reached two ways
(socket and TCP); treat unequal as a refusal, which is the safe side.

`cll.log.conformance` runs the shared conformance vectors against any backend,
including your own; see its module docstring. `cll.log.ledger` puts the
Python-specific `LedgerStore` behind `EntryStore` (without bare-identity
append) and any `LogSource` behind `EntrySource`.

The MySQL tests read `CLL_MYSQL_URL` and skip when it is unset, except under
CI, where they fail. The PostgreSQL tests read `CLL_POSTGRES_URL` and skip when
it is unset.

The authoritative specification and shared vectors live at the repository root.
See the [repository README](https://github.com/action-state-group/checkpointed-local-log#readme) for API and trust boundaries.
