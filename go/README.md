# Go CLL

Go CLL is an embeddable Go implementation of a Checkpointed Local Log
(CLL). It stores a dense sequence of opaque identities (32 bytes, or 48 for a SHA-384 log), commits those
identities to an MMR, signs checkpoints, and can submit checkpoints to external
witnesses.

The library is application-neutral. It does not understand record bodies,
signatures, authorization, application indexes, or business workflows. An
application verifies and stores its complete record first, then appends the
record's identity to CLL.

This neutrality is by decision, not omission. The [Python reference](../python/)
additionally ships a **ledger layer** — three-state
admission control, segment manifests, a lookup index, and a key-revocation
timeline — that is intentionally **not** part of the Go implementation. Go CLL
is the checkpoint + MMR + storage substrate only; admission and revocation
semantics are Python-only unless a Go consumer's demonstrated need reopens that
as a separate decision. See the [root README's cross-language scope](../README.md#cross-language-scope-the-ledger-layer-is-python-only-by-decision).

## Install

Requires Go 1.27 or newer.

```bash
go get github.com/action-state-group/checkpointed-local-log/go@latest
```

## Append identities

Choose a backend and append the identity of an already-persisted record:

```go
package main

import (
	"context"
	"crypto/sha256"
	"fmt"
	"time"

	"github.com/action-state-group/checkpointed-local-log/go/cll"
	"github.com/action-state-group/checkpointed-local-log/go/store/memory"
)

func main() {
	ctx := context.Background()
	store := memory.New()
	defer func() {
		if err := store.Close(); err != nil {
			panic(err)
		}
	}()

	// The application owns and persists the complete record.
	record := []byte(`{"order":"A-123","status":"approved"}`)
	identity := sha256.Sum256(record)

	result, err := store.Append(ctx, cll.AppendInput{
		Value:      identity[:],
		AppendedAt: time.Now().UTC(),
	})
	if err != nil {
		panic(err)
	}
	fmt.Printf("seq=%d outcome=%s\n", result.Entry.Seq, result.Outcome)
}
```

Appending the same identity again is idempotent. It returns the original entry
and timestamp with `cll.AppendIdempotent`.

## Backends

The same `cll.Backend` contract is implemented by:

```go
memoryStore := memory.New()
// Provision explicitly during setup; check each initialization error.
if err := jsonl.Init("./cll.jsonl"); err != nil { return err }
if err := sqlite.Init("./cll.sqlite", "default"); err != nil { return err }
if err := mysql.Init(ctx, dsn, "default"); err != nil { return err }
if err := postgres.Init(ctx, pgURL, "default"); err != nil { return err }

// Runtime opens never create schema, log metadata, or a journal header.
jsonlStore, err := jsonl.Open("./cll.jsonl")
sqliteStore, err := sqlite.Open("./cll.sqlite", "default")
mysqlStore, err := mysql.Open(ctx, dsn, "default")
postgresStore, err := postgres.Open(ctx, pgURL, "default")
```

- Memory is process-local and non-durable.
- JSONL is an inspectable, single-writer append-only journal.
- SQLite uses WAL transactions and supports multiple handles in one process.
- MySQL and PostgreSQL use transactional row locking and support multiple
  processes.

A backend you write yourself implements `cll.Backend`, or only `cll.EntryStore`
when it is just an entry log, and runs the shared conformance vectors from its
tests:

```go
func TestConformance(t *testing.T) {
	conformance.Run(t, conformance.Config{
		Open: func(t *testing.T) any { return newMyBackend(t) },
	})
}
```

### Committing application rows with the log

The SQLite, MySQL and PostgreSQL stores implement `cll.TransactionalStore`, so a caller can
write its own rows in the same database transaction as the log:

```go
tx, err := sqliteStore.Begin(ctx) // takes the log's write lock
if err != nil {
	return err
}
defer tx.Rollback() // does nothing after Commit

if _, err := tx.Handle().ExecContext(ctx, "INSERT INTO orders(id) VALUES(?)", id); err != nil {
	return err
}
if _, err := tx.Append(ctx, cll.AppendInput{Value: digest, AppendedAt: time.Now()}); err != nil {
	return err
}
return tx.Commit()
```

On MySQL, the application's tables must use a transactional engine such as
InnoDB: a rollback does not undo a write to a MyISAM table.

On SQLite, `Begin`'s context does not cut short its wait behind other writers
of the same process. Your own statements use the driver's placeholders: `$1`,
not `?`, on PostgreSQL.

While the transaction is open, other operations on the same store return
`cll.ErrInvalid`; read through another handle. `cll.ErrContention` means nothing
was committed: roll the transaction back and rerun the whole of it. On MySQL a
commit is durable under `innodb_flush_log_at_trx_commit=1` and, with
replication, `sync_binlog=1`; on PostgreSQL, under `fsync=on` and
`synchronous_commit=on`.

`sqlite.OpenUnvalidated`, `mysql.OpenUnvalidated` and
`postgres.OpenUnvalidated` open an existing log
without the validation of all of it that `Open` runs. Operations still check the
rows they read, but a gap, or a bad row that none reads, goes unnoticed.

A backend of your own with this capability also sets
`conformance.Config.SecondHandle`, which the transaction cases need.

`jsonl.OpenIndexed(path, indexPath)` opens a JSONL journal through a derived
SQLite index, so opening and appending do not cost in proportion to the
journal's length. The journal stays the source of truth and the index may be
deleted while no handle is open. The index path and the names derived from it
(`.new`, `.lock`, `-journal`, `-wal`, `-shm`, `.new-journal`, `.new-wal`,
`.new-shm`) belong to one journal, and the index path may not be a symbolic
link. The index is used
only while the journal still holds the last line it covers, at the same place;
anything else rebuilds it by the full replay. Earlier lines are not re-read:
`jsonl.Open` is what checks them. The index is not authenticated; it has the
journal directory's trust.

SQLite, MySQL and PostgreSQL accept an explicit log ID. The TypeScript default is
`"default"`; use that value when both runtimes must open the same log. A
different ID selects a different logical log in the same database. JSONL holds
one logical log per file.

### Relational schema

Every language that ships the SQL backends runs the same DDL, so all of them
use the same four logical tables and column names:

| Table | Purpose | Key |
| --- | --- | --- |
| `cll_meta` | CLL cursor and latest checkpoint metadata | `log_id` |
| `cll_entries` | Dense 1-based identities and append times | `log_id, seq`; identity is unique per log |
| `cll_nodes` | Ordered MMR nodes | `log_id, position` |
| `cll_witnesses` | Pending or completed witness delivery state | `log_id, witness_id, checkpoint_size` |

SQLite uses `TEXT`, `BLOB`, and `INTEGER`. MySQL uses corresponding
`VARCHAR(191)`, `LONGBLOB` or `BINARY(32)`, and unsigned integer types;
PostgreSQL uses `VARCHAR(191)`, `BYTEA` and `BIGINT`. Stored
metadata, timestamps, decimal counters, base64 values, and witness JSON use the
same portable encodings in every language. The
[CLL backend contract](../docs/backend-contract.md) gives the exact DDL and
transition rules.

SQL backends ignore application-owned tables. `Init` provisions only the generic
`cll_*` schema and requested log. A new log starts empty; initialization does not
import old records or prove migration complete. `Open` requires an existing log
and validates its state without DDL or metadata insertion. Initialization may
leave created tables after a failure and can be retried without deleting data.
This is a breaking lifecycle change: callers that provision storage must call
`Init` explicitly; read and write runtime paths call only `Open`.


### JSONL format

JSONL v4 writes newline-delimited compact JSON events:

- `cll.init`
- `entry.append`
- `cll.commit`
- `witness.commit`

Opening a v3 file returns `cll.ErrCorrupt`. A final incomplete line is removed
on recovery, while a malformed complete line is rejected. The file is locked
for the lifetime of the backend so a second writer receives
`cll.ErrContention`.

## Checkpoints

`checkpoint.Runner` incrementally scans entries, updates the MMR, and persists
signed checkpoints through the same backend:

```go
_, privateKey, err := ed25519.GenerateKey(rand.Reader)
if err != nil {
	return err
}
signer, err := checkpoint.NewEd25519Signer(privateKey)
if err != nil {
	return err
}

config := checkpoint.DefaultRunnerConfig("orders-prod")
config.Cadence.CadenceEntries = 100
config.WitnessIDs = []string{"witness.example"}

runner, err := checkpoint.NewRunner(config, store, signer)
if err != nil {
	return err
}
changed, err := runner.RunOnce(ctx, time.Now().UTC())
```

For a server, construct the runner once and call `runner.Run(serverContext)` in
a host-owned goroutine. `runner.Notify()` reduces latency after an append;
durable cursors and polling recover lost notifications and restarts.

Ed25519 checkpoint COSE records, the default, remain byte-compatible with the
TypeScript and Python CLL implementations. Of the implementations in this
repository, only Go signs ML-DSA checkpoints.

The `mmr` and `checkpoint` packages expose the same core inspection capabilities
as the TypeScript package. `mmr.CommitmentObject` returns the canonical CBOR
commitment carried by checkpoints; `checkpoint.ParseRecord` returns validated
metadata, including an optional `Record.Cadence`, and `Record.EntryHash` derives
the RFC 9162 witness entry identity. `Ed25519Signer.SignCheckpointWithCadence`
emits that optional maximum interval in seconds while the existing `Signer`
interface and `SignCheckpoint` path remain compatible.
Names and error handling remain idiomatic to Go rather than mirroring TypeScript
signatures literally.

Check an inclusion or range proof with `VerifyInclusionWithLeafFormat`,
`VerifyHexInclusionWithLeafFormat` or `VerifyRangeWithLeafFormat`, naming the
leaf format the log was written with: `mmr.LeafFormatMMR01`, the default for a
new log in this module's stores, or `mmr.LeafFormatCLL02` for an older one. No
format is assumed: these calls return false for an empty format. A SHA-384 log
has the positional leaf only, so name `mmr.LeafFormatMMR01` to
`VerifyInclusionWith` and `VerifyRangeWith`.

### Sign with ML-DSA

`checkpoint.NewMLDSASigner` signs with ML-DSA-65 (COSE `-49`) or ML-DSA-87
(`-50`). `checkpoint.ProfileCNSA2` takes ML-DSA-87 only, and its log is
MMR_SHA384 (48-byte node values, CLL -05). See
[CNSA 2.0 and SHA-384 logs](#cnsa-20-and-sha-384-logs). An ML-DSA checkpoint
names its key by thumbprint, so every reader needs the public key from you, as
a trusted signer bound to the log ID. Continuing the Ed25519 log above under an
ML-DSA key keeps its log ID and MMR, and the runner needs the old public key in
`PriorSigners` to read the checkpoint already stored.

Move a log you witness to ML-DSA only if its witness accepts ML-DSA
checkpoints.

### CNSA 2.0 and SHA-384 logs

A log has one hash, chosen when it is created and read from its store, never
inferred from a value's width: SHA-256 (the default, 32-byte entries, nodes
and peaks) or SHA-384 (48 bytes, the MMR_SHA384 log of the CNSA 2.0 profile).
Create a SHA-384 log with `NewWithHash(cll.HashSHA384)` on the memory store or
`InitWithHash` on the JSONL, SQLite, MySQL and PostgreSQL stores, then run the
checkpoint runner with an ML-DSA-87 signer built with `checkpoint.ProfileCNSA2`:

```go
store, err := memory.NewWithHash(cll.HashSHA384)
signer, err := checkpoint.NewMLDSASigner(key, checkpoint.ProfileCNSA2)
runner, err := checkpoint.NewRunner(checkpoint.DefaultRunnerConfig("my-log"), store, signer)
```

Entries are 48-byte SHA-384 digests, and the log uses the -01 positional leaf
only. `mmr.NewWithHash(mmr.SHA384, nodes)` builds the tree directly, and
`checkpoint.ParseRecordWith(mmr.SHA384, statement)` reads its checkpoints. A
SHA-384 log is stored in its own place: version 5 JSONL journals, and
`cll384_*` tables in SQLite, MySQL and PostgreSQL. SHA-256 journals, tables and
bytes are unchanged. `Open` reads the hash from the store; `OpenWithHash` asks
for one when an ID is in both sets of tables.

A log is never converted: a runner refuses a store of the other hash with
`cll.ErrUnsupported`, naming the hash it found, before it signs or writes
anything, so moving to CNSA 2.0 is a new log with a new log identity. The
runner refuses `WitnessIDs` on a SHA-384 log, since this module's witness
client and `checkpoint.StatementOutcome` read only SHA-256 checkpoints. The TypeScript, Python and Rust
libraries do not handle SHA-384 logs and refuse them as `unsupported` without
changing them. Python verifies the checkpoints Go writes
(`cnsa2-log-vectors/` at the repository root). The storage rules are in
[docs/backend-contract.md](../docs/backend-contract.md#log-hash).

This example delivers the Ed25519 checkpoints first, with the first example
under [External witnesses](#external-witnesses). Then append enough new
entries to reach the cadence (100 in the example above), or the runner signs
nothing, and rotate:

```go
mldsaKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
if err != nil {
	return err
}
mldsaSigner, err := checkpoint.NewMLDSASigner(mldsaKey, checkpoint.ProfileDefault)
if err != nil {
	return err
}
current, err := mldsaSigner.TrustedSigner("orders-prod")
if err != nil {
	return err
}
previous, err := checkpoint.NewTrustedSigner("orders-prod", checkpoint.TrustedKey{
	Kty: checkpoint.KeyTypeOKP,
	Crv: checkpoint.CurveEd25519,
	Pub: privateKey.Public().(ed25519.PublicKey),
}, checkpoint.ProfileDefault)
if err != nil {
	return err
}

config.PriorSigners = []checkpoint.TrustedSigner{previous}
runner, err = checkpoint.NewRunner(config, store, mldsaSigner)
if err != nil {
	return err
}
changed, err = runner.RunOnce(ctx, time.Now().UTC())
```

A log that starts with ML-DSA needs no `PriorSigners`. Delivering ML-DSA
checkpoints to a witness needs the trusted signers too: use the second example
under [External witnesses](#external-witnesses) from here on. A delivery runner
without them records a failed attempt on the ML-DSA row and retries it only
after a backoff.

## External witnesses

The `witness` package contains a bounded HTTP client, offline RFC 9162 receipt
verification under a pinned Ed25519 authority key, and a durable retry runner:

```go
client, err := witness.NewClient(witnessBaseURL, nil, 0)
if err != nil {
	return err
}
verifier, err := witness.NewReceiptVerifier(witnessAuthorityPublicKey)
if err != nil {
	return err
}

delivery, err := witness.NewDeliveryRunner(
	witness.DefaultDeliveryConfig(),
	store,
	map[string]witness.Submitter{"witness.example": client},
	map[string]witness.Verifier{"witness.example": verifier},
)
if err != nil {
	return err
}
_, err = delivery.RunOnce(ctx, time.Now().UTC(), cll.MaxWitnesses)
```

An ML-DSA checkpoint sent with `witness.Client` is verified three times: by the
delivery runner, the client and the receipt verifier. Give all three the same
trusted signers, here `previous` and `current` from
[Sign with ML-DSA](#sign-with-ml-dsa):

```go
trusted := []checkpoint.TrustedSigner{previous, current}
deliveryConfig := witness.DefaultDeliveryConfig()
deliveryConfig.TrustedSigners = trusted

delivery, err = witness.NewDeliveryRunner(
	deliveryConfig,
	store,
	map[string]witness.Submitter{"witness.example": client.WithTrustedSigners(trusted...)},
	map[string]witness.Verifier{"witness.example": verifier.WithTrustedSigners(trusted...)},
)
if err != nil {
	return err
}
_, err = delivery.RunOnce(ctx, time.Now().UTC(), cll.MaxWitnesses)
```

A witness holding no key for a log cannot check that log's ML-DSA checkpoint
from its thumbprint `kid`, so for one `witness.Client` also sends the matching
trusted signer's public key, in unpadded base64url, in an optional
`Checkpoint-Key` request header (`witness.KeyHeader`). Any witness may read it.
It is defined by the working draft -05 (not yet posted; -04 is the latest posted), section "The Checkpoint-Key Header Field", and says
nothing about whether the key should be trusted: that is the witness's
decision. An Ed25519 checkpoint sends no header. `SCRAPIClient` sends it the
same way on `POST /entries`, never on a poll of the Location.

Once a signer list is given, a checkpoint whose key is not listed for its log
is rejected, even an Ed25519 checkpoint that carries its own key, so keep each
earlier key in the list while its checkpoints are still queued, and remove it
afterwards: CLL -03 says a verifier SHOULD stop accepting Ed25519 for a log
that has moved to ML-DSA. A missing signer leaves the row retryable. An empty,
non-nil list trusts nothing. With no list (nil), only Ed25519 checkpoints
verify, against the key they carry. `SCRAPIClient` takes the same `WithTrustedSigners`; `ReceiptVerifier`
checks its receipts too (see below).

`RunOnce` delivers a witness's checkpoints in chain order, reading at most
`limit` due rows per witness: a checkpoint is sent only once that witness's
row for the checkpoint's `prev_size` has a receipt (or the witness has no such
row). A row without a receipt, permanent or not, holds every later checkpoint
for that witness, so a stalled witness shows as one permanent row and rows
behind it with no attempts. Rows of a witness the runner has no client for are
not read.

`witness.NewSCRAPIClient` is a `Submitter` for a SCITT Transparency Service
(`POST /entries`, draft-ietf-scitt-scrapi). It sends the checkpoint's COSE
statement with its unprotected header emptied (`checkpoint.EntryStatement`; the
protected header, payload and signature as signed), so its Receipt's leaf entry
is SHA-256 of those octets, and `Receipt.EntryHash` is the same, whatever the
unprotected header holds. For a statement whose header is empty that is the
anchor digest that agent-action-capsule interop profile v1 §6.2.2 checks. It follows `202`, `302` and `303` answers only within the
service's origin, reads the Location again after a `204`, and one
registration, its polls included, takes at most the client's request timeout.
It accepts a Receipt whose protected alg is EdDSA (-8), Ed25519 (-19) or ES256
(-7) and checks no signature: the Receipt is for the host to verify. It
carries no entry hash scheme; `ReceiptVerifier` reads it, under Ed25519 (-8 or
-19) only. A Receipt that verifies is not one that counts: a witness not
checking continuity issues one to a fork, so read `Continuity` or
`CountReceipts` before telling a person more than "witnessed".
A refusal or a Receipt may carry `UnsignedWitnessReason`, the witness's
unsigned word from `CLL-Continuity-Reason`; nothing counts by it and no store
keeps it.

The host provisions checkpoint keys, witness endpoints, and pinned authority
keys. Receipt verification proves registration and inclusion of the submitted
checkpoint. It does not independently prove application-record semantics.

When its verifier reads continuity (`ReceiptVerifier` does), the delivery runner
marks a row whose Receipt asserts none with the mark name `not-countable`; a row
with eight mark names loses its last one to make room.

## What one Receipt says about continuity

`ReceiptVerifier.Verify` proves a Receipt is a proof of inclusion. A witness
that registered a checkpoint without checking that it continues the earlier
log issues such a Receipt too. `ReceiptVerifier.Continuity` returns, after the
same verification, what the Receipt asserts: `ContinuityChecked`,
`ContinuityFirstCheckpoint` or `ContinuityNotAsserted`. Show a person
"continuity checked" only for `ContinuityChecked`. `ContinuityFirstCheckpoint`
means the witness held no earlier state to compare against: say "first
checkpoint witnessed". Either means something only from a witness you know to
apply a Consistency Registration Policy. It does not judge freshness.

## Counting continuity Receipts

`witness.CountReceipts`, with the checkpoint verifier
`checkpoint.VerifyWire02`.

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
  call `checkpoint.VerifyWire02WithProfile` or
  `witness.CountReceiptsWithProfile` with `checkpoint.ProfileCNSA2`. The profile
  does not change the Receipts: their entry and digest are SHA-256.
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
  `earlier-form`, and `ParseRecord` then `Record.VerifyEarlierFormSignature` (or `...With`)
  read it. It counts nothing here.

## Add a backend

TypeScript-style structural interfaces are expressed as Go interfaces in
[`cll/types.go`](cll/types.go). A backend implements `cll.Backend`:

```go
type Backend interface {
	EntrySource
	Append(context.Context, AppendInput) (AppendResult, error)
	GetEntry(context.Context, []byte) (Entry, error)
	CheckpointStateStore
	WitnessStateStore
	Close() error
}
```

A new backend must preserve:

- exact identities (32 bytes, or 48 for a SHA-384 log) and dense 1-based sequence allocation;
- duplicate append idempotence with the original timestamp;
- defensive copies at public boundaries;
- compare-and-set behavior for CLL and witness state;
- append-only nodes, checkpoint monotonicity, and stable error classes;
- millisecond UTC timestamps and portable integer bounds;
- bounded scans, witnesses, checkpoint bytes, and reason text;
- safe concurrent access and idempotent close.

For a backend contributed to this repository, reuse `internal/backend` for
portable encoding and state transitions, then run `internal/storetest.Run` in
its tests. Persistent multi-handle backends should also run
`internal/storetest.CrossHandle`. Backend-specific tests must cover reopen,
corruption and unsupported CLL formats, application-table coexistence for SQL
backends, and crash recovery.

## Continuous integration

GitHub Actions exposes separate checks for quality, unit tests, race tests,
checkpoint wire interoperability, JSONL continuation, SQLite continuation,
MySQL continuation and PostgreSQL continuation. The root [interoperability workflow](../.github/workflows/interop.yml)
checks checkpoint bytes across Go, TypeScript and Python, and the
[storage interlock](../.github/workflows/storage-interlock.yml) runs every
language's drivers against each storage format at the same checked-out
repository revision.

## Development

```bash
gofmt -w .
go mod tidy
go vet ./...
go test ./...
go test -race ./...
```

MySQL and PostgreSQL tests use real MySQL 8 and PostgreSQL 17 Testcontainers.
They skip locally when Docker is
unavailable, but Docker failure is a CI failure.

## License

Apache-2.0.
