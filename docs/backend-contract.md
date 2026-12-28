# CLL backend contract

Status: normative for every CLL storage backend in every language in this
repository, and for backends that users write against these interfaces.

This document is the single source of truth for the CLL entry log, checkpoint
state, witness state and full backend: their operations, semantics, error
codes, limits and storage formats. Each language's interface cites it. The
shared conformance suite in
[`backend-conformance-vectors/`](../backend-conformance-vectors/) turns the
rules below into cases that every backend runs.

The log stores opaque identities of one fixed width, 32 bytes unless its
[log hash](#log-hash) says otherwise. It does not know what an identity names. Record bodies, signatures, admission and application indexes stay with
the application.

## Interfaces and names

Names differ only by language convention: camelCase in TypeScript,
exported PascalCase in Go, snake_case in Python and Rust. TypeScript prefixes
package-level type names with `Cll` (`CllEntry`, `CllState`, `CllError`,
`CllBackend`) because it imports into a flat namespace; Go, Python and Rust
qualify them with the module (`cll.Entry`, `cll.Backend`). `cll.Backend` and
`CllBackend` are therefore the same contract name, as are `cll.State` and
`CllState`.

| Contract | Operations | Go (`go/cll`) | TypeScript (`ts/src/types.ts`) | Python (`cll.log`) | Rust (`cll::log`) |
|---|---|---|---|---|---|
| Entry source | `scanEntries` | `EntrySource` | `EntrySource` | `EntrySource` | `EntrySource` |
| Entry log | entry source + `append`, `getEntry` | `EntryStore` | `EntryStore` | `EntryStore` | `EntryStore` |
| Entry count | `entryCount` | `EntryCounter` | `EntryCounter` | `cll.log.counter.EntryCounter` | `EntryCounter` |
| Checkpoint state | `loadCll`, `commitCll` | `CheckpointStateStore` | `CheckpointStateStore` | `CheckpointStateStore` | `CheckpointStateStore` |
| Witness state | `pendingWitnesses`, `pendingWitnessesFor`, `getWitness`, `commitWitness` | `WitnessStateStore` | `WitnessStateStore` | `WitnessStateStore` | `WitnessStateStore` |
| Checkpoint store | entry source + checkpoint state + witness state | `CheckpointStore` | `CheckpointStore` | `CheckpointStore` | `CheckpointStore` |
| Full backend | entry log + checkpoint state + witness state + `close` | `Backend` | `CllBackend` | `Backend` | `Backend` |

Rust only: `CheckpointStateStore` also has `append_cll`, which takes the new
nodes and witness rows instead of the whole `next` state and applies
`commitCll`'s rules; it is a cost optimization for the SQL backends, not part
of the contract, and its default implementation calls `commitCll`.

A checkpoint runner needs only `CheckpointStore`. An application that appends
identities needs only `EntryStore`. The entry count is an interface of its own,
outside `EntryStore` and `Backend`, so that stores written before it still
implement them. The memory, JSONL, SQLite, MySQL and PostgreSQL backends in every
language implement it; Python's `cll.log.ledger` adapters predate it and do not. Python
keeps it in `cll.log.counter`, beside the `cll.log` protocols. A store may
implement a subset; it then runs the matching subset of the conformance suite.

Arguments keep this order in every language:

```text
scanEntries(afterSeq, limit)            -> Entry[]
append(input{value, appendedAt})        -> AppendResult{entry, outcome}
getEntry(value)                         -> Entry
entryCount()                            -> count
loadCll()                               -> State
commitCll(expectedSize, expectedCheckpoint, next)
pendingWitnesses(now, limit)            -> WitnessState[]
pendingWitnessesFor(witnessId, now, limit) -> WitnessState[]
getWitness(witnessId, checkpointSize)   -> WitnessState, or not found
commitWitness(expectedAttempts, next)
close()
```

Go adds a leading `context.Context` to every operation except `Close`. Go and
TypeScript are asynchronous or context-bound; the Python and Rust interfaces
are synchronous.

Rust trait methods take `&self` and borrow their inputs (`&AppendInput`,
`&State`, `&WitnessState`); backends synchronize internally, so one handle can
be shared across threads like a Go backend.

## Log hash

A log has one log hash, the hash behind its MMR: `sha256` (MMR_SHA256, 32-byte
nodes) or `sha384` (MMR_SHA384, 48-byte nodes, the log hash of the CNSA 2.0
profile of CLL -05). The hash is a property of the log:

- It is chosen when the log is created and read from the store afterwards. A
  library never infers it from the width of a value, and never changes it. A
  log is not converted from one hash to the other: moving to CNSA 2.0 is a new
  log with a new log identity.
- It sets the width of every entry `value`, node and checkpoint peak: 32 bytes
  for `sha256`, 48 for `sha384`. A value of the other width is `invalid`.
- `sha256` is the default. A `sha256` log's tables, files and bytes are exactly
  what they were before log hashes existed.
- A checkpoint runner writes only the log hash of its signer's profile: the
  default profile writes `sha256` logs and the CNSA 2.0 profile `sha384` logs. A
  runner whose signer's hash is not the store's log hash refuses before it signs
  or writes anything.
- A library or store that does not handle a log's hash refuses it as
  `unsupported`, and the message names the hash found (for example
  `sha384`). It refuses before it reads a value of that width as 32 bytes, and
  leaves the log unchanged: no write, no repair, no truncation, no table
  created. The Go and Rust libraries build `sha384` logs; the TypeScript and
  Python libraries refuse them in every storage format.
- A witness receipt's `entryHash` is 64 hexadecimal digits in a log of either
  hash. It binds the signed checkpoint payload with SHA-256 and is not a tree
  node, so the log hash does not change it.

## Values

| Value | Fields | Rules |
|---|---|---|
| Entry | `seq`, `value`, `appendedAt` | `seq` is dense and 1-based. `value` is exactly the log hash's width, 32 bytes for `sha256`. `appendedAt` is UTC with millisecond precision. |
| AppendInput | `value`, `appendedAt` | The application supplies the observation time. |
| AppendResult | `entry`, `outcome` | `outcome` is `inserted` or `idempotent`. |
| State | `hash?`, `size`, `nodes`, `indexedSeq`, `firstPendingAt?`, checkpoint?, `witnesses` | `hash` is the [log hash](#log-hash), `sha256` when absent; it never changes. `size` equals the node count. The optional checkpoint is a complete tuple of `bytes`, `size`, `indexedSeq` and `peaks`, or absent. |
| WitnessState | `witnessId`, `checkpointSize`, `checkpoint`, `attempts`, `nextAttemptAt`, receipt?, `permanent`, `lastError?`, `marks?` | The key is (`witnessId`, `checkpointSize`). The optional receipt has `bytes` and optional `entryHash`, `entryHashScheme`, `leafIndex` and `treeSize`. `marks` is the [structured outcome](#witness-marks) beside `lastError`. |

TypeScript flattens the checkpoint tuple into `checkpoint`, `checkpointSize`,
`checkpointIndexedSeq` and `checkpointPeaks`, and the receipt into `receipt`,
`entryHash`, `entryHashScheme`, `leafIndex` and `treeSize`, which are also the
[portable field names](#portable-encodings). Go, Python and Rust group them in
a checkpoint struct and a receipt struct. Either way the tuple is all present or
all absent.

Every byte value a backend returns is a copy: mutating it never changes stored
state or another caller's result.

## Error codes

Every failure carries exactly one code.

| Code | Meaning | Go | TypeScript | Python | Rust |
|---|---|---|---|---|---|
| `not_found` | A direct lookup found nothing | `ErrNotFound` | `CllError` code `not_found` | `NotFoundError` | `ErrorCode::NotFound` |
| `invalid` | A caller-supplied value or transition breaks the contract | `ErrInvalid` | `invalid` | `InvalidError` | `ErrorCode::Invalid` |
| `corrupt` | Durable bytes, rows or events are malformed or inconsistent | `ErrCorrupt` | `corrupt` | `CorruptError` | `ErrorCode::Corrupt` |
| `closed` | The backend was closed | `ErrClosed` | `closed` | `ClosedError` | `ErrorCode::Closed` |
| `contention` | A compare-and-set failed, or another writer holds the log | `ErrContention` | `contention` | `ContentionError` | `ErrorCode::Contention` |
| `rejected` | A witness or offline verification permanently rejected a response | `ErrRejected` | `rejected` | `RejectedError` | `ErrorCode::Rejected` |
| `unsupported` | The store does not offer this operation (see [capabilities](#capabilities)), or the library does not handle the log's [log hash](#log-hash) (the message names it) | `ErrUnsupported` | `unsupported` | `UnsupportedError` | `ErrorCode::Unsupported` |

Go errors wrap the sentinel, so callers test with `errors.Is`. TypeScript
throws `CllError` with a `code`. Python raises a subclass of `CllError`, whose
`code` attribute is the code string. Rust returns `cll::log::Error`, whose
`code()` is an `ErrorCode`.

`rejected` is not produced by storage operations. It is listed so that one code
set covers the whole library.

I/O and database-driver failures that no rule above classifies, such as a lost
connection or a permission error, carry no CLL code in Go and TypeScript: they
are the platform's own errors. Rust gives every `Error` a code, so it reports
them as `ErrorCode::Storage` (`storage`). No contract condition produces it,
and the conformance vectors never expect it.

### Not found

`getEntry` reports `not_found` as an error in every language.

`getWitness` reports `not_found` with each language's idiom for an absent
value: TypeScript resolves `undefined`, Python returns `None`, Rust returns
`Ok(None)`. Go has no optional return, so `GetWitness` returns `ErrNotFound`.
Checkpoint and witness runners look up witness rows that may not exist yet,
so absence there is ordinary control flow rather than a caller error. A
malformed key is still `invalid`, never not found.

### Intentional differences

These differences from the tables above are deliberate. Conformance runners
account for each one.

- **Python time range.** Python's `datetime` holds only years 0001..9999, a
  subset of the portable range. A caller time outside it cannot be constructed
  in Python, and its encoded form is `invalid` when decoded (the conformance
  runner treats it as an unrepresentable argument). A stored time outside it
  is `corrupt`, so a log that holds one, written by another language, does not
  open in Python. Python backends lack the `extended-years` capability and
  skip the `entries/extended-years` case. Within years 0001..9999 the
  encodings are identical.
- **Python times are instants.** Python takes and returns timezone-aware UTC
  `datetime` values. A naive `datetime` is `invalid`, never read as local or
  UTC time.
- **Python value names.** The state is `cll.log.CllState`, its checkpoint
  tuple `CheckpointState` and its receipt `WitnessReceipt`; `cll.log.State`
  does not exist. The other names follow the snake_case convention.
- **Python database identity.** The Python SQL stores add `log_id` and
  `database_identity()`, and their modules `database_identity(connection)`, to
  check without the write lock that a caller's connection is on the store's
  database. They are not backend operations, and the value is not portable:
  compare it only within one process; it is not comparable across languages or
  backends.
- **Python `LedgerStore`.** `cll.ledger.store.LedgerStore` keeps its own
  format and is not part of storage interop. `cll.log.ledger.LedgerEntryStore`
  puts it behind `EntryStore` without the `digest-append` capability, and
  `cll.log.ledger.LogSourceEntries` puts any `LogSource` behind `EntrySource`;
  their module docstring defines the mapping, including how `appendedAt` is
  derived from the capsule `timestamp`.

## Operations

Every operation checks `closed` first. `commitCll` then compares the expected
size and checkpoint (`contention`), validates `next` (`invalid`) and finally
applies the transition rules (`contention`). Every other operation validates
its arguments (`invalid`) before it consults stored state (`not_found`,
`contention`). The conformance cases pin this order, so backends report the
same code when one call breaks several rules.

### Entry log

| Operation or condition | Result |
|---|---|
| `append` of a new value of the log hash's width (32 bytes for `sha256`) | Allocate the next dense 1-based `seq`, truncate `appendedAt` to whole UTC milliseconds, return `inserted`. Append is atomic. |
| `append` of a value already in the log | Return the original entry, with its original `seq` and `appendedAt`, and `idempotent`. The new time is ignored. |
| `append` with a value that is not the log hash's width, or a time outside the [portable range](#limits) | `invalid` |
| `getEntry` of a stored value | The entry |
| `getEntry` of an absent value | `not_found` |
| `getEntry` of a value that is not the log hash's width | `invalid` |
| `scanEntries(afterSeq, limit)` | Entries with `seq > afterSeq` in ascending order, at most `limit`. `afterSeq` beyond the last entry returns an empty list. |
| `scanEntries` with `afterSeq` above `MaxPortableInteger`, or `limit` outside 1..`MaxScanLimit` | `invalid` |
| `entryCount` | The number of entries: 0 for a new log, otherwise the last `seq`, because sequences are dense. An idempotent `append`, or one that fails validation, leaves it unchanged. SQL backends answer it from `MAX(seq)` rather than by counting rows. |

### Checkpoint state

`commitCll(expectedSize, expectedCheckpoint, next)` is a compare-and-set.
`expectedCheckpoint` is the exact current checkpoint bytes, or absent when the
state has no checkpoint.

| Condition | Result |
|---|---|
| `loadCll` on a new backend | `size` 0, `indexedSeq` 0, no nodes, no checkpoint, no witnesses |
| `expectedSize` or `expectedCheckpoint` differs from the current state | `contention` |
| `next.size` differs from the node count, a node is not the log hash's width, or `size` is not a complete MMR whose leaf count is `indexedSeq` | `invalid` |
| `next` changes an existing node, or `size` or `indexedSeq` moves backward | `invalid` |
| The checkpoint tuple is incomplete, its bytes are empty or exceed `MaxCheckpointBytes`, its size is 0 or above `next.size`, its `indexedSeq` is above `next.indexedSeq`, or a peak is not the log hash's width | `invalid` |
| A checkpoint is removed, its size or `indexedSeq` moves backward, or its bytes, `indexedSeq` or peaks change at the same size | `contention` |
| `next` contains a witness key twice, or a witness row breaks the witness rules | `invalid` |
| `next` adds a witness key | Insert the complete row |
| `next` repeats an existing witness key with the same checkpoint bytes | Keep the current row unchanged. Only `commitWitness` changes delivery state. |
| `next` repeats an existing witness key with different checkpoint bytes | `contention` |
| `next` omits a stored witness row | Keep the stored row. Witness rows are never deleted. |

The witness order that `loadCll` returns is not part of the contract; compare
witness lists by key.

### Witness state

| Condition | Result |
|---|---|
| `pendingWitnesses(now, limit)` | Rows with no receipt, not permanent and `nextAttemptAt <= now`, ordered by numeric `checkpointSize` and then by `witnessId` (byte order), at most `limit` |
| `pendingWitnesses` with `limit` outside 1..`MaxWitnesses` or `now` outside the portable range | `invalid` |
| `pendingWitnessesFor(witnessId, now, limit)` | The `pendingWitnesses` rows of that witness only, ordered by numeric `checkpointSize`, at most `limit`; empty for a witness with no due row |
| `pendingWitnessesFor` with a `witnessId` outside the [identifier rules](#limits), `limit` outside 1..`MaxWitnesses` or `now` outside the portable range | `invalid` |
| `getWitness` with an identifier outside the [identifier rules](#limits), or `checkpointSize` 0 | `invalid` |
| `getWitness` of an absent key | not found, as described in [Not found](#not-found) |
| `commitWitness(expectedAttempts, next)` with `next` breaking the witness rules | `invalid` |
| `commitWitness` with no stored row for the key, a stored `attempts` different from `expectedAttempts`, or different checkpoint bytes | `contention` |
| `commitWitness` otherwise | Replace the row with `next` |

Witness rules: a valid identifier, `checkpointSize` above 0, checkpoint bytes of
1..`MaxCheckpointBytes`, `attempts` within 0..4294967295, a portable
`nextAttemptAt`, `lastError` at most
`MaxReasonBytes` UTF-8 bytes, and, when a receipt is present, receipt bytes of
1..`MaxWitnessResponseBytes`, an `entryHash` of 64 lowercase hex digits,
`entryHashScheme` equal to `legacy`, and `leafIndex` and `treeSize` within
0..`MaxPortableInteger`. Receipt metadata without receipt bytes is not
representable. `marks` follow the rules below.

#### Witness marks

`marks` carries a delivery row's outcome beside `lastError`, so a caller sets and
reads it without touching the cause text. Its members: `version`, `names`,
`httpStatus`, `tip` (`size`, `root`), `timedOutAt` and `reason`.

- `version` is 0 for a row written before marks existed and 1 for a row a
  current build wrote. A store stamps 1 on every witness row it writes for a
  caller, in `commitWitness` and for each witness row `commitCLL` adds; it never
  stamps a row it replays from a log or keeps. A version above 1 is `invalid`
  (`corrupt` when read).
- `names` are at most 8 identifiers without duplicates, stored sorted.
- `httpStatus` is 0 (unset) or 100..599.
- `tip` is absent or has a `size` within 0..`MaxPortableInteger` and a `root` of
  lowercase hex, 64 characters for a SHA-256 log and 96 for a SHA-384 log.
- `timedOutAt` is a portable UTC time. `reason` is at most 256 UTF-8 bytes.

On the wire `marks` follows `lastError` and every member but `version` is
omitted when empty; `tip.size` is a decimal string. A row with no `marks`, or a
`marks` member without `version`, reads as version 0. `lastError`'s meaning and cap are unchanged, and a
change to `marks` never changes it.

#### Held and permanent witness rows

The Go, Rust, Python and TypeScript delivery runners release a checkpoint to a
witness only once that witness's row for the checkpoint's `prev_size` has a
receipt, or when the witness has no row for it (the witness's own answer then
decides). A row without a receipt therefore holds the checkpoints that follow it
on that witness, each through its `prev_size` row. A permanent row is never returned by
`pendingWitnesses` or `pendingWitnessesFor`, so it holds that witness until the
row changes; the runners never change it, and `RunOnce` reports nothing for a
held witness.

There is no automatic recovery. To find a held witness, read the state with
`loadCll` and look for that witness's rows with `permanent` true and no receipt;
a held row whose stored checkpoint fails verification is marked permanent too,
so there can be several, and the lowest `checkpointSize` is the one to clear
first. To resume delivery, write it back with `commitWitness`
(`expectedAttempts` equal to the stored `attempts`, same checkpoint bytes) with
`permanent` false and `nextAttemptAt` at or before now. The runner then retries
it and, on success, releases the later checkpoints in order.

Clearing helps only when the refusal was transient or its cause is fixed. If the
witness refuses the checkpoint again the row becomes permanent again, and a row
whose stored checkpoint fails verification becomes permanent again before any
send (its bytes cannot be changed: `commitWitness` returns `contention` on
different bytes, and rows are never deleted). A witness that is already at or
past the held checkpoint is not detected, because the runners cannot read a
witness's position, so for that case and for a corrupt stored checkpoint there
is no supported recovery until "witness ahead" is delivered
(checkpointed-local-log#130 records it as deferred from #91).

### Lifecycle

| Condition | Result |
|---|---|
| `close` | Succeeds, including when repeated |
| Any other operation after `close` | `closed`, before any argument validation |
| Opening durable state that is malformed or inconsistent | `corrupt`; the stored bytes are left untouched |
| A second writer opens a single-writer store (JSONL) | `contention` |

Persistent backends separate provisioning from opening. `init` creates the
file, tables or initial metadata and is idempotent. `open` requires existing
state and never creates it. In-memory backends have only a constructor.
TypeScript predates this split and has no separate `init`: `JsonlStore.open`
creates a missing file, truncates an incomplete final line and writes
`cll.init`, and `SqliteStore.open`, `MysqlStore.open` and `PostgresStore.open`
create tables and metadata. Code that must open a log without changing it uses
another language's `open`.
Python's backend modules expose `init` and `open` as functions
(`cll.log.jsonl.init(path)`, `cll.log.sqlite.open(path, log_id)`,
`cll.log.mysql.open(url, log_id)`, `cll.log.postgres.open(url, log_id)`).
Rust's are `JsonlStore`, `SqliteStore`, `MysqlStore` and `PostgresStore`, each
with `init` and `open`, and `MemoryStore::new`. Rust's JSONL backend is Unix-only, because
the writer lock is `flock(2)`; on Unix targets without it (Solaris, newlib,
NuttX) opening a journal is `unsupported`.

## Transaction capability

A SQL backend may offer one database transaction that holds the log's write
lock, so an application commits its own rows in the same database together with
the log. It is optional: a backend without it is still a `Backend`. The SQLite,
MySQL and PostgreSQL backends offer it in every language:

| Language | Begin | Ending it |
|---|---|---|
| Go | `Begin(ctx)` (`cll.TransactionalStore`), returning a `cll.Transaction` | `Commit`, `Rollback`; `Rollback` after the end does nothing |
| Rust | `transaction()` (`log::Transactional`), returning a `LogTransaction` | `commit`, `rollback`; drop rolls back |
| Python | `transaction()`, a context manager | commits when the block ends, rolls back when it raises |
| TypeScript | `transaction(callback)` (`TransactionStore`) | commits when the callback resolves, rolls back when it rejects |

| Operation or condition | Result |
|---|---|
| begin | Start a transaction and take the log's write lock before any read: `BEGIN IMMEDIATE` (SQLite); `READ COMMITTED` and `SELECT ... FOR UPDATE` on the log's `cll_meta` row (MySQL and PostgreSQL). Contention left after the bounded wait is `contention`. |
| `append`, `commitCll` in the transaction | The rules of [`append`](#entry-log) and [`commitCll`](#checkpoint-state), not yet visible to other connections |
| commit | Every write becomes visible and durable together, the application's included |
| rollback | No write remains |
| an operation after one failed | `invalid`; the transaction can only roll back |
| commit after an operation failed | `invalid`, and the transaction is rolled back |
| an operation or commit after the database ended the transaction itself (a deadlock victim, for one) | `contention`; nothing is written, the application's included |
| an operation after commit or rollback | `invalid` |

The transaction offers `append` and `commitCll` only; `commitWitness` and the
reads are not part of it. It also gives the application its connection for its
own writes. The
backend does not watch those statements, so the application:

- uses the connection only until the transaction ends;
- does not change the connection's settings (`synchronous`, isolation level,
  autocommit);
- runs only statements a rollback undoes, never `COMMIT`, `ROLLBACK` or, on
  MySQL, a statement that commits implicitly (DDL, for one), nor a connection
  method that commits on its own (`executescript` on Python's `sqlite3`), and
  on PostgreSQL never `PREPARE TRANSACTION`;
- lets a failed statement of its own roll the transaction back, instead of
  catching the error and continuing.

While the transaction is open, no other operation on the same backend handle
runs. One from whoever holds the transaction (the thread in Python and Rust, the
callback in TypeScript) is `invalid`; one from elsewhere waits until the
transaction ends. Go cannot tell its callers apart, so every one is `invalid`
there. In TypeScript, a SQLite write to the same database through another handle
waits too, and is `contention` from inside the callback. The backend never
retries: after `contention` the application reruns the whole transaction.

A commit is durable under `synchronous=FULL`, which the SQLite backends set,
and on MySQL under the server settings
`innodb_flush_log_at_trx_commit=1` and, with replication, `sync_binlog=1`, and
on PostgreSQL under `fsync=on` and `synchronous_commit=on` (the server
defaults). Surviving the loss of a primary also needs synchronous replication,
which the application's deployment configures.

PostgreSQL answers `COMMIT` in a failed transaction by rolling back without an
error, so a PostgreSQL backend checks that the transaction can still commit
before each of its operations and before it commits, and otherwise reports
`contention`.

## Opening without full validation

A persistent SQL backend may open an existing log without validating its
complete state, for reading and for appending. It checks that the log's
metadata exists (on MySQL also
[the four tables and their engine](#relational-schema), on PostgreSQL the four
tables and their kind), and every operation
still rejects as `corrupt` a malformed row it reads. The full validation reads
every entry (sequence numbers dense from 1, value length, appended time) and
the CLL state; without it, a gap or a bad old row that an operation does not
read goes unreported by that operation. The CLL state is still checked
whenever `loadCll` or `commitCll` reads it. Opening with the full validation
stays available and is the default. Without it:
`open(..., validate=False)` in Python, `open(..., { validate: false })` in
TypeScript, `OpenUnvalidated` in Go and `open_unvalidated` in Rust, each for
SQLite, MySQL and PostgreSQL.

Python also has `cll.log.sqlite.open_read_only(path, log_id, *,
immutable=False)`, which no other backend has to provide. It opens with SQLite
`mode=ro` without the full validation, takes no writer lock, reads committed
data while another connection writes, and reports every write as `unsupported`.
SQLite cannot open a WAL database that has no `-wal` and `-shm` files in a
directory the process cannot write, such as a copy on read-only media. That
copy needs `immutable=True`, the caller's promise that nothing changes the file
while the handle is open; SQLite then neither locks nor detects changes. With
`immutable=True`, opening is `invalid` when a `-wal` or `-journal` file exists,
because SQLite would ignore it.

## Capabilities

A store that implements `EntryStore` but cannot accept a bare identity, for
example because each entry must first be written as a full application record,
returns `unsupported` from `append` for an identity it does not already hold,
and returns the existing entry as `idempotent` for one it does. It still
validates the value first (`invalid`). Such a store declares the
`digest-append` capability as absent and runs only the conformance cases that
do not need it.

## Limits

| Name | Value |
|---|---|
| `EntryBytes` | 32 (the `sha256` width; 48 for `sha384`) |
| `MaxWitnesses` | 32 |
| `MaxCheckpointBytes` | 65536 |
| `MaxJournalEventBytes` | 4194304 |
| `MaxWitnessResponseBytes` | 2097152 |
| `MaxIdentifierBytes` | 191 |
| `MaxReasonBytes` | 4096 |
| `DefaultScanLimit` | 100 |
| `MaxScanLimit` | 1000 |
| `MaxPortableInteger` | 9007199254740991 |
| `MinPortableUnixMillis` | -8640000000000000 |
| `MaxPortableUnixMillis` | 8640000000000000 |

Identifiers are 1..191 UTF-8 bytes matching `^[A-Za-z0-9._:/-]+$`. Entry
sequences and receipt positions never exceed `MaxPortableInteger`, because
TypeScript reads SQLite sequences and receipt positions as JavaScript numbers.
Times fall within the ECMAScript `Date` range: caller input outside it is
`invalid`, durable data outside it is `corrupt`.

MMR sizes have a smaller maximum than `MaxPortableInteger`: all four libraries
refuse a checkpoint statement whose `log_size` is 2^50 (1125899906842624) or
more. In the Python MMR core (`cll.checkpoint.core`), `peaks`, `leaf_count` and
the proof functions refuse such a size too. The largest complete size they
accept is 2^50 - 1.

## Portable encodings

Persistent JSON is compact UTF-8 without insignificant whitespace. Readers
accept unknown additive object fields and reject unknown event types, missing
required fields, invalid encodings and index columns that disagree with the
JSON they repeat.

| Logical value | Encoding |
|---|---|
| Counters and sequences (`seq`, `size`, `indexedSeq`, `checkpointSize`, ...) | Base-10 JSON string, no leading zero |
| Entry values, nodes, checkpoint, peaks and receipt bytes | RFC 4648 standard base64 with padding |
| Times | `Date.prototype.toISOString()` form with exactly three fraction digits, for example `2026-09-01T12:00:00.000Z`; years outside 0000..9999 use the signed six-digit form |
| `attempts`, `leafIndex`, `treeSize` | JSON numbers |
| Optional values | Field absent, never `null` |

A reader refuses a stored witness row that carries an optional member (`receipt`, `entryHash`,
`entryHashScheme`, `leafIndex`, `treeSize`, `lastError`, `marks`) as `null`: it is
`corrupt`, not absent. The `witnessRows` vectors in
`backend-conformance-vectors/vectors.json` run each member as null, absent and
present.

Entry:

```json
{"seq":"1","value":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","appendedAt":"2026-09-01T12:00:00.000Z"}
```

State field names: `size`, `nodes`, `indexedSeq`, `firstPendingAt`,
`checkpoint`, `checkpointSize`, `checkpointIndexedSeq`, `checkpointPeaks`,
`witnesses`.

Witness field names: `witnessId`, `checkpointSize`, `checkpoint`, `attempts`,
`nextAttemptAt`, `receipt`, `entryHash`, `entryHashScheme`, `leafIndex`,
`treeSize`, `permanent`, `lastError`, `marks`.

### JSONL v4

One file holds one log. The log identity used in signed checkpoints is runner
configuration and is not written to the journal.

Every durable event is one compact JSON object with `version: 4`, ending in a
newline:

```json
{"version":4,"type":"cll.init"}
{"version":4,"type":"entry.append","entry":{"seq":"1","value":"...","appendedAt":"..."}}
{"version":4,"type":"cll.commit","expected_size":"0","state":{"size":"1","indexedSeq":"1","nodes":["..."],"witnesses":[]}}
{"version":4,"type":"witness.commit","expected_attempts":0,"witness":{"witnessId":"primary","checkpointSize":"1","checkpoint":"...","attempts":1,"nextAttemptAt":"...","permanent":false}}
```

- `cll.commit` carries `expected_checkpoint` only when a checkpoint is
  expected. Its `state.nodes` holds only the nodes this commit adds and its
  `state.witnesses` only the witness rows it adds.
- Replay rebuilds full state and applies the same transition rules as a live
  mutation; a complete line that fails them is `corrupt`.
- `cll.init` is written once, as the first line of a new file. Replay accepts
  it while the log has no entries and no nodes, and treats it as `corrupt`
  afterwards.
- The writer takes a non-blocking exclusive lock on the journal file
  descriptor itself (`flock`), never a sidecar file, so writers in different
  languages exclude each other. A writer that cannot take it fails with
  `contention`.
- An event is durable once its complete line is written and fsynced. A failed
  write is truncated back to the previous durable offset.
- `init` truncates an incomplete final line. `open` rejects one without
  changing the file (TypeScript's `open` truncates it, see
  [Lifecycle](#lifecycle)). A malformed complete line is `corrupt`. A
  version 3 journal is legacy data and is also `corrupt`.
- No event may exceed `MaxJournalEventBytes`.

### JSONL v5

A journal of a log hash other than `sha256` is version 5; a `sha256` journal is
version 4, byte for byte as above. Version 5 differs only in the header: every
event carries `version: 5`, and the first line names the hash, which is
required:

```json
{"version":5,"type":"cll.init","hash":"sha384"}
```

Entry values, nodes and peaks in a version 5 journal are the hash's width. A
version 5 header without a `hash` string, a `hash` of `sha256` (that journal is
version 4), or a `hash` in a version 4 header is `corrupt`. A library that does
not handle the named hash refuses the journal as `unsupported`, naming it, in
both `open` and `init`, and does not change the file. Every library released
before log hashes reads only version 4 and reports a version 5 journal as
`corrupt`, also without changing it.

### JSONL v6

A `sha256` log in the `mmr-profile-01` leaf format has a journal that starts at
version 4 and moves to version 6: the first `cll.commit` that leaves the log in
that format, and every later line of any type, carries `version: 6`. Nothing
else about the lines changes. The format is read from the log, by comparing
node 0 with the leaf of entry 1 in each format; nothing in the journal names it.

```json
{"version":4,"type":"cll.init"}
{"version":4,"type":"entry.append","entry":{"seq":"1","value":"...","appendedAt":"..."}}
{"version":6,"type":"cll.commit","expected_size":"0","state":{"size":"1","indexedSeq":"1","nodes":["..."],"witnesses":[]}}
```

- The move happens once, on a `cll.commit`. A version 6 line of another type
  before it, a version 6 `cll.commit` that leaves the log in the older format,
  and a version 4 line after it are `corrupt`.
- A journal in the `mmr-profile-01` format whose lines are all version 4, which
  Go 0.12.0 and TypeScript 0.12.0 write when a caller names that format, opens
  as before. Its next `cll.commit` moves it.
- A log in the older format stays at version 4, byte for byte as above.
- The store needs the log's first entry to tell the format. A checkpoint store
  that holds no entries, because the program reads them from another source,
  gets no mark, in JSONL or in SQLite: keep the releases named below away from
  such a log in the `mmr-profile-01` format.

Releases up to Go 0.12.0, TypeScript 0.12.0, Python 0.18.0 and Rust 0.13.0 do
not know version 6. They report a version 6 journal as `corrupt` ("unsupported JSONL
schema version") and do not change it. That refusal is the purpose of version 6:
except for Go 0.12.0 and TypeScript 0.12.0, which know both leaves, those
releases append the older leaf to any log, so they would sign a checkpoint over
leaves of both formats and report success
([#401](https://github.com/action-state-group/checkpointed-local-log/issues/401)).

### Relational schema

SQLite, MySQL and PostgreSQL use the same four tables, keyed by a caller-chosen log ID, so
one database holds several logs. `default` is the conventional ID. The DDL is
byte-for-byte the same in every language.

SQLite:

```sql
CREATE TABLE IF NOT EXISTS cll_meta (
  log_id TEXT PRIMARY KEY,
  state BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS cll_entries (
  log_id TEXT NOT NULL,
  seq INTEGER NOT NULL,
  value BLOB NOT NULL,
  appended_at TEXT NOT NULL,
  PRIMARY KEY(log_id, seq),
  UNIQUE(log_id, value)
);
CREATE TABLE IF NOT EXISTS cll_nodes (
  log_id TEXT NOT NULL,
  position INTEGER NOT NULL,
  node BLOB NOT NULL,
  PRIMARY KEY(log_id, position)
);
CREATE TABLE IF NOT EXISTS cll_witnesses (
  log_id TEXT NOT NULL,
  witness_id TEXT NOT NULL,
  checkpoint_size TEXT NOT NULL,
  attempts INTEGER NOT NULL,
  witness BLOB NOT NULL,
  PRIMARY KEY(log_id, witness_id, checkpoint_size)
);
```

MySQL 8:

```sql
CREATE TABLE IF NOT EXISTS cll_meta (
  log_id VARCHAR(191) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin PRIMARY KEY,
  state LONGBLOB NOT NULL
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS cll_entries (
  log_id VARCHAR(191) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
  seq BIGINT UNSIGNED NOT NULL,
  value BINARY(32) NOT NULL,
  appended_at VARCHAR(32) NOT NULL,
  PRIMARY KEY(log_id, seq),
  UNIQUE KEY uq_cll_entry(log_id, value)
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS cll_nodes (
  log_id VARCHAR(191) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
  position BIGINT UNSIGNED NOT NULL,
  node BINARY(32) NOT NULL,
  PRIMARY KEY(log_id, position)
) ENGINE=InnoDB;
CREATE TABLE IF NOT EXISTS cll_witnesses (
  log_id VARCHAR(191) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
  witness_id VARCHAR(191) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
  checkpoint_size VARCHAR(32) NOT NULL,
  attempts INT UNSIGNED NOT NULL,
  witness LONGBLOB NOT NULL,
  PRIMARY KEY(log_id, witness_id, checkpoint_size)
) ENGINE=InnoDB;
```

A MySQL log requires all four tables on the InnoDB engine, which its
transaction guarantees rest on, and a database user who can see all four. An
open that does not create tables refuses a table that is missing (or not
visible) as `corrupt`, and every open refuses another engine, or a view, the
same way. Initialization, TypeScript's default `open` included, creates missing
tables, but refuses an existing table of another engine before it creates or
writes anything. The check is made when a log is opened or initialized; a table
whose engine is changed while the log is open is not detected until the next
open.

Log and witness IDs are compared exactly, so the MySQL ID columns take
`utf8mb4_bin`. Tables made by an earlier release keep the server's default
collation, which ignores case. There, opening or initializing a log whose ID
differs only in case from a stored one is `invalid`, a witness ID in another
case is not found, and two witness IDs that differ only in case cannot both be
stored at one checkpoint size (the write fails as `contention`). Changing the
columns removes the last limit; run it with writers stopped, and the same for
the `cll384_*` tables. An earlier release let a log be opened under another
case of its ID and stored that spelling on the rows it wrote, which the exact
columns would hide, so first give every row its log's stored spelling:

```sql
UPDATE cll_entries t JOIN cll_meta m ON t.log_id = m.log_id SET t.log_id = m.log_id;
UPDATE cll_nodes t JOIN cll_meta m ON t.log_id = m.log_id SET t.log_id = m.log_id;
UPDATE cll_witnesses t JOIN cll_meta m ON t.log_id = m.log_id SET t.log_id = m.log_id;
ALTER TABLE cll_meta MODIFY log_id VARCHAR(191) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL;
ALTER TABLE cll_entries MODIFY log_id VARCHAR(191) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL;
ALTER TABLE cll_nodes MODIFY log_id VARCHAR(191) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL;
ALTER TABLE cll_witnesses
  MODIFY log_id VARCHAR(191) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
  MODIFY witness_id VARCHAR(191) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL;
```

PostgreSQL:

```sql
CREATE TABLE IF NOT EXISTS cll_meta (
  log_id VARCHAR(191) PRIMARY KEY,
  state BYTEA NOT NULL
);
CREATE TABLE IF NOT EXISTS cll_entries (
  log_id VARCHAR(191) NOT NULL,
  seq BIGINT NOT NULL,
  value BYTEA NOT NULL,
  appended_at VARCHAR(32) NOT NULL,
  PRIMARY KEY(log_id, seq),
  UNIQUE(log_id, value)
);
CREATE TABLE IF NOT EXISTS cll_nodes (
  log_id VARCHAR(191) NOT NULL,
  position BIGINT NOT NULL,
  node BYTEA NOT NULL,
  PRIMARY KEY(log_id, position)
);
CREATE TABLE IF NOT EXISTS cll_witnesses (
  log_id VARCHAR(191) NOT NULL,
  witness_id VARCHAR(191) NOT NULL,
  checkpoint_size VARCHAR(32) NOT NULL,
  attempts BIGINT NOT NULL,
  witness BYTEA NOT NULL,
  PRIMARY KEY(log_id, witness_id, checkpoint_size)
);
```

A PostgreSQL log's tables are the ones the connection's `search_path` resolves.
All four are in one schema and are ordinary logged tables: every open and initialization refuses a
view, a partitioned or foreign table, or an unlogged or temporary table (which
PostgreSQL can empty), or tables resolved from different schemas, as
`corrupt`. PostgreSQL DDL is transactional, so
initialization creates all four tables in one transaction or none, and treats a
database that holds only some of them as `corrupt`. Initializers, in every
language, serialize on `pg_advisory_xact_lock(1668050015)`.

- `cll_meta.state` holds the state JSON with empty `nodes` and `witnesses`;
  `init` writes `{"size":"0","indexedSeq":"0","nodes":[],"witnesses":[]}`.
- In SQLite, the state of a `sha256` log in the `mmr-profile-01` leaf format has
  one more member, last: `"leaf":"mmr-profile-01"`. The commit that first writes
  it creates this trigger, in the same transaction:

  ```sql
  CREATE TRIGGER IF NOT EXISTS cll_meta_leaf BEFORE UPDATE OF state ON cll_meta
  WHEN instr(CAST(OLD.state AS BLOB),x'226c656166223a226d6d722d70726f66696c652d303122')>0 AND instr(CAST(NEW.state AS BLOB),x'226c656166223a226d6d722d70726f66696c652d303122')=0
  BEGIN SELECT RAISE(ABORT,'log is in the mmr-profile-01 leaf format: this checkpointed-local-log release cannot write it'); END
  ```

  The hex literal is the UTF-8 bytes of `"leaf":"mmr-profile-01"`, so the
  trigger works in a database of any text encoding.

  A release that does not know the member (the ones named under
  [JSONL v6](#jsonl-v6)) writes the state without that member, so the database
  aborts its commit with that message. It can still append entries, which stay
  pending until a current release indexes them. A log in the older format has
  neither the member nor any use of the trigger. A log written before the
  member existed opens, and gets both at its next commit.
- In MySQL and PostgreSQL, the state of a `sha256` log in the `mmr-profile-01`
  leaf format stores its size as `leafSize`, first, in place of `size`, and has
  `"leaf":"mmr-profile-01"`, last:
  `{"leafSize":"1","indexedSeq":"1",…,"leaf":"mmr-profile-01"}`. A state with
  `leafSize` and also `size`, or without that `leaf`, is `corrupt`. Every
  earlier release requires `size`, so it cannot load the state and writes no
  leaf and no checkpoint. A Go release that opens without validating can still
  append entries, which stay pending until a current release indexes them.
  Every earlier release refuses a log in this form, including Go 0.14.0,
  TypeScript 0.14.0, Python 0.20.0 and Rust 0.15.0, which know the leaf. A
  `mmr-profile-01` log one of those four wrote opens here and gets this form
  at its next commit. From then on an earlier release fails to load the log's
  state and writes nothing to it. The new form stays. Update every program
  that reads or writes such a log together: the first one updated closes the
  log to the rest.
  One exception: a Go writer opened with `OpenUnvalidated` can still append a
  raw entry; its checkpoint runner then fails, and a current release indexes
  the entry, so do not retry that append.
- A runner gives a new log the `mmr-profile-01` leaf by default only in a store
  that declares it: the memory, JSONL, SQLite, MySQL and PostgreSQL stores. A
  wrapper around one that does not pass the declaration on gets `cll-02`, which
  every release reads.
- `cll_nodes` and `cll_witnesses` are authoritative for those collections.
  `position` is 0-based. `cll_entries.appended_at` holds the portable time
  string. Witness JSON repeats `checkpointSize` and `attempts`; opening a log
  rejects disagreement with the indexed columns as `corrupt`.
- Opening a log validates its complete state: dense entries from 1, distinct
  values, contiguous node positions and valid metadata (unless the caller
  [opens without full validation](#opening-without-full-validation)).
- Append, `getEntry`, `scanEntries`, `getWitness` and `commitWitness` use
  targeted indexed queries. `loadCll` reads metadata, nodes and witnesses but
  never entries. Commits insert only new nodes and new witness rows.
- Writers serialize per log: SQLite uses `BEGIN IMMEDIATE` with a bounded busy
  wait, MySQL and PostgreSQL lock the log's `cll_meta` row with
  `SELECT ... FOR UPDATE`. A MySQL `commitWitness` may skip that lock and rely
  on its attempts compare-and-set. Contention left after the bounded wait is
  `contention`. Append derives the next `seq` from the entry rows, never from
  the MMR size.
- Every PostgreSQL write, `commitWitness` included, runs at `READ COMMITTED`,
  whatever the session's default, and takes the row lock before it reads, so a
  writer that waited reads what the previous one committed. It sets
  `lock_timeout` to 50 seconds for the transaction unless the session already
  sets one, since the server's default waits without limit.
- On PostgreSQL, a serialization failure (`40001`), a deadlock (`40P01`), a
  lock timeout (`55P03`) and a duplicate key (`23505`) on one of the log's
  eight tables (`cll_meta`, `cll_entries`, `cll_nodes`, `cll_witnesses`,
  `cll384_meta`, `cll384_entries`, `cll384_nodes`, `cll384_witnesses`) are
  `contention`, and a missing table or column (`42P01`, `42703`) is `corrupt`.
  An application constraint that fails at commit — including on a table whose
  name begins with `cll_` or `cll384_` — keeps the driver's own error.
- Other tables in the same database belong to the application and are never
  read, changed or used to classify the database. An existing `cll_*` table
  with an incompatible shape is an error. The one exception is the
  [`cll384_*` tables](#sha-384-tables), which a library reads only to tell
  whether a log ID belongs to a `sha384` log.

#### SHA-384 tables

A `sha384` log lives in its own tables, `cll384_meta`, `cll384_entries`,
`cll384_nodes` and `cll384_witnesses`, with the DDL above under those names and
48-byte values (`BINARY(48)` in MySQL; `BYTEA` and `BLOB` have no width). The
index and key names follow (`uq_cll384_entry`). A `sha256` log's tables and DDL
are unchanged, and initializing a `sha256` log creates no `cll384_*` table. The
hash of a log is the set of tables that holds its ID.

- A library that handles `sha384` creates a log under an ID only if neither set
  of tables holds it: it never creates a `sha384` log under an ID a `sha256`
  log has, or the reverse. The attempt is `unsupported`, names the hash found
  and creates nothing. `init` for a hash whose log already exists succeeds
  without change, even when the other hash's log has the same ID, so an
  application that runs `init` at every start is not locked out.
- If an ID is in both sets, which a release that does not know `cll384_*` (it
  sees only `cll_*`) can cause, and so can two initializers that pick different
  hashes for one ID at the same moment on MySQL or SQLite (PostgreSQL
  serializes initializers on its advisory lock, and each checks under it), a
  library opens only the hash the caller
  asked for. Go's `Open` and Rust's `open` without a hash refuse it as
  `unsupported`, naming both; use `OpenWithHash` (Rust `open_with_hash`). A library that handles only `sha256` opens the
  `cll_*` log and does not touch the other.
- A library that does not handle `sha384` refuses an ID that is in
  `cll384_meta` and not in `cll_meta` as `unsupported`, naming `sha384`, in
  `open` and in `init`, and writes nothing. It reads `cll384_meta` only if the
  table exists. A release that does not know `cll384_*` never looks: its `open`
  of that ID is `corrupt` or creates a new `sha256` log under it, in neither
  case changing the `sha384` log, whose rows it does not touch.

## Checks outside the vectors

The conformance vectors cover single-handle behavior. Each language's own
backend tests also cover, against every backend that supports them:

- concurrent appends on one handle allocate distinct dense sequences;
- two handles on the same persistent log see each other's appends;
- returned bytes are copies (mutate a result, read it again);
- reopen recovers the same entries and state;
- corrupt files, rows and events fail to open with `corrupt`;
- JSONL writer exclusion, torn-tail handling and version 3 rejection;
- SQL coexistence with application tables and other logs;
- a `sha384` log, empty and after a checkpoint, in every storage format: the
  Go and Rust libraries read it back, and every other library refuses it as
  `unsupported` naming `sha384` without changing it; a `sha256` log's bytes, tables and files
  are the same as before.

## Cross-language storage interop

A JSONL journal, SQLite database, MySQL log or PostgreSQL log written by one
language opens,
continues and verifies in every other, with identical checkpoint roots. The
[storage interlock workflow](../.github/workflows/storage-interlock.yml) runs
on pull requests and pushes to main that change its inputs, nightly and by
hand; `scripts/check.sh --full` runs it locally. For each storage format it
runs every language's conformance
vectors, then
[`go/scripts/check-storage-interop.sh`](../go/scripts/check-storage-interop.sh),
which, for every ordered pair of languages, creates a log in one, continues it
in the other, and requires every language to read byte-identical entries,
state, witness rows and checkpoint root. It also has Go and Rust each write a
`sha384` log, empty and after a CNSA 2.0 checkpoint, requires both to read it
back, and requires every other language to refuse it as `unsupported` and a
JSONL journal to stay byte for byte as written.
[`go/scripts/check-released-writers.sh`](../go/scripts/check-released-writers.sh)
fetches the last releases without the mark, and the last that know only the older
leaf, and requires each to refuse a JSONL, SQLite, MySQL and PostgreSQL log in the `mmr-profile-01`
format, leaving its signed state as it was; in MySQL and PostgreSQL a released Go writer can still
append raw entries, which stay pending. A pull request that adds a language's
backend adds its driver and conformance step to both.
