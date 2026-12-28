# CLL TypeScript design

## Boundary

CLL receives an opaque 32-byte value for each append. A value is commonly the
digest of a signed record, but CLL does not parse, authenticate, or retain that
record. It proves inclusion, order, and checkpoint consistency. Record truth
and application admission remain outside this package.

The package owns:

- dense append-only entries;
- MMR nodes and inclusion/consistency proofs;
- signed checkpoints and checkpoint cadence;
- witness delivery state and receipts;
- Memory, JSONL, SQLite, MySQL, and PostgreSQL persistence.

## Backend contract

The [CLL backend contract](../docs/backend-contract.md) is the source of truth
for operations, error codes, limits and storage formats in every language; this
section summarizes the TypeScript side.

`CllBackend` combines four narrow structural interfaces: `EntryStore`,
`EntrySource`, `CheckpointStateStore`, and `WitnessStateStore`. Every included
backend implements that interface directly, and also `EntryCounter`
(`entryCount()`), which stays outside `CllBackend` so that existing backends
still satisfy it. Durable backends compose the
internal invariant engine; they do not inherit operations from Memory.

Append is atomic. A new value receives the next dense 1-based sequence. The same
value is idempotent and returns the first entry. Returned byte arrays and dates
are defensive copies.

`commitCll` is append-only compare-and-swap over the previous MMR size and
checkpoint bytes. Existing nodes cannot change, indexed sequence cannot move
backward, and the checkpoint tuple must be complete and monotonic. A checkpoint
cannot be replaced at the same size. `commitCll` merges new witness rows and
must preserve newer delivery state for existing rows; otherwise a checkpoint
commit racing with delivery can resurrect completed work. Witness updates use
attempt count as their compare-and-swap version.

## Persistence

JSONL format version 4 uses `cll.init`, `entry.append`, `cll.commit`, and
`witness.commit` events. Only newline-terminated events are durable. Opening a
file truncates an incomplete final line and rejects a corrupt complete line.

SQLite stores `cll_meta`, `cll_entries`, `cll_nodes`, and `cll_witnesses` under
a caller-selected log ID. WAL supports concurrent readers. Writes use
`BEGIN IMMEDIATE`; an in-process per-file/log queue keeps multiple handles from
committing over each other.

MySQL uses the same four logical tables. InnoDB transactions lock the selected
`cll_meta` row before assigning a sequence or committing. Reads that reconstruct
complete CLL state use one repeatable-read transaction so metadata, nodes, and
witnesses come from one snapshot.

PostgreSQL uses the same four logical tables and locks the selected `cll_meta`
row at `READ COMMITTED` before every write, witness CAS included. Complete CLL
state is read in one repeatable-read transaction.

The SQL backends validate dense entries and complete CLL state at open. Append,
entry lookup, bounded entry scan, witness lookup, and witness CAS use targeted
queries. `loadCll` and `commitCll` reconstruct complete CLL state but never load
record entries. Commits insert only newly appended nodes and witnesses.

The Go and TypeScript libraries align public protocol capabilities rather than
literal signatures. TypeScript uses promises, exceptions, `bigint`, and
camelCase; Go uses contexts, returned errors, `uint64`, and exported names. Both
provide opaque identity append/inclusion, canonical MMR commitments, checkpoint
metadata and entry-hash inspection, host-wakeable runners, configurable bounded
scans, and configurable witness retry behavior.

The development schemas that predate the generic v4 contract are not migrated.
Applications must start a new backend or perform an explicit application-owned
conversion of verified 32-byte identities.

## Package loading

The core entry point exports types, Memory, MMR, checkpoints, receipts, and
witness runners. Driver-backed implementations are isolated behind `/jsonl`,
`/sqlite`, `/mysql`, and `/postgres` exports so importing core does not initialize native
database modules.

## Interoperability

Checkpoint projection JSON uses an internal integer-only canonicalizer that
writes ASCII only, as Python does (not RFC 8785 for other names); the exact form
and its shared vector are in [`go/DESIGN.md`](../go/DESIGN.md).
Checkpoint COSE, MMR hashing, consistency proofs, and witness receipt validation
retain byte compatibility with the Go and Python reference implementations.
