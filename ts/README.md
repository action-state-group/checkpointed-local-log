# @action-state-group/cll

A generic TypeScript implementation of a Checkpointed Local Log (CLL). It
stores opaque 32-byte entry values, builds an append-only Merkle Mountain Range,
signs checkpoints, and delivers them to witnesses. It does not interpret the
records whose identities are appended.

This is by decision, not omission. The Python reference
(`checkpointed-local-log`) additionally ships a **ledger layer** — three-state
admission control, segment manifests, a lookup index, and a key-revocation
timeline — that is intentionally **not** part of this TypeScript library, which
is the checkpoint + MMR + storage substrate only. Admission and revocation
semantics are Python-only unless a TypeScript consumer's demonstrated need
reopens that as a separate decision. See `checkpointed-local-log`'s README,
"Cross-language scope".

## Install

Node.js 22 or newer is required.

```sh
npm install @action-state-group/cll
```

That is all that verifying, MMR proofs, signing checkpoints, witnesses and the
in-memory store need. It builds no native code, so it works in a slim container
image such as `node:22-slim`.

The Node entry's type declarations use Node's own types, which come with this
package. A TypeScript project on Node loads them with `"types": ["node"]` in its
`compilerOptions`, which TypeScript 6 and later no longer do by default.

The other stores use a driver that you install yourself, an optional peer
dependency of this package:

| Import                                | Also install                                 | A TypeScript project also installs       |
| ------------------------------------- | -------------------------------------------- | ---------------------------------------- |
| `@action-state-group/cll`             | nothing                                      | nothing                                  |
| `@action-state-group/cll/conformance` | nothing                                      | nothing                                  |
| `@action-state-group/cll/jsonl`       | `npm install fs-ext@2` (compiles; see below) | nothing                                  |
| `@action-state-group/cll/sqlite`      | `npm install better-sqlite3@13`              | `npm install -D @types/better-sqlite3@7` |
| `@action-state-group/cll/mysql`       | `npm install mysql2@3`                       | nothing                                  |
| `@action-state-group/cll/postgres`    | `npm install pg@8`                           | `npm install -D @types/pg@8`             |

`fs-ext` is a native addon that npm compiles with
[node-gyp](https://github.com/nodejs/node-gyp#installation), so installing it
needs Python 3, `make` and a C++ compiler, which a slim image does not have.
`better-sqlite3` is native too but ships prebuilt binaries for Linux, macOS and
Windows on x64 and arm64.

Importing a store whose driver is missing fails with a message naming the
command above. The drivers are loaded from `node_modules` at run time, so an
application that you bundle must still ship them there.

Up to 0.5, installing this package installed all four drivers. If you import one
of these stores, add its driver to your own dependencies when you upgrade.

## Append and checkpoint

```ts
import {
  CheckpointRunner,
  MemoryStore,
  createCheckpointIdentity,
} from "@action-state-group/cll";

const backend = new MemoryStore();
const recordIdentity = new Uint8Array(32); // digest or another opaque identity

const result = await backend.append({
  value: recordIdentity,
  appendedAt: new Date(),
});

console.log(result.entry.seq, result.outcome); // 1n, "inserted"

const runner = new CheckpointRunner(backend, {
  logId: "example-log",
  identity: createCheckpointIdentity(
    crypto.getRandomValues(new Uint8Array(32)),
  ),
  entryCadence: 100,
  ageCadenceMs: 15 * 60_000,
  scanLimit: 100,
});

await runner.runOnce();
runner.notify(); // wake runner.run(signal) after a new append
```

Appending the same 32-byte value again is idempotent. It returns the original
entry and does not change its sequence or append time. Sequences are dense and
1-based.

## Witness delivery

Every ID in `CheckpointRunner.witnessIds` needs both a `WitnessClient` and a
`ReceiptVerification` entry under the same ID. Missing local configuration is
retryable and fails closed; receipt bytes are persisted as success only after
the configured verifier accepts them. A rejected or corrupt receipt is marked
permanent so polling does not repeatedly submit the same checkpoint. A
checkpoint is sent to a witness only once that witness's row for the previous
checkpoint has a receipt, or when it has no such row, so a row that is retrying
or permanent holds the ones after it
([Held and permanent witness rows](../docs/backend-contract.md#held-and-permanent-witness-rows)).

A witness row also carries `marks`, a structured outcome beside `lastError`: up
to eight sorted `names`, an `httpStatus`, a `tip` (size and lowercase hex
root), a `timedOutAt` time and a `reason` of at most 256 bytes. The store
stamps `marks.version` to 1 on every row it writes; a row from before marks
reads as version 0 with nothing set. The delivery runner keeps a row's marks
across attempts and does not change `lastError` when marks change. On the write that stores a Receipt it owns the name
`not-countable`: a caller's is dropped, and it is added when the verifier reads
continuity and the Receipt asserts none (a full list gives up its last name).

```ts
import {
  HttpWitnessClient,
  ReceiptVerifier,
  WitnessDeliveryRunner,
} from "@action-state-group/cll";

const witness = new HttpWitnessClient(
  "public-witness",
  new URL("https://witness.example"),
);
const delivery = new WitnessDeliveryRunner(
  backend,
  new Map([[witness.id, witness]]),
  {
    verifiers: new Map([
      [witness.id, new ReceiptVerifier(pinnedWitnessEd25519PublicKey)],
    ]),
    baseBackoffMs: 1_000,
    maxBackoffMs: 60 * 60_000,
    jitter: false,
  },
);
await delivery.runOnce();
```

`HttpWitnessClient` sends the raw checkpoint COSE bytes to `POST /checkpoints`
with content type `application/cll-checkpoint+cbor`. It expects JSON containing
`receipt_b64`, `entry_hash_scheme: "legacy"`, a lowercase 64-hex `entry_hash`,
and integer `leaf_index` and `tree_size`. `ReceiptVerifier` validates that RFC
9162-style receipt against a pinned Ed25519 authority key. Other witness
protocols implement `WitnessClient` and `ReceiptVerification`; their receipt may
contain only opaque `bytes`. `ReceiptVerifier` also reads a `ScrapiClient`
(`POST /entries`) Receipt, which names no entry hash scheme. A Receipt that
verifies is not one that counts: read `continuity` or `countReceipts`.

### ML-DSA checkpoints

An ML-DSA-65 (COSE `-49`) or ML-DSA-87 (`-50`) checkpoint names its key by
thumbprint, so delivering one needs the public key. Give the same `TrustedKey`
list to the client, the receipt verifier and the runner:

```ts
const trustedKeys = [{ logId: "my-log", publicKey: mlDsaPublicKey }];
const witness = new HttpWitnessClient(
  "public-witness",
  new URL("https://witness.example"),
  30_000,
  undefined,
  trustedKeys,
);
const delivery = new WitnessDeliveryRunner(
  backend,
  new Map([[witness.id, witness]]),
  {
    trustedKeys,
    verifiers: new Map([
      [
        witness.id,
        new ReceiptVerifier(pinnedWitnessEd25519PublicKey, trustedKeys),
      ],
    ]),
  },
);
```

With keys, a checkpoint verifies only under a key trusted for its log, Ed25519
checkpoints included, and an empty list trusts nothing. A checkpoint no key
covers is not sent and its row is retried, including an ML-DSA checkpoint when
no keys are given. `verifyCheckpoint`, `checkpointMetadata` and
`checkpointEntryHash` take the same list, as do the browser entry's
`verifyCheckpoint` and `checkpointMetadata`. This library does not sign ML-DSA
checkpoints.

`checkpointOutcome(statement, trustedKeys?)`, in both entries, says why a
checkpoint does or does not verify: `verified`, `no-covering-key` (its signature
was not checked), `signature-invalid`, `malformed`, `earlier-form` (it checks
out but is in the draft -01 form, so it is not verified; read it with
`verifyEarlierFormCheckpoint`) or `claims-not-deterministic`
(its signature holds under a covering key, but its claims are not in
deterministic CBOR key order and nothing else is wrong; it is still refused).

For an ML-DSA checkpoint the client also sends the public key, in unpadded
base64url, in an optional `Checkpoint-Key` request header, which a witness
holding no key for the log needs. Any witness may read it. It is defined by
the working draft -05 (not yet posted; -04 is the latest posted), section "The Checkpoint-Key Header Field", and says nothing about
whether the key should be trusted: that is the witness's decision.

After correcting an external condition that caused a permanent failure, an
operator may load the row with `getWitness` and reset it with `commitWitness`
using its current `attempts` value as the compare-and-swap token.

## Backends

All included backends implement `CllBackend`, the full backend of the
[CLL backend contract](../docs/backend-contract.md), and run its shared
conformance vectors. Each store but the in-memory one needs its driver
installed first ([Install](#install)).

```ts
import { MemoryStore } from "@action-state-group/cll";
import { JsonlStore } from "@action-state-group/cll/jsonl";
import { SqliteStore } from "@action-state-group/cll/sqlite";
import { MysqlStore } from "@action-state-group/cll/mysql";
import { PostgresStore } from "@action-state-group/cll/postgres";

const memory = new MemoryStore();
const jsonl = await JsonlStore.open("./events.jsonl");
const sqlite = SqliteStore.open("./cll.sqlite", "example-log");
const mysql = await MysqlStore.open(process.env.MYSQL_URL!, "example-log");
const postgres = await PostgresStore.open(
  process.env.POSTGRES_URL!,
  "example-log",
);
```

- Memory is process-local and intended for tests or ephemeral use.
- JSONL is single-writer, append-only, fsyncs complete events, truncates an
  incomplete tail after a crash, and rejects version 3 files.
- SQLite uses WAL and serializes writes across handles for the same file/log.
- MySQL uses InnoDB transactions and locks the log metadata row while assigning
  sequences or updating checkpoint state.
- PostgreSQL locks the log metadata row at `READ COMMITTED` before every write.

### SQLite, MySQL and PostgreSQL tables

`SqliteStore.open()`, `MysqlStore.open()` and `PostgresStore.open()` create the
same four library-owned tables when they do not already exist:

| Table           | Purpose                                                 |
| --------------- | ------------------------------------------------------- |
| `cll_meta`      | Log-level serialized checkpoint and control state       |
| `cll_entries`   | Ordered 32-byte record identities and append timestamps |
| `cll_nodes`     | Merkle Mountain Range nodes used by checkpoints         |
| `cll_witnesses` | Durable witness delivery attempts and receipt state     |

Every table is scoped by `log_id`, so one database can hold multiple independent
logs. The caller must provide an existing database and credentials allowed to
create and access these tables. They do not contain full application records,
Capsules, or Producer Envelopes; the application persists those separately.

SQLite, MySQL and PostgreSQL validate the complete selected log when opening it. Normal
entry lookup, bounded scans, appends, witness lookup, and witness CAS use indexed
queries without rebuilding the log. `loadCll()` and `commitCll()` read metadata,
MMR nodes, and witnesses as one consistent CLL snapshot, but do not read record
entries.

## Counting continuity Receipts

`countReceipts` (Node entry only) and the checkpoint verifier
`verifyWire02Checkpoint` (Node and browser entries).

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
  pass `profile: "cnsa2"` to `verifyWire02Checkpoint` or `countReceipts`. The
  profile does not change the Receipts: their entry and digest are SHA-256. This
  package still does not build or persist an MMR_SHA384 log.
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
  `earlier-form`, and `verifyEarlierFormCheckpoint` and `earlierFormCheckpointMetadata`
  read it. It counts nothing here.

## MMR and checkpoint inspection

Go and TypeScript expose the same core MMR and checkpoint capabilities using
language-idiomatic names and types:

```ts
import {
  MmrTree,
  checkpointEntryHash,
  checkpointMetadata,
  verifyHexInclusion,
} from "@action-state-group/cll";

const tree = new MmrTree();
const identity = "ab".repeat(32);
await tree.appendHexIdentity(identity);
const proof = await tree.inclusionProof(0n);
// The log's leaf format is required.
await verifyHexInclusion(
  await tree.root(),
  tree.size,
  0n,
  identity,
  proof,
  tree.leafFormat,
);

const metadata = await checkpointMetadata(signedCheckpointBytes);
const witnessEntryHash = await checkpointEntryHash(signedCheckpointBytes);
```

`checkpointMetadata` returns data only after complete checkpoint shape,
commitment, consistency-proof, and signature verification. The entry hash is
the RFC 9162 checkpoint entry identity used by witness receipts.

Pass `verifyInclusionValue`, `verifyHexInclusion` and `verifyRange` the leaf
format the log was written with: `mmr-profile-01`, the default for a new log in
this package's stores, or `cll-02` for an older one. No format is assumed: a
call that names none rejects with `MissingLeafFormatError`, a `TypeError`.

## In a browser

Under the `browser` export condition, which bundlers such as Vite, esbuild and
webpack select, `@action-state-group/cll` resolves to an entry with no Node
imports. It exports the MMR functions above and checkpoint verification:
`verifyCheckpoint`, `checkpointMetadata`, `checkpointOutcome`, the strict
`verifyEd25519` under them, `CHECKPOINT_CONTENT_TYPE` and the draft-form `verifyWire02Checkpoint`, with
the Node entry's signatures and results. Signing, storage, witnesses and
runners need Node.

When the platform cannot hash (a rejected `crypto.subtle.digest`, a throwing
Node hash), `verifyRange`, `verifyConsistency`, `verifyInclusionValue`,
`verifyHexInclusion`, `rootFromPeaks`, `verifyCheckpoint`, `checkpointOutcome`
and `checkpointMetadata` reject with `HashFailureError` (`err.name ===
"HashFailureError"`, `err.cause` the platform error) instead of returning a
negative: the check could not run, and it says nothing about the proof or
checkpoint.

```ts
import { checkpointMetadata, checkpointOutcome } from "@action-state-group/cll";

const outcome = await checkpointOutcome(signedCheckpointBytes, trustedKeys);
// "no-covering-key" means no key given here covers it, so its signature was
// not checked; "signature-invalid" and "malformed" are failures.
if (outcome === "verified") {
  const metadata = await checkpointMetadata(signedCheckpointBytes, trustedKeys);
}
```

The browser entry hashes with WebCrypto where the page has it, and with a
built-in SHA-256 where it does not: `crypto.subtle` exists only in a secure
context. Both entries check Ed25519 signatures with the same verifier, built
on `@noble/curves`, and both refuse signatures by small-order keys, which
anyone can make without a private key. Neither uses its platform's Ed25519:
Chrome's WebCrypto accepts such signatures, and so does the OpenSSL in some
Node builds.

## Compose with capsule-emit

AAC is one possible application of CLL. The two packages are independent. The
application verifies and stores the full application record, then appends only
its verified 32-byte identity to CLL.

```ts
import { build, verifyCapsule } from "@action-state-group/capsule-emit";
import { MysqlStore } from "@action-state-group/cll/mysql";

const built = build({
  actionId: "deploy-42",
  actionType: "fyi",
  operator: "matt",
  developer: "example@v1",
  timestamp: new Date(),
});

verifyCapsule(built.json); // returns verified metadata or throws

// The application persists built.json and any Producer Envelope separately.
const cll = await MysqlStore.open(process.env.MYSQL_URL!, "application-log");
await cll.append({
  value: Buffer.from(built.capsuleId, "hex"),
  appendedAt: new Date(),
});
```

Neither package imports the other at runtime. A project that needs both installs
both explicitly, here with the MySQL driver:
`npm install @action-state-group/capsule-emit @action-state-group/cll mysql2@3`.

## Implement another backend

TypeScript interfaces are structural. A class does not need to extend an SDK
base class; it must implement every operation with the documented semantics.

```ts
import type {
  AppendInput,
  AppendResult,
  CllBackend,
  CllEntry,
  CllState,
  WitnessState,
} from "@action-state-group/cll";

export class PostgresBackend implements CllBackend {
  append(input: AppendInput): Promise<AppendResult> {
    throw new Error("implement atomically");
  }
  getEntry(value: Uint8Array): Promise<CllEntry> {
    throw new Error("implement");
  }
  scanEntries(afterSeq: bigint, limit: number): Promise<readonly CllEntry[]> {
    throw new Error("implement");
  }
  loadCll(): Promise<CllState> {
    throw new Error("implement from one consistent snapshot");
  }
  commitCll(
    expectedSize: bigint,
    expectedCheckpoint: Uint8Array | undefined,
    next: CllState,
  ): Promise<void> {
    throw new Error("implement append-only compare-and-swap");
  }
  pendingWitnesses(now: Date, limit: number): Promise<readonly WitnessState[]> {
    throw new Error("implement");
  }
  pendingWitnessesFor(
    id: string,
    now: Date,
    limit: number,
  ): Promise<readonly WitnessState[]> {
    throw new Error("implement");
  }
  getWitness(id: string, size: bigint): Promise<WitnessState | undefined> {
    throw new Error("implement");
  }
  commitWitness(expectedAttempts: number, next: WitnessState): Promise<void> {
    throw new Error("implement compare-and-swap");
  }
  close(): Promise<void> {
    throw new Error("implement idempotently");
  }
}
```

The [CLL backend contract](../docs/backend-contract.md) defines every
operation, error code and storage format. Run the shared conformance vectors
against the new backend with any test framework:

```ts
import { conformanceCases } from "@action-state-group/cll/conformance";

for (const item of conformanceCases({ open: () => new PostgresBackend() }))
  it.skipIf(item.skip !== undefined)(item.name, item.run);
```

Pass `reopen` to also run the cases that close and reopen durable state,
`digestAppend: false` for a store that cannot append a bare identity, and
`interfaces` (for example `["entries"]`) for a store that implements only part
of the contract. Durable
implementations must also persist every mutation, return defensive copies,
allocate dense sequences transactionally, provide consistent reads, and detect
corrupt state; the repository's [backend tests](test/backend-contract.ts)
show how the included backends check what the vectors cannot express.

See [DESIGN.md](DESIGN.md) for state and durability invariants.

## Release

Releases follow the repository's [RELEASING.md](../RELEASING.md): run
**Release · Prepare** for `ts`, and merging its pull request creates the
`ts/v<version>` tag and dispatches
[Release · Publish TypeScript](https://github.com/action-state-group/checkpointed-local-log/actions/workflows/publish-ts.yml)
on it. The workflow checks the tag against `ts/package.json`, the lockfile and
that the commit is on `main`, runs `npm ci`, the package check and the build,
and publishes `@action-state-group/cll` from the `npm` environment. A re-run
skips a version npm already has from the same commit and fails if npm has it
from another commit. Prerelease versions publish under the `next` dist-tag, and a stable version older than npm's current `latest` under
`backport`, so `latest` never moves backward.

The npm package's trusted publisher names organization `action-state-group`,
repository `checkpointed-local-log`, workflow filename `publish-ts.yml`, and
environment `npm` or blank. No long-lived npm token is used.
