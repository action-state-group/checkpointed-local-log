# Changelog

All notable changes to this repository's packages (Python, Rust, Go and
TypeScript) and its drafts are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); this project uses
[Semantic Versioning](https://semver.org/) once it reaches 1.0.

## Unreleased

**Some changes turn a refusal into an acceptance**, so a verdict can differ by installed version:
a checkpoint with no content type was refused and is now accepted; so is one of an issuer's other
logs; Python now verifies a SCRAPI Receipt under a pinned key; and Go and TypeScript accept a
genuine witness receipt over a log name they hashed differently.

**What a caller changes** (each item is described below):

- **Ed25519 signatures are now COSE -19.** A reader built on go-cose v1.3.0 alone reads the new
  checkpoints with this library's `checkpoint.ParseRecord` and `VerifySignatureWith` instead. A
  caller that compares checkpoint bytes, or keeps expected statements, regenerates them.
- **Code that lists checkpoint outcomes** adds `later-form` and reports it as not checked.
- **Python `scrapi+` witness records** in the older form count as no witness.
- **TypeScript: a runner over a log signed by another key** now reports `corrupt`. Name the earlier
  keys in `priorKeys`.
- **A witness delivery runner takes one log.** A queue that mixed logs needs one store, or a view,
  per log.
- **Go and TypeScript entry hashes changed for a log name with a non-ASCII character or DEL** (Go
  also `&`, `<`, `>`). Recompute cached ones; a Receipt over the old hash needs the checkpoint
  registered again.
- **Code that compared a log id with a checkpoint's `sub` or `iss`** compares `(issuer, log id)`: a
  `sub` that differs from its `iss` is now another log of that issuer.
- **Go PostgreSQL store:** with `sslmode=verify-ca` and no root certificate, set `sslrootcert`;
  PostgreSQL 14 is no longer supported.

- **Python, Go and TypeScript name a checkpoint of a later form `later-form`, not `malformed`
  (agent-action-capsule#1274).** A later form states, in the protected header, the content type
  `application/cll-checkpoint-v2` or a higher number. The checkpoint-outcome functions answer
  `later-form` when a key given for the log verifies its signature, without reading the payload;
  with a bad signature `signature-invalid`, with no such key `no-covering-key`. This change
  accepts nothing that was refused before: the verifiers and readers still refuse it. Code that treats
  every outcome it does not list as a failure needs the new one to report it as not checked. The
  Rust crate still answers `malformed`.

- **Python reads a `scrapi+` witness record through the statement the service logged (#537).**
  `verify_witness_stamp_tristate` and `verify_witness_stamp_offline` take `checkpoint_cose` (and
  `profile`), and the bundle check passes them, so a SCRAPI Receipt now verifies under a pinned key
  (`CheckpointRecord.grade` takes them too, and needs `checkpoint_cose` to count such a Receipt as
  `WITNESSED`; check the statement's signature before passing it),
  with `entry_hash` the hash of the statement (draft -07 "Stored Receipt Record") or left out. A
  record in the older form, with the hash of the checkpoint digest, is unverified and counts as no
  witness. A `scrapi+` record that is rejected is a notice in the bundle check, no longer an error:
  it does not make the checkpoint or the log invalid. Its reason ends "It doesn't count as a witness.",
  and the check adds "No witness receipt counts for this checkpoint." when no other record verifies.
  A `scrapi+` record whose `leaf_index` or `tree_size` differs from the inclusion proof's is
  rejected. `WitnessRecord` reads a record without
  `entry_hash`, `leaf_index` or `tree_size` (`leaf_index` and `tree_size` are then `None`). A writer
  of the new form needs readers at the Python release that first has this entry, or later. Go,
  TypeScript and Rust have no reader of stored witness records; the Go and TypeScript tests read
  the new `stored_scrapi_record` vector.

- **Ed25519 signers write COSE algorithm -19, not -8 (#493).** Every library's own signer now names
  Ed25519 as RFC 9864 fully specifies it, so new checkpoint statements differ byte for byte from
  earlier ones; verifiers accept both, as before. The draft -01
  form still carries -8 in every library (Go's `SignCheckpointLegacy`, Python's
  `checkpoint_to_cose(legacy=True)` with `Ed25519CheckpointSigner`, TypeScript's `legacy: true`). A reader built on go-cose v1.3.0 alone refuses the new
  statements (it has no verifier for -19, and its EdDSA verifier reports an algorithm mismatch); in
  Go, read them with `github.com/action-state-group/checkpointed-local-log/go/checkpoint` (v0.10.0
  or later):

  ```go
  record, err := checkpoint.ParseRecord(statement) // then check err
  trusted, err := checkpoint.NewTrustedSigner(logID, checkpoint.TrustedKey{Kty: checkpoint.KeyTypeOKP, Crv: checkpoint.CurveEd25519, Pub: publicKey}, checkpoint.ProfileDefault) // then check err
  err = record.VerifySignatureWith(trusted)
  ```

  In Python only the library's `Ed25519CheckpointSigner` switches: a signer class of your own,
  with its own `sign_cose_statement`, names the number itself.
- **TypeScript: the checkpoint runner refuses a stored checkpoint signed by another key (#528),**
  as Go's, Python's and Rust's runners do. Before, it accepted one signed by any Ed25519 key; it
  now reports `corrupt`. A log whose key changed names the earlier keys in `priorKeys`; so does a
  log moving from Ed25519 to ML-DSA-65, which the runner otherwise reports as `corrupt`.
- **Python and TypeScript: ML-DSA-65 signers (#493).** `MlDsa65CheckpointSigner` and
  `createMlDsa65CheckpointIdentity` sign with the algorithm draft -06 recommends; their runners
  check the stored checkpoint under that key. These signers leave Ed25519 alone; its change to -19
  is the entry above.
- **Python and TypeScript: a `POST /entries` client (#493).** `cll.checkpoint.scrapi.ScrapiClient`
  and `ScrapiClient` register a checkpoint over SCRAPI, as Go's and Rust's do.
- **Vectors: a supplied leaf value does not stand for the entry (#521).** `mmr-sha384-vectors` has
  two more inclusion negatives with an empty path, each giving `entry_digest` beside the
  `leaf_value` a presenter supplies: a verifier that does not compute the leaf value accepts both.
  All four libraries have a test that they compute it.

- **Draft -06 (`spec/`)** no longer says that the MMR profile it cites registers MMR_SHA384: the
  posted -01 registers only MMR_SHA256, and the working group's current copy adds MMR_SHA384, which
  no posted version carries yet.

- **A witness delivery runner sends one log's checkpoints (#516).** It takes the `(issuer, log id)`
  of the first checkpoint that verifies; a checkpoint of another log in its queue stays retryable
  and is not sent. A runner needs a queue of one log (its own store, or a view of one); it takes
  the log again after a restart.
- **Security (Go PostgreSQL store): `pgx` 5.14.0.** It changes one connection behaviour: with
  `sslmode=verify-ca` and no root certificate it now checks the host name too, so such a
  connection can start failing; set `sslrootcert` (or `PGSSLROOTCERT`) to the server's CA. It
  also drops PostgreSQL 14.
- **Dependencies.** TypeScript: `@noble/post-quantum` 0.8.1 (the ML-DSA signatures) and
  `@noble/hashes` 2.5.1. Go: the `pgx` update above. No API change.
- **New: checkpoints of an issuer's other logs are accepted, and each log needs its own trusted
  key (#493).** A key given with the issuer alone counts only for the log named like the issuer.
  Checked without any trusted key, such a checkpoint now passes where it was refused before (an
  Ed25519 one; an ML-DSA one still needs a key).
  A checkpoint whose `sub` differs from its `iss` is another log of the same issuer. Its log id is
  `iss`, U+001F and `sub`; a `sub` equal to `iss` (or the pre-02 `<iss>#<size>`) keeps the log id
  `iss`, as before. Decoded records also give the `issuer`, a new required field of TypeScript's
  `CheckpointMetadata` for code that builds one by hand. Name another log with `sub` (Python and
  TypeScript `TrustedKey`) or `NewTrustedSignerForLog` (Go). The Rust crate still matches the `iss`
  alone, and is not released in this state. No character is refused, so compare `(issuer, log id)`.
  A witness may key a `<iss>/logs/<N>` log by its `sub` alone: never compare its key with this id
  without a mapping. An empty `sub` is still refused. In Python, `select_key` and
  `verify_record_signature` no longer take a key whose `log_id` or `sub` contains U+001F (#539):
  such a name was also the log whose `iss` and `sub` join to it. This only refuses more, in a case
  nobody is known to have.
- **A checkpoint with no content type is accepted** by every verifier, as draft -06 does.
  One that states a content type other than `application/cll-checkpoint+cbor` is still
  refused. The writers still state it (#493).
- **Go and TypeScript: the checkpoint entry hash is Python's for every log name
  (#492).** For a name with a non-ASCII character or DEL (Go also `&`, `<` or
  `>`), Go and TypeScript hashed a different JSON text than Python and
  `agent-action-capsule`, so a genuine witness receipt over such a checkpoint was
  refused. The JSON text is now ASCII, with `\uxxxx` for every other character.
  Names of printable ASCII other than `&`, `<`, `>` hash as before. If you cache
  entry hashes that Go or TypeScript computed for an affected name, compute them
  again. A Receipt that binds the old hash is still refused: the checkpoint has to
  be registered again.
- **The wire-form path reads CNSA 2.0 checkpoints in every language (#489)**: a
  checkpoint over an MMR_SHA384 log can be verified and its Receipts counted
  with the profile named: `VerifyWire02WithProfile` and
  `CountReceiptsWithProfile` (Go), `verifyWire02Checkpoint` and `countReceipts` with `profile: "cnsa2"`
  (TypeScript), as Python already did. Calls that name no profile behave as
  before.

### Rust (not released yet)

The next release is Python, TypeScript and Go. These changes are on main for the crate and stay
unreleased with it.

- **Ed25519 (#493).** A `CheckpointSigner` that does not override `algorithm()` writes COSE -19.
  The draft -01 form, `checkpoint_to_cose_legacy`, still carries -8.
- **A checkpoint runner continues a log under a new key or algorithm (#493).**
  `CheckpointRunner::with_prior_keys` names the keys the log signed with before.
- **Decoded records give the `issuer` (#493).** Breaking for code that builds a
  `DecodedCheckpointCose` by hand: it has a new field.
- **`CheckpointLine` writes `checkpoint_cose` as an escaped JSON string (#479).** A value holding a
  quote or a newline, from a hand-edited file or a caller, broke the line when written again. Hex,
  which every writer here produces, is written as before.
- **CNSA 2.0 (#489).** `count_receipts_with_profile` counts Receipts for a checkpoint over an
  MMR_SHA384 log, with the profile named.
- **Dependencies.** `thiserror` 2, and newer `rustls`, `serde_json` and `flate2` in the lock file.

## Python 0.24.0, TypeScript 0.18.0, Rust crate 0.19.0 and Go module 0.18.0 — 2026-12-27

The verifiers refuse more than the previous release did: claims out of order, an
empty `iss` or `sub`, a checkpoint in another encoding and a claim name that is
not text.

Python: the published `capsule-evidence` 0.27.0 and the `bundle` extra of
`agent-action-capsule` 0.28.0 require a version below 0.24, and
`capsule-evidence-store` 0.0.11 one below 0.23, so an environment with any of
them keeps an older version until they release with a higher bound
(action-state-group/capsule-evidence#1424).

- **Go SQLite store: opening an unknown log ID on a SHA-384-only database
  returns `cll.ErrCorrupt`.** `sqlite.Open`, `sqlite.OpenUnvalidated`, and
  `sqlite.OpenWithHash` now verify that the expected `cll_*` or `cll384_*`
  tables exist and report a missing table as `cll.ErrCorrupt`, matching MySQL
  and PostgreSQL instead of returning a raw SQLite `no such table` error.
- **The wire-form verifiers check the key order of the claims**: `verify_wire02_checkpoint`
  (Python, Rust), `VerifyWire02` (Go) and `verifyWire02Checkpoint` (TypeScript) refuse a
  claims map whose keys are not in deterministic order (RFC 8949 Section 4.2.1), at any
  depth, with `claims out of order` when that is its only fault (Go: `ErrClaimsOutOfOrder`).
  Counting Receipts counts none for such a checkpoint and gives each the reason
  `not counted: claims out of order`. The Rust crate 0.2.0 (and 0.1.0) wrote claims in
  insertion order; its checkpoints are of the earlier form, which these verifiers already
  refused. Crate 0.2.1 fixed the order and 0.12.0 writes the current form: update to
  0.12.0 or later.
- **Python**: the `dev` extra allows ruff up to 0.17, and the lint rules are
  named in `python/pyproject.toml`, so a newer ruff checks what an older one did.
- **Dependencies**: the Go module now requires `github.com/fxamacker/cbor/v2`
  2.10.0, `github.com/go-sql-driver/mysql` 1.11.0 and `modernc.org/sqlite`
  1.64.0 or later, so a program that imports it gets at least those versions.
  The published ranges of the Python, Rust and TypeScript packages are
  unchanged. Building the TypeScript package from source (a git install
  included) now needs Node.js 22.18 or later on 22, 24.11 or later on 24, or
  26 or later, for tsup 9.
- **Python exports the earlier-form names from `cll.checkpoint` (#464)**:
  `EARLIER_FORM` and `EARLIER_FORM_SENTENCE`.
- **Formal (#463)**: `collusion_bound` asks the two verifiers to count alike
  only the services the second configures, and the README says that the status
  rows cover a new registration. Thanks to Yash Saini (#465).
- **Rust: a witnessed checkpoint record has Python's `entry_digest` (#478)**:
  `WitnessRecord::canonical_json` wrote `ts_url` before `tree_size`. No released
  program writes a stamp with witnesses in the old order, so none is read
  specially. A program of yours that stored `entry_digest()` of a witnessed
  record computes it again.
- **An empty `iss` or `sub` is refused (#461)**: the wire-form verifiers reject
  such a checkpoint as the outcome functions already did, and the Python and Rust
  writers no longer sign such a COSE statement. Draft -06 says both are non-empty
  text; a name of spaces stays allowed.
  Give a new log a non-empty `log_id`. For an existing `capsule-emit` log with
  an empty name, once that crate takes this version: a file ledger keeps signing
  JSON checkpoints but writes no COSE statement, so none can be witnessed, until
  it is loaded with a non-empty `log_id`. That starts a new log identity (`iss`
  and `sub` together name a log): there is no continuity from the empty-named
  checkpoints to the named ones, and the old ones stay malformed. Its records are
  untouched. A store-backed
  or SQL ledger already cannot continue such a log past its first checkpoint,
  and renaming it does not help: keep the old history and start a new log.
- **The wire-form verifiers refuse a claim name that is not text (#470)**, in all
  four libraries, as draft -06 requires; integer keys in nested maps stay.
- **Two valid checkpoints are no longer refused by the wire-form verifiers
  (#468).** An integer below -2^63 in a claim the verifier does not read is
  accepted (all four libraries; the ML-DSA fixture's case changes from refuse to
  accept), and Go reads a claims map of 23 or more entries as the others do.
  Draft -06 says a verifier MUST accept an otherwise valid checkpoint and ignore
  claims it does not understand.

- **A checkpoint in another encoding is refused (all four libraries, #467).**
  The wire-form verifiers refuse a float that is not in its shortest form;
  every reader refuses a bignum that an integer can carry or that has a leading
  zero; Python refuses a `consistency_proof` that is not in its shortest form.
  Four cases change from accept to refuse, each beside a control holding the
  same number in its shortest form, which still passes:
  - `outcome-vectors.json`, an unprotected header holding the bignum 1
    (`c24101`); control: the integer 1.
  - `outcome-vectors.json`, an unprotected header holding the bignum -2
    (`c34101`); control: the integer -2.
  - the ML-DSA fixture, "a bignum tag holding nothing" (`c240`, zero); control:
    the integer 0.
  - the ML-DSA fixture, "an unknown float claim" (1.5 as a double); control:
    1.5 as a half.
  Draft -06 requires it: a verifier MUST reject a checkpoint that is not in the
  shortest encoding (#455). No writer of ours emits such a number.
- **Go SQL stores: SHA-384 pending witnesses and PostgreSQL log-table `23505`
  contention (#475).** Fixed `PendingWitnesses` and `PendingWitnessesFor` on
  SHA-384 logs in `go/store/sqlite`, `go/store/mysql`, and `go/store/postgres`
  (previously returned `cll.ErrCorrupt`), and fixed PostgreSQL unique-key
  (`23505`) classification to match the log's exact eight tables (`cll_meta`,
  `cll_entries`, `cll_nodes`, `cll_witnesses`, `cll384_meta`, `cll384_entries`,
  `cll384_nodes`, `cll384_witnesses`) rather than `cll_*` prefixes, so
  application tables such as `cll_orders` or `cll384_orders` keep the driver's
  own error. Affected Go module releases: `go/v0.10.0` through `go/v0.17.0`.

## Python 0.23.0, TypeScript 0.17.0, Rust crate 0.18.0 and Go module 0.17.0 — 2026-12-27

**The -01 form is read here as section 4.4 of the draft in this repository at
`37731ca717ce19beebd615c44f06c4f0495df788` says; that text is not yet posted to the
Datatracker.**

**Our own older writers still write the earlier form**, so their checkpoints
read `earlier-form` here: capsule-evidence's Python and Rust writers and
capsulectl's legacy signer
([capsule-evidence#1356](https://github.com/action-state-group/capsule-evidence/issues/1356)).
If accepting a log that holds both forms needs a change in this library, that is
a later release, not this one.

**`agent-action-capsule` users:** verify with the version that carries
[agent-action-capsule#1203](https://github.com/action-state-group/agent-action-capsule/pull/1203)
(Python 0.28.0), or stay on `checkpointed-local-log` 0.21 (TypeScript 0.15, Rust crate 0.16, Go 0.16): earlier
versions can report a saved Evidence Bundle with a -01 checkpoint as INVALID on
this release.

- **Breaking: a checkpoint in the draft -01 claims form is no longer reported
  verified
  ([#456](https://github.com/action-state-group/checkpointed-local-log/issues/456)).**
  One whose signature, claims and consistency proof check out has the new
  outcome `earlier-form`, with one sentence a reader can be shown; the default
  verify functions refuse it, and bundle verification reports it as neither ok
  nor invalid unless told to accept it. To read stored history, call the named
  read (Python `verify_earlier_form_checkpoint_cose` and
  `accept_earlier_form=True`; Go `Record.VerifyEarlierFormSignature[With]`;
  Rust `verify_earlier_form_checkpoint_cose`; TypeScript
  `verifyEarlierFormCheckpoint`, `earlierFormCheckpointMetadata`; TypeScript
  `checkpointEntryHash` now returns `undefined` for a -01 checkpoint). Move
  callers to it in the same step as they take this release. Exactly three
  things still accept a -01 checkpoint without being asked, as stored history:
  the log runner, witness delivery and the witness Receipt checks. The
  `legacy` writers are unchanged, so what they write needs the named read.
- **Earlier releases call some checkpoints malformed that this one accepts, so
  update readers first:** every earlier release for the deeper nesting, and
  earlier Go and TypeScript releases for the wider names. No writer here uses
  the new room in this release
  ([#456](https://github.com/action-state-group/checkpointed-local-log/issues/456)):
  - the unprotected header nests 16 arrays, maps and tags, as the protected
    header and the payload do, where every release stopped at 14;
  - Go and TypeScript read any non-empty `iss` and `sub`, compared byte for
    byte, where they refused characters outside `A-Z a-z 0-9 . _ : / -` and
    more than 191 bytes. `NewTrustedSigner` takes such a log ID too.
- The wire-form verifiers (`VerifyWire02`, `verify_wire02_checkpoint`,
  `verifyWire02Checkpoint`) refuse an `issued_at` that the outcome functions
  already refused: it must be an RFC 3339 date-time with upper-case `T` and
  `Z`, a real calendar date, no leap second and an offset of at most 23:59.
- The CNSA 2.0 log vectors (`cnsa2-log-vectors/`) are regenerated in the draft
  -05 form: commitments are the peaks concatenated, and the second record's
  consistency proof is the -05 array. Do not keep the old files as a baseline
  for the current form.
- The checkpoint vectors' README says that the signing body's `kind` is not the
  signed claims' `kind`, and where the bagged root's fold is described; both
  reported by [@ogasurfproject-jpg](https://github.com/ogasurfproject-jpg)
  ([#368](https://github.com/action-state-group/checkpointed-local-log/issues/368)).
- Python requires `scitt-cose>=0.7.0`, which itself refuses an Ed25519 receipt
  with a small-order or non-canonical key or signature;
  `cll.ed25519.verify_receipt` no longer repeats the check
  ([#373](https://github.com/action-state-group/checkpointed-local-log/issues/373)).
- MySQL: log IDs and witness IDs are compared with case. New tables give the ID
  columns `utf8mb4_bin`; on tables made earlier, opening a log ID that differs
  from the stored one only in case is refused and a witness ID matches only its
  exact spelling. Existing tables are not altered: `docs/backend-contract.md`
  has the `ALTER TABLE` statements
  ([#201](https://github.com/action-state-group/checkpointed-local-log/issues/201)).

## Python 0.22.0, TypeScript 0.16.0, Rust crate 0.17.0 and Go module 0.16.0 — 2026-12-26

**Callers that do not build against this release yet.** Each pins an earlier
version, so nothing changes for it until it moves to this one:

- Go: `agent-action-capsule` v0.34.0 and earlier and `capsulectl` v0.1.27 call
  the removed functions. A module that takes Go 0.16.0 moves those in the same
  change; the main branches of `agent-action-capsule` and `capsulectl` build.
- Rust: `agent-action-capsule` 0.24.0 and `evidence-request` 0.14.0 require a
  version below 0.17. A build can hold both, but they keep using 0.16 and do not
  share types with 0.17.
- The `agent-action-capsule` commit that `actionstate` pins for its CI does not
  compile against this release; the pin moves with capsule-evidence#1167.

**Breaking** (TypeScript, Go, Rust): a verify call that computes a leaf from an
entry has no default leaf format (checkpointed-local-log#417). Name the one the log was written
with: `mmr-profile-01`, the default for a new log, or `cll-02` for an older
one. Before, a call that named none checked `cll-02` on a SHA-256 log. A
SHA-384 log has the `mmr-profile-01` leaf only, so its callers name that.
Bundle verifiers, which read the format from the bundle, and writers do not
change.

- Python does not break yet: `core.verify_inclusion`, `core.verify_range` and
  `index.verify_range` still take a call that names no `leaf_format`, with the
  same verdict, and now raise a `DeprecationWarning`. The argument becomes
  required in a later release (checkpointed-local-log#421). Pass `leaf_format="cll-02"` or
  `"mmr-profile-01"`.
- TypeScript: `verifyRange(..., proof)` becomes `verifyRange(..., proof, "cll-02")`;
  the same for `verifyInclusionValue` and `verifyHexInclusion`. A call that
  names none rejects with `MissingLeafFormatError`, a `TypeError`.
- Go: `VerifyInclusion`, `VerifyRange` and `VerifyHexInclusion` are removed.
  `mmr.VerifyInclusion(root, ...)` becomes
  `mmr.VerifyInclusionWithLeafFormat(mmr.LeafFormatCLL02, root, ...)`, and the
  same for the other two. `VerifyInclusionWith`, `VerifyRangeWith` and
  `VerifyHexInclusionWith` take the format after the hash. The
  `WithLeafFormat` forms keep their signatures. An empty format returns false.
- Rust: `verify_inclusion(&root, ...)` becomes
  `verify_inclusion(LeafFormat::Cll02, &root, ...)`; the same for `verify_range`,
  and `verify_inclusion_with(hash, format, &root, ...)`. The `_with_format`
  forms are unchanged.

- Draft -05 (`spec/`), "Implementation Status": the released packages of all four now append the Section 3 leaf to a new SHA-256 log in their memory, JSONL, SQLite, MySQL and PostgreSQL stores when no format is named; the SCITT Reference APIs reference is now RFC 10103; two cited Internet-Draft revisions are refreshed.
- Draft -05 (`spec/`), Security Considerations, "Counted Receipts": treating one operator's services as one service gives a bound in operators only if those services keep one state per log identity between them, and a verifier has no way to check that (checkpointed-local-log#405).

## Python 0.21.0, TypeScript 0.15.0, Rust crate 0.16.0 and Go module 0.15.0 — 2026-12-25

**Breaking:** a new SHA-256 log in the MySQL or PostgreSQL store gets the
`mmr-profile-01` leaf when its writer names no format. Every earlier release
refuses a MySQL or PostgreSQL log in that format, including Go 0.14.0,
TypeScript 0.14.0, Python 0.20.0 and Rust 0.15.0, which know the leaf. This
covers a new log created here with no format named, and a `mmr-profile-01`
log one of those four wrote: this release opens it and stores the new form
(its size as `leafSize` in `cll_meta.state`) at its next commit. From then
on an earlier release fails to load the log's state and writes nothing to
it. The new form stays. Update every program that reads or writes such a log
together: the first one updated closes the log to the rest.
One exception: a Go writer opened with `OpenUnvalidated` can still append a
raw entry; its checkpoint runner then fails, and a current release indexes the
entry, so do not retry that append. A `cll-02` log
is not changed; name `cll-02` to keep the old leaf.

## Python 0.20.0, TypeScript 0.14.0, Rust crate 0.15.0 and Go module 0.14.0 — 2026-12-25

**Breaking:** a new SHA-256 log in the memory, JSONL or SQLite store gets the
`mmr-profile-01` leaf when its writer names no format. Name `cll-02` to keep
the old leaf.

- **Upgrade `agent-action-capsule` first.** A new SHA-256 log in the memory,
  JSONL or SQLite store now gets the `mmr-profile-01` leaf when its writer names
  no format, in all four implementations. In any other
  store, MySQL, PostgreSQL and a wrapper that does not pass the default on
  included, it keeps `cll-02`. `agent-action-capsule` reads Evidence
  Bundles from a log with the new leaf from npm 0.24.0, `go/v0.35.0`, Python
  0.26.0 and the Rust crate 0.23.0 on. A writer that must keep
  the old leaf names `cll-02`. A checkpoint runner keeps the format of a log's
  first leaf; a caller that restores a tree from stored nodes and appends
  without a runner names that log's format. A verify call that names no format
  still checks `cll-02` on a SHA-256 log, and SHA-384 logs are unchanged
  (checkpointed-local-log#396).
  Name `mmr-profile-01` for a MySQL or PostgreSQL log only when every program
  that writes to it is new enough: an older release damages such a log
  (checkpointed-local-log#403).

## Python 0.19.1, TypeScript 0.13.0, Rust crate 0.14.1 and Go module 0.13.0 — 2026-12-24

Python 0.19.0 and the Rust crate 0.14.0 were tagged and never published: PyPI
and crates.io go from 0.18.0 to 0.19.1 and from 0.13.0 to 0.14.1, which also
hold everything listed for 0.19.0 and 0.14.0 below. Their GitHub releases
stay, with a note. The Go module is tagged `go/v0.13.0` (at `0788874`,
2026-12-24).

Writers still keep the old leaf: a new SHA-256 log gets the `cll-02` leaf
unless its writer names `mmr-profile-01`.

- **Fixed: an older release could damage a log in the `mmr-profile-01` leaf
  format, and did not say so**
  ([#401](https://github.com/action-state-group/checkpointed-local-log/issues/401)).
  Releases up to Go 0.11.0, TypeScript 0.11.0, Python 0.18.0 and the Rust crate
  0.13.0 append the older leaf to any log. On a log in the newer format they signed a checkpoint
  over leaves of both formats and reported success, and no verifier accepts
  such a log. Go, Python, Rust and TypeScript now mark a SHA-256 JSONL journal and
  a SHA-256 SQLite log in that format, and every earlier release refuses to write to it,
  Go 0.12.0 and TypeScript 0.12.0 included, which know both leaves:
  - JSONL: from the first checkpoint on, the journal's lines have version 6. An
    older release prints `unsupported JSONL schema version` and changes nothing.
  - SQLite: the database aborts an older release's commit with `log is in the
    mmr-profile-01 leaf format: this checkpointed-local-log release cannot write
    it`. Entries it appended stay pending, and this release indexes them.
  - A log in the older leaf format is written as before, byte for byte, and
    older releases keep reading and writing it.
  - A log in the newer format that an earlier build wrote without the mark opens
    and gets the mark at its next checkpoint.
  - Not covered: MySQL and PostgreSQL logs, a checkpoint store whose entries are
    kept elsewhere, and a log an older release has already written to. Upgrade every program that writes to a log before one of
    them starts it in the newer format.

  See "JSONL v6" and "Relational schema" in
  [docs/backend-contract.md](docs/backend-contract.md).
- **Changed (TypeScript)**: a JSONL store whose write failed, and whose rollback
  failed too, closes; later reads and writes fail until the log is opened again.
  The other languages did this before
  ([#402](https://github.com/action-state-group/checkpointed-local-log/pull/402)).
- TypeScript: `ReceiptVerifier.continuity(checkpoint, receipt)` reports what a
  verified Receipt asserts about continuity (`not_asserted`,
  `first_checkpoint` or `checked`), as Go's `ReceiptVerifier.Continuity` does.
- Draft -05 (`spec/`), "Implementation Status": Rust builds MMR_SHA384 logs and
  signs ML-DSA checkpoints as Go does, the Go and Rust SCRAPI clients send
  `Checkpoint-Key`, Python and Rust verify checkpoint signatures as Go does (and
  TypeScript under the default profile), and a verification call that names no leaf format checks
  the -02 leaf value on an MMR_SHA256 log (checkpointed-local-log#389).

## Python 0.19.0, TypeScript 0.12.0, Rust crate 0.14.0 and Go module 0.12.0 — 2026-12-23

TypeScript 0.12.0 is on npm and the Go module is tagged `go/v0.12.0` (at
`0eae589`, 2026-12-24). Python 0.19.0 and the Rust crate 0.14.0 are tagged and
were never published; 0.19.1 and 0.14.1 replace them.

- Go: `go.mod` names the toolchain `go1.27.5`; the `go` line stays 1.27.0, so
  consumers need nothing newer. CI scans the module for reachable
  vulnerabilities on pull requests, on `main` and nightly, and the scan is a
  step before a Go release tag
  ([actionstate#3053](https://github.com/action-state-group/actionstate/issues/3053)).

**Writers keep the old leaf in this release.** A new SHA-256 log gets the `cll-02` leaf, `SHA-256(0x00 || entry)`, as before, unless its writer names `mmr-profile-01`, the leaf of the posted draft; a caller that names no format sees no change. A later release makes `mmr-profile-01` the default. It waits so that readers that accept both leaves, the `agent-action-capsule` Bundle readers first, are released before any writer changes without asking. Until then, only a writer for the `evidence-interop/3` profile names `mmr-profile-01`, as that profile requires, and `agent-action-capsule` reads Evidence Bundles made from its log from npm 0.24.0 and `go/v0.35.0` on; its Python package and Rust crate have no release that does yet. Do not name it for any other log whose Evidence Bundles a reader without such a release must read. MMR_SHA384 logs have the `mmr-profile-01` leaf only, as before.

**What happens to an existing log:** the checkpoint runner of each language reads the format of a SHA-256 log from its first leaf, keeps appending in that format, and checks the log's stored checkpoint; nothing is rewritten. A caller that restores a tree from stored nodes without the runner names that log's format.

Rust callers: `log::State` gains a public `hash` field (default `sha256`) and `checkpoint::DecodedCheckpointCose` gains `log_hash`, `peaks` and `prev_peaks`, so a struct literal of either must add them.

### Added

- `cll-03-signature-vectors/`: two refusals with valid Ed25519 signatures, `fail-cwt-claims-missing` (no CWT_Claims in the protected header, check 1 of "Checking a Checkpoint", code `claims-missing`) and `fail-payload-not-deterministic` (`log_size` in a non-shortest CBOR head, check 2, code `payload-not-deterministic`, over the new payload `cp2-not-deterministic`), suggested by Justin Dobson in his independent run at `78343b59fd4084b576006857b50679818531c0b5` (checkpointed-local-log#272, closes item 1 of #304). The generator's reference verifier checks both. Go, Python and Rust require the signature layer to pass and the -03 checkpoint verifier to refuse each for its reason; a new TypeScript test (`ts/test/cll03-checkpoint-refusals.test.ts`) reads the Ed25519 cases through `verifyWire02Checkpoint`. No library behavior changes: all four already refused both.

- Go: `ReceiptVerifier.Continuity(statement, receipt)` verifies a Receipt as `Verify` does and says what it asserts about continuity: `ContinuityChecked` (`cll-continuity` status 1), `ContinuityFirstCheckpoint` (status 0, `prev_size` 0) or `ContinuityNotAsserted` (the label is absent or does not apply, so nothing says the checkpoint continues the earlier log). `Verify` is unchanged: a Receipt with no assertion still verifies.

- Rust: the CNSA 2.0 checkpoint profile over an MMR_SHA384 log (CLL working draft -05 "The Log Structure" and "Signature Algorithms and Key Identifiers"), matching Go's `ProfileCNSA2` (checkpointed-local-log#375). `MlDsaSigner::with_profile(SignatureProfile::Cnsa2)` signs with ML-DSA-87 only and a SHA-384 COSE Key Thumbprint `kid`; `verify_checkpoint_cose_with_profile`, `wire02::verify_wire02_checkpoint_with_profile` and `CheckpointRecord::verify_signature_with_profile` verify under a profile, and each profile refuses the other's statements. `mmr::LogHash` and `mmr::LogNodes` build MMR_SHA384 logs and their inclusion and consistency proofs (`verify_inclusion_with`, `verify_consistency_with`), checked against `mmr-sha384-vectors/`. Every store reads and writes a `sha384` log as Go does: `init_with_hash` and `open_with_hash` on the JSONL (version 5 journal), SQLite, MySQL and PostgreSQL stores (`cll384_*` tables), and `MemoryStore::with_hash`; `open` reads the hash from the store and refuses an ID held under both hashes. The checkpoint runner checkpoints a `sha384` log with a CNSA 2.0 signer and refuses a signer of the other hash, and witness IDs on a `sha384` log, before it writes. Rust checks the `cnsa2` cases of `cll-03-signature-vectors/` and the Go log of `cnsa2-log-vectors/`. Go and Rust each verify the other's CNSA 2.0 checkpoint (`.github/scripts/check_checkpoint_interop.sh`, new `write-cnsa2` and `verify-cnsa2` modes in both interop drivers), and each reads the other's `sha384` logs in every storage format (`go/scripts/check-storage-interop.sh`, Rust `create-sha384` and `verify-sha384` modes); TypeScript and Python still refuse them. The default profile and `sha256` logs are unchanged.

### Changed

- **Every implementation can write and verify the MMR profile's leaf** in a SHA-256 log, as the draft specifies ("The Log Structure"): `SHA-256(0x00 || pos || SHA-256("") || entry)`, where `pos` is the leaf's MMR node index plus one as 8 bytes big-endian. It is the leaf of the MMR profile draft (`draft-ietf-scitt-receipts-mmr-profile-01`), format name `"mmr-profile-01"`. The leaf of the CLL -02 draft, `SHA-256(0x00 || entry)`, format name `"cll-02"`, stays the default in this release (see above). Carried over from checkpointed-local-log#268, by Steven Mih (@StevenMih).
  - **A log keeps the format of its leaf 0.** On a SHA-256 log that already has a leaf, the checkpoint runner of each language finds the format by recomputing leaf 0 from entry 1 and keeps appending in it; a leaf 0 that is neither is `corrupt`. The runner's leaf-format setting applies only to a log with no leaf yet.
  - **Do not let an older release append to a SHA-256 log written as `mmr-profile-01`.** It would append `cll-02` leaves into it without noticing, and proofs over those entries would not verify. Upgrade every writer of a log before naming `mmr-profile-01` for it.
  - **Code that restores a tree from stored nodes and appends without a runner** (Go `mmr.New(state.Nodes)`, TypeScript `new MmrTree(nodes)`) writes `cll-02` leaves unless it names the log's format (`NewWithLeafFormat`, the `leafFormat` option). Python callers of `add_leaf` choose the leaf value with `leaf_for`.
  - **A proof from an `mmr-profile-01` log verifies only when the caller names that format.** A verify call that names no format checks `cll-02`, as before; on an MMR_SHA384 log it checks `mmr-profile-01`. Name it with Go `VerifyInclusionWithLeafFormat`, the TypeScript final `leafFormat` argument, Rust `verify_inclusion_with_format` or Python `leaf_format=`. A verifier takes the format from a Python bundle's `leaf_format`, or from node 0 and entry 1 with `DetectLeafFormat` (`detectLeafFormat`, `detect_leaf_format`). The names: Go `mmr.LeafFormat`, `VerifyInclusionWithLeafFormat`, `VerifyRangeWithLeafFormat`, `VerifyHexInclusionWithLeafFormat`, `NewWithLeafFormat`, `RebuildFileNodeStoreFromLeavesWithLeafFormat`, `DetectLeafFormat`, `RunnerConfig.LeafFormat`. TypeScript: `LeafFormat`, `cllLeaf`, `detectLeafFormat`, a final `leafFormat` argument to `verifyInclusionValue`, `verifyHexInclusion` and `verifyRange`, `new MmrTree(..., { leafFormat })` and the runner's `leafFormat`. Python: `leaf_format=` on `verify_inclusion`, `verify_range`, `MmrLedger` and `CheckpointRunner`; `leaf_for`, `detect_leaf_format`. Rust: `mmr::LeafFormat`, `detect_leaf_format`, `verify_inclusion_with_format`, `range_proof::verify_range_with_format`, `LogNodes::with_leaf_format`, `RunnerConfig::leaf_format`, an `Option<LeafFormat>` (a `RunnerConfig` struct literal must add it).
  - **Python bundles and segment manifests record their leaf format** in a new optional `leaf_format` member. One without it predates the field and is read as `"cll-02"` (a bundle verified under CNSA 2.0, whose log is SHA-384, as `"mmr-profile-01"`).
  - **The Python ledger continues an existing log in its own format**: it rebuilds its tree from records, so `MmrCheckpointer` takes the format from the store's last closed segment and `emit_checkpoint` from `prev` (`MmrLedger.adopt_leaf_format`).

## Go module 0.11.0 — 2026-12-23

### Added

- Go: `jsonl.OpenIndexed(path, indexPath)` opens a JSONL journal through a derived SQLite index, so that opening it and appending to it do not cost in proportion to its length (checkpointed-local-log#382, capsule-evidence#1105). The journal is unchanged and stays the source of truth: a missing, stale or unreadable index is rebuilt by the full replay, and an index that matches the journal's last covered line reads only what follows it (a full replay again when the tail holds anything other than entry appends), so `Open` is what re-checks older lines. `LatestCheckpoint` returns the last checkpoint without loading the log's nodes. `OpenIndexed` refuses an index path that would destroy the journal, such as the journal itself (checkpointed-local-log#383).

## Rust crate 0.13.0 — 2026-12-21

Tag `crates/checkpointed-local-log-v0.13.0`. Pull requests in this release: #376 (ML-DSA checkpoint
signing; breaking for `CheckpointSigner` implementors, see Changed), #377 (`cut_checkpoint_legacy` and the
`TrustedKey` signature check) and #378 (`CheckpointRunner::with_legacy_claims`).

### Added

- Rust: signs checkpoints with ML-DSA-65 (-49) and ML-DSA-87 (-50), as draft -04 "Signature Algorithms and Key Identifiers" makes ML-DSA-65 the signer default (checkpointed-local-log#372). `checkpoint::MlDsaSigner` (on aws-lc-rs) generates a key (`generate()` is ML-DSA-65; `generate_with` takes ML-DSA-87), derives one from a seed, and reads and writes PKCS#8. Its `kid` is the SHA-256 COSE Key Thumbprint. `CheckpointRecord::verify_signature_with_keys` verifies a JSON record of any of these algorithms under trusted keys. The checkpoint runner can sign with an ML-DSA signer, and checks its stored checkpoints under its signer's key. Go and Rust each verify the other's ML-DSA-65 and ML-DSA-87 checkpoints (`.github/scripts/check_checkpoint_interop.sh`, with new modes in the Go and Rust interop drivers), and Rust checks the default-profile cases of `cll-03-signature-vectors/`. The CNSA 2.0 profile needs MMR_SHA384, which the crate does not read (checkpointed-local-log#375).
- Rust: `checkpoint::cut_checkpoint_legacy` cuts a checkpoint as `cut_checkpoint` does and writes its statement in the draft -01 claim form, as `checkpoint_to_cose_legacy` does, for a store that keeps writing -01 (checkpointed-local-log#377).
- Rust: `checkpoint::TrustedKey::key_id(alg)` gives the kid a key carries under a COSE algorithm (the raw key for Ed25519, the RFC 9679 thumbprint for ML-DSA-65 and ML-DSA-87), and `TrustedKey::verify_signature(alg, message, signature)` checks a signature under it, for a caller that reads its own statement form. They check the signature only; matching the statement's issuer, alg and kid to the key stays the caller's (checkpointed-local-log#377).
- Rust: `runner::CheckpointRunner::with_legacy_claims()` makes a runner sign its checkpoints in the draft -01 claim form (`checkpoint::cut_checkpoint_legacy`), for a log that keeps writing -01. Without it the runner writes the current form, as before (checkpointed-local-log#378).

### Changed

- Rust (breaking): `checkpoint::Signature` holds a `Vec<u8>` instead of `[u8; 64]`, so an implementor of `CheckpointSigner` now builds `Signature(bytes.to_vec())`. The trait gains `algorithm()` (default `-8`, EdDSA) and `public_key()` (default: the hex-decoded `key_id`), so an existing Ed25519 signer compiles with that one change and writes the same bytes. A signer whose signature length does not match its algorithm, or whose algorithm is not -8, -19, -49 or -50, is refused before a statement or JSON signature is made.

## Python 0.18.0, TypeScript 0.11.0, Rust crate 0.12.0 and Go module 0.10.0 — 2026-12-17

Tags `python/v0.18.0`, `ts/v0.11.0`, `crates/checkpointed-local-log-v0.12.0` and
`go/v0.10.0`. Pull requests in this release: #343, #345, #350, #351 (the -04 checkpoint
form, `Checkpoint-Key` and the entry hash), #354, #355, #357, #359 (the -01 claim form
writers), #362 (`WitnessState.marks`) and #363 (Go and Python refuse a `null` optional witness member as `corrupt`; a behavior change, see Fixed). Rust callers: `WitnessState` gains a public
`marks` field, so a struct literal must add it.

### Added

- Go, Python, Rust and TypeScript: `WitnessState.marks` is a structured outcome stored and returned beside `lastError`, so a caller marks a delivery row without searching or rewriting the cause text (checkpointed-local-log#360). It carries a `version`, up to 8 named `names`, an `httpStatus`, a witness `tip` (`size`, `root`), a `timedOutAt` time and a `reason` of at most 256 bytes. A store stamps `version` 1 on every witness row it writes for a caller, and never on a row it replays, so rows written before read with empty marks of version 0. The stored form gains an optional `marks` member of the witness; a reader from before this change drops it when it rewrites a row. The Go store functions `backend.ValidateWitness`, `WitnessFromWire` and `UnmarshalWitness` (internal) take the log hash, which the tip's root width depends on. The rules are in `docs/backend-contract.md` ("Witness marks"). The backend and runner conformance vectors are regenerated.
- Go, Rust and TypeScript: a checkpoint writer option writes the draft -01 claim form, as Python's `checkpoint_to_cose(..., legacy=True)` does: each commitment a CBOR array of peaks and the `consistency_proof` a map, with no `leaf_count` (checkpointed-local-log#358). Go `Ed25519Signer.SignCheckpointLegacy` and `SignCheckpointLegacyWithCadence`; Rust `checkpoint_to_cose_legacy`; TypeScript `legacy: true` on `signCheckpoint`. The default stays -04. It exists for a consumer that reads only -01, such as the AAC interop profiles v0 to v2. The four writers' claims are byte for byte the same, and Go, Rust and TypeScript statements are too (`.github/scripts/check_checkpoint_interop.sh`); the emitted checkpoints pass the AAC profile's CLL checkpoint, inclusion and consistency checks.
- Go: builds, persists and reloads an MMR_SHA384 log (48-byte entries, nodes and peaks, the -01 positional leaf only) and cuts ML-DSA-87 CNSA 2.0 checkpoints over it, with a consistency proof from the previous one (checkpointed-local-log#342). The log hash is a property of the log, chosen when it is created and read from the store: `mmr.NewWithHash`, `checkpoint.ParseRecordWith`, `cll.State.Hash`, and `NewWithHash`, `InitWithHash` and `OpenWithHash` on the stores. A SHA-384 JSONL journal is version 5 with `"hash":"sha384"` in its `cll.init`; SQLite, MySQL and PostgreSQL keep a SHA-384 log in `cll384_*` tables with 48-byte values and never create a log under an ID the other hash uses. A runner whose signer's hash is not the store's refuses with `unsupported`, naming the hash, before it signs or writes. SHA-256 logs, their tables, journals (version 4) and bytes are unchanged. `cnsa2-log-vectors/` holds a Go-written log and its two checkpoints, and Python's CNSA 2.0 verifier checks them.
- Go and Rust: the SCRAPI clients send the `Checkpoint-Key` request header with an ML-DSA checkpoint's public key on `POST /entries` (never on a poll), once the checkpoint verifies under a key the caller trusts (Rust `ScrapiClient::with_trusted_keys`; Go `SCRAPIClient.WithTrustedSigners`, which already existed). Library comments and READMEs in all four languages now point to draft -05, section "The Checkpoint-Key Header Field" (checkpointed-local-log#344).
- Go, TypeScript, Python and Rust: a SHA-384 log is refused as `unsupported`, naming `sha384`, in every storage format, empty or after a checkpoint, and is not changed: a version 5 JSONL journal, or an ID that is in `cll384_meta` and not in `cll_meta` (also for `init`). The storage rules are in `docs/backend-contract.md` ("Log hash"). Releases before this one report a version 5 journal as `corrupt`, without changing it.
- Go: reads and verifies an empty-log checkpoint (size 0, zero-length commitment in the -04 form, `h'80'` in the -01 form), as draft -04 "Commitment Encoding" says and the Python, Rust and TypeScript verifiers already do (checkpointed-local-log#352, #354). Go still never writes one. The shared `checkpoint-conformance-vectors/outcome-vectors.json` gains the empty-log cases, which all four libraries run.

### Changed

- Go, TypeScript, Python and Rust: the libraries emit the draft's current checkpoint wire form (-04, "The Checkpoint", checkpointed-local-log#261): each `commitment` and `prev_commitment` is the peaks concatenated, tallest first, and the `consistency_proof` is a byte string holding the MMR profile's `[tree-size-1, tree-size-2, consistency-paths, right-peaks]` (the right-peaks are the new peaks no path reaches). `leaf_count` is not written. All four still read the -01 form (a CBOR array of peaks, a map-shaped proof), so stored and pending checkpoints verify and a log continues from one into the other; each statement is read as one form or the other, never a mix. Python `checkpoint_to_cose(..., legacy=True)` writes -01. The checkpoint, runner and cll-02 conformance vectors are regenerated, and the cll-02 wire tests are now equality tests.

- Draft -05 (`spec/`): the implementation-status paragraph now says a Receipt's log entry for a checkpoint is SHA-256 of the statement with tag 18 kept, its unprotected header replaced by an empty map and its protected header, payload and signature as received (MMR profile -01 section 4.1), and that the four libraries emit the -04 checkpoint form and still read -01, so Receipts for the checkpoints they emit under the default profile are counted. It also states the vector adoption check against the emitted claims bytes (apart from `leaf_count`) and the 48 `counting` cases of `receipt-continuity-vectors`, where it said 42. It also says the Go implementation builds an MMR_SHA384 log and the other three refuse it, where it said no implementation builds one (checkpointed-local-log#353). Published revisions -00 to -04 are unchanged (agent-action-capsule#1007).

### Fixed

- Go and Python: a stored witness row that carries an optional member (`receipt`, `entryHash`, `entryHashScheme`, `leafIndex`, `treeSize`, `lastError`) as JSON `null` is refused as `corrupt`, as Rust and TypeScript already refused it and as `marks` is in all four; Go and Python used to read `null` as absent. An optional value is absent, never `null` (`docs/backend-contract.md`, "Portable encodings"). Their own writers never emit `null`, so only a foreign or hand-edited row is affected. The backend conformance vectors gain `witnessRows` (each optional member null, absent and present), read by a wire test in each language (checkpointed-local-log#361).
- Go, TypeScript, Python and Rust: a Receipt's entry hash is SHA-256 of the checkpoint statement with its unprotected header emptied (tag 18 kept; protected header, payload and signature as received), per the ruling recorded on checkpointed-local-log#348 (CCF profile -07 `data-hash`; MMR profile -01 section 4.1). Receipt counting uses it in all four libraries, and the Go `SCRAPIClient` and Rust `ScrapiClient` POST that representation and record its hash as `EntryHash`, so a witness countersignature, Receipts or any other header added after registration no longer invalidates earlier Receipts. Receipts issued for an empty header keep counting; a Receipt a service issued for a statement that already carried an unprotected header was bound to the old hash (SHA-256 of the whole statement) and no longer counts. Go gains `checkpoint.EntryStatement`. `receipt-continuity-vectors` gains six counting cases (`pos-header-added-*`, `neg-receipt-for-*`); the draft's text for it is in the Draft entry under Changed.
- Go, TypeScript, Python and Rust: the -04 checkpoint form reads its unprotected header as the -01 form does (checkpointed-local-log#346, the ruling recorded on the issue): as sent, in any key order, as an unknown claim's value is read. A tag, a simple value, an integer below -2^63 and a `crit` it holds are now accepted there and ignored; a float not in shortest form and a NaN with a payload are now refused. Shared cases in `receipt-continuity-vectors` (`unprotected_header`, 29 headers) run in all four suites.
- Go, TypeScript, Python and Rust: all four read a -01 checkpoint's unprotected header the same way (checkpointed-local-log#341). Go and TypeScript refused any content there, which draft -01 allows (a witness countersignature travels in it), so a non-empty one now verifies. The header is not signed: nothing in it is read or reported, it is read as sent in any key order, and it is read as an unknown claim's value is (#294): a tag, a big integer, `undefined`, any simple value, an integer past 64 bits and a `crit` it holds are accepted and ignored, where Python refused a tag and Rust refused a simple value 0 or 32, a non-shortest argument or float and a `crit`. A map key that is not an integer or text or repeats, anything not in its shortest form, an indefinite length, invalid UTF-8 and nesting past 16 levels counted from the tag are refused in all four. The draft -04 form is unchanged. The shared outcome vectors cover each case.

## Python 0.17.0, TypeScript 0.10.0, Rust crate 0.11.0 and Go module 0.9.0 — 2026-12-16

Tags `python/v0.17.0`, `ts/v0.10.0`, `crates/checkpointed-local-log-v0.11.0` and
`go/v0.9.0`. Pull requests in this release: #283, #333, #335, #337 (COSE alg -19 beside
-8 in Go, TypeScript and Rust), #339 (Python CNSA 2.0 profile), #340 (bad map
key in nested header values, Python and Rust), #217 and #336 (draft -05 spec and
vectors) and #331 (draft -04 wording). Go 0.9.0 carries the breaking CNSA 2.0
`MLDSASigner` change listed under Changed.

### Added

- Go, TypeScript and Rust: receipt verification and the SCRAPI client's receipt structure check accept COSE alg -19 (Ed25519, RFC 9864) beside -8; the strict Ed25519 check that ran for -8 runs for -19, receipts under -8 verify as before, and an ML-DSA alg under the pinned Ed25519 key is still refused. The receipt vectors (`checkpoint-conformance-vectors/receipt-vectors.json`) gain -19 cases. AAC Producer Envelopes stay at -8 (checkpointed-local-log#334).
- Python: every public checkpoint verification path takes an explicit `profile` (`"default"` or `"cnsa2"`): the COSE and draft-form verifiers, the record signature, the bundle, the witness client, receipt verifier and delivery runner, receipt counting and the checkpoint runner, with SHA-384 trees (MMR_SHA384: 48-byte nodes, positional SHA-384 leaves, checks 4 and 8 per draft -05) and ML-DSA-87 only under `"cnsa2"`. An unknown profile name raises `ValueError`, never the default, and default behavior is unchanged. `CheckpointRunner(profile="cnsa2")` is verification-only: it refuses to build or persist a SHA-384 tree, because Python's log storage holds 32-byte values. Witness entry hashes, the continuity digest and record digests stay SHA-256 (checkpointed-local-log#273).

### Fixed

- Python and Rust, `-01` form: a checkpoint whose unprotected header holds a map with a byte string, float or boolean key inside the CWT claims (label 15) or inside a header value the verifier does not read, nested at any depth, is `malformed`, by the map key rule of #338 (Steven's 2026-10-27 rule, pending in draft -05) that every CBOR map in a checkpoint has integer or text keys; both accepted it. Rust also accepted an array key in those places (Python already refused it at every depth); both already refused such a key at the top level of the unprotected header and anywhere in the protected header. Go and TypeScript already refused all of these (they refuse any non-empty unprotected header on this form), and all four libraries already refuse these keys, and a repeated key, in every map of the draft -04 form. New vectors in `checkpoint-conformance-vectors/outcome-vectors.json` (bad and repeated keys in the protected header, the unprotected header, the CWT claims and nested header values) and 56 encodings in the ML-DSA continuity fixtures (`mldsa_continuity.json`) pin it in all four libraries (checkpointed-local-log#338).
- Python, Rust, Go and TypeScript: a checkpoint whose claims map holds an unknown claim with a CBOR tag or a simple value inside its value (an unassigned simple value, `undefined`, an extended simple value from 32) verifies, as draft -04 says to ignore an unknown claim. The last releases refused it as malformed. The tag's number and content are not interpreted; the unknown claim's bytes still have to be deterministic CBOR (RFC 8949 Section 4.2.1), so a repeated or non-integer-or-text map key (a tagged key included) or a non-shortest argument inside a tag is still refused, an unordered map inside a tag is refused as `claims-not-deterministic` on the `-01` form this package emits (the draft -04 form read by `VerifyWire02` and its equivalents never checks map order, for known or unknown claims), and a tag counts as a nesting level. Known claims, `cadence` and the protected header keep their rules. The `-01` and draft -04 decoders accept the same unknown-claim values. Vectors in `checkpoint-conformance-vectors/` change with it (`unknown tagged value` is now `verified`) (Fixes #294).
- TypeScript: `countReceipts` rejects with `HashFailureError`, keeping its cause, when the platform hash throws while it checks a Receipt's proof, in place of refusing the Receipt as "receipt does not verify". A Receipt whose proof really is invalid is still refused (checkpointed-local-log#312).

### Changed

- Draft -05 (`spec/`) defines the `Checkpoint-Key` HTTP request header field that the four witness clients send with an ML-DSA checkpoint when the caller supplies its public key: one field line holding the raw public key in unpadded base64url, never with Ed25519; a Transparency Service checks its length and that its thumbprint is the `kid`, never reads it for a resubmission, and trusts the key only as its Registration Policy authorizes (first-use acceptance is a policy it may apply, with the risk stated in Security Considerations), and makes a key it used available to Auditors. The draft requests its registration in the HTTP Field Name Registry. -04 left key discovery outside the document (checkpointed-local-log#276).
- Draft -05 (`spec/`) states the map key rule for every map in a checkpoint: the protected and unprotected header maps, the CWT_Claims map, the payload and any map nested within them (an ignored claim's value included) have only integer or text-string keys and repeat none, and the payload's own keys are text strings. -04 said only that the payload has text-string keys (checkpointed-local-log#294).
- The Receipt continuity vectors (`receipt-continuity-vectors/`) name draft
  -04 and its Receipt Requirements and Counting Receipts sections as the text
  they follow, in place of the pull request that proposed it. No case changes
  (checkpointed-local-log#253).
- The Rust crate README's install examples name `0.11`, the current release, in place of `0.8` (checkpointed-local-log#309).
- **Draft -05 (working copy, `spec/draft-mih-scitt-checkpointed-local-log-05.*`)**
  makes MMR_SHA384, which the MMR profile registers (H = SHA-384, 48-byte node
  values), the log hash of the CNSA 2.0 profile; it makes no IANA registration
  for it. A CNSA 2.0 checkpoint over an MMR_SHA256 log, which -04 allowed, is
  rejected, and the producer starts a new log. The posted -04 is unchanged and
  defines MMR_SHA256 logs only (checkpointed-local-log#217).
- **`mmr-sha384-vectors/`**: MMR_SHA384 vectors for -05, for a 21-leaf log, with
  its commitment's payload-binding digest, inclusion and consistency proofs, and
  negatives that mix SHA-256 material into a SHA-384 check. No implementation
  builds an MMR_SHA384 log yet.
- `cll-03-signature-vectors/`: the CNSA 2.0 checkpoints are now over the
  MMR_SHA384 log, with negatives for checkpoints that mix the two hashes, and Go
  `checkpoint.CheckCommitmentLengths` applies -05 check 4 with each profile's
  node value size.
- **Go `MLDSASigner` under `checkpoint.ProfileCNSA2` no longer signs this
  module's MMR_SHA256 trees**, and `Record.VerifySignatureWith` and
  `MLDSASigner.VerifyCheckpoint` refuse a CNSA 2.0 checkpoint whose peaks are
  not 48 bytes (`commitment-length`, `checkpoint.CheckNodeValues`). -05 makes a
  CNSA 2.0 log MMR_SHA384, which Go does not build yet. Default-profile ML-DSA
  and Ed25519 signing are unchanged. **Breaking for Go 0.8.0 data:** a CNSA 2.0
  checkpoint that 0.8.0 signed over SHA-256 peaks no longer verifies, and a
  pending witness record of that kind is sealed as a failure
  (`commitment-length`) instead of being retried. A log that 0.8.0 signed under
  `ProfileCNSA2` cannot continue; -05 treats a move to the CNSA 2.0 profile as a
  new log, so start a new log identity. -05 requires an MMR_SHA384 log under the
  profile, and no user of `ProfileCNSA2` outside this repository
  is known.

## Python 0.16.0, TypeScript 0.9.0, Rust crate 0.10.0 and Go module 0.8.0 — 2026-12-15

Tags `python/v0.16.0`, `ts/v0.9.0`, `crates/checkpointed-local-log-v0.10.0` and
`go/v0.8.0`.

### Added

- Python, Rust, Go and TypeScript: a detail form of the checkpoint outcome that says whether a `claims-not-deterministic` statement's claim order is one the Rust crate 0.2.0 (and 0.1.0) wrote, covering its four key lists: the six claims it always wrote, then `cadence` and `consistency_proof` when given. Python and Rust `checkpoint_outcome_detail` with `rust_0_2_0_order`, TypeScript `checkpointOutcomeDetail` with `rust020Order`, Go `StatementOutcomeDetail` with `Rust020Order`. The field is false for every other outcome and for any other order. It says the order matches, not which software wrote the statement. The same result also carries the decoded claims of a `claims-not-deterministic` statement (its signature holds under a covering key and claim order is its only fault), as signed: Python `claims`, Rust `claims`, TypeScript `claims` (the `checkpointMetadata` shape), Go `Claims` and `ClaimsIssuedAt` (the signed `issued_at` text, which `Claims.Timestamp` does not keep); every other outcome returns none (checkpointed-local-log#326). `checkpoint_outcome` and its results are unchanged. The outcome vectors gain `rust_0_2_0_order` on their `claims-not-deterministic` cases and cases for the four orders and for orders that are not (checkpointed-local-log#325).

## Python 0.15.0 — 2026-12-15

Tag `python/v0.15.0`. The TypeScript package, the Rust crate and the Go module have no
changes since 0.8.0, 0.9.0 and 0.7.0.

### Added

- Python: `PostgresStore.session()` returns the connection the handle runs its log operations on, usable outside `transaction()` and without the write lock and without reconnecting. A reconnect shows as a different object, so a caller sharing the log's session (such as capsule-evidence's PostgreSQL ledger, which read the private `_connection`) keeps the object and compares with `is not` (checkpointed-local-log#322).

## Python 0.14.0 and TypeScript 0.8.0 — 2026-12-14

Tags `python/v0.14.0` and `ts/v0.8.0`. The Rust crate and the Go module have no
changes since 0.9.0 and 0.7.0.

### Changed

- **Breaking for callers that never catch (TypeScript)** (checkpointed-local-log#313, #311): `verifyRange`, `verifyCheckpoint`, `checkpointOutcome` and `checkpointMetadata` now reject with the new exported `HashFailureError` when the platform cannot hash (a rejected `crypto.subtle.digest`, a throwing Node hash), instead of returning a negative. `verifyConsistency`, `verifyInclusionValue`, `verifyHexInclusion` and `rootFromPeaks` already let the raw platform error through and now throw the same `HashFailureError`. A parse failure or a signature that does not verify still returns the negative.
- **Breaking (Python)** (checkpointed-local-log#318, #316): the documented never-raise verifiers (`verify_inclusion`, `verify_consistency`, `verify_range`, `verify_checkpoint_cose_offline`, `checkpoint_outcome`, `verify_bundle_log_integrity`, the checkpoint signature and witness stamp checks, `verify_segment`) now raise `cll.checkpoint.errors.HashFailureError` (cause kept) when the platform SHA-256 fails, instead of returning a negative result; `key_id`, which let the raw platform error through (SHA-256, or SHA-384 under the `cnsa2` profile), now raises the same `HashFailureError`. Invalid input still returns the negative. Matches TypeScript.

### Fixed

- TypeScript: receipt verification rejects with `HashFailureError` when the platform hash fails, instead of reading the receipt as invalid, and the witness runner keeps such a row retryable instead of rejecting it permanently (checkpointed-local-log#315).
- Python: `ReceiptVerifier` and the witness runner keep a row retryable, instead of rejecting it permanently, when the platform SHA-256 fails, and receipt verification raises `HashFailureError`. A failure inside scitt-cose's own receipt verifier reads as a negative there, so SHA-256 is probed and only a failure that persists is retried (checkpointed-local-log#317).

## Python 0.13.0, TypeScript 0.7.0, Rust crate 0.9.0 and Go module 0.7.0 — 2026-12-14

Tags `python/v0.13.0`, `ts/v0.7.0`, `crates/checkpointed-local-log-v0.9.0` and
`go/v0.7.0`.

### Added

- **`claims-not-deterministic`, a fifth checkpoint outcome in all four libraries** (checkpointed-local-log#299). When a checkpoint's signature holds under a covering key (its own `kid` for Ed25519 with no key list), but its claims map is not in the deterministic CBOR key order the format requires and that is the only fault, `checkpoint_outcome` (Python), `checkpointOutcome` (TypeScript), `checkpoint_outcome` (Rust) and `StatementOutcome` (Go) return `claims-not-deterministic` instead of `malformed`, so a reader can tell an encoding problem from a damaged file. The checkpoint is still refused. Without a covering key, or with a bad signature or any other fault, the outcome is what it was. The Python and Rust offline verifiers also name the code in their errors and in the new `reason` (Python `CoseCheckpointVerification.reason`, Rust `CoseCheckpointVerification::reason`). **Breaking for a Rust `match` on `CheckpointOutcome` without a wildcard arm, for a TypeScript `switch` over `CheckpointOutcome` that must be exhaustive, and for Rust code that builds `CoseCheckpointVerification` itself (the new public field `reason`).** The Rust crate 0.2.0 and earlier wrote claims in insertion order, so their checkpoints get this outcome.
- **The TypeScript package exports the strict `verifyEd25519`** from its entry, browser and Node (checkpointed-local-log#300), so a consumer that needs the same Ed25519 strictness need not import a build chunk by path.
- The shared checkpoint outcome vectors gain ML-DSA-87 cases, valid and with a flipped signature, which all four libraries and the browser test run (checkpointed-local-log#298).
- **The TypeScript browser entry verifies ML-DSA checkpoints** (checkpointed-local-log#295). `verifyCheckpoint`, `checkpointMetadata` and `checkpointOutcome` use every trusted key the caller passes, ML-DSA-65 and ML-DSA-87 included, and answer as the Node entry does. Without a key list an ML-DSA checkpoint is still `no-covering-key`.
- Go: the SCRAPI client accepts a Receipt signed with ES256 as well as EdDSA, as the Rust client does (checkpointed-local-log#179). It verifies no Receipt signature: such a Receipt is accepted for the host to verify, not verified. `ReceiptVerifier` still refuses ES256, and its error now names the refused `alg`.

### Fixed

- **Breaking (TypeScript browser entry):** `statements.map(verifyCheckpoint)` and `.map(checkpointMetadata)` trust nothing, as in the Node entry: the index `map` passes is not a key list, so they return `false` and `undefined`. It was read as a call with no key list. Write `statements.map((statement) => verifyCheckpoint(statement))`.
- Go: the SCRAPI client reads the Location again after a 204 ("registration running") instead of failing the checkpoint for good (checkpointed-local-log#178).
- **Breaking:** a SQLite entry value stored as TEXT is `corrupt` in all four libraries: at an open with full validation, on read and before an append could store the same bytes a second time (checkpointed-local-log#208, #198). The libraries never wrote one; only something writing the table directly can have. To repair, restore from a backup, or, where the text is the entry's own bytes and no BLOB row holds them, run `UPDATE cll_entries SET value=CAST(value AS BLOB) WHERE typeof(value)='text'`.
- Go and TypeScript: a SQLite witness row with `attempts` above 4294967295 is `corrupt` (checkpointed-local-log#215).
- **Breaking (TypeScript):** in the SQL and JSONL backends, a stored witness with a field of the wrong type or encoding is `corrupt` (checkpointed-local-log#296). `"permanent": "false"` hid the row from `pendingWitnesses`, and a null `nextAttemptAt` read as 1970. Only something writing outside the library, or an untyped TypeScript caller, can have stored one; such a write is now `invalid`. A JSONL journal that already holds one no longer opens, as the other three libraries already refuse it: restore it from a backup, or correct that field in its line.
- Go and TypeScript SQLite and MySQL: `pendingWitnesses` reports bad arguments as `invalid` before it reads any row (checkpointed-local-log#214).
- TypeScript SQLite and MySQL: lock contention outside `transaction()` is reported as `contention` (checkpointed-local-log#205).
- TypeScript MySQL: works on a server whose `completion_type` is `CHAIN`, and drops a connection whose rollback fails (checkpointed-local-log#204).

## Python 0.12.0, TypeScript 0.6.0, Rust crate 0.8.0 and Go module 0.6.0 — 2026-12-11

Tags `python/v0.12.0`, `ts/v0.6.0`, `crates/checkpointed-local-log-v0.8.0` and
`go/v0.6.0`.

### Checkpoint statements now refused

**Breaking:** the checkpoint verifiers of all four libraries now refuse each of
these, and the outcome functions return `malformed`. The last column names the
libraries that had a function that accepted it before.

| Statement | Newly refused by |
|---|---|
| A consistency proof whose `size_a` is not `prev_size`, or whose `size_b` is not `log_size` | Go; Rust, where a negative size wrapped to a matching one |
| `null` where a consistency path array is required | Go |
| `iss`, `sub` or content type written as a byte string | Python |
| A COSE_Sign1 tag not in its shortest form | Rust |
| A COSE_Sign1 head after the tag not in its shortest form | Go (header lengths), TypeScript, Rust |
| A peak commitment array not in its shortest form | Python, Rust |
| A first checkpoint whose `prev_commitment` is an encoded empty array | Go, Python, Rust |
| `log_size` of 2^50 or more (the Go signers no longer write one) | Go, TypeScript |
| A content type, `iss` or `sub` that matched only because a leading byte order mark was dropped | TypeScript |
| With no key list, an Ed25519 signature under an `alg` that is missing or not Ed25519 | Rust (the offline verifier; `checkpoint_outcome` did not return `verified` for it) |
| The old `<log>#<size>` subject on an ML-DSA checkpoint | Python, TypeScript, Rust |

Python `checkpoint_key_header` now returns `{}` for a statement whose `iss`,
`sub` or content type is a byte string, so no `Checkpoint-Key` header is built
for it.

### Added

- Python `verify_bundle_log_integrity_detailed` (checkpointed-local-log#286)
  returns a bundle's fatal errors and non-fatal notices apart, as
  `(ok, errors, notices)`. `verify_bundle_log_integrity` is unchanged by this:
  it takes the same arguments and returns `(ok, errors + notices)`.
- **A caller can tell a checkpoint it could not check from one that failed**
  (agent-action-capsule#907). Python `checkpoint_outcome`, TypeScript
  `checkpointOutcome`, Rust `checkpoint::checkpoint_outcome` and Go
  `checkpoint.StatementOutcome` return `verified`, `no-covering-key`,
  `signature-invalid` or `malformed`. With no key list an Ed25519 checkpoint is
  checked under its own `kid`; an empty list trusts nothing.
- The TypeScript browser entry's `verifyCheckpoint` and `checkpointMetadata`
  take an optional list of trusted Ed25519 keys, as the Node entry's do. A
  TypeScript caller that passes either one straight to `Array.prototype.map`
  must now wrap it (`cose => verifyCheckpoint(cose)`) to type-check.

### Fixed

- **Breaking for stored receipts (Go): `issued_at` is hashed as signed**
  (checkpointed-local-log#288). `Record.EntryHash`
  re-formatted it in UTC, so a checkpoint whose `issued_at` has an offset, a
  `.000` fraction or more than nine fraction digits had one witness entry hash
  in Go and another in Python and TypeScript. Go now computes theirs, and
  `Ed25519Signer.VerifyCheckpoint` and `MLDSASigner.VerifyCheckpoint` accept
  the payload with that text (they reported a mismatch for an offset). They
  still accept the UTC form, which holds at most nanoseconds and so does not
  tell apart fraction digits past the ninth. A receipt stored for such a checkpoint over the old Go hash no longer
  verifies in Go. The delivery runner does not send a row that has a receipt
  again: submit the stored checkpoint with a witness client and keep the new
  receipt. Checkpoints signed by this repository's libraries from a UTC time as
  they write it are unaffected.

### Changed

- **Breaking:** more checkpoints that one library accepted and another refused
  now get one verdict in all four (checkpointed-local-log#288), in the
  checkpoint verifiers and outcome functions.
  - A checkpoint with no `prev_commitment` claim, or a null one, is
    `malformed`; the first checkpoint carries it empty, as every signer here
    writes it. Python accepted a missing one, Rust a missing or null one, and Go
    a null one.
  - The protected header must be strictly encoded (shortest integers, lengths
    and floats; any map order) with or without a key list. Go, TypeScript and
    Rust accepted a longer form, such as `alg` -19 in two bytes, when given no
    keys. This is a restriction of these libraries; RFC 9052 requires shortest
    lengths only of the structure that is signed over.
  - A protected header with IV, Partial IV or a countersignature header (labels
    5, 6, 7, 9, 11, 12), a `typ` (16) that is not an unsigned integer or a
    `type/subtype` text (the two forms of RFC 9596), or any integer, label or
    value, outside int64 is `malformed`. Refusing those labels and integers is
    a restriction of these libraries. Python accepted all of these and Rust
    some; Go and TypeScript refused any extra header.
- Go and TypeScript now accept what Python and Rust already did
  (checkpointed-local-log#288): any other protected header label that `crit`
  does not name (RFC 9052 Section 3.1), an unknown member of
  `consistency_proof`, and a CWT claim besides `iss` and `sub`, such as `iat`,
  unless it holds an integer outside int64
  ("all claims that are not understood by implementations MUST be ignored",
  RFC 8392 Section 3). None of these is reported to the caller: the time of a
  checkpoint is its `issued_at`. Python `verify_signature_profile` and Go
  `VerifySignatureProfile` also accept a text header label.
- **Breaking (Go): an empty, non-nil list of trusted signers trusts nothing**
  (checkpointed-local-log#288), as in `checkpoint.StatementOutcome`.
  `witness.Client`, `SCRAPIClient`, `ReceiptVerifier` and
  `DeliveryConfig.TrustedSigners` treated it as no list, and checked an Ed25519
  checkpoint under its own key; they now return `ErrSignerNotTrusted`, and the
  delivery runner keeps the row to retry. A nil list, which is what
  `WithTrustedSigners()` with no argument gives, is unchanged. A caller that
  builds an empty slice to mean "no list" must pass nil.
- **Breaking (TypeScript):** with no trusted keys, `HttpWitnessClient` refuses,
  without sending it, a statement over 65,536 bytes or an ML-DSA statement whose
  signature has the wrong length (checkpointed-local-log#288). It sent both.
  It also no longer sends an ML-DSA statement with an extra header label, CWT
  claim or `consistency_proof` member, which its decoder used to refuse and so
  did not see as ML-DSA: a sound one throws `UntrustedCheckpointError`, and one
  that is otherwise malformed is refused. The verifier entry points and `ReceiptVerifier` check the length before they
  copy the input.
- **Breaking (TypeScript): `@action-state-group/cll` no longer installs the storage drivers.** Installing it builds no native code. A project that imports a store installs its driver: `/jsonl` needs `npm install fs-ext@2` (`fs-ext` still compiles; it needs Python 3, `make` and a C++ compiler), `/sqlite` `npm install better-sqlite3@13` (TypeScript also `npm install -D @types/better-sqlite3@7`), `/mysql` `npm install mysql2@3`, `/postgres` `npm install pg@8` (TypeScript also `npm install -D @types/pg@8`). The root import, the browser entry and `/conformance` need nothing more. The drivers are now loaded from `node_modules` at run time, so a bundled application must ship them there. (#256, #216)
- **Breaking:** the four libraries now accept the same checkpoints
  (checkpointed-local-log#284). The verifiers and outcome functions of Python,
  TypeScript, Rust and Go follow one rule for each of these; some now accept a
  statement they refused, and some refuse one they accepted. Python
  `checkpoint_to_cose` and Rust `checkpoint_to_cose` now refuse a timestamp
  that is not such an `issued_at`, and a statement over the size limit, instead
  of signing a checkpoint that would not verify.
  - A header with a float `alg`, a repeated label or an indefinite length is
    refused with or without a key list.
  - Witness delivery in Python, TypeScript and Rust retries a statement for
    want of a trusted key only when it is otherwise sound; a malformed one is
    refused for good, as Go already did.
  - A claim the verifier does not know is ignored, as draft -04 requires (Go and
    TypeScript refused it). The whole claims map must be deterministic CBOR,
    with text claim names and integer or text keys in nested maps (Python and
    Rust did not require it).
  - `issued_at` must be an RFC 3339 `date-time` with upper-case `T` and `Z`, no
    leap second, an offset of at most 23:59 and a UTC year of 0000-9999. This is
    narrower than RFC 3339 and is these libraries' restriction. Python and Rust
    accepted any text; Go accepted a comma fraction, a one-digit hour and
    offsets such as `+24:00`.
  - `cadence` no longer fails a checkpoint. 0 is returned (Go and TypeScript
    refused it); a value that is not an unsigned integer up to 2^53-1 is
    reported by `Record.CadenceInvalid` (Go), `cadenceInvalid` (TypeScript),
    `cadence_invalid` (Python and Rust) with no cadence value. A verifier that
    counts Receipts should count none for such a checkpoint.
  - A statement over 65,536 bytes is refused. This is an implementation limit,
    not a rule of the draft; Go and TypeScript already applied it, Python read
    up to 10 MiB and Rust had no limit.
  - A `crit` header that is a non-empty array of labels present in the header and
    among 1, 2, 3, 4 and 15 is accepted (Go and TypeScript refused it); any other
    `crit` is refused with or without a key list.
  - The map order of the protected header is not judged, under trusted keys too
    (all four required deterministic order there). The signature covers the
    header bytes as sent, and a shipped producer writes them in another order.
- **With no key list, an `alg` -19 (Ed25519) checkpoint verifies exactly as an
  `alg` -8 one does** (checkpointed-local-log#284). The Go and TypeScript
  verifiers refused it: Go `ParseRecord` and `Record.VerifySignature` now
  accept it, the Go witness client with no trusted signers checks it under the
  key it carries, and TypeScript `verifyCheckpoint`, `checkpointMetadata` and
  `checkpointRejectionField` read it. Python and Rust already did.

## Python 0.11.0, TypeScript 0.5.0, Rust crate 0.7.0 and Go module 0.5.0 — 2026-12-10

Tags `python/v0.11.0`, `ts/v0.5.0`, `crates/checkpointed-local-log-v0.7.0` and
`go/v0.5.0`. For TypeScript and Go, everything in this section is new since 0.4.0. Python
package 0.10.0 already released the Python changes listed in its own section
below, and crates 0.6.1 to 0.6.3 released some of the Rust changes (see
`rust/checkpointed-local-log/CHANGELOG.md`).

### Added

- **A witness that reads the new `Checkpoint-Key` header can check an ML-DSA
  log's first checkpoint** (checkpointed-local-log#275, #277).
  For an ML-DSA statement the Python `HttpWitnessClient` and `register_checkpoint`
  (new `checkpoint_keys` argument), the Go `witness.Client`, the TypeScript
  `HttpWitnessClient` and the Rust `HttpWitnessClient` send its public key in an
  optional `Checkpoint-Key` request header, which any witness may read. Ed25519
  requests are unchanged.
- Rust and TypeScript verify and deliver ML-DSA-65 and ML-DSA-87 checkpoints
  under caller-supplied trusted keys (checkpointed-local-log#277): Rust
  `checkpoint::TrustedKey`, `verify_checkpoint_cose_with_keys`,
  `with_trusted_keys` on `HttpWitnessClient` and `DeliveryRunner`,
  `witness_delivery::CHECKPOINT_KEY_HEADER` and `SubmitError::Untrusted`;
  TypeScript `TrustedKey`, an optional key list on the Node entry's `verifyCheckpoint`,
  `checkpointMetadata`, `checkpointEntryHash`, `HttpWitnessClient`,
  `ReceiptVerifier` and `WitnessDeliveryRunner`, `CHECKPOINT_KEY_HEADER` and
  `UntrustedCheckpointError`. Go adds `witness.KeyHeader` and
  `TrustedSigner.PublicKey`.
- The draft-form checkpoint verifier and Counting Receipts in Python, Rust, Go
  and TypeScript take ML-DSA-65 and ML-DSA-87 keys as well as Ed25519, for the
  log's producer and for Transparency Services, per draft -04 (in-tree, not yet
  posted) (checkpointed-local-log#262). A key is its raw public key, told apart
  by length, and an Ed25519 service's Receipts are counted under COSE `-8` or
  `-19`. The witness clients' Receipt checks are unchanged.
- TypeScript: `verifyWire02Checkpoint` is also in the browser entry, and
  `@noble/post-quantum` 0.7.1 is a new dependency. Rust: `aws-lc-rs` is now a
  direct dependency.
- The draft-form checkpoint verifier accepts and refuses the same encodings and
  sizes in all four libraries (checkpointed-local-log#267): in each separately
  encoded CBOR object, integers, tags and lengths in their shortest form, no
  simple value but false, true and null (floats are allowed), integers from
  -2^63 to 2^64-1, at most 16 levels and at most 10,000 array elements and map
  entries in all.
- Counting continuity Receipts in Python, Rust, Go and TypeScript
  (checkpointed-local-log#257), per "Counting Receipts" of draft -04 (in-tree,
  not yet posted), with a verify-only path for the draft's current checkpoint
  wire form (checkpointed-local-log#260). The `cll-continuity` label is the
  private-use stand-in -65538. That path only verifies; the writers still emit
  -01 checkpoints.
- Python documents that a Producer Envelope `key_id` is exactly its `kid`: an
  ML-DSA-87 `key_id` that is the SHA-384 thumbprint when the envelope `kid` is
  the SHA-256 one, or the reverse, grades `invalid` (checkpointed-local-log#258).
- The Implementation Status of the -04 draft names the Receipt continuity vectors
  and reports that the Python, Rust, Go and TypeScript test suites run their 42
  `counting` and 3 `sets` cases (checkpointed-local-log#253).
- The Python checkpoint verifiers verify ML-DSA-65 (`-49`) and ML-DSA-87 (`-50`)
  checkpoints, and Ed25519 under `-8` or `-19`, under a caller-supplied
  `cll.checkpoint.TrustedKey` bound to the log: `trusted_keys=` on
  `verify_checkpoint_signature_offline` and `verify_checkpoint_cose_offline`,
  `checkpoint_keys=` on `verify_bundle_log_integrity` (covering and previous
  checkpoint and the attached COSE statement), `CheckpointRunner`,
  `HttpWitnessClient`, `ReceiptVerifier` and `WitnessDeliveryRunner`. Behavior
  without keys is unchanged. The CNSA 2.0 profile is not covered yet:
  checkpointed-local-log#273 tracks it.
- Conformance vectors for Receipt continuity assertions
  (`receipt-continuity-vectors/`): what a Transparency Service applying a
  Consistency Registration Policy puts in a Receipt and which Receipts a
  verifier counts, as proposed for draft -04 (checkpointed-local-log#142). The
  receipt counting above reads these fields. Contributed by @yashksaini-coder
  in checkpointed-local-log#236.
- The Python SQLite, MySQL and PostgreSQL log stores have `log_id` and
  `database_identity()`, and each module has `database_identity(connection)`,
  so a caller can check that its own connection is on the store's database
  without taking the write lock (checkpointed-local-log#235).
- **CLL -04 draft: Receipt registration time and continuity.** A Transparency
  Service applying a Consistency Registration Policy MUST put `iat` in the
  protected header of the Receipt for a checkpoint, and a `cll-continuity`
  assertion naming the checkpoint when the checkpoint extends the service's
  state for the log, or when the service holds none and `prev_size` is 0. A
  checkpoint signed again, with the same protected header and payload as one
  already registered, gets no assertion. A verifier relying on continuity
  counts at most one matching, fresh Receipt per service. The receipt counting
  above reads both. Text by Yash Saini, GitHub
  yashksaini-coder (checkpointed-local-log#194, #211).
- **ML-DSA checkpoint signing** in Go (COSE `-49` ML-DSA-65 and `-50`
  ML-DSA-87): `checkpoint.NewMLDSASigner` writes them,
  `checkpoint.ParseRecord` reads them and `Record.VerifySignatureWith` checks
  one against a trusted key. The default is still Ed25519 under -8: ML-DSA is
  used only when the host chooses that signer. What to configure
  (checkpointed-local-log#190, checkpointed-local-log#193, "Sign with ML-DSA"
  in `go/README.md`):
  - build each trusted key, bound to its log ID, with
    `checkpoint.NewTrustedSigner` (or `MLDSASigner.TrustedSigner`);
  - after a key or algorithm change on an existing log, list the earlier keys
    in `RunnerConfig.PriorSigners`;
  - for witness delivery, give the same signers to
    `DeliveryConfig.TrustedSigners` and to `WithTrustedSigners` on the
    submitting client. With `witness.Client`, also give them to
    `ReceiptVerifier.WithTrustedSigners`. `witness.SCRAPIClient` receipts are
    not checked by `ReceiptVerifier`; pair that client with a `Verifier` for
    its receipt form. Once any signer is configured, a checkpoint whose key is
    not listed for its log is rejected, even an Ed25519 checkpoint that carries
    its own key.
  - Move a log you witness to ML-DSA only if its witness accepts ML-DSA
    checkpoints.
- **CLL -03 draft: SCRAPI registration.** `POST /entries` of
  draft-ietf-scitt-scrapi is named as the interoperable transport for
  registering a checkpoint: a producer SHOULD support it and MAY support
  others, and a Transparency Service applying a Consistency Registration
  Policy SHOULD accept it (checkpointed-local-log#165).
- **CLL -03 draft: checkpoint signature algorithms.** A verifier MUST verify
  Ed25519, ML-DSA-65 and ML-DSA-87, a signer SHOULD use ML-DSA-65, and a CNSA
  2.0 profile uses ML-DSA-87 with a SHA-384 key thumbprint. A signer that
  uses Ed25519 SHOULD use -19; a verifier still accepts -8
  (checkpointed-local-log#189). The implementations here do not all do this
  yet: only Go signs ML-DSA checkpoints, and every default writer signs with
  Ed25519 under -8.
- **Transaction capability** in the backend contract, with `transaction/*`
  conformance cases: one database transaction that holds the log's write lock,
  for `append`, `commit_cll` and the application's own writes. The SQLite and
  MySQL backends implement it in every language: Python `store.transaction()`
  (checkpointed-local-log#196), Rust `log::Transactional::transaction`
  (checkpointed-local-log#206), TypeScript `store.transaction(callback)`
  (checkpointed-local-log#207) and Go `store.Begin` (`cll.TransactionalStore`,
  checkpointed-local-log#203). The Go conformance runner runs the
  `transaction/*` cases for such a store and requires
  `conformance.Config.SecondHandle`.
- **Open without full validation** for SQLite and MySQL: Python
  `open(..., validate=False)` (checkpointed-local-log#196), Rust
  `open_unvalidated` (checkpointed-local-log#206), TypeScript
  `open(..., { validate: false })` (checkpointed-local-log#207) and Go
  `OpenUnvalidated` (checkpointed-local-log#203). Python also has
  `cll.log.sqlite.open_read_only`.
- **PostgreSQL backend** in Go (`store/postgres`), Python (`cll.log.postgres`,
  extra `postgres`), Rust (feature `postgres`, which connects without TLS) and
  TypeScript (`@action-state-group/cll/postgres`), with the transaction
  capability, on the shared relational schema. It joins the storage interlock
  (#197).
- **MMR profile -01 leaf value and inclusion proof**, in every implementation,
  added beside the existing API (nothing existing changes): `leaf_value`,
  `included_peak` (the profile's `included_root`) and the strict
  `[index, inclusion-path, ? ts-leaf-data]` inclusion-proof encoder and
  decoder of draft-ietf-scitt-receipts-mmr-profile-01 (Python
  `cll.checkpoint.profile01`, Rust `cll::profile01`, Go `mmr.LeafValue` and
  friends plus `Tree.AppendLeafValue`, TypeScript `leafValue` and friends
  plus `MmrTree.appendLeafValue`) (checkpointed-local-log#184).
- **`mmr-profile-01-vectors/`**: leaf, node, accumulator, inclusion and
  consistency vectors generated from the -01 python blocks as posted,
  checked against the draft's Appendix A, the working group's known answers
  and the RFC 6962 vectors of data-fidelity-register/spec v0.2.1. All four
  implementations reproduce them byte for byte (checkpointed-local-log#184).
- **Checkpoint signature profile of CLL -03** in Go:
  `checkpoint.VerifySignatureProfile` and `checkpoint.KeyID` check a
  checkpoint COSE_Sign1 against a trusted key under the default profile
  (Ed25519 under -19 or -8, ML-DSA-65 -49, ML-DSA-87 -50) or the CNSA 2.0
  profile (ML-DSA-87 only, SHA-384 AKP key thumbprint). The default checkpoint
  writers still sign with Ed25519 under -8; Go can choose ML-DSA (above)
  (checkpointed-local-log#189).
- **`cll-03-signature-vectors/`**: ML-DSA-65, ML-DSA-87, Ed25519 and CNSA 2.0
  checkpoint signature vectors with a negative case for each rejection rule,
  generated with Go 1.27 `crypto/mldsa` and checked against the key
  identifiers of RFC 9964 Appendix A (checkpointed-local-log#189).
- CLL -03 adopts the -01 leaf value. The default append path still writes
  the -02 leaf value (`SHA-256(0x00 || entry)`) in every implementation
  (checkpointed-local-log#184).

### Fixed

- TypeScript and Go make and verify equal-size checkpoints (`log_size` equal to
  `prev_size`), as CLL -02 allows. `ts/v0.4.0` and `go/v0.4.0` refuse them
  (checkpointed-local-log#174).
- The TypeScript witness delivery runner holds a checkpoint while the same
  witness's row for its previous checkpoint has no receipt, as the Go, Rust and
  Python runners do, and reads due rows per witness, so held rows do not use up
  another witness's page (checkpointed-local-log#278). It used to send the later
  checkpoint anyway, which could leave a row permanent after a temporary failure.
- The Python package requires `agent-action-capsule>=0.20.0`, up from 0.16.0:
  0.20.0 is the first release whose `verify_producer_envelope` takes `keys=`,
  so with an older release, opening a ledger with `candidate_keys` raised
  `TypeError`. The fallbacks for older releases are removed (checkpointed-local-log#221).
- The Python README says a `by_*` lookup also falls back to a scan when a hit in
  the lookup index does not lead to the record it names, not only when the index
  is missing or corrupt (checkpointed-local-log#230).
- The -02 reference verifier (`cll-02-vectors/cll02.py`) refuses a consistency
  path that is not an array, and a proof node that is not a byte string, with
  `CheckpointError` `proof-not-profile-encoding`; some of these raised
  `TypeError` before (checkpointed-local-log#239). No published package or vector changes.
- The Rust witness, anchor and SCRAPI clients decode a response labeled
  `Content-Encoding: x-gzip` as `gzip` (RFC 9110 section 8.4.1.3), which
  crate 0.6.3 did not (checkpointed-local-log#227).

### Changed

- In Rust and TypeScript witness delivery, an ML-DSA checkpoint with no trusted
  key was marked permanent; it is now retried, as in Python and Go
  (checkpointed-local-log#277). A row already marked permanent stays so until
  reset.
- With no trusted keys, the TypeScript `HttpWitnessClient` now refuses an ML-DSA
  checkpoint before sending it, as the other libraries do (it posted it before),
  and `ReceiptVerifier.verify` throws `UntrustedCheckpointError` for one (it
  returned `false`) (checkpointed-local-log#277).
- The Python package requires `scitt-cose>=0.6.0` and `cryptography>=48`, which
  verify ML-DSA, and so excludes Python 3.9.0 and 3.9.1, which `cryptography` 48
  does not support (checkpointed-local-log#221).
- **MySQL backends** in every language refuse, as `corrupt`, a log in which
  one of the four CLL tables is not on InnoDB (a view included), when the log is
  opened or initialized (checkpointed-local-log#212). Go and Python also
  report a missing `cll_*` table as `corrupt` when they open an existing
  database; they raised the driver's error before.
- **SQLite backends** in every language set `synchronous=FULL`
  (checkpointed-local-log#196, #203, #206, #207).
- **`append` on the SQLite and MySQL backends** in every language reports a
  stored last sequence outside the portable range as `corrupt`
  (checkpointed-local-log#196, #203, #206, #207).
- **MySQL connections** set `completion_type=NO_CHAIN`: Python and Go on every
  connection (Go also sets `autocommit=1`), TypeScript on the connection a
  transaction borrows (checkpointed-local-log#196, #203, #207).
- **SQLite handles no longer queue behind each other** in one process:
  TypeScript operations wait only for an open transaction, not for another
  handle's operations (checkpointed-local-log#207), and Go open, close and
  reads no longer wait for a writer on another store
  (checkpointed-local-log#203). Closing a handle still waits for its own
  operations.
- **Go `CommitWitness`** now reports a witness row that disagrees with its
  columns as `corrupt`, and Go reads a sequence stored as BLOB or TEXT as
  `corrupt` (checkpointed-local-log#203).
- **The Rust HTTP clients move from ureq 2 to ureq 3** (rustls on
  aws-lc-rs), so the crate no longer builds or links `ring`; `Cargo.lock` may
  still list it as an unused optional dependency. No public API changes; the
  behavior differences are in `rust/checkpointed-local-log/CHANGELOG.md`
  (checkpointed-local-log#191, checkpointed-local-log#192).

## Python package 0.10.0 (`python/v0.10.0`) — 2026-12-08

### Added

- **ML-DSA producer envelopes in the Python ledger** (checkpointed-local-log#221):
  `LedgerStore(..., candidate_keys=[...])` takes the ML-DSA public keys that
  admission and re-grades (`reindex`, `recover`, index-answered `by_*`
  lookups) resolve an envelope's `kid` against, and `key_id` is that `kid` for
  `-49` and `-50`. Verifying them needs `cryptography>=48` and an
  agent-action-capsule release after 0.19.0 that has
  `verify_producer_envelope(keys=)`: none is published yet, so with this
  release leave `candidate_keys` empty: a store given any key raises
  `TypeError` on every envelope it verifies, Ed25519 included. Without
  `candidate_keys`, Ed25519 is unaffected.
  Checkpoint signatures in Python are still Ed25519 only.
- **Transaction capability** on the SQLite and MySQL backends:
  `store.transaction()` holds the log's write lock in one database transaction
  for `append`, `commit_cll` and the application's own writes, with
  `transaction/*` backend conformance cases (checkpointed-local-log#196).
- **Open without full validation** for SQLite and MySQL:
  `open(..., validate=False)`, and `cll.log.sqlite.open_read_only`
  (checkpointed-local-log#196).
- **PostgreSQL backend** (`cll.log.postgres`, extra `postgres`), with the
  transaction capability, on the shared relational schema
  (checkpointed-local-log#219).
- `cll.__version__`: the installed distribution's version
  (checkpointed-local-log#157).
- **MMR profile -01 leaf value and inclusion proof**
  (`cll.checkpoint.profile01`), added beside the existing API. The default
  append path still writes the -02 leaf value (checkpointed-local-log#184).

### Changed

- The Python ledger no longer grades a stored record `signed` on a re-grade
  when its carried `capsule_id` is not the one recomputed from its content.
  A signed record whose content no longer matches its id is now graded
  `invalid`. This applies to Ed25519 records too (checkpointed-local-log#221,
  #232).
- The Python ledger's re-grade from storage (`reindex()`, `recover()`, `by_*`
  lookups answered by the index) has two new `authenticity` values. `unchecked`: a well-formed envelope
  this reader cannot check (no key supplied, or no ML-DSA backend). `invalid`:
  a signature that fails, or content not matching a signed record's
  `capsule_id`. Both read `unsigned` before; `unsigned` now means no signature.
  Compare with `"signed"` to trust a record. A store indexed by an earlier
  release keeps its recorded grades until `reindex()`
  (checkpointed-local-log#232).
- The MySQL backend refuses, as `corrupt`, a log in which one of the four CLL
  tables is not on InnoDB (a view included), when the log is opened or
  initialized (checkpointed-local-log#212). Opening an existing database with a
  missing `cll_*` table is reported as `corrupt` too; it raised the driver's
  error before.
- The SQLite backend sets `synchronous=FULL` (checkpointed-local-log#196).
- `append` on the SQLite and MySQL backends reports a stored last sequence
  outside the portable range as `corrupt` (checkpointed-local-log#196).
- MySQL connections set `completion_type=NO_CHAIN`
  (checkpointed-local-log#196).

### Fixed

- Security fix, see the repository's security advisories.
- `LedgerStore.by_time`, `by_digest`, `by_correlation` and `by_seq_range` no
  longer return the wrong record from a stale lookup index: each record read is
  checked against the indexed digest, and a hit that cannot be read or does not
  match makes the whole query fall back to a full scan
  (checkpointed-local-log#230).
  `LookupIndex`'s four query methods take `with_digest=True` to also return
  each hit's `record_digest` (the default result is unchanged).
- Equal-size checkpoints (`log_size` equal to `prev_size`) can be made and
  verified, as CLL -02 allows. Such a checkpoint carries no consistency proof,
  and a chained checkpoint is bound to its predecessor's root
  (checkpointed-local-log#174).

## Go module 0.4.0 (`go/v0.4.0`) — 2026-11-16

### Added

- **Breaking for implementers:**
  `WitnessStateStore.PendingWitnessesFor(witnessId, now, limit)` in the backend
  contract, with backend conformance vectors. Backends implementing the store
  must add it (checkpointed-local-log#129).

### Changed

- **Checkpoint CWT `sub` is the log id**, constant per log, as CLL -02
  requires (it was `<log_id>#<mmr_size>`, which gave each checkpoint a new log
  identity). The reader still accepts the pre-02 form, so stored checkpoints
  keep verifying; the writer no longer emits it. A verifier that insists on
  `<log_id>#<mmr_size>` rejects the new checkpoints. capsule-anchor's witness
  check accepts both forms from capsule-anchor#94 (merged 2026-11-16, not yet
  released): run capsule-anchor with #94 before adopting these writers
  (checkpointed-local-log#137).
- The witness delivery runner releases a checkpoint to a witness only once that
  witness's row for the checkpoint's `prev_size` has a receipt, or when that
  witness has no row for it, and `RunOnce` reads at most `limit` due rows per
  witness. A row without a receipt, permanent or not, holds the checkpoints
  that follow it on that witness. A permanent row stops delivery to that
  witness and nothing clears it automatically: an operator writes the row back
  as not permanent with `commitWitness`, which helps only when the refusal was
  transient ("Held and permanent witness rows" in `docs/backend-contract.md`;
  checkpointed-local-log#91,
  checkpointed-local-log#129, checkpointed-local-log#130,
  checkpointed-local-log#131).
- `witness.ReceiptVerifier` and `witness.NewSCRAPIClient` decode a receipt, its
  protected header and each inclusion proof under agent-action-capsule's
  receipt encoding rule (checkpointed-local-log#126).
- `LoadCLL` on the JSONL store serves a published state snapshot instead of
  holding the read lock for a full clone (checkpointed-local-log#128).

## checkpointed-local-log (Rust crate) 0.6.0 — 2026-11-16

### Changed

- **Checkpoint CWT `sub` is the log id**, constant per log, as CLL -02
  requires (it was `<log_id>#<mmr_size>`). `verify_checkpoint_cose_offline`
  still accepts the pre-02 form; `checkpoint_to_cose` no longer emits it. A
  verifier that insists on `<log_id>#<mmr_size>` rejects the new checkpoints;
  run capsule-anchor with capsule-anchor#94 (accepts both forms, merged
  2026-11-16, not yet released) before adopting this writer
  (checkpointed-local-log#137).

The 0.5.0 release (2026-11-06) is in the crate's own CHANGELOG
(`rust/checkpointed-local-log/CHANGELOG.md`). It added the required trait
method `WitnessStateStore::pending_witnesses_for`, which breaks backends that
implement the trait, and chain-ordered witness delivery.

## @action-state-group/cll (TypeScript) 0.4.0 — 2026-11-16

### Added

- `checkpointRejectionField(cose)` (Node and browser entries, async): returns
  `"issued_at"` when a checkpoint's `issued_at` is not RFC 3339 text and the
  Ed25519 signature over the statement verifies under its own `kid`, so a page
  can say that field failed its format instead of "does not verify". A
  tampered signature gives `undefined`, so the page shows the signature failure
  whatever the format. It changes nothing about what `verifyCheckpoint`
  accepts. "Verifies under its own `kid`" shows only that the statement was not
  altered after signing, not whose key signed it: a page must not present it
  as "signature valid" (capsule-viewer#311, checkpointed-local-log#138,
  checkpointed-local-log#139).
- **Breaking for implementers:**
  `pendingWitnessesFor(witnessId, now, limit)` on the witness state store, with
  backend conformance vectors. Backends implementing the store must add it
  (checkpointed-local-log#129).

### Changed

- The TypeScript runner does not yet deliver in chain order; its runner
  vectors skip the two no-predecessor-row cases (checkpointed-local-log#131).
- **Checkpoint CWT `sub` is the log id**, constant per log, as CLL -02
  requires (it was `<log_id>#<mmr_size>`). The verifier still accepts the
  pre-02 form; the writer no longer emits it. A verifier that insists on
  `<log_id>#<mmr_size>` rejects the new checkpoints. capsule-anchor's witness
  check accepts both forms from capsule-anchor#94 (merged 2026-11-16, not yet
  released): run capsule-anchor with #94 before adopting these writers
  (checkpointed-local-log#137).
- `ReceiptVerifier` applies the receipt profile that scitt-cose and
  agent-action-capsule `VerifyReceipts` share, and decodes a receipt, its
  protected header and each inclusion proof under agent-action-capsule's
  receipt encoding rule (checkpointed-local-log#120,
  checkpointed-local-log#126).

### Fixed

- The checkpoint verifier no longer rejects a checkpoint whose `issued_at` is
  valid RFC 3339 but not the canonical spelling (for example
  `2026-10-02T02:40:00.000Z`). The draft requires only "per RFC3339" and the
  Go, Rust and Python readers already accept it, so logs written with the
  longer spelling now verify in the History page. Writers are unchanged
  (checkpointed-local-log#136).

## Python package 0.9.0 (`python/v0.9.0`) — 2026-11-16

### Added

- **Breaking for implementers:**
  `pending_witnesses_for(witness_id, now, limit)` on the witness state store,
  with backend conformance vectors. Backends implementing the store must add it
  (checkpointed-local-log#129).

### Changed

- **Checkpoint CWT `sub` is the log id**, constant per log, as CLL -02
  requires (it was `<log_id>#<mmr_size>`). The reader still accepts the pre-02
  form; the writer no longer emits it. A verifier that insists on
  `<log_id>#<mmr_size>` rejects the new checkpoints; run capsule-anchor with
  capsule-anchor#94 (accepts both forms, merged 2026-11-16, not yet released)
  before adopting this writer (checkpointed-local-log#137).
- The witness delivery runner releases a checkpoint to a witness only once that
  witness's row for the checkpoint's `prev_size` has a receipt, or when that
  witness has no row for it, and reads at most `limit` due rows per witness.
  A permanent row stops delivery to that witness and nothing clears it
  automatically: an operator writes the row back as not permanent with
  `commit_witness`, which helps only when the refusal was transient ("Held
  and permanent witness rows" in `docs/backend-contract.md`;
  checkpointed-local-log#91, checkpointed-local-log#129,
  checkpointed-local-log#130, checkpointed-local-log#131).
- `ReceiptVerifier` checks agent-action-capsule's receipt encoding rule on the
  receipt bytes (checkpointed-local-log#120, checkpointed-local-log#126).
- Requires `agent-action-capsule>=0.16.0` (checkpointed-local-log#133).

## Go module 0.3.0 (`go/v0.3.0`) — 2026-10-31

### Added

- `witness.NewSCRAPIClient`, a `Submitter` that registers a signed checkpoint
  with a SCITT Transparency Service through SCRAPI's `POST /entries`, so its
  Receipt's leaf is SHA-256 of the checkpoint statement, the anchor digest
  agent-action-capsule interop profile v1 §6.2.2 checks. It checks the
  Receipt's shape with the same receipt profile as `ReceiptVerifier` and
  leaves its signature to the relying party's `Verifier`. A registration
  still pending after its poll budget returns `ErrSCRAPIPending`, which
  `IsRetryable` reports as retryable (checkpointed-local-log#117,
  checkpointed-local-log#118, checkpointed-local-log#121,
  checkpointed-local-log#123).

### Changed

- `witness.ReceiptVerifier` applies the receipt profile that scitt-cose and
  agent-action-capsule `VerifyReceipts` share, and decides every case in the
  shared `receipt-vectors.json` as scitt-cose does, and as
  agent-action-capsule does from agent-action-capsule#521 (`go/v0.19.0`; its
  `go/v0.18.0` still accepts an undefined payload): it refuses an attached or undefined
  payload, a `crit` label it does not understand, non-shortest CBOR in the
  receipt or its protected header (inclusion proofs are still decoded
  leniently) and a malformed later proof, and accepts several inclusion
  proofs. Encodings
  outside those vectors are not pinned yet (agent-action-capsule#520,
  checkpointed-local-log#119, checkpointed-local-log#120).

## checkpointed-local-log (Rust crate) 0.4.0 — 2026-10-30

### Security

- **`verify_checkpoint_cose_offline` and
  `CheckpointRecord::verify_signature_offline` refuse Ed25519 signatures by
  small-order keys.** Affected: 0.2.0 through 0.3.1. See the Python 0.8.0
  Security entry below for the full description
  (checkpointed-local-log#108, checkpointed-local-log#112).

### Added

- `append_cll`, a commit whose cost does not grow with history
  (checkpointed-local-log#96), an entry count on the entry log
  (checkpointed-local-log#98), and the checkpoint and witness delivery runners
  (checkpointed-local-log#103).

## Go module 0.2.0 (`go/v0.2.0`) — 2026-10-30

### Security

- **`checkpoint` (`Record.VerifySignature`) and `witness.ReceiptVerifier`
  refuse Ed25519 signatures by small-order keys.** Affected: `go/v0.1.0`. See
  the Python 0.8.0 Security entry below for the full description
  (checkpointed-local-log#108, checkpointed-local-log#110).

### Added and fixed

- The importable `go/cll/conformance` package with the shared backend
  vectors (checkpointed-local-log#78), backends brought to the shared contract
  (checkpointed-local-log#77), an
  unchanged witness commit now succeeds because matched rows are counted
  (checkpointed-local-log#80), an entry count on the entry log
  (checkpointed-local-log#98), and the checkpoint and witness delivery runners'
  shared vectors (checkpointed-local-log#103).

## 0.8.0 — 2026-10-30

### Security

- **Go, Python and Rust checkpoint verifiers, and every receipt verifier,
  refuse Ed25519 signatures by small-order keys.** With a small-order public
  key, anyone can make a valid-looking signature without the private key.
  The Go, Python and Rust verifiers accepted such signatures, so a forged
  checkpoint naming a small-order key verified. A receipt verifier pinned to
  a small-order key would also have accepted a forged receipt. Every
  verifier now applies the same checks as the TypeScript one: it refuses
  non-canonical points, small-order keys and R, and S >= L, and checks the
  cofactorless equation. The new shared vectors
  `checkpoint-conformance-vectors/ed25519-vectors.json` pin the result in
  all four languages (checkpointed-local-log#108). Affected released
  versions:
  - **Go** `go/v0.1.0`: `checkpoint` (`Record.VerifySignature`) and
    `witness.ReceiptVerifier`.
  - **Python** (`checkpointed-local-log` on PyPI) 0.1.0 through 0.7.0:
    `verify_checkpoint_cose_offline`, `verify_checkpoint_signature_offline`,
    `verify_receipt_offline` and `verify_witness_stamp_tristate`, and so
    everything that calls them, including `verify_witness_stamp_offline`,
    `CheckpointRecord.grade(ts_pubkey_pem=...)` and
    `cll.checkpoint.bundle.verify_bundle_log_integrity`. This applies
    wherever `cryptography`'s OpenSSL accepts such signatures, which
    includes the cryptography 50.0.2 wheel for macOS. The new
    `cll.checkpoint.witness.ReceiptVerifier` (added in 0.8.0) refuses them
    too.
  - **Rust** (`checkpointed-local-log` crate) 0.2.0 through 0.3.1:
    `verify_checkpoint_cose_offline` and
    `CheckpointRecord::verify_signature_offline`. The `evidencebook` crate's
    `Checkpoint::verify_signature_offline` calls the latter, so it inherits
    the issue. The fixed crate is 0.4.0, which no evidencebook release
    accepts: 0.0.1 requires `checkpointed-local-log` 0.2, and 0.0.3 through
    0.0.7 require ^0.3.1, which excludes 0.4.0 (`cargo update` does not move
    them). Only a new evidencebook release that requires ^0.4 fixes it.
  - **TypeScript** (`@action-state-group/cll`) 0.1.0 through 0.2.2:
    `ReceiptVerifier.verify`, on builds whose OpenSSL accepts such
    signatures (Node 22 and 24 on Linux). Fixed in 0.3.0.

### Added

- **Checkpoint and witness delivery runners**
  (`cll.checkpoint.runner`, `cll.checkpoint.witness`) with the shared runner
  vectors (checkpointed-local-log#103).
- **An entry count on the entry log:** the memory, JSONL, SQLite and MySQL
  backends report it without a scan (checkpointed-local-log#98).
- **`cll.cbor.loads`** decodes one CBOR data item like `cbor2.loads`, but
  raises `cll.cbor.DuplicateMapKeyError` (a `ValueError`) when any map in it,
  at any depth, has two keys that are equal as Python values: `1` and `true`,
  `0` and `false`, `1` and `1.0`, an integer and an equal bignum, or a
  repeated key. `cbor2.loads` keeps only the later of such entries. It also
  refuses a map key that holds a string-reference or value-sharing tag (25,
  28, 29, 256), whose value depends on the rest of the item
  (checkpointed-local-log#104).

### Fixed

- **`verify_witness_stamp_tristate` reads scitt-cose's `failed_at`** to tell
  a malformed receipt from one signed by an unknown key, instead of a side
  effect of the failure shape. Verdicts are unchanged. The `scitt-cose`
  dependency floor rises from 0.4.3 to 0.5.0 (checkpointed-local-log#90).
- **`verify_checkpoint_cose_offline` no longer reads a map whose keys
  collapsed.** It decodes the protected header, the whole COSE_Sign1 (so the
  unprotected header too), the claims payload and both commitments with
  `cll.cbor.loads`. It also refuses a protected or unprotected header label,
  or a CWT claim key, that is not an integer or a text string (RFC 9052 §3,
  RFC 8392 §3), so a `true` label is no longer found by a lookup of label 1.
  Before, `{1: "a", true: "b"}` read as `{1: "b"}`, and a lone `true` label
  read as `alg`.
- **Departure from draft-mih-scitt-checkpointed-local-log-01, Section 3:**
  claims the verifier does not understand are still refused when two of their
  keys collide in Python (claims `1` and `true`), when a key holds a
  string-reference or value-sharing tag (25, 28, 29, 256), or when a map
  inside one has such keys. The draft says verifiers MUST ignore such claims;
  Python cannot hold both keys in one dict, so this verifier refuses rather
  than read the claim back changed. Go also refuses that statement, and more
  broadly: it refuses any claim it does not define, which departs from the
  same sentence (checkpointed-local-log#99).

## @action-state-group/cll (TypeScript) 0.3.0 — 2026-10-28

### Security

- **TypeScript (`@action-state-group/cll`): `verifyCheckpoint` and
  `checkpointMetadata` no longer use the platform's Ed25519.** In released
  versions, the Node entry checked signatures with Node's OpenSSL. On some
  builds, including Node 22 and 24 on Linux, that accepts a signature by a
  small-order public key, which anyone can make without a private key. So a
  forged checkpoint naming such a key verified. Both entries now use one
  strict RFC 8032 verifier on `@noble/curves`. It refuses non-canonical
  points, small-order keys and R, and S >= L, and checks the cofactorless
  equation (checkpointed-local-log#106).
- **TypeScript: `ReceiptVerifier.verify` uses the same strict verifier.**
  Fixed in 0.3.0 (affected: 0.1.0 through 0.2.2, on builds whose OpenSSL
  accepts small-order-key signatures). It refuses signatures by small-order
  keys, so a receipt forged for a pinned small-order key no longer verifies
  (checkpointed-local-log#109).

### Added

- **TypeScript: checkpoint verification in the browser entry.** Under the
  `browser` export condition, `@action-state-group/cll` exports
  `verifyCheckpoint`, `checkpointMetadata` and `CHECKPOINT_CONTENT_TYPE` with
  the Node entry's signatures and results, with no Node imports. It hashes
  with WebCrypto, or a built-in SHA-256 where `crypto.subtle` is missing. New
  runtime dependencies: `@noble/curves` and `@noble/hashes`
  (checkpointed-local-log#106).
- **TypeScript: `EntryCounter` and `entryCount()`.** The built-in memory,
  JSONL, SQLite and MySQL backends report the number of entries without a
  scan. The interface is separate from `EntrySource`, `EntryStore` and
  `Backend`, so existing implementers still compile
  (checkpointed-local-log#98).
- **TypeScript: the `@action-state-group/cll/conformance` export** runs the
  shared backend conformance vectors against a user-supplied backend, and
  `CllError` gains the `unsupported` code (checkpointed-local-log#77,
  checkpointed-local-log#78).

### Changed

- **TypeScript backends reject inputs they used to accept.** `commitCll`
  refuses a state whose size is not a complete MMR with `indexedSeq` leaves,
  duplicate witness keys, invalid witness rows, empty or oversized
  checkpoints and short peaks; `commitWitness` validates its `next` row;
  `getWitness("", 0n)` is `invalid` rather than `undefined`; and a JSONL
  replay reports a bad complete line as `corrupt`. In the memory and JSONL
  backends, `pendingWitnesses` orders witnesses with equal checkpoint sizes
  by witness ID, as the SQL backends do. A caller that relied on
  the old acceptance now gets an error (checkpointed-local-log#77).

## 0.7.0 — 2026-10-22

### Added

- **`LedgerStore.recover()`** reconciles a managed store's active segment with
  its indexes after a crash: it truncates a torn last line, indexes complete
  lines the index lacks, skips a line whose `capsule_id` is already indexed,
  and catches the lookup index (`index.sqlite`) up to the records index. A
  complete line that is not a JSON object, or an indexed line the segment does
  not hold in full, raises the new `LedgerCorrupt` before anything is
  truncated. It reads only the segment's unindexed tail and returns a
  `RecoveryReport`.
  It never runs on open. The caller must keep other writers out while it
  runs; capsule-emit will do this under its writer lock (capsule-emit#358).

### Changed

- **Breaking:** an unmanaged `LedgerStore` (`rotate_at_checkpoint=False`) over
  a directory that has `manifest.json` now raises `SegmentRotationError` on
  `append`, `reindex()` and `rebuild_lookup_index()`, and never touches a
  segment; it still reads the store. Before, its record-count rotation could
  create a segment the manifest did not list.
- **`LedgerStore.append` checks for a duplicate `capsule_id` before writing.**
  It raises the new `DuplicateRecord`, carrying the stored record, and writes
  nothing. `DuplicateRecord` subclasses `sqlite3.IntegrityError`, so existing
  `except sqlite3.IntegrityError` handlers still catch it. Before, the line
  reached the segment and only the index insert failed, leaving a line the
  index never named. `append` also checks, before writing, that every value
  its index row binds is one SQLite can hold, that a `capsule_id` it carries is
  a non-empty string, and, for a signed entry, that the `capsule_id` equals the
  id recomputed from the entry (`ValueError` otherwise, before anything is
  written). If writing the line, or its index insert or commit, fails, that
  instance refuses further appends (`LedgerCorrupt`) until `recover()`
  (managed stores) or `reindex()` (unmanaged) reconciles the segment, so no
  later line lands after a line the index never recorded. A `recover()` that
  raises leaves the instance refusing appends too.
- `manifest.json` and segment manifests are written atomically (temp file,
  fsync, rename, directory fsync), so a crash or a concurrent reader never sees
  a truncated manifest.
- `reindex()` and `rebuild_lookup_index()` index the first line per
  `capsule_id`, as `append` now allows, so a line a duplicate append left before
  this release no longer makes `reindex()` fail or shifts the lookup index's
  seqs. `reindex()` replaces the index in one transaction, so a failure leaves
  the old index in place.
- Requires `scitt-cose>=0.4.3` (was `>=0.2.0`). Its receipt verifier, which
  the witness-stamp check uses, now rejects a receipt whose payload is
  attached, and one whose ES256 or ES384 signature is under a key on another
  curve (action-state-group/scitt-cose#87).

## 0.6.0 — 2026-10-15

### Added — `cll.log`, the CLL storage backends shared with Go and TypeScript

- **`cll.log`** implements `docs/backend-contract.md`: the `EntrySource`,
  `EntryStore`, `CheckpointStateStore`, `WitnessStateStore`, `CheckpointStore`
  and `Backend` protocols, their values, the `CllError` subclasses and the
  limits. Importing `cll` or `cll.log` loads no database driver.
- **Backends.** `cll.log.memory`, `cll.log.jsonl` (the JSONL v4 journal),
  `cll.log.sqlite` (stdlib `sqlite3`) and `cll.log.mysql` (PyMySQL). The
  JSONL, SQLite and MySQL formats interoperate with Go and TypeScript: a log
  written in one language opens, continues and verifies in the others.
- **New `mysql` extra** (`pip install 'checkpointed-local-log[mysql]'`) for
  the MySQL backend.
- **`cll.log.conformance`** runs the shared backend conformance vectors
  against any backend. The vectors ship as package data
  (`cll/log/vectors.json`).
- **`cll.log.ledger`** puts `LedgerStore` behind `EntryStore` (without
  bare-identity append) and any `LogSource` behind `EntrySource`. Existing
  `cll.ledger` and `cll.checkpoint` APIs are unchanged.
- Python times are timezone-aware UTC `datetime` values, so Python holds only
  years 0001..9999 of the portable time range; see the contract's intentional
  differences.

## 0.5.1 — 2026-10-14

No library changes. Adds tests that run the CLL-02 conformance vectors, and is
the first Python release through the release-PR workflow (see RELEASING.md).

## 0.5.0 — 2026-10-05

### Changed — BREAKING: no default witness, no built-in witness key

The library no longer sends to, or trusts, a particular witness its caller did not name.

- **No built-in key.** `verify_witness_stamp_tristate` (and `verify_witness_stamp_offline`,
  `CheckpointRecord.grade()`, `verify_bundle_log_integrity`) verify a stamp only under a key the
  caller supplies (`ts_pubkey_pem` / `trust_anchor`). Before, a stamp at
  `https://witness.agentactioncapsule.org` was verified under a key built into the library; it now
  reads `UNVERIFIED` like any other stamp with no key.
- **No host alias.** `cll.checkpoint.register_checkpoint` sends to exactly the URL it is given.
  Before, `https://witness.agentactioncapsule.org` was sent to
  `https://anchor.agentactioncapsule.org` (`_PENDING_CNAME_TARGETS`, removed); the witness host
  serves `/checkpoints` itself.
- **No default URL.** `register_checkpoint` (in `cll.checkpoint` and `cll.ledger.checkpoint`)
  requires `ts_url`. `cll.ledger.checkpoint.CheckpointConfig.ts_urls` defaults to `[]` (it named
  `https://anchor.agentactioncapsule.org`), so nothing is registered until one is configured.
- `DEFAULT_TS_URL`, `DEFAULT_TS_PUBLIC_KEY_PEM` and `DEFAULT_TS_PUBLIC_KEY_ID` (and
  `cll.ledger.checkpoint.DEFAULT_TS_URL`) are deprecated and used by nothing; they stay importable
  for code written against 0.4 and will be removed in a later release.

## 0.4.1 — 2026-10-02

### Changed — requires agent-action-capsule 0.6.0

The `agent-action-capsule` floor is now `>=0.6.0`, the release the format-4 tests are written
against (the reference verifier refuses format-2 capsules from 0.4 on). `uv.lock` is refreshed for
it (it still pinned 0.2.0, below the previous floor).

### Fixed — `LedgerStore.scan` compares time bounds as instants, not strings

`ScanQuery.since`/`until` were compared as SQL strings (`timestamp >= ?`/`<= ?`). Record times come
in more than one spelling (whole seconds `…:59Z`, microseconds `…:59.999999Z`, other offsets), and
string order is wrong across them: `…23:59:59Z` sorts after `…23:59:59.999999Z`, so a record stamped
in a period's last second fell outside an inclusive upper bound. Bounds and record times are now
compared as parsed instants (any fraction length, `Z` or an offset). A date alone means midnight UTC,
and a time with no offset means UTC. SQL narrows by date first, a day wider on each side, so scans
stay indexed. `limit` applies after the time filter. A record whose time does not parse is left out
of a bounded scan, and an unreadable bound raises `ValueError`.

### Changed — the Python tests run in CI, and pass against current agent-action-capsule

No workflow ran the Python tests, and 59 of them in `tests/ledger/` had been failing against
`agent-action-capsule` 0.4 and later. Their hand-built fixture capsules carried no
`format_version` (or the retired `"2"`), and the reference verifier now requires `"4"`. The fixtures
now build current-format capsules. `test_verify_passthrough_ok` checks a freshly sealed format-4
record; the format-2 sample ledger stays for the chain checks that use it. A new `python` workflow
runs ruff and pytest on Python 3.9 and 3.12 on every push and pull request.

### Added — draft-exact vectors for the MMR receipt profile (-03)

`mmr-profile-vectors/` holds known-answer vectors derived from the text of
draft-bryce-cose-receipts-mmr-profile-03 alone (sha256 `fba48381…8b56d7`):
the pseudocode transcribed with only the repairs its own prose states, each
named (R1–R8), including the MMR(4) → MMR(8) merge case and negatives. They are
the draft's values, not CLL's. `generate.py --check` runs in CI, and
`tests/checkpoint/test_mmr_profile_vectors.py` checks the transcription against
an independently built tree. They will be regenerated against -04.

### Added — the merge-case consistency vector

`mmr-conformance-vectors/` gains `consistency-3-to-5-leaves` (size 4 to 8),
where both old peaks fold into one new peak. The set had no case of that shape.

### Fixed — the default checkpoint time is whole seconds with no fraction

`emit_checkpoint` (both `cll.checkpoint.emit` and `cll.ledger.checkpoint`)
defaulted to `isoformat()`, with microseconds. A checkpoint's time is its COSE
statement's `issued_at`, and the TypeScript verifier holds RFC 3339 times to
one normalized form (no trailing-zero fraction), so it refused about one
default-timed checkpoint in ten (any whose microseconds end in 0). The default
is now whole-second UTC with no fraction (`2026-10-01T23:04:00Z`). An explicit
`timestamp` is used as given. Tests hold the default to that verifier's rule,
including through `checkpoint_to_cose`.

### Added — a witness's continuity refusal is a typed error

A witness refuses (409) a checkpoint whose `prev_size`/`prev_root` is not the
checkpoint it last accepted for the `log_id`, one whose `consistency_proof`
does not verify, and (when it requires proofs) one after the first that
carries no proof. `register_checkpoint` now raises `WitnessContinuityRefused`
(a `CheckpointError` subclass, so existing handlers still catch it) for that
409, with the witness's own `last_accepted_mmr_size`/`last_accepted_root` and
`code` (`"consistency_proof_required"` for a proof-less checkpoint, else
`None`). A producer holding a local checkpoint at that size can catch the
witness up by submitting its later checkpoints in order; one without it must
start a new `log_id`. Any other error is unchanged.

### Docs — dev↔I-D field-mapping doc reconciled

`docs/module-map.md`'s checkpoint row and `cll.checkpoint.cose_wire`'s
module docstring disagreed on whether the dev (`CheckpointRecord`)
vs. wire (CBOR claim) field-name split was a resolved, deliberate dialect
or an open reconciliation gap — it's the former (Decision 1: ship the
mapping table, never rename `CheckpointRecord`). Corrected the stale
row, confirmed `issued_at`'s CDDL type (`tstr`, was previously flagged
unconfirmed), and documented a known `iss`/`sub` semantics deviation from
the I-D's stated producer/log identity split. No code or wire-format
change.

## 0.4.0 — 2026-09-19

### Changed — range proofs bind every leaf, not just the two boundaries

`cll.checkpoint.core`/`cll.checkpoint.index`'s `RangeProof`/`range_proof`/
`verify_range` no longer compose a pair of `InclusionProof`s for
`from_seq`/`to_seq` only. That shape proved the two boundary leaves were
genuine and the MMR structurally complete at `size`, but never touched any
leaf strictly between them — a deleted or replaced interior record still
verified. The proof now carries a leaf-independent sibling set
(`from_index`/`to_index`/`witness`): the caller supplies every leaf's own
body digest in the range, and `verify_range` rebuilds every peak the range
touches from those digests plus the witness hashes, so a deleted or
replaced interior leaf changes the peak it falls under and is caught.
`cll.ledger.segments.verify_segment` now passes every record's body digest
through, not just the first/last. **Breaking, wire-incompatible with the
old proof shape.**

Vectors: round-trip, single-leaf, first-leaf (index 0), three-leaf,
cross-peak, tampered-boundary, replaced-interior, deleted-interior, sparse
selection, mismatched checkpoint, and stability-across-appends
(`tests/checkpoint/test_mmr_index.py`) — including an explicit red→green
demonstration (reverting `verify_range` to the old endpoint-only rebuild
and confirming the deleted-/replaced-interior mutants pass it) that pins
down the exact bug class this change closes.

Ported byte-identically into `scitt-cose`'s `scitt_cose.cll` and the hosted
bundle viewer's `MMR_JS`/`BUNDLE_JS` (a separate repo/PR): the viewer's
"Completeness" ritual stage is renamed "Range membership", and its pass
copy now reads "records *from*–*to* are present, unaltered, and bound to
checkpoint *C* — this does not show that no other records exist" in place
of the old "N of N claimed records" phrasing.

## 0.3.0 — 2026-09-08

### Changed — `agent-action-capsule` floor raised to `>=0.3.0`

`LedgerStore.verify()` delegates Capsule validation to
`agent_action_capsule.verify` wholesale, so raising the floor to 0.3.0 (the
release carrying draft-04 `references[]` structural checks) guarantees those
checks run for every store without any code change here. No MMR/checkpoint
algorithm change. New append→fetch→verify integration tests cover a valid
reference, a reference duplicating `chain.parent_capsule_id`, a malformed
(non-hex64) reference digest, and a reference digest edited directly in a
stored JSONL segment (bypassing `append()`).

### Added — segment rotation at checkpoint boundaries

`cll.ledger.store.LedgerStore` gains opt-in (`rotate_at_checkpoint=False` by
default) byte-size-triggered segment rotation, closed on a checkpoint
boundary rather than a calendar: crossing `max_segment_bytes` (default 256
MiB) forces a checkpoint through an attached `cll.ledger.segments
.Checkpointer` (the out-of-the-box `MmrCheckpointer` wraps an `MmrLedger` +
any `cll.checkpoint.emit.Signer`), closes the segment exactly at that
checkpoint's boundary, and writes `segments/<log_id>-<mmr_size>
.manifest.json` — generic fields only (seq range, timestamps, byte/record
counts, a content digest, and a range proof over the segment's own boundary
leaves), so an archived segment is offline-verifiable from its own bytes
plus manifest alone (`cll.ledger.segments.verify_segment`). New
`unmount_segment`/`mount_segment`/`list_segments`/`verify_segment_standalone`
methods on `LedgerStore`; a read that reaches an unmounted segment raises
`SegmentUnmounted(checkpoint_root, mmr_size)` instead of reporting "not
found". New `cll segments list|mount|unmount|verify` CLI
(`pip install`'s `cll` console script). Existing stores/callers are
unaffected until they opt in.

## 0.1.0

### Added — the `cll` package: spec + reference library + vectors

Initial release of the `cll` Python package, extracted from `capsule-emit`
(`capsule_emit.checkpoint`) and `capsule-ledger`'s surviving ledger core under
the one-neutral-library-per-spec decision. `cll` ships:

- **Append-only log store + hash chains** (`cll.ledger`) — JSONL segments
  plus a derived SQLite index, the three-state admission contract, and
  chain-gap detection (`chain.parent_capsule_id` hash-chain integrity).
- **Merkle Mountain Range (MMR)** (`cll.checkpoint.core`/`.index`/`.store`) —
  the pure MMR position math, domain-separated hashing, and
  inclusion/consistency proofs this spec's checkpoints commit to.
- **Signed COSE checkpoints** (`cll.checkpoint.emit`/`.cose_wire`) —
  building, signing, and registering checkpoints with a Transparency Service
  over the COSE_Sign1 wire form, plus Transparency Service witness-stamp
  verification (three-state: WITNESSED / UNVERIFIED / INVALID).
- **Disclosure bundles** (`cll.checkpoint.bundle`) — the record/range-level,
  offline-verifiable evidence package (inclusion proof + covering checkpoint
  + witness stamp + consistency proof) for handing one log record to a
  stranger; content-agnostic (parameterized leaf-id/kind fields, no
  hardcoded capsule vocabulary).
- **Time-fenced key revocation + a local signer** (`cll.revocation`,
  `cll.signing`) — `LedgerStore.verify()` rebuilds the key-rotation timeline
  from the ledger's own `key_rotation` events and flags a record signed by an
  already-revoked key as a DEFAULT finding, zero caller configuration
  required; `extra_findings` remains available for a caller's own additional
  checks layered on top.

See [`docs/module-map.md`](docs/module-map.md) for the section-by-section map
from `draft-mih-scitt-checkpointed-local-log-00` to the package's modules,
including two known gaps flagged (not yet fixed): the -00 draft's checkpoint
claim names don't yet byte-match the shipping field names, and RFC9338 stub
countersignatures aren't wired yet.

`cll` installs standalone (`pip install checkpointed-local-log`); its own
test suite is green (180 passed, 1 skipped — the opt-in live-TS network
test). `capsule-emit` (0.7.0+) and `capsule-ledger` depend on it rather than
each forking their own MMR/checkpoint/ledger-store implementation.
