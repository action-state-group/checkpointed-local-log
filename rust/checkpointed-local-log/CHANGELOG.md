# Changelog: checkpointed-local-log (Rust)

## Unreleased

- **Ed25519 signers write COSE algorithm -19, not -8 (#493).** The default of
  `CheckpointSigner::algorithm()` is `ALG_ED25519`; a signer that must keep writing -8 returns
  `ALG_EDDSA`. New statements differ byte for byte from earlier ones; verifiers accept both.
  `checkpoint_to_cose_legacy` (the draft -01 form) still writes -8.
- **`CheckpointRunner::with_prior_keys` continues a log under a new key or algorithm (#493).** A
  stored checkpoint signed under one of them is accepted; new ones are signed by the runner's
  signer. Before, the runner reported such a log as corrupt.
- **A witness delivery runner sends one log's checkpoints (#516).** It takes the `(issuer, log id)`
  of the first checkpoint that verifies; a checkpoint of another log in its queue stays retryable
  and is not sent. A runner needs a queue of one log (its own store, or a view of one); it takes
  the log again after a restart.
- **`CheckpointLine` writes `checkpoint_cose` as an escaped JSON string (#479).** A value holding a
  quote or a newline, from a hand-edited file or a caller, broke the line when written again. Hex,
  which every writer here produces, is written as before.
- **A checkpoint whose `sub` differs from its `iss` is accepted** as another log of the same
  issuer (#493). Its log id is `iss`, U+001F and `sub`; a `sub` equal to `iss` (or the pre-02
  `<iss>#<size>`) keeps the log id `iss`, as before. Decoded records also give the `issuer`,
  whose trusted key signs every log of it. **Known fault, no release with it:** a key must be
  held for one log, `iss` and `sub` together, as the other libraries do it. No Rust release that
  contains #517 goes out until this crate does the same (RELEASING.md). No character is refused, so compare
  `(issuer, log id)`. A witness may key a `<iss>/logs/<N>` log by its `sub` alone: never
  compare its key with this id without a mapping. An empty `sub` is still refused.
  Breaking for code that builds a `DecodedCheckpointCose` by hand: it has a new field.
- **`continuity::count_receipts_with_profile` (#489)** counts Receipts for a CNSA 2.0
  checkpoint over an MMR_SHA384 log; `count_receipts` behaves as before.
- **A checkpoint with no content type is accepted** by every verifier, as draft -06 does.
  One that states a content type other than `application/cll-checkpoint+cbor` is still
  refused. The writers still state it (#493).

## 0.19.0 — 2026-12-27

- **`verify_wire02_checkpoint` checks the key order of the claims** and refuses a map
  out of order with `claims out of order` when that is its only fault;
  `continuity::count_receipts` then gives each Receipt `not counted: claims out of order`.
  Crate 0.2.0 (and 0.1.0) wrote claims in insertion order, in the earlier form, which
  this verifier already refused. 0.2.1 fixed the order and 0.12.0 writes the current
  form: update to 0.12.0 or later.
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
- **`verify_wire02_checkpoint` accepts an integer below -2^63 in a claim it does
  not read (#468)**, as draft -06 requires.

- **A claim name that is not text is refused (#470)**: `verify_wire02_checkpoint`
  refuses an integer or other non-text name in the claims map, as draft -06
  requires; integer keys in nested maps stay.
- **A checkpoint in another encoding is refused (#467).**
  `verify_wire02_checkpoint` refuses a float that is not in its shortest form,
  and every checkpoint reader refuses a bignum that an integer can carry or
  that has a leading zero, as draft -06 requires (#455). No writer of ours
  emits such a number.

## 0.18.0 — 2026-12-27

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
(Python 0.28.0), or stay on crate 0.16: earlier
versions can report a saved Evidence Bundle with a -01 checkpoint as INVALID on
this release.

- **Breaking: a checkpoint in the draft -01 claims form is no longer reported
  verified ([#456](https://github.com/action-state-group/checkpointed-local-log/issues/456)).**
  The default verify functions refuse it with the reason `earlier-form`,
  `checkpoint_outcome` answers the new `CheckpointOutcome::EarlierForm`, and
  `DecodedCheckpointCose` has a new field `earlier_form`. Read stored history
  with `verify_earlier_form_checkpoint_cose`, in the same step as taking this
  release. The runner, witness delivery and Receipt checks read both forms.
- **A checkpoint whose unprotected header nests 15 or 16 levels is now read;
  every earlier release calls it malformed, so update readers first.** The draft
  in this repository requires 16 ([#456](https://github.com/action-state-group/checkpointed-local-log/issues/456)).
- `wire02::verify_wire02_checkpoint` refuses an `issued_at` that
  `checkpoint_outcome` already refused: it must be an RFC 3339 date-time with
  upper-case `T` and `Z`, a real calendar date, no leap second and an offset of
  at most 23:59.
- MySQL: log IDs and witness IDs are compared with case. New tables give the ID
  columns `utf8mb4_bin`; on tables made earlier, opening a log ID that differs
  from the stored one only in case is refused and a witness ID matches only its
  exact spelling. Existing tables are not altered: `docs/backend-contract.md`
  has the `ALTER TABLE` statements
  ([#201](https://github.com/action-state-group/checkpointed-local-log/issues/201)).

## 0.17.0 — 2026-12-26

`agent-action-capsule` 0.24.0 and `evidence-request` 0.14.0 require a version of
this crate below 0.17. A build can hold both, but they keep using 0.16 and do not
share types with 0.17.

**Breaking:** `mmr::verify_inclusion`, `mmr::verify_inclusion_with` and `range_proof::verify_range` take the leaf format the log was written with; before, they checked the `cll-02` leaf on SHA-256.

- `verify_inclusion(&root, ...)` becomes `verify_inclusion(LeafFormat::Cll02, &root, ...)`.
- `verify_range(&root, ...)` becomes `verify_range(LeafFormat::Cll02, &root, ...)`.
- `verify_inclusion_with(hash, &root, ...)` becomes `verify_inclusion_with(hash, format, &root, ...)`; a SHA-384 log has only `LeafFormat::Mmr01`.

The `_with_format` forms are unchanged.

## 0.16.0 — 2026-12-25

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

## 0.15.0 — 2026-12-25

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

## 0.14.1 — 2026-12-24

The first published release after 0.13.0: 0.14.0 was tagged and never
published, and everything listed for it below is in this one.

- **Fixed: an older release could damage a log in the `mmr-profile-01` leaf
  format, and did not say so** (checkpointed-local-log#401). Releases up to
  0.13.0 append the older leaf to any log. This release marks a SHA-256 JSONL journal
  (its lines have version 6 from the first checkpoint on) and a SHA-256
  SQLite log (a trigger aborts the commit) in that format, so that they refuse to write to
  it. A log in the older leaf format is written as before, byte for byte. Not
  covered: MySQL and PostgreSQL logs, a checkpoint store whose entries are kept
  elsewhere, and a log an older release has already written to.

## 0.14.0 — 2026-12-23

Tagged and never published; 0.14.1 replaces it.

**Writers keep the old leaf in this release.** A new SHA-256 log gets the `cll-02` leaf, `SHA-256(0x00 || entry)`, as before, unless its writer names `mmr-profile-01`, the leaf of the posted draft; a caller that names no format sees no change. A later release makes `mmr-profile-01` the default. It waits so that readers that accept both leaves, the `agent-action-capsule` Bundle readers first, are released before any writer changes without asking. Until then, only a writer for the `evidence-interop/3` profile names `mmr-profile-01`, as that profile requires, and `agent-action-capsule` reads Evidence Bundles made from its log from npm 0.24.0 and `go/v0.35.0` on; its Python package and Rust crate have no release that does yet. Do not name it for any other log whose Evidence Bundles a reader without such a release must read. MMR_SHA384 logs have the `mmr-profile-01` leaf only, as before.

**What happens to an existing log:** the checkpoint runner of each language reads the format of a SHA-256 log from its first leaf, keeps appending in that format, and checks the log's stored checkpoint; nothing is rewritten. A caller that restores a tree from stored nodes without the runner names that log's format.

`log::State` gains a public `hash` field (default `LogHash::Sha256`) and `DecodedCheckpointCose` gains `log_hash`, `peaks` and `prev_peaks`, so a struct literal of either must add them. `cut_checkpoint` and `cut_checkpoint_legacy` take any `mmr::LogNodeReader`, which every `NodeReader` is.

- **The CNSA 2.0 profile** (checkpointed-local-log#375, CLL working draft -05): `checkpoint::SignatureProfile` (`Default`, `Cnsa2`); `MlDsaSigner::with_profile(SignatureProfile::Cnsa2)` signs with ML-DSA-87 only, with a SHA-384 COSE Key Thumbprint `key_id`, over an MMR_SHA384 log. `checkpoint_to_cose_peaks` writes a statement from peaks of either width and refuses peaks of the wrong width for the signer's profile before signing (`commitment-length`). `verify_checkpoint_cose_with_profile`, `wire02::verify_wire02_checkpoint_with_profile` and `CheckpointRecord::verify_signature_with_profile` verify under a profile; the existing verifiers are the default profile and refuse a CNSA 2.0 statement. Statements match Go's `ProfileCNSA2` (Go and Rust cross-verify).
- **MMR_SHA384** (`mmr::LogHash`, `mmr::LogNodes`): 48-byte leaves H(0x00 ‖ be64(pos+1) ‖ H("") ‖ entry), interiors and peaks; `LogNodes::from_nodes` checks every interior node; `verify_inclusion_with`, `verify_consistency_with`, `consistency_proof_in`, `decode_commitment_object_with` and `commitment_object_of` take the hash or any peak width; the MMR_SHA256 functions keep their signatures. Checked against `mmr-sha384-vectors/`.
- **`sha384` logs in every store**, as Go writes them: `init_with_hash`, `open_with_hash` and `hash()` on `JsonlStore` (a version 5 journal whose `cll.init` names the hash), `SqliteStore`, `MysqlStore` and `PostgresStore` (the `cll384_*` tables, `BINARY(48)` in MySQL), and `MemoryStore::with_hash`. `open` reads the hash from the store; an ID held under both hashes opens only with `open_with_hash`, and `init` never creates a log under an ID the other hash holds. Entries, nodes, peaks and witness tip roots are the hash's width, and a commit cannot change the hash. Opening a `sha384` log no longer returns `unsupported`.
- **The runner follows the log's hash**: a CNSA 2.0 signer checkpoints a `sha384` log; a signer whose profile's hash is not the log's, or witness IDs on a `sha384` log (witness delivery reads only sha256 checkpoints), are `unsupported` before anything is written. The runner now checks every stored interior node against its children when it restores a log, as Go does, so a damaged node is `corrupt` before a checkpoint is signed over it (before, only node widths were checked).

- **The MMR profile's leaf, `LeafFormat::Mmr01`** (checkpointed-local-log#268, by Steven Mih (@StevenMih)): `SHA-256(0x00 || be64(pos+1) || SHA-256("") || entry)`, the leaf of `draft-ietf-scitt-receipts-mmr-profile-01`. The default stays `LeafFormat::Cll02`, the leaf of the CLL -02 draft, on SHA-256. A runner keeps a log in the format of its leaf 0. `verify_inclusion`, `verify_range` and `verify_inclusion_with` check the old leaf on a SHA-256 log, so a proof from an `Mmr01` log is checked with `verify_inclusion_with_format` or `range_proof::verify_range_with_format`. `RunnerConfig` gains `leaf_format: Option<LeafFormat>`, so a struct literal must add it; `None` follows the log's hash. Do not let an older release append to an `Mmr01` log.

## 0.13.0 — 2026-12-21

Pull requests: #376, #377, #378.

`CheckpointSigner` implementors: `Signature` now holds a `Vec<u8>`, so build it with `Signature(bytes.to_vec())`.

- **ML-DSA checkpoint signing** (checkpointed-local-log#372): `checkpoint::MlDsaSigner` signs with ML-DSA-65 (the default for new keys, `generate()`) or ML-DSA-87 (`generate_with`), from a seed or PKCS#8 (`from_seed`, `from_pkcs8`, `to_pkcs8`), with the SHA-256 COSE Key Thumbprint as `key_id`. `trusted_key(log_id)` gives the verifier its key.
- **Algorithm-aware signer SPI**: `CheckpointSigner` gains `algorithm()` (default `-8`) and `public_key()` (default: the hex-decoded `key_id`). `checkpoint_to_cose` writes the signer's algorithm. It refuses an algorithm other than -8, -19, -49 or -50, and a signature whose length does not match the algorithm, and so does `try_sign_checkpoint_digest`. Ed25519 statements are unchanged.
- **`CheckpointRecord::verify_signature_with_keys`** verifies a JSON record under trusted keys, matching `key_id` to each key's `kid` as the COSE verifier does. `verify_signature_offline` stays Ed25519-only.
- **`checkpoint::cut_checkpoint_legacy`** (checkpointed-local-log#377): `cut_checkpoint`'s record, checks and errors, with the statement in the draft -01 claim form `checkpoint_to_cose_legacy` writes (each commitment a CBOR array of peaks, the consistency proof a map), for a store that keeps writing -01. `cut_checkpoint` still writes -04.
- **`TrustedKey::key_id` and `TrustedKey::verify_signature`** (checkpointed-local-log#377): the signature check alone, for a caller that reads its own statement form. `key_id(alg)` is the raw key for Ed25519 (-8, -19) and the SHA-256 COSE Key Thumbprint (RFC 9679) for ML-DSA-65 (-49) and ML-DSA-87 (-50), `None` for an algorithm the key does not sign with; `verify_signature(alg, message, signature)` verifies over the caller's to-be-signed bytes. Matching the statement's issuer or log, alg and kid to the key stays the caller's.
- **`CheckpointRunner::with_legacy_claims()`** (checkpointed-local-log#378): the runner signs its checkpoints in the draft -01 claim form through `cut_checkpoint_legacy`, for a log that keeps writing -01 for a consumer that reads only -01. It reads stored checkpoints in either form. Without it the runner writes the current form.
- **The runner checks its stored checkpoints under its signer's key** (`verify_checkpoint_cose_with_keys`), so an ML-DSA runner reloads its own checkpoints.

## 0.12.0 — 2026-12-17

Pull requests: #343, #350, #351, #354, #359, #362. `WitnessState` gains a public `marks` field, so a struct literal must add it.

A Receipt issued for a statement that already carried an unprotected header was bound to the old entry hash and no longer counts (#351). Opening a SHA-384 log returns `unsupported` and leaves it unchanged (#350).

- **`WitnessState` carries `marks`** (checkpointed-local-log#360): a structured outcome beside `last_error` (a `version` the store stamps, `names`, an HTTP status, a witness tip, a timed-out time and a short reason), so a caller marks a delivery row without touching the cause text. Rows written before read with empty marks. Rules: `docs/backend-contract.md` "Witness marks".
- **`checkpoint_to_cose_legacy` writes the draft -01 claim form** (checkpointed-local-log#358): each commitment a CBOR array of peaks and the `consistency_proof` a map, as Python's `checkpoint_to_cose(..., legacy=True)` does, for a consumer that reads only -01 (the AAC interop profiles v0 to v2). `checkpoint_to_cose` still writes -04. Its statements are byte for byte the Go and TypeScript writers'.
- **Checkpoints are written in the draft's current wire form** (checkpointed-local-log#261): `encode_checkpoint_claims` writes each commitment as the peaks concatenated and the `consistency_proof` as a byte string holding `[tree-size-1, tree-size-2, consistency-paths, right-peaks]`, with no `leaf_count`. The verifiers still read the -01 form, each statement as one form or the other. `mmr::commitment_concat`, `decode_commitment_concat` and `covered_new_peaks` are new.
- **A Receipt's entry hash covers the statement with its unprotected header emptied** (checkpointed-local-log#348): `continuity::count_receipts` and `ScrapiClient::submit` hash, and `ScrapiClient` POSTs, the statement with tag 18 kept and an empty unprotected header, so a header added after registration (a witness countersignature, Receipts) does not change what a Receipt binds. Receipts issued for an empty header keep counting.
- **The -04 checkpoint form reads its unprotected header as the -01 form does** (checkpointed-local-log#346): `verify_wire02_checkpoint` accepts a tag, a simple value, an integer below -2^63 and a held `crit` there, and refuses a float not in shortest form and a NaN with a payload.
- **`ScrapiClient` sends `Checkpoint-Key`** (checkpointed-local-log#344): `ScrapiClient::with_trusted_keys` verifies a checkpoint under keys the caller trusts and sends an ML-DSA checkpoint's public key in the `Checkpoint-Key` header of `POST /entries`, never on a poll; an uncovered ML-DSA checkpoint is `SubmitError::Untrusted` and is not sent. Comments and the README point to draft -05, section "The Checkpoint-Key Header Field".
- **The COSE checkpoint verifiers read a -01 checkpoint's unprotected header as an unknown claim's value is read** (checkpointed-local-log#341): a simple value 0 or 32, a `crit` it holds and a tag are accepted and ignored, and an integer, key or float not in its shortest form is refused. The header is not signed, so nothing in it is read or reported; Go and TypeScript now accept it as Python and this crate already did.

## 0.11.0 — 2026-12-16

Pull requests: #333, #335, #337 (COSE alg -19 beside -8), #340.

- **`checkpoint_outcome` and the COSE checkpoint verifiers refuse a map key that is not an integer or a text string, at any depth of the statement's headers** (checkpointed-local-log#338). A byte string, float, boolean or array key inside the CWT claims or a header value in the unprotected header was accepted before; the statement is now `Malformed`, by the map key rule of #338 (Steven's 2026-10-27 rule, pending in draft -05) that every CBOR map in a checkpoint has integer or text keys. The `errors` text of such a statement now names the invalid key type beside the indefinite length and repeated key it already named.

- **The SCRAPI client's receipt structure check accepts COSE alg -19** (Ed25519, RFC 9864) beside -8 and ES256 (checkpointed-local-log#334). It checks the Receipt's form only and verifies no signature; the keyed verification of a Receipt under -19 is the host's, as it is under -8.

## 0.10.0 — 2026-12-15

- **`checkpoint::checkpoint_outcome_detail` and `CheckpointOutcomeDetail`** (checkpointed-local-log#325): `checkpoint_outcome` plus `rust_0_2_0_order`, true only for a `ClaimsNotDeterministic` statement whose claims are in one of the four key orders crate 0.2.0 (and 0.1.0) wrote: the six claims it always wrote, then `cadence` and `consistency_proof` when given. It says the order matches, not which software wrote the statement. `CheckpointOutcomeDetail` also has `claims`: the decoded claims as signed (`timestamp` the original text) for a `ClaimsNotDeterministic` statement, `None` for every other outcome (checkpointed-local-log#326). `checkpoint_outcome` is unchanged.

## 0.9.0 — 2026-12-14

- **Breaking for a `match` on `CheckpointOutcome` without a wildcard arm, and for code that builds `CoseCheckpointVerification` itself** (checkpointed-local-log#299): `CheckpointOutcome::ClaimsNotDeterministic` (code `CLAIMS_NOT_DETERMINISTIC`, `"claims-not-deterministic"`) is returned for a statement whose signature holds under a covering key but whose claims are not in deterministic CBOR key order, and nothing else is wrong; it is still refused. `CoseCheckpointVerification` has the new public field `reason`, set to that code in the same case, and its `errors` name it. Crate 0.2.0 and earlier wrote claims in insertion order.
- **Breaking:** a SQLite entry value stored as TEXT is `corrupt`: at an open with full validation, on read and before an append could store the same bytes a second time (checkpointed-local-log#208). The libraries never wrote one. To repair, restore from a backup, or, where the text is the entry's own bytes and no BLOB row holds them, run `UPDATE cll_entries SET value=CAST(value AS BLOB) WHERE typeof(value)='text'`.

## 0.8.0 — 2026-12-11

- **Breaking: checkpoint verification refuses more**, as the Python, Go and TypeScript libraries do: a consistency proof whose sizes are not the checkpoint's (a negative size wrapped to a matching one); a COSE_Sign1 head or a peak commitment array not in its shortest form; a first checkpoint whose `prev_commitment` is an encoded empty array; in the offline verifier with no key list, an Ed25519 signature under an `alg` that is missing or not Ed25519 (`checkpoint_outcome` did not return `Verified` for it); and the old `<log>#<size>` subject on an ML-DSA checkpoint.

- **Breaking: checkpoint verification refuses more, as the Python, Go and TypeScript libraries do** (checkpointed-local-log#288). A statement with no `prev_commitment` claim, or a null one (the first checkpoint carries it empty), is `Malformed`. So is a protected header that is not strictly encoded (shortest integers, lengths and floats; any map order) when no keys are given, which was accepted; this is a restriction of these libraries. So is a protected header with labels 5, 6, 7, 9, 11 or 12 (IV, Partial IV, countersignatures), a `typ` (16) that is not an unsigned integer or a `type/subtype` text (the two forms of RFC 9596), or any integer outside int64. Refusing those labels and integers is a restriction of these libraries.
- **`checkpoint::checkpoint_outcome` and `CheckpointOutcome`** (agent-action-capsule#907): why a checkpoint statement does or does not verify: `Verified`, `NoCoveringKey`, `SignatureInvalid` or `Malformed`. `None` for the keys checks an Ed25519 statement under its own `kid`; an empty slice trusts nothing.
- **Checkpoint verification follows the same rules as the Python, Go and TypeScript libraries** (checkpointed-local-log#284). A statement over 65,536 bytes (an implementation limit), a claims map that is not deterministic CBOR, an `issued_at` outside RFC 3339 with upper-case `T` and `Z`, no leap second, an offset of at most 23:59 and a UTC year of 0000-9999 (these libraries' restriction), or a `crit` naming a header the verifier does not read is now refused. Under trusted keys the protected header's map order is no longer judged. A `cadence` that is not an unsigned integer up to 2^53-1 gives `cadence_seconds: None` and the new field `cadence_invalid: true`. A verifier that counts Receipts should count none for such a checkpoint.
  - `checkpoint_to_cose` now refuses such a timestamp, and a statement over the size limit.
  - Witness delivery retries a statement for want of a trusted key only when it is otherwise sound; a malformed one is refused for good.
  - A header with a float `alg`, a repeated label or an indefinite length is refused with or without a key list.
  - **Breaking for code that builds `DecodedCheckpointCose` itself:** the struct has the new public field `cadence_invalid`.

## 0.7.0 — 2026-12-10

- **Witness delivery of ML-DSA checkpoints** (checkpointed-local-log#277, #275): `checkpoint::TrustedKey`, `checkpoint::verify_checkpoint_cose_with_keys`, and `with_trusted_keys` on `witness_delivery::HttpWitnessClient` and `DeliveryRunner`. For an ML-DSA statement the client sends its public key in the optional `Checkpoint-Key` header. `SubmitError` has a new retryable variant, `Untrusted`: an ML-DSA checkpoint with no covering key is now retried instead of marked permanent.
- **ML-DSA keys** (checkpointed-local-log#262): `verify_wire02_checkpoint` and `count_receipts` take ML-DSA-65 and ML-DSA-87 producer and Transparency Service keys as well as Ed25519, told apart by length, and count Ed25519 Receipts under COSE `-8` or `-19`. `producer_key` is now `&[u8]` and `ContinuityService::public_key` a `Vec<u8>` (both are first released here). `aws-lc-rs` is now a direct dependency.
- **`verify_wire02_checkpoint` refuses a checkpoint with more than 10,000 array elements and map entries in one CBOR object** (checkpointed-local-log#267), as the Python, Go and TypeScript libraries now do.
- **`cll::continuity::count_receipts` and `cll::wire02::verify_wire02_checkpoint`** (checkpointed-local-log#257, #260): count continuity Receipts per draft -04 (in-tree, not yet posted), over a verify-only path for the draft's current checkpoint wire form. The `cll-continuity` label is the private-use stand-in -65538.
- **The witness, anchor and SCRAPI clients decode a response labeled `Content-Encoding: x-gzip` as `gzip`** (RFC 9110 section 8.4.1.3), which 0.6.3 did not (checkpointed-local-log#227). The response caps count the decoded bytes.

## 0.6.3 — 2026-12-08

- **MMR profile -01 leaf value and inclusion proof** in `cll::profile01`, added beside the existing API; the default append path still writes the -02 leaf value (checkpointed-local-log#184).
- **The MySQL backend refuses, as `corrupt`, a log in which one of the four CLL tables is not on InnoDB** (a view included), when the log is opened or initialized (checkpointed-local-log#212).
- **PostgreSQL backend** (`postgres` feature, checkpointed-local-log#197): `log::postgres::PostgresStore`, with the transaction capability and `open_unvalidated`, on the shared relational schema that Go, Python and TypeScript use. Every write to an initialized log locks the log's `cll_meta` row at `READ COMMITTED` before it reads. It connects without TLS. The driver is re-exported as `log::postgres::postgres` (0.19), so its minor version is part of the public API.

- **The SQLite and MySQL backends offer the contract's transaction capability** (checkpointed-local-log#195). `log::Transactional::transaction` takes the log's write lock before any read (on SQLite, the whole database's, so other logs and writers in that file wait or get `contention`) and returns a `log::LogTransaction` with `append`, `commit_cll`, `commit` and `rollback`; dropping it rolls back. `SqliteTransaction::connection` and `MysqlTransaction::connection` give the application the database connection, so its own rows commit together with the log. After a failed operation the transaction can only roll back, and an operation after the database ended the transaction itself (a deadlock victim, for one) is `contention`. While it is open, another operation on the same handle is `invalid` on the thread that holds the transaction and waits on any other thread.
  - The drivers are re-exported as `log::sqlite::rusqlite` (0.40) and `log::mysql::mysql` (28). Their major versions are now part of the public API.
- **`SqliteStore::open_unvalidated` and `MysqlStore::open_unvalidated`** open an existing log for reading and appending without validating its complete state, so a gap or a bad old row that an operation does not read goes unreported; `open` still validates it.
- `log::conformance::run_with_transactions` runs the conformance vectors with their `transaction/*` cases.
- The SQLite backend sets `synchronous=FULL` (in WAL mode this syncs on every commit, which a build defaulting to `NORMAL` did not).
- `append` on the SQLite and MySQL backends reports a stored last sequence outside the portable range as `corrupt`.

- **The HTTP clients move from ureq 2 to ureq 3, and the crate no longer builds or links `ring`** (checkpointed-local-log#191). `Cargo.lock` may still list `ring` as an unused optional dependency of `rustls-webpki`; `cargo tree -i ring` finds no use of it. ureq 3 uses rustls on the aws-lc-rs provider with the bundled webpki root certificates (`webpki-roots` 1.0.12 in the lock file, up from 1.0.9, so the bundled root list is newer). No public API changes: `WitnessClient`, `HttpWitnessClient` and `scrapi::ScrapiClient` keep their signatures and none of them exposes a ureq type.
  - All three clients keep their behavior: a redirect is never followed (SCRAPI still reads the 302 and 303 `Location`), a 4xx or 5xx answer is still read with its bounded body, a 404 to `check_inclusion` is still `Ok(None)`, and the response caps and `ScrapiClient`'s single deadline over every request, poll wait and name lookup are unchanged.
  - No proxy is read from the environment, as before; ureq 3 would read proxy variables by default, so the clients now turn that off explicitly.
  - A Unicode host name in a base URL is converted to ASCII before the request, and a base URL the `url` crate refuses (for example a port above 65535) is refused before any connection, both as under ureq 2. `HttpWitnessClient` now refuses such a URL as `invalid` when it is constructed, and `endpoint()` on `HttpWitnessClient` and `ScrapiClient` returns the normalized URL (an explicit default port is dropped, for one).
  - Differences from ureq 2: ureq 3 does not retry a GET on a reused connection the server had closed, so the clients keep no connection for reuse and each request opens a new one; and ureq 3 decodes a `gzip` response but not an `x-gzip` one.
  - Tests run each client against a local HTTPS server: a certificate from a trusted test root is accepted; an untrusted or wrong-host certificate is refused.

## 0.6.2 — 2026-12-02

- **Equal-size checkpoints carry no consistency proof** (CLL -02 check 7). `cut_checkpoint` and `checkpoint_to_cose` now require the proof only when `0 < prev_size < mmr_size`, refuse one when the log did not grow, and refuse equal-size peaks that differ. `verify_checkpoint_cose_offline` rejects an equal-size checkpoint that carries a proof or a changed commitment, and applies the size and peak-count checks (checks 3 and 4) to every checkpoint (checkpointed-local-log#141, #173).
- **`scrapi::ScrapiClient`** registers signed checkpoints with a SCITT Transparency Service through SCRAPI `POST /entries`, a port of Go's `witness.SCRAPIClient` (checkpointed-local-log#164).
  - It is a `witness_delivery::Submitter`, so `DeliveryRunner` delivers to it unchanged.
  - It sends the checkpoint statement octets as signed (`application/cose`).
  - It follows the service's 202, 302 and 303 `Location` answers only within the base URL's origin (scheme, host and port), and reads the `Location` again while it answers 204 (draft-ietf-scitt-scrapi-11 section 2.4).
  - One timeout covers the whole registration: every request, the poll waits and the name lookups.
  - It checks the returned COSE Receipt's form: a tag-18 COSE_Sign1 with a detached payload, protected `vds` 1 (RFC9162_SHA256) and `alg` EdDSA or ES256, and 1 to 16 RFC 9162 inclusion proofs that fit their trees, under the strict receipt encoding rule. The host's verifier checks its signature under the service key.
  - The Receipt's `entry_hash` is SHA-256 of the statement, and it has no `entry_hash_scheme` (empty, stored as none).
  - `SubmitError` gains the retryable `Pending` variant, for a registration still running after the poll budget.

## 0.6.1 — 2026-11-25

- **`checkpoint::cut_checkpoint`**: the checkpoint cut (record, root, previous root, and the COSE statement with peaks and consistency proof) over any `NodeReader`, public, so other stores cut checkpoints with this crate's code instead of their own copies. The record's `signature` is left empty for a caller that keeps the JSON record to fill with `try_sign_checkpoint_digest`, and the statement comes back as a `Result` for the caller to handle. The runner now cuts with it; its statements and error codes are unchanged (checkpointed-local-log#143).

## 0.6.0 — 2026-11-16

- **Checkpoint CWT `sub` is the log id**, constant per log, as CLL -02
  requires (it was `<log_id>#<mmr_size>`). `verify_checkpoint_cose_offline`
  still accepts the pre-02 form; `checkpoint_to_cose` no longer emits it. A
  verifier that insists on `<log_id>#<mmr_size>` rejects the new checkpoints;
  run capsule-anchor with capsule-anchor#94 (accepts both forms, merged
  2026-11-16, not yet released) before adopting this writer
  (checkpointed-local-log#137).

## 0.5.0 — 2026-11-06

- **Breaking for implementers: `WitnessStateStore::pending_witnesses_for`.**
  The trait gained a required method that returns one witness's due rows,
  ordered by checkpoint size, at most `limit` (`docs/backend-contract.md`,
  "Witness state"). A backend that implements `WitnessStateStore` must add it.
- **`DeliveryRunner` delivers in chain order.** It releases a checkpoint to a
  witness only once that witness's row for the checkpoint's `prev_size` has a
  receipt, or when the witness has no row for it. A row without a receipt,
  permanent or not, holds the checkpoints that follow it on that witness; clear a
  permanent row by writing it back as not permanent with `commit_witness`
  ("Held and permanent witness rows" in `docs/backend-contract.md`). `run_once`
  reads at most `limit` due rows per witness, and no longer reads rows of a
  witness it has no client for (checkpointed-local-log#91,
  checkpointed-local-log#129, checkpointed-local-log#130,
  checkpointed-local-log#131).

## 0.4.0

- **Security: Ed25519 signatures by small-order keys are refused.**
  `verify_checkpoint_cose_offline` and
  `CheckpointRecord::verify_signature_offline` used ed25519-dalek's `verify`,
  which accepts a signature by a small-order public key. Anyone can make such
  a signature without the private key, so a forged checkpoint naming such a
  key verified, in every release from 0.2.0 through 0.3.1. Both now refuse
  non-canonical points, small-order keys and R, and S >= L, and check the
  cofactorless equation (`verify_strict`), as the other implementations do
  (checkpointed-local-log#108).

- **New:** `append_cll`, a commit whose cost does not grow with history
  (checkpointed-local-log#96); an entry count on the entry log
  (checkpointed-local-log#98); the checkpoint and witness delivery runners
  (checkpointed-local-log#103).

## 0.3.1

- **New: `cll::log`, the CLL storage interfaces.** The entry log, checkpoint
  state and witness state traits of the shared backend contract
  (`docs/backend-contract.md`): `EntrySource`, `EntryStore`,
  `CheckpointStateStore`, `WitnessStateStore`, `CheckpointStore` and `Backend`,
  synchronous with `&self` methods, plus `Error`/`ErrorCode`, the portable
  `Timestamp` (exact `Date.toISOString()` text, signed six-digit years) and the
  portable JSON encodings in `cll::log::wire`.
- **Backends.** `memory::MemoryStore`; `jsonl::JsonlStore` (JSONL v4, Unix; `unsupported` at open on Solaris,
  newlib and NuttX, which have no `flock(2)`);
  `sqlite::SqliteStore` behind the `sqlite` feature (bundled SQLite);
  `mysql::MysqlStore` behind the `mysql` feature. They read and write the same
  journals and databases as the Go and TypeScript backends. Default features
  add no database driver.
- **Conformance runner.** `cll::log::conformance` runs the shared backend
  conformance vectors, embedded in the crate, against any backend, including
  entry-log-only stores and stores without `digest-append`.

## 0.3.0

- **BREAKING: no default witness.** `impl Default for WitnessClient` and
  `witness::DEFAULT_TS_URL` are removed: build a client with
  `WitnessClient::new(url)` and the URL you choose.
- **`WitnessClient` follows no redirect and caps response bodies.** It is
  built with `redirects(0)`: a 3xx is returned as `WitnessError::Status`, so
  a request never reaches a host the caller did not name. Every response body
  is read up to `witness::MAX_RESPONSE_BYTES` (1 MiB); a larger one is
  `WitnessError::TooLarge` (a new variant). An error body is read under the
  same cap and kept to 4096 characters in the error.

## 0.2.1

- **Fixed: COSE checkpoint claims are now deterministic CBOR.**
  `checkpoint_to_cose` (via `encode_checkpoint_claims`) wrote the claims
  map in insertion order (`kind, log_size, commitment, prev_size,
  prev_commitment, issued_at`), not the RFC 8949 §4.2.1 deterministic order
  the Python reference emits. It now sorts every map, at every depth
  (including a `consistency_proof`), by its keys' encoded bytes. The
  claims payload is byte-identical to the Python reference's.
- **Checkpoints signed before this fix stay valid for Python but need
  re-signing for TypeScript.** The Python verifier accepts either order. The
  TypeScript verifier (`cll-ts`) requires deterministic encoding and rejects
  statements this crate signed at 0.2.0 or earlier. Re-sign any that a
  TypeScript consumer must check. Nothing else about the statement changed.
- New cross-language vector `checkpoint-conformance-vectors/cose-vectors.json`:
  the signed claims bytes every producer must emit, and a reference statement
  every verifier must accept. Checked here (`tests/checkpoint_cose_vectors.rs`)
  and by the Python reference verifier.

## 0.2.0

- First release on crates.io, as `checkpointed-local-log` (library name `cll`).
- A signer interface for checkpoints, so a checkpoint can be signed by a key
  the crate never holds.
- A durable, file-backed MMR node store.
- The same content as the `rust-cll-v0.2.0` git tag. That tag's manifest
  still reads 0.1.0; the tag is not moved.

## 0.1.0 (git tag `rust-cll-v0.1.0`, not published)

- The MMR, checkpoints, range proofs, the store and witness registration,
  matching the Python reference through the shared conformance vectors.
