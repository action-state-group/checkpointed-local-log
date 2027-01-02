# CLL checkpoint conformance vectors

Byte-pinned `CheckpointRecord` signing bodies, digests, and Ed25519
signatures for Go, TypeScript, Rust, and any other CLL implementation to
consume. The Python `cll.checkpoint.emit.CheckpointRecord` implementation is
the reference that generated the expected values; the test suite
regenerates and verifies every vector against it.

This is the checkpoint-layer sibling of `mmr-conformance-vectors/` (which
pins the MMR roots and proofs these checkpoints commit to) and
`commitment-conformance-vectors/` (which pins the MMRIVER-conformant
peak-list encoding). Together the three sets pin every byte a cross-language
CLL implementation must reproduce: leaves and roots, the external commitment
encoding, and the signed checkpoint record that wraps a root.

## Fixture and conventions

- `signing_key_seed_hex` is a deterministic 32-byte Ed25519 fixture seed
  (`0x07` repeated) -- not a real credential. Ed25519 signing is fully
  deterministic (RFC 8032): the same seed and message always produce the
  same signature bytes in any conformant implementation, so `signature`
  below is a genuine cross-language pin, not merely a self-consistency
  check.
- `key_id` is the raw 32-byte Ed25519 public key derived from that seed,
  hex-encoded -- the same value `CheckpointRecord.key_id` and
  `verify_checkpoint_signature_offline`/`verify_signature_offline` expect.
- `root`/`prev_root` and the chained case's `consistency_proof` are reused
  verbatim from `mmr-conformance-vectors/vectors.json`'s `root-2-leaves`,
  `root-7-leaves`, and `consistency-2-to-7-leaves` cases (leaf identity seed
  `asg-ledger-mmr-vector-leaf-{seq}`, `seq` 1..7) -- the same 7-leaf MMR
  fixture the MMR vectors already pin, so a consumer that has those roots
  right needs nothing new to reproduce these checkpoints.
- `digest_hex` = `sha256(signing_body_utf8).hexdigest()` where
  `signing_body` is the canonical JSON (`sort_keys=True,
  separators=(",", ":")`) of `{v, kind, log_id, mmr_size, root, prev_size,
  prev_root, key_id, timestamp}` -- this is the value a Transparency Service
  registers and the value `signature` is computed over (its ASCII bytes).
  `kind` here is `mmr_checkpoint`, while the signed COSE claims say
  `cll-checkpoint`: a signing body filled from the claims gives another hash.
- `entry_digest_hex` = `sha256(canonical_json(to_dict())).hexdigest()` --
  the digest of the FULL persisted record (adds `signature`, omits nothing),
  what a checkpoint's own ledger stamp commits to.
- `signature` is the hex Ed25519 signature over `digest_hex`'s ASCII bytes.

## Wire forms

Draft -05 ("Commitment Encoding", "Consistency Proof") writes `commitment` as
the peaks concatenated and `consistency_proof` as the MMR profile's array, and
all four libraries emit that form. The -01 form, a bstr wrapping a CBOR array
of peaks with a map-shaped proof, is read by name only: a default verifier
answers `earlier-form` for it. The sets here are:

- `cose-vectors.json`: `cose_hex` and `claims_hex` are the -05 form;
  `pre02_cose_hex` is the -01 form.
- `receipt-vectors.json`: its checkpoint statement is the -05 form (the
  `cose_hex` of `checkpoint-first-2-leaves`).
- `outcome-vectors.json` and `ed25519-vectors.json`: the -01 form, except the
  zero-length commitment of the empty-log cases and the "header out of
  deterministic order" statement built from `cose-vectors.json`'s `cose_hex`.
  A verifier of the -05 form only refuses their grown and non-empty -01
  statements under check 4; use `cose-vectors.json` and
  `../cll-03-signature-vectors/` for it.

In the -05 form, `consistency_proof` is a byte string holding the MMR
profile's CBOR array. In the -01 form it is a map: `size_a` and `size_b` are
`prev_size` and `log_size`; `old_peaks` and `new_peaks` are the accumulators at
those sizes, tallest first; `witness` has one path for each old peak, the
sibling values that the MMR profile's `included_root` carries from that peak to
the peak of the new accumulator that contains it (an empty path when it is
still a peak). The bagged roots of `old_peaks` and `new_peaks` must be those of
`prev_commitment` and `commitment`. A bagged root is the peaks folded from the
right with sha256(right || left), as in
[`../mmr-conformance-vectors/README.md`](../mmr-conformance-vectors/README.md);
it is also the signing body's `root`. The statements of
`outcome-vectors.json`'s `entry_hashes` have `log_size` 1, so their `root` is
the one peak.

The witness entry hash (`entry_hashes`, and `entry_hash_hex` of
`receipt-vectors.json`) is SHA-256 of the 32 bytes of the checkpoint record's
`digest_hex`, that is SHA-256(SHA-256(signing body)); the signing body is the
one under "Fixture and conventions", with `timestamp` the signed `issued_at`
text. It is this repository's witness interface; draft -05 defines no witness.

The signing body is one JSON text in every library: keys sorted, no space
between tokens, and ASCII only. A character outside U+0020 to U+007E is escaped
(`\b`, `\t`, `\n`, `\f`, `\r`, or `\uxxxx` in lowercase hex for each UTF-16 code
unit, so a surrogate pair above U+FFFF, and `\u007f` for DEL); `"` and `\` take
a backslash; `&`, `<`, `>` and `/` are written as themselves. It is what
Python's `json.dumps(sort_keys=True, separators=(",", ":"))` writes. The
`log name` cases of `entry_hashes` hold one such name each.

## Files and use

- `cose-vectors.json` pins the COSE_Sign1 wire form of both cases below,
  signed with the same seed. `claims_hex` is the signed claims payload, a CBOR
  map in RFC 8949 section 4.2.1 deterministic order: every producer MUST emit
  exactly these bytes. `cose_hex` is the Python reference's whole statement:
  every verifier MUST accept it. The protected header is not pinned across
  producers (its map order is each COSE library's own), so a producer's own
  statement is checked by verifying it and comparing its payload with
  `claims_hex`. `pre02_cose_hex` is the same checkpoint in the -01 claims form (a CBOR array of peaks, a map-shaped consistency proof) with the pre-02 per-checkpoint `sub` `<log>#<size>`; each library's named read of the earlier form accepts it, its default verifier answers `earlier-form`, and no producer emits it. `reference_verifier.py` regenerates both byte-for-byte;
  `rust/checkpointed-local-log/tests/checkpoint_cose_vectors.rs` checks the Rust crate.

- `encoding-vectors.json` is one well-signed Ed25519 checkpoint written in
  other encodings (draft -06, "The Checkpoint"). Each is signed over the bytes
  it holds. A checkpoint-outcome function answers `expected` with no key list;
  a wire-form verifier, given `public_key_hex`, accepts exactly the `verified`
  controls. `generate_encoding.py` writes the file; `--check` fails when it is
  out of date.

- `vectors.json` contains 2 cases: `checkpoint-first-2-leaves` (a log's
  first checkpoint, `prev_size=0`, no consistency proof) and
  `checkpoint-chained-2-to-7-leaves` (a second checkpoint chained from the
  first via the MMR consistency proof bridging `size_a=3` to `size_b=11`).
- `ed25519-vectors.json` pins how a verifier decides Ed25519 signatures on
  checkpoints and receipts, including inputs that platform libraries
  accept but a verifier must refuse because they need no private key.
  `ed25519_cases` are raw `(public_key, message, signature)` triples and
  `cose_cases` are whole checkpoint statements whose `kid` is the key. A
  verifier refuses A or R that is not a canonical encoding (y >= p, or x = 0
  with the sign bit set) or is of small order, and S >= L, and checks the
  cofactorless equation `[S]B = R + [k]A`. The `mixed-order A` cases (a key
  `aB + T` with a small-order `T`, signed by the holder of `a` with a
  challenge `k` that is a multiple of 8) must verify. For other `k`,
  `[k]T` is not the identity and the cofactorless check fails, so such a key
  is not usable in general.
  `generate_ed25519.py` writes the file with plain RFC 8032 arithmetic, so
  it depends on none of the verifiers it tests; `--check` fails when the
  file is out of date.
- `receipt-vectors.json` pins which witness receipts a receipt verifier
  accepts: COSE Receipts over the entry hash of `checkpoint-first-2-leaves`
  (the tree leaf is the RFC 9162 leaf, SHA-256(0x00 || entry hash)),
  signed by a fixture authority key, each with the `tree_size` and
  `leaf_index` a holder stores. Every CLL receipt verifier (Go
  `witness.ReceiptVerifier`, Python `ReceiptVerifier`, TypeScript
  `ReceiptVerifier`) decides each case as `accept` says, which is how
  agent-action-capsule's `VerifyCOSEReceipt` decides it since
  agent-action-capsule#523 as far as the encoding rule goes (in its `go/v0.19.0`;
  `go/v0.18.0` still accepts an undefined payload; neither release accepts alg
  -19, which the `-19` cases here add): a tag-18 COSE_Sign1 whose message, protected
  header and each inclusion-proof blob are one CBOR item under the receipt
  encoding rule of the AAC interop profile v1 §6.2.2 (definite lengths,
  shortest arguments, no repeated key, integer or text keys, valid UTF-8,
  integers from -2^63, no float, no simple value but false, true and null,
  no tag but the outer 18, at most 16 levels, the outer tag not counted; map
  order is not checked),
  with a detached (null) payload, protected `vds` 1 and `alg` EdDSA (-8) or Ed25519 (-19), `crit`
  naming only present, understood labels, and 1 to 16 inclusion proofs that
  all decode and fit their tree, one of which rebuilds the root the
  signature covers. A holder also refuses a receipt whose stored position is
  not that proof's. Python checks the encoding rule, that `vds` is an
  integer, and `crit` before `cll.ed25519.verify_receipt`, which is
  scitt-cose's `verify_receipt`: that alone decodes a proof blob leniently,
  admits tags, floats and simple values elsewhere in the receipt, and reads
  `vds: true` as 1.
  `generate_receipts.py` assembles the receipts byte by byte, so it depends
  on none of the verifiers it tests; `--check` fails when the file is out of
  date. `go/witness/testdata/receipt-vectors.json` is a pinned copy.
- `outcome-vectors.json` pins what each library's checkpoint-outcome function
  (Python `checkpoint_outcome`, TypeScript `checkpointOutcome`, Rust
  `checkpoint_outcome`, Go `checkpoint.StatementOutcome`) says about a
  statement under a key list: `verified`, `no-covering-key`,
  `signature-invalid`, `malformed`, `earlier-form` (it would verify, but its
  claims are in the draft -01 form, which draft -06 does not define) or
  `claims-not-deterministic` (the signature
  holds under a covering key, but the claims map is out of key order and that is
  the only fault; without a covering key, or with a bad signature, it is
  `malformed`). A case's `keys` is `null` when no key
  list is given, so an Ed25519 statement is checked under its own `kid`, and
  `[]` when the list is empty, so nothing is trusted. Each library's verifier
  accepts a statement exactly when its outcome is `verified`. A
  `claims-not-deterministic` case carries `rust_0_2_0_order`, which each
  library's detail function (Python and Rust `checkpoint_outcome_detail`,
  TypeScript `checkpointOutcomeDetail`, Go `StatementOutcomeDetail`) returns
  beside the outcome: true when the claims' key order is one the Rust crate
  0.2.0 (and 0.1.0) wrote, the six claims in the order `kind`, `log_size`,
  `commitment`, `prev_size`, `prev_commitment`, `issued_at`, then `cadence` and
  `consistency_proof` when given, else false. Every other outcome is false and
  its case carries no field. The cases cover the four orders and orders that
  are not (an unknown claim appended, `cadence` first, the proof before
  `cadence`, two claims swapped, a reversed order, the proof's own members out
  of order). It says the order matches, not which software wrote the statement.
  `order_only_fields` holds, for each statement some case names
  `claims-not-deterministic`, the claims that same detail result returns for it
  as signed (`issued_at` is the signed text, with its offset, trailing zeros and
  digits past the ninth); every other outcome returns none.
  `signed_fields` holds what its reader returns for an `alg` -19 statement
  with no key list. `cadence` holds what the reader returns for that claim:
  its value, that it is present but invalid, or neither. `entry_hashes` holds
  the witness entry hash of statements whose `issued_at` a UTC re-formatting
  would change, and of the `log name` statements (Go, Python, Rust and
  TypeScript derive it). The TypeScript browser
  entry takes Ed25519 keys only and reports a readable ML-DSA statement as
  `no-covering-key`. `generate_outcome.py` writes the file, signing most
  statements with a fixed seed and taking the others from
  `go/witness/testdata/checkpoint_key.json`, `cose-vectors.json` and
  `mldsa-unordered-header.json`; `--check` fails when the file is out of date.

  Two groups of claims forms. The statements are in the current form (each
  commitment its peaks concatenated, the consistency proof a byte string), and
  every rule that does not depend on the form is pinned on them. The cases
  about the draft -01 form (an array of peaks, a map-shaped proof) hold the
  rules of that form alone: the proof map's members, its empty and null paths
  and negative sizes, the shortest heads of a commitment array, and the empty
  log's empty array. They are built from `earlier-form-statements.json`, frozen
  statements no writer makes any more.

  The `empty log` cases are statements of size 0: every library verifies the
  zero-length commitment (draft -04, "Commitment Encoding") and the -01 form's
  `h'80'`, and refuses a null commitment, a peak in the commitment, a non-empty
  previous commitment and a size above 0 with a zero-length commitment.

  Every CBOR map of a statement has integer or text keys and repeats none
  (the map key rule of draft -05, Section 4): cases put a byte string, float, boolean or
  array key and a repeated integer or text key in the protected header, the
  unprotected header, the CWT claims and a map nested in a header value the
  verifier does not read (directly or in an array), each `malformed`; the
  controls (an integer key and the same text key) verify in every header map,
  the unprotected header included.

  The unprotected header is not signed and its contents never change the
  verdict. Every library reads it as sent, as an unknown claim's value is read
  (#294) but in any key order: a tag, a big integer no integer can carry, `undefined`, any simple
  value, an integer past 64 bits and a `crit` that names a label it holds are
  accepted and ignored, and so are a label this verifier does not read, a
  receipts label (394) and a countersignature (11, draft -01 Witnessing). Still
  refused: a map key that is not an integer or text or repeats, an argument,
  key or float not in its shortest form, an indefinite length, text that is not
  UTF-8, and nesting past 16 arrays, maps and tags, the header map counted (as in
  the protected header and the payload: 15 arrays in the map around a value
  verify and 16 are `malformed`). The libraries count a level when something is
  in it, so an empty array or map as a 17th level is accepted, which -06 allows
  (a verifier MAY reject a larger checkpoint). The draft -04
  form reads its unprotected header by -04's own rule, which this does not
  change.

  The cases pin one rule in all four libraries for what draft -04 leaves open
  or what they used to read differently:

  | Input | Rule |
  |---|---|
  | A claim the verifier does not know | Ignored. The whole claims map must still be deterministic CBOR (RFC 8949 Section 4.2.1): text claim names, integer or text keys at every level in bytewise order, none repeated, definite lengths, shortest integers and floats, valid UTF-8, at most 16 levels and 10,000 array elements and map entries. Inside an unknown claim's value a tag (its content one level deeper, not interpreted) and a simple value are allowed, except an extended simple value below 32; a known claim and the protected header take no tag and no simple value but false, true and null. A level is an array, map or tag around a value: 16 may hold a value, 17 may not. The 10,000 is on the sum of all array elements and map entries, and the same two limits apply to the protected header. The only NaN accepted is the half-precision `0x7e00` |
  | `issued_at` | An RFC 3339 `date-time` with a real calendar date, upper-case `T` and `Z`, seconds 00-59 and an offset of at most 23:59, whose UTC year is 0000-9999. This narrows RFC 3339: it is these libraries' restriction |
  | `cadence` | Never fails a checkpoint. An unsigned integer up to 2^53-1, 0 included, is returned; anything else is reported as present and invalid |
  | Statement size | At most 65,536 bytes for the whole COSE statement, a limit of these implementations rather than of the draft |
  | `crit` | Accepted when it is a non-empty array of labels that are all present and among 1, 2, 3, 4 and 15 |
  | A protected header label the verifier does not read | Ignored, unless it is one of the next row's |
  | Labels 5, 6, 7, 9, 11, 12 (IV, Partial IV, countersignatures); `typ` (16) that is not an unsigned integer or a `type/subtype` text (RFC 9596); any integer, label or value, outside int64 | `malformed`. Refusing those labels and integers is a restriction of these libraries |
  | A CWT claim besides `iss` and `sub`, `iat` included | Ignored (RFC 8392 Section 3), unless it holds an integer outside int64 |
  | A member of `consistency_proof` besides `size_a`, `size_b`, `old_peaks`, `witness` and `new_peaks` | Ignored |
  | `prev_commitment` | Required, a byte string, empty for the first checkpoint: zero bytes, not an encoded empty array |
  | `consistency_proof` sizes and paths | `size_a` equals `prev_size` and `size_b` equals `log_size`; each path is an array, empty or not, never `null` |
  | `iss`, `sub`, content type | Text strings, `iss` and `sub` non-empty. The content type may be left out, unless `crit` names it; one that is stated is `application/cll-checkpoint+cbor`, so any other value (`null`, a number, a text starting with U+FEFF) is refused. Refusing another stated content type, such as `application/cose`, is a restriction of these libraries (#493). `iss` and `sub` are refused for no character, and compared byte for byte (draft -06) |
  | COSE_Sign1 and commitment encoding | The tag, the array, each of its four items and the array a commitment holds have shortest-form heads |
  | `log_size`, `prev_size` | Below 2^50, the limit of these libraries' MMR code |
  | Protected header encoding, with or without a key list | Shortest integers, lengths and floats, definite lengths, no repeated label. A restriction of these libraries |
  | `alg` -19 with no key list | Verified under the key in `kid`, exactly as -8 |
  | Protected header map order | Not judged: the signature covers the bytes as sent |
- `reference_verifier.py` regenerates every case from `CheckpointRecord`
  plus the pinned seed and checks exact digest/signature match, and also
  checks the witness-receipt boundary: each case's `digest_hex` round-trips
  through scitt-cose's own `cll`-agnostic COSE Receipt build/verify path
  (`check_scitt_cose_receipt_interop`).

Run `python3 checkpoint-conformance-vectors/reference_verifier.py` in an
installed development environment. Rust, Go, and TypeScript consumers
should parse the JSON, reconstruct the record fields, and reproduce
`digest_hex`/`entry_digest_hex`/`signature` exactly -- see `rust/checkpointed-local-log/
tests/checkpoint_conformance_vectors.rs` for this crate's own pass over the same
file, including offline COSE-wire verification of the chained case, and
`rust/checkpointed-local-log/tests/scitt_cose_receipt_interop.rs` (`cargo test --features
python-interop-tests`) for the witness-receipt boundary check -- no Rust
scitt-cose verifier exists yet, so it drives that check by invoking this
same `reference_verifier.py` as a subprocess.

## Log id by `iss` and `sub`

`log-key-vectors.json` (made and checked by `generate_log_key.py`) gives the log id
and issuer of a checkpoint. A `sub` equal to `iss` (or the pre-02 `<iss>#<size>`) gives
`iss`; every other `sub` gives `iss`, U+001F, `sub`. No character is refused, so two
logs can give the same id: compare `(issuer, log id)`, which cannot. Each pair in
`different_logs` is two logs. The id alone keeps apart the logs of one producer for a
caller that does not read the issuer. A witness may key a `<iss>/logs/<N>` log by its
`sub` alone, so never compare a witness's log key with this id without a mapping. These
libraries therefore do not accept such a witness's Receipt for a `<iss>/logs/<N>`
checkpoint.

JSON checkpoint records and the signing projection name a log by its log id alone, so
they do not tell apart two logs of one id, which is possible only where an `iss` holds
U+001F. A projection, or a receipt over it, of one matches the other only when one key
signs both. The checks that link a checkpoint to its predecessor allow a change of key
and do not tell them apart either: there only a trust policy that leaves out the other
log's key does.

## Later forms

`later-form-vectors.json`: what the outcome function says about a statement whose protected
header states the content type of a later checkpoint form, `application/cll-checkpoint-v` and a
whole number from 2. The Python, Go and TypeScript libraries read it; the Rust crate does not
know later forms yet. `generate_later_form.py` writes it (`--check` to verify).
