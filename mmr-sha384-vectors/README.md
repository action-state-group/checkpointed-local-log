# MMR_SHA384 vectors for draft-mih-scitt-checkpointed-local-log-05

Known-answer vectors for MMR_SHA384, the log hash of the CNSA 2.0 profile of
CLL -05 (section "The Log Structure"): the MMR of
draft-ietf-scitt-receipts-mmr-profile-01 with H = SHA-384 and 48-byte node
values. The posted -01 registers only MMR_SHA256; the working group's current
copy adds MMR_SHA384 to the COSE Verifiable Data Structure Algorithms registry,
and no posted version carries it yet. CLL -05 makes no registration for it. IANA has not
assigned the value, so `identifier` is the name and `registry_value` is that
copy's `TBD_3` (profile commit `4bfcd0134723404bf4ae7adc9caf32aa5610d492`), a
string; replace it when IANA assigns the integer.
`log.commitment_sha256` is the payload-binding digest of the commitment,
which stays SHA-256 for an MMR_SHA384 log. The Go and Rust libraries build an MMR_SHA384 log (Go's checkpoints over a log of
these entries are in `../cnsa2-log-vectors/`; Rust checks these vectors in
`rust/checkpointed-local-log/tests/mmr_sha384_vectors.rs`). The CNSA 2.0 checkpoints over
this log from an independent generator are in `../cll-03-signature-vectors/`.

| | |
|---|---|
| MMR | draft-ietf-scitt-receipts-mmr-profile-01, python blocks as posted (`../mmr-profile-01-vectors/mmr01_profile.py`) |
| H | SHA-384, COSE algorithm -43 (RFC 9054) |
| Node value size | 48 bytes |
| Entries | the entries of `../mmr-profile-01-vectors/` log `wg-mmr39`: entry n is n as 8-byte big-endian, n = 0..20 |

## Files

```
generate.py   deterministic generator and reference verifier; --check verifies every committed byte
vectors.json  the vectors
SHA256SUMS    digest of vectors.json
```

Run it from the repository root, with Python 3.9 or later and the standard
library only:

```
python3 mmr-sha384-vectors/generate.py --check
```

`generate.py` loads the -01 blocks a second time and binds their
`hashlib.sha256` to SHA-384. No block is edited. As a check on that binding,
every run also rebuilds the log with SHA-256 and fails unless it equals
`wg-mmr39` of `../mmr-profile-01-vectors/` node for node.

## Conventions

- `leaf_value` is SHA-384(0x00 || pos || SHA-384(ts-leaf-data) ||
  entry-digest), with empty ts-leaf-data. Node values are
  SHA-384(pos || left || right).
- entry-digest is SHA-384 of the entry, 48 bytes (Section 4.1 of -01: H of
  the entry bytes).
- The commitment is the concatenation of the accumulator's peaks, 48 bytes
  each. MMR(39) has three peaks, so the commitment is 144 bytes.
- Proof encodings are those of -01 Sections 5 and 7, in deterministic CBOR.

## Cases

The log `sha384-mmr39` records 21 leaves (MMR size 39), its nodes, its
accumulator and commitment, an inclusion proof for every leaf, and a
consistency proof from every earlier size to 39. The generator verifies each
one with its reference verifier.

`negatives` mixes material of the SHA-256 log (the same entries under
MMR_SHA256) into a SHA-384 check. `expect` is the first code the reference
verifier returns. Element sizes are checked first (`node-size`), then whether
the proof reaches the trusted accumulator (`inclusion-mismatch`,
`consistency-mismatch`).

| id | expect |
|---|---|
| `fail-mixed-accumulator-1-sha256` | node-size |
| `fail-mixed-path-element-sha256` | node-size |
| `fail-sha256-trusted-accumulator-2` | node-size |
| `fail-sha384-tampered-path` | consistency-mismatch |
| `fail-sha256-leaf-under-sha384` | node-size |
| `fail-sha256-inclusion-proof-under-sha384` | node-size |
| `fail-sha384-tampered-leaf` | inclusion-mismatch |
| `fail-sha384-supplied-leaf-wrong-entry` | inclusion-mismatch |
| `fail-sha384-supplied-leaf-wrong-index` | inclusion-mismatch |

The last two carry `entry_digest`. A check of such a case computes the leaf
value from `entry_digest` and `index`; the `leaf_value` beside it is what a
presenter supplies, and reaches the accumulator. Index 38 is a peak, so its
path is empty and `included_root` returns the value it is given: a verifier
that takes the supplied one accepts both.

The Go, Python and Rust tests read these two cases. The TypeScript library
builds and persists no SHA-384 log, and its tests read none of these vectors;
its test of the same property uses the SHA-256 log.
