# SHA-384 MMR vectors (scaffolding)

Known-answer vectors for the MMR of draft-ietf-scitt-receipts-mmr-profile-01
with H = SHA-384, as a CNSA 2.0 log would use it. Section 3 of -01 lets
another specification register a value with a different H. The table below
gives the values that would need.

**Status: scaffolding.** No registered or proposed identifier exists for a
SHA-384 MMR yet, and no CLL text defines one. `identifier` in `vectors.json`
is the placeholder `PLACEHOLDER-MMR-SHA384`. No implementation reads these
vectors yet.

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

## Not yet here

Checkpoint vectors (a CNSA 2.0 checkpoint signed with ML-DSA-87 over a
SHA-384 log, and its negatives) depend on how CLL names and signals the hash.
They follow once that is decided.
