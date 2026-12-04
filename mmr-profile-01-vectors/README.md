# Vectors for draft-ietf-scitt-receipts-mmr-profile-01

Known-answer vectors for leaf values, node values, accumulators, inclusion
proofs and consistency proofs under the MMR profile -01, verifiable data
structure MMR_SHA256. They are generated from the draft's own python blocks
as posted, **without importing any of this repository's implementations**,
so the four implementations are checked against them rather than producing
them.

| | |
|---|---|
| MMR profile | [`draft-ietf-scitt-receipts-mmr-profile-01`](https://www.ietf.org/archive/id/draft-ietf-scitt-receipts-mmr-profile-01.txt), posted 2026-11-29, `.txt` SHA-256 `5d8e56915bc1598adae6104cda7346871afe1a0eea352e56275a37c3638f0116` |
| Working group repository | [`ietf-wg-scitt/draft-ietf-scitt-receipts-mmr-profile`](https://github.com/ietf-wg-scitt/draft-ietf-scitt-receipts-mmr-profile), tag `draft-ietf-scitt-receipts-mmr-profile-01` = `674e251f251bda638e807d44cb2f7dd81033c824` |
| RFC 6962 companion | [`data-fidelity-register/spec`](https://github.com/data-fidelity-register/spec) tag `v0.2.1` = `5345122d5e2ba62d24e78e69e611569c48768ef1`, `conformance/merkle-vectors.json` |

## Files

```
mmr01_profile.py  the -01 python blocks, transcribed from the posted text with no change
generate.py       deterministic generator; --check verifies every committed byte
vectors.json      the vectors
SHA256SUMS        digest of vectors.json
```

`generate.py` also writes the pinned copies the Go and TypeScript tests read
(`go/mmr/testdata/mmr01_vectors.json`, `ts/test/testdata/mmr-profile-01-vectors.json`),
and `--check` fails if either differs from `vectors.json` by a byte. Standard
library only.

```
python3 mmr-profile-01-vectors/generate.py --check
```

Three optional checks compare against the primary sources; each takes a
local copy of the named file:

```
python3 mmr-profile-01-vectors/generate.py --check \
  --check-posted draft-ietf-scitt-receipts-mmr-profile-01.txt \
  --check-wg     known-answers.json \
  --check-dfr    merkle-vectors.json
```

| flag | file | checks |
|---|---|---|
| `--check-posted` | the posted -01 `.txt` | its SHA-256, and that the python blocks extracted from it equal `mmr01_profile.py` byte for byte |
| `--check-wg` | `tools/known-answers.json` of the WG repository at the -01 tag | all 39 node values of `wg-mmr39`, every inclusion path and implied peak (leaf and interior nodes), and every accumulator and consistency path in that file |
| `--check-dfr` | DFR v0.2.1 `conformance/merkle-vectors.json` | the sorted leaves and the RFC 6962 root of every `dfr-*` log |

Every run also reproduces the four leaf values of the draft's Appendix A and
recomputes each RFC 6962 root independently; it fails on any difference.

## What each value is, with the -01 section that defines it

| field | definition |
|---|---|
| `leaf_value` | `SHA-256(0x00 \|\| pos \|\| SHA-256(ts-leaf-data) \|\| entry-digest)`, `pos` = index + 1 as 8 bytes big-endian (Section 4, `leaf_value` Section 4.3) |
| `index` | zero-based MMR node index; a leaf's index is the MMR size before it is appended (Section 2, Section 9.1) |
| `entry_digest` | SHA-256 of the entry bytes (Section 4.1, "other applications") |
| `nodes` | every node value in index order; interior nodes are `SHA-256(pos \|\| left \|\| right)` (Section 9.2, `hash_pospair64` Section 9.2.1), appended by `add_leaf_hash` (Section 9.1) |
| `peaks`, `accumulator` | the peak indices and their node values, descending height (`peaks` Section 10.2; accumulator Section 7) |
| `commitment` | the accumulator concatenated: the detached payload of a receipt of consistency (Section 7), and CLL's `commitment` claim |
| `root` | only when the accumulator has one peak: that peak |
| `inclusion_path`, `peak` | `inclusion_proof_path` (Section 5.1) and the peak `included_root` (Section 6.2) computes from it |
| `inclusion_proof_content` | deterministic CBOR `[index, inclusion-path, ? ts-leaf-data]`, ts-leaf-data omitted when empty (Section 5); `inclusion_proof` is its `bstr .cbor` wrapping |
| `consistency_paths`, `right_peaks` | `consistency_proof_paths` (Section 7.1) and the target peaks no path reaches; `consistent_roots` (Section 8.1.1) is run on each and must return the target accumulator |
| `consistency_proof_content` | deterministic CBOR `[tree-size-1, tree-size-2, consistency-paths, right-peaks]` (Section 7); `consistency_proof` is its `bstr .cbor` wrapping |

CBOR is deterministically encoded (RFC 8949 Section 4.2.1).

## Logs

| name | entries | MMR size | peaks | root (MMR -01) | RFC 6962 root (DFR) |
|---|---|---|---|---|---|
| `wg-mmr39` | 21 | 39 | 3 | — | — |
| `appendix-a-ts-empty` | 5 | 8 | 2 | — | — |
| `appendix-a-ts-010102030405060708` | 5 | 8 | 2 | — | — |
| `dfr-leaves_0` | 0 | 0 | 0 | — | `e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855` |
| `dfr-leaves_1` | 1 | 1 | 1 | `59a63ced2c52e01dfab6abff9bdc64b440708f9ea3db9e024e7a4af63229b041` | `d03d7ad27b7535db4194fc709ea2254bead6d0ecc8f6b72869eda7ae7f33a6a1` |
| `dfr-leaves_2` | 2 | 3 | 1 | `541cb8a01fa2e93136a0d9a3aeec35802e5cc3bc7457fad3d236459ce24343fe` | `14f81889e7730a490211ac29cb79c6bbc44cfe7c54e87d23f814a81bbbcddbcc` |
| `dfr-leaves_3` | 3 | 4 | 2 | — | `bdbf9c3c947b024b47fb1034df61deae4a78f7dbbeb1de5ce457e0ecbb9fa2b0` |
| `dfr-leaves_4` | 4 | 7 | 1 | `439e0de0efc221c107f8908342304d65665c27ecbff349feadebe9e314c3b453` | `29b7a200d385524129a1e61ff7da3b6769d24b5528c022c513c9ac02131067ae` |
| `dfr-leaves_5` | 5 | 8 | 2 | — | `23fdf9ddbaf460d8f95c63d3638df8df99fa03fe1fcc98e33851622e6f350e21` |
| `dfr-duplicate_seals` | 3 | 4 | 2 | — | `6b20a88f8302ed64c4d7bc2530dc4797f038c286420eed15e21834793892eeb4` |

- `wg-mmr39`: entry n (n = 0..20) is n as 8 bytes big-endian, ts-leaf-data
  empty. These are the inputs of the WG repository's known answers, and
  `--check-wg` confirms every value it records.
- `appendix-a-*`: the Appendix A entry `content-1` five times, at indices
  0, 1, 3, 4 and 7. The leaves at 0 and 7 are the Appendix A values; all five
  differ because each leaf commits its position. The second log gives every
  leaf the Appendix A ts-leaf-data, so its inclusion proofs carry the third
  element.
- `dfr-*`: entry k is the UTF-8 hex string of the k-th seal of the DFR
  vector of the same name, in DFR's sorted order. These are exactly the bytes
  DFR hashes as its RFC 6962 leaf input, so one set of inputs gives both
  roots. The MMR has one root only when the leaf count is a power of two;
  otherwise the commitment is the accumulator. In `dfr-duplicate_seals` the
  two equal entries get different leaf values, again because of position.

## Worked leaf and root: `dfr-leaves_4`

The four DFR seals, sorted, as entries; ts-leaf-data empty.

| index | entry-digest = SHA-256(UTF-8 seal hex) | leaf value |
|---|---|---|
| 0 | `3b7d2b83e4a3aa65ee99893ec2ab8ded092b1e4a0395f2b4fd4bc97840c909e1` | `5ccf697d777ac8a9394606c644af113c7b9c214aaa1ea4a8585afc4cccb5c5e4` |
| 1 | `a398183ab02c54e6530cd055c08c6a3b698511fec438e48172896048236b6cec` | `d0f2d55b0ba8957bf3854e0b66289261ca9a9202a2d6ae163bb6f7c17c0188a4` |
| 3 | `0ccc1c083dc6acb944e156358f50821da717735e94baf7bde90f2b94d38dbfb7` | `57b9779786d5215749c3ea5d538b684cf795242b0f9d245e2e7f6b824a643035` |
| 4 | `8956e1dcb34b8efc13e9ecc9bd0d8b4b4f110d55ee6f497208969ef5e97d442f` | `8d8941e1fda326552e8a2ed252caf4dee49e8fb46b66a2cb790077bf8910fb86` |

Interior nodes: index 2 = `SHA-256(be64(3) || leaf0 || leaf1)` =
`26f6cef43e8947d2a25d631b3e29e29bf7485bb75ad7cbdf80b5e1355b7cc670`;
index 5 = `SHA-256(be64(6) || leaf3 || leaf4)` =
`3cacf3a896bc2129e33479e475b085af8e745252ab1ee260fb1510d6fafca0f8`;
index 6 = `SHA-256(be64(7) || node2 || node5)` =
`439e0de0efc221c107f8908342304d65665c27ecbff349feadebe9e314c3b453`, the root
of MMR(7). The inclusion proof of the leaf at index 0 is the index, then the path
[leaf1, node5]:

```
8200825820d0f2d55b0ba8957bf3854e0b66289261ca9a9202a2d6ae163bb6f7c17c0188a458203cacf3a896bc2129e33479e475b085af8e745252ab1ee260fb1510d6fafca0f8
```

## CLL

A Checkpointed Local Log entry is the profile's entry-digest, and a CLL leaf
has empty ts-leaf-data, so a CLL whose entries are the `entry_digest` values
of a log builds exactly that log, and its `commitment` claim is the log's
`commitment`. Each implementation's test appends `leaf_value(size, ts,
entry_digest)` with its own `add_leaf` and compares every field:

| implementation | test |
|---|---|
| Python | `python/tests/checkpoint/test_mmr01_vectors.py` |
| Rust | `rust/checkpointed-local-log/tests/mmr01_vectors.rs` |
| Go | `go/mmr/profile01_vectors_test.go` |
| TypeScript | `ts/test/mmr-profile-01-vectors.test.ts` |
