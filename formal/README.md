<!-- SPDX-License-Identifier: Apache-2.0 -->
# Lean model of the Checkpointed Local Log

A Lean 4 model of the log, its checkpoints and the extension relation of
`draft-mih-scitt-checkpointed-local-log-04` (`../spec/`), for issue #271: to
state exactly what "between checkpoint C1 and checkpoint C2 the log grew
validly, and every entry added satisfies P" means, so that a later proof has a
fixed statement to establish.

This is Phase 1 of that issue. It contains no proof system and no code that
runs on a log.

## Build

```sh
cd formal
lake build
```

The toolchain is pinned in `lean-toolchain` (Lean 4.37.0); `elan` installs it.
There are no dependencies beyond Lean itself.

To list the axioms a theorem rests on:

```sh
printf 'import CLL\n#print axioms CLL.Extends.trans\n#print axioms CLL.consistency_sound\n' \
  | lake env lean --stdin
```

Neither lists `sorryAx`.

## What is proved

| Theorem | Statement |
|---|---|
| `Extends.trans` | If `c2` extends `c1` and `c3` extends `c2`, then `c3` extends `c1`. |
| `consistency_sound` | If `c1` and `c2` have one log identity, each commits some log, and a consistency proof from `c1` to `c2` verifies, then `c2` extends `c1`. |
| `consistency_prefix` | The same, as a statement about the two logs: the later one starts with the earlier one. |
| `interval_unique` | Two checkpoints fix the entries between them. |
| `Target.holdsOver` | A target with result `true` gives `HoldsOver`. |

`Target` (in `CLL/Interval.lean`) is the statement for Phase 2. It is a
definition; nothing in this directory proves it for any log.

## Assumptions

The hash functions are axioms, as the issue asks:

- `Digest` is an opaque type; `leafHash` and `nodeHash` are opaque functions.
- `leafHash_inj` and `nodeHash_inj` state that they are injective. This is
  collision resistance idealised: SHA-256 is not injective, and the theorems
  say nothing about an adversary who finds a collision.
- `leaf_ne_node` states that a leaf value is never a node value. In the draft
  this rests on the pre-image lengths (73 and 72 bytes) and the leading 0x00.

The byte encodings (CBOR, COSE, the 8-byte big-endian position, the
`SHA-256("")` in the leaf pre-image) are not modelled.

## Definitions and the text they model

"CLL" is `draft-mih-scitt-checkpointed-local-log-04`. "Profile" is
`draft-ietf-scitt-receipts-mmr-profile-01`, by the section numbers that
`../mmr-profile-01-vectors/README.md` gives; the profile text itself was not
re-read for this model.

| Lean | File | Models |
|---|---|---|
| `Entry`, `Hash`, `Digest` | `MMR.lean` | CLL "The Log Structure": an entry is a 32-byte digest; node values are SHA-256 values |
| `leafHash pos entry` | `MMR.lean` | CLL "The Log Structure": `SHA-256(0x00 \|\| pos \|\| SHA-256("") \|\| entry)`; profile `leaf_value` (Section 4, 4.3) with empty ts-leaf-data |
| `nodeHash pos a b` | `MMR.lean` | Profile `hash_pospair64` (Section 9.2, 9.2.1) |
| `Tree`, `Tree.hash`, `Tree.height` | `MMR.lean` | A peak and the nodes below it, each with the position its value commits |
| `Mmr` (`size`, `peaks`) | `MMR.lean` | The log state: `size` is the MMR size, the checkpoint's `log_size`; `peaks` are the peaks, lowest first |
| `mergeInto`, `Mmr.append` | `MMR.lean` | Profile `add_leaf_hash`, with the leaf stored at position `size + 1` (profile Section 9.1; CLL "The Log Structure": "`i` is the log size before the append") |
| `Mmr.accumulator` | `MMR.lean` | CLL "Commitment Encoding": the peak values, tallest first; profile Section 7 |
| `build es` | `MMR.lean` | The log holding the entries `es`, appended in order |
| `sizeN n` | `MMR.lean` | The log size of a log of `n` entries; checked against `3 → 4`, `7 → 11`, `21 → 39` of `../cll-02-vectors/` |
| `LogId` | `Checkpoint.lean` | CLL "Checkpoint Registration": the pair (`iss`, `sub`) |
| `Checkpoint` | `Checkpoint.lean` | CLL "The Checkpoint": `log_size` and `commitment`, with the log identity |
| `Commits c m` | `Checkpoint.lean` | `c` carries the size and the accumulator of the log state `m` |
| `Extends c1 c2` | `Consistency.lean` | Issue #271 "valid extension"; CLL "Checking a Checkpoint", step 8: "the log at `log_size` extends the log at `prev_size` without modification" |
| `Step`, `climb` | `Consistency.lean` | Profile `included_root` (Section 6.2) |
| `ConsistencyProof`, `Verifies` | `Consistency.lean` | CLL "Consistency Proof"; profile `consistent_roots` (Section 8.1.1). See the next section |
| `IsInterval c1 c2 x` | `Interval.lean` | Issue #271: the entries added between the two checkpoints |
| `HoldsOver P c1 c2` | `Interval.lean` | Issue #271: "the log grew validly, and every entry added in that interval satisfies predicate P" |
| `Predicate`, `PublicInputs`, `Target` | `Interval.lean` | Issue #271: the public journal `(L, C1, C2, digest(P), result)` and what a proof with it establishes |

## Where the model differs from the text

- **The MMR is a forest of trees, not a node array.** The profile stores
  nodes in a flat array and computes with indices. The model keeps each peak
  as a tree and merges two peaks of equal height, which is what the loop of
  `add_leaf_hash` does. That the two agree is checked only for log sizes
  (`sizeN`), since node values are opaque.
- **The consistency check accepts more than the profile's.** In the profile
  the position and side of each path step come from index arithmetic, the
  paths below the split must reach one value, and the result with the
  right-peaks must equal the later accumulator. Here a `Step` states its own
  position and side, and a proof verifies when every peak of the earlier
  accumulator climbs to some peak of the later one. A proof the profile
  accepts gives one this model accepts, by taking the same siblings with the
  positions and sides the profile derives. That step is an argument in this
  README, not a Lean proof. So `consistency_sound` covers the profile's check
  only through it.
- **`consistency_sound` assumes each checkpoint commits some log.** A
  consistency proof holds node values only, so no entries can be recovered
  from it. The theorem says: given logs behind both checkpoints, a verifying
  proof makes the earlier log a prefix of the later one.
- **Extension is not tied to adjacent checkpoints.** The draft checks each
  checkpoint against its predecessor (`prev_size`, `prev_commitment`).
  `Extends` relates any two checkpoints of a log; `Extends.trans` chains the
  adjacent steps.

## Not modelled

- Receipts, `cll-continuity`, `iat` and Counting Receipts (CLL "Receipt
  Requirements", "Counting Receipts"). The issue lists them for Phase 1.
- Signatures, key identifiers, `issued_at`, `cadence`, `leaf_count`.
- The equivalence of the tree model with the profile's index arithmetic
  (`index_height`, `peaks`, `inclusion_proof_path`, `consistent_roots`).
- How a predicate's digest is computed.
