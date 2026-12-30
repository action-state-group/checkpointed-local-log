<!-- SPDX-License-Identifier: Apache-2.0 -->
# Lean model of the Checkpointed Local Log

A Lean 4 model of the log, its checkpoints and the extension relation of
`draft-mih-scitt-checkpointed-local-log-04` (`../spec/`), for issue #271: to
state exactly what "between checkpoint C1 and checkpoint C2 the log grew
validly, and every entry added satisfies P" means, so that a later proof has a
fixed statement to establish.

This is Phase 1 of that issue. It contains no proof system and no code that
runs on a log.

It also models the draft's "Receipt Requirements" and "Counting Receipts":
what a Transparency Service puts in a Receipt for a checkpoint, and which
Receipts a verifier relying on continuity counts. Those two are modelled from
the posted -04. The in-tree -05 leaves "Counting Receipts" as it is and
changes one sentence of "Receipt Requirements", on the log hash under the
CNSA 2.0 profile, which the model does not touch.

`CLL/Collusion.lean` proves the bound of the draft's Security Considerations,
"Counted Receipts", from those two models: how many services must fail to
keep their state before two verifiers can be shown incompatible histories.
That paragraph is the same in -04 and -05.

## Build

```sh
cd formal
lake build
```

The toolchain is pinned in `lean-toolchain` (Lean 4.37.0); `elan` installs it.
There are no dependencies beyond Lean itself.

To list the axioms a theorem rests on:

```sh
printf 'import CLL\n#print axioms CLL.Extends.trans\n#print axioms CLL.consistency_sound\n#print axioms CLL.Target.result_unique\n#print axioms CLL.Service.Reachable.one_assertion_per_digest\n#print axioms CLL.Counts.is_assertion_for\n#print axioms CLL.collusion_bound\n#print axioms CLL.Signed.Chain.not_of_fork\n' \
  | lake env lean --stdin
```

None lists `sorryAx`.

## What is proved

| Theorem | Statement |
|---|---|
| `Extends.trans` | If `c2` extends `c1` and `c3` extends `c2`, then `c3` extends `c1`. |
| `consistency_sound` | If `c1` and `c2` have one log identity, each commits some log, and a consistency proof from `c1` to `c2` verifies, then `c2` extends `c1`. |
| `consistency_prefix` | The same, as a statement about the two logs: the later one starts with the earlier one. |
| `interval_unique` | Two checkpoints fix the entries between them. |
| `appends_iff` | If some log stands behind `c1`, then appending `x` to `c1`'s peaks gives `c2` exactly when `c2` commits that log with `x` appended. |
| `appends_unique` | Two checkpoints fix the entries appended between them. No log is assumed behind `c1`. |
| `Target.result_unique` | Two targets with the same checkpoints and predicate digest have the same result. No log is assumed behind `c1`. |
| `Target.holdsOver` | If some log stands behind `c1`, a target with result `true` gives `HoldsOver`. |
| `Target.of_holdsOver` | The other direction: when `P` holds over the interval, the target with result `true` holds. |

Receipts (`CLL/Receipt.lean`, `CLL/Counting.lean`):

| Theorem | Statement |
|---|---|
| `Service.Step.total` | Every submission has an outcome. The draft's table covers checkpoints that pass the checks; `failsChecks`, the model's completion, covers one that fails them. |
| `Service.Step.registered_iat` | A Receipt for a new registration carries the service's clock at that registration. |
| `Service.Step.earlier_unchanged` | A resubmission that gets a Receipt changes nothing; the Receipt has the earlier registration's `iat` and `cll-continuity` or lack of one. A resubmission refused as a duplicate gets no Receipt and is not covered. |
| `Service.Step.assertion_is_state` | A Receipt for a new registration carrying `cll-continuity` names the checkpoint registered, and that checkpoint became the service's state for its log identity. A resubmission answered with the earlier Receipt is not covered: that checkpoint may no longer be the state. |
| `Service.Step.status_zero`, `status_one`, `status_range` | For a new registration: status 0 only for `prev_size` 0 with no state held; status 1 only when `prev_size` and `prev_commitment` equal the state; no other status. A resubmission answered with the earlier Receipt carries the earlier status and is not covered. |
| `Service.Step.first_asserts`, `continuity_asserts` | The other direction: a registration in the first-checkpoint case carries status 0, and one in the continuity-checked case carries status 1. |
| `Service.Reachable.one_assertion_per_digest` | "One digest therefore never has two registrations that assert continuity". |
| `Service.Step.signed_again_no_assertion` | A new registration of a checkpoint whose digest a reachable service has already registered carries no assertion. A resubmission that gets a Receipt gets the earlier one. |
| `not_counted_*` (12 theorems) | Each way the draft says a Receipt is not counted: failing checkpoint, service not configured, no proof of inclusion of the checkpoint, no `cll-continuity`, not the array, status other than 0 or 1, status 0 with `prev_size` above 0, an assertion naming another checkpoint, no `iat`, `iat` not an integer, `iat` stale or too far ahead, malformed `cadence`. |
| `Policy.cadenceFor_le_max` | The cadence a verifier uses never exceeds its maximum. |
| `Counts.recent` | A counted Receipt's `iat` is no older than the maximum cadence plus the allowance. |
| `Meets.mono` | Presenting more Receipts never lowers what a checkpoint meets. |
| `Counts.is_assertion_for` | If a counted Receipt's assertion names the digest of some registration, that registration's checkpoint signs the same content as the checkpoint presented. It says nothing about the signature, or about which entry the inclusion proof is for. |

The bound on colluding services (`CLL/Collusion.lean`):

| Theorem | Statement |
|---|---|
| `Signed.Chain.size_le` | A chain is not free: if the checks give `prev_size ≤ log_size`, sizes never fall along a chain. That property of the checks is a hypothesis, since `PassesChecks` is opaque. |
| `Signed.Chain.commitment_eq`, `Signed.Chain.not_of_fork` | Two checkpoints of one size with different commitments are on no chain, in either direction, once the checks are known to include checks 3 and 7: `prev_size ≤ log_size`, and equal `commitment` and `prev_commitment` when the sizes are equal. Both checks are hypotheses. This does not show that such checkpoints exist. |
| `Service.Reachable.one_history` | "holds one state per log identity": any two checkpoints of one log identity that a service asserted continuity for are on one chain of `prev_size` and `prev_commitment` links, each to a checkpoint that passes the checks. |
| `Meets.overlap` | "The services whose Receipts they count overlap in at least 2q - n." |
| `KeepsState.compatible` | A service that keeps its state, as far as the Receipts presented to two verifiers that count alike the services the second configures show, is not counted for two checkpoints of one log identity unless one is reached from the other. |
| `collusion_bound` | If two verifiers, whose configured services are counted among the same `n` and who count alike the services the second configures, each have counted Receipts from `q` distinct services, for two checkpoints of one log identity neither reached from the other, then for at least `2q - n` of those `n` services each verifier counted a Receipt from it, and it did not keep its state, as far as the Receipts presented show. |

`Target` (in `CLL/Interval.lean`) is the statement for Phase 2. It is a
definition; nothing in this directory proves it for any log. It asks only for
what a prover holding `c1` and the new records can show: appending their
digests to `c1`'s peaks gives `c2`. That `c1` commits a log is not part of
`Target`. It is an assumption of `appends_iff` and `Target.holdsOver`, which
tie `Target` to the log model, and of no other theorem that starts from a
`Target`: `appends_unique` and
`Target.result_unique` hold without it. A verifier accepts only
`result = true`.

## Assumptions

The hash functions are axioms, as the issue asks:

- `Digest` is an opaque type; `leafHash` and `nodeHash` are opaque functions.
- `leafHash_inj` and `nodeHash_inj` state that they are injective. This is
  collision resistance idealised: SHA-256 is not injective, and the theorems
  say nothing about an adversary who finds a collision.
- `leaf_ne_node` states that a leaf value is never a node value. In the draft
  this rests on the pre-image lengths (73 and 72 bytes) and the leading 0x00.
- `Record`, `recordDigest` and `recordDigest_inj`: a record, and the digest the
  log holds for it.
- `Predicate`, `Predicate.eval`, `Predicate.digest` and `Predicate.digest_inj`:
  the program a proof runs on records, and the digest that identifies it.
- `Signature` and `OtherClaims`: a checkpoint's signature, and whatever it
  signs beyond the fields the model names. Opaque types.
- `sigDigest` and `sigDigest_inj`: the SHA-256 digest of a checkpoint's
  Sig_structure, idealised as injective.
- `PassesChecks`: the checkpoint passes "Checking a Checkpoint". An opaque
  predicate; the checks are not modelled for Receipts.
- `ReceiptRest`: the inclusion proof and the signature of a presented
  Receipt. An opaque type, so that two Receipts with the same service, `iat`
  and `cll-continuity` can differ and `VerifiesInclusion` can tell them
  apart.
- `ServiceId` and `VerifiesInclusion`: a Transparency Service as a verifier
  names it, and condition 1 of "Counting Receipts": the Receipt verifies,
  under a key the verifier has configured for that service, as proof of
  inclusion of the checkpoint. Receipt verification is not modelled.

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
| `Frontier`, `mergePeaks`, `Frontier.append` | `Append.lean` | Profile `add_leaf_hash` on peak values only: what appending to a checkpoint needs |
| `Opens c f`, `Appends c1 c2 x` | `Append.lean` | Issue #271: the new entries are checked against `c1` to `c2`; the peak heights follow from `log_size` |
| `Record`, `recordDigest` | `Interval.lean` | CLL "The Log Structure": an entry is typically the digest of a record |
| `Extends c1 c2` | `Consistency.lean` | Issue #271 "valid extension"; CLL "Checking a Checkpoint", step 8: "the log at `log_size` extends the log at `prev_size` without modification" |
| `Step`, `climb` | `Consistency.lean` | Profile `included_root` (Section 6.2) |
| `ConsistencyProof`, `Verifies` | `Consistency.lean` | CLL "Consistency Proof"; profile `consistent_roots` (Section 8.1.1). See the next section |
| `IsInterval c1 c2 x` | `Interval.lean` | Issue #271: the entries added between the two checkpoints |
| `HoldsOver P c1 c2` | `Interval.lean` | Issue #271: "the log grew validly, and every entry added in that interval satisfies predicate P" |
| `Predicate`, `PublicInputs`, `Target` | `Interval.lean` | Issue #271: the public journal `(L, C1, C2, digest(P), result)` and what a proof with it establishes |
| `Signed`, `Statement` | `Receipt.lean` | CLL "The Checkpoint": the signed content (protected header and payload) and the Signed Statement; CLL "Checkpoint Registration": a resubmission has identical `protected`, `payload` and `signature` |
| `sigDigest`, `Continuity` | `Receipt.lean` | CLL "Receipt Requirements": `cll-continuity = [status, checkpoint]`, `checkpoint` the SHA-256 digest of the Sig_structure |
| `Header` | `Receipt.lean` | CLL "Receipt Requirements", items 1 and 2: the `iat` and the `cll-continuity` of a Receipt's protected header |
| `Service` (`state`, `registered`) | `Receipt.lean` | CLL "Checkpoint Registration": per log identity, the `log_size` and `commitment` of the last checkpoint the service registered |
| `Service.Step` | `Receipt.lean` | CLL "Receipt Requirements", the table "Registration outcomes under a Consistency Registration Policy", one constructor per outcome, in the table's order: two for a resubmission, `declined` for "may be registered", and `failsChecks` for a checkpoint that fails the checks, which the table leaves out |
| `Outcome.earlier`, `Outcome.duplicate` | `Receipt.lean` | CLL "Checkpoint Registration": a resubmission gets the Receipt of the earlier registration, or is refused as a duplicate |
| `IatField`, `ContinuityField`, `Receipt` | `Counting.lean` | A Receipt as presented to a verifier: either field can be missing or of the wrong type; `rest` is its inclusion proof and signature, opaque |
| `Policy` | `Counting.lean` | CLL "Counting Receipts": the configured services, the allowance, the configured and the maximum cadence; `countsAs` is "MAY treat services run by one operator as one service" |
| `cappedCadence`, `Policy.cadenceFor` | `Counting.lean` | CLL "Counting Receipts": the `cadence` claim or the configured value, the lower of that and the maximum; nothing when the claim is malformed |
| `FreshWithin`, `Policy.Fresh` | `Counting.lean` | CLL "Counting Receipts", condition 4; its limits are checked against `../receipt-continuity-vectors/` |
| `Counts pol now st r` | `Counting.lean` | CLL "Counting Receipts", conditions 1 to 4, for a checkpoint that passes the checks and a configured service |
| `CountedFor`, `Meets pol now st rs q` | `Counting.lean` | CLL "Counting Receipts": counted Receipts from `q` distinct services, at most one per service |
| `Signed.Follows`, `Signed.Chain` | `Collusion.lean` | CLL Security Considerations, "Counted Receipts": compatible histories. `b` follows `a` when its `prev_size` and `prev_commitment` are `a`'s `log_size` and `commitment`; a chain is such links, each to a checkpoint that passes the checks under some signature |
| `Asserted`, `Service.Linear` | `Collusion.lean` | A registration whose Receipt carries `cll-continuity`; the invariant behind `one_history` |
| `KeepsState countsAs rs v` | `Collusion.lean` | CLL Security Considerations: a service that "applies its policy and keeps its state", as far as the Receipts `rs` show |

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

- **The service is a relation, and it always applies the policy.**
  `Service.Step` has one constructor per outcome. Where the draft says "may be
  registered", both registering and declining are steps; a resubmission may
  get the earlier Receipt or a duplicate refusal. A statement registered
  before the service applied the policy, which the draft says does not count
  as registered for a resubmission, has no place in the model.
- **A Receipt is two header fields.** `Header` is what an honest service
  issues; `Receipt` is what a verifier is handed, with its inclusion proof
  and signature as the opaque `rest`. The model verifies no signature on a
  Receipt, and verifying as proof of inclusion is the opaque
  `VerifiesInclusion`, so nothing in it makes a `Receipt` come from a
  `Service`. `KeepsState` is that link, as an assumption about one service
  and a list of Receipts: every checkpoint that a Receipt of the service in
  the list verifies for and names in `cll-continuity` is one a reachable
  `Service` asserted continuity for. It matches the digest only, not
  `status` or `iat`. `collusion_bound` counts the services for which it
  fails.
- **`KeepsState` is about the Receipts presented.** A `Service` holds a
  finite list of registrations, so "every Receipt the service ever issues"
  would describe a finite run and fail for a service that goes on
  registering. `KeepsState` takes the Receipts under consideration instead,
  those presented to the two verifiers. A running service satisfies it at
  any point of its run, provided every Receipt of it that verifies was
  issued by it; nothing in the model gives that, since no Receipt signature
  is verified.
- **Compatible histories are chains of `prev` links.** `Signed.Chain` follows
  `prev_size` and `prev_commitment`, and each link goes to a checkpoint that
  passes the checks under some signature. Without that condition any two
  checkpoints of one log identity are linked through an invented one, and the
  bound says nothing. That a link is an extension of the log is check 8 of
  "Checking a Checkpoint", inside the opaque `PassesChecks`, so
  `collusion_bound` does not conclude `Extends`, and without assumptions on
  the checks the model does not prove that any two checkpoints are off one
  chain. `Signed.Chain.not_of_fork` says which would be, taking checks 3 and
  7 as hypotheses: two checkpoints of one size with different commitments
  are on no chain. It does not show that two such checkpoints exist.
- **Services counted as one must share one state.** `KeepsState` is stated
  for a service as the verifier counts it. When a verifier counts an
  operator's services as one, it asks for one `Service` behind all of them.
  Two services of one operator that each apply the policy with their own
  state need not satisfy it, and the bound does not hold for them: a producer
  can give each a different history with no operator colluding.
- **The checks are one opaque predicate.** `PassesChecks` is the same for the
  service and for every verifier, and `VerifiesInclusion` does not depend on
  a verifier's keys. In the draft both depend on the keys each party holds,
  and a key can be retired.
- **A refusal is one outcome.** `Outcome.refused` covers a checkpoint that
  fails the checks and one that is not continuous. The draft treats only the
  second as evidence of log mutation.
- **"Signed again" leaves the state as it is.** The draft says the state is
  unchanged. That it still equals the last registered checkpoint follows from
  checks 3 and 7, which the model keeps opaque, so it is not a theorem here.
- **The cap applies to the verifier's own cadence too.** `cappedCadence`
  takes the lower of the maximum and whichever cadence applies, the claim or
  the configured value. The draft's "use the lower of the two" could be read
  as capping the claim only. No vector separates the two readings; the Go,
  TypeScript and Rust implementations cap both.
- **Not proved: that the outcome is determined.** Beyond the two choices the
  draft leaves open ("may be registered", and a Receipt or a refusal for a
  resubmission), the header and the new state follow from the submission and
  the service. The model has no theorem saying so.
- **Times are numbers of seconds.** The service's clock, and so the `iat` it
  issues, is a `Nat`. The `iat` of a presented Receipt and the verifier's
  evaluation time are `Int`, since the draft says only "untagged integer".
  The cadence and the allowance are `Nat`.

## Not modelled

- Receipt bytes: COSE, the `crit` rule of "Receipt Requirements" item 3, the
  inclusion proof, the service's signature and its log.
- The atomic step of "Checkpoint Registration": `Service.Step` handles one
  submission at a time, so concurrent submissions do not arise.
- Signature verification, key identifiers, `issued_at`, `leaf_count`.
- The equivalence of the tree model with the profile's index arithmetic
  (`index_height`, `peaks`, `inclusion_proof_path`, `consistent_roots`).
- How a record's digest or a predicate's digest is computed from bytes.
- Entries that are not record digests. `Target` needs a record for every entry
  of the interval, so an interval holding any other entry has no proof.
