-- SPDX-License-Identifier: Apache-2.0
import CLL.Receipt
/-!
# Counting Receipts

Which Receipts a verifier relying on continuity counts for a checkpoint:
draft-mih-scitt-checkpointed-local-log-04, "Counting Receipts".

A Receipt here is what a verifier is handed: it may come from anyone, so its
`iat` and `cll-continuity` can be missing or of the wrong type.
-/

namespace CLL

/-- A Transparency Service, as a verifier names it. -/
axiom ServiceId : Type

/-- The `iat` of a presented Receipt's protected CWT_Claims. -/
inductive IatField where
  | absent
  /-- An untagged integer. -/
  | int (t : Int)
  /-- Present and not an untagged integer. -/
  | other

/-- The `cll-continuity` of a presented Receipt's protected header. -/
inductive ContinuityField where
  | absent
  /-- The array `[status, checkpoint]`; `status` is any unsigned integer. -/
  | array (status : Nat) (checkpoint : Digest)
  /-- Present and not that array. -/
  | other

/-- Everything else in a presented Receipt: its inclusion proof and its
signature. Nothing about it is modelled. -/
axiom ReceiptRest : Type

/-- A Receipt as presented to a verifier. Two Receipts with the same service,
`iat` and `cll-continuity` can differ in `rest`, so one can verify and the
other not. -/
structure Receipt where
  service : ServiceId
  iat : IatField
  continuity : ContinuityField
  rest : ReceiptRest

/-- Condition 1: the Receipt verifies, under a key the verifier has
configured for its Transparency Service, as proof of inclusion of the
checkpoint. Receipt verification is not modelled. -/
axiom VerifiesInclusion : Receipt → Statement → Prop

/-- What the verifier configures. -/
structure Policy where
  /-- The services it knows to apply a Consistency Registration Policy. -/
  services : List ServiceId
  /-- Which service a Receipt counts for. The identity, unless the verifier
  treats services run by one operator as one service. -/
  countsAs : ServiceId → ServiceId
  /-- The allowance, in seconds. -/
  allowance : Nat
  /-- The cadence used when the checkpoint carries no `cadence` claim. -/
  cadence : Nat
  /-- The maximum cadence. -/
  maxCadence : Nat

/-- The cadence a verifier with this configured value and this maximum uses:
the claim when present, its own value otherwise, and never more than its
maximum. None when the claim is present and is not an unsigned integer. -/
def cappedCadence (configured maximum : Nat) : CadenceClaim → Option Nat
  | .absent => some (min configured maximum)
  | .seconds n => some (min n maximum)
  | .malformed => none

/-- Condition 4, at evaluation time `now`: `iat` is no older than the cadence
plus the allowance, and no later than now plus the allowance. -/
def FreshWithin (allowance : Nat) (now t : Int) (cadence : Nat) : Prop :=
  now ≤ t + (cadence : Int) + (allowance : Int) ∧ t ≤ now + (allowance : Int)

instance (allowance : Nat) (now t : Int) (cadence : Nat) :
    Decidable (FreshWithin allowance now t cadence) := by
  unfold FreshWithin; infer_instance

/-- The cadence the verifier uses for a checkpoint. -/
def Policy.cadenceFor (pol : Policy) (claim : CadenceClaim) : Option Nat :=
  cappedCadence pol.cadence pol.maxCadence claim

/-- Condition 4 under the verifier's allowance. -/
def Policy.Fresh (pol : Policy) (now t : Int) (cadence : Nat) : Prop :=
  FreshWithin pol.allowance now t cadence

/-- The verifier counts the Receipt `r` for the checkpoint `st` at time
`now`. -/
def Counts (pol : Policy) (now : Int) (st : Statement) (r : Receipt) : Prop :=
  PassesChecks st ∧
  r.service ∈ pol.services ∧
  VerifiesInclusion r st ∧
  (∃ status, r.continuity = .array status st.digest ∧
    (status = 1 ∨ (status = 0 ∧ st.signed.prevSize = 0))) ∧
  (∃ t cadence, r.iat = .int t ∧ pol.cadenceFor st.signed.cadence = some cadence ∧
    pol.Fresh now t cadence)

/-- Some presented Receipt counts for the service `v`. -/
def CountedFor (pol : Policy) (now : Int) (st : Statement) (rs : List Receipt)
    (v : ServiceId) : Prop :=
  ∃ r, r ∈ rs ∧ pol.countsAs r.service = v ∧ Counts pol now st r

/-- The checkpoint has counted Receipts from `q` distinct services: at most
one Receipt counts per service. -/
def Meets (pol : Policy) (now : Int) (st : Statement) (rs : List Receipt) (q : Nat) : Prop :=
  ∃ vs : List ServiceId, vs.Nodup ∧ vs.length = q ∧ ∀ v, v ∈ vs → CountedFor pol now st rs v

/-! ## Receipts that are not counted

"A Receipt that fails any of these MUST NOT be counted", with the checkpoint
that fails the checks, the service not configured, and the malformed
`cadence`, which the draft states in other sentences. -/

/-- Receipts are counted only for a checkpoint that passes the checks. -/
theorem not_counted_failing_checkpoint {pol : Policy} {now : Int} {st : Statement}
    {r : Receipt} (h : ¬ PassesChecks st) : ¬ Counts pol now st r :=
  fun hc => h hc.1

/-- A Receipt from a service the verifier has not configured. -/
theorem not_counted_unconfigured {pol : Policy} {now : Int} {st : Statement}
    {r : Receipt} (h : r.service ∉ pol.services) : ¬ Counts pol now st r :=
  fun hc => h hc.2.1

/-- Condition 1: a Receipt that does not verify as proof of inclusion of the
checkpoint. -/
theorem not_counted_no_inclusion {pol : Policy} {now : Int} {st : Statement}
    {r : Receipt} (h : ¬ VerifiesInclusion r st) : ¬ Counts pol now st r :=
  fun hc => h hc.2.2.1

/-- A Receipt with no `cll-continuity`. -/
theorem not_counted_no_continuity {pol : Policy} {now : Int} {st : Statement}
    {r : Receipt} (h : r.continuity = .absent) : ¬ Counts pol now st r := by
  rintro ⟨_, _, _, ⟨status, hc, _⟩, _⟩
  rw [h] at hc; cases hc

/-- A `cll-continuity` that is not the array. -/
theorem not_counted_continuity_other {pol : Policy} {now : Int} {st : Statement}
    {r : Receipt} (h : r.continuity = .other) : ¬ Counts pol now st r := by
  rintro ⟨_, _, _, ⟨status, hc, _⟩, _⟩
  rw [h] at hc; cases hc

/-- A `status` other than 0 or 1. -/
theorem not_counted_status_other {pol : Policy} {now : Int} {st : Statement}
    {r : Receipt} {status : Nat} {d : Digest}
    (h : r.continuity = .array status d) (h0 : status ≠ 0) (h1 : status ≠ 1) :
    ¬ Counts pol now st r := by
  rintro ⟨_, _, _, ⟨status', hc, hs⟩, _⟩
  rw [h] at hc
  cases hc
  cases hs with
  | inl hs => exact h1 hs
  | inr hs => exact h0 hs.1

/-- Status 0 for a checkpoint whose `prev_size` is greater than 0. -/
theorem not_counted_status_zero_later {pol : Policy} {now : Int} {st : Statement}
    {r : Receipt} {d : Digest}
    (h : r.continuity = .array 0 d) (hp : 0 < st.signed.prevSize) :
    ¬ Counts pol now st r := by
  rintro ⟨_, _, _, ⟨status', hc, hs⟩, _⟩
  rw [h] at hc
  cases hc
  cases hs with
  | inl hs => cases hs
  | inr hs => omega

/-- An assertion that names another checkpoint: the header of a Receipt for
one checkpoint, presented with an inclusion proof for another. -/
theorem not_counted_other_checkpoint {pol : Policy} {now : Int} {st : Statement}
    {r : Receipt} {status : Nat} {d : Digest}
    (h : r.continuity = .array status d) (hd : d ≠ st.digest) :
    ¬ Counts pol now st r := by
  rintro ⟨_, _, _, ⟨status', hc, _⟩, _⟩
  rw [h] at hc
  cases hc
  exact hd rfl

/-- A Receipt with no `iat`. -/
theorem not_counted_no_iat {pol : Policy} {now : Int} {st : Statement}
    {r : Receipt} (h : r.iat = .absent) : ¬ Counts pol now st r := by
  rintro ⟨_, _, _, _, ⟨t, c, ht, _⟩⟩
  rw [h] at ht; cases ht

/-- An `iat` that is not an untagged integer. -/
theorem not_counted_iat_other {pol : Policy} {now : Int} {st : Statement}
    {r : Receipt} (h : r.iat = .other) : ¬ Counts pol now st r := by
  rintro ⟨_, _, _, _, ⟨t, c, ht, _⟩⟩
  rw [h] at ht; cases ht

/-- A stale `iat`, or one too far in the future. -/
theorem not_counted_not_fresh {pol : Policy} {now t : Int} {st : Statement}
    {r : Receipt} {cadence : Nat}
    (h : r.iat = .int t) (hc : pol.cadenceFor st.signed.cadence = some cadence)
    (hf : ¬ pol.Fresh now t cadence) : ¬ Counts pol now st r := by
  rintro ⟨_, _, _, _, ⟨t', c', ht, hc', hf'⟩⟩
  rw [h] at ht
  cases ht
  rw [hc] at hc'
  cases hc'
  exact hf hf'

/-- "If the `cadence` claim is present and is not an unsigned integer, the
verifier counts no Receipt for that checkpoint." -/
theorem not_counted_malformed_cadence {pol : Policy} {now : Int} {st : Statement}
    {r : Receipt} (h : st.signed.cadence = .malformed) : ¬ Counts pol now st r := by
  rintro ⟨_, _, _, _, ⟨t, c, _, hc, _⟩⟩
  rw [h] at hc
  cases hc

/-! ## Consequences -/

/-- The cadence a verifier uses never exceeds its maximum, whatever the
producer signed. -/
theorem Policy.cadenceFor_le_max {pol : Policy} {claim : CadenceClaim} {c : Nat}
    (h : pol.cadenceFor claim = some c) : c ≤ pol.maxCadence := by
  cases claim with
  | absent => simp only [Policy.cadenceFor, cappedCadence, Option.some.injEq] at h; omega
  | seconds n => simp only [Policy.cadenceFor, cappedCadence, Option.some.injEq] at h; omega
  | malformed => cases h

/-- The part of "Freshness means that only a recent checkpoint can have
counted Receipts" that the model has: a counted Receipt's `iat` is no older
than the maximum cadence plus the allowance. -/
theorem Counts.recent {pol : Policy} {now : Int} {st : Statement} {r : Receipt}
    (h : Counts pol now st r) :
    ∃ t, r.iat = .int t ∧ now ≤ t + (pol.maxCadence : Int) + (pol.allowance : Int) := by
  obtain ⟨_, _, _, _, ⟨t, c, ht, hc, hf⟩⟩ := h
  have hle := Policy.cadenceFor_le_max hc
  refine ⟨t, ht, ?_⟩
  have := hf.1
  omega

/-- "They are evaluated for each Receipt separately": whether a Receipt
counts does not depend on the others presented, so more Receipts never lower
what a checkpoint meets. -/
theorem Meets.mono {pol : Policy} {now : Int} {st : Statement} {rs rs' : List Receipt}
    {q : Nat} (h : Meets pol now st rs q) (hsub : ∀ r, r ∈ rs → r ∈ rs') :
    Meets pol now st rs' q := by
  obtain ⟨vs, hnd, hlen, hall⟩ := h
  refine ⟨vs, hnd, hlen, fun v hv => ?_⟩
  obtain ⟨r, hr, hv', hc⟩ := hall v hv
  exact ⟨r, hsub r hr, hv', hc⟩

/-- A counted Receipt whose `cll-continuity` names the digest of a
registration names one whose checkpoint signs the same content as the
checkpoint presented. The signature may differ. -/
theorem Counts.is_assertion_for {pol : Policy} {now : Int} {st : Statement}
    {r : Receipt} {reg : Registration} {status : Nat} {d : Digest}
    (h : Counts pol now st r)
    (hfrom : r.continuity = .array status d)
    (hname : d = reg.statement.digest) :
    reg.statement.signed = st.signed := by
  obtain ⟨_, _, _, ⟨status', hc, _⟩, _⟩ := h
  rw [hfrom] at hc
  have hd : d = st.digest := (ContinuityField.array.inj hc).2
  exact sigDigest_inj (hname.symm.trans hd)

/-! ## The limits of `../receipt-continuity-vectors/`

Its policy: allowance 300, configured cadence 3600, maximum 86400; the second
policy: 60, 1800, 7200. Each example reads `FreshWithin allowance now iat
cadence`, with times in seconds from an arbitrary origin: `iat` is 0 where
the Receipt is in the past, and `now` is 0 where it is in the future. The
numbers are copied by hand from the vectors' cases; nothing here reads
`vectors.json`. -/

-- pos-iat-at-the-limit, neg-iat-stale
example : FreshWithin 300 3900 0 3600 := by decide
example : ¬ FreshWithin 300 3901 0 3600 := by decide
-- pos-iat-at-the-future-limit, neg-iat-future
example : FreshWithin 300 0 300 3600 := by decide
example : ¬ FreshWithin 300 0 301 3600 := by decide
-- pos-cadence-absent: the configured cadence
example : cappedCadence 3600 86400 .absent = some 3600 := by decide
-- pos-declared-cadence-used, neg-declared-cadence-stale
example : cappedCadence 3600 86400 (.seconds 7200) = some 7200 := by decide
example : FreshWithin 300 7500 0 7200 := by decide
example : ¬ FreshWithin 300 7501 0 7200 := by decide
-- pos-cadence-above-maximum-inside-the-cap, neg-cadence-above-maximum
example : cappedCadence 3600 86400 (.seconds 1000000000) = some 86400 := by decide
example : FreshWithin 300 86700 0 86400 := by decide
example : ¬ FreshWithin 300 86701 0 86400 := by decide
-- neg-cadence-not-uint
example : cappedCadence 3600 86400 .malformed = none := by decide
-- pos-other-policy-*, neg-other-policy-*
example : cappedCadence 1800 7200 .absent = some 1800 := by decide
example : FreshWithin 60 1860 0 1800 := by decide
example : ¬ FreshWithin 60 1861 0 1800 := by decide
example : cappedCadence 1800 7200 (.seconds 1000000000) = some 7200 := by decide
example : FreshWithin 60 7260 0 7200 := by decide
example : ¬ FreshWithin 60 7261 0 7200 := by decide
example : ¬ FreshWithin 60 0 61 3600 := by decide

end CLL
