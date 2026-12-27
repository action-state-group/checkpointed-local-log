-- SPDX-License-Identifier: Apache-2.0
import CLL.Checkpoint
/-!
# Receipt Requirements

What a Transparency Service applying a Consistency Registration Policy does
with a submitted checkpoint, and what it puts in the Receipt:
draft-mih-scitt-checkpointed-local-log-04, "Receipt Requirements", with the
resubmission rule of "Checkpoint Registration".

The service is a relation `Service.Step`, one constructor per outcome of the
draft's table (two for a resubmission, and `declined` for "may be
registered"), and `failsChecks` for a checkpoint that fails the checks, which
the table leaves out. Nothing here is a Receipt's bytes: a Receipt is the two things
its protected header carries for this purpose, `iat` and `cll-continuity`.
-/

namespace CLL

/-- A checkpoint's signature. Nothing about it is modelled. -/
axiom Signature : Type

/-- Whatever a checkpoint signs beyond the fields named here, such as
`issued_at`. -/
axiom OtherClaims : Type

/-- The `cadence` claim as a verifier finds it. -/
inductive CadenceClaim where
  | absent
  | seconds (n : Nat)
  /-- Present and not an unsigned integer. -/
  | malformed

/-- What a checkpoint's signature covers: its protected header and its
payload. -/
structure Signed where
  checkpoint : Checkpoint
  prevSize : Nat
  prevCommitment : List Hash
  cadence : CadenceClaim
  other : OtherClaims

/-- A checkpoint as submitted: a Signed Statement. Two statements are a
resubmission of one another exactly when they are equal here; the unprotected
header is not part of this. -/
structure Statement where
  signed : Signed
  signature : Signature

/-- The digest `cll-continuity` carries: SHA-256 of the checkpoint's
Sig_structure. -/
axiom sigDigest : Signed → Digest

/-- Collision resistance of that digest, idealised as injectivity. -/
axiom sigDigest_inj {a b : Signed} : sigDigest a = sigDigest b → a = b

/-- The checkpoint passes "Checking a Checkpoint". The checks themselves are
not modelled here. -/
axiom PassesChecks : Statement → Prop

namespace Statement

def logId (st : Statement) : LogId := st.signed.checkpoint.logId

noncomputable def digest (st : Statement) : Digest := sigDigest st.signed

/-- The state a registration of this checkpoint leaves: its `log_size` and
`commitment`. -/
def after (st : Statement) : Nat × List Hash :=
  (st.signed.checkpoint.size, st.signed.checkpoint.accumulator)

/-- What the checkpoint says came before it: `prev_size` and
`prev_commitment`. -/
def prev (st : Statement) : Nat × List Hash :=
  (st.signed.prevSize, st.signed.prevCommitment)

end Statement

/-- `cll-continuity = [status, checkpoint]`. -/
structure Continuity where
  status : Nat
  checkpoint : Digest

/-- What the service puts in a Receipt's protected header: `iat`, and
`cll-continuity` or nothing. -/
structure Header where
  iat : Nat
  continuity : Option Continuity

/-- One registration under the policy. -/
structure Registration where
  statement : Statement
  header : Header

/-- A Transparency Service applying a Consistency Registration Policy: for
each log identity the `log_size` and `commitment` of the last checkpoint it
registered, and its registrations under the policy, newest first. -/
structure Service where
  state : LogId → Option (Nat × List Hash)
  registered : List Registration

namespace Service

/-- A service that has registered nothing. -/
def empty : Service := ⟨fun _ => none, []⟩

/-- The statement is a resubmission: its signed content and signature are
those of one already registered. -/
def IsResubmission (s : Service) (st : Statement) : Prop :=
  ∃ r, r ∈ s.registered ∧ r.statement = st

/-- The service has registered a checkpoint with this digest. -/
def HasDigest (s : Service) (st : Statement) : Prop :=
  ∃ r, r ∈ s.registered ∧ r.statement.digest = st.digest

/-- Record a registration, leaving the state as it is. -/
def record (s : Service) (st : Statement) (h : Header) : Service :=
  { s with registered := ⟨st, h⟩ :: s.registered }

/-- Record a registration and make the checkpoint the state of its log. -/
def advance (s : Service) (st : Statement) (h : Header) : Service :=
  { state := fun id => if id = st.logId then some st.after else s.state id
    registered := ⟨st, h⟩ :: s.registered }

end Service

/-- What the submitter gets back. -/
inductive Outcome where
  /-- Registered now; a Receipt with this header. -/
  | registered (h : Header)
  /-- A resubmission: the Receipt of the earlier registration. -/
  | earlier (h : Header)
  /-- A resubmission refused as a duplicate. -/
  | duplicate
  /-- Refused; no Receipt. -/
  | refused
  /-- Not registered, where the draft says "may be registered". -/
  | declined

/-- One submission at time `now`: the table "Registration outcomes under a
Consistency Registration Policy", in its order. -/
inductive Service.Step (now : Nat) : Service → Statement → Outcome → Service → Prop
  /-- resubmission: not registered again; the Receipt of the earlier
  registration. -/
  | resubmission {s : Service} {r : Registration} :
      r ∈ s.registered →
      Step now s r.statement (.earlier r.header) s
  /-- resubmission: or refused as a duplicate. -/
  | resubmissionRefused {s : Service} {st : Statement} :
      s.IsResubmission st →
      Step now s st .duplicate s
  /-- A checkpoint that is not a resubmission and fails the checks. -/
  | failsChecks {s : Service} {st : Statement} :
      ¬ s.IsResubmission st → ¬ PassesChecks st →
      Step now s st .refused s
  /-- signed again: registered; no assertion. The state is unchanged. -/
  | signedAgain {s : Service} {st : Statement} :
      ¬ s.IsResubmission st → PassesChecks st →
      s.HasDigest st → s.state st.logId = some st.prev →
      Step now s st (.registered ⟨now, none⟩) (s.record st ⟨now, none⟩)
  /-- first checkpoint: may be registered; status 0. -/
  | first {s : Service} {st : Statement} :
      ¬ s.IsResubmission st → PassesChecks st →
      s.state st.logId = none → st.signed.prevSize = 0 →
      Step now s st (.registered ⟨now, some ⟨0, st.digest⟩⟩)
        (s.advance st ⟨now, some ⟨0, st.digest⟩⟩)
  /-- start of history: may be registered; no assertion. -/
  | startOfHistory {s : Service} {st : Statement} :
      ¬ s.IsResubmission st → PassesChecks st →
      s.state st.logId = none → 0 < st.signed.prevSize →
      Step now s st (.registered ⟨now, none⟩) (s.advance st ⟨now, none⟩)
  /-- first checkpoint or start of history: "may be registered". -/
  | declined {s : Service} {st : Statement} :
      ¬ s.IsResubmission st → PassesChecks st →
      s.state st.logId = none →
      Step now s st .declined s
  /-- continuity checked: registered; status 1. -/
  | continuity {s : Service} {st : Statement} :
      ¬ s.IsResubmission st → PassesChecks st →
      ¬ s.HasDigest st → s.state st.logId = some st.prev →
      Step now s st (.registered ⟨now, some ⟨1, st.digest⟩⟩)
        (s.advance st ⟨now, some ⟨1, st.digest⟩⟩)
  /-- not continuous: refused; no Receipt. -/
  | notContinuous {s : Service} {st : Statement} {held : Nat × List Hash} :
      ¬ s.IsResubmission st → PassesChecks st →
      s.state st.logId = some held → held ≠ st.prev →
      Step now s st .refused s

/-- A service reached from the empty one by submissions. -/
inductive Service.Reachable : Service → Prop
  | empty : Reachable Service.empty
  | step {now : Nat} {s s' : Service} {st : Statement} {o : Outcome} :
      Reachable s → Service.Step now s st o s' → Reachable s'

/-- Every submission has an outcome. The draft's table covers checkpoints
that pass the checks; `failsChecks` completes it for one that fails them. -/
theorem Service.Step.total (now : Nat) (s : Service) (st : Statement) :
    ∃ o s', Service.Step now s st o s' := by
  by_cases hre : s.IsResubmission st
  · exact ⟨_, _, .resubmissionRefused hre⟩
  by_cases hp : PassesChecks st
  · cases hstate : s.state st.logId with
    | none => exact ⟨_, _, .declined hre hp hstate⟩
    | some held =>
      by_cases heq : held = st.prev
      · subst heq
        by_cases hd : s.HasDigest st
        · exact ⟨_, _, .signedAgain hre hp hd hstate⟩
        · exact ⟨_, _, .continuity hre hp hd hstate⟩
      · exact ⟨_, _, .notContinuous hre hp hstate heq⟩
  · exact ⟨_, _, .failsChecks hre hp⟩

/-! ## What a Receipt's header says -/

/-- A Receipt issued for a new registration carries the service's clock at
that registration. -/
theorem Service.Step.registered_iat {now : Nat} {s s' : Service} {st : Statement}
    {h : Header} (hs : Service.Step now s st (.registered h) s') : h.iat = now := by
  cases hs <;> rfl

/-- A resubmission changes nothing, and its Receipt is the earlier
registration's: the same `iat`, the same `cll-continuity` or lack of one. -/
theorem Service.Step.earlier_unchanged {now : Nat} {s s' : Service} {st : Statement}
    {h : Header} (hs : Service.Step now s st (.earlier h) s') :
    s' = s ∧ ∃ r, r ∈ s.registered ∧ r.statement = st ∧ r.header = h := by
  cases hs with
  | resubmission hr => exact ⟨rfl, _, hr, rfl, rfl⟩

/-- A Receipt for a new registration carrying `cll-continuity` names the
checkpoint registered, and that checkpoint became the service's state for its
log identity. -/
theorem Service.Step.assertion_is_state {now : Nat} {s s' : Service} {st : Statement}
    {h : Header} {c : Continuity}
    (hs : Service.Step now s st (.registered h) s') (hc : h.continuity = some c) :
    c.checkpoint = st.digest ∧ s'.state st.logId = some st.after := by
  cases hs with
  | signedAgain _ _ _ _ => simp at hc
  | startOfHistory _ _ _ _ => simp at hc
  | first _ _ _ _ =>
    simp only [Option.some.injEq] at hc
    subst hc
    exact ⟨rfl, by simp [Service.advance]⟩
  | continuity _ _ _ _ =>
    simp only [Option.some.injEq] at hc
    subst hc
    exact ⟨rfl, by simp [Service.advance]⟩

/-- Status 0 is issued only for a checkpoint whose `prev_size` is 0, to a
service holding no state for the log identity. -/
theorem Service.Step.status_zero {now : Nat} {s s' : Service} {st : Statement}
    {h : Header} {d : Digest}
    (hs : Service.Step now s st (.registered h) s')
    (hc : h.continuity = some ⟨0, d⟩) :
    s.state st.logId = none ∧ st.signed.prevSize = 0 := by
  cases hs with
  | signedAgain _ _ _ _ => simp at hc
  | startOfHistory _ _ _ _ => simp at hc
  | first _ _ hn hp => exact ⟨hn, hp⟩
  | continuity _ _ _ _ => simp at hc

/-- Status 1 is issued only when `prev_size` and `prev_commitment` equal the
state the service holds. -/
theorem Service.Step.status_one {now : Nat} {s s' : Service} {st : Statement}
    {h : Header} {d : Digest}
    (hs : Service.Step now s st (.registered h) s')
    (hc : h.continuity = some ⟨1, d⟩) :
    s.state st.logId = some st.prev := by
  cases hs with
  | signedAgain _ _ _ _ => simp at hc
  | startOfHistory _ _ _ _ => simp at hc
  | first _ _ _ _ => simp at hc
  | continuity _ _ _ hp => exact hp

/-- The service issues no status other than 0 and 1. -/
theorem Service.Step.status_range {now : Nat} {s s' : Service} {st : Statement}
    {h : Header} {c : Continuity}
    (hs : Service.Step now s st (.registered h) s') (hc : h.continuity = some c) :
    c.status = 0 ∨ c.status = 1 := by
  cases hs with
  | signedAgain _ _ _ _ => simp at hc
  | startOfHistory _ _ _ _ => simp at hc
  | first _ _ _ _ =>
    simp only [Option.some.injEq] at hc
    subst hc; exact Or.inl rfl
  | continuity _ _ _ _ =>
    simp only [Option.some.injEq] at hc
    subst hc; exact Or.inr rfl

/-- The first-checkpoint case MUST carry status 0: a checkpoint registered
with `prev_size` 0 by a service holding no state gets that assertion. -/
theorem Service.Step.first_asserts {now : Nat} {s s' : Service} {st : Statement}
    {h : Header}
    (hs : Service.Step now s st (.registered h) s')
    (hnone : s.state st.logId = none) (hp : st.signed.prevSize = 0) :
    h.continuity = some ⟨0, st.digest⟩ := by
  cases hs with
  | signedAgain _ _ _ hstate => rw [hnone] at hstate; cases hstate
  | startOfHistory _ _ _ hpos => omega
  | first _ _ _ _ => rfl
  | continuity _ _ _ hstate => rw [hnone] at hstate; cases hstate

/-- The continuity-checked case MUST carry status 1: a checkpoint whose
digest is new, registered by a service that holds state, gets that
assertion. -/
theorem Service.Step.continuity_asserts {now : Nat} {s s' : Service} {st : Statement}
    {h : Header} {held : Nat × List Hash}
    (hs : Service.Step now s st (.registered h) s')
    (hheld : s.state st.logId = some held) (hnew : ¬ s.HasDigest st) :
    h.continuity = some ⟨1, st.digest⟩ := by
  cases hs with
  | signedAgain _ _ hd _ => exact absurd hd hnew
  | startOfHistory _ _ hnone _ => rw [hheld] at hnone; cases hnone
  | first _ _ hnone _ => rw [hheld] at hnone; cases hnone
  | continuity _ _ _ _ => rfl

/-! ## One digest, one assertion -/

/-- The digests the service has asserted continuity for, newest first. -/
noncomputable def assertedDigests : List Registration → List Digest
  | [] => []
  | r :: rs =>
    match r.header.continuity with
    | some _ => r.statement.digest :: assertedDigests rs
    | none => assertedDigests rs

theorem mem_assertedDigests {d : Digest} : ∀ {rs : List Registration},
    d ∈ assertedDigests rs → ∃ r, r ∈ rs ∧ r.statement.digest = d
  | [], h => by simp [assertedDigests] at h
  | r :: rs, h => by
      unfold assertedDigests at h
      split at h
      · simp only [List.mem_cons] at h
        cases h with
        | inl h => exact ⟨r, List.mem_cons_self .., h.symm⟩
        | inr h =>
          obtain ⟨r', hr', hd⟩ := mem_assertedDigests h
          exact ⟨r', List.mem_cons_of_mem _ hr', hd⟩
      · obtain ⟨r', hr', hd⟩ := mem_assertedDigests h
        exact ⟨r', List.mem_cons_of_mem _ hr', hd⟩

/-- What every reachable service satisfies: no digest is asserted twice, and
a log identity with a registration has a state. -/
structure Service.Invariant (s : Service) : Prop where
  nodup : (assertedDigests s.registered).Nodup
  held : ∀ r, r ∈ s.registered → s.state r.statement.logId ≠ none

theorem Service.Step.invariant {now : Nat} {s s' : Service} {st : Statement}
    {o : Outcome} (hs : Service.Step now s st o s') (hi : s.Invariant) :
    s'.Invariant := by
  cases hs with
  | resubmission _ => exact hi
  | resubmissionRefused _ => exact hi
  | failsChecks _ _ => exact hi
  | declined _ _ _ => exact hi
  | notContinuous _ _ _ _ => exact hi
  | signedAgain _ _ _ hstate =>
    refine ⟨by simpa [Service.record, assertedDigests] using hi.nodup, ?_⟩
    intro r hr
    simp only [Service.record, List.mem_cons] at hr
    cases hr with
    | inl hr => subst hr; simp [Service.record, hstate]
    | inr hr => exact hi.held r hr
  | startOfHistory _ _ _ _ =>
    refine ⟨by simpa [Service.advance, assertedDigests] using hi.nodup, ?_⟩
    intro r hr
    simp only [Service.advance, List.mem_cons] at hr
    cases hr with
    | inl hr => subst hr; simp [Service.advance]
    | inr hr =>
      have := hi.held r hr
      simp only [Service.advance]
      split <;> simp_all
  | first _ _ hnone _ =>
    refine ⟨?_, ?_⟩
    · have hnot : st.digest ∉ assertedDigests s.registered := by
        intro hmem
        obtain ⟨r, hr, hd⟩ := mem_assertedDigests hmem
        have hsigned : r.statement.signed = st.signed := sigDigest_inj hd
        have hid : r.statement.logId = st.logId := by
          simp [Statement.logId, hsigned]
        exact hi.held r hr (hid ▸ hnone)
      simpa [Service.advance, assertedDigests, List.nodup_cons] using ⟨hnot, hi.nodup⟩
    · intro r hr
      simp only [Service.advance, List.mem_cons] at hr
      cases hr with
      | inl hr => subst hr; simp [Service.advance]
      | inr hr =>
        have := hi.held r hr
        simp only [Service.advance]
        split <;> simp_all
  | continuity _ _ hnew _ =>
    refine ⟨?_, ?_⟩
    · have hnot : st.digest ∉ assertedDigests s.registered := by
        intro hmem
        obtain ⟨r, hr, hd⟩ := mem_assertedDigests hmem
        exact hnew ⟨r, hr, hd⟩
      simpa [Service.advance, assertedDigests, List.nodup_cons] using ⟨hnot, hi.nodup⟩
    · intro r hr
      simp only [Service.advance, List.mem_cons] at hr
      cases hr with
      | inl hr => subst hr; simp [Service.advance]
      | inr hr =>
        have := hi.held r hr
        simp only [Service.advance]
        split <;> simp_all

theorem Service.Reachable.invariant {s : Service} (h : s.Reachable) : s.Invariant := by
  induction h with
  | empty => exact ⟨by simp [Service.empty, assertedDigests], by simp [Service.empty]⟩
  | step _ hstep ih => exact hstep.invariant ih

/-- "One digest therefore never has two registrations that assert
continuity". -/
theorem Service.Reachable.one_assertion_per_digest {s : Service} (h : s.Reachable) :
    (assertedDigests s.registered).Nodup :=
  h.invariant.nodup

/-- Signing a checkpoint again never yields an assertion: a new registration
of a checkpoint whose digest the service has already registered carries none.
A resubmission is not a new registration: one that gets a Receipt gets the
earlier one. -/
theorem Service.Step.signed_again_no_assertion {now : Nat} {s s' : Service}
    {st : Statement} {h : Header}
    (hs : Service.Step now s st (.registered h) s') (hd : s.HasDigest st)
    (hi : s.Invariant) : h.continuity = none := by
  cases hs with
  | signedAgain _ _ _ _ => rfl
  | startOfHistory _ _ _ _ => rfl
  | continuity _ _ hnew _ => exact absurd hd hnew
  | first _ _ hnone _ =>
    obtain ⟨r, hr, hdig⟩ := hd
    have hsigned : r.statement.signed = st.signed := sigDigest_inj hdig
    have hid : r.statement.logId = st.logId := by simp [Statement.logId, hsigned]
    exact absurd (hid ▸ hnone) (hi.held r hr)

end CLL
