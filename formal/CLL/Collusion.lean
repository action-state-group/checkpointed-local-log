-- SPDX-License-Identifier: Apache-2.0
import CLL.Counting
/-!
# How many services must collude

draft-mih-scitt-checkpointed-local-log-04, Security Considerations, "Counted
Receipts": two verifiers configured with the same n Transparency Services,
each requiring counted Receipts from q distinct services, count Receipts of at
least 2q - n services in common, and a service that applies its policy and
keeps its state asserts continuity for one history per log identity. Showing
the two verifiers incompatible histories therefore takes at least 2q - n
services that do not.

Two histories are compatible here when one checkpoint is reached from the
other by `prev_size` and `prev_commitment` links, each to a checkpoint that
passes "Checking a Checkpoint". That such a link is an extension of the log
is check 8 of those checks, which `PassesChecks` keeps opaque.
-/

namespace CLL

/-! ## One history per log identity -/

/-- `b` names `a` as the checkpoint before it: one log identity, and `b`'s
`prev_size` and `prev_commitment` are `a`'s `log_size` and `commitment`. -/
def Signed.Follows (a b : Signed) : Prop :=
  b.checkpoint.logId = a.checkpoint.logId ∧
  (b.prevSize, b.prevCommitment) = (a.checkpoint.size, a.checkpoint.accumulator)

/-- `b` is `a`, or is reached from `a` by such links, each to a checkpoint
that passes the checks under some signature. Without that condition any two
checkpoints of one log identity would be linked through an invented one. -/
inductive Signed.Chain : Signed → Signed → Prop
  | refl (a : Signed) : Chain a a
  | tail {a b c : Signed} : Chain a b → Signed.Follows b c →
      (∃ sig, PassesChecks ⟨c, sig⟩) → Chain a c

theorem Signed.Chain.logId {a b : Signed} (h : Signed.Chain a b) :
    b.checkpoint.logId = a.checkpoint.logId := by
  induction h with
  | refl => rfl
  | tail _ hf _ ih => exact hf.1.trans ih

/-- A chain is not free: if the checks give `prev_size ≤ log_size` (check 3
with the profile's size rule), sizes never fall along a chain. So two
checkpoints of one log identity are not always on one. `PassesChecks` is
opaque, so that property of the checks is a hypothesis here. -/
theorem Signed.Chain.size_le {a b : Signed}
    (hchecks : ∀ st : Statement, PassesChecks st →
      st.signed.prevSize ≤ st.signed.checkpoint.size)
    (h : Signed.Chain a b) : a.checkpoint.size ≤ b.checkpoint.size := by
  induction h with
  | refl => exact Nat.le_refl _
  | tail _ hf hp ih =>
    obtain ⟨sig, hp⟩ := hp
    have h1 := hchecks _ hp
    have h2 : _ = _ := congrArg Prod.fst hf.2
    simp only at h1 h2
    omega

/-- With check 7 as well (`prev_size` equal to `log_size` means `commitment`
equals `prev_commitment`), two checkpoints of one size on one chain have one
commitment. -/
theorem Signed.Chain.commitment_eq {a b : Signed}
    (h3 : ∀ st : Statement, PassesChecks st →
      st.signed.prevSize ≤ st.signed.checkpoint.size)
    (h7 : ∀ st : Statement, PassesChecks st →
      st.signed.prevSize = st.signed.checkpoint.size →
      st.signed.checkpoint.accumulator = st.signed.prevCommitment)
    (h : Signed.Chain a b) :
    a.checkpoint.size = b.checkpoint.size →
    a.checkpoint.accumulator = b.checkpoint.accumulator := by
  induction h with
  | refl => exact fun _ => rfl
  | tail hab hf hp ih =>
    intro hsize
    obtain ⟨sig, hp⟩ := hp
    have hle := hab.size_le h3
    have h1 := h3 _ hp
    have h2 : _ = _ := congrArg Prod.fst hf.2
    have h2' : _ = _ := congrArg Prod.snd hf.2
    simp only at h1 h2 h2'
    have h7' := h7 _ hp
    simp only at h7'
    rw [ih (by omega), h7' (by omega), h2']

/-- Two checkpoints of one size with different commitments are on no chain,
in either direction, once the checks are known to include checks 3 and 7.
`PassesChecks` is opaque, so those two checks are hypotheses here. This does
not show that such checkpoints exist. -/
theorem Signed.Chain.not_of_fork {a b : Signed}
    (h3 : ∀ st : Statement, PassesChecks st →
      st.signed.prevSize ≤ st.signed.checkpoint.size)
    (h7 : ∀ st : Statement, PassesChecks st →
      st.signed.prevSize = st.signed.checkpoint.size →
      st.signed.checkpoint.accumulator = st.signed.prevCommitment)
    (hsize : a.checkpoint.size = b.checkpoint.size)
    (hne : a.checkpoint.accumulator ≠ b.checkpoint.accumulator) :
    ¬ Signed.Chain a b ∧ ¬ Signed.Chain b a :=
  ⟨fun h => hne (h.commitment_eq h3 h7 hsize),
   fun h => hne (h.commitment_eq h3 h7 hsize.symm).symm⟩

/-- The registration's Receipt carries `cll-continuity`. -/
abbrev Asserted (r : Registration) : Prop := r.header.continuity ≠ none

/-- What every reachable service also satisfies: the checkpoints of one log
identity it asserted continuity for lie on one chain, and that chain leads to
the state it holds. -/
structure Service.Linear (s : Service) : Prop where
  ordered : ∀ r1 r2, r1 ∈ s.registered → r2 ∈ s.registered → Asserted r1 → Asserted r2 →
    r1.statement.logId = r2.statement.logId →
    Signed.Chain r1.statement.signed r2.statement.signed ∨
    Signed.Chain r2.statement.signed r1.statement.signed
  reaches : ∀ r, r ∈ s.registered → Asserted r →
    ∃ b : Signed, Signed.Chain r.statement.signed b ∧
      s.state r.statement.logId = some (b.checkpoint.size, b.checkpoint.accumulator)

theorem Service.Linear.record {s : Service} (hl : s.Linear) (st : Statement) (now : Nat) :
    (s.record st ⟨now, none⟩).Linear := by
  refine ⟨?_, ?_⟩
  · intro r1 r2 h1 h2 a1 a2 hid
    simp only [Service.record, List.mem_cons] at h1 h2
    rcases h1 with rfl | h1
    · exact absurd rfl a1
    rcases h2 with rfl | h2
    · exact absurd rfl a2
    exact hl.ordered r1 r2 h1 h2 a1 a2 hid
  · intro r hr a
    simp only [Service.record, List.mem_cons] at hr
    rcases hr with rfl | hr
    · exact absurd rfl a
    exact hl.reaches r hr a

theorem Service.Linear.advance {s : Service} (hl : s.Linear) (st : Statement) (h : Header)
    (hold : ∀ r, r ∈ s.registered → Asserted r → r.statement.logId = st.logId →
      Signed.Chain r.statement.signed st.signed) :
    (s.advance st h).Linear := by
  refine ⟨?_, ?_⟩
  · intro r1 r2 h1 h2 a1 a2 hid
    simp only [Service.advance, List.mem_cons] at h1 h2
    rcases h1 with rfl | h1 <;> rcases h2 with rfl | h2
    · exact Or.inl (.refl _)
    · exact Or.inr (hold r2 h2 a2 hid.symm)
    · exact Or.inl (hold r1 h1 a1 hid)
    · exact hl.ordered r1 r2 h1 h2 a1 a2 hid
  · intro r hr a
    simp only [Service.advance, List.mem_cons] at hr
    rcases hr with rfl | hr
    · exact ⟨st.signed, .refl _, by simp [Service.advance, Statement.after]⟩
    · by_cases hid : r.statement.logId = st.logId
      · exact ⟨st.signed, hold r hr a hid, by simp [Service.advance, hid, Statement.after]⟩
      · obtain ⟨b, hb, hs⟩ := hl.reaches r hr a
        exact ⟨b, hb, by simp [Service.advance, hid, hs]⟩

theorem Service.Step.linear {now : Nat} {s s' : Service} {st : Statement} {o : Outcome}
    (hs : Service.Step now s st o s') (hi : s.Invariant) (hl : s.Linear) : s'.Linear := by
  -- A log identity with no state has no registration, so nothing to link.
  have fresh : s.state st.logId = none → ∀ r, r ∈ s.registered → Asserted r →
      r.statement.logId = st.logId → Signed.Chain r.statement.signed st.signed :=
    fun hnone r hr _ hid => absurd (hid ▸ hnone) (hi.held r hr)
  cases hs with
  | resubmission _ => exact hl
  | resubmissionRefused _ => exact hl
  | failsChecks _ _ => exact hl
  | declined _ _ _ => exact hl
  | notContinuous _ _ _ _ => exact hl
  | signedAgain _ _ _ _ => exact hl.record st now
  | startOfHistory _ _ hnone _ => exact hl.advance st _ (fresh hnone)
  | first _ _ hnone _ => exact hl.advance st _ (fresh hnone)
  | continuity _ hpass _ hstate =>
    refine hl.advance st _ fun r hr a hid => ?_
    obtain ⟨b, hb, hsb⟩ := hl.reaches r hr a
    rw [hid, hstate] at hsb
    exact .tail hb ⟨(hb.logId.trans hid).symm, Option.some.inj hsb⟩ ⟨_, hpass⟩

theorem Service.Reachable.linear {s : Service} (h : s.Reachable) : s.Linear := by
  induction h with
  | empty => exact ⟨by simp [Service.empty], by simp [Service.empty]⟩
  | step hr hstep ih => exact hstep.linear hr.invariant ih

/-- A service that applies its policy and keeps its state "holds one state
per log identity": any two checkpoints of one log identity it asserted
continuity for are on one chain. -/
theorem Service.Reachable.one_history {s : Service} (h : s.Reachable)
    {r1 r2 : Registration} (h1 : r1 ∈ s.registered) (h2 : r2 ∈ s.registered)
    (a1 : Asserted r1) (a2 : Asserted r2)
    (hid : r1.statement.logId = r2.statement.logId) :
    Signed.Chain r1.statement.signed r2.statement.signed ∨
    Signed.Chain r2.statement.signed r1.statement.signed :=
  h.linear.ordered r1 r2 h1 h2 a1 a2 hid

/-! ## "The services whose Receipts they count overlap in at least 2q - n" -/

open Classical in
/-- A list without repeats, drawn from `us`, is no longer than `us`. -/
theorem length_le_of_nodup_subset {α : Type} : ∀ (l us : List α), l.Nodup →
    (∀ a, a ∈ l → a ∈ us) → l.length ≤ us.length
  | [], _, _, _ => Nat.zero_le _
  | a :: t, us, hn, hsub => by
    obtain ⟨hat, ht⟩ := List.nodup_cons.mp hn
    have hmem : a ∈ us := hsub a (List.mem_cons_self ..)
    have ih := length_le_of_nodup_subset t (us.erase a) ht fun b hb =>
      (List.mem_erase_of_ne (fun (h : b = a) => hat (h ▸ hb))).mpr (hsub b (List.mem_cons_of_mem _ hb))
    have hlen := List.length_erase_of_mem hmem
    have hpos : 0 < us.length := List.length_pos_of_mem hmem
    simp only [List.length_cons]
    omega

open Classical in
/-- Two lists without repeats drawn from `us` share at least
`l1.length + l2.length - us.length` members. -/
theorem overlap {α : Type} (us l2 : List α) (h2 : l2.Nodup) (s2 : ∀ a, a ∈ l2 → a ∈ us) :
    ∀ l1 : List α, l1.Nodup → (∀ a, a ∈ l1 → a ∈ us) →
    ∃ both rest : List α, both.Nodup ∧ (rest ++ l2).Nodup ∧
      l1.length = both.length + rest.length ∧
      (∀ a, a ∈ both → a ∈ l1 ∧ a ∈ l2) ∧ (∀ a, a ∈ rest → a ∈ l1)
  | [], _, _ => ⟨[], [], List.nodup_nil, by simpa using h2, rfl, by simp, by simp⟩
  | a :: t, hn, s1 => by
    obtain ⟨hat, ht⟩ := List.nodup_cons.mp hn
    obtain ⟨both, rest, hb, hr, hlen, hboth, hrest⟩ :=
      overlap us l2 h2 s2 t ht fun b hb => s1 b (List.mem_cons_of_mem _ hb)
    by_cases ha : a ∈ l2
    · refine ⟨a :: both, rest, List.nodup_cons.mpr ⟨fun h => hat (hboth a h).1, hb⟩, hr, ?_, ?_, ?_⟩
      · simp only [List.length_cons]; omega
      · intro b hb'
        rcases List.mem_cons.mp hb' with rfl | hb'
        · exact ⟨List.mem_cons_self .., ha⟩
        · exact ⟨List.mem_cons_of_mem _ (hboth b hb').1, (hboth b hb').2⟩
      · exact fun b hb' => List.mem_cons_of_mem _ (hrest b hb')
    · refine ⟨both, a :: rest, hb, ?_, ?_, ?_, ?_⟩
      · rw [List.cons_append, List.nodup_cons]
        refine ⟨fun h => ?_, hr⟩
        rcases List.mem_append.mp h with h | h
        · exact hat (hrest a h)
        · exact ha h
      · simp only [List.length_cons]; omega
      · exact fun b hb' => ⟨List.mem_cons_of_mem _ (hboth b hb').1, (hboth b hb').2⟩
      · intro b hb'
        rcases List.mem_cons.mp hb' with rfl | hb'
        · exact List.mem_cons_self ..
        · exact List.mem_cons_of_mem _ (hrest b hb')

/-- A service a verifier counts a Receipt for is one of those it configured,
as it counts them. -/
theorem CountedFor.configured {pol : Policy} {now : Int} {st : Statement}
    {rs : List Receipt} {v : ServiceId} {us : List ServiceId}
    (hus : ∀ x, x ∈ pol.services → pol.countsAs x ∈ us)
    (h : CountedFor pol now st rs v) : v ∈ us := by
  obtain ⟨r, _, hv, hc⟩ := h
  exact hv ▸ hus r.service hc.2.1

/-- Two verifiers whose configured services, as each counts them, lie among
the `n` of `us`, each with counted Receipts from `q` distinct services: at
least `2q - n` services are counted by both. -/
theorem Meets.overlap {pol1 pol2 : Policy} {now1 now2 : Int} {st1 st2 : Statement}
    {rs1 rs2 : List Receipt} {q : Nat} (us : List ServiceId)
    (hu1 : ∀ x, x ∈ pol1.services → pol1.countsAs x ∈ us)
    (hu2 : ∀ x, x ∈ pol2.services → pol2.countsAs x ∈ us)
    (m1 : Meets pol1 now1 st1 rs1 q) (m2 : Meets pol2 now2 st2 rs2 q) :
    ∃ both : List ServiceId, both.Nodup ∧ 2 * q ≤ both.length + us.length ∧
      ∀ v, v ∈ both → CountedFor pol1 now1 st1 rs1 v ∧ CountedFor pol2 now2 st2 rs2 v := by
  obtain ⟨vs1, hn1, hl1, hc1⟩ := m1
  obtain ⟨vs2, hn2, hl2, hc2⟩ := m2
  have s1 : ∀ v, v ∈ vs1 → v ∈ us := fun v hv => (hc1 v hv).configured hu1
  have s2 : ∀ v, v ∈ vs2 → v ∈ us := fun v hv => (hc2 v hv).configured hu2
  obtain ⟨both, rest, hb, hr, hlen, hboth, hrest⟩ := CLL.overlap us vs2 hn2 s2 vs1 hn1 s1
  have hle := length_le_of_nodup_subset (rest ++ vs2) us hr fun a ha =>
    (List.mem_append.mp ha).elim (fun h => s1 a (hrest a h)) (s2 a)
  refine ⟨both, hb, ?_, fun v hv => ⟨hc1 v (hboth v hv).1, hc2 v (hboth v hv).2⟩⟩
  simp only [List.length_append] at hle
  omega

/-! ## The bound -/

/-- As far as the Receipts `rs` show, the services a verifier counts as `v`
apply the policy and keep one state between them: every checkpoint that a
Receipt of theirs in `rs` verifies for and names in `cll-continuity` is one
that a single service, reached by submissions, asserted continuity for. Only
the digest is matched, not `status` or `iat`. The Receipts are a given finite
list, so a service that goes on registering satisfies this at any point of
its run, provided every Receipt of it that verifies was issued by it. For a verifier that counts each service as itself this is one
service keeping its state. For one that counts an operator's services as one
it also says those services share their state. -/
def KeepsState (countsAs : ServiceId → ServiceId) (rs : List Receipt) (v : ServiceId) :
    Prop :=
  ∃ s : Service, s.Reachable ∧
    ∀ (r : Receipt) (st : Statement) (status : Nat), r ∈ rs →
      countsAs r.service = v → VerifiesInclusion r st →
      r.continuity = .array status st.digest →
      ∃ reg, reg ∈ s.registered ∧ Asserted reg ∧ reg.statement.digest = st.digest

/-- A service that keeps its state, as far as the Receipts presented to the
two verifiers show, is not counted for two checkpoints of one log identity
unless one is reached from the other. -/
theorem KeepsState.compatible {pol1 pol2 : Policy} {now1 now2 : Int} {st1 st2 : Statement}
    {rs1 rs2 : List Receipt} {v : ServiceId}
    (hsame : ∀ x, x ∈ pol2.services → pol2.countsAs x = pol1.countsAs x)
    (hid : st1.logId = st2.logId)
    (hk : KeepsState pol1.countsAs (rs1 ++ rs2) v)
    (c1 : CountedFor pol1 now1 st1 rs1 v) (c2 : CountedFor pol2 now2 st2 rs2 v) :
    Signed.Chain st1.signed st2.signed ∨ Signed.Chain st2.signed st1.signed := by
  obtain ⟨s, hreach, hk⟩ := hk
  obtain ⟨r1, hr1, hv1, _, _, hinc1, ⟨status1, hcont1, _⟩, _⟩ := c1
  obtain ⟨r2, hr2, hv2, _, hcfg2, hinc2, ⟨status2, hcont2, _⟩, _⟩ := c2
  obtain ⟨reg1, hm1, a1, hd1⟩ :=
    hk r1 st1 status1 (List.mem_append_left _ hr1) hv1 hinc1 hcont1
  obtain ⟨reg2, hm2, a2, hd2⟩ :=
    hk r2 st2 status2 (List.mem_append_right _ hr2) ((hsame _ hcfg2).symm.trans hv2) hinc2 hcont2
  have e1 : reg1.statement.signed = st1.signed := sigDigest_inj hd1
  have e2 : reg2.statement.signed = st2.signed := sigDigest_inj hd2
  have hid' : reg1.statement.logId = reg2.statement.logId := by
    simp only [Statement.logId, e1, e2]; exact hid
  have := hreach.one_history hm1 hm2 a1 a2 hid'
  rwa [e1, e2] at this

/-- "Showing the two verifiers incompatible histories of one log identity
therefore takes at least max(0, 2q - n) colluding services": if each of two
verifiers, whose configured services are counted among the `n` of `us` and
who count alike the services the second configures,
has counted Receipts from `q` distinct services, for two checkpoints of one
log identity neither of which is reached from the other, then at least
`2q - n` of those `n` services, each of which each verifier counted a
Receipt from, did not keep their state as far as the Receipts presented
show. -/
theorem collusion_bound {pol1 pol2 : Policy} {now1 now2 : Int} {st1 st2 : Statement}
    {rs1 rs2 : List Receipt} {q : Nat} (us : List ServiceId)
    (hu1 : ∀ x, x ∈ pol1.services → pol1.countsAs x ∈ us)
    (hu2 : ∀ x, x ∈ pol2.services → pol2.countsAs x ∈ us)
    (hsame : ∀ x, x ∈ pol2.services → pol2.countsAs x = pol1.countsAs x)
    (m1 : Meets pol1 now1 st1 rs1 q) (m2 : Meets pol2 now2 st2 rs2 q)
    (hid : st1.logId = st2.logId)
    (hfork1 : ¬ Signed.Chain st1.signed st2.signed)
    (hfork2 : ¬ Signed.Chain st2.signed st1.signed) :
    ∃ bad : List ServiceId, bad.Nodup ∧ 2 * q ≤ bad.length + us.length ∧
      ∀ v, v ∈ bad → v ∈ us ∧ CountedFor pol1 now1 st1 rs1 v ∧
        CountedFor pol2 now2 st2 rs2 v ∧ ¬ KeepsState pol1.countsAs (rs1 ++ rs2) v := by
  obtain ⟨both, hb, hlen, hboth⟩ :=
    Meets.overlap us hu1 hu2 m1 m2
  refine ⟨both, hb, hlen, fun v hv =>
    ⟨(hboth v hv).1.configured hu1, (hboth v hv).1, (hboth v hv).2, fun hk => ?_⟩⟩
  cases hk.compatible hsame hid (hboth v hv).1 (hboth v hv).2 with
  | inl h => exact hfork1 h
  | inr h => exact hfork2 h

end CLL
