-- SPDX-License-Identifier: Apache-2.0
import CLL.Consistency
import CLL.Append
/-!
# A predicate over a log interval

The statement of issue #271: between checkpoint `c1` and checkpoint `c2`
of one log, the log grew validly, and every entry added in that interval
satisfies a predicate `P`.

`Target` is the proposition a later proof (Phase 2) has to establish from
its public inputs. Nothing here says how it is proved.
-/

namespace CLL

/-- The entries `x` are an interval from `c1` to `c2`: some log committed
by `c1`, with `x` appended, is committed by `c2`. -/
def IsInterval (c1 c2 : Checkpoint) (x : List Entry) : Prop :=
  ∃ es : List Entry, Commits c1 (build es) ∧ Commits c2 (build (es ++ x))

theorem extends_iff_interval {c1 c2 : Checkpoint} :
    Extends c1 c2 ↔ c1.logId = c2.logId ∧ ∃ x, IsInterval c1 c2 x := by
  constructor
  · rintro ⟨hid, es, x, h1, h2⟩
    exact ⟨hid, x, es, h1, h2⟩
  · rintro ⟨hid, x, es, h1, h2⟩
    exact ⟨hid, es, x, h1, h2⟩

/-- The entries of a log are fixed by its state. -/
theorem build_inj {es es' : List Entry} (h : build es = build es') : es = es' := by
  have := congrArg Mmr.leaves h
  rw [build_leaves, build_leaves] at this
  have := congrArg (List.map Prod.snd) this
  simpa [labelFrom_snd] using this

/-- Two checkpoints fix the interval between them: the entries a proof
speaks about are not the prover's choice. -/
theorem interval_unique {c1 c2 : Checkpoint} {x x' : List Entry}
    (h : IsInterval c1 c2 x) (h' : IsInterval c1 c2 x') : x = x' := by
  obtain ⟨es, h1, h2⟩ := h
  obtain ⟨es', h1', h2'⟩ := h'
  have hes : es = es' := build_inj (commits_unique h1 h1')
  subst hes
  have := build_inj (commits_unique h2 h2')
  exact List.append_cancel_left this

/-- A record an entry commits to. The log holds only its digest. -/
axiom Record : Type

axiom recordDigest : Record → Entry

/-- Collision resistance of the record digest, idealised as injectivity. -/
axiom recordDigest_inj {r s : Record} : recordDigest r = recordDigest s → r = s

theorem map_recordDigest_inj : ∀ (a b : List Record),
    a.map recordDigest = b.map recordDigest → a = b
  | [], [], _ => rfl
  | [], _ :: _, h => by simp at h
  | _ :: _, [], h => by simp at h
  | r :: a, s :: b, h => by
      simp only [List.map_cons, List.cons.injEq] at h
      rw [recordDigest_inj h.1, map_recordDigest_inj a b h.2]

/-- `P` holds over the interval from `c1` to `c2`: `c2` is a valid
extension of `c1`, every entry added is the digest of a record, and every
such record satisfies `P`. -/
def HoldsOver (P : Record → Bool) (c1 c2 : Checkpoint) : Prop :=
  c1.logId = c2.logId ∧
    ∃ rs : List Record, IsInterval c1 c2 (rs.map recordDigest) ∧ ∀ r, r ∈ rs → P r = true

theorem HoldsOver.extends {P : Record → Bool} {c1 c2 : Checkpoint}
    (h : HoldsOver P c1 c2) : Extends c1 c2 := by
  obtain ⟨hid, rs, hx, _⟩ := h
  exact extends_iff_interval.mpr ⟨hid, _, hx⟩

/-- A deterministic predicate: the program a proof runs. -/
axiom Predicate : Type

axiom Predicate.eval : Predicate → Record → Bool

/-- The digest that identifies a predicate, computed from the program. -/
axiom Predicate.digest : Predicate → Digest

/-- Collision resistance of the predicate digest, idealised as injectivity. -/
axiom Predicate.digest_inj {P Q : Predicate} : P.digest = Q.digest → P = Q

/-- The public inputs of a proof: the log identity, both checkpoints, the
predicate's digest and the result. -/
structure PublicInputs where
  logId : LogId
  c1 : Checkpoint
  c2 : Checkpoint
  predicateDigest : Digest
  result : Bool

/-- The statement a proof with public inputs `pub` establishes about the
predicate `P`: the inputs name `P` and one log, appending the digests of some
records to `c1`'s peaks gives `c2`, and `result` says whether all the records
satisfy `P`. A verifier accepts only `result = true`.
It does not say a log stands behind `c1`: a prover that sees only the entries
after `c1` cannot show that. -/
def Target (pub : PublicInputs) (P : Predicate) : Prop :=
  pub.predicateDigest = P.digest ∧
  pub.c1.logId = pub.logId ∧
  pub.c2.logId = pub.logId ∧
  ∃ rs : List Record, Appends pub.c1 pub.c2 (rs.map recordDigest) ∧
    pub.result = rs.all P.eval

/-- A target with result `true` is `HoldsOver`, for a `c1` that commits
some log. -/
theorem Target.holdsOver {pub : PublicInputs} {P : Predicate}
    (h : Target pub P) (hlog : ∃ es, Commits pub.c1 (build es))
    (hr : pub.result = true) :
    HoldsOver P.eval pub.c1 pub.c2 := by
  obtain ⟨_, h1, h2, rs, hx, hres⟩ := h
  obtain ⟨es, hes⟩ := hlog
  refine ⟨h1.trans h2.symm, rs, ⟨es, hes, (appends_iff hes).mp hx⟩, ?_⟩
  have hall : rs.all P.eval = true := hres ▸ hr
  exact fun e he => List.all_eq_true.mp hall e he

/-- Two proofs for the same checkpoints and predicate digest report the same
result. No log is assumed behind `c1`: the checkpoints alone fix the records
a proof speaks about. -/
theorem Target.result_unique {pub pub' : PublicInputs} {P Q : Predicate}
    (h : Target pub P) (h' : Target pub' Q)
    (h1 : pub.c1 = pub'.c1) (h2 : pub.c2 = pub'.c2)
    (hd : pub.predicateDigest = pub'.predicateDigest) : pub.result = pub'.result := by
  obtain ⟨hP, _, _, rs, hx, hres⟩ := h
  obtain ⟨hQ, _, _, rs', hx', hres'⟩ := h'
  have hPQ : P = Q := Predicate.digest_inj (hP.symm.trans (hd.trans hQ))
  rw [← h1, ← h2] at hx'
  have hrs : rs = rs' := map_recordDigest_inj _ _ (appends_unique hx hx')
  rw [hres, hres', hPQ, hrs]

/-- The other direction of `Target.holdsOver`: when `P` holds over the
interval, the target with result `true` holds, so an honest prover has
something to prove. -/
theorem Target.of_holdsOver {P : Predicate} {c1 c2 : Checkpoint}
    (h : HoldsOver P.eval c1 c2) :
    Target ⟨c1.logId, c1, c2, P.digest, true⟩ P := by
  obtain ⟨hid, rs, ⟨es, h1, h2⟩, hall⟩ := h
  refine ⟨rfl, rfl, hid.symm, rs, (appends_iff h1).mpr h2, ?_⟩
  exact (List.all_eq_true.mpr hall).symm

end CLL
