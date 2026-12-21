-- SPDX-License-Identifier: Apache-2.0
import CLL.Checkpoint
/-!
# Extension and the consistency proof

"Valid extension" between two checkpoints, and a consistency proof in the
sense of draft-ietf-scitt-receipts-mmr-profile-01 (`consistent_roots`,
`included_root`), as carried by a checkpoint ("Consistency Proof" and
check 8 of "Checking a Checkpoint" in the CLL draft).

The check modelled here is weaker than the profile's. The profile derives
the position and the side of every step of a path from index arithmetic,
requires the paths below the split to reach one value, and reassembles the
target accumulator with the right-peaks. Here a step states its position
and side, and a proof verifies as soon as every peak of the earlier
accumulator climbs to some peak of the later one. `consistency_sound` is
therefore proved for a check that accepts more.
-/

namespace CLL

/-- `c2` is a valid extension of `c1`: one log identity, and some log
committed by `c1` that, with further entries appended, is committed by
`c2`. -/
def Extends (c1 c2 : Checkpoint) : Prop :=
  c1.logId = c2.logId ∧
    ∃ es x : List Entry, Commits c1 (build es) ∧ Commits c2 (build (es ++ x))

/-- Every checkpoint of a log extends itself. -/
theorem Extends.refl {c : Checkpoint} {es : List Entry}
    (h : Commits c (build es)) : Extends c c :=
  ⟨rfl, es, [], h, by simpa using h⟩

/-- Extension is transitive. -/
theorem Extends.trans {c1 c2 c3 : Checkpoint}
    (h12 : Extends c1 c2) (h23 : Extends c2 c3) : Extends c1 c3 := by
  obtain ⟨hid, es, x, h1, h2⟩ := h12
  obtain ⟨hid', es', y, h2', h3⟩ := h23
  refine ⟨hid.trans hid', es, x ++ y, h1, ?_⟩
  have hstate : build (es ++ x) = build es' := commits_unique h2 h2'
  have : build (es ++ (x ++ y)) = build (es' ++ y) := by
    rw [← List.append_assoc, build_append (es ++ x) y, hstate, ← build_append]
  rw [this]
  exact h3

/-! ## The consistency proof -/

/-- One step of an inclusion path: the parent's position, the sibling's
value, and whether the sibling is the left child. -/
structure Step where
  pos : Nat
  sibling : Hash
  siblingOnLeft : Bool

/-- The parent value this step computes from the value below it. -/
noncomputable def Step.apply (s : Step) (v : Hash) : Hash :=
  if s.siblingOnLeft then nodeHash s.pos s.sibling v
  else nodeHash s.pos v s.sibling

/-- `included_root`: fold a path from a node value up to a root. -/
noncomputable def climb : Hash → List Step → Hash
  | v, [] => v
  | v, s :: rest => climb (s.apply v) rest

/-- A consistency proof: one path for each peak of the earlier
accumulator, in accumulator order. -/
structure ConsistencyProof where
  paths : List (List Step)

/-- Every value climbs, by its path, to a value of `target`. -/
def pathsVerify (target : List Hash) : List Hash → List (List Step) → Prop
  | [], [] => True
  | v :: vs, p :: ps => climb v p ∈ target ∧ pathsVerify target vs ps
  | _, _ => False

/-- The proof verifies from `c1` to `c2`. -/
def ConsistencyProof.Verifies (π : ConsistencyProof) (c1 c2 : Checkpoint) : Prop :=
  pathsVerify c2.accumulator c1.accumulator π.paths

theorem pathsVerify_mem {target : List Hash} : ∀ {vs : List Hash} {ps : List (List Step)},
    pathsVerify target vs ps → ∀ v, v ∈ vs → ∃ p, climb v p ∈ target
  | [], [], _, v, hv => by simp at hv
  | [], _ :: _, h, _, _ => by simp [pathsVerify] at h
  | _ :: _, [], h, _, _ => by simp [pathsVerify] at h
  | w :: vs, p :: ps, h, v, hv => by
      simp only [pathsVerify] at h
      simp only [List.mem_cons] at hv
      cases hv with
      | inl hv => subst hv; exact ⟨p, h.1⟩
      | inr hv => exact pathsVerify_mem h.2 v hv

/-- `s` is `t` or a tree below it. -/
inductive Tree.Sub : Tree → Tree → Prop
  | refl (t : Tree) : Tree.Sub t t
  | left {s l : Tree} (p : Nat) (r : Tree) : Tree.Sub s l → Tree.Sub s (Tree.node p l r)
  | right {s r : Tree} (p : Nat) (l : Tree) : Tree.Sub s r → Tree.Sub s (Tree.node p l r)

theorem Tree.Sub.trans {a b c : Tree} (hab : Tree.Sub a b) (hbc : Tree.Sub b c) :
    Tree.Sub a c := by
  induction hbc with
  | refl => exact hab
  | left p r _ ih => exact Tree.Sub.left p r ih
  | right p l _ ih => exact Tree.Sub.right p l ih

theorem Tree.Sub.leaves_subset {s t : Tree} (h : Tree.Sub s t) :
    ∀ x, x ∈ s.leaves → x ∈ t.leaves := by
  induction h with
  | refl => exact fun _ hx => hx
  | left p r _ ih =>
    intro x hx
    simp only [Tree.leaves, List.mem_append]
    exact Or.inl (ih x hx)
  | right p l _ ih =>
    intro x hx
    simp only [Tree.leaves, List.mem_append]
    exact Or.inr (ih x hx)

/-- A value that climbs to the root value of `T` is the value of a tree in
`T`. The positions and sides the path states cannot matter: every node
value commits its position and its two children. -/
theorem climb_sub : ∀ (path : List Step) (v : Hash) (T : Tree),
    climb v path = T.hash → ∃ S, Tree.Sub S T ∧ S.hash = v
  | [], v, T, h => ⟨T, Tree.Sub.refl T, h.symm⟩
  | s :: rest, v, T, h => by
      obtain ⟨S', hsub, hS'⟩ := climb_sub rest (s.apply v) T h
      cases S' with
      | leaf p e =>
        have hl : leafHash p e = s.apply v := hS'
        unfold Step.apply at hl
        split at hl
        · exact absurd hl (leaf_ne_node _ _ _ _ _)
        · exact absurd hl (leaf_ne_node _ _ _ _ _)
      | node p l r =>
        have hn : nodeHash p l.hash r.hash = s.apply v := hS'
        unfold Step.apply at hn
        split at hn
        · have ⟨_, _, hr⟩ := nodeHash_inj hn
          exact ⟨r, (Tree.Sub.right p l (Tree.Sub.refl r)).trans hsub, hr⟩
        · have ⟨_, hl, _⟩ := nodeHash_inj hn
          exact ⟨l, (Tree.Sub.left p r (Tree.Sub.refl l)).trans hsub, hl⟩

/-- If `c1` and `c2` are checkpoints of the logs `a` and `b`, and a
consistency proof from `c1` to `c2` verifies, then `b` starts with `a`. -/
theorem consistency_prefix {c1 c2 : Checkpoint} {a b : List Entry}
    (h1 : Commits c1 (build a)) (h2 : Commits c2 (build b))
    {π : ConsistencyProof} (hv : π.Verifies c1 c2) : ∃ x, b = a ++ x := by
  have hsub : ∀ x, x ∈ (build a).leaves → x ∈ (build b).leaves := by
    intro x hx
    obtain ⟨t, ht, hxt⟩ := mem_forestLeaves.mp hx
    have hacc : t.hash ∈ c1.accumulator := by
      rw [h1.2]; exact mem_accumulator.mpr ⟨t, ht, rfl⟩
    obtain ⟨p, hp⟩ := pathsVerify_mem hv _ hacc
    rw [h2.2] at hp
    obtain ⟨T, hT, hTv⟩ := mem_accumulator.mp hp
    obtain ⟨S, hS, hSv⟩ := climb_sub p t.hash T hTv.symm
    have : S = t := Tree.hash_inj S t hSv
    subst this
    exact mem_forestLeaves.mpr ⟨T, hT, hS.leaves_subset x hxt⟩
  rw [build_leaves, build_leaves] at hsub
  exact prefix_of_label_subset a b 0 hsub

/-- A consistency proof that verifies implies extension, for checkpoints
of one log identity that each commit some log. -/
theorem consistency_sound {c1 c2 : Checkpoint} {a b : List Entry}
    (hid : c1.logId = c2.logId)
    (h1 : Commits c1 (build a)) (h2 : Commits c2 (build b))
    {π : ConsistencyProof} (hv : π.Verifies c1 c2) : Extends c1 c2 := by
  obtain ⟨x, hx⟩ := consistency_prefix h1 h2 hv
  exact ⟨hid, a, x, h1, hx ▸ h2⟩

end CLL
