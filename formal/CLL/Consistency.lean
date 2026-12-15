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

end CLL
