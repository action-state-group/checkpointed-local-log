-- SPDX-License-Identifier: Apache-2.0
import CLL.Checkpoint
/-!
# Appending to a checkpoint's peaks

A checkpoint does not carry the log. It carries the size and the peak values,
and the peak heights follow from the size. That is enough to append to, so a
prover needs only the entries added after `c1`.
-/

namespace CLL

/-- The log as a checkpoint shows it: the size, and each peak's height and
value, lowest first. -/
structure Frontier where
  size : Nat
  peaks : List (Nat × Hash)

/-- `mergeInto` on peak values: the new node has height `h` and value `v`. -/
noncomputable def mergePeaks : Nat → Nat → Hash → List (Nat × Hash) → Frontier
  | size, h, v, [] => ⟨size, [(h, v)]⟩
  | size, h, v, (g, u) :: rest =>
    if h = g then mergePeaks (size + 1) (g + 1) (nodeHash (size + 1) u v) rest
    else ⟨size, (h, v) :: (g, u) :: rest⟩

noncomputable def Frontier.append (f : Frontier) (e : Entry) : Frontier :=
  mergePeaks (f.size + 1) 0 (leafHash (f.size + 1) e) f.peaks

noncomputable def Frontier.appendAll (f : Frontier) (es : List Entry) : Frontier :=
  es.foldl Frontier.append f

noncomputable def Tree.top (t : Tree) : Nat × Hash := (t.height, t.hash)

noncomputable def Mmr.frontier (m : Mmr) : Frontier := ⟨m.size, m.peaks.map Tree.top⟩

theorem mergeInto_frontier : ∀ (ps : List Tree) (size : Nat) (t : Tree),
    (mergeInto size t ps).frontier = mergePeaks size t.height t.hash (ps.map Tree.top)
  | [], size, t => by simp [mergeInto, Mmr.frontier, mergePeaks, Tree.top]
  | u :: rest, size, t => by
      unfold mergeInto
      simp only [List.map_cons, Tree.top, mergePeaks]
      split
      next h =>
        rw [mergeInto_frontier rest]
        simp only [Tree.height, Tree.hash]
      next h => simp [Mmr.frontier, Tree.top]

theorem Mmr.appendAll_frontier : ∀ (es : List Entry) (m : Mmr),
    (m.appendAll es).frontier = m.frontier.appendAll es
  | [], _ => rfl
  | e :: es, m => by
      have h : (m.append e).frontier = m.frontier.append e := by
        show (mergeInto (m.size + 1) (Tree.leaf (m.size + 1) e) m.peaks).frontier = _
        rw [mergeInto_frontier]; rfl
      show ((m.append e).appendAll es).frontier = (m.frontier.append e).appendAll es
      rw [Mmr.appendAll_frontier es, h]

theorem appendAll_shape : ∀ (es : List Entry) (m : Mmr) (n : Nat),
    m.shape = shapeN n → (m.appendAll es).shape = shapeN (n + es.length)
  | [], _, _, h => h
  | e :: es, m, n, h => by
      have hstep : (m.append e).shape = shapeN (n + 1) := by
        rw [Mmr.append_shape, h]; rfl
      have hlen : n + (e :: es).length = n + 1 + es.length := by
        simp only [List.length_cons]; omega
      rw [hlen]
      exact appendAll_shape es (m.append e) (n + 1) hstep

theorem build_shape (es : List Entry) : (build es).shape = shapeN es.length := by
  simpa [build] using appendAll_shape es Mmr.empty 0 rfl

/-- `c` carries the size and the peak values of `f`. -/
def Matches (c : Checkpoint) (f : Frontier) : Prop :=
  c.size = f.size ∧ c.accumulator = (f.peaks.map Prod.snd).reverse

theorem commits_iff_matches (c : Checkpoint) (m : Mmr) :
    Commits c m ↔ Matches c m.frontier := by
  have : m.frontier.peaks.map Prod.snd = m.peaks.map Tree.hash := by
    simp [Mmr.frontier, Tree.top, Function.comp_def]
  unfold Commits Matches Mmr.accumulator
  rw [this]
  rfl

/-- `f` is what `c` shows: its values, with the heights the size fixes. Every
condition is on `c` itself. -/
def Opens (c : Checkpoint) (f : Frontier) : Prop :=
  Matches c f ∧ ∃ n, sizeN n = c.size ∧ f.peaks.map Prod.fst = (shapeN n).2

/-- Appending `x` to the peaks of `c1` gives `c2`. -/
def Appends (c1 c2 : Checkpoint) (x : List Entry) : Prop :=
  ∃ f, Opens c1 f ∧ Matches c2 (f.appendAll x)

theorem pairs_ext {α β : Type} : ∀ (a b : List (α × β)),
    a.map Prod.fst = b.map Prod.fst → a.map Prod.snd = b.map Prod.snd → a = b
  | [], [], _, _ => rfl
  | [], _ :: _, h, _ => by simp at h
  | _ :: _, [], h, _ => by simp at h
  | p :: a, q :: b, h1, h2 => by
      simp only [List.map_cons, List.cons.injEq] at h1 h2
      rw [pairs_ext a b h1.2 h2.2, Prod.ext h1.1 h2.1]

/-- If some log stands behind `c`, the only peaks `c` opens to are that log's. -/
theorem opens_iff {c : Checkpoint} {es : List Entry} (h : Commits c (build es))
    (f : Frontier) : Opens c f ↔ f = (build es).frontier := by
  have hshape := build_shape es
  have hsize : sizeN es.length = c.size := by
    rw [h.1]; exact (congrArg Prod.fst hshape).symm
  have hheights : (build es).frontier.peaks.map Prod.fst = (shapeN es.length).2 := by
    have := congrArg Prod.snd hshape
    simpa [Mmr.shape, Mmr.frontier, Tree.top, Function.comp_def] using this
  have hm := (commits_iff_matches _ _).mp h
  constructor
  · rintro ⟨hf, n, hn, hfh⟩
    have hlen : n = es.length := by
      rcases Nat.lt_trichotomy n es.length with hlt | heq | hgt
      · have := sizeN_strictMono hlt; omega
      · exact heq
      · have := sizeN_strictMono hgt; omega
    subst hlen
    have hs : f.size = (build es).frontier.size := hf.1.symm.trans hm.1
    have hv : f.peaks.map Prod.snd = (build es).frontier.peaks.map Prod.snd := by
      have := congrArg List.reverse (hf.2.symm.trans hm.2)
      simpa only [List.reverse_reverse] using this
    have hp := pairs_ext _ _ (hfh.trans hheights.symm) hv
    cases f
    simp only at hs hp
    rw [hs, hp]
  · rintro rfl
    exact ⟨hm, es.length, hsize, hheights⟩

/-- With some log behind `c1`, appending to its peaks is appending to that log. -/
theorem appends_iff {c1 c2 : Checkpoint} {es x : List Entry}
    (h : Commits c1 (build es)) : Appends c1 c2 x ↔ Commits c2 (build (es ++ x)) := by
  rw [commits_iff_matches, build_append, Mmr.appendAll_frontier]
  constructor
  · rintro ⟨f, hf, h2⟩
    rwa [(opens_iff h f).mp hf] at h2
  · intro h2
    exact ⟨_, (opens_iff h _).mpr rfl, h2⟩

end CLL
