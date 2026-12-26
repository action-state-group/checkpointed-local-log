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

/-! ## The entries appended are fixed by the two checkpoints

No log is assumed behind `c1` here: only its size and peak values. -/

/-- The size and the peak heights of a frontier. -/
def Frontier.shape (f : Frontier) : Nat × List Nat :=
  (f.size, f.peaks.map Prod.fst)

theorem mergePeaks_shape : ∀ (ps : List (Nat × Hash)) (size h : Nat) (v : Hash),
    (mergePeaks size h v ps).shape = mergeShape size h (ps.map Prod.fst)
  | [], size, h, v => by simp [mergePeaks, Frontier.shape, mergeShape]
  | (g, u) :: rest, size, h, v => by
      unfold mergePeaks
      simp only [List.map_cons, mergeShape]
      split
      · rw [mergePeaks_shape rest]
      · simp [Frontier.shape]

theorem Frontier.append_shape (f : Frontier) (e : Entry) :
    (f.append e).shape = stepShape f.shape := by
  show (mergePeaks (f.size + 1) 0 (leafHash (f.size + 1) e) f.peaks).shape = _
  rw [mergePeaks_shape]; rfl

theorem Frontier.appendAll_shape : ∀ (es : List Entry) (f : Frontier) (n : Nat),
    f.shape = shapeN n → (f.appendAll es).shape = shapeN (n + es.length)
  | [], _, _, h => h
  | e :: es, f, n, h => by
      have hstep : (f.append e).shape = shapeN (n + 1) := by
        rw [Frontier.append_shape, h]; rfl
      have hlen : n + (e :: es).length = n + 1 + es.length := by
        simp only [List.length_cons]; omega
      rw [hlen]
      exact Frontier.appendAll_shape es (f.append e) (n + 1) hstep

/-- With the heights fixed, `mergePeaks` loses nothing: the value stored and
the peaks before it can be read back. -/
theorem mergePeaks_inj : ∀ (ps ps' : List (Nat × Hash)) (size h : Nat) (v v' : Hash),
    ps.map Prod.fst = ps'.map Prod.fst →
    mergePeaks size h v ps = mergePeaks size h v' ps' → v = v' ∧ ps = ps'
  | [], [], size, h, v, v', _, heq => by
      simp only [mergePeaks, Frontier.mk.injEq, List.cons.injEq, Prod.mk.injEq] at heq
      exact ⟨heq.2.1.2, rfl⟩
  | [], _ :: _, _, _, _, _, hh, _ => by simp at hh
  | _ :: _, [], _, _, _, _, hh, _ => by simp at hh
  | (g, u) :: rest, (g', u') :: rest', size, h, v, v', hh, heq => by
      simp only [List.map_cons, List.cons.injEq] at hh
      obtain ⟨hg, hrest⟩ := hh
      subst hg
      unfold mergePeaks at heq
      by_cases hhg : h = g
      · simp only [hhg, ite_true] at heq
        obtain ⟨hn, hr⟩ := mergePeaks_inj rest rest' (size + 1) (g + 1) _ _ hrest heq
        obtain ⟨_, hu, hv⟩ := nodeHash_inj hn
        subst hu; subst hv; subst hr
        exact ⟨rfl, rfl⟩
      · simp only [hhg, ite_false, Frontier.mk.injEq, List.cons.injEq, Prod.mk.injEq] at heq
        obtain ⟨_, ⟨_, hv⟩, ⟨_, hu⟩, hr⟩ := heq
        subst hv; subst hu; subst hr
        exact ⟨rfl, rfl⟩

/-- An append can be undone: two frontiers of one shape that give the same
frontier after one append were the same, and so was the entry. -/
theorem Frontier.append_inj {f f' : Frontier} {e e' : Entry}
    (hshape : f.shape = f'.shape) (h : f.append e = f'.append e') : f = f' ∧ e = e' := by
  have hsize : f.size = f'.size := congrArg Prod.fst hshape
  have hheights : f.peaks.map Prod.fst = f'.peaks.map Prod.fst := congrArg Prod.snd hshape
  unfold Frontier.append at h
  rw [← hsize] at h
  obtain ⟨hl, hp⟩ := mergePeaks_inj _ _ _ _ _ _ hheights h
  obtain ⟨_, he⟩ := leafHash_inj hl
  cases f; cases f'
  simp only at hsize hp
  subst hsize; subst hp
  exact ⟨rfl, he⟩

theorem Frontier.appendAll_snoc (f : Frontier) (es : List Entry) (e : Entry) :
    f.appendAll (es ++ [e]) = (f.appendAll es).append e := by
  simp [Frontier.appendAll, List.foldl_append]

/-- Appending two lists of one length to one frontier gives the same result
only if the lists are the same. Stated on reversed lists, so that the last
entry appended is the first one peeled off. -/
theorem Frontier.appendAll_reverse_inj (f : Frontier) (n : Nat) (hf : f.shape = shapeN n) :
    ∀ (ys ys' : List Entry), ys.length = ys'.length →
      f.appendAll ys.reverse = f.appendAll ys'.reverse → ys = ys'
  | [], [], _, _ => rfl
  | [], _ :: _, hl, _ => by simp at hl
  | _ :: _, [], hl, _ => by simp at hl
  | y :: ys, y' :: ys', hl, h => by
      simp only [List.length_cons, Nat.add_right_cancel_iff] at hl
      simp only [List.reverse_cons, Frontier.appendAll_snoc] at h
      have hs : (f.appendAll ys.reverse).shape = (f.appendAll ys'.reverse).shape := by
        rw [Frontier.appendAll_shape _ f n hf, Frontier.appendAll_shape _ f n hf]
        simp [hl]
      obtain ⟨hprev, hy⟩ := Frontier.append_inj hs h
      rw [hy, Frontier.appendAll_reverse_inj f n hf ys ys' hl hprev]

/-- A checkpoint opens to at most one frontier, and that frontier has the
shape of a log of some number of entries. -/
theorem opens_unique {c : Checkpoint} {f f' : Frontier} (h : Opens c f) (h' : Opens c f') :
    f = f' ∧ ∃ n, f.shape = shapeN n := by
  obtain ⟨hm, n, hn, hh⟩ := h
  obtain ⟨hm', n', hn', hh'⟩ := h'
  have hnn : n = n' := by
    rcases Nat.lt_trichotomy n n' with hlt | heq | hgt
    · have := sizeN_strictMono hlt; omega
    · exact heq
    · have := sizeN_strictMono hgt; omega
  subst hnn
  have hs : f.size = f'.size := hm.1.symm.trans hm'.1
  have hv : f.peaks.map Prod.snd = f'.peaks.map Prod.snd := by
    have := congrArg List.reverse (hm.2.symm.trans hm'.2)
    simpa only [List.reverse_reverse] using this
  have hp := pairs_ext _ _ (hh.trans hh'.symm) hv
  have hshape : f.shape = shapeN n := by
    show (f.size, f.peaks.map Prod.fst) = shapeN n
    rw [hh, ← hm.1, ← hn]; rfl
  refine ⟨?_, n, hshape⟩
  cases f; cases f'
  simp only at hs hp
  rw [hs, hp]

/-- Two checkpoints fix the entries appended between them, with no log
assumed behind the first: a prover that holds only `c1`'s peaks has no choice
of interval. -/
theorem appends_unique {c1 c2 : Checkpoint} {x x' : List Entry}
    (h : Appends c1 c2 x) (h' : Appends c1 c2 x') : x = x' := by
  obtain ⟨f, hf, hm⟩ := h
  obtain ⟨f', hf', hm'⟩ := h'
  obtain ⟨hff, n, hshape⟩ := opens_unique hf hf'
  subst hff
  have hsx := Frontier.appendAll_shape x f n hshape
  have hsx' := Frontier.appendAll_shape x' f n hshape
  have hsize : sizeN (n + x.length) = sizeN (n + x'.length) := by
    have a : (f.appendAll x).size = sizeN (n + x.length) := congrArg Prod.fst hsx
    have b : (f.appendAll x').size = sizeN (n + x'.length) := congrArg Prod.fst hsx'
    rw [← a, ← b, ← hm.1, ← hm'.1]
  have hlen : x.length = x'.length := by
    rcases Nat.lt_trichotomy x.length x'.length with hlt | heq | hgt
    · have := sizeN_strictMono (show n + x.length < n + x'.length by omega); omega
    · exact heq
    · have := sizeN_strictMono (show n + x'.length < n + x.length by omega); omega
  have hheights : (f.appendAll x).peaks.map Prod.fst = (f.appendAll x').peaks.map Prod.fst := by
    have a : (f.appendAll x).peaks.map Prod.fst = (shapeN (n + x.length)).2 := congrArg Prod.snd hsx
    have b : (f.appendAll x').peaks.map Prod.fst = (shapeN (n + x'.length)).2 := congrArg Prod.snd hsx'
    rw [a, b, hlen]
  have hvalues : (f.appendAll x).peaks.map Prod.snd = (f.appendAll x').peaks.map Prod.snd := by
    have := congrArg List.reverse (hm.2.symm.trans hm'.2)
    simpa only [List.reverse_reverse] using this
  have hpeaks := pairs_ext _ _ hheights hvalues
  have hfs : (f.appendAll x).size = (f.appendAll x').size := hm.1.symm.trans hm'.1
  have hfront : f.appendAll x = f.appendAll x' := by
    generalize f.appendAll x = a at hpeaks hfs
    generalize f.appendAll x' = b at hpeaks hfs
    cases a; cases b
    simp only at hfs hpeaks
    rw [hfs, hpeaks]
  have := Frontier.appendAll_reverse_inj f n hshape x.reverse x'.reverse
    (by simp [hlen]) (by simpa using hfront)
  simpa using congrArg List.reverse this

end CLL
