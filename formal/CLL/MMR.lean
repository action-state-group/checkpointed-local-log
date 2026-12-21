-- SPDX-License-Identifier: Apache-2.0
/-!
# The MMR of a Checkpointed Local Log

The log of draft-mih-scitt-checkpointed-local-log-04, "The Log Structure": a
Merkle Mountain Range as in draft-ietf-scitt-receipts-mmr-profile-01,
Section 3, with the CLL leaf.

The model keeps the MMR as a forest of perfect binary trees (the peaks),
not as the flat node array of the profile. Each node carries the position
the profile commits in its hash: its 1-based index in the flat array.
-/

namespace CLL

/-- A 32-byte digest. Nothing about its bytes is modelled. -/
axiom Digest : Type

/-- An entry of the log. "An entry is already a 32-byte digest". -/
abbrev Entry := Digest

/-- A node value. -/
abbrev Hash := Digest

/-- The CLL leaf value at position `pos`:
`SHA-256(0x00 || pos || SHA-256("") || entry)`. -/
axiom leafHash : Nat → Entry → Hash

/-- `hash_pospair64(pos, a, b)`: `SHA-256(pos || a || b)`. -/
axiom nodeHash : Nat → Hash → Hash → Hash

/-- Collision resistance of the leaf rule, idealised as injectivity. -/
axiom leafHash_inj {p q : Nat} {e f : Entry} :
    leafHash p e = leafHash q f → p = q ∧ e = f

/-- Collision resistance of the node rule, idealised as injectivity. -/
axiom nodeHash_inj {p q : Nat} {a b c d : Hash} :
    nodeHash p a b = nodeHash q c d → p = q ∧ a = c ∧ b = d

/-- A leaf value is never a node value: the leaf pre-image is 73 bytes and
starts with 0x00, the node pre-image is 72 bytes. -/
axiom leaf_ne_node (p q : Nat) (e : Entry) (a b : Hash) :
    leafHash p e ≠ nodeHash q a b

/-- A perfect binary tree of the MMR, with the position of every node. -/
inductive Tree where
  | leaf (pos : Nat) (entry : Entry)
  | node (pos : Nat) (left right : Tree)

namespace Tree

/-- The height `g` of the profile: 0 for a leaf. -/
def height : Tree → Nat
  | leaf _ _ => 0
  | node _ l _ => l.height + 1

/-- The node value of the root. -/
noncomputable def hash : Tree → Hash
  | leaf p e => leafHash p e
  | node p l r => nodeHash p l.hash r.hash

/-- The leaves under the root, left to right, each with its position. -/
def leaves : Tree → List (Nat × Entry)
  | leaf p e => [(p, e)]
  | node _ l r => l.leaves ++ r.leaves

/-- Two trees with the same root value are the same tree. -/
theorem hash_inj : ∀ (t u : Tree), t.hash = u.hash → t = u
  | leaf p e, leaf q f, h => by
      have h' : leafHash p e = leafHash q f := h
      have ⟨hp, he⟩ := leafHash_inj h'
      subst hp; subst he; rfl
  | leaf p e, node q l r, h => by
      have h' : leafHash p e = nodeHash q l.hash r.hash := h
      exact absurd h' (leaf_ne_node p q e l.hash r.hash)
  | node p l r, leaf q f, h => by
      have h' : nodeHash p l.hash r.hash = leafHash q f := h
      exact absurd h'.symm (leaf_ne_node q p f l.hash r.hash)
  | node p l r, node q l' r', h => by
      have h' : nodeHash p l.hash r.hash = nodeHash q l'.hash r'.hash := h
      have ⟨hp, hl, hr⟩ := nodeHash_inj h'
      have el := hash_inj l l' hl
      have er := hash_inj r r' hr
      subst hp; subst el; subst er; rfl

end Tree

/-- The state of the log: the number of nodes (the profile's MMR size, the
checkpoint's `log_size`) and the peaks, lowest first. -/
structure Mmr where
  size : Nat
  peaks : List Tree

namespace Mmr

/-- The empty log. -/
def empty : Mmr := ⟨0, []⟩

end Mmr

/-- The loop of `add_leaf_hash`: `t` has just been stored and the MMR holds
`size` nodes. While `t` and the peak before it have the same height, store
their parent at position `size + 1`. -/
def mergeInto : Nat → Tree → List Tree → Mmr
  | size, t, [] => ⟨size, [t]⟩
  | size, t, u :: rest =>
    if t.height = u.height then
      mergeInto (size + 1) (Tree.node (size + 1) u t) rest
    else
      ⟨size, t :: u :: rest⟩

namespace Mmr

/-- `add_leaf_hash` with the CLL leaf: the leaf is stored at position
`size + 1`, where `size` is the log size before the append. -/
def append (m : Mmr) (e : Entry) : Mmr :=
  mergeInto (m.size + 1) (Tree.leaf (m.size + 1) e) m.peaks

/-- Append entries in order. -/
def appendAll (m : Mmr) (es : List Entry) : Mmr :=
  es.foldl append m

/-- The accumulator: the peak values, tallest first ("Commitment
Encoding"). -/
noncomputable def accumulator (m : Mmr) : List Hash :=
  (m.peaks.map Tree.hash).reverse

end Mmr

/-- The leaves of a list of peaks given lowest first, in log order. -/
def forestLeaves : List Tree → List (Nat × Entry)
  | [] => []
  | t :: rest => forestLeaves rest ++ t.leaves

/-- Every entry of the log, in order, with its leaf position. -/
def Mmr.leaves (m : Mmr) : List (Nat × Entry) :=
  forestLeaves m.peaks

/-- The log holding exactly `es`. -/
def build (es : List Entry) : Mmr :=
  Mmr.empty.appendAll es

theorem build_append (es x : List Entry) :
    build (es ++ x) = (build es).appendAll x := by
  simp [build, Mmr.appendAll, List.foldl_append]

/-! ## Leaves are kept by an append -/

theorem mergeInto_leaves : ∀ (ps : List Tree) (size : Nat) (t : Tree),
    (mergeInto size t ps).leaves = forestLeaves ps ++ t.leaves
  | [], size, t => by simp [mergeInto, Mmr.leaves, forestLeaves]
  | u :: rest, size, t => by
      unfold mergeInto
      split
      · rw [mergeInto_leaves rest]
        simp [forestLeaves, Tree.leaves, List.append_assoc]
      · simp [Mmr.leaves, forestLeaves]

theorem Mmr.append_leaves (m : Mmr) (e : Entry) :
    (m.append e).leaves = m.leaves ++ [(m.size + 1, e)] := by
  show (mergeInto (m.size + 1) (Tree.leaf (m.size + 1) e) m.peaks).leaves = _
  rw [mergeInto_leaves]; rfl

theorem mem_forestLeaves {x : Nat × Entry} : ∀ {ps : List Tree},
    x ∈ forestLeaves ps ↔ ∃ t, t ∈ ps ∧ x ∈ t.leaves
  | [] => by simp [forestLeaves]
  | t :: rest => by
      simp only [forestLeaves, List.mem_append, List.mem_cons]
      rw [mem_forestLeaves (ps := rest)]
      constructor
      · rintro (⟨u, hu, hx⟩ | hx)
        · exact ⟨u, Or.inr hu, hx⟩
        · exact ⟨t, Or.inl rfl, hx⟩
      · rintro ⟨u, hu | hu, hx⟩
        · subst hu; exact Or.inr hx
        · exact Or.inl ⟨u, hu, hx⟩

/-! ## The shape of the log depends only on the number of entries -/

/-- The size and the peak heights, lowest first. No hash is involved. -/
def Mmr.shape (m : Mmr) : Nat × List Nat :=
  (m.size, m.peaks.map Tree.height)

/-- `mergeInto` on heights alone. -/
def mergeShape : Nat → Nat → List Nat → Nat × List Nat
  | size, h, [] => (size, [h])
  | size, h, g :: rest =>
    if h = g then mergeShape (size + 1) (g + 1) rest
    else (size, h :: g :: rest)

theorem mergeInto_shape : ∀ (ps : List Tree) (size : Nat) (t : Tree),
    (mergeInto size t ps).shape = mergeShape size t.height (ps.map Tree.height)
  | [], size, t => by simp [mergeInto, Mmr.shape, mergeShape]
  | u :: rest, size, t => by
      unfold mergeInto
      simp only [List.map_cons, mergeShape]
      split
      · rw [mergeInto_shape rest]
        simp [Tree.height]
      · simp [Mmr.shape]

/-- One append, on the shape alone. -/
def stepShape (s : Nat × List Nat) : Nat × List Nat :=
  mergeShape (s.1 + 1) 0 s.2

theorem Mmr.append_shape (m : Mmr) (e : Entry) :
    (m.append e).shape = stepShape m.shape := by
  show (mergeInto (m.size + 1) (Tree.leaf (m.size + 1) e) m.peaks).shape = _
  rw [mergeInto_shape]; rfl

/-- The shape of a log of `n` entries. -/
def shapeN : Nat → Nat × List Nat
  | 0 => (0, [])
  | n + 1 => stepShape (shapeN n)

/-- The log size (node count) of a log of `n` entries. -/
def sizeN (n : Nat) : Nat := (shapeN n).1

theorem mergeShape_size_ge : ∀ (hs : List Nat) (size h : Nat),
    size ≤ (mergeShape size h hs).1
  | [], size, h => by simp [mergeShape]
  | g :: rest, size, h => by
      unfold mergeShape
      split
      · have := mergeShape_size_ge rest (size + 1) (g + 1)
        omega
      · simp

theorem sizeN_lt_succ (n : Nat) : sizeN n < sizeN (n + 1) := by
  have := mergeShape_size_ge (shapeN n).2 ((shapeN n).1 + 1) 0
  simp only [sizeN, shapeN, stepShape]
  omega

theorem sizeN_strictMono {i j : Nat} (h : i < j) : sizeN i < sizeN j := by
  induction j with
  | zero => omega
  | succ j ih =>
    have hs := sizeN_lt_succ j
    by_cases hij : i = j
    · subst hij; exact hs
    · have := ih (by omega)
      omega

/-- The entries from index `i` on, each with the position of its leaf: one
more than the size of the log of the `i` entries before it. -/
def labelFrom : Nat → List Entry → List (Nat × Entry)
  | _, [] => []
  | i, e :: es => (sizeN i + 1, e) :: labelFrom (i + 1) es

theorem appendAll_leaves : ∀ (es : List Entry) (m : Mmr) (n : Nat),
    m.shape = shapeN n → (m.appendAll es).leaves = m.leaves ++ labelFrom n es
  | [], m, n, _ => by simp [Mmr.appendAll, labelFrom]
  | e :: es, m, n, h => by
      have hsize : m.size = sizeN n := by
        have := congrArg Prod.fst h
        simpa [Mmr.shape, sizeN] using this
      have hstep : (m.append e).shape = shapeN (n + 1) := by
        rw [Mmr.append_shape, h]; rfl
      have ih := appendAll_leaves es (m.append e) (n + 1) hstep
      have hfold : m.appendAll (e :: es) = (m.append e).appendAll es := rfl
      rw [hfold, ih, Mmr.append_leaves, hsize]
      simp [labelFrom, List.append_assoc]

/-- The leaves of the log of `es` are `es`, in order, at the positions the
number of entries alone determines. -/
theorem build_leaves (es : List Entry) : (build es).leaves = labelFrom 0 es := by
  have := appendAll_leaves es Mmr.empty 0 rfl
  simpa [build, Mmr.leaves, Mmr.empty, forestLeaves] using this

theorem labelFrom_pos_ge : ∀ (es : List Entry) (i : Nat) (x : Nat × Entry),
    x ∈ labelFrom i es → sizeN i + 1 ≤ x.1
  | [], _, _, h => by simp [labelFrom] at h
  | e :: es, i, x, h => by
      simp only [labelFrom, List.mem_cons] at h
      cases h with
      | inl h => subst h; exact Nat.le_refl _
      | inr h =>
        have := labelFrom_pos_ge es (i + 1) x h
        have := sizeN_lt_succ i
        omega

theorem labelFrom_snd : ∀ (es : List Entry) (i : Nat),
    (labelFrom i es).map Prod.snd = es
  | [], _ => rfl
  | e :: es, i => by simp [labelFrom, labelFrom_snd es (i + 1)]

/-- If every labelled entry of `a` is a labelled entry of `b`, then `b`
starts with `a`. -/
theorem prefix_of_label_subset : ∀ (a b : List Entry) (i : Nat),
    (∀ x, x ∈ labelFrom i a → x ∈ labelFrom i b) → ∃ x, b = a ++ x
  | [], b, _, _ => ⟨b, rfl⟩
  | e :: a, [], i, h => by
      have := h (sizeN i + 1, e) (by simp [labelFrom])
      simp [labelFrom] at this
  | e :: a, f :: b, i, h => by
      have hlt := sizeN_lt_succ i
      have hhead : e = f := by
        have hm := h (sizeN i + 1, e) (by simp [labelFrom])
        simp only [labelFrom, List.mem_cons] at hm
        cases hm with
        | inl hm => exact (Prod.mk.inj hm).2
        | inr hm =>
          have := labelFrom_pos_ge b (i + 1) _ hm
          simp at this
          omega
      have htail : ∀ x, x ∈ labelFrom (i + 1) a → x ∈ labelFrom (i + 1) b := by
        intro x hx
        have hge := labelFrom_pos_ge a (i + 1) x hx
        have hm := h x (by simp [labelFrom, hx])
        simp only [labelFrom, List.mem_cons] at hm
        cases hm with
        | inl hm => subst hm; simp at hge; omega
        | inr hm => exact hm
      have ⟨x, hx⟩ := prefix_of_label_subset a b (i + 1) htail
      exact ⟨x, by rw [hhead, hx]; rfl⟩

/-! ## The sizes agree with the repository's vectors -/

example : sizeN 3 = 4 := by decide
example : sizeN 7 = 11 := by decide
example : sizeN 21 = 39 := by decide
example : (shapeN 21).2 = [0, 2, 4] := by decide
example (e : Entry) : (build [e, e, e]).size = 4 := rfl

end CLL
