-- SPDX-License-Identifier: Apache-2.0
import CLL.MMR
/-!
# Checkpoints

What a checkpoint of draft-mih-scitt-checkpointed-local-log-04 commits to
("The Checkpoint", "Commitment Encoding", "Checkpoint Registration"): the
log identity, the log size and the accumulator. The signature, `issued_at`,
`cadence` and the `prev_*` claims are not part of `Checkpoint`;
`CLL/Receipt.lean` adds the ones the Receipt rules read.
-/

namespace CLL

/-- The log identity: the pair (`iss`, `sub`) of the checkpoint's protected
CWT_Claims. -/
structure LogId where
  iss : String
  sub : String
  deriving DecidableEq

/-- The part of a checkpoint that commits the log. -/
structure Checkpoint where
  logId : LogId
  /-- `log_size`: the number of MMR nodes. -/
  size : Nat
  /-- `commitment`: the peak values, tallest first. -/
  accumulator : List Hash

/-- `c` is the checkpoint of the log state `m`. -/
def Commits (c : Checkpoint) (m : Mmr) : Prop :=
  c.size = m.size ∧ c.accumulator = m.accumulator

theorem map_hash_inj : ∀ (ps qs : List Tree),
    ps.map Tree.hash = qs.map Tree.hash → ps = qs
  | [], [], _ => rfl
  | [], _ :: _, h => by simp at h
  | _ :: _, [], h => by simp at h
  | t :: ps, u :: qs, h => by
      simp only [List.map_cons, List.cons.injEq] at h
      rw [Tree.hash_inj t u h.1, map_hash_inj ps qs h.2]

/-- A checkpoint commits at most one log state. This is where the hash
axioms are used: equal peak values are equal trees. -/
theorem commits_unique {c : Checkpoint} {m m' : Mmr}
    (h : Commits c m) (h' : Commits c m') : m = m' := by
  obtain ⟨hs, ha⟩ := h
  obtain ⟨hs', ha'⟩ := h'
  have hacc : m.accumulator = m'.accumulator := ha.symm.trans ha'
  have hmap : m.peaks.map Tree.hash = m'.peaks.map Tree.hash := by
    have := congrArg List.reverse hacc
    simpa [Mmr.accumulator] using this
  have hpeaks := map_hash_inj _ _ hmap
  have hsize : m.size = m'.size := hs.symm.trans hs'
  cases m; cases m'
  simp only at hpeaks hsize
  subst hpeaks; subst hsize; rfl

theorem mem_accumulator {m : Mmr} {v : Hash} :
    v ∈ m.accumulator ↔ ∃ t, t ∈ m.peaks ∧ t.hash = v := by
  simp [Mmr.accumulator]

end CLL
