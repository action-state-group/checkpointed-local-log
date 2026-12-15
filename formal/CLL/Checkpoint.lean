-- SPDX-License-Identifier: Apache-2.0
import CLL.MMR
/-!
# Checkpoints

What a checkpoint of draft-mih-scitt-checkpointed-local-log-04 commits to
("The Checkpoint", "Commitment Encoding", "Checkpoint Registration"): the
log identity, the log size and the accumulator. The signature, `issued_at`,
`cadence` and the `prev_*` claims are not modelled.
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

end CLL
