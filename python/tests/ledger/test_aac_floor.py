# SPDX-License-Identifier: Apache-2.0
"""The declared agent-action-capsule minimum. CI installs its main, so only this holds the floor."""
from __future__ import annotations

from importlib.metadata import requires


def test_floor_has_the_keys_argument():
    # 0.20.0 is the first release with verify_producer_envelope(keys=), which
    # LedgerStore(candidate_keys=) passes. A required dependency carries no
    # "; extra ==" marker, so an exact match excludes an optional one.
    required = requires("checkpointed-local-log")
    assert [r for r in required if r.startswith("agent-action-capsule")] == ["agent-action-capsule>=0.20.0"]
