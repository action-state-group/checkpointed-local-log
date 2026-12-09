# SPDX-License-Identifier: Apache-2.0
"""The declared agent-action-capsule minimum. CI installs its main, so only this holds the floor."""
from __future__ import annotations

import re
from pathlib import Path


def test_floor_has_the_keys_argument():
    # 0.20.0 is the first release with verify_producer_envelope(keys=), which
    # LedgerStore(candidate_keys=) passes. No tomllib: Python 3.9.
    text = (Path(__file__).parents[2] / "pyproject.toml").read_text(encoding="utf-8")
    required = re.search(r"^dependencies = \[\n(.*?)^\]", text, re.MULTILINE | re.DOTALL).group(1)
    floors = re.findall(r'^\s*"agent-action-capsule>=([0-9.]+)",', required, re.MULTILINE)
    assert len(floors) == 1
    assert tuple(map(int, floors[0].split("."))) >= (0, 20, 0)
