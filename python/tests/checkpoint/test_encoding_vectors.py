# SPDX-License-Identifier: Apache-2.0
"""One well-signed checkpoint in other encodings: every reader refuses each
form that breaks the rule and takes each control."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from cll.checkpoint import checkpoint_outcome, verify_checkpoint_cose_offline
from cll.checkpoint.wire02 import Wire02Error, verify_wire02_checkpoint

VECTORS = json.loads(
    (Path(__file__).parents[3] / "checkpoint-conformance-vectors" / "encoding-vectors.json").read_text()
)


@pytest.mark.parametrize("case", VECTORS["cases"], ids=lambda case: case["name"])
def test_encoding_vectors(case):
    statement = bytes.fromhex(case["statement_hex"])
    verified = case["expected"] == "verified"
    assert checkpoint_outcome(statement) == case["expected"]
    assert verify_checkpoint_cose_offline(statement).ok == verified
    key = bytes.fromhex(VECTORS["public_key_hex"])
    if verified:
        verify_wire02_checkpoint(statement, key)
    else:
        with pytest.raises(Wire02Error):
            verify_wire02_checkpoint(statement, key)
