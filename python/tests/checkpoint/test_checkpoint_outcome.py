# SPDX-License-Identifier: Apache-2.0
"""``checkpoint_outcome`` says why a statement does or does not verify."""
from __future__ import annotations

import json
from pathlib import Path

import pytest
from cryptography.exceptions import UnsupportedAlgorithm

from cll.checkpoint import TrustedKey, checkpoint_outcome, verify_checkpoint_cose_offline

VECTORS = json.loads(
    (Path(__file__).parents[3] / "checkpoint-conformance-vectors" / "outcome-vectors.json").read_text()
)


def _statement(name: str) -> bytes:
    return bytes.fromhex(VECTORS["statements"][name])


def _keys(names: list | None) -> list | None:
    if names is None:
        return None
    return [
        TrustedKey(key["log_id"], key["alg"], bytes.fromhex(key["public_key_hex"]))
        for key in (VECTORS["keys"][name] for name in names)
    ]


@pytest.mark.parametrize("case", VECTORS["cases"], ids=lambda case: case["name"])
def test_outcome_vectors(case):
    statement, keys = _statement(case["statement"]), _keys(case["keys"])
    assert checkpoint_outcome(statement, trusted_keys=keys) == case["expected"]
    # The outcome only names the reason: it is "verified" exactly when the verifier accepts.
    assert verify_checkpoint_cose_offline(statement, trusted_keys=keys).ok == (case["expected"] == "verified")


@pytest.mark.parametrize("value", [None, 3, "text", b""])
def test_input_that_is_not_a_statement_is_malformed(value):
    assert checkpoint_outcome(value) == "malformed"
    assert checkpoint_outcome(value, trusted_keys=[]) == "malformed"


def test_a_runtime_that_cannot_verify_a_covered_algorithm_raises(monkeypatch):
    monkeypatch.setattr(
        "cll.checkpoint.cose_wire.verify_signature_profile",
        lambda statement, key: (None, "backend-unavailable"),
    )
    with pytest.raises(UnsupportedAlgorithm):
        checkpoint_outcome(_statement("ml-dsa-65 valid"), trusted_keys=_keys(["ml-dsa-65"]))
    # Without a covering key there is nothing to run, so nothing to raise.
    assert checkpoint_outcome(_statement("ml-dsa-65 valid"), trusted_keys=[]) == "no-covering-key"
