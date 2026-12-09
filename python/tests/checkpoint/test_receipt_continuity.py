# SPDX-License-Identifier: Apache-2.0
"""Counting Receipts and the current checkpoint wire form (receipt-continuity-vectors,
cll-02-vectors)."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from cll.checkpoint.continuity import (
    CLL_CONTINUITY_LABEL,
    ContinuityPolicy,
    ContinuityService,
    count_receipts,
)
from cll.checkpoint.wire02 import Wire02Error, verify_wire02_checkpoint

ROOT = Path(__file__).parents[3]
VECTORS = json.loads((ROOT / "receipt-continuity-vectors" / "vectors.json").read_text())
CLL02 = json.loads((ROOT / "cll-02-vectors" / "vectors.json").read_text())

PRODUCER = bytes.fromhex(VECTORS["conventions"]["producer_key"])
SERVICES = [
    ContinuityService(name, bytes.fromhex(s["public_key"]))
    for name, s in VECTORS["services"].items()
    if s["configured"]
]


def _cose(name: str) -> bytes:
    return bytes.fromhex(VECTORS["checkpoints"][name]["cose_hex"])


def _policy(case: dict) -> ContinuityPolicy:
    return ContinuityPolicy(**case.get("policy", VECTORS["policy"]))


@pytest.mark.parametrize("case", VECTORS["counting"], ids=lambda c: c["id"])
def test_counting(case):
    result = count_receipts(
        _cose(case["checkpoint"]),
        [(case["service"], bytes.fromhex(case["receipt_hex"]))],
        services=SERVICES, policy=_policy(case), producer_key=PRODUCER, now=case["now"],
    )
    assert (case["service"] in result.counted) is case["counted"], result.refused
    assert bool(result.refused) is not case["counted"]


@pytest.mark.parametrize("case", VECTORS["sets"], ids=lambda c: c["id"])
def test_sets(case):
    result = count_receipts(
        _cose(case["checkpoint"]),
        [(r["service"], bytes.fromhex(r["receipt_hex"])) for r in case["receipts"]],
        services=SERVICES, policy=_policy(case), producer_key=PRODUCER, now=case["now"],
    )
    assert sorted(result.counted) == sorted(case["counted_services"])


def test_the_label_is_the_vectors_placeholder():
    assert str(CLL_CONTINUITY_LABEL) in VECTORS["conventions"]["label"]


@pytest.mark.parametrize("name", ["cp1", "cp2", "cp4"])
def test_wire02_accepts_the_continuity_vector_checkpoints(name):
    decoded = verify_wire02_checkpoint(_cose(name), PRODUCER)
    assert decoded.digest.hex() == VECTORS["checkpoints"][name]["digest"]


def test_wire02_rejects_the_failing_checkpoint():
    case = next(c for c in VECTORS["counting"] if c["id"] == "neg-checkpoint-fails-its-checks")
    with pytest.raises(Wire02Error):
        verify_wire02_checkpoint(_cose(case["checkpoint"]), PRODUCER)


@pytest.mark.parametrize("cp", CLL02["checkpoints"], ids=lambda c: c["id"])
def test_wire02_accepts_cll02(cp):
    verify_wire02_checkpoint(bytes.fromhex(cp["cose_hex"]), bytes.fromhex(CLL02["kid"]))


#: Negative cases a single checkpoint can show; the other two are the
#: service's continuity state.
SINGLE = [n for n in CLL02["negative"] if n["id"] not in
          ("fail-registration-not-continuous", "sub-per-checkpoint-is-first-seen")]


@pytest.mark.parametrize("case", SINGLE, ids=lambda c: c["id"])
def test_wire02_refuses_cll02_negatives(case):
    assert len(SINGLE) == 13
    with pytest.raises(Wire02Error):
        verify_wire02_checkpoint(bytes.fromhex(case["cose_hex"]), bytes.fromhex(CLL02["kid"]))


def test_wire02_refuses_another_producer_key():
    with pytest.raises(Wire02Error):
        verify_wire02_checkpoint(_cose("cp1"), bytes(32))


def test_a_checkpoint_that_fails_counts_nothing():
    case = VECTORS["counting"][0]
    result = count_receipts(
        _cose(case["checkpoint"]), [(case["service"], bytes.fromhex(case["receipt_hex"]))],
        services=SERVICES, policy=_policy(case), producer_key=bytes(32), now=case["now"],
    )
    assert not result.counted and result.refused


def test_policy_and_service_keys_are_checked():
    with pytest.raises(ValueError):
        ContinuityPolicy(allowance=-1, max_cadence=1, default_cadence=1)
    with pytest.raises(TypeError):
        ContinuityPolicy(allowance=1, max_cadence=1)  # type: ignore[call-arg]
    with pytest.raises(ValueError):
        ContinuityService("ts-a", bytes(31))
