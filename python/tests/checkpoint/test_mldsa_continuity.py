# SPDX-License-Identifier: Apache-2.0
"""ML-DSA producer and Transparency Service keys in the draft-form checkpoint
verifier and Counting Receipts, over the checkpoints and Receipts the Go
library signed (go/witness/testdata/mldsa_continuity.json)."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from cll.checkpoint.continuity import ContinuityPolicy, ContinuityService, count_receipts
from cll.checkpoint.wire02 import Wire02Error, verify_wire02_checkpoint

DOC = json.loads(
    (Path(__file__).parents[3] / "go" / "witness" / "testdata" / "mldsa_continuity.json").read_text()
)
PRODUCERS = {name: bytes.fromhex(key) for name, key in DOC["producers"].items()}
SERVICES = [ContinuityService(sid, bytes.fromhex(key)) for sid, key in DOC["services"].items()]


def _cose(name: str) -> bytes:
    return bytes.fromhex(DOC["checkpoints"][name]["cose_hex"])


def _flip(data: bytes) -> bytes:
    return data[:-1] + bytes([data[-1] ^ 1])


def test_the_fixtures_are_all_there():
    assert (len(PRODUCERS), len(DOC["refused_checkpoints"]), len(DOC["receipts"])) == (2, 12, 20)


@pytest.mark.parametrize("name", sorted(PRODUCERS))
def test_wire02_accepts_the_producer_key_only(name):
    assert verify_wire02_checkpoint(_cose(name), PRODUCERS[name]).digest.hex() == DOC["checkpoints"][name]["digest"]
    with pytest.raises(Wire02Error, match="signature"):
        verify_wire02_checkpoint(_flip(_cose(name)), PRODUCERS[name])
    for other, key in PRODUCERS.items():
        if other != name:
            with pytest.raises(Wire02Error):
                verify_wire02_checkpoint(_cose(name), key)
    with pytest.raises(Wire02Error):
        verify_wire02_checkpoint(_cose(name), PRODUCERS[name][:-1])


@pytest.mark.parametrize("case", DOC["refused_checkpoints"], ids=lambda c: f"{c['producer']}-{c['why']}")
def test_wire02_refuses(case):
    with pytest.raises(Wire02Error):
        verify_wire02_checkpoint(bytes.fromhex(case["cose_hex"]), PRODUCERS[case["producer"]])


def _count(case: dict, receipt: bytes):
    return count_receipts(
        _cose(case["producer"]), [(case["service"], receipt)], services=SERVICES,
        policy=ContinuityPolicy(**DOC["policy"]), producer_key=PRODUCERS[case["producer"]], now=DOC["now"],
    )


@pytest.mark.parametrize("case", DOC["receipts"], ids=lambda c: f"{c['producer']}-{c['why']}")
def test_counting(case):
    receipt = bytes.fromhex(case["receipt_hex"])
    assert (case["service"] in _count(case, receipt).counted) is case["counted"]
    if case["counted"]:
        assert case["service"] not in _count(case, _flip(receipt)).counted
