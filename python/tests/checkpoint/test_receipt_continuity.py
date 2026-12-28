# SPDX-License-Identifier: Apache-2.0
"""Counting Receipts and the current checkpoint wire form (receipt-continuity-vectors,
cll-02-vectors)."""
from __future__ import annotations

import json
from pathlib import Path
from types import SimpleNamespace

import cbor2
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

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


# The producer key of the vectors, a public fixture of their generator.
PRODUCER_KEY = Ed25519PrivateKey.from_private_bytes(b"\x07" * 32)


def _variant(headers=lambda h: h, claims=lambda c: c) -> bytes:
    """cp1 with its protected header or claims changed, signed again."""
    protected, unprotected, payload, _ = cbor2.loads(_cose("cp1")).value
    protected = cbor2.dumps(headers(cbor2.loads(protected)))
    payload = cbor2.dumps(claims(cbor2.loads(payload)), canonical=True)
    signature = PRODUCER_KEY.sign(cbor2.dumps(["Signature1", protected, b"", payload]))
    return cbor2.dumps(cbor2.CBORTag(18, [protected, {}, payload, signature]))


def test_wire02_ignores_an_unknown_float_claim():
    verify_wire02_checkpoint(_variant(claims=lambda c: {**c, "x": 1.1}), PRODUCER)


def test_claims_out_of_order_are_refused_and_not_counted():
    good = _variant()
    tag = cbor2.loads(good)
    protected, _, payload, _ = tag.value
    unordered = cbor2.dumps(dict(reversed(list(cbor2.loads(payload).items()))))
    signature = PRODUCER_KEY.sign(cbor2.dumps(["Signature1", protected, b"", unordered]))
    statement = cbor2.dumps(cbor2.CBORTag(18, [protected, {}, unordered, signature]))
    verify_wire02_checkpoint(good, PRODUCER)
    with pytest.raises(Wire02Error, match="^claims out of order$"):
        verify_wire02_checkpoint(statement, PRODUCER)
    result = count_receipts(
        statement, [("ts-a", b"r")], services=[ContinuityService("ts-a", PRODUCER)],
        policy=ContinuityPolicy(allowance=0, max_cadence=0, default_cadence=0), producer_key=PRODUCER, now=0,
    )
    assert result.counted == frozenset() and result.refused == (("ts-a", "not counted: claims out of order"),)
    vectors = json.loads((Path(__file__).parents[3] / "checkpoint-conformance-vectors" / "encoding-vectors.json").read_text())
    case = next(c for c in vectors["cases"] if c["name"] == "claims out of order and a wrong issued_at")
    with pytest.raises(Wire02Error, match="^issued_at$"):
        verify_wire02_checkpoint(bytes.fromhex(case["statement_hex"]), bytes.fromhex(vectors["public_key_hex"]))


@pytest.mark.parametrize("text", ["yesterday", "", "2026-02-30T00:00:00Z"])
def test_wire02_refuses_an_issued_at_that_is_not_a_date(text):
    with pytest.raises(Wire02Error, match="issued_at"):
        verify_wire02_checkpoint(_variant(claims=lambda c: {**c, "issued_at": text}), PRODUCER)


def test_wire02_does_not_read_true_as_a_label():
    alg = _variant(headers=lambda h: {(True if k == 1 else k): v for k, v in h.items()})
    iss = _variant(headers=lambda h: {**h, 15: {(True if k == 1 else k): v for k, v in h[15].items()}})
    extra = _variant(headers=lambda h: {**h, False: 0})
    nested = _variant(claims=lambda c: {**c, "x": [{1.5: 0}]})
    for statement in (alg, iss, extra, nested):
        with pytest.raises(Wire02Error):
            verify_wire02_checkpoint(statement, PRODUCER)


def _positive() -> dict:
    return next(c for c in VECTORS["counting"] if c["id"] == "pos-continuity-checked")


@pytest.mark.parametrize("now", [float("nan"), 1.5, True, None])
def test_now_must_be_an_integer(now):
    case = _positive()
    with pytest.raises(ValueError):
        count_receipts(
            _cose(case["checkpoint"]), [], services=SERVICES, policy=_policy(case),
            producer_key=PRODUCER, now=now,
        )


@pytest.mark.parametrize("vds,counted", [(1, True), (2, False)])
def test_only_vds_1_counts(monkeypatch, vds, counted):
    # The shared verifier also takes CCF proofs, so stand in for it.
    monkeypatch.setattr("cll.ed25519.verify_receipt", lambda *a, **k: SimpleNamespace(ok=True))
    case = _positive()
    protected, unprotected, payload, signature = cbor2.loads(bytes.fromhex(case["receipt_hex"])).value
    protected = cbor2.dumps({**cbor2.loads(protected), 395: vds}, canonical=True)
    receipt = cbor2.dumps(cbor2.CBORTag(18, [protected, unprotected, payload, signature]), canonical=True)
    result = count_receipts(
        _cose(case["checkpoint"]), [(case["service"], receipt)], services=SERVICES,
        policy=_policy(case), producer_key=PRODUCER, now=case["now"],
    )
    assert (case["service"] in result.counted) is counted, result.refused


@pytest.mark.parametrize("case", VECTORS["unprotected_header"], ids=lambda c: c["id"])
def test_wire02_unprotected_header(case):
    """The -04 form judges the unprotected header as the -01 form does (#346)."""
    statement = bytes.fromhex(case["statement_hex"])
    if case["accepted"]:
        verify_wire02_checkpoint(statement, PRODUCER)
    else:
        with pytest.raises(Wire02Error):
            verify_wire02_checkpoint(statement, PRODUCER)


@pytest.mark.parametrize("case", VECTORS["cnsa2_counting"], ids=lambda c: c["id"])
def test_cnsa2_counting(case):
    result = count_receipts(
        bytes.fromhex(case["checkpoint_hex"]),
        [(r["service"], bytes.fromhex(r["receipt_hex"])) for r in case["receipts"]],
        services=SERVICES, policy=ContinuityPolicy(**VECTORS["policy"]),
        producer_key=bytes.fromhex(case["producer_key"]), now=case["now"], profile=case["profile"],
    )
    assert sorted(result.counted) == case["counted"], result.refused
    assert [service for service, _ in result.refused] == [service for service, _ in case["refused"]]
    for (_, reason), (_, start) in zip(result.refused, case["refused"]):
        assert reason.startswith(start), reason
