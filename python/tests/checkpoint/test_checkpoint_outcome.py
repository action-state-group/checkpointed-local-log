# SPDX-License-Identifier: Apache-2.0
"""``checkpoint_outcome`` says why a statement does or does not verify."""
from __future__ import annotations

import json
from pathlib import Path

import pytest
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import mldsa

from cll.checkpoint import cose_wire
from cll.checkpoint import TrustedKey, checkpoint_outcome, checkpoint_outcome_detail, verify_checkpoint_cose_offline
from cll.checkpoint.cose_wire import verify_earlier_form_checkpoint_cose
from cll.checkpoint.witness import _checkpoint_entry_hash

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
    detail = checkpoint_outcome_detail(statement, trusted_keys=keys)
    assert (detail.outcome, detail.rust_0_2_0_order) == (case["expected"], case.get("rust_0_2_0_order", False))
    # An order-only statement returns its claims as signed; no other outcome returns any.
    expected_fields = VECTORS["order_only_fields"].get(case["statement"]) if case["expected"] == "claims-not-deterministic" else None
    if expected_fields is None:
        assert detail.claims is None
    else:
        claims = detail.claims
        assert (
            claims.log_id, claims.key_id, claims.mmr_size, claims.prev_size, claims.timestamp,
            claims.root, claims.prev_root, claims.cadence_seconds,
        ) == (
            expected_fields["log_id"], expected_fields["key_id"], expected_fields["log_size"],
            expected_fields["prev_size"], expected_fields["issued_at"],
            expected_fields["root"], expected_fields["prev_root"], expected_fields["cadence"],
        )
    # The outcome only names the reason: it is "verified" exactly when the verifier accepts.
    result = verify_checkpoint_cose_offline(statement, trusted_keys=keys)
    assert result.ok == (case["expected"] == "verified")
    # The named read takes exactly the earlier form.
    assert verify_earlier_form_checkpoint_cose(statement, trusted_keys=keys).ok == (case["expected"] == "earlier-form")
    # Delivery retries a statement only when a key could still make it verify.
    assert result.unverifiable == (case["expected"] == "no-covering-key")


@pytest.mark.parametrize("name", VECTORS["signed_fields"])
def test_the_verifier_returns_the_signed_fields(name):
    fields = VECTORS["signed_fields"][name]
    result = verify_checkpoint_cose_offline(_statement(name))
    assert result.ok, result.errors
    decoded = result.decoded
    assert (decoded.log_id, decoded.key_id, decoded.mmr_size, decoded.prev_size, decoded.timestamp) == (
        fields["log_id"], fields["key_id"], fields["log_size"], fields["prev_size"], fields["issued_at"],
    )


@pytest.mark.parametrize("name", VECTORS["entry_hashes"])
def test_the_entry_hash_covers_issued_at_as_signed(name):
    assert _checkpoint_entry_hash(_statement(name)) == VECTORS["entry_hashes"][name]


@pytest.mark.parametrize("name", VECTORS["cadence"])
def test_the_verifier_returns_the_cadence(name):
    want = VECTORS["cadence"][name]
    result = verify_checkpoint_cose_offline(_statement(name))
    assert result.ok, result.errors
    assert result.decoded.cadence_seconds == want.get("value")
    assert result.decoded.cadence_invalid == want.get("invalid", False)


@pytest.mark.parametrize("value", [None, 3, "text", b""])
def test_input_that_is_not_a_statement_is_malformed(value):
    assert checkpoint_outcome(value) == "malformed"
    assert checkpoint_outcome(value, trusted_keys=[]) == "malformed"


def test_without_a_backend_only_a_sound_statement_waits(monkeypatch):
    monkeypatch.setattr(cose_wire, "verify_signature_profile", lambda *_: (None, "backend-unavailable"))
    covered = [case for case in VECTORS["cases"] if case["keys"]]
    assert any(case["expected"] == "malformed" for case in covered)
    for case in covered:
        statement, keys = _statement(case["statement"]), _keys(case["keys"])
        if case["expected"] == "malformed":
            assert not verify_checkpoint_cose_offline(statement, trusted_keys=keys).unverifiable, case["name"]
        elif case["expected"] == "verified":
            assert verify_checkpoint_cose_offline(statement, trusted_keys=keys).unverifiable, case["name"]


def test_a_runtime_without_mldsa_raises_for_a_covered_statement(monkeypatch):
    def unsupported(data):
        raise UnsupportedAlgorithm("no ML-DSA")

    monkeypatch.setattr(mldsa.MLDSA65PublicKey, "from_public_bytes", staticmethod(unsupported))
    with pytest.raises(UnsupportedAlgorithm):
        checkpoint_outcome(_statement("ml-dsa-65 valid"), trusted_keys=_keys(["ml-dsa-65"]))
    # Without a covering key there is nothing to run, so nothing to raise.
    assert checkpoint_outcome(_statement("ml-dsa-65 valid"), trusted_keys=[]) == "no-covering-key"


UNORDERED = "claims-not-deterministic"


@pytest.mark.parametrize(
    "name",
    ["ed25519 claims out of order", "ed25519 grown claims with the consistency proof's members out of order"],
)
@pytest.mark.parametrize("keys", [None, ["ed25519"]])
def test_a_signed_statement_out_of_key_order_names_the_reason(name, keys):
    statement = _statement(name)
    result = verify_checkpoint_cose_offline(statement, trusted_keys=_keys(keys))
    assert not result.ok
    assert result.reason == cose_wire.CLAIMS_NOT_DETERMINISTIC == UNORDERED
    assert UNORDERED in result.errors


@pytest.mark.parametrize(
    "name,keys",
    [
        ("ed25519 claims out of order", []),
        ("ed25519 claims out of order", ["ed25519 for another log"]),
        ("ed25519 claims out of order with a flipped signature", None),
        ("ed25519 claims out of order with a flipped signature", ["ed25519"]),
        ("ed25519 claims out of order with a repeated claim", ["ed25519"]),
        ("ed25519 grown claims out of order with a broken proof", ["ed25519"]),
        ("ed25519 unknown claim holding a tag with no content", ["ed25519"]),
    ],
)
def test_the_reason_is_named_only_for_key_order_under_a_covering_key(name, keys):
    result = verify_checkpoint_cose_offline(_statement(name), trusted_keys=_keys(keys))
    assert not result.ok
    assert result.reason is None
    assert not any(UNORDERED in error for error in result.errors)


def test_without_a_backend_an_unordered_statement_stays_malformed(monkeypatch):
    # Whether the signature holds is unknown, so the statement keeps the outcome
    # it had before the code existed (and the outcome raises nothing).
    monkeypatch.setattr(cose_wire, "verify_signature_profile", lambda *_: (None, "backend-unavailable"))
    statement = _statement("ed25519 claims out of order")
    assert checkpoint_outcome(statement, trusted_keys=_keys(["ed25519"])) == "malformed"


def test_the_detail_reads_one_copy_of_a_buffer_changed_while_it_is_checked():
    historical = next(
        case for case in VECTORS["cases"] if case["name"] == "ed25519 rust 0.2.0 order, first checkpoint, covering key"
    )
    statement = bytearray(_statement(historical["statement"]))
    (key,) = _keys(historical["keys"])

    class Wipes:
        def __iter__(self):
            statement.clear()  # after the caller's buffer was copied
            return iter([key])

    detail = checkpoint_outcome_detail(statement, trusted_keys=Wipes())
    assert (detail.outcome, detail.rust_0_2_0_order) == ("claims-not-deterministic", True)


def test_the_detail_of_a_statement_that_is_not_bytes_is_malformed():
    detail = checkpoint_outcome_detail("not bytes")
    assert (detail.outcome, detail.rust_0_2_0_order) == ("malformed", False)
