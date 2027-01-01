# SPDX-License-Identifier: Apache-2.0
"""``checkpoint-conformance-vectors/receipt-vectors.json``, shared by every
implementation: the witness receipts agent-action-capsule's
``VerifyCOSEReceipt`` accepts and refuses, through ``ReceiptVerifier``.
"""
from __future__ import annotations

import base64
import dataclasses
import json
import pathlib

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from cll.checkpoint.emit import CheckpointRecord
from cll.checkpoint.witness import ReceiptVerifier, RejectedError, WitnessReceipt

VECTORS_DIR = pathlib.Path(__file__).resolve().parents[3] / "checkpoint-conformance-vectors"
VECTORS = json.loads((VECTORS_DIR / "receipt-vectors.json").read_text())
CHECKPOINT = base64.b64decode(VECTORS["checkpoint_cose_b64"])
VERIFIER = ReceiptVerifier(bytes.fromhex(VECTORS["authority_public_key_hex"]))
CASES = VECTORS["cases"]


def _receipt(case: dict) -> WitnessReceipt:
    return WitnessReceipt(
        base64.b64decode(case["receipt_b64"]),
        VECTORS["entry_hash_hex"],
        "legacy",
        case["leaf_index"],
        case["tree_size"],
    )


def test_the_stored_scrapi_record_is_bound_through_the_statement() -> None:
    from cll.checkpoint import StampVerdict, WitnessRecord, verify_witness_stamp_tristate
    from cll.checkpoint.cose_wire import verify_checkpoint_cose_offline

    stored = VECTORS["stored_scrapi_record"]
    record = WitnessRecord.from_dict(stored)
    assert record.to_dict() == stored
    decoded = verify_checkpoint_cose_offline(CHECKPOINT).decoded
    names = ("log_id", "mmr_size", "root", "prev_size", "prev_root", "key_id", "timestamp")
    cp = CheckpointRecord(
        v=1, kind="mmr_checkpoint", signature="", **{name: getattr(decoded, name) for name in names}
    )
    public = Ed25519PublicKey.from_public_bytes(bytes.fromhex(VECTORS["authority_public_key_hex"]))
    pem = public.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
    assert verify_witness_stamp_tristate(cp, record, ts_pubkey_pem=pem, checkpoint_cose=CHECKPOINT) == (
        StampVerdict.WITNESSED,
        [],
    )


@pytest.mark.parametrize("case", CASES, ids=[case["name"] for case in CASES])
def test_receipt_verifier_decides_every_case(case: dict) -> None:
    if case["accept"]:
        VERIFIER.verify(CHECKPOINT, _receipt(case))
    else:
        with pytest.raises(RejectedError):
            VERIFIER.verify(CHECKPOINT, _receipt(case))


@pytest.mark.parametrize("case", [c for c in CASES if c["accept"]], ids=[c["name"] for c in CASES if c["accept"]])
def test_receipt_verifier_refuses_another_stored_position(case: dict) -> None:
    receipt = dataclasses.replace(_receipt(case), tree_size=case["tree_size"] + 1)
    with pytest.raises(RejectedError, match="position mismatch"):
        VERIFIER.verify(CHECKPOINT, receipt)
