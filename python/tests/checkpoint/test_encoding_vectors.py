# SPDX-License-Identifier: Apache-2.0
"""One well-signed checkpoint in other encodings: every reader refuses each
form that breaks the rule and takes each control."""
from __future__ import annotations

import json
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from cll.checkpoint import checkpoint_outcome, verify_checkpoint_cose_offline
from cll.checkpoint.cose_wire import checkpoint_to_cose
from cll.checkpoint.emit import CheckpointRecord
from cll.checkpoint.runner import Ed25519CheckpointSigner
from cll.checkpoint.wire02 import Wire02Error, verify_wire02_checkpoint
from tests.checkpoint.conftest import Ed25519TestSigner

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


def test_an_empty_log_id_is_not_signed():
    # Draft -06: iss and sub are non-empty, and both are the log id.
    signer = Ed25519TestSigner()
    cp = CheckpointRecord(v=1, kind="mmr_checkpoint", log_id="", mmr_size=1, root="11" * 32, prev_size=0,
                          prev_root="", key_id=signer.key_id, timestamp="2026-12-27T00:00:00Z", signature="")
    with pytest.raises(ValueError, match="log_id is empty"):
        checkpoint_to_cose(cp, signer, [bytes.fromhex("11" * 32)])


@pytest.mark.parametrize("issuer, subject", [("", "log"), ("log", "")], ids=["iss", "sub"])
def test_the_runner_signer_signs_no_empty_name(issuer, subject):
    signer = Ed25519CheckpointSigner(Ed25519PrivateKey.generate())
    with pytest.raises(ValueError, match="non-empty"):
        signer.sign_cose_statement(b"", content_type="x", issuer=issuer, subject=subject)
