# SPDX-License-Identifier: Apache-2.0
"""``MlDsa65CheckpointSigner`` writes the statements draft -06 recommends."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

import cbor2
import pytest
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

from cll.checkpoint.cose_wire import _verify_either_form
from cll.checkpoint.runner import CheckpointRunner, MlDsa65CheckpointSigner
from cll.log import AppendInput
from cll.log.memory import MemoryStore

VECTORS = json.loads((Path(__file__).resolve().parents[3] / "cll-03-signature-vectors" / "vectors.json").read_text())
T0 = datetime(2026, 10, 1, 12, 0, tzinfo=timezone.utc)


def test_kid_and_public_key_match_the_shared_vectors():
    (vector,) = [v for v in VECTORS["rfc9964_kids"] if int(v["alg"]) == -49]
    signer = MlDsa65CheckpointSigner(MLDSA65PrivateKey.from_seed_bytes(bytes.fromhex(vector["seed"])))
    assert signer.key_id == vector["kid"]


def test_a_runner_signs_and_reloads_without_named_keys():
    signer = MlDsa65CheckpointSigner(MLDSA65PrivateKey.generate())
    store = MemoryStore()
    runner = CheckpointRunner(store, signer, "log-a", cadence_entries=1)
    for byte in (1, 2):
        store.append(AppendInput(value=bytes([byte]) * 32, appended_at=T0))
        assert runner.run_once(T0)
    verified = _verify_either_form(store.load_cll().checkpoint.bytes, trusted_keys=[signer.trusted_key("log-a")])
    assert verified.ok, verified.errors
    assert verified.decoded.key_id == signer.key_id and verified.decoded.prev_size == 1


def test_refuses_another_kind_of_key():
    with pytest.raises(TypeError):
        MlDsa65CheckpointSigner(object())
