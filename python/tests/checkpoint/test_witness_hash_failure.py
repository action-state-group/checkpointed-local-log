# SPDX-License-Identifier: Apache-2.0
"""A failing platform SHA-256 cannot say a receipt or checkpoint is invalid:
receipt verification raises ``HashFailureError`` and the witness runner keeps
the row retryable."""
from __future__ import annotations

import base64
import hashlib
from dataclasses import replace
from datetime import timedelta

import pytest

from cll.checkpoint.emit import CheckpointRecord
from cll.checkpoint.runner import CheckpointRunner
from cll.checkpoint.witness import HashFailureError, HttpWitnessClient, ReceiptVerifier
from cll.log import AppendInput, RejectedError
from tests.checkpoint.test_runner import (
    RECEIPT,
    T0,
    _authority,
    _checkpointed,
    _delivery,
    _Fixed,
    _receipt_for,
    _response,
    _serve,
    _signer,
    _store,
)

#: SHA-256 calls of one delivery: the entry hash (two) in submit, the same two
#: in verify, then scitt-cose's inclusion proof.
ENTRY_HASH_CALLS = 4
DELIVERY_CALLS = 5


class _Sha256:
    """``hashlib.sha256`` that fails at call ``at``, and from then on when
    ``persistent``."""

    def __init__(self, monkeypatch, at: int, persistent: bool) -> None:
        self.calls = 0
        self.errors: list = []
        real = hashlib.sha256

        def sha256(*args, **kwargs):
            self.calls += 1
            if self.calls == at or (persistent and self.calls > at):
                self.errors.append(ValueError(f"unsupported hash, call {self.calls}"))
                raise self.errors[-1]
            return real(*args, **kwargs)

        monkeypatch.setattr(hashlib, "sha256", sha256)


@pytest.fixture
def delivery():
    key, public = _authority()
    store, _, _ = _checkpointed()
    statement = store.load_cll().checkpoint.bytes
    receipt = _receipt_for(statement, key)
    body = _response(
        receipt_b64=base64.b64encode(receipt.bytes).decode(),
        entry_hash=receipt.entry_hash,
        leaf_index=0,
        tree_size=1,
    )
    server, _ = _serve(200, body)
    client = HttpWitnessClient(f"http://127.0.0.1:{server.server_port}")
    verifier = ReceiptVerifier(public)
    yield store, statement, receipt, client, verifier
    server.shutdown()


def _assert_retryable_then_delivered(store, runner, monkeypatch) -> None:
    assert runner.run_once(T0) == 0
    row = store.load_cll().witnesses[-1]
    assert not row.permanent and row.attempts == 1 and row.receipt is None
    assert "SHA-256 failed" in row.last_error
    monkeypatch.undo()
    assert runner.run_once(T0 + timedelta(minutes=5)) == 1
    assert store.load_cll().witnesses[-1].receipt is not None


def test_a_delivery_makes_the_sha256_calls_the_failure_cases_cover(delivery, monkeypatch):
    store, _, _, client, verifier = delivery
    sha256 = _Sha256(monkeypatch, at=0, persistent=False)
    assert _delivery(store, client, verifier).run_once(T0) == 1
    assert sha256.calls == DELIVERY_CALLS


@pytest.mark.parametrize("at", range(1, DELIVERY_CALLS + 1))
def test_a_failing_sha256_keeps_the_row_retryable(delivery, monkeypatch, at):
    store, _, _, client, verifier = delivery
    _Sha256(monkeypatch, at, persistent=True)
    _assert_retryable_then_delivered(store, _delivery(store, client, verifier), monkeypatch)


@pytest.mark.parametrize("at", range(1, ENTRY_HASH_CALLS + 1))
def test_one_entry_hash_failure_keeps_the_row_retryable(delivery, monkeypatch, at):
    store, _, _, client, verifier = delivery
    _Sha256(monkeypatch, at, persistent=False)
    _assert_retryable_then_delivered(store, _delivery(store, client, verifier), monkeypatch)


@pytest.mark.parametrize("at", [1, 2])
@pytest.mark.parametrize("call", ["submit", "verify"])
def test_the_entry_hash_failure_carries_the_platform_error(delivery, monkeypatch, call, at):
    _, statement, receipt, client, verifier = delivery
    sha256 = _Sha256(monkeypatch, at, persistent=False)
    with pytest.raises(HashFailureError) as raised:
        client.submit(statement) if call == "submit" else verifier.verify(statement, receipt)
    assert raised.value.__cause__ is sha256.errors[0]


def test_a_failure_scitt_cose_swallows_carries_a_platform_error(delivery, monkeypatch):
    _, statement, receipt, _, verifier = delivery
    sha256 = _Sha256(monkeypatch, at=3, persistent=True)
    with pytest.raises(HashFailureError) as raised:
        verifier.verify(statement, receipt)
    assert raised.value.__cause__ is sha256.errors[-1]


def test_a_failing_sha256_in_the_stored_checkpoint_check_is_retryable(monkeypatch):
    store = _store(2)
    checkpoints = CheckpointRunner(store, _signer(), "log", witness_ids=("w-a",), cadence_entries=2)
    assert checkpoints.run_once(T0)
    runner = _delivery(store, _Fixed(RECEIPT))
    assert runner.run_once(T0) == 1
    for byte in (9, 10):
        store.append(AppendInput(bytes([byte]) * 32, T0))
    assert checkpoints.run_once(T0)
    # The second checkpoint carries a consistency proof, whose verifier swallows.
    _Sha256(monkeypatch, at=1, persistent=True)
    _assert_retryable_then_delivered(store, runner, monkeypatch)


def test_a_failing_ml_dsa_key_identifier_is_retryable(monkeypatch):
    pytest.importorskip("cryptography.hazmat.primitives.asymmetric.mldsa")
    from tests.checkpoint.test_mldsa_checkpoint_verification import MlDsaSigner, _log_store_and_runner

    signer = MlDsaSigner()
    keys = [signer.trusted()]
    store = _log_store_and_runner(signer, keys)
    runner = _delivery(store, _Fixed(RECEIPT), checkpoint_keys=keys)
    _Sha256(monkeypatch, at=1, persistent=True)
    _assert_retryable_then_delivered(store, runner, monkeypatch)


def test_sha256_failing_from_any_call_of_an_ml_dsa_delivery_is_retryable(monkeypatch):
    pytest.importorskip("cryptography.hazmat.primitives.asymmetric.mldsa")
    from tests.checkpoint.test_mldsa_checkpoint_verification import (
        MlDsaSigner,
        _log_store_and_runner,
        _witness_server,
    )

    signer = MlDsaSigner()
    keys = [signer.trusted()]
    key, public = _authority()
    store = _log_store_and_runner(signer, keys)
    server, _ = _witness_server(store.load_cll().witnesses[0].checkpoint, keys, key)
    client = HttpWitnessClient(f"http://127.0.0.1:{server.server_port}", checkpoint_keys=keys)
    runner = _delivery(store, client, ReceiptVerifier(public, checkpoint_keys=keys), checkpoint_keys=keys)
    calls = 0
    try:
        # Each failure starts one SHA-256 call later, until a delivery makes no
        # further call and succeeds. A day apart, the row is always due.
        while True:
            calls += 1
            with monkeypatch.context() as patched:
                sha256 = _Sha256(patched, calls, persistent=True)
                delivered = runner.run_once(T0 + timedelta(days=calls))
            if delivered:
                assert not sha256.errors
                return
            row = store.load_cll().witnesses[0]
            assert not row.permanent and row.receipt is None, calls
    finally:
        server.shutdown()


def test_a_serialization_error_is_not_a_hash_failure(delivery, monkeypatch):
    _, statement, receipt, _, verifier = delivery

    def broken(self):
        raise ValueError("cannot serialize")

    monkeypatch.setattr(CheckpointRecord, "signing_body", broken)
    with pytest.raises(ValueError, match="cannot serialize"):
        verifier.verify(statement, receipt)


@pytest.mark.parametrize("change", [{"entry_hash": "cd" * 32}, {"leaf_index": 1, "tree_size": 2}])
def test_an_invalid_receipt_stays_permanent(delivery, change):
    store, _, receipt, _, verifier = delivery
    assert _delivery(store, _Fixed(replace(receipt, **change)), verifier).run_once(T0) == 0
    assert store.load_cll().witnesses[0].permanent


def test_a_receipt_from_another_key_stays_permanent(delivery):
    store, _, receipt, _, _ = delivery
    other = ReceiptVerifier(bytes([1]) * 32)
    assert _delivery(store, _Fixed(receipt), other).run_once(T0) == 0
    assert store.load_cll().witnesses[0].permanent


def test_a_check_that_needs_no_hash_stays_a_rejection_while_sha256_fails(delivery, monkeypatch):
    _, statement, receipt, _, verifier = delivery
    _Sha256(monkeypatch, at=1, persistent=True)
    with pytest.raises(RejectedError):
        verifier.verify(statement, replace(receipt, bytes=b""))
    with pytest.raises(RejectedError):
        verifier.verify(statement, replace(receipt, entry_hash_scheme="other"))
