# SPDX-License-Identifier: Apache-2.0
"""Configuration failures stay retryable for witness delivery, and a runner
writes only what its reload accepts (ML-DSA checkpoints under trusted keys)."""
from __future__ import annotations

from datetime import timedelta

import cbor2
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from cll.checkpoint.cose_wire import verify_checkpoint_cose_offline
from cll.checkpoint.runner import CheckpointRunner
from cll.checkpoint.witness import HttpWitnessClient, ReceiptVerifier, WitnessDeliveryRunner
from cll.log import AppendInput, InvalidError
from tests.checkpoint.test_mldsa_checkpoint_verification import (
    LOG,
    T0,
    MlDsaSigner,
    _cose,
    _log_store_and_runner,
    _store,
    _witness_server,
)

@pytest.fixture(params=[-49, -50], ids=["ml-dsa-65", "ml-dsa-87"])
def signer(request) -> MlDsaSigner:
    return MlDsaSigner(request.param)


AUTHORITY = Ed25519PrivateKey.from_private_bytes(bytes([3]) * 32)


def _row_store(signer):
    keys = [signer.trusted()]
    store = _log_store_and_runner(signer, keys)
    return store, keys, store.load_cll().checkpoint.bytes


class _Refuses:
    def submit(self, checkpoint):
        raise AssertionError("an unverified checkpoint must not be sent")

    def verify(self, checkpoint, receipt):
        raise AssertionError("unreachable")


def _delivery(store, url, keys, **kwargs):
    return WitnessDeliveryRunner(
        store,
        {"w-a": kwargs.get("client") or HttpWitnessClient(url, checkpoint_keys=keys)},
        {"w-a": kwargs.get("verifier") or ReceiptVerifier(AUTHORITY.public_key().public_bytes_raw(), checkpoint_keys=keys)},
        jitter=False,
        checkpoint_keys=keys,
    )


def test_an_ml_dsa_statement_without_keys_is_unverifiable_and_a_bad_signature_is_not(signer):
    store, keys, statement = _row_store(signer)
    result = verify_checkpoint_cose_offline(statement)
    assert not result.ok and result.unverifiable
    item = list(cbor2.loads(statement).value)
    item[3] = item[3][:-1] + bytes([item[3][-1] ^ 1])
    bad = verify_checkpoint_cose_offline(cbor2.dumps(cbor2.CBORTag(18, item), canonical=True), trusted_keys=keys)
    assert not bad.ok and not bad.unverifiable
    for wrong in ([], [signer.trusted("log-b")], [MlDsaSigner(signer.alg).trusted()]):
        assert verify_checkpoint_cose_offline(statement, trusted_keys=wrong).unverifiable


def test_a_runner_without_keys_leaves_the_row_retryable_and_the_right_keys_deliver_it(signer):
    store, keys, statement = _row_store(signer)
    refuses = _Refuses()
    assert WitnessDeliveryRunner(store, {"w-a": refuses}, {"w-a": refuses}, jitter=False).run_once(T0) == 0
    row = store.load_cll().witnesses[0]
    assert not row.permanent and row.attempts == 1
    server, _ = _witness_server(statement, keys, AUTHORITY)
    try:
        assert _delivery(store, f"http://127.0.0.1:{server.server_port}", keys).run_once(T0 + timedelta(minutes=5)) == 1
    finally:
        server.shutdown()


@pytest.mark.parametrize("stage", ["client", "verifier"])
def test_a_client_or_verifier_without_the_keys_keeps_the_row_retryable(signer, stage):
    store, keys, statement = _row_store(signer)
    server, _ = _witness_server(statement, keys, AUTHORITY)
    try:
        url = f"http://127.0.0.1:{server.server_port}"
        public = AUTHORITY.public_key().public_bytes_raw()
        broken = _delivery(
            store,
            url,
            keys,
            client=HttpWitnessClient(url) if stage == "client" else None,
            verifier=ReceiptVerifier(public) if stage == "verifier" else None,
        )
        assert broken.run_once(T0) == 0
        row = store.load_cll().witnesses[0]
        assert not row.permanent and row.attempts == 1 and row.receipt is None
        assert _delivery(store, url, keys).run_once(T0 + timedelta(minutes=5)) == 1
    finally:
        server.shutdown()


def test_a_missing_ml_dsa_backend_is_unverifiable_and_delivery_resumes_when_it_returns(signer, monkeypatch):
    from cryptography.exceptions import UnsupportedAlgorithm
    from cryptography.hazmat.primitives.asymmetric import mldsa

    store, keys, statement = _row_store(signer)
    cls = mldsa.MLDSA65PublicKey if signer.alg == -49 else mldsa.MLDSA87PublicKey

    def unsupported(data):
        raise UnsupportedAlgorithm("no ML-DSA")

    refuses = _Refuses()
    with monkeypatch.context() as patched:
        patched.setattr(cls, "from_public_bytes", staticmethod(unsupported))
        result = verify_checkpoint_cose_offline(statement, trusted_keys=keys)
        assert not result.ok and result.unverifiable
        gone = WitnessDeliveryRunner(store, {"w-a": refuses}, {"w-a": refuses}, jitter=False, checkpoint_keys=keys)
        assert gone.run_once(T0) == 0
    assert not store.load_cll().witnesses[0].permanent
    server, _ = _witness_server(statement, keys, AUTHORITY)
    try:
        assert _delivery(store, f"http://127.0.0.1:{server.server_port}", keys).run_once(T0 + timedelta(minutes=5)) == 1
    finally:
        server.shutdown()


def test_runner_refuses_to_write_a_stale_statement_the_log_has_moved_past(signer):
    store = _store(2)
    keys = [signer.trusted()]
    assert CheckpointRunner(store, signer, LOG, cadence_entries=2, checkpoint_keys=keys).run_once(T0)
    stale = store.load_cll().checkpoint.bytes

    class Replaying(MlDsaSigner):
        def __init__(self, base) -> None:
            self.__dict__.update(base.__dict__)

        def sign_cose_statement(self, payload, **kwargs):
            return stale  # a signer adapter returning the previous statement

    store.append(AppendInput(bytes([9]) * 32, T0 + timedelta(minutes=1)))
    store.append(AppendInput(bytes([10]) * 32, T0 + timedelta(minutes=1)))
    runner = CheckpointRunner(store, Replaying(signer), LOG, cadence_entries=2, checkpoint_keys=keys)
    with pytest.raises(InvalidError):
        runner.run_once(T0 + timedelta(minutes=2))
    assert store.load_cll().checkpoint.bytes == stale


def test_a_statement_whose_text_headers_are_byte_strings_verifies_as_before(signer):
    keys = [signer.trusted()]
    item = list(cbor2.loads(_cose(signer)).value)
    header = cbor2.loads(item[0])
    header[3] = header[3].encode()
    header[15] = {1: header[15][1].encode(), 2: header[15][2].encode()}
    protected = cbor2.dumps(header, canonical=True)
    signature = signer._private.sign(cbor2.dumps(["Signature1", protected, b"", item[2]], canonical=True))
    statement = cbor2.dumps(cbor2.CBORTag(18, [protected, {}, item[2], signature]), canonical=True)
    result = verify_checkpoint_cose_offline(statement, trusted_keys=keys)
    assert result.ok, result.errors
    assert result.decoded.log_id == LOG
    other = verify_checkpoint_cose_offline(statement, trusted_keys=[signer.trusted("log-b")])
    assert not other.ok and other.unverifiable


def test_runner_refuses_to_write_a_statement_that_misstates_its_predecessor(signer, monkeypatch):
    import dataclasses

    from cll.checkpoint import runner as runner_module

    store = _store(2)
    keys = [signer.trusted()]
    assert CheckpointRunner(store, signer, LOG, cadence_entries=2, checkpoint_keys=keys).run_once(T0)
    first = store.load_cll().checkpoint.bytes
    real = runner_module.checkpoint_to_cose

    def first_of_its_log(record, signer, peaks, **kwargs):
        # A valid, current statement that claims to be the log's first.
        return real(dataclasses.replace(record, prev_size=0, prev_root=""), signer, peaks)

    monkeypatch.setattr(runner_module, "checkpoint_to_cose", first_of_its_log)
    store.append(AppendInput(bytes([9]) * 32, T0 + timedelta(minutes=1)))
    store.append(AppendInput(bytes([10]) * 32, T0 + timedelta(minutes=1)))
    runner = CheckpointRunner(store, signer, LOG, cadence_entries=2, checkpoint_keys=keys)
    with pytest.raises(InvalidError):
        runner.run_once(T0 + timedelta(minutes=2))
    assert store.load_cll().checkpoint.bytes == first


def test_a_wrong_signature_length_is_bad_even_when_no_trusted_key_matches(signer):
    store, keys, statement = _row_store(signer)
    item = list(cbor2.loads(statement).value)
    item[3] = b""
    empty = cbor2.dumps(cbor2.CBORTag(18, item), canonical=True)
    for trusted in (None, [], [MlDsaSigner(signer.alg).trusted()]):
        result = verify_checkpoint_cose_offline(empty, trusted_keys=trusted)
        assert not result.ok and not result.unverifiable
