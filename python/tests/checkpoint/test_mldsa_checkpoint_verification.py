# SPDX-License-Identifier: Apache-2.0
"""Checkpoint verification under a caller-supplied ML-DSA (or Ed25519) key:
the JSON record signature, the attached COSE statement, the bundle that holds
both, and the runner reload and witness paths. Python has no ML-DSA checkpoint
producer, so ``MlDsaSigner`` signs the way one does: the thumbprint hex as
``key_id``, a bare signature over the ASCII checkpoint digest for the JSON record, and a
COSE_Sign1 whose ``kid`` is that thumbprint."""
from __future__ import annotations

import dataclasses
import hashlib
from datetime import datetime, timedelta, timezone

import cbor2
import pytest
from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from cll.checkpoint import core as mmr_core
from cll.checkpoint.bundle import Bundle, verify_bundle_log_integrity
from cll.checkpoint.cose_wire import checkpoint_to_cose, verify_checkpoint_cose_offline
from cll.checkpoint.emit import CheckpointRecord, verify_checkpoint_signature_offline
from cll.checkpoint.runner import CheckpointRunner, Ed25519CheckpointSigner
from cll.checkpoint.sigprofile import TrustedKey
from cll.checkpoint.store import MemoryNodeStore
from cll.checkpoint.witness import HttpWitnessClient, ReceiptVerifier, WitnessDeliveryRunner
from cll.log import AppendInput, CorruptError, InvalidError, RejectedError
from cll.log.memory import MemoryStore

LOG = "log-a"
ALGS = {-49: ("ML-DSA-65", mldsa.MLDSA65PrivateKey), -50: ("ML-DSA-87", mldsa.MLDSA87PrivateKey)}
T0 = datetime(2026, 10, 1, 12, 0, tzinfo=timezone.utc)


class MlDsaSigner:
    def __init__(self, alg: int = -49) -> None:
        self.alg = alg
        self._name, cls = ALGS[alg]
        self._private = cls.generate()
        self.public_key = self._private.public_key().public_bytes_raw()
        self.key_id = self.trusted(LOG).key_id().hex()

    def trusted(self, log_id: str = LOG) -> TrustedKey:
        return TrustedKey(log_id, self.alg, self.public_key)

    def sign(self, digest_hex: str) -> str:
        return self._private.sign(digest_hex.encode("ascii")).hex()

    def sign_cose_statement(self, payload, *, content_type, issuer, subject) -> bytes:
        # Deterministic CBOR (RFC 8949 Section 4.2.1), as Go's signer encodes the header.
        protected = cbor2.dumps(
            {1: self.alg, 3: content_type, 4: bytes.fromhex(self.key_id), 15: {1: issuer, 2: subject}},
            canonical=True,
        )
        to_sign = cbor2.dumps(["Signature1", protected, b"", payload], canonical=True)
        signature = self._private.sign(to_sign)
        return cbor2.dumps(cbor2.CBORTag(18, [protected, {}, payload, signature]), canonical=True)


class Ed25519Signer(Ed25519CheckpointSigner):
    def __init__(self) -> None:
        super().__init__(Ed25519PrivateKey.generate())

    def sign(self, digest_hex: str) -> str:
        return self._private_key.sign(digest_hex.encode("ascii")).hex()

    def trusted(self, log_id: str = LOG, alg: int = -8) -> TrustedKey:
        return TrustedKey(log_id, alg, bytes.fromhex(self.key_id))


def _grow(store, n: int, seed: int = 1) -> None:
    for i in range(n):
        mmr_core.add_leaf(store, mmr_core.leaf_hash(hashlib.sha256(f"{seed}:{i}".encode()).digest()))


def _peaks(store, size: int) -> list:
    return [store.node(p) for p in mmr_core.peaks(size)]


def _record(signer, *, size, store, prev_size=0, prev_root="", log_id=LOG, stamp="2026-10-01T00:00:00Z"):
    cp = CheckpointRecord(
        v=1,
        kind="mmr_checkpoint",
        log_id=log_id,
        mmr_size=size,
        root=mmr_core.root_from_peaks(_peaks(store, size)).hex(),
        prev_size=prev_size,
        prev_root=prev_root,
        key_id=signer.key_id,
        timestamp=stamp,
        signature="",
    )
    return dataclasses.replace(cp, signature=signer.sign(cp.digest()))


def _bundle(signer, *, prior_signer=None, log_id=LOG, prior_log_id=LOG, with_cose=True) -> Bundle:
    """A bundle whose prior checkpoint (size 3) and covering checkpoint (size 7)
    are signed by ``prior_signer`` and ``signer``."""
    prior_signer = prior_signer or signer
    store = MemoryNodeStore()
    _grow(store, 3)
    size_a = store.size()
    prior = _record(prior_signer, size=size_a, store=store, log_id=prior_log_id)
    _grow(store, 4)
    size_b = store.size()
    covering = _record(signer, size=size_b, store=store, prev_size=size_a, prev_root=prior.root, log_id=log_id)
    proof = mmr_core.consistency_proof(store, size_a, size_b)
    cose = (
        checkpoint_to_cose(
            covering, signer, _peaks(store, size_b), prev_peak_hashes=_peaks(store, size_a), consistency_proof=proof
        )
        if with_cose
        else None
    )
    body = hashlib.sha256(b"1:0").digest()
    return Bundle(
        v=1,
        capsule_id=body.hex(),
        seq=1,
        receipt={},
        inclusion_proof=mmr_core.inclusion_proof(store, 0, size_b),
        checkpoint=covering,
        prior_checkpoint=prior,
        consistency_proof=proof,
        checkpoint_cose=cose,
    )


@pytest.fixture(params=[-49, -50], ids=["ml-dsa-65", "ml-dsa-87"])
def signer(request) -> MlDsaSigner:
    return MlDsaSigner(request.param)


# --- the JSON checkpoint record -------------------------------------------------


def test_record_verifies_under_its_trusted_key(signer):
    cp = _record(signer, size=3, store=_store3())
    assert verify_checkpoint_signature_offline(cp, trusted_keys=[signer.trusted()])


def _store3() -> MemoryNodeStore:
    store = MemoryNodeStore()
    _grow(store, 3)
    return store


def test_record_is_refused_without_keys_an_ml_dsa_record_has_no_self_carried_key(signer):
    cp = _record(signer, size=3, store=_store3())
    assert not verify_checkpoint_signature_offline(cp)
    assert not verify_checkpoint_signature_offline(cp, trusted_keys=[])
    assert not verify_checkpoint_signature_offline(cp, trusted_keys=())


def test_record_wrong_key_and_wrong_log_and_wrong_key_id_are_refused(signer):
    cp = _record(signer, size=3, store=_store3())
    other = MlDsaSigner(signer.alg)
    assert not verify_checkpoint_signature_offline(cp, trusted_keys=[other.trusted()])
    assert not verify_checkpoint_signature_offline(cp, trusted_keys=[signer.trusted("log-b")])
    # A key_id of another key, signed by the trusted one: the record names a key that is not trusted.
    forged = dataclasses.replace(cp, key_id=other.key_id)
    assert not verify_checkpoint_signature_offline(forged, trusted_keys=[signer.trusted(), other.trusted()])


def test_record_tampered_is_refused(signer):
    cp = _record(signer, size=3, store=_store3())
    keys = [signer.trusted()]
    assert not verify_checkpoint_signature_offline(dataclasses.replace(cp, root="00" * 64), trusted_keys=keys)
    flipped = bytearray(bytes.fromhex(cp.signature))
    flipped[10] ^= 1
    assert not verify_checkpoint_signature_offline(dataclasses.replace(cp, signature=flipped.hex()), trusted_keys=keys)
    assert not verify_checkpoint_signature_offline(dataclasses.replace(cp, signature=cp.signature[:-2]), trusted_keys=keys)
    assert not verify_checkpoint_signature_offline(dataclasses.replace(cp, signature="zz"), trusted_keys=keys)


def test_record_a_key_of_the_wrong_size_is_never_trusted(signer):
    cp = _record(signer, size=3, store=_store3())
    bad = TrustedKey(LOG, signer.alg, signer.public_key[:-1])
    assert not verify_checkpoint_signature_offline(cp, trusted_keys=[bad])


def test_ed25519_record_and_both_labels_under_one_trusted_key():
    ed = Ed25519Signer()
    cp = _record(ed, size=3, store=_store3())
    assert verify_checkpoint_signature_offline(cp)  # today's self-carried key
    assert verify_checkpoint_signature_offline(cp, trusted_keys=[ed.trusted(alg=-8)])
    assert verify_checkpoint_signature_offline(cp, trusted_keys=[ed.trusted(alg=-19)])
    assert not verify_checkpoint_signature_offline(cp, trusted_keys=[ed.trusted("log-b")])


def test_record_refuses_when_the_mldsa_backend_is_missing(signer, monkeypatch):
    cp = _record(signer, size=3, store=_store3())
    cls = mldsa.MLDSA65PublicKey if signer.alg == -49 else mldsa.MLDSA87PublicKey

    def unsupported(data):
        from cryptography.exceptions import UnsupportedAlgorithm

        raise UnsupportedAlgorithm("no ML-DSA")

    monkeypatch.setattr(cls, "from_public_bytes", staticmethod(unsupported))
    assert not verify_checkpoint_signature_offline(cp, trusted_keys=[signer.trusted()])


# --- the attached COSE statement ------------------------------------------------


def _cose(signer, **kw) -> bytes:
    return _bundle(signer, **kw).checkpoint_cose


def test_cose_verifies_under_its_trusted_key_with_its_consistency_proof(signer):
    result = verify_checkpoint_cose_offline(_cose(signer), trusted_keys=[signer.trusted()])
    assert result.ok, result.errors
    assert result.decoded.log_id == LOG
    assert result.decoded.key_id == signer.key_id
    assert result.decoded.consistency_proof is not None


def test_cose_without_keys_does_not_verify_an_ml_dsa_statement(signer):
    result = verify_checkpoint_cose_offline(_cose(signer))
    assert not result.ok


def test_cose_missing_key_and_empty_set(signer):
    cose = _cose(signer)
    for keys in ([], (), [MlDsaSigner(signer.alg).trusted()], [Ed25519Signer().trusted()]):
        result = verify_checkpoint_cose_offline(cose, trusted_keys=keys)
        assert not result.ok and result.errors == ["no trusted key has the statement's kid"], keys


def test_cose_signed_by_another_key_under_the_trusted_kid_is_refused(signer):
    other = MlDsaSigner(signer.alg)
    # `other` signs but stamps the trusted key's kid (a kid mismatch with its own key).
    impostor = MlDsaSigner(signer.alg)
    impostor.key_id = signer.key_id
    cose = _cose(impostor)
    result = verify_checkpoint_cose_offline(cose, trusted_keys=[signer.trusted(), other.trusted()])
    assert not result.ok
    assert "signature-invalid" in result.errors[0]


def test_cose_for_a_log_the_key_is_not_trusted_for_is_refused(signer):
    result = verify_checkpoint_cose_offline(_cose(signer), trusted_keys=[signer.trusted("log-b")])
    assert not result.ok
    assert result.errors == ["the statement's log is not the log its trusted key is for"]


def test_cose_tampered_payload_and_signature_are_refused(signer):
    cose = _cose(signer)
    item = list(cbor2.loads(cose).value)
    keys = [signer.trusted()]
    payload = bytearray(item[2])
    payload[-1] ^= 1
    for index, changed in ((2, bytes(payload)), (3, bytes(b ^ 1 for b in item[3][:1]) + item[3][1:])):
        mutated = list(item)
        mutated[index] = changed
        result = verify_checkpoint_cose_offline(cbor2.dumps(cbor2.CBORTag(18, mutated), canonical=True), trusted_keys=keys)
        assert not result.ok


def test_cose_extended_and_truncated_signatures_are_refused(signer):
    item = list(cbor2.loads(_cose(signer)).value)
    for signature in (item[3] + b"\0", item[3][:-1]):
        mutated = item[:3] + [signature]
        result = verify_checkpoint_cose_offline(
            cbor2.dumps(cbor2.CBORTag(18, mutated), canonical=True), trusted_keys=[signer.trusted()]
        )
        assert not result.ok and "signature-length" in result.errors[0]


def test_cose_malformed_header_regressions_still_hold_with_keys_set(signer):
    item = list(cbor2.loads(_cose(signer)).value)
    header = cbor2.loads(item[0])
    keys = [signer.trusted()]
    # A header label that is neither an integer nor a text string.
    odd = dict(header)
    odd[1.5] = 1
    mutated = [cbor2.dumps(odd, canonical=True)] + item[1:]
    assert not verify_checkpoint_cose_offline(cbor2.dumps(cbor2.CBORTag(18, mutated)), trusted_keys=keys).ok
    # The same labels in another order: not the bytes a canonical signer signs.
    reordered = [cbor2.dumps({k: header[k] for k in sorted(header, reverse=True)})] + item[1:]
    result = verify_checkpoint_cose_offline(cbor2.dumps(cbor2.CBORTag(18, reordered)), trusted_keys=keys)
    assert not result.ok
    # A byte string that is not a COSE_Sign1.
    assert not verify_checkpoint_cose_offline(b"\xa0", trusted_keys=keys).ok
    assert not verify_checkpoint_cose_offline(b"", trusted_keys=keys).ok


def test_cose_ecdsa_is_refused(signer):
    item = list(cbor2.loads(_cose(signer)).value)
    header = cbor2.loads(item[0])
    header[1] = -7
    mutated = [cbor2.dumps(header, canonical=True)] + item[1:]
    result = verify_checkpoint_cose_offline(cbor2.dumps(cbor2.CBORTag(18, mutated), canonical=True), trusted_keys=[signer.trusted()])
    assert not result.ok and "alg-not-accepted" in result.errors[0]


def test_cose_ed25519_regression_and_both_labels():
    ed = Ed25519Signer()
    cose = _cose(ed)
    assert verify_checkpoint_cose_offline(cose).ok  # today's self-carried key
    for alg in (-8, -19):
        result = verify_checkpoint_cose_offline(cose, trusted_keys=[ed.trusted(alg=alg)])
        assert result.ok, result.errors
    assert not verify_checkpoint_cose_offline(cose, trusted_keys=[ed.trusted("log-b")]).ok


def test_cose_key_rotation_picks_the_key_by_kid():
    old, new = Ed25519Signer(), MlDsaSigner(-50)
    keys = [old.trusted(), new.trusted()]
    assert verify_checkpoint_cose_offline(_cose(old), trusted_keys=keys).ok
    assert verify_checkpoint_cose_offline(_cose(new), trusted_keys=keys).ok
    assert verify_checkpoint_cose_offline(_cose(new), trusted_keys=list(reversed(keys))).ok


# --- the bundle -------------------------------------------------------------------


def test_bundle_with_ml_dsa_checkpoints_verifies_under_a_trusted_key(signer):
    ok, errors = verify_bundle_log_integrity(_bundle(signer), checkpoint_keys=[signer.trusted()])
    assert ok, errors
    assert any("independently verified" in note for note in errors)


def test_bundle_without_keys_refuses_an_ml_dsa_producers_checkpoints(signer):
    ok, errors = verify_bundle_log_integrity(_bundle(signer))
    assert not ok
    assert "covering checkpoint signature does not verify" in errors


def test_bundle_with_an_empty_key_set_trusts_nothing(signer):
    ok, errors = verify_bundle_log_integrity(_bundle(signer), checkpoint_keys=[])
    assert not ok
    assert "covering checkpoint signature does not verify" in errors
    assert "prior checkpoint signature does not verify" in errors


def test_bundle_a_valid_cose_does_not_excuse_an_invalid_covering_json_signature(signer):
    b = _bundle(signer)
    broken = dataclasses.replace(b, checkpoint=dataclasses.replace(b.checkpoint, signature=b.checkpoint.signature[:-2] + "00"))
    ok, errors = verify_bundle_log_integrity(broken, checkpoint_keys=[signer.trusted()])
    assert not ok and "covering checkpoint signature does not verify" in errors


def test_bundle_a_valid_cose_does_not_excuse_an_invalid_prior_json_signature(signer):
    b = _bundle(signer)
    broken = dataclasses.replace(
        b, prior_checkpoint=dataclasses.replace(b.prior_checkpoint, signature=b.prior_checkpoint.signature[:-2] + "00")
    )
    ok, errors = verify_bundle_log_integrity(broken, checkpoint_keys=[signer.trusted()])
    assert not ok and "prior checkpoint signature does not verify" in errors


def test_bundle_with_json_only_checks_both_json_records_without_cose(signer):
    b = _bundle(signer, with_cose=False)
    ok, errors = verify_bundle_log_integrity(b, checkpoint_keys=[signer.trusted()])
    assert ok, errors
    ok, errors = verify_bundle_log_integrity(b, checkpoint_keys=[signer.trusted("log-b")])
    assert not ok
    assert "covering checkpoint signature does not verify" in errors
    assert "prior checkpoint signature does not verify" in errors


def test_bundle_a_prior_checkpoint_of_another_log_is_refused(signer):
    b = _bundle(signer, prior_log_id="log-b")
    ok, errors = verify_bundle_log_integrity(b, checkpoint_keys=[signer.trusted()])
    assert not ok and "prior checkpoint signature does not verify" in errors


def test_bundle_old_key_prior_and_new_key_covering(signer):
    old = Ed25519Signer()
    b = _bundle(signer, prior_signer=old)
    ok, errors = verify_bundle_log_integrity(b, checkpoint_keys=[old.trusted(), signer.trusted()])
    assert ok, errors
    ok, errors = verify_bundle_log_integrity(b, checkpoint_keys=[signer.trusted()])
    assert not ok and "prior checkpoint signature does not verify" in errors


def test_bundle_ed25519_without_keys_is_unchanged():
    ed = Ed25519Signer()
    ok, errors = verify_bundle_log_integrity(_bundle(ed))
    assert ok, errors


# --- the runner reload ---------------------------------------------------------------


def _store(count: int) -> MemoryStore:
    store = MemoryStore()
    for byte in range(1, count + 1):
        store.append(AppendInput(bytes([byte]) * 32, T0))
    return store


class _MlDsaCheckpointSigner(MlDsaSigner):
    """The runner's signer shape: ``key_id`` and ``sign_cose_statement``."""


def test_runner_reloads_and_continues_after_a_key_and_algorithm_change(signer):
    store = _store(2)
    old = Ed25519CheckpointSigner(Ed25519PrivateKey.generate())
    first = CheckpointRunner(store, old, LOG, cadence_entries=2)
    assert first.run_once(T0)

    old_key = TrustedKey(LOG, -8, bytes.fromhex(old.key_id))
    # The log moves to an ML-DSA key; the checkpoint the old key signed must still reload.
    second = CheckpointRunner(store, signer, LOG, cadence_entries=2, checkpoint_keys=[old_key, signer.trusted()])
    assert not second.run_once(T0 + timedelta(minutes=1))  # reload only; nothing new to checkpoint
    store.append(AppendInput(bytes([9]) * 32, T0 + timedelta(minutes=2)))
    store.append(AppendInput(bytes([10]) * 32, T0 + timedelta(minutes=2)))
    assert second.run_once(T0 + timedelta(minutes=3))
    # Restarting again reloads the checkpoint the ML-DSA key signed.
    third = CheckpointRunner(store, signer, LOG, cadence_entries=2, checkpoint_keys=[old_key, signer.trusted()])
    assert not third.run_once(T0 + timedelta(minutes=4))
    # Without the ML-DSA key authorised the newest checkpoint is not accepted.
    stale = CheckpointRunner(store, old, LOG, cadence_entries=2)
    with pytest.raises(CorruptError):
        stale.run_once(T0 + timedelta(minutes=5))


def test_runner_requires_the_active_signer_among_the_trusted_keys(signer):
    store = _store(2)
    with pytest.raises(InvalidError):
        CheckpointRunner(store, signer, LOG, checkpoint_keys=[MlDsaSigner(signer.alg).trusted()])
    with pytest.raises(InvalidError):
        CheckpointRunner(store, signer, LOG, checkpoint_keys=[signer.trusted("log-b")])
    with pytest.raises(InvalidError):
        CheckpointRunner(store, signer, LOG, checkpoint_keys=[])


def test_runner_with_keys_refuses_a_checkpoint_of_a_key_it_does_not_trust(signer):
    store = _store(2)
    rogue = Ed25519CheckpointSigner(Ed25519PrivateKey.generate())
    assert CheckpointRunner(store, rogue, LOG, cadence_entries=2).run_once(T0)
    runner = CheckpointRunner(store, signer, LOG, cadence_entries=2, checkpoint_keys=[signer.trusted()])
    with pytest.raises(CorruptError):
        runner.run_once(T0 + timedelta(minutes=1))


# --- the witness paths --------------------------------------------------------------


def _statement(signer) -> bytes:
    return _cose(signer)


def test_witness_client_refuses_an_unverifiable_ml_dsa_checkpoint_and_accepts_it_under_a_key(signer):
    statement = _statement(signer)
    keyed = HttpWitnessClient("http://127.0.0.1:9", checkpoint_keys=[signer.trusted()])
    # Verification passes, so the failure is reaching the witness, not the checkpoint.
    with pytest.raises(Exception) as reached:
        keyed.submit(statement)
    assert not isinstance(reached.value, RejectedError) or "failed verification" not in str(reached.value)
    for client in (
        HttpWitnessClient("http://127.0.0.1:9"),
        HttpWitnessClient("http://127.0.0.1:9", checkpoint_keys=[]),
        HttpWitnessClient("http://127.0.0.1:9", checkpoint_keys=[signer.trusted("log-b")]),
    ):
        with pytest.raises(RejectedError, match="failed verification"):
            client.submit(statement)


def test_receipt_verifier_binds_the_checkpoint_to_the_trusted_keys(signer):
    from cll.log import WitnessReceipt

    receipt = WitnessReceipt(b"x", "sha256-checkpoint-digest", 1, 0, 1)
    for keys in (None, [], [signer.trusted("log-b")]):
        verifier = ReceiptVerifier(bytes(32), checkpoint_keys=keys)
        with pytest.raises(RejectedError):
            verifier.verify(_statement(signer), receipt)


def test_delivery_runner_verifies_stored_checkpoints_under_its_keys(signer):
    runner = WitnessDeliveryRunner(
        MemoryStore(), {"w-a": object()}, {"w-a": object()}, checkpoint_keys=[signer.trusted()]
    )
    from cll.checkpoint.witness import _verified_checkpoint

    assert _verified_checkpoint(_statement(signer), runner._checkpoint_keys).log_id == LOG
    with pytest.raises(RejectedError):
        _verified_checkpoint(_statement(signer), ())
    with pytest.raises(RejectedError):
        _verified_checkpoint(_statement(signer))
