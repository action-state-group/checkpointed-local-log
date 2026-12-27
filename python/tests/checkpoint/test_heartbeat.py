"""A checkpoint whose log did not grow (``prev_size == log_size``), as CLL -02
checks 3, 4, 6 and 7 define it: no consistency proof, ``commitment`` equal to
``prev_commitment``, and complete sizes with matching peak counts -- made
through the public APIs and refused when any of those breaks (#171)."""
from __future__ import annotations

import hashlib

import cbor2
import pytest
from tests.checkpoint.conftest import Ed25519TestSigner, FakeLogSource, synthetic_capsule

from cll.checkpoint import MmrLedger
from cll.checkpoint import core as mmr_core
from cll.checkpoint.cose_wire import (
    CLL_CHECKPOINT_CONTENT_TYPE,
    _consistency_proof_to_cbor,
    checkpoint_to_cose,
    encode_checkpoint_claims,
    verify_checkpoint_cose_offline,
    verify_earlier_form_checkpoint_cose,
)
from cll.checkpoint.emit import (
    RollbackError,
    emit_checkpoint,
    verify_checkpoint_consistency,
)
from cll.checkpoint.store import MemoryNodeStore


class _DigestSigner:
    """The ``sign(digest_hex)`` signer ``emit_checkpoint`` takes."""

    key_id = "node-a"

    def sign(self, digest_hex: str) -> str:
        return hashlib.sha256(digest_hex.encode()).hexdigest()


def _ledger(n: int) -> MmrLedger:
    mmr = MmrLedger(FakeLogSource())
    for i in range(n):
        mmr.append(synthetic_capsule(i), consequential=False)
    return mmr


def _store_with_seven_leaves() -> MemoryNodeStore:
    store = MemoryNodeStore()
    for i in range(7):
        mmr_core.add_leaf(store, mmr_core.leaf_hash(hashlib.sha256(str(i).encode()).digest()))
    assert store.size() == 11  # three peaks
    return store


def _peaks(store: MemoryNodeStore, size: int) -> list:
    return [store.node(p) for p in mmr_core.peaks(size)]


def _heartbeat_record(signer: Ed25519TestSigner, store: MemoryNodeStore):
    from cll.checkpoint.emit import CheckpointRecord

    root = mmr_core.root_from_peaks(_peaks(store, 11)).hex()
    return CheckpointRecord(
        v=1, kind="mmr_checkpoint", log_id="heartbeat-log", mmr_size=11, root=root,
        prev_size=11, prev_root=root, key_id=signer.key_id,
        timestamp="2026-12-01T12:00:00Z", signature="",
    )


def _sign_claims(signer: Ed25519TestSigner, claims: dict) -> bytes:
    return signer.sign_cose_statement(
        cbor2.dumps(claims, canonical=True),
        content_type=CLL_CHECKPOINT_CONTENT_TYPE,
        issuer="heartbeat-log",
        subject="heartbeat-log",
    )


@pytest.fixture
def signer() -> Ed25519TestSigner:
    return Ed25519TestSigner()


def test_emit_and_chain_a_heartbeat_between_growing_checkpoints() -> None:
    mmr = _ledger(5)
    signer = _DigestSigner()
    cp1 = emit_checkpoint(mmr, signer, log_id="log-a", timestamp="2026-12-01T00:00:00Z")
    beat = emit_checkpoint(mmr, signer, log_id="log-a", prev=cp1, timestamp="2026-12-01T01:00:00Z")
    assert (beat.prev_size, beat.mmr_size) == (cp1.mmr_size, cp1.mmr_size)
    assert beat.prev_root == beat.root == cp1.root
    assert verify_checkpoint_consistency(cp1, beat, mmr)

    mmr.append(synthetic_capsule(5), consequential=False)
    cp3 = emit_checkpoint(mmr, signer, log_id="log-a", prev=beat, timestamp="2026-12-01T02:00:00Z")
    assert cp3.prev_size == beat.mmr_size < cp3.mmr_size
    assert verify_checkpoint_consistency(beat, cp3, mmr)


def test_chain_refuses_a_heartbeat_with_a_changed_root() -> None:
    mmr = _ledger(5)
    signer = _DigestSigner()
    cp1 = emit_checkpoint(mmr, signer, log_id="log-a", timestamp="2026-12-01T00:00:00Z")
    beat = emit_checkpoint(mmr, signer, log_id="log-a", prev=cp1, timestamp="2026-12-01T01:00:00Z")
    beat.root = "00" * 32
    assert not verify_checkpoint_consistency(cp1, beat, mmr)


def test_chain_refuses_a_heartbeat_from_another_tree_of_equal_size() -> None:
    signer = _DigestSigner()
    tree_a = _ledger(5)
    tree_b = MmrLedger(FakeLogSource())
    for i in range(100, 105):
        tree_b.append(synthetic_capsule(i), consequential=False)
    cp_a = emit_checkpoint(tree_a, signer, log_id="log-a", timestamp="2026-12-01T00:00:00Z")
    cp_b = emit_checkpoint(tree_b, signer, log_id="log-a", timestamp="2026-12-01T00:00:00Z")
    assert cp_a.mmr_size == cp_b.mmr_size and cp_a.root != cp_b.root
    beat_b = emit_checkpoint(tree_b, signer, log_id="log-a", prev=cp_b, timestamp="2026-12-01T01:00:00Z")
    assert verify_checkpoint_consistency(cp_b, beat_b, tree_b)
    assert not verify_checkpoint_consistency(cp_a, beat_b, tree_b)


def test_emit_still_refuses_a_shrunk_log() -> None:
    signer = _DigestSigner()
    cp1 = emit_checkpoint(_ledger(9), signer, log_id="log-a", timestamp="2026-12-01T00:00:00Z")
    with pytest.raises(RollbackError):
        emit_checkpoint(_ledger(5), signer, log_id="log-a", prev=cp1, timestamp="2026-12-01T01:00:00Z")


def test_heartbeat_cose_round_trips_without_proof(signer: Ed25519TestSigner) -> None:
    store = _store_with_seven_leaves()
    peaks = _peaks(store, 11)
    cose = checkpoint_to_cose(_heartbeat_record(signer, store), signer, peaks, prev_peak_hashes=peaks)
    result = verify_checkpoint_cose_offline(cose)
    assert result.ok, result.errors
    assert result.decoded.consistency_proof is None
    assert result.decoded.prev_size == result.decoded.mmr_size == 11
    assert result.decoded.prev_peak_hashes == result.decoded.new_peak_hashes


def test_heartbeat_make_refusals(signer: Ed25519TestSigner) -> None:
    store = _store_with_seven_leaves()
    peaks = _peaks(store, 11)
    record = _heartbeat_record(signer, store)
    with pytest.raises(ValueError, match="did not grow"):
        checkpoint_to_cose(
            record, signer, peaks, prev_peak_hashes=peaks,
            consistency_proof=mmr_core.consistency_proof(store, 11, 11),
        )
    # Peaks that differ but still bag to the same root cannot be built, so the
    # commitment check is exercised with a record whose prev_root matches them.
    other = [peaks[0], peaks[1], b"\x01" * 32]
    record.prev_root = mmr_core.root_from_peaks(other).hex()
    with pytest.raises(ValueError, match="did not grow"):
        encode_checkpoint_claims(record, peaks, prev_peak_hashes=other)
    record.prev_root = record.root
    record.mmr_size = record.prev_size = 12
    with pytest.raises(ValueError, match="complete MMR sizes"):
        encode_checkpoint_claims(record, peaks, prev_peak_hashes=peaks)


def _heartbeat_claims(store: MemoryNodeStore) -> dict:
    commitment = mmr_core.commitment_object(_peaks(store, 11))
    return {
        "kind": "cll-checkpoint", "log_size": 11, "commitment": commitment,
        "prev_size": 11, "prev_commitment": commitment, "issued_at": "2026-12-01T12:00:00Z",
    }


def _other_commitment(store: MemoryNodeStore) -> bytes:
    peaks = _peaks(store, 11)
    return mmr_core.commitment_object([peaks[0], peaks[1], b"\x01" * 32])


@pytest.mark.parametrize(
    ("name", "mutate", "error"),
    [
        ("map proof", lambda c, s: c.__setitem__(
            "consistency_proof", _consistency_proof_to_cbor(mmr_core.consistency_proof(s, 11, 11))), "did not grow"),
        ("null proof", lambda c, s: c.__setitem__("consistency_proof", None), "did not grow"),
        ("commitment changed", lambda c, s: c.__setitem__("commitment", _other_commitment(s)), "did not grow"),
        ("prev_commitment changed", lambda c, s: c.__setitem__("prev_commitment", _other_commitment(s)), "did not grow"),
        ("incomplete size", lambda c, s: c.update(log_size=12, prev_size=12), "complete MMR sizes"),
        ("prev_size past log_size", lambda c, s: c.update(prev_size=18), "greater than log_size"),
        ("wrong peak count", lambda c, s: c.update(
            commitment=mmr_core.commitment_object(_peaks(s, 11)[:2]),
            prev_commitment=mmr_core.commitment_object(_peaks(s, 11)[:2])), "peak count"),
    ],
)
def test_heartbeat_verify_refusals(signer: Ed25519TestSigner, name, mutate, error) -> None:
    store = _store_with_seven_leaves()
    assert verify_earlier_form_checkpoint_cose(_sign_claims(signer, _heartbeat_claims(store))).ok
    claims = _heartbeat_claims(store)
    mutate(claims, store)
    result = verify_earlier_form_checkpoint_cose(_sign_claims(signer, claims))
    assert not result.ok, name
    assert any(error in e for e in result.errors), result.errors


def test_first_checkpoint_gets_size_and_peak_checks(signer: Ed25519TestSigner) -> None:
    store = _store_with_seven_leaves()
    claims = _heartbeat_claims(store)
    claims.update(prev_size=0, prev_commitment=b"")
    assert verify_earlier_form_checkpoint_cose(_sign_claims(signer, claims)).ok
    for log_size, error in ((12, "complete MMR sizes"), (7, "peak count")):
        bad = dict(claims, log_size=log_size)
        result = verify_earlier_form_checkpoint_cose(_sign_claims(signer, bad))
        assert not result.ok
        assert any(error in e for e in result.errors), result.errors
