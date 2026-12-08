# SPDX-License-Identifier: Apache-2.0
"""The grade a re-grade from storage gives: signed, unchecked, invalid, unsigned."""
from __future__ import annotations

import cbor2
import pytest
from agent_action_capsule import compute_capsule_id, cosekey
from agent_action_capsule.media_types import CAPSULE_ID_MEDIA_TYPE
from cryptography.hazmat.primitives.asymmetric import ed25519

from cll.ledger import (
    AUTHENTICITY_INVALID,
    AUTHENTICITY_SIGNED,
    AUTHENTICITY_UNCHECKED,
    AUTHENTICITY_UNSIGNED,
    LedgerStore,
)
from tests.ledger.test_admission_mldsa import _capsule, _sign

EDDSA, MLDSA = -8, -49


def _signed_line(alg: int, n: int = 0) -> tuple[dict, list]:
    """A stored line as a signed append writes it, and the keys that verify it."""
    capsule = _capsule(n)
    if alg == MLDSA:
        env, key = _sign(capsule)
        return {**capsule, "signature": env.envelope, "key_id": env.key_id}, [key]
    private = ed25519.Ed25519PrivateKey.from_private_bytes(bytes([1]) * 32)
    kid = private.public_key().public_bytes_raw()
    payload = bytes.fromhex(capsule["capsule_id"])
    protected = cbor2.dumps({1: EDDSA, 3: CAPSULE_ID_MEDIA_TYPE, 4: kid}, canonical=True)
    signature = private.sign(cbor2.dumps(["Signature1", protected, b"", payload]))
    envelope = cbor2.dumps(cbor2.CBORTag(18, [protected, {}, payload, signature]))
    return {**capsule, "signature": envelope.hex(), "key_id": kid.hex()}, []


def _bad_signature(line: dict) -> dict:
    last = "00" if line["signature"][-2:] != "00" else "01"
    return {**line, "signature": line["signature"][:-2] + last}


def _reshaped(part: int, value):
    """The line with one of the four COSE_Sign1 members replaced by ``value``."""

    def change(line: dict) -> dict:
        members = list(cbor2.loads(bytes.fromhex(line["signature"])).value)
        members[part] = value(members[part])
        return {**line, "signature": cbor2.dumps(cbor2.CBORTag(18, members)).hex()}

    return change


def _float_alg(protected: bytes) -> bytes:
    header = cbor2.loads(protected)
    return cbor2.dumps({**header, 1: float(header[1])})


def _stripped(line: dict) -> dict:
    return {k: v for k, v in line.items() if k not in ("signature", "key_id")}


def _changed(line: dict) -> dict:
    return {**line, "action_id": "other"}


def _rebuilt(root, line: dict, keys: list, how: str, monkeypatch) -> str:
    """Store ``line`` as is, rebuild with ``keys``, and return the grade fetch()
    and scan() report. For ``recover`` the line never had an index row."""
    store = LedgerStore(root, rotate_at_checkpoint=True)
    if how == "recover":

        def crash(*args, **kwargs):
            raise KeyboardInterrupt

        monkeypatch.setattr(store, "_insert_record", crash)
        with pytest.raises(KeyboardInterrupt):
            store.append(line)
        monkeypatch.undo()
    else:
        store.append(line)
    store.close()
    store = LedgerStore(root, candidate_keys=keys, rotate_at_checkpoint=True)
    getattr(store, how)()
    record = store.fetch(line["capsule_id"])
    assert [r.authenticity for r in store.scan()] == [record.authenticity]
    assert bool(record.envelopes) == (record.authenticity == AUTHENTICITY_SIGNED)
    store.close()
    return record.authenticity


# (what happened to the stored line, whether the reader holds the key, grade)
CASES = {
    "intact": (lambda line: line, True, AUTHENTICITY_SIGNED),
    "bad-signature": (_bad_signature, True, AUTHENTICITY_INVALID),
    "content-changed": (_changed, True, AUTHENTICITY_INVALID),
    "content-changed-no-key": (_changed, False, AUTHENTICITY_INVALID),
    "key-id-missing": (lambda line: {k: v for k, v in line.items() if k != "key_id"}, True, AUTHENTICITY_INVALID),
    "key-id-other": (lambda line: {**line, "key_id": "00" * 32}, False, AUTHENTICITY_INVALID),
    "not-an-envelope": (lambda line: {**line, "signature": "d28440"}, False, AUTHENTICITY_INVALID),
    "stripped": (_stripped, True, AUTHENTICITY_UNSIGNED),
    "stripped-content-changed": (lambda line: _changed(_stripped(line)), True, AUTHENTICITY_UNSIGNED),
}


@pytest.mark.parametrize("how", ["reindex", "recover"])
@pytest.mark.parametrize("alg", [EDDSA, MLDSA])
@pytest.mark.parametrize("case", CASES)
def test_rebuild_grade(tmp_path, monkeypatch, how, alg, case):
    change, with_key, expected = CASES[case]
    line, keys = _signed_line(alg)
    assert _rebuilt(tmp_path, change(line), keys if with_key else [], how, monkeypatch) == expected


# Ed25519 carries its key in the envelope, so only ML-DSA can be unchecked.
@pytest.mark.parametrize("how", ["reindex", "recover"])
def test_missing_key_is_unchecked(tmp_path, monkeypatch, how):
    line, _ = _signed_line(MLDSA)
    assert _rebuilt(tmp_path, line, [], how, monkeypatch) == AUTHENTICITY_UNCHECKED


@pytest.mark.parametrize("how", ["reindex", "recover"])
def test_missing_backend_is_unchecked(tmp_path, monkeypatch, how):
    line, keys = _signed_line(MLDSA)

    def unavailable(*args, **kwargs):
        raise cosekey.BackendUnavailable("no ML-DSA")

    monkeypatch.setattr(cosekey, "verify", unavailable)
    # _rebuilt undoes the monkeypatch fixture for recover, so patch apart.
    with pytest.MonkeyPatch.context() as other:
        assert _rebuilt(tmp_path, line, keys, how, other) == AUTHENTICITY_UNCHECKED


def test_forged_envelope_is_never_signed(tmp_path, monkeypatch):
    line, keys = _signed_line(MLDSA)
    forged = _bad_signature(line)
    assert _rebuilt(tmp_path / "keyless", forged, [], "reindex", monkeypatch) == AUTHENTICITY_UNCHECKED
    assert _rebuilt(tmp_path / "keyed", forged, keys, "reindex", monkeypatch) == AUTHENTICITY_INVALID


def test_lookup_after_a_keyless_rebuild(tmp_path):
    line, keys = _signed_line(MLDSA)
    capsule_id = compute_capsule_id(line)
    store = LedgerStore(tmp_path)
    store.append(line)
    store.reindex()
    store.close()
    store = LedgerStore(tmp_path, candidate_keys=keys)
    assert store.fetch(capsule_id).authenticity == AUTHENTICITY_UNCHECKED
    assert store.by_digest(capsule_id).authenticity == AUTHENTICITY_SIGNED  # index hit: verified now
    store._lookup = None  # as after a missing or corrupt lookup index
    assert store.by_digest(capsule_id).authenticity == AUTHENTICITY_UNCHECKED  # scan: recorded
    store.close()


@pytest.mark.parametrize(
    "change,expected",
    [
        (lambda line: line, AUTHENTICITY_UNCHECKED),
        (lambda line: {**line, "key_id": "00" * 32}, AUTHENTICITY_INVALID),
        (lambda line: {**line, "signature": "d28440"}, AUTHENTICITY_INVALID),
        (_reshaped(3, lambda _: b""), AUTHENTICITY_INVALID),
        (_reshaped(1, lambda _: None), AUTHENTICITY_INVALID),
        (_reshaped(0, _float_alg), AUTHENTICITY_INVALID),
        (lambda line: {**line, "signature": line["signature"] + "00"}, AUTHENTICITY_INVALID),
    ],
)
@pytest.mark.parametrize("alg", [-49, -50])
def test_aac_release_without_mldsa(tmp_path, monkeypatch, alg, change, expected):
    """agent-action-capsule 0.19.0 and earlier refuse every non-EdDSA envelope
    before reading it, and their results have no ``signature_checked``."""
    from types import SimpleNamespace

    from agent_action_capsule import producer_envelope

    capsule = _capsule()
    env, _ = _sign(capsule, alg=alg)
    line = {**capsule, "signature": env.envelope, "key_id": env.key_id}
    old = SimpleNamespace(ok=False, kid=None, findings=[])
    monkeypatch.setattr(producer_envelope, "verify_producer_envelope", lambda *a: old)
    with pytest.MonkeyPatch.context() as other:
        assert _rebuilt(tmp_path, change(line), [], "reindex", other) == expected
