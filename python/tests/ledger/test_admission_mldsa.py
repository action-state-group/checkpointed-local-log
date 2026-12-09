# SPDX-License-Identifier: Apache-2.0
"""ML-DSA producer envelopes at admission and at every re-grade from storage."""
from __future__ import annotations

import cbor2
import pytest
from agent_action_capsule import compute_capsule_id, cosekey
from agent_action_capsule.media_types import CAPSULE_ID_MEDIA_TYPE
from cryptography.hazmat.primitives.asymmetric import mldsa

from cll.ledger import (
    AUTHENTICITY_INVALID,
    AUTHENTICITY_SIGNED,
    AUTHENTICITY_UNCHECKED,
    SIGNED,
    AdmissionRejected,
    AdmissionRequest,
    LedgerStore,
    ProducerEnvelope,
)

# Not skipped without a backend: a skip would let the merge gate pass unrun.
_PRIVATE = {-49: mldsa.MLDSA65PrivateKey, -50: mldsa.MLDSA87PrivateKey}


def _capsule(n: int = 0) -> dict:
    body = {"format_version": "4", "canonicalization_id": "jcs", "action_id": f"a{n}", "timestamp": f"2026-12-07T00:00:0{n}Z"}
    return {**body, "capsule_id": compute_capsule_id(body)}


def _sign(capsule: dict, alg: int = -49, seed: int = 1, kid_hash: str = "sha256") -> tuple[ProducerEnvelope, cosekey.Key]:
    private = _PRIVATE[alg].from_seed_bytes(bytes([seed]) * 32)
    key = cosekey.Key(cosekey.KTY_AKP, alg, 0, private.public_key().public_bytes_raw())
    kid = cosekey.thumbprint(key, kid_hash)
    payload = bytes.fromhex(capsule["capsule_id"])
    protected = cbor2.dumps({1: alg, 3: CAPSULE_ID_MEDIA_TYPE, 4: kid}, canonical=True)
    signature = private.sign(cbor2.dumps(["Signature1", protected, b"", payload]))
    envelope = cbor2.dumps(cbor2.CBORTag(18, [protected, {}, payload, signature]))
    return ProducerEnvelope(envelope=envelope.hex(), key_id=kid.hex()), key


def _signed(*envelopes: ProducerEnvelope) -> AdmissionRequest:
    return AdmissionRequest(mode=SIGNED, envelopes=envelopes)


def _grades(store: LedgerStore, capsule_id: str) -> set[str]:
    """The authenticity every read path reports for one record."""
    records = [
        store.fetch(capsule_id),
        *store.scan(),
        store.by_digest(capsule_id),
        *store.by_time(),
        *store.by_correlation("c1"),
        *store.by_seq_range(1, 1),
    ]
    assert len(records) == 6
    return {r.authenticity for r in records}


@pytest.mark.parametrize("alg", [-49, -50])
@pytest.mark.parametrize("embedded", [False, True])
def test_ml_dsa_admitted_as_signed(tmp_path, alg, embedded):
    capsule = _capsule()
    env, key = _sign(capsule, alg)
    if embedded:
        capsule = {**capsule, "signature": env.envelope, "key_id": env.key_id}
    store = LedgerStore(tmp_path, candidate_keys=[key])
    record = store.append(capsule, admission=_signed() if embedded else _signed(env))
    assert record.authenticity == AUTHENTICITY_SIGNED
    assert record.envelopes == (env,)
    store.close()


@pytest.mark.parametrize(
    "case,regraded",
    [
        ("no_key", AUTHENTICITY_UNCHECKED),
        ("wrong_key", AUTHENTICITY_UNCHECKED),
        ("key_id_is_public_key", AUTHENTICITY_INVALID),
        ("tampered", AUTHENTICITY_INVALID),
        ("no_backend", AUTHENTICITY_UNCHECKED),
    ],
)
def test_ml_dsa_never_signed(tmp_path, monkeypatch, case, regraded):
    capsule = _capsule()
    env, key = _sign(capsule)
    keys = [key]
    if case == "no_key":
        keys = []
    elif case == "wrong_key":
        keys = [_sign(capsule, seed=2)[1]]
    elif case == "key_id_is_public_key":
        env = ProducerEnvelope(envelope=env.envelope, key_id=key.pub.hex())
    elif case == "tampered":
        last = int(env.envelope[-2:], 16) ^ 1
        env = ProducerEnvelope(envelope=f"{env.envelope[:-2]}{last:02x}", key_id=env.key_id)
    elif case == "no_backend":
        monkeypatch.setattr(cosekey, "mldsa_available", lambda alg=None: False)

        def unavailable(*args, **kwargs):
            raise cosekey.BackendUnavailable("no ML-DSA")

        monkeypatch.setattr(cosekey, "verify", unavailable)
    store = LedgerStore(tmp_path, candidate_keys=keys)
    with pytest.raises(AdmissionRejected):
        store.append(capsule, admission=_signed(env))
    assert list(store.scan()) == []

    # The same bytes already in the log are not re-graded as signed either.
    store.append({**capsule, "signature": env.envelope, "key_id": env.key_id})
    store.reindex()
    assert store.fetch(capsule["capsule_id"]).authenticity == regraded
    assert store.by_digest(capsule["capsule_id"]).authenticity == regraded
    store.close()


def _admit_one(root) -> tuple[str, cosekey.Key]:
    capsule = {**_capsule(), "correlation_id": "c1"}
    capsule["capsule_id"] = compute_capsule_id({k: v for k, v in capsule.items() if k != "capsule_id"})
    env, key = _sign(capsule)
    store = LedgerStore(root, candidate_keys=[key], correlation_fields=("correlation_id",))
    store.append(capsule, admission=_signed(env))
    store.close()
    return capsule["capsule_id"], key


def test_reopen_with_keys_stays_signed(tmp_path):
    capsule_id, key = _admit_one(tmp_path)
    store = LedgerStore(tmp_path, candidate_keys=[key])
    assert _grades(store, capsule_id) == {AUTHENTICITY_SIGNED}
    store.reindex()
    store.rebuild_lookup_index()
    assert _grades(store, capsule_id) == {AUTHENTICITY_SIGNED}
    store.close()


def test_keyless_reindex_is_unchecked_until_reindexed_with_keys(tmp_path):
    capsule_id, key = _admit_one(tmp_path)
    store = LedgerStore(tmp_path)
    store.reindex()
    assert _grades(store, capsule_id) == {AUTHENTICITY_UNCHECKED}
    store.close()
    store = LedgerStore(tmp_path, candidate_keys=[key])
    assert store.fetch(capsule_id).authenticity == AUTHENTICITY_UNCHECKED  # recorded by that rebuild
    assert store.by_digest(capsule_id).authenticity == AUTHENTICITY_SIGNED  # verified now
    store.reindex()
    assert _grades(store, capsule_id) == {AUTHENTICITY_SIGNED}
    store.close()


def test_keyless_open_before_any_rebuild(tmp_path):
    capsule_id, _ = _admit_one(tmp_path)
    store = LedgerStore(tmp_path)
    assert store.fetch(capsule_id).authenticity == AUTHENTICITY_SIGNED  # recorded at append
    assert store.by_digest(capsule_id).authenticity == AUTHENTICITY_UNCHECKED  # verified now
    store.close()


def test_signature_over_other_content_does_not_sign_a_record(tmp_path):
    other = _capsule(1)
    env, key = _sign(other)
    # Carries one id, with content and an envelope that are another's.
    claimed = _capsule(0)["capsule_id"]
    line = {**other, "capsule_id": claimed, "signature": env.envelope, "key_id": env.key_id}
    store = LedgerStore(tmp_path, candidate_keys=[key])
    store.append(line)
    assert store.by_digest(claimed).authenticity == AUTHENTICITY_INVALID
    store.reindex()
    assert store.fetch(claimed).authenticity == AUTHENTICITY_INVALID
    store.close()


@pytest.mark.parametrize("with_key", [True, False])
def test_recover_grades_the_unindexed_tail(tmp_path, with_key):
    managed = tmp_path
    capsule = _capsule(1)
    env, key = _sign(capsule)
    store = LedgerStore(managed, candidate_keys=[key], rotate_at_checkpoint=True)
    store.append(capsule, admission=_signed(env))
    store._conn.execute("DELETE FROM records")
    store._conn.commit()
    store.close()
    store = LedgerStore(managed, candidate_keys=[key] if with_key else [], rotate_at_checkpoint=True)
    store.recover()
    expected = AUTHENTICITY_SIGNED if with_key else AUTHENTICITY_UNCHECKED
    assert store.fetch(capsule["capsule_id"]).authenticity == expected
    store.close()


@pytest.mark.parametrize("kid_hash,other_hash", [("sha256", "sha384"), ("sha384", "sha256")])
def test_ml_dsa_87_key_id_under_the_other_hash_is_invalid(tmp_path, kid_hash, other_hash):
    capsule = _capsule()
    env, key = _sign(capsule, alg=-50, kid_hash=kid_hash)
    other = cosekey.thumbprint(key, other_hash).hex()
    assert other != env.key_id
    swapped = ProducerEnvelope(envelope=env.envelope, key_id=other)
    # Control: under its own kid the same envelope is admitted.
    control = LedgerStore(tmp_path / "control", candidate_keys=[key])
    control.append(capsule, admission=_signed(env))
    assert control.fetch(capsule["capsule_id"]).authenticity == AUTHENTICITY_SIGNED
    control.close()

    store = LedgerStore(tmp_path / "swapped", candidate_keys=[key])
    with pytest.raises(AdmissionRejected):
        store.append(capsule, admission=_signed(swapped))
    assert list(store.scan()) == []

    store.append({**capsule, "signature": swapped.envelope, "key_id": swapped.key_id})
    store.reindex()
    assert store.fetch(capsule["capsule_id"]).authenticity == AUTHENTICITY_INVALID
    assert store.by_digest(capsule["capsule_id"]).authenticity == AUTHENTICITY_INVALID
    store.close()
