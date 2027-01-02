# SPDX-License-Identifier: Apache-2.0
"""A ``scrapi+`` witness record: the service logged the signed statement, so the
checkpoint is bound through that statement, not through the checkpoint digest."""
from __future__ import annotations

import base64
import copy
import dataclasses
import hashlib

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from scitt_cose import build_receipt

from cll.checkpoint import (
    StampVerdict,
    WitnessRecord,
    verify_bundle_log_integrity_detailed,
    verify_witness_stamp_tristate,
)
from cll.checkpoint.cose_wire import checkpoint_to_cose
from cll.checkpoint.emit import Grade
from cll.checkpoint.store import MemoryNodeStore
from tests.checkpoint.test_mldsa_checkpoint_verification import (
    Ed25519Signer,
    MlDsaSigner,
    _bundle,
    _grow,
    _peaks,
    _record as _checkpoint,
)

URL = "scrapi+https://ts.example"


def _keys():
    key = Ed25519PrivateKey.generate()
    private = key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    public = key.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return private, public


PRIVATE, PUBLIC = _keys()


def _record(statement: bytes, **changes) -> WitnessRecord:
    """What a service that logged ``statement`` answers, as a stored record."""
    entry = hashlib.sha256(statement).hexdigest()
    receipt = build_receipt(
        leaf_entry_hex=entry,
        leaf_index=0,
        tree_entries_hex=[entry],
        alg="EdDSA",
        log_private_key_pem=PRIVATE,
    )
    record = WitnessRecord(URL, entry, base64.b64encode(receipt).decode(), 0, 1)
    return dataclasses.replace(record, **changes)


def _check(bundle, record, *, pin=PUBLIC, cose=True):
    return verify_witness_stamp_tristate(
        bundle.checkpoint, record, ts_pubkey_pem=pin, checkpoint_cose=bundle.checkpoint_cose if cose else None
    )


def _with(bundle, record):
    return dataclasses.replace(bundle, checkpoint=dataclasses.replace(bundle.checkpoint, witnesses=[record]))


def _digest_hash(bundle) -> str:
    return hashlib.sha256(bytes.fromhex(bundle.checkpoint.digest())).hexdigest()


@pytest.fixture(params=["ed25519", "ml-dsa-65"])
def bundle(request):
    return _bundle(Ed25519Signer() if request.param == "ed25519" else MlDsaSigner(-49))


def test_the_statement_hash_verifies_under_the_pinned_key(bundle):
    assert _check(bundle, _record(bundle.checkpoint_cose)) == (StampVerdict.WITNESSED, [])
    assert _check(bundle, _record(bundle.checkpoint_cose), pin=None)[0] is StampVerdict.UNVERIFIED


def test_a_record_without_entry_hash_or_positions(bundle):
    full = _record(bundle.checkpoint_cose).to_dict()
    bare = WitnessRecord.from_dict({"ts_url": full["ts_url"], "receipt_b64": full["receipt_b64"]})
    assert bare.to_dict() == {"ts_url": full["ts_url"], "receipt_b64": full["receipt_b64"]}
    assert _check(bundle, bare) == (StampVerdict.WITNESSED, [])


def test_the_answer_for_another_checkpoint_is_rejected():
    signer = Ed25519Signer()
    bundle = _bundle(signer)
    # the same log, one leaf later
    store = MemoryNodeStore()
    _grow(store, 8)
    later = _checkpoint(signer, size=store.size(), store=store, log_id=bundle.checkpoint.log_id)
    other = dataclasses.replace(
        bundle, checkpoint=later, checkpoint_cose=checkpoint_to_cose(later, signer, _peaks(store, store.size()))
    )
    record = _record(other.checkpoint_cose)
    assert _check(bundle, record)[0] is StampVerdict.INVALID
    assert _check(bundle, dataclasses.replace(record, entry_hash=None))[0] is StampVerdict.INVALID
    # the other checkpoint's statement does not state this one
    swapped = dataclasses.replace(bundle, checkpoint_cose=other.checkpoint_cose)
    assert _check(swapped, record)[0] is StampVerdict.INVALID


def test_the_older_record_form_counts_as_no_witness(bundle):
    record = _record(bundle.checkpoint_cose, entry_hash=_digest_hash(bundle))
    for pin in (PUBLIC, None):
        verdict, reasons = _check(bundle, record, pin=pin)
        assert verdict is StampVerdict.UNVERIFIED
        assert "older record form" in reasons[0]


def test_any_other_hash_is_rejected(bundle):
    record = _record(bundle.checkpoint_cose, entry_hash="00" * 32)
    for pin in (PUBLIC, None):
        assert _check(bundle, record, pin=pin)[0] is StampVerdict.INVALID


@pytest.mark.parametrize("change", [{"leaf_index": 7}, {"tree_size": 9}, {"leaf_index": 7, "tree_size": 9}])
def test_a_position_the_proof_does_not_give_is_rejected(bundle, change):
    record = _record(bundle.checkpoint_cose, **change)
    for pin in (PUBLIC, None):
        verdict, reasons = _check(bundle, record, pin=pin)
        assert verdict is StampVerdict.INVALID
        assert "inclusion proof" in reasons[-1]
        assert reasons[-1].endswith("It doesn't count as a witness.")


@pytest.mark.parametrize("name", ["leaf_index", "tree_size"])
@pytest.mark.parametrize("value", [None, True, False, 0.9, 1.0, "0", -1])
def test_a_stored_position_that_is_no_unsigned_integer_is_rejected(name, value):
    bundle = _bundle(Ed25519Signer())
    stored = {**_record(bundle.checkpoint_cose).to_dict(), name: value}
    record = WitnessRecord.from_dict(stored)
    assert record.to_dict() == stored
    for pin in (PUBLIC, None):
        verdict, reasons = _check(bundle, record, pin=pin)
        assert verdict is StampVerdict.INVALID
        assert name in reasons[-1]


def test_the_bundle_says_when_no_receipt_counts():
    bundle = _bundle(Ed25519Signer())
    wrong = _record(bundle.checkpoint_cose, leaf_index=7)
    line = "No witness receipt counts for this checkpoint."
    anchor = {URL: PUBLIC}

    def check(*records):
        with_records = dataclasses.replace(
            bundle, checkpoint=dataclasses.replace(bundle.checkpoint, witnesses=list(records))
        )
        return verify_bundle_log_integrity_detailed(with_records, trust_anchor=anchor)

    ok, errors, notices = check(wrong)
    assert (ok, errors) == (True, [])
    assert line in notices
    assert any(n.endswith("It doesn't count as a witness.") for n in notices)
    assert line not in check(wrong, _record(bundle.checkpoint_cose))[2]
    # a record that could not be checked for want of a key keeps its own line
    notices = check(wrong, _record(bundle.checkpoint_cose, ts_url="scrapi+https://other.example"))[2]
    assert line in notices and any("pin not supplied" in n for n in notices)
    assert line not in check()[2]


def test_without_the_statement_nothing_is_checked(bundle):
    verdict, reasons = _check(bundle, _record(bundle.checkpoint_cose), cose=False)
    assert verdict is StampVerdict.UNVERIFIED
    assert "statement not available" in reasons[0]


@pytest.mark.parametrize("entry_hash", [None, "older", "00" * 32])
def test_the_bundle_stays_valid(entry_hash):
    bundle = _bundle(Ed25519Signer())
    record = _record(bundle.checkpoint_cose)
    if entry_hash is not None:
        record = dataclasses.replace(record, entry_hash=_digest_hash(bundle) if entry_hash == "older" else entry_hash)
    anchor = {URL: PUBLIC}
    ok, errors, notices = verify_bundle_log_integrity_detailed(_with(bundle, record), trust_anchor=anchor)
    assert (ok, errors) == (True, [])
    assert any(URL in note for note in notices) is (entry_hash is not None)


@pytest.mark.parametrize("entry_hash", ["", 0, False, None])
def test_a_stated_entry_hash_that_is_no_digest_is_rejected(entry_hash):
    bundle = _bundle(Ed25519Signer())
    stored = {**_record(bundle.checkpoint_cose).to_dict(), "entry_hash": entry_hash}
    record = WitnessRecord.from_dict(stored)
    assert record.to_dict()["entry_hash"] == entry_hash
    assert copy.deepcopy(record).to_dict() == record.to_dict()
    assert _check(bundle, record)[0] is StampVerdict.INVALID


@pytest.mark.parametrize("change", [{"v": 2}, {"kind": "other"}])
def test_every_signed_member_binds(change):
    bundle = _bundle(Ed25519Signer())
    checkpoint = dataclasses.replace(bundle.checkpoint, **change)
    changed = dataclasses.replace(bundle, checkpoint=checkpoint)
    assert _check(changed, _record(bundle.checkpoint_cose))[0] is StampVerdict.INVALID


def test_a_ts_url_that_is_not_text_is_rejected():
    bundle = _bundle(Ed25519Signer())
    assert _check(bundle, _record(bundle.checkpoint_cose, ts_url=None))[0] is StampVerdict.INVALID


def test_grade_takes_the_statement(bundle):
    checkpoint = dataclasses.replace(bundle.checkpoint, witnesses=[_record(bundle.checkpoint_cose)])
    assert checkpoint.grade(ts_pubkey_pem=PUBLIC) is Grade.SELF_ATTESTED
    assert checkpoint.grade(ts_pubkey_pem=PUBLIC, checkpoint_cose=bundle.checkpoint_cose) is Grade.WITNESSED
