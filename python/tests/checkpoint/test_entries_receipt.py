# SPDX-License-Identifier: Apache-2.0
"""A ``POST /entries`` Receipt names no entry hash scheme: ``ReceiptVerifier``
reads it, and without ``cll-continuity`` it asserts nothing."""

from __future__ import annotations

import hashlib
from dataclasses import replace
from datetime import datetime, timezone

import cbor2
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from cll.checkpoint.continuity import CLL_CONTINUITY_LABEL, ContinuityPolicy, ContinuityService, count_receipts
from cll.checkpoint.scrapi import ScrapiClient, entry_statement
from cll.checkpoint.witness import ReceiptVerifier, _countable_names
from cll.log import RejectedError, WitnessReceipt, WitnessState
from cll.log.wire import witness_from_wire, witness_to_wire
from tests.checkpoint.test_mldsa_checkpoint_verification import (
    Ed25519Signer,
    MemoryNodeStore,
    _cose,
    _grow,
    _peaks,
    _record,
    checkpoint_to_cose,
)
from tests.checkpoint.test_scrapi import service  # noqa: F401 (fixture)


def _signed_receipt(key: Ed25519PrivateKey, entry: bytes, claim=None) -> bytes:
    """A Receipt for the only entry of a one-entry tree; ``claim`` is its
    ``cll-continuity`` value, none when ``None``."""
    headers = {1: -19, 395: 1}
    if claim is not None:
        headers[CLL_CONTINUITY_LABEL] = claim
    protected = cbor2.dumps(headers, canonical=True)
    root = hashlib.sha256(b"\x00" + entry).digest()
    signature = key.sign(cbor2.dumps(["Signature1", protected, b"", root], canonical=True))
    proof = cbor2.dumps([1, 0, []], canonical=True)
    return cbor2.dumps(cbor2.CBORTag(18, [protected, {396: {-1: [proof]}}, None, signature]), canonical=True)


def test_an_entries_receipt_verifies_and_asserts_nothing(service):  # noqa: F811
    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    producer = Ed25519Signer()
    producer_key = bytes.fromhex(producer.key_id)
    statement = _cose(producer)
    service.replies = [(201, None, _signed_receipt(key, hashlib.sha256(statement).digest()))]

    receipt = ScrapiClient(service.url).submit(statement)

    assert receipt.entry_hash_scheme is None
    verifier = ReceiptVerifier(public)
    for scheme in (None, "another"):
        hinted = replace(receipt, entry_hash_scheme=scheme)
        verifier.verify(statement, hinted)
        assert verifier.continuity(statement, hinted) == "not_asserted"
    counted = count_receipts(
        statement, [("ts", receipt.bytes)],
        services=[ContinuityService("ts", public)],
        policy=ContinuityPolicy(allowance=60, max_cadence=3600, default_cadence=3600),
        producer_key=producer_key, now=0,
    )
    assert not counted.counted
    with pytest.raises(RejectedError, match="entry hash does not bind"):
        verifier.verify(statement, replace(receipt, entry_hash_scheme="legacy"))


@pytest.mark.parametrize("status", [201, 409])
def test_the_unsigned_reason_is_handed_back(monkeypatch, status):
    key = Ed25519PrivateKey.generate()
    statement = _cose(Ed25519Signer())
    body = _signed_receipt(key, hashlib.sha256(statement).digest())
    monkeypatch.setattr(ScrapiClient, "_send", lambda *args: (status, "", "why", body))
    client = ScrapiClient("http://127.0.0.1:1/ts")
    if status == 409:
        with pytest.raises(RejectedError) as refused:
            client.submit(statement)
        assert refused.value.unsigned_witness_reason == "why"
        return
    assert client.submit(statement).unsigned_witness_reason == "why"


def test_the_stored_row_leaves_the_unsigned_reason_out():
    receipt = WitnessReceipt(b"receipt", "a" * 64, None, 0, 1, unsigned_witness_reason="why")
    row = WitnessState("anchor", 1, b"checkpoint", 1, datetime(2027, 1, 1, tzinfo=timezone.utc), receipt=receipt)
    wire = witness_to_wire(row)
    assert "why" not in repr(wire)
    assert witness_from_wire(wire).receipt.unsigned_witness_reason is None


@pytest.mark.parametrize(
    "status, named, expected",
    [
        (1, True, "checked"), (0, True, "not_asserted"), (1, False, "not_asserted"), (2, True, "not_asserted"),
    ],
)
def test_continuity_reads_the_assertion(status, named, expected):
    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    # A checkpoint with prev_size above 0, so status 0 does not apply to it.
    statement = _cose(Ed25519Signer())
    parts = cbor2.loads(statement).value
    digest = hashlib.sha256(cbor2.dumps(["Signature1", parts[0], b"", parts[2]], canonical=True)).digest()
    entry = hashlib.sha256(statement).digest()
    raw = _signed_receipt(key, entry, [status, digest if named else bytes(32)])
    receipt = WitnessReceipt(raw, entry.hex(), None, 0, 1)
    assert ReceiptVerifier(public).continuity(statement, receipt) == expected


def test_continuity_reads_a_first_checkpoint():
    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    signer, store = Ed25519Signer(), MemoryNodeStore()
    _grow(store, 3)
    first = _record(signer, size=store.size(), store=store)
    statement = checkpoint_to_cose(first, signer, _peaks(store, store.size()), prev_peak_hashes=[])
    parts = cbor2.loads(statement).value
    digest = hashlib.sha256(cbor2.dumps(["Signature1", parts[0], b"", parts[2]], canonical=True)).digest()
    entry = hashlib.sha256(entry_statement(statement)).digest()
    receipt = WitnessReceipt(_signed_receipt(key, entry, [0, digest]), entry.hex(), None, 0, 1)
    assert ReceiptVerifier(public).continuity(statement, receipt) == "first_checkpoint"


def test_the_runners_mark_follows_the_receipt_not_the_caller():
    key = Ed25519PrivateKey.generate()
    public = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    statement = _cose(Ed25519Signer())
    entry = hashlib.sha256(statement).digest()
    parts = cbor2.loads(statement).value
    digest = hashlib.sha256(cbor2.dumps(["Signature1", parts[0], b"", parts[2]], canonical=True)).digest()
    verifier = ReceiptVerifier(public)
    plain = WitnessReceipt(_signed_receipt(key, entry), entry.hex(), None, 0, 1)
    checked = WitnessReceipt(_signed_receipt(key, entry, [1, digest]), entry.hex(), None, 0, 1)
    assert _countable_names(("a",), verifier, statement, plain) == ("a", "not-countable")
    assert _countable_names(("a", "not-countable"), verifier, statement, checked) == ("a",)
    assert _countable_names(("a", "not-countable"), object(), statement, plain) == ("a",)
