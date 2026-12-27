# SPDX-License-Identifier: Apache-2.0
"""The consistency_proof decoder accepts only bounded arrays of 32-byte nodes."""
from __future__ import annotations

import cbor2
import pytest

from cll.cbor import check_structure
from cll.checkpoint import core as mmr_core
from cll.checkpoint import cose_wire
from cll.checkpoint.cose_wire import (
    _consistency_proof_from_cbor,
    checkpoint_to_cose,
    verify_earlier_form_checkpoint_cose,
)
from cll.checkpoint.store import MemoryNodeStore
from tests.checkpoint.test_cose_wire import _checkpoint, _grow, _peak_hashes, _root_hex

NODE = b"\x11" * 32
BAD_NODES = [32, 2**62, 2**64 - 1, "a" * 32, b"\x11" * 31, b"\x11" * 33, None]


def _claim(**changes) -> dict:
    claim = {"size_a": 1, "size_b": 3, "old_peaks": [NODE], "witness": [[NODE]], "new_peaks": [NODE]}
    claim.update(changes)
    return claim


def test_well_formed_claim_decodes() -> None:
    proof = _consistency_proof_from_cbor(_claim())
    assert proof.old_peaks == proof.new_peaks == (NODE.hex(),)
    assert proof.witness == ((NODE.hex(),),)


def test_the_largest_bounded_arrays_decode() -> None:
    proof = _consistency_proof_from_cbor(_claim(witness=[[NODE] * 64] * 64))
    assert len(proof.witness) == len(proof.witness[0]) == 64


@pytest.mark.parametrize("node", BAD_NODES, ids=repr)
@pytest.mark.parametrize("field", ["old_peaks", "witness", "new_peaks"])
def test_a_bad_node_is_refused(field: str, node: object) -> None:
    value = [[NODE, node]] if field == "witness" else [NODE, node]
    with pytest.raises(ValueError, match="not a 32-byte string"):
        _consistency_proof_from_cbor(_claim(**{field: value}))


@pytest.mark.parametrize(
    "changes",
    [
        {"old_peaks": NODE},
        {"old_peaks": {NODE: 0}},
        {"new_peaks": 2**62},
        {"witness": NODE},
        {"witness": [NODE]},
        {"old_peaks": [NODE] * 65},
        {"new_peaks": [NODE] * 65},
        {"witness": [[]] * 65},
        {"witness": [[NODE] * 65]},
    ],
    ids=lambda c: next(iter(c)),
)
def test_a_bad_array_is_refused(changes: dict) -> None:
    with pytest.raises(ValueError, match="not an array of at most 64 entries"):
        _consistency_proof_from_cbor(_claim(**changes))


@pytest.mark.parametrize("node", [32, 2**62, 2**64 - 1], ids=repr)
def test_a_signed_statement_with_an_integer_node_is_refused(cose_signer, node: int) -> None:
    store = MemoryNodeStore()
    _grow(store, 3, seed=1)
    size_a, root_a = store.size(), _root_hex(store, store.size())
    old_peaks = _peak_hashes(store, size_a)
    _grow(store, 4, seed=1)
    size_b = store.size()
    proof = mmr_core.consistency_proof(store, size_a, size_b)
    cp = _checkpoint(
        log_id="log-a", mmr_size=size_b, root_hex=_root_hex(store, size_b),
        prev_size=size_a, prev_root_hex=root_a, key_id=cose_signer.key_id,
    )
    good = checkpoint_to_cose(
        cp, cose_signer, _peak_hashes(store, size_b), prev_peak_hashes=old_peaks, consistency_proof=proof,
        legacy=True,
    )
    protected, unprotected, payload, _ = cbor2.loads(good).value
    claims = cbor2.loads(payload)
    claims["consistency_proof"]["old_peaks"] = [node]
    payload = cbor2.dumps(claims, canonical=True)
    signature = cose_signer._private_key.sign(cbor2.dumps(["Signature1", protected, b"", payload]))
    bad = cbor2.dumps(cbor2.CBORTag(18, [protected, unprotected, payload, signature]), canonical=True)

    result = verify_earlier_form_checkpoint_cose(bad)

    assert not result.ok
    assert any("not a 32-byte string" in e for e in result.errors), result.errors


def _signed(signer, *, claims_edit=None, unprotected: bytes = b"\xa0", payload: bytes | None = None) -> bytes:
    """A first checkpoint, re-signed after replacing parts of it."""
    store = MemoryNodeStore()
    _grow(store, 3, seed=1)
    cp = _checkpoint(
        log_id="log-a", mmr_size=store.size(), root_hex=_root_hex(store, store.size()), key_id=signer.key_id
    )
    good = checkpoint_to_cose(cp, signer, _peak_hashes(store, store.size()), legacy=True)
    protected, _, original, _ = cbor2.loads(good).value
    if payload is None:
        claims = cbor2.loads(original)
        if claims_edit:
            claims_edit(claims)
        payload = cbor2.dumps(claims, canonical=True)
    signature = signer._private_key.sign(cbor2.dumps(["Signature1", protected, b"", payload]))
    return b"\xd2\x84" + cbor2.dumps(protected) + unprotected + cbor2.dumps(payload) + cbor2.dumps(signature)


def _refused(statement: bytes, why: str) -> None:
    result = verify_earlier_form_checkpoint_cose(statement)
    assert not result.ok
    assert any(why in e for e in result.errors), result.errors


def test_the_resigned_baseline_verifies(cose_signer) -> None:
    result = verify_earlier_form_checkpoint_cose(_signed(cose_signer))
    assert result.ok, result.errors


#: ``[[x]*3]`` shared (tag 28) and referred to again (tag 29).
SHARED = b"\x82\xd8\x1c\x81\x00\xd8\x1d\x00"


@pytest.mark.parametrize("position", range(4), ids=["protected", "unprotected", "payload", "signature"])
@pytest.mark.parametrize("element", [b"\x1b\x40" + bytes(7), SHARED, b"\x61a"], ids=["int", "shared", "text"])
def test_an_unsigned_statement_with_a_wrong_element_is_refused_cheaply(position: int, element: bytes) -> None:
    elements = [b"\x40", b"\xa0", b"\x40", b"\x40"]
    elements[position] = element
    if position == 1 and element == SHARED:
        return  # an unsigned header's tags are opaque; see the test above
    result = verify_earlier_form_checkpoint_cose(b"\xd2\x84" + b"".join(elements))
    assert not result.ok
    assert any("not allowed" in e or "not a COSE_Sign1" in e for e in result.errors), result.errors


def test_a_shared_value_in_the_protected_header_is_refused() -> None:
    _refused(b"\xd2\x84" + cbor2.dumps(b"\xa1\x01" + SHARED) + b"\xa0\x40\x40", "CBOR tag 28 is not allowed")


def test_a_shared_value_in_the_unprotected_header_is_opaque(cose_signer) -> None:
    # The unprotected header is not signed and is read as an unknown claim's
    # value is: its tags are accepted and never acted on, so nothing expands.
    result = verify_earlier_form_checkpoint_cose(_signed(cose_signer, unprotected=b"\xa1\x18\x63" + SHARED))
    assert result.ok, result.errors


def test_a_shared_value_in_a_claim_the_reader_knows_is_refused(cose_signer) -> None:
    _refused(_signed(cose_signer, payload=b"\xa1\x64kind" + SHARED), "CBOR tag is not allowed")


def test_a_shared_value_in_an_unknown_claim_is_opaque(cose_signer) -> None:
    # An unknown claim's tags are accepted and never acted on, so the shared
    # reference inside it does not expand.
    def add(claims: dict) -> None:
        claims["x"] = None

    spliced = _signed(cose_signer, claims_edit=add)
    protected, _, payload, _ = cbor2.loads(spliced).value
    payload = payload.replace(b"\x61x\xf6", b"\x61x" + SHARED)
    assert b"\x61x" + SHARED in payload
    signature = cose_signer._private_key.sign(cbor2.dumps(["Signature1", protected, b"", payload]))
    statement = b"\xd2\x84" + cbor2.dumps(protected) + b"\xa0" + cbor2.dumps(payload) + cbor2.dumps(signature)
    result = verify_earlier_form_checkpoint_cose(statement)
    assert result.ok, result.errors


@pytest.mark.parametrize("name", ["commitment", "prev_commitment"])
def test_a_tag_inside_a_commitment_is_refused(cose_signer, name: str) -> None:
    _refused(_signed(cose_signer, claims_edit=lambda c: c.update({name: SHARED})), "CBOR tag 28 is not allowed")


@pytest.mark.parametrize("name", ["commitment", "prev_commitment"])
def test_an_oversized_commitment_is_refused(cose_signer, name: str) -> None:
    peaks = cbor2.dumps([NODE] * 65)
    _refused(_signed(cose_signer, claims_edit=lambda c: c.update({name: peaks})), "more than 64 peaks")


@pytest.mark.parametrize("size", ["1", 1.0, float("inf"), True, -1, 2**50], ids=repr)
@pytest.mark.parametrize("name", ["size_a", "size_b"])
def test_a_proof_size_that_is_not_an_mmr_size_is_refused(cose_signer, name: str, size: object) -> None:
    proof = {"size_a": 1, "size_b": 4, "old_peaks": [], "witness": [], "new_peaks": []}
    proof[name] = size
    _refused(
        _signed(cose_signer, claims_edit=lambda c: c.update({"consistency_proof": proof})),
        f"{name} is not an MMR size",
    )


def test_a_wrong_kind_is_not_echoed(cose_signer) -> None:
    result = verify_earlier_form_checkpoint_cose(
        _signed(cose_signer, claims_edit=lambda c: c.update({"kind": "z" * 1000}))
    )
    assert not result.ok
    assert all("zzz" not in e for e in result.errors), result.errors


@pytest.mark.parametrize(
    "data, why",
    [
        (b"\x9a\x10\x00\x00\x00", "truncated"),
        (b"\x5b\x40" + bytes(7), "truncated"),
        (b"\x9f\xff", "indefinite"),
        (b"\xa1\x81\x00\x00", "map key"),
        (b"\x81" * 40 + b"\x00", "levels deep"),
        (b"\x00\x00", "trailing"),
        (b"\xd8\x1c\x00", "tag 28"),
    ],
)
def test_check_structure_refuses(data: bytes, why: str) -> None:
    with pytest.raises(ValueError, match=why):
        check_structure(data)


@pytest.mark.parametrize("value", [[], False, 0, "", None], ids=repr)
def test_a_prev_commitment_that_is_not_a_byte_string_is_refused(cose_signer, value: object) -> None:
    _refused(
        _signed(cose_signer, claims_edit=lambda c: c.update({"prev_commitment": value})),
        "prev_commitment must be",
    )


def test_a_bytearray_statement_still_verifies(cose_signer) -> None:
    assert verify_earlier_form_checkpoint_cose(bytearray(_signed(cose_signer))).ok


def test_a_statement_with_too_many_elements_is_refused_before_decoding(monkeypatch) -> None:
    def never(_data):
        raise AssertionError("decoded")

    monkeypatch.setattr(cose_wire, "cbor_loads", never)
    one = b"\x99\x4e\x20" + bytes(20_000)
    # Each of these 200 arrays is small; only their total is over the limit.
    nested = b"\x98\xc8" + (b"\x98\x64" + bytes(100)) * 200
    for many in (one, nested):
        _refused(b"\xd2\x84\x40\xa1\x01" + many + b"\x40\x40", "more than 10000 elements")


def test_an_oversized_or_released_buffer_is_refused() -> None:
    _refused(bytearray(10 * 1024 * 1024 + 1), "at most")
    released = memoryview(b"x")
    released.release()
    assert not verify_earlier_form_checkpoint_cose(released).ok
