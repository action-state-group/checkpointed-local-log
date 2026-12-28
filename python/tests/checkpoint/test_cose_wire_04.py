# SPDX-License-Identifier: Apache-2.0
"""The draft's current checkpoint wire form (-04): the peaks concatenated for a
commitment and the MMR profile's consistency-proof as a byte string. The
package emits it and still reads the -01 form (checkpointed-local-log#261)."""
from __future__ import annotations

import cbor2
import pytest

from cll.checkpoint import core as mmr_core
from cll.checkpoint.cose_wire import (
    EARLIER_FORM,
    EARLIER_FORM_SENTENCE,
    checkpoint_outcome,
    checkpoint_to_cose,
    verify_checkpoint_cose_offline,
    verify_earlier_form_checkpoint_cose,
)
from cll.checkpoint.store import MemoryNodeStore
from tests.checkpoint.test_cose_wire import _checkpoint, _grow, _peak_hashes, _root_hex


def test_the_package_exports_the_earlier_form_names() -> None:
    import cll.checkpoint as package

    assert package.EARLIER_FORM == EARLIER_FORM
    assert package.EARLIER_FORM_SENTENCE == EARLIER_FORM_SENTENCE
    assert {"EARLIER_FORM", "EARLIER_FORM_SENTENCE"} <= set(package.__all__)


def _grown(signer, *, legacy: bool, first: int = 3, more: int = 4):
    """A checkpoint whose log grew from a prior one, and its statement."""
    store = MemoryNodeStore()
    _grow(store, first, seed=1)
    size_a, root_a = store.size(), _root_hex(store, store.size())
    old_peaks = _peak_hashes(store, size_a)
    _grow(store, more, seed=1)
    size_b = store.size()
    proof = mmr_core.consistency_proof(store, size_a, size_b)
    cp = _checkpoint(
        log_id="log-a", mmr_size=size_b, root_hex=_root_hex(store, size_b),
        prev_size=size_a, prev_root_hex=root_a, key_id=signer.key_id,
    )
    peaks = _peak_hashes(store, size_b)
    statement = checkpoint_to_cose(
        cp, signer, peaks, prev_peak_hashes=old_peaks, consistency_proof=proof, legacy=legacy
    )
    return statement, cp, peaks, old_peaks, proof


def _resigned(signer, statement: bytes, edit) -> bytes:
    protected, unprotected, payload, _ = cbor2.loads(statement).value
    claims = cbor2.loads(payload)
    edit(claims)
    payload = cbor2.dumps(claims, canonical=True)
    signature = signer._private_key.sign(cbor2.dumps(["Signature1", protected, b"", payload]))
    return cbor2.dumps(cbor2.CBORTag(18, [protected, unprotected, payload, signature]), canonical=True)


def _refused(statement: bytes, why: str) -> None:
    result = verify_checkpoint_cose_offline(statement)
    assert not result.ok
    assert any(why in e for e in result.errors), result.errors


@pytest.mark.parametrize("legacy", [False, True], ids=["04", "01"])
def test_each_form_verifies_and_decodes_the_same(cose_signer, legacy: bool) -> None:
    statement, cp, peaks, old_peaks, proof = _grown(cose_signer, legacy=legacy)
    if legacy:
        default = verify_checkpoint_cose_offline(statement)
        assert (default.ok, default.decoded, default.reason) == (False, None, EARLIER_FORM)
        assert default.errors == [EARLIER_FORM_SENTENCE]
        assert checkpoint_outcome(statement) == EARLIER_FORM
    read = verify_earlier_form_checkpoint_cose if legacy else verify_checkpoint_cose_offline
    result = read(statement)
    assert result.ok, result.errors
    decoded = result.decoded
    assert decoded.new_peak_hashes == tuple(peaks)
    assert decoded.prev_peak_hashes == tuple(old_peaks)
    assert decoded.consistency_proof == proof


def test_the_current_form_is_a_different_encoding_of_the_same_claims(cose_signer) -> None:
    current = cbor2.loads(cbor2.loads(_grown(cose_signer, legacy=False)[0]).value[2])
    legacy = cbor2.loads(cbor2.loads(_grown(cose_signer, legacy=True)[0]).value[2])
    assert isinstance(current["commitment"], bytes) and isinstance(current["consistency_proof"], bytes)
    assert isinstance(legacy["consistency_proof"], dict)
    assert current["commitment"] != legacy["commitment"]
    size_a, size_b, paths, right = cbor2.loads(current["consistency_proof"])
    assert (size_a, size_b) == (current["prev_size"], current["log_size"])
    assert len(paths) == len(legacy["consistency_proof"]["old_peaks"])
    assert right == legacy["consistency_proof"]["new_peaks"][len(legacy["consistency_proof"]["new_peaks"]) - len(right):]


def test_a_first_and_an_idle_checkpoint_carry_no_proof(cose_signer) -> None:
    store = MemoryNodeStore()
    _grow(store, 3, seed=1)
    size = store.size()
    peaks = _peak_hashes(store, size)
    first = _checkpoint(log_id="log-a", mmr_size=size, root_hex=_root_hex(store, size), key_id=cose_signer.key_id)
    statement = checkpoint_to_cose(first, cose_signer, peaks)
    claims = cbor2.loads(cbor2.loads(statement).value[2])
    assert claims["prev_commitment"] == b"" and "consistency_proof" not in claims
    assert verify_checkpoint_cose_offline(statement).ok
    idle = _checkpoint(
        log_id="log-a", mmr_size=size, root_hex=_root_hex(store, size),
        prev_size=size, prev_root_hex=_root_hex(store, size), key_id=cose_signer.key_id,
    )
    statement = checkpoint_to_cose(idle, cose_signer, peaks, prev_peak_hashes=peaks)
    claims = cbor2.loads(cbor2.loads(statement).value[2])
    assert claims["commitment"] == claims["prev_commitment"] == b"".join(peaks)
    assert verify_checkpoint_cose_offline(statement).ok


@pytest.mark.parametrize("name", ["commitment", "prev_commitment"])
def test_a_commitment_that_is_not_whole_nodes_is_refused(cose_signer, name: str) -> None:
    statement = _grown(cose_signer, legacy=False)[0]
    bad = _resigned(cose_signer, statement, lambda c: c.update({name: c[name][:-1]}))
    _refused(bad, "peak")


def test_a_commitment_with_the_wrong_peak_count_is_refused(cose_signer) -> None:
    statement = _grown(cose_signer, legacy=False)[0]
    bad = _resigned(cose_signer, statement, lambda c: c.update({"commitment": c["commitment"] + b"\x11" * 32}))
    _refused(bad, "peak count")


def test_the_forms_are_never_mixed(cose_signer) -> None:
    current = cbor2.loads(_grown(cose_signer, legacy=False)[0])
    legacy = cbor2.loads(cbor2.loads(_grown(cose_signer, legacy=True)[0]).value[2])
    # A -04 commitment under a -01 proof claim, and the reverse.
    bad = _resigned(cose_signer, cbor2.dumps(current), lambda c: c.update({"consistency_proof": legacy["consistency_proof"]}))
    assert not verify_checkpoint_cose_offline(bad).ok
    bad = _resigned(
        cose_signer, _grown(cose_signer, legacy=True)[0],
        lambda c: c.update({"consistency_proof": cbor2.dumps([1, 2, [], []])}),
    )
    assert not verify_checkpoint_cose_offline(bad).ok
    # A -01 commitment with a -04 previous commitment.
    bad = _resigned(
        cose_signer, _grown(cose_signer, legacy=True)[0],
        lambda c: c.update({"prev_commitment": b"\x11" * 32}),
    )
    assert not verify_checkpoint_cose_offline(bad).ok


@pytest.mark.parametrize(
    "edit,why",
    [
        (lambda p: [p[0], p[1] + 1, p[2], p[3]], "consistency_proof"),
        (lambda p: [p[0] + 1, p[1], p[2], p[3]], "consistency_proof"),
        (lambda p: [p[0], p[1], p[2], p[3][:-1]], "right-peaks"),
        (lambda p: [p[0], p[1], p[2], [b"\x11" * 32] + p[3][1:]], "right-peaks"),
        (lambda p: [p[0], p[1], p[2][:-1], p[3]], "consistency"),
        (lambda p: [p[0], p[1], [[b"\x11" * 32] * 2] + p[2][1:], p[3]], "consistency"),
        (lambda p: [p[0], p[1], p[2]], "malformed"),
    ],
    ids=["size-b", "size-a", "right-short", "right-wrong", "path-missing", "path-wrong", "short-array"],
)
def test_a_bad_current_form_proof_is_refused(cose_signer, edit, why: str) -> None:
    statement = _grown(cose_signer, legacy=False)[0]

    def change(claims: dict) -> None:
        claims["consistency_proof"] = cbor2.dumps(edit(cbor2.loads(claims["consistency_proof"])), canonical=True)

    assert not verify_checkpoint_cose_offline(_resigned(cose_signer, statement, change)).ok


def test_a_proof_that_is_not_a_byte_string_or_a_map_is_refused(cose_signer) -> None:
    statement = _grown(cose_signer, legacy=False)[0]
    for value in (None, 7, [1, 2, [], []]):
        bad = _resigned(cose_signer, statement, lambda c, v=value: c.update({"consistency_proof": v}))
        assert not verify_checkpoint_cose_offline(bad).ok


def test_an_unsigned_change_to_the_current_form_does_not_verify(cose_signer) -> None:
    statement = _grown(cose_signer, legacy=False)[0]
    tampered = bytearray(statement)
    tampered[-1] ^= 1
    assert not verify_checkpoint_cose_offline(bytes(tampered)).ok


def test_an_empty_log_has_a_zero_length_commitment(cose_signer) -> None:
    cp = _checkpoint(
        log_id="log-a", mmr_size=0, root_hex="00" * 32, key_id=cose_signer.key_id,
    )
    statement = checkpoint_to_cose(cp, cose_signer, [])
    claims = cbor2.loads(cbor2.loads(statement).value[2])
    assert claims["commitment"] == b"" and claims["prev_commitment"] == b""
    result = verify_checkpoint_cose_offline(statement)
    assert result.ok, result.errors
    assert result.decoded.mmr_size == 0 and result.decoded.new_peak_hashes == ()


def test_a_zero_length_commitment_is_refused_for_a_log_with_entries(cose_signer) -> None:
    statement = _grown(cose_signer, legacy=False)[0]
    bad = _resigned(cose_signer, statement, lambda c: c.update({"commitment": b""}))
    assert not verify_checkpoint_cose_offline(bad).ok


def test_leaf_count_is_checked_when_present(cose_signer) -> None:
    statement, cp, *_ = _grown(cose_signer, legacy=False)
    leaves = mmr_core.leaf_count(cp.mmr_size)
    ok = _resigned(cose_signer, statement, lambda c: c.update({"leaf_count": leaves}))
    assert verify_checkpoint_cose_offline(ok).ok
    for wrong in (leaves + 1, -1, True, "7", 1.0):
        bad = _resigned(cose_signer, statement, lambda c, w=wrong: c.update({"leaf_count": w}))
        _refused(bad, "leaf_count")


def test_an_array_of_peaks_that_is_also_a_concatenation_is_read_by_the_expected_peak_count(cose_signer) -> None:
    # 31 canonical-CBOR peaks take 1056 bytes, which is also 33 whole nodes. A
    # first checkpoint of a 33-peak log carrying those bytes is a -04
    # commitment: the array reading holds 31 peaks, not the 33 its size needs.
    size = sum(2 ** (h + 1) - 1 for h in range(33))
    assert len(mmr_core.peaks(size)) == 33
    collision = cbor2.dumps([bytes([i]) * 32 for i in range(31)], canonical=True)
    assert len(collision) == 33 * 32
    peaks = [collision[i : i + 32] for i in range(0, len(collision), 32)]
    cp = _checkpoint(
        log_id="log-a", mmr_size=size, root_hex=mmr_core.root_from_peaks(peaks).hex(), key_id=cose_signer.key_id
    )
    statement = checkpoint_to_cose(cp, cose_signer, peaks)
    result = verify_checkpoint_cose_offline(statement)
    assert result.ok, result.errors
    assert result.decoded.new_peak_hashes == tuple(peaks)
