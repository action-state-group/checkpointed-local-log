# SPDX-License-Identifier: Apache-2.0
"""The consistency_proof decoder accepts only bounded arrays of 32-byte nodes."""
from __future__ import annotations

import cbor2
import pytest

from cll.checkpoint import core as mmr_core
from cll.checkpoint.cose_wire import (
    _consistency_proof_from_cbor,
    checkpoint_to_cose,
    verify_checkpoint_cose_offline,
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
        cp, cose_signer, _peak_hashes(store, size_b), prev_peak_hashes=old_peaks, consistency_proof=proof
    )
    protected, unprotected, payload, _ = cbor2.loads(good).value
    claims = cbor2.loads(payload)
    claims["consistency_proof"]["old_peaks"] = [node]
    payload = cbor2.dumps(claims, canonical=True)
    signature = cose_signer._private_key.sign(cbor2.dumps(["Signature1", protected, b"", payload]))
    bad = cbor2.dumps(cbor2.CBORTag(18, [protected, unprotected, payload, signature]), canonical=True)

    result = verify_checkpoint_cose_offline(bad)

    assert not result.ok
    assert any("not a 32-byte string" in e for e in result.errors), result.errors
