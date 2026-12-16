# SPDX-License-Identifier: Apache-2.0
"""The MMR_SHA384 log and ML-DSA-87 CNSA 2.0 checkpoints that the Go checkpoint
runner wrote (``cnsa2-log-vectors/``), checked by Python's CNSA 2.0 verifier.
Python builds no such log, so it is the independent verifier: it re-verifies each
statement (signature, kid, 48-byte commitments and the consistency proof) and
rebuilds the tree from the entries, which must equal the Go nodes and the
``mmr-sha384-vectors/`` nodes."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from cll.checkpoint import core, profile01
from cll.checkpoint.cose_wire import verify_checkpoint_cose_offline
from cll.checkpoint.sigprofile import TrustedKey, key_id

ROOT = Path(__file__).parents[3]
GO = json.loads((ROOT / "cnsa2-log-vectors" / "vectors.json").read_text())
MMR = json.loads((ROOT / "mmr-sha384-vectors" / "vectors.json").read_text())
KEY = TrustedKey(GO["log_id"], GO["key"]["alg"], bytes.fromhex(GO["key"]["pub"]))


def _tree(entries):
    """The nodes of an MMR_SHA384 log of ``entries`` (48-byte digests), built
    here from the -01 leaf and interior hashes."""
    nodes = []
    for entry in entries:
        pos = len(nodes)
        nodes.append(profile01.leaf_value(pos, b"", entry, "sha384"))
        while core.height_at(len(nodes)) > 0:
            top = len(nodes)
            height = core.height_at(top)
            nodes.append(core.interior_hash(nodes[top - (1 << height)], nodes[top - 1], top, "sha384"))
    return nodes


def test_python_rebuilds_the_go_log_node_for_node():
    entries = [bytes.fromhex(e) for e in GO["entries"]]
    assert [len(e) for e in entries] == [48] * len(entries)
    nodes = _tree(entries)
    assert [n.hex() for n in nodes] == GO["nodes"]
    # Entry n is the entry digest of mmr-sha384-vectors, so its nodes are those.
    assert GO["nodes"] == MMR["log"]["nodes"][: len(GO["nodes"])]


@pytest.mark.parametrize("cp", GO["checkpoints"], ids=lambda cp: f"size-{cp['mmr_size']}")
def test_python_verifies_each_go_checkpoint_under_cnsa2(cp):
    result = verify_checkpoint_cose_offline(bytes.fromhex(cp["cose_hex"]), trusted_keys=[KEY], profile="cnsa2")
    assert result.ok and not result.errors, result.errors
    assert result.decoded.mmr_size == cp["mmr_size"]
    assert result.decoded.prev_size == cp["prev_size"]
    assert b"".join(result.decoded.new_peak_hashes).hex() == cp["commitment"]
    nodes = [bytes.fromhex(n) for n in GO["nodes"]]
    peaks = [nodes[p] for p in core.peaks(cp["mmr_size"])]
    assert b"".join(peaks).hex() == cp["commitment"]
    # The kid is the SHA-384 thumbprint of the key.
    assert key_id(KEY, "cnsa2") == bytes.fromhex(GO["key"]["kid"])


def test_the_second_go_checkpoint_carries_a_consistency_proof_python_checks():
    first, second = GO["checkpoints"]
    assert first["prev_size"] == 0 and second["prev_size"] == first["mmr_size"]
    result = verify_checkpoint_cose_offline(bytes.fromhex(second["cose_hex"]), trusted_keys=[KEY], profile="cnsa2")
    assert result.ok, result.errors
    assert result.decoded.consistency_proof is not None


@pytest.mark.parametrize("cp", GO["checkpoints"], ids=lambda cp: f"size-{cp['mmr_size']}")
def test_a_default_profile_verifier_refuses_the_go_checkpoint(cp):
    result = verify_checkpoint_cose_offline(bytes.fromhex(cp["cose_hex"]), trusted_keys=[KEY], profile="default")
    assert not result.ok
