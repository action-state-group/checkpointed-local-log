# SPDX-License-Identifier: Apache-2.0
"""The MMR profile -01 vectors (mmr-profile-01-vectors/) against this package.

Every log is rebuilt with core.add_leaf over profile01.leaf_value, and every
recorded byte is compared: leaf values, node values, peaks, the accumulator,
inclusion paths and their CBOR, the peak each path implies, and the
consistency paths and right-peaks.
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from cll.checkpoint import core, profile01
from cll.checkpoint.core import InvalidArgumentError
from cll.checkpoint.store import MemoryNodeStore

ROOT = Path(__file__).parents[3]
VECTORS = json.loads((ROOT / "mmr-profile-01-vectors" / "vectors.json").read_text())
LOGS = VECTORS["logs"]


def _build(log: dict) -> MemoryNodeStore:
    store = MemoryNodeStore()
    for leaf in log["leaves"]:
        index = store.size()
        assert index == leaf["index"]
        value = profile01.leaf_value(index, bytes.fromhex(leaf["ts_leaf_data"]), bytes.fromhex(leaf["entry_digest"]))
        assert value.hex() == leaf["leaf_value"]
        core.add_leaf(store, value)
    return store


@pytest.mark.parametrize("case", VECTORS["appendix_a"], ids=lambda c: f"i{c['index']}-ts{c['ts_leaf_data'] or 'empty'}")
def test_appendix_a_leaf_values(case):
    got = profile01.leaf_value(case["index"], bytes.fromhex(case["ts_leaf_data"]), bytes.fromhex(case["entry_digest"]))
    assert got.hex() == case["leaf_value"]


@pytest.mark.parametrize("log", LOGS, ids=lambda c: c["name"])
def test_log_nodes_peaks_and_accumulator(log):
    store = _build(log)
    size = store.size()
    assert size == log["mmr_size"]
    assert [store.node(i).hex() for i in range(size)] == log["nodes"]
    peaks = core.peaks(size) if size else []
    assert peaks == log["peaks"]
    acc = [store.node(i) for i in peaks]
    assert [a.hex() for a in acc] == log["accumulator"]
    assert b"".join(acc).hex() == log["commitment"]
    assert (core.leaf_count(size) if size else 0) == log["leaf_count"]
    if "root" in log:
        assert len(acc) == 1 and acc[0].hex() == log["root"]


@pytest.mark.parametrize("log", [c for c in LOGS if c["inclusion"]], ids=lambda c: c["name"])
def test_inclusion_paths_cbor_and_peaks(log):
    store = _build(log)
    by_index = {leaf["index"]: leaf for leaf in log["leaves"]}
    for want in log["inclusion"]:
        leaf = by_index[want["index"]]
        proof = core.inclusion_proof(store, leaf["leaf"], log["mmr_size"])
        assert list(proof.witness) == want["inclusion_path"]
        path = [bytes.fromhex(x) for x in want["inclusion_path"]]
        ts = bytes.fromhex(leaf["ts_leaf_data"])
        content = profile01.encode_inclusion_proof(want["index"], path, ts)
        assert content.hex() == want["inclusion_proof_content"]
        assert profile01.decode_inclusion_proof(content) == (want["index"], path, ts)
        peak = profile01.included_peak(want["index"], bytes.fromhex(leaf["leaf_value"]), path)
        assert peak.hex() == want["peak"]
        assert peak == store.node(want["peak_index"])


@pytest.mark.parametrize("log", [c for c in LOGS if c["consistency"]], ids=lambda c: c["name"])
def test_consistency_paths_and_right_peaks(log):
    store = _build(log)
    for want in log["consistency"]:
        proof = core.consistency_proof(store, want["tree_size_1"], want["tree_size_2"])
        assert [list(w) for w in proof.witness] == want["consistency_paths"]
        right = want["right_peaks"]
        assert list(proof.new_peaks[len(proof.new_peaks) - len(right):]) == right
        # Each origin peak reaches a target peak along its consistency path.
        old = [bytes.fromhex(a) for a in want["accumulator_1"]]
        for peak_index, value, path in zip(core.peaks(want["tree_size_1"]), old, want["consistency_paths"]):
            reached = profile01.included_peak(peak_index, value, [bytes.fromhex(x) for x in path])
            assert reached.hex() in log["accumulator"]


def test_leaf_value_commits_position_and_ts_leaf_data():
    digest = bytes(32)
    assert profile01.leaf_value(0, b"", digest) != profile01.leaf_value(1, b"", digest)
    assert profile01.leaf_value(0, b"", digest) != profile01.leaf_value(0, b"\x00", digest)
    # Not the CLL-03 leaf (no position, no ts-leaf-data digest).
    assert profile01.leaf_value(0, b"", digest) != core.leaf_hash(digest)


@pytest.mark.parametrize("bad", [
    pytest.param(lambda: profile01.leaf_value(-1, b"", bytes(32)), id="negative-index"),
    pytest.param(lambda: profile01.leaf_value(True, b"", bytes(32)), id="bool-index"),
    pytest.param(lambda: profile01.leaf_value(0, b"", bytes(31)), id="short-digest"),
    pytest.param(lambda: profile01.leaf_value(0, "ts", bytes(32)), id="text-ts"),
    pytest.param(lambda: profile01.included_peak(0, bytes(32), [bytes(31)]), id="short-sibling"),
    pytest.param(lambda: profile01.included_peak(0, bytes(32), [bytes(32)] * 63), id="path-too-long"),
    pytest.param(lambda: profile01.encode_inclusion_proof(0, [bytes(33)]), id="encode-long-sibling"),
])
def test_argument_errors(bad):
    with pytest.raises(InvalidArgumentError):
        bad()


@pytest.mark.parametrize("blob", [
    pytest.param("8200", id="truncated-array"),
    pytest.param("820000", id="path-not-an-array"),
    pytest.param("820080" + "00", id="trailing-byte"),
    pytest.param("81" "00", id="one-element"),
    pytest.param("84" "00" "80" "41aa" "41bb", id="four-elements"),
    pytest.param("82" "20" "80", id="negative-index"),
    pytest.param("82" "1800" "80", id="non-shortest-index"),
    pytest.param("82" "00" "81" "5820" + "00" * 31, id="truncated-sibling"),
    pytest.param("82" "00" "81" "581f" + "00" * 31, id="31-byte-sibling"),
    pytest.param("83" "00" "80" "40", id="empty-ts-leaf-data-present"),
    pytest.param("83" "00" "80" "60", id="text-ts-leaf-data"),
    pytest.param("a0", id="map"),
    pytest.param("9f0080ff", id="indefinite-array"),
])
def test_decode_refuses(blob):
    with pytest.raises(InvalidArgumentError):
        profile01.decode_inclusion_proof(bytes.fromhex(blob))


def test_decode_accepts_ts_leaf_data():
    blob = bytes.fromhex("83" "07" "80" "49" "010102030405060708")
    assert profile01.decode_inclusion_proof(blob) == (7, [], bytes.fromhex("010102030405060708"))
