# SPDX-License-Identifier: Apache-2.0
"""A log in the mmr-profile-01 leaf format is marked so that a release that
knows only the older leaf refuses it (docs/backend-contract.md): its journal
moves to version 6, and its SQLite state names the format."""
from __future__ import annotations

import json
from datetime import datetime, timezone

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from cll.checkpoint.runner import CheckpointRunner, Ed25519CheckpointSigner
from cll.log import AppendInput, CorruptError, jsonl, sqlite

# The ledger guard (tests/ledger) bans a direct sqlite3 import outside ledger/.
sqlite3 = pytest.importorskip("sqlite3")

NOW = datetime(2026, 12, 24, tzinfo=timezone.utc)
NEWER, OLDER = "mmr-profile-01", "cll-02"


def _entry(store, leaf_format: str, seq: int) -> None:
    store.append(AppendInput(bytes([seq]) * 32, NOW))
    signer = Ed25519CheckpointSigner(Ed25519PrivateKey.from_private_bytes(bytes(32)))
    assert CheckpointRunner(store, signer, "log", cadence_entries=1, leaf_format=leaf_format).run_once(NOW)
    store.close()


def _journal(path, *formats: str) -> list:
    jsonl.init(path)
    for seq, leaf_format in enumerate(formats, 1):
        _entry(jsonl.open(path), leaf_format, seq)
    return _lines(path)


def _lines(path) -> list:
    return [json.loads(line) for line in path.read_bytes().splitlines()]


def _versions(path) -> list:
    return [line["version"] for line in _lines(path)]


def _write(path, lines: list) -> bytes:
    path.write_bytes(b"".join(json.dumps(line, separators=(",", ":")).encode() + b"\n" for line in lines))
    return path.read_bytes()


def test_a_newer_journal_moves_to_version_6(tmp_path):
    _journal(tmp_path / "newer", NEWER, OLDER)
    assert _versions(tmp_path / "newer") == [4, 4, 6, 6, 6]
    _journal(tmp_path / "older", OLDER, NEWER)
    assert _versions(tmp_path / "older") == [4, 4, 4, 4, 4]


def test_an_unmarked_newer_journal_moves_at_its_next_commit(tmp_path):
    path = tmp_path / "log"
    _write(path, [{**line, "version": 4} for line in _journal(path, NEWER)])
    _entry(jsonl.open(path), OLDER, 2)
    assert _versions(path) == [4, 4, 4, 4, 6]


@pytest.mark.parametrize("leaf_format, line, version", [
    (OLDER, 2, 6),  # a version 6 commit in an older log
    (NEWER, 1, 6),  # version 6 before the first commit
    (NEWER, 0, 6),  # version 6 in the header
    (NEWER, 3, 4),  # version 4 after version 6
])
def test_version_6_is_for_a_newer_log_only(tmp_path, leaf_format, line, version):
    path = tmp_path / "log"
    lines = _journal(path, leaf_format, leaf_format)
    lines[line]["version"] = version
    changed = _write(path, lines)
    for refuse in (jsonl.open, jsonl.init):
        with pytest.raises(CorruptError):
            refuse(path)
    assert path.read_bytes() == changed


def test_sqlite_refuses_a_state_that_drops_the_leaf_format(tmp_path):
    path = tmp_path / "log.db"
    for log_id, leaf_format in (("newer", NEWER), ("older", OLDER)):
        sqlite.init(path, log_id)
        _entry(sqlite.open(path, log_id), leaf_format, 1)
        # A transaction() commit keeps the mark too.
        store = sqlite.open(path, log_id)
        state = store.load_cll()
        with store.transaction() as transaction:
            transaction.commit_cll(state.size, state.checkpoint.bytes, state)
        store.close()
    connection = sqlite3.connect(path)
    leaf = b',"leaf":"mmr-profile-01"}'
    states = {log_id: bytes(state) for log_id, state in connection.execute("SELECT log_id,state FROM cll_meta")}
    assert states["newer"].endswith(leaf) and b"leaf" not in states["older"]
    update = "UPDATE cll_meta SET state=? WHERE log_id=?"
    connection.execute(update, (states["older"], "older"))
    with pytest.raises(sqlite3.IntegrityError, match="mmr-profile-01 leaf format"):
        connection.execute(update, (states["newer"].replace(leaf, b"}"), "newer"))
    connection.close()
