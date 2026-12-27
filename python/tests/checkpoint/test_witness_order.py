# SPDX-License-Identifier: Apache-2.0
"""A witnessed checkpoint record has one ``entry_digest`` in Python and Rust
(checkpointed-local-log#478). rust/checkpointed-local-log/tests/witness_order.rs
holds the same record and digest."""
from __future__ import annotations

from cll.checkpoint.emit import CheckpointRecord


def test_entry_digest_of_a_witnessed_record_is_rusts() -> None:
    witness = {"ts_url": "https://w.example", "entry_hash": "aa", "receipt_b64": "AA==", "leaf_index": 0, "tree_size": 1}
    record = CheckpointRecord.from_dict({
        "v": 1, "kind": "checkpoint", "log_id": "l", "mmr_size": 1, "root": "00", "prev_size": 0, "prev_root": "",
        "timestamp": "2026-01-01T00:00:00Z", "key_id": "k", "signature": "s",
        "witnesses": [witness, dict(witness, ts_url="stub://w", is_stub=True)],
    })
    assert record.entry_digest() == "237ad43c0e47a8c732f0202bea87e471901c620d661addf3aaff9f384fc4409e"
