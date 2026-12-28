# SPDX-License-Identifier: Apache-2.0
"""A queue holds one log: a delivery runner sends no checkpoint of another (#516)."""
from __future__ import annotations

from dataclasses import replace
from datetime import datetime, timedelta, timezone

import cbor2
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from cll.checkpoint.runner import CheckpointRunner, Ed25519CheckpointSigner
from cll.checkpoint.witness import WitnessDeliveryRunner
from cll.log import AppendInput, WitnessReceipt
from cll.log.memory import MemoryStore

T0 = datetime(2026, 9, 1, 12, 0, tzinfo=timezone.utc)


def _row(log_id: str, entries: int):
    store = MemoryStore()
    for i in range(entries):
        store.append(AppendInput(value=bytes([i + 1]) * 32, appended_at=T0))
    signer = Ed25519CheckpointSigner(Ed25519PrivateKey.generate())
    CheckpointRunner(store, signer, log_id, cadence_entries=1, witness_ids=("w",)).run_once(T0)
    (row,) = store.load_cll().witnesses
    return row


class _Queue:
    def __init__(self, rows):
        self.rows = {row.checkpoint_size: row for row in rows}

    def pending_witnesses_for(self, witness_id, now, limit):
        return [row for row in self.rows.values() if row.receipt is None and not row.permanent]

    def get_witness(self, witness_id, size):
        return None

    def commit_witness(self, attempts, row):
        self.rows[row.checkpoint_size] = row


class _Witness:
    sent = 0

    def submit(self, checkpoint):
        self.sent += 1
        return WitnessReceipt(bytes=b"receipt", entry_hash="ab" * 32, leaf_index=0, tree_size=1)

    def verify(self, checkpoint, receipt):
        pass


def _broken(row):
    return replace(row, checkpoint=row.checkpoint[:-1] + bytes([row.checkpoint[-1] ^ 1]))


def _under_sub(row, issuer: str, subject: str):
    """The row's claims signed again as another log of ``issuer``."""
    protected, _, payload, _ = cbor2.loads(row.checkpoint).value
    signer = Ed25519CheckpointSigner(Ed25519PrivateKey.generate())
    statement = signer.sign_cose_statement(
        payload, content_type=cbor2.loads(protected)[3], issuer=issuer, subject=subject
    )
    return replace(row, checkpoint=statement)


def test_a_checkpoint_of_another_log_is_not_sent_and_stays_retryable():
    queue = _Queue([
        _broken(_row("log-b", 1)),  # does not verify, so it does not name the queue's log
        _row("log-a", 2),
        _under_sub(_row("log-a", 3), "log-a", "another"),
        _row("log-a", 4),  # another key, the same log
    ])
    witness = _Witness()
    runner = WitnessDeliveryRunner(queue, {"w": witness}, {"w": witness}, jitter=False)

    assert runner.run_once(T0) == 2
    assert runner.run_once(T0 + timedelta(hours=2)) == 0
    broken, own, other, rotated = sorted(queue.rows.values(), key=lambda row: row.checkpoint_size)
    assert witness.sent == 2
    assert broken.permanent
    assert own.receipt is not None and rotated.receipt is not None
    assert other.receipt is None and not other.permanent and other.attempts == 2
    assert "another log" in other.last_error
