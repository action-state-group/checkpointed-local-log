# SPDX-License-Identifier: Apache-2.0
"""Write the interop checkpoints with the Python reference writer.

The same log as the Go, Rust and TypeScript programs (seed bytes 0..31, leaves
of 0x11, 0x12 and 0x13, log id and timestamp): `legacy=True` is the draft -01
claim form those three offer as a writer option, so the four statements carry
the same claims byte for byte. Python orders the protected header's map
differently, so the whole statement differs from the other three's, which are
byte for byte the same.

Usage: write_checkpoint.py <write-legacy|write-heartbeat-legacy|write-grown-legacy> <path>
"""

import pathlib
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
from scitt_cose.statement import build_signed_statement

from cll.checkpoint import core
from cll.checkpoint.store import MemoryNodeStore
from cll.checkpoint.cose_wire import checkpoint_to_cose
from cll.checkpoint.emit import CheckpointRecord

LOG_ID = "interop-log"
TIMESTAMP = "2026-08-27T12:34:56Z"
MODES = {
    "write-legacy": "first",
    "write-heartbeat-legacy": "heartbeat",
    "write-grown-legacy": "grown",
}


class Signer:
    """The signer shape `checkpoint_to_cose` takes: Ed25519 over the seed 0..31."""

    def __init__(self) -> None:
        self._key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
        self.key_id = self._key.public_key().public_bytes_raw().hex()

    def sign_cose_statement(self, payload, *, content_type, issuer, subject, extra_cwt_claims=None):
        pem = self._key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
        return build_signed_statement(
            payload,
            alg="EdDSA",
            private_key_pem=pem,
            issuer=issuer,
            subject=subject,
            content_type=content_type,
            extra_cwt_claims=extra_cwt_claims,
            kid=bytes.fromhex(self.key_id),
        )


def main(mode: str, path: str) -> None:
    shape = MODES[mode]
    signer = Signer()
    store = MemoryNodeStore()
    # The -02 leaf SHA-256(0x00 || entry), named explicitly as the other programs do.
    core.add_leaf(store, core.leaf_hash(bytes([0x11]) * 32))
    first_size = store.size()
    if shape == "grown":
        for fill in (0x12, 0x13):
            core.add_leaf(store, core.leaf_hash(bytes([fill]) * 32))
    size = store.size()
    peaks = [store.node(p) for p in core.peaks(size)]
    prev_size = {"first": 0, "heartbeat": size, "grown": first_size}[shape]
    prev_peaks = [store.node(p) for p in core.peaks(prev_size)] if prev_size else None
    proof = core.consistency_proof(store, first_size, size) if shape == "grown" else None
    record = CheckpointRecord(
        v=1,
        kind="mmr_checkpoint",
        log_id=LOG_ID,
        mmr_size=size,
        root=core.root_from_peaks(peaks).hex(),
        prev_size=prev_size,
        prev_root=core.root_from_peaks(prev_peaks).hex() if prev_peaks else "",
        key_id=signer.key_id,
        timestamp=TIMESTAMP,
        signature="",
    )
    statement = checkpoint_to_cose(
        record, signer, peaks, prev_peak_hashes=prev_peaks, consistency_proof=proof, legacy=True
    )
    pathlib.Path(path).write_bytes(statement)


if len(sys.argv) != 3 or sys.argv[1] not in MODES:
    raise SystemExit(f"usage: write_checkpoint.py <{'|'.join(MODES)}> <checkpoint.cose>")
main(sys.argv[1], sys.argv[2])
