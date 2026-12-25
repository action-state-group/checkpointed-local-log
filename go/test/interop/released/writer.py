# SPDX-License-Identifier: Apache-2.0
"""main.go in Python: ``writer.py <backend> <target> <log-id>``."""
import importlib
import os
import sys
from datetime import datetime, timezone

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from cll.checkpoint.runner import CheckpointRunner, Ed25519CheckpointSigner
from cll.log import AppendInput

backend, target, log_id = sys.argv[1:]
module = importlib.import_module(f"cll.log.{backend}")
store = module.open(target) if backend == "jsonl" else module.open(target, log_id)
store.append(AppendInput(os.urandom(32), datetime.now(timezone.utc)))
signer = Ed25519CheckpointSigner(Ed25519PrivateKey.from_private_bytes(b"\x07" * 32))
CheckpointRunner(store, signer, log_id, cadence_entries=1).run_once()
store.close()
