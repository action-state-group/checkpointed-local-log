# SPDX-License-Identifier: Apache-2.0
"""``cll`` -- Checkpointed Local Log: the reference library for
``draft-mih-scitt-checkpointed-local-log`` (see ``../spec/``).

Three subpackages, imported explicitly (this top level imports none of them,
so a bare ``import cll`` never pays for any; it sets only ``__version__``):

- ``cll.checkpoint`` -- the MMR/checkpoint/COSE core: pure position math,
  domain-separated hashing, inclusion/consistency proofs, COSE_Sign1
  checkpoint wire format, Transparency Service registration, and the
  record/range-level disclosure-bundle primitive. Content-agnostic — knows
  nothing about capsules or any other record shape.
- ``cll.ledger`` -- an append-only log store (JSONL segments + SQLite
  index), its read/query API, the three-state admission contract, and
  chain-gap detection. This binding is capsule-shaped today (it verifies
  Agent Action Capsules specifically) — a content-agnostic log store is a
  possible future direction, not a claim this package makes yet.
- ``cll.log`` -- the CLL storage contract shared with Go and TypeScript
  (``docs/backend-contract.md``): entry log, checkpoint and witness state,
  and the memory, JSONL v4, SQLite and MySQL backends. Content-agnostic: it
  stores opaque 32-byte identities.

No subpackage names a product, a company, or a capsule format in its
own vocabulary — the log layer is deliberately not capsule-specific (the
same layering law as ``scitt-cose``: capsule semantics never enter it).
Downstream capsule-shaped consumers (``capsule-emit``) depend on this package
rather than each forking their own copy.
"""
from importlib.metadata import PackageNotFoundError, version

try:
    __version__ = version("checkpointed-local-log")
except PackageNotFoundError:  # imported from a source tree that was never installed
    __version__ = "0+unknown"

__all__ = ["__version__"]
