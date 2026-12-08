# SPDX-License-Identifier: Apache-2.0
"""``cll.ledger`` -- the append-only log store, its read/query API, the
three-state admission contract, and chain-gap detection.

``LedgerAPI`` (api.py) is the transport-agnostic interface; ``LedgerStore``
(store.py) is its v0 in-process binding. Everything else in the package must
go through ``LedgerStore`` — it is the only module allowed to touch sqlite3.

``cll.ledger.checkpoint`` (not re-exported here — import it explicitly) is
capsule-ledger's own checkpoint/registration protocol, layered on top of the
shared MMR core (``cll.checkpoint.core``); see that module's docstring for
how and why it differs from ``cll.checkpoint``'s own checkpoint/emit path.

**Ported from ``capsule-ledger/capsule_ledger/ledger/*.py`` in the CLL
extraction (2026-09-01).** ``capsule-ledger`` now depends on this package
and re-exports these symbols as thin compatibility wrappers. ``LedgerStore
.verify`` carries the time-fenced key-revocation check (:mod:`cll.revocation`)
as a DEFAULT finding — see ``store.py``'s module docstring.
"""
from .admission import (
    AUTHENTICITY_INVALID,
    AUTHENTICITY_SIGNED,
    AUTHENTICITY_UNCHECKED,
    AUTHENTICITY_UNSIGNED,
    SIGNED,
    UNSIGNED,
    AdmissionRejected,
    AdmissionRequest,
    ProducerEnvelope,
)
from .api import LedgerAPI, ScanQuery
from .lookup import LookupIndex, extract_correlation_ids
from .records import ChainGap, LedgerRecord
from .segments import (
    DEFAULT_MAX_SEGMENT_BYTES,
    Checkpointer,
    MmrCheckpointer,
    SegmentEntry,
    SegmentManifest,
    SegmentRotationError,
    SegmentUnmounted,
    StoreManifest,
    verify_segment,
)
from .store import DuplicateRecord, LedgerCorrupt, LedgerStore, RecoveryReport

__all__ = [
    "LedgerAPI",
    "ScanQuery",
    "LedgerRecord",
    "ChainGap",
    "LedgerStore",
    "DuplicateRecord",
    "LedgerCorrupt",
    "RecoveryReport",
    "LookupIndex",
    "extract_correlation_ids",
    "AdmissionRequest",
    "AdmissionRejected",
    "ProducerEnvelope",
    "UNSIGNED",
    "SIGNED",
    "AUTHENTICITY_UNSIGNED",
    "AUTHENTICITY_SIGNED",
    "AUTHENTICITY_UNCHECKED",
    "AUTHENTICITY_INVALID",
    "DEFAULT_MAX_SEGMENT_BYTES",
    "Checkpointer",
    "MmrCheckpointer",
    "SegmentEntry",
    "SegmentManifest",
    "SegmentRotationError",
    "SegmentUnmounted",
    "StoreManifest",
    "verify_segment",
]
