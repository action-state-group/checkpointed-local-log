# SPDX-License-Identifier: Apache-2.0
"""Append-only capsule store: JSONL segments (source of truth) + a SQLite index.

The SQLite index is a derived, rebuildable structure (see :meth:`LedgerStore.reindex`)
that exists only to make :meth:`LedgerStore.scan` fast — the JSONL segments are the
durable record. This module is the *only* place in the package that is allowed to
touch the ledger's ``sqlite3`` index: the connection is a private attribute and is
never returned to a caller, so every other subpackage must go through
:class:`LedgerStore`. (``cll.log.sqlite`` separately owns the CLL backend's own
tables and never reads these.)

Field mapping note: the ``agent-action-capsule`` envelope has no literal
``counterparty`` field. ``scan(agent=...)`` matches the capsule's ``developer``
field and ``scan(counterparty=...)`` matches ``operator`` — the closest available
mapping. Flagged as an open question in STATUS.md rather than guessed silently.

**Ported from ``capsule-ledger`` in the CLL extraction (2026-09-01).**
:meth:`verify` runs base capsule verification PLUS a time-fenced
key-revocation check (:mod:`cll.revocation`) by DEFAULT — zero caller
configuration required. The extraction originally left that check out
on the theory that it was guard/policy-layer product code; the 2026-09-01
dependency-trace ruling reclassified it as a verify-primitive that belongs
in this package (a counterparty verifying a log needs a complete verify out
of the box, not an opt-in extra). ``extra_findings`` (below) remains the
seam for a caller's OWN additional store-level checks layered on top — it
is an extension point, not the delivery mechanism for revocation.
"""
from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import os
import re
import sqlite3
import threading
from collections.abc import Callable, Iterator, Sequence
from datetime import datetime, timedelta, timezone
from pathlib import Path
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from agent_action_capsule import Finding, VerificationResult, compute_capsule_id
from agent_action_capsule import verify as _verify_capsule

from ..checkpoint.core import LEAF_FORMATS
from ..checkpoint.index import verify_range
from ..revocation import build_key_timeline, check_time_fenced_revocation
from .admission import (
    AUTHENTICITY_INVALID,
    AUTHENTICITY_SIGNED,
    AUTHENTICITY_UNSIGNED,
    UNSIGNED,
    AdmissionRequest,
    ProducerEnvelope,
    resolve_admission,
    _grade,
)
from .api import LedgerAPI, ScanQuery
from .lookup import LookupIndex, extract_correlation_ids
from .records import ChainGap, LedgerRecord
from .segments import (
    DEFAULT_MAX_SEGMENT_BYTES,
    Checkpointer,
    SegmentEntry,
    SegmentManifest,
    SegmentRotationError,
    SegmentUnmounted,
    StoreManifest,
    manifest_filename,
    verify_segment,
)

__all__ = ["DuplicateRecord", "LedgerCorrupt", "LedgerStore", "RecoveryReport"]


class DuplicateRecord(sqlite3.IntegrityError):
    """:meth:`LedgerStore.append` found ``capsule_id`` already in the index and
    wrote nothing. ``record`` is the stored entry (``None`` when its segment is
    unmounted). Subclasses ``sqlite3.IntegrityError``, which a duplicate append
    raised before this check existed (after its line had already been written)."""

    def __init__(self, capsule_id: str, record: LedgerRecord | None) -> None:
        super().__init__(f"capsule_id {capsule_id} is already in the ledger")
        self.capsule_id = capsule_id
        self.record = record


class _StaleLookupHit(Exception):
    """An ``index.sqlite`` hit does not lead to the record it names."""


class LedgerCorrupt(RuntimeError):
    """:meth:`LedgerStore.recover` found segment bytes and the index in a state
    it cannot reconcile without guessing (a complete line that is not a record,
    or an indexed offset the segment does not reach)."""


@dataclass(frozen=True)
class RecoveryReport:
    """What :meth:`LedgerStore.recover` changed. ``truncated_bytes`` is the
    length of the torn last line it cut off; ``indexed_seqs`` are the seqs it
    gave to complete lines the index lacked; ``skipped_offsets`` are byte
    offsets of lines whose ``capsule_id`` was already indexed (left by a
    duplicate append before :meth:`LedgerStore.append` checked first);
    ``lookup_seqs`` are the seqs it added to the lookup index."""

    truncated_bytes: int = 0
    indexed_seqs: tuple[int, ...] = ()
    skipped_offsets: tuple[int, ...] = ()
    lookup_seqs: tuple[int, ...] = ()

    @property
    def changed(self) -> bool:
        return bool(self.truncated_bytes or self.indexed_seqs or self.lookup_seqs)


def _line_id_problem(line: dict) -> str | None:
    """Why ``line``'s own ``capsule_id`` member cannot name an entry, or None.
    An absent member is fine (the id is recomputed); a present one must be a
    non-empty string. One rule for what :meth:`LedgerStore.append` writes and
    what :meth:`LedgerStore.recover` reads back."""
    if "capsule_id" not in line:
        return None
    value = line["capsule_id"]
    if not isinstance(value, str) or not value:
        return f"capsule_id {value!r} is not a non-empty string"
    return None


def _atomic_write_text(path: Path, text: str) -> None:
    """Replace ``path`` with ``text`` so a crash or a concurrent reader sees the
    old content or the new, never a truncated file: write a sibling temp file,
    fsync it, rename it over ``path``, fsync the directory."""
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    dir_fd = os.open(path.parent, os.O_RDONLY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)

if TYPE_CHECKING:
    from agent_action_capsule import cosekey

_LOG = logging.getLogger(__name__)

_SCHEMA = """
CREATE TABLE IF NOT EXISTS records (
    seq INTEGER PRIMARY KEY,
    capsule_id TEXT NOT NULL UNIQUE,
    segment TEXT NOT NULL,
    byte_offset INTEGER NOT NULL,
    timestamp TEXT,
    operator TEXT,
    developer TEXT,
    action_type TEXT,
    verdict_class TEXT,
    parent_capsule_id TEXT,
    chain_relation TEXT,
    consequential INTEGER NOT NULL,
    authenticity TEXT NOT NULL DEFAULT 'unsigned'
);
CREATE INDEX IF NOT EXISTS idx_records_timestamp ON records(timestamp);
CREATE INDEX IF NOT EXISTS idx_records_operator ON records(operator);
CREATE INDEX IF NOT EXISTS idx_records_developer ON records(developer);
CREATE INDEX IF NOT EXISTS idx_records_action_type ON records(action_type);
CREATE INDEX IF NOT EXISTS idx_records_verdict_class ON records(verdict_class);
CREATE INDEX IF NOT EXISTS idx_records_parent ON records(parent_capsule_id);
"""

_DEFAULT_SEGMENT_MAX_RECORDS = 20_000


def _parse_ts(value: str | None) -> datetime | None:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


class LedgerStore(LedgerAPI):
    """An append-only ledger of capsules, backed by JSONL segments + a SQLite index.

    This is the v0 *in-process* binding of :class:`~cll.ledger.api.LedgerAPI`
    — see that module for why every method here takes/returns only serializable
    shapes rather than exposing sqlite3 internals.
    """

    def __init__(
        self,
        root: str | os.PathLike,
        *,
        segment_max_records: int = _DEFAULT_SEGMENT_MAX_RECORDS,
        extra_findings: tuple[Callable[["LedgerStore", "LedgerRecord"], "Finding | None"], ...] = (),
        log_id: str = "",
        max_segment_bytes: int = DEFAULT_MAX_SEGMENT_BYTES,
        rotate_at_checkpoint: bool = False,
        correlation_fields: tuple[str, ...] = (),
        candidate_keys: Sequence[cosekey.Key] = (),
    ):
        """``extra_findings`` -- optional store-level verification checks layered
        onto :meth:`verify` IN ADDITION to the default time-fenced key-revocation
        check (:mod:`cll.revocation`, always on -- see the module docstring),
        each called as ``check(store, record)`` and returning a
        :class:`~agent_action_capsule.Finding` (appended, marking the result not
        ok) or ``None``. This is the seam a caller uses to layer its OWN
        additional store-level context checks; it is not how revocation itself
        is delivered.

        ``rotate_at_checkpoint`` (default ``False`` -- existing stores/callers
        are unaffected until they opt in) switches the active segment's
        rotation trigger from ``segment_max_records`` to byte size
        (``max_segment_bytes``, default 256 MiB) closed on a checkpoint
        boundary: crossing the threshold forces a checkpoint via a
        :class:`~cll.ledger.segments.Checkpointer` (see
        :meth:`set_checkpointer`, required before the first append once this
        is on), writes that segment's :class:`~cll.ledger.segments.SegmentManifest`,
        and opens a fresh segment -- see ``cll.ledger.segments`` for why a
        segment closes on a checkpoint, never a calendar. Requires a fresh
        store: raises :class:`~cll.ledger.segments.SegmentRotationError` if
        unmanaged ``seg-*.jsonl`` segments already exist with no store
        manifest, rather than silently reusing their names.

        ``correlation_fields`` declares which top-level (or dotted-path)
        fields of an appended record's content count as correlation ids in
        the derived lookup index (``index.sqlite`` -- see
        :mod:`cll.ledger.lookup`; e.g. capsule-emit passes ``exchange_id``,
        ``capsule_id``). Passing a non-empty tuple persists it to
        ``<root>/lookup_config.json`` so a later open that omits this
        argument (e.g. the ``cll index rebuild`` CLI, which has no way to
        know an app's field names) still rebuilds the SAME index content
        rather than a config-drifted one.
        """
        self._root = Path(root)
        self._segments_dir = self._root / "segments"
        self._segments_dir.mkdir(parents=True, exist_ok=True)
        self._segment_max_records = segment_max_records
        self._extra_findings = extra_findings
        self._log_id = log_id
        self._max_segment_bytes = max_segment_bytes
        self._rotate_at_checkpoint = rotate_at_checkpoint
        self._checkpointer: Checkpointer | None = None

        # Every method that touches self._conn / self._write_fh / self._open_fhs
        # takes this lock — a per-scope caller (holds/scope.py's ScopeLocks) may
        # legitimately call into this store from multiple threads concurrently
        # for *different* scopes, and sqlite3 connections + shared file handles
        # are not otherwise safe under that. check_same_thread=False because the
        # lock, not thread affinity, is what makes this safe.
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(self._root / "index.sqlite3", check_same_thread=False)
        self._conn.execute("PRAGMA journal_mode=WAL")
        self._conn.executescript(_SCHEMA)
        # Migrate an index built before the three-state admission contract: the
        # CREATE TABLE IF NOT EXISTS above is a no-op on an existing table, so add
        # the authenticity column here if it is absent. The JSONL segments remain
        # the source of truth (see reindex), so the default 'unsigned' backfill is
        # a safe lower bound that a reindex re-derives exactly.
        cols = {row[1] for row in self._conn.execute("PRAGMA table_info(records)")}
        if "authenticity" not in cols:
            self._conn.execute(
                "ALTER TABLE records ADD COLUMN authenticity TEXT NOT NULL DEFAULT 'unsigned'"
            )
        self._conn.commit()

        self._write_fh = None
        self._write_segment_name = None
        self._open_fhs: dict[str, Any] = {}
        self._needs_recover = False

        self._manifest_path = self._root / "manifest.json"
        if self._rotate_at_checkpoint:
            if self._manifest_path.exists():
                self._manifest = StoreManifest.from_dict(json.loads(self._manifest_path.read_text()))
            elif self._existing_segments():
                raise SegmentRotationError(
                    f"{self._segments_dir} already holds unmanaged segments with no "
                    f"{self._manifest_path.name} -- rotate_at_checkpoint requires a fresh store"
                )
            else:
                self._manifest = StoreManifest(log_id=self._log_id)
        else:
            self._manifest = None
        # An unmanaged instance over a directory that a managed store owns
        # (manifest.json present) reads it but never writes: its record-count
        # rotation would touch a segment the manifest does not list.
        self._read_only_unmanaged = not self._rotate_at_checkpoint and self._manifest_path.exists()

        # ML-DSA public keys that resolve an envelope's kid, at admission and at
        # every re-grade. Not persisted: each opener supplies its own.
        self._candidate_keys = tuple(candidate_keys)

        self._correlation_fields = self._resolve_correlation_fields(correlation_fields)
        try:
            self._lookup: LookupIndex | None = LookupIndex(
                self._root, correlation_fields=self._correlation_fields
            )
        except sqlite3.DatabaseError:
            _LOG.warning(
                "%s is corrupt -- lookups will fall back to a full scan until `cll index rebuild`",
                self._root / "index.sqlite",
            )
            self._lookup = None

        if not self._read_only_unmanaged:
            self._sync_write_segment()

    def set_checkpointer(self, checkpointer: Checkpointer) -> None:
        """Attach the :class:`~cll.ledger.segments.Checkpointer` rotation
        forces a checkpoint through. Required before the first append once
        ``rotate_at_checkpoint=True`` -- deferred to a setter, not the
        constructor, since a checkpointer typically wraps an
        ``MmrLedger(this_store)`` and so cannot exist before this store does.
        """
        if not self._rotate_at_checkpoint:
            raise ValueError("rotate_at_checkpoint is False -- no checkpointer is needed")
        self._checkpointer = checkpointer
        # A store that already closed a segment has a log in one leaf format;
        # a checkpointer that can resume takes it from that checkpoint.
        resume = getattr(checkpointer, "resume", None)
        closed = [e for e in self._manifest.segments if e.checkpoint_root and e.mmr_size]
        if resume is not None and closed:
            last = max(closed, key=lambda e: e.mmr_size)
            resume(last.mmr_size, last.checkpoint_root)

    def _resolve_correlation_fields(self, correlation_fields: tuple[str, ...]) -> tuple[str, ...]:
        """A non-empty ``correlation_fields`` argument is the caller
        declaring its field names and is persisted to ``lookup_config.json``;
        an empty (default) argument means "use whatever was last declared",
        read back from that file if present. This is what lets ``cll index
        rebuild`` (which has no app-specific field names to pass) reproduce
        the exact same index content a live caller would have built
        incrementally.
        """
        config_path = self._root / "lookup_config.json"
        if correlation_fields:
            config_path.write_text(json.dumps({"correlation_fields": list(correlation_fields)}))
            return tuple(correlation_fields)
        if config_path.exists():
            try:
                return tuple(json.loads(config_path.read_text())["correlation_fields"])
            except (json.JSONDecodeError, KeyError, TypeError):
                _LOG.warning("%s is unreadable -- treating correlation_fields as empty", config_path)
        return ()

    @property
    def root(self) -> Path:
        """This store's own directory -- the one legitimate anchor for
        colocated local-only artifacts that must never be confused with an
        imported fixture's throwaway tempdir (e.g. ``payload_store.py``'s
        resolve-at-read store, rooted at ``root / "payloads"``)."""
        return self._root

    # -- lifecycle ---------------------------------------------------------

    def close(self) -> None:
        for fh in self._open_fhs.values():
            fh.close()
        self._open_fhs.clear()
        self._write_fh = None
        self._conn.close()
        if self._lookup is not None:
            self._lookup.close()

    def __enter__(self) -> LedgerStore:
        return self

    def __exit__(self, *exc_info: object) -> None:
        self.close()

    # -- segment bookkeeping ------------------------------------------------

    def _existing_segments(self) -> list[str]:
        return sorted(p.name for p in self._segments_dir.glob("seg-*.jsonl"))

    def _segment_record_count(self, name: str) -> int:
        row = self._conn.execute(
            "SELECT COUNT(*) FROM records WHERE segment = ?", (name,)
        ).fetchone()
        return row[0] if row else 0

    def _sync_write_segment(self) -> None:
        """Point the active write handle at the newest segment, rotating if full."""
        if self._rotate_at_checkpoint:
            self._sync_write_segment_managed()
            return

        segments = self._existing_segments()
        if not segments or self._segment_record_count(segments[-1]) >= self._segment_max_records:
            next_index = len(segments) + 1
            name = f"seg-{next_index:06d}.jsonl"
            (self._segments_dir / name).touch()
        else:
            name = segments[-1]

        if self._write_segment_name != name:
            self._write_segment_name = name
            self._write_fh = self._get_fh(name, mode="a")

    def _sync_write_segment_managed(self) -> None:
        """The ``rotate_at_checkpoint=True`` counterpart of
        :meth:`_sync_write_segment`: the active segment is whatever the store
        manifest says it is (new segments are only ever created by
        :meth:`_rotate_segment`, on a checkpoint boundary -- never by a
        record-count threshold)."""
        if self._manifest.active_segment is None:
            name = self._new_segment_name()
            (self._segments_dir / name).touch()
            self._manifest.segments.append(SegmentEntry(name=name, mounted=True))
            self._manifest.active_segment = name
            self._save_store_manifest()

        name = self._manifest.active_segment
        if self._write_segment_name != name:
            self._write_segment_name = name
            self._write_fh = self._get_fh(name, mode="a")

    def _new_segment_name(self) -> str:
        return f"seg-{len(self._manifest.segments) + 1:06d}.jsonl"

    def _save_store_manifest(self) -> None:
        _atomic_write_text(self._manifest_path, json.dumps(self._manifest.to_dict(), indent=2))

    def _resolve_segment_path(self, segment: str) -> Path:
        """Where ``segment``'s bytes actually live -- ``segments/`` if
        mounted (or in a store not using managed rotation at all), the local
        archive if unmounted. Used internally (rotation, reindex, mount/
        unmount); the public read surface (:meth:`_row_to_record`) checks
        :meth:`_require_mounted` FIRST and never reaches an archived file
        through here."""
        if self._rotate_at_checkpoint:
            entry = self._manifest.entry(segment)
            if entry is not None and not entry.mounted:
                return self._segments_dir / ".archived" / segment
        return self._segments_dir / segment

    def _require_mounted(self, segment: str) -> None:
        if not self._rotate_at_checkpoint:
            return
        entry = self._manifest.entry(segment)
        if entry is not None and not entry.mounted:
            raise SegmentUnmounted(entry.checkpoint_root, entry.mmr_size, segment=segment)

    def _get_fh(self, segment: str, *, mode: str = "rb"):
        # Binary mode: byte offsets from tell() must be true byte offsets so a
        # handle opened separately from the writer can seek to them reliably —
        # text-mode tell() cookies aren't guaranteed to be simple byte offsets.
        key = f"{segment}:{mode}"
        fh = self._open_fhs.get(key)
        if fh is None:
            fh = open(self._resolve_segment_path(segment), mode)
            self._open_fhs[key] = fh
        return fh

    def _segment_leaf_format(self, name: str, first_seq: int, last_seq: int, root: str, range_proof) -> str | None:
        """The leaf format a closing segment's manifest records: the one the
        checkpointer names, else the one its range proof verifies under, so a
        :class:`~cll.ledger.segments.Checkpointer` that names none is not
        mislabelled. ``None`` when neither format verifies it."""
        named = getattr(self._checkpointer, "leaf_format", None)
        if named is not None:
            return named
        rows = self._conn.execute(
            "SELECT capsule_id FROM records WHERE segment = ? ORDER BY seq", (name,)
        ).fetchall()
        try:
            digests = [bytes.fromhex(row[0]) for row in rows]
            expected = bytes.fromhex(root)
        except ValueError:
            return None
        for leaf_format in LEAF_FORMATS:
            if verify_range(expected, first_seq, last_seq, digests, range_proof, leaf_format=leaf_format):
                return leaf_format
        return None

    def _rotate_segment(self) -> SegmentManifest:
        """Close the active segment on a forced checkpoint, write its
        :class:`~cll.ledger.segments.SegmentManifest`, and open a new active
        segment. Called with :attr:`_lock` already held, immediately after
        the append that crossed :attr:`_max_segment_bytes` -- so the
        checkpoint this forces covers exactly this segment's last record,
        never more, never less.
        """
        if self._checkpointer is None:
            raise SegmentRotationError(
                "rotate_at_checkpoint is True but no checkpointer is attached -- "
                "call set_checkpointer() before appending"
            )

        name = self._write_segment_name
        fh = self._write_fh
        fh.flush()
        os.fsync(fh.fileno())

        first_seq, last_seq, first_ts, last_ts, record_count = self._conn.execute(
            "SELECT MIN(seq), MAX(seq), MIN(timestamp), MAX(timestamp), COUNT(*) "
            "FROM records WHERE segment = ?",
            (name,),
        ).fetchone()
        if record_count == 0:
            raise SegmentRotationError(f"segment {name!r} has no records -- nothing to close")

        cp = self._checkpointer.checkpoint()
        range_proof = self._checkpointer.range_proof(first_seq, last_seq)
        if range_proof.size != cp.mmr_size:
            raise SegmentRotationError(
                f"checkpointer produced mmr_size={cp.mmr_size} but a range proof for "
                f"segment {name!r}'s own records [{first_seq}, {last_seq}] needs "
                f"size={range_proof.size} -- checkpoint does not close exactly at this "
                "segment's boundary"
            )

        segment_bytes = (self._segments_dir / name).read_bytes()
        seg_manifest = SegmentManifest(
            log_id=self._log_id,
            first_seq=first_seq,
            last_seq=last_seq,
            first_ts=first_ts,
            last_ts=last_ts,
            checkpoint_root=cp.root,
            mmr_size=cp.mmr_size,
            bytes=len(segment_bytes),
            record_count=record_count,
            sha256_of_segment=hashlib.sha256(segment_bytes).hexdigest(),
            range_proof=range_proof,
            leaf_format=self._segment_leaf_format(name, first_seq, last_seq, cp.root, range_proof),
        )
        manifest_name = manifest_filename(self._log_id, cp.mmr_size)
        _atomic_write_text(self._segments_dir / manifest_name, json.dumps(seg_manifest.to_dict(), indent=2))

        entry = self._manifest.entry(name)
        entry.manifest = f"segments/{manifest_name}"
        entry.checkpoint_root = cp.root
        entry.mmr_size = cp.mmr_size

        # Close the write handle for the now-closed segment so a later
        # unmount() can move the file freely.
        old_fh = self._open_fhs.pop(f"{name}:a", None)
        if old_fh is not None:
            old_fh.close()
        self._write_fh = None
        self._write_segment_name = None

        new_name = self._new_segment_name()
        (self._segments_dir / new_name).touch()
        self._manifest.segments.append(SegmentEntry(name=new_name, mounted=True))
        self._manifest.active_segment = new_name
        self._save_store_manifest()

        self._sync_write_segment()
        return seg_manifest

    # -- write path -----------------------------------------------------

    def append(
        self,
        capsule: dict,
        *,
        consequential: bool = True,
        admission: AdmissionRequest | None = None,
    ) -> LedgerRecord:
        """Append a sealed capsule dict under the three-state admission contract.
        Fsyncs the segment when ``consequential``.

        ``consequential`` defaults to ``True`` — unclassified writes default to
        consequential (per the gating decisions); classification itself is a
        guard-layer concern, not this store's.

        ``admission`` carries the EXPLICIT declared admission mode (see
        :mod:`capsule_ledger.ledger.admission`). Dispatch is on the declared mode
        ALONE — never inferred from whether a producer envelope is present, so
        stripping an envelope off a declared-signed submission REJECTS rather than
        silently downgrading to unsigned:

          * ``mode="unsigned"`` (also the default when ``admission`` is omitted,
            preserving the historical bare-capsule append) — admit and record an
            explicit unsigned-authenticity state; no envelope consulted.
          * ``mode="signed"`` — require ≥1 Producer Envelope verifying against the
            recomputed ``capsule_id`` (via the published aac verifier — no
            hand-rolled COSE); missing or invalid raises
            :class:`~capsule_ledger.ledger.admission.AdmissionRejected` BEFORE any
            segment write, so a rejected submission never reaches the ledger. The
            verifying envelope is persisted bundled with the capsule (in the
            preimage-excluded ``signature``/``key_id`` fields) so
            re-verify-from-storage needs nothing but the stored record (for
            ML-DSA, also the public key in ``candidate_keys`` and a runtime that
            can verify ML-DSA).
        """
        self._refuse_read_only_unmanaged("append")
        if admission is None:
            admission = AdmissionRequest(mode=UNSIGNED)

        # Resolve the contract FIRST — a declared-signed submission that fails
        # authenticity must reject before we touch the segment or the index.
        resolution = resolve_admission(capsule, admission, self._candidate_keys)

        # For a signed entry, persist bundled: embed the first verifying envelope
        # in the preimage-excluded local-only fields, so the stored line carries
        # its own proof. capsule_id is taken from the resolution (the canonical
        # recomputed value the decision was made against). Unsigned entries keep
        # the store's existing carried-or-recomputed id logic and are stored as-is.
        if resolution.authenticity == AUTHENTICITY_SIGNED:
            proof = resolution.verified_envelopes[0]
            to_store = dict(capsule)
            to_store["signature"] = proof.envelope
            to_store["key_id"] = proof.key_id
            capsule_id = resolution.capsule_id or compute_capsule_id(to_store)
        else:
            to_store = capsule
            capsule_id = capsule.get("capsule_id") or compute_capsule_id(capsule)

        with self._lock:
            if self._needs_recover:
                raise LedgerCorrupt(
                    f"{self._root}: an earlier append or recover() did not finish; run recover() "
                    "(managed stores) or reindex() (unmanaged) before appending"
                )
            # Checked before any byte is written: a duplicate used to reach the
            # segment and only then fail the UNIQUE insert, leaving a line the
            # index never named. So is every value the index row binds, and
            # the id itself, by the rule recover() reads lines with.
            problem = _line_id_problem(to_store)
            if problem is None and to_store.get("capsule_id") not in (None, capsule_id):
                # A signed entry is indexed under its recomputed id; a stored
                # line carrying another one would be read back under that one.
                problem = f"capsule_id {to_store['capsule_id']!r} is not the recomputed {capsule_id!r}"
            if problem is not None:
                raise ValueError(problem)
            existing = self._record_row(capsule_id)
            if existing is not None:
                raise DuplicateRecord(capsule_id, self._existing_record(existing))
            self._sync_write_segment()
            fh = self._write_fh
            offset = fh.tell()
            self._record_params(
                to_store,
                capsule_id=capsule_id,
                segment=self._write_segment_name,
                offset=offset,
                consequential=consequential,
                authenticity=resolution.authenticity,
            )
            line = json.dumps(to_store, separators=(",", ":"))
            try:
                fh.write(line + "\n")
                fh.flush()
                if consequential:
                    os.fsync(fh.fileno())
                seq = self._insert_record(
                    to_store,
                    capsule_id=capsule_id,
                    segment=self._write_segment_name,
                    offset=offset,
                    consequential=consequential,
                    authenticity=resolution.authenticity,
                )
            except BaseException:
                # The line may be on disk (whole or in part) and is not
                # indexed, like a crash: this instance appends nothing more
                # until recover() reconciles it, so no later line lands after
                # bytes the index skipped. The write handle is dropped, so bytes
                # a failed flush left buffered are flushed now or never, not
                # behind a later line.
                self._needs_recover = True
                self._drop_write_handle()
                raise
            self._lookup_record(seq, to_store, capsule_id=capsule_id, segment=self._write_segment_name, offset=offset)
            record = LedgerRecord(
                seq=seq,
                capsule_id=capsule_id,
                capsule=to_store,
                segment=self._write_segment_name,
                consequential=consequential,
                authenticity=resolution.authenticity,
                envelopes=resolution.verified_envelopes,
            )

            if self._rotate_at_checkpoint and fh.tell() >= self._max_segment_bytes:
                self._rotate_segment()

            return record

    def _drop_write_handle(self) -> None:
        name = self._write_segment_name
        if name is not None:
            for key in [k for k in self._open_fhs if k.startswith(f"{name}:")]:
                with contextlib.suppress(OSError):
                    self._open_fhs.pop(key).close()
        self._write_fh = None
        self._write_segment_name = None

    def _record_row(self, capsule_id: str) -> sqlite3.Row | None:
        cur = self._conn.cursor()
        cur.row_factory = sqlite3.Row
        return cur.execute("SELECT * FROM records WHERE capsule_id = ?", (capsule_id,)).fetchone()

    def _existing_record(self, row: sqlite3.Row) -> LedgerRecord | None:
        try:
            return self._row_to_record(row)
        except SegmentUnmounted:
            return None

    def _index_line(
        self,
        to_store: dict,
        *,
        capsule_id: str,
        segment: str,
        offset: int,
        consequential: bool,
        authenticity: str,
    ) -> int:
        """Index one line already written at ``offset`` of ``segment``: the
        records row (:meth:`_insert_record`), then the lookup index. Returns
        its seq."""
        seq = self._insert_record(
            to_store,
            capsule_id=capsule_id,
            segment=segment,
            offset=offset,
            consequential=consequential,
            authenticity=authenticity,
        )
        self._lookup_record(seq, to_store, capsule_id=capsule_id, segment=segment, offset=offset)
        return seq

    _INSERT_RECORD = (
        "INSERT INTO records (capsule_id, segment, byte_offset, timestamp, operator, "
        "developer, action_type, verdict_class, parent_capsule_id, chain_relation, "
        "consequential, authenticity) "
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
    )

    @staticmethod
    def _record_params(
        to_store: dict, *, capsule_id: str, segment: str, offset: int, consequential: bool, authenticity: str
    ) -> tuple:
        """The records row for one line, every value one SQLite binds, or
        ``ValueError``: checked before a line is written, so a record the index
        cannot hold never reaches the segment."""
        chain = to_store.get("chain") or {}
        disposition = to_store.get("disposition") or {}
        if not isinstance(chain, dict) or not isinstance(disposition, dict):
            raise ValueError("chain and disposition must be objects")
        params = (
            capsule_id,
            segment,
            offset,
            to_store.get("timestamp"),
            to_store.get("operator"),
            to_store.get("developer"),
            to_store.get("action_type"),
            disposition.get("verdict_class"),
            chain.get("parent_capsule_id"),
            chain.get("relation"),
            1 if consequential else 0,
            authenticity,
        )
        for value in params:
            if isinstance(value, str):
                try:
                    value.encode("utf-8")
                except UnicodeEncodeError:
                    raise ValueError(f"record field value {value!r} cannot be indexed") from None
                continue
            if value is None or isinstance(value, float):
                continue
            if isinstance(value, int) and -(2**63) <= value < 2**63:
                continue
            raise ValueError(f"record field value {value!r} cannot be indexed")
        return params

    def _insert_record(
        self,
        to_store: dict,
        *,
        capsule_id: str,
        segment: str,
        offset: int,
        consequential: bool,
        authenticity: str,
    ) -> int:
        """Insert and commit the records row for one line. On any failure the
        transaction is rolled back and nothing is committed. Returns its seq."""
        params = self._record_params(
            to_store,
            capsule_id=capsule_id,
            segment=segment,
            offset=offset,
            consequential=consequential,
            authenticity=authenticity,
        )
        try:
            seq = self._conn.execute(self._INSERT_RECORD, params).lastrowid
            self._conn.commit()
        except BaseException:
            self._conn.rollback()
            raise
        return seq

    def _lookup_record(self, seq: int, capsule: dict, *, capsule_id: str, segment: str, offset: int) -> bool:
        """Write one lookup row. ``False`` when there is no lookup index or the
        write failed, which disables it until ``cll index rebuild``."""
        if self._lookup is None:
            return False
        try:
            self._lookup.record(
                seq=seq,
                ts=capsule.get("timestamp"),
                record_digest=capsule_id,
                segment=segment,
                byte_offset=offset,
                capsule=capsule,
            )
        except sqlite3.DatabaseError:
            _LOG.warning(
                "lookup index write failed -- treating it as corrupt; lookups fall back "
                "to a full scan until `cll index rebuild`"
            )
            self._lookup = None
            return False
        return True

    def recover(self) -> RecoveryReport:
        """Reconcile the active segment with the indexes after a crash. Managed
        stores only.

        Run it while holding whatever lock keeps other writers out: it is
        recovery, not a read, and never runs on open. It first catches the
        lookup index up to the records index, then reads the active segment
        from its last indexed line on: it truncates a torn last line (one with
        no ``\\n``) past that line, indexes complete lines the index lacks in
        order, and skips a line whose ``capsule_id`` is already indexed (a
        duplicate append left it before :meth:`append` checked first). An
        indexed line the segment does not hold in full, or a complete line
        that is not a JSON object, raises :class:`LedgerCorrupt` before
        anything is truncated. Reads only the segment's unindexed tail.
        Repeating it changes nothing.
        """
        if not self._rotate_at_checkpoint:
            raise ValueError("recover() needs a managed store (rotate_at_checkpoint=True)")
        with self._lock:
            # Cleared only when this run finishes: a recover() that raises
            # leaves the instance refusing appends.
            self._needs_recover = True
            self._sync_write_segment()
            name = self._write_segment_name
            path = self._segments_dir / name
            for key in [k for k in self._open_fhs if k.startswith(f"{name}:")]:
                with contextlib.suppress(OSError):
                    self._open_fhs.pop(key).close()
            self._write_fh = None
            self._write_segment_name = None

            last = self._conn.execute(
                "SELECT byte_offset FROM records WHERE segment = ? ORDER BY byte_offset DESC LIMIT 1",
                (name,),
            ).fetchone()
            size = path.stat().st_size
            start = 0
            with open(path, "rb") as fh:
                if last is not None:
                    fh.seek(last[0])
                    indexed_line = fh.readline()
                    if last[0] >= size or not indexed_line.endswith(b"\n"):
                        raise LedgerCorrupt(
                            f"{path}: the index names a line at offset {last[0]} that the segment "
                            f"({size} bytes) does not hold in full"
                        )
                    start = last[0] + len(indexed_line)
                fh.seek(start)
                tail = fh.read()
            if tail:
                # Lines a crashed writer left may sit only in the page cache:
                # make them durable before an index row names them.
                with open(path, "rb+") as fh:
                    os.fsync(fh.fileno())
            lookup_seqs = self._catch_up_lookup()

            keep = tail.rfind(b"\n") + 1
            truncated = len(tail) - keep
            indexed: list[int] = []
            skipped: list[int] = []
            offset = start
            for raw in tail[:keep].split(b"\n")[:-1]:
                line = self._parse_line(raw, path, offset)
                capsule_id = line.get("capsule_id") or compute_capsule_id(line)
                try:
                    known = self._record_row(capsule_id) is not None
                except (UnicodeError, sqlite3.InterfaceError, sqlite3.ProgrammingError) as exc:
                    raise LedgerCorrupt(f"{path}: line at offset {offset} has a capsule_id the index cannot hold") from exc
                if known:
                    skipped.append(offset)
                else:
                    try:
                        indexed.append(
                            self._index_line(
                                line,
                                capsule_id=capsule_id,
                                segment=name,
                                offset=offset,
                                consequential=True,
                                authenticity=self._reindex_authenticity(line),
                            )
                        )
                    except sqlite3.OperationalError:
                        raise  # transient (locked, I/O): rolled back, retry recover()
                    except Exception as exc:
                        raise LedgerCorrupt(f"{path}: line at offset {offset} cannot be indexed: {exc}") from exc
                offset += len(raw) + 1
            if truncated:
                with open(path, "r+b") as fh:
                    fh.truncate(start + keep)
                    fh.flush()
                    os.fsync(fh.fileno())

            self._sync_write_segment()
            self._needs_recover = False
            return RecoveryReport(
                truncated_bytes=truncated,
                indexed_seqs=tuple(indexed),
                skipped_offsets=tuple(skipped),
                lookup_seqs=lookup_seqs,
            )

    @staticmethod
    def _parse_line(raw: bytes, path: Path, offset: int) -> dict:
        """One complete segment line as a record, or :class:`LedgerCorrupt`.
        A record without ``capsule_id`` is indexed under its recomputed id, as
        :meth:`append` and :meth:`reindex` derive it."""
        try:
            line = json.loads(raw)
        except ValueError as exc:
            raise LedgerCorrupt(f"{path}: line at offset {offset} is not JSON") from exc
        if not isinstance(line, dict):
            raise LedgerCorrupt(f"{path}: line at offset {offset} is not a record")
        problem = _line_id_problem(line)
        if problem is not None:
            raise LedgerCorrupt(f"{path}: line at offset {offset}: {problem}")
        if not line.get("capsule_id"):
            try:
                compute_capsule_id(line)
            except (TypeError, ValueError) as exc:
                raise LedgerCorrupt(f"{path}: line at offset {offset} has no capsule_id") from exc
        return line

    def _leaves(self, segments: list[str]) -> Iterator[tuple[str, int, dict, str]]:
        """``(segment, offset, record, capsule_id)`` for each line of
        ``segments`` in order, the first line per ``capsule_id`` only: the
        records index admits one, so a later line under an id already seen (a
        duplicate append left it before :meth:`append` checked first) is not
        an entry. :meth:`reindex` and :meth:`rebuild_lookup_index` both use it,
        so they give the same seqs incremental appends and :meth:`recover`
        do."""
        seen: set[str] = set()
        for segment in segments:
            fh = self._get_fh(segment, mode="rb")
            fh.seek(0)
            offset = 0
            for raw in fh:
                capsule = json.loads(raw)
                capsule_id = capsule.get("capsule_id") or compute_capsule_id(capsule)
                if capsule_id not in seen:
                    seen.add(capsule_id)
                    yield segment, offset, capsule, capsule_id
                offset += len(raw)

    def _catch_up_lookup(self) -> tuple[int, ...]:
        """Add to the lookup index each records row it lacks (a crash between
        the records commit and the lookup write leaves it behind, and a
        process whose lookup write failed keeps appending without it).
        Returns the seqs actually written."""
        if self._lookup is None:
            return ()
        try:
            have = self._lookup.seqs_summary()
            want = self._conn.execute("SELECT COUNT(*), COALESCE(MAX(seq), 0) FROM records").fetchone()
            if tuple(have) == tuple(want):
                return ()
            present = self._lookup.seqs()
        except sqlite3.DatabaseError:
            _LOG.warning("lookup index unreadable -- lookups fall back to a full scan until `cll index rebuild`")
            self._lookup = None
            return ()
        cur = self._conn.cursor()
        cur.row_factory = sqlite3.Row
        added: list[int] = []
        for row in cur.execute("SELECT * FROM records ORDER BY seq"):
            if row["seq"] in present:
                continue
            try:
                record = self._existing_record(row)
                if record is not None and not isinstance(record.capsule, dict):
                    raise TypeError("not a JSON object")
            except (ValueError, TypeError, AttributeError) as exc:
                raise LedgerCorrupt(
                    f"{self._segments_dir / row['segment']}: the index names a line at offset "
                    f"{row['byte_offset']} that is not a record"
                ) from exc
            if record is None:
                continue
            if not self._lookup_record(
                row["seq"], record.capsule, capsule_id=row["capsule_id"], segment=row["segment"], offset=row["byte_offset"]
            ):
                break
            added.append(row["seq"])
        return tuple(added)

    def import_jsonl(self, path: str | os.PathLike, *, consequential: bool = False) -> int:
        """Append every record from an external JSONL file, in file order.

        Used to bring an existing ledger (e.g. one emitted by capsule-emit) into
        this store. Defaults to non-consequential since these are historical,
        already-durable records, not new consequential actions.
        """
        count = 0
        with open(path, encoding="utf-8") as fh:
            for raw in fh:
                line = raw.strip()
                if not line:
                    continue
                self.append(json.loads(line), consequential=consequential)
                count += 1
        return count

    def reindex(self) -> None:
        """Rebuild the SQLite index from the JSONL segments on disk.

        The segments are the source of truth; the index is a derived cache.
        Entries are the first line per ``capsule_id`` (see :meth:`_leaves`).
        """
        self._refuse_read_only_unmanaged("reindex")
        with self._lock:
            segments = (
                [s.name for s in self._manifest.segments]
                if self._rotate_at_checkpoint
                else self._existing_segments()
            )
            # Bytes a failed append left buffered are flushed or dropped
            # before the segments are read, and what is read is made durable
            # before an index row names it.
            self._drop_write_handle()
            for segment in segments:
                path = self._resolve_segment_path(segment)
                if path.exists():
                    with open(path, "rb+") as fh:
                        os.fsync(fh.fileno())
            try:
                self._insert_leaves(self._leaves(segments))
                self._conn.commit()
            except BaseException:
                self._conn.rollback()
                raise
            self._needs_recover = False

    def _insert_leaves(self, leaves: Iterator[tuple[str, int, dict, str]]) -> None:
        """Replace the records index with ``leaves``, streamed, in one
        transaction the caller commits or rolls back."""
        self._conn.execute("DELETE FROM records")
        for segment, offset, capsule, capsule_id in leaves:
            params = self._record_params(
                capsule,
                capsule_id=capsule_id,
                segment=segment,
                offset=offset,
                consequential=True,
                authenticity=self._reindex_authenticity(capsule),
            )
            self._conn.execute(self._INSERT_RECORD, params)

    def _refuse_read_only_unmanaged(self, what: str) -> None:
        if self._read_only_unmanaged:
            raise SegmentRotationError(
                f"{self._root} is a managed store ({self._manifest_path.name} present); "
                f"open it with rotate_at_checkpoint=True to {what}"
            )

    # -- read path --------------------------------------------------------

    def _reindex_authenticity(self, capsule: dict) -> str:
        """Grade an already-admitted entry from the segment (the source of
        truth), for :meth:`reindex`, :meth:`recover` and lookup hits.

        This is NOT admission-time inference (which the contract forbids): it
        reports what this reader can establish now about the bundled envelope.

        * ``unsigned``: no ``signature`` (never signed, or stripped). The
          carried ``capsule_id`` is then only a claim and is not checked.
        * ``invalid``: the carried ``capsule_id`` is not the one recomputed
          from the content, or the signature fails.
        * ``unchecked`` and ``signed``: see :func:`~cll.ledger.admission._grade`.

        An ML-DSA envelope needs its key among this store's ``candidate_keys``,
        so a rebuild without it records ``unchecked`` until :meth:`reindex` runs
        with the key. A record that does not verify never raises.
        """
        sig = capsule.get("signature")
        kid = capsule.get("key_id")
        if sig is None:
            return AUTHENTICITY_UNSIGNED
        if not (isinstance(sig, str) and isinstance(kid, str)):
            return AUTHENTICITY_INVALID
        try:
            capsule_id = compute_capsule_id(capsule)
        except (ValueError, TypeError):
            return AUTHENTICITY_INVALID
        # The record is read back under the id it carries, so a signature over
        # other content does not sign it (append refuses the same mismatch).
        if capsule.get("capsule_id") not in (None, capsule_id):
            return AUTHENTICITY_INVALID
        return _grade(capsule_id, ProducerEnvelope(envelope=sig, key_id=kid), self._candidate_keys)

    @staticmethod
    def _bundled_envelopes(capsule: dict, authenticity: str) -> tuple[ProducerEnvelope, ...]:
        """Rehydrate the verifying Producer Envelope(s) a signed entry was
        persisted bundled with, from the preimage-excluded ``signature``/
        ``key_id`` fields on the stored capsule. Empty unless ``signed``."""
        if authenticity != AUTHENTICITY_SIGNED:
            return ()
        sig = capsule.get("signature")
        kid = capsule.get("key_id")
        if isinstance(sig, str) and isinstance(kid, str):
            return (ProducerEnvelope(envelope=sig, key_id=kid),)
        return ()

    def _row_to_record(self, row: sqlite3.Row) -> LedgerRecord:
        self._require_mounted(row["segment"])
        fh = self._get_fh(row["segment"], mode="r")
        fh.seek(row["byte_offset"])
        line = fh.readline()
        capsule = json.loads(line)
        keys = row.keys()
        authenticity = row["authenticity"] if "authenticity" in keys else AUTHENTICITY_UNSIGNED
        return LedgerRecord(
            seq=row["seq"],
            capsule_id=row["capsule_id"],
            capsule=capsule,
            segment=row["segment"],
            consequential=bool(row["consequential"]),
            authenticity=authenticity,
            envelopes=self._bundled_envelopes(capsule, authenticity),
        )

    def scan(self, query: ScanQuery | None = None) -> Iterator[LedgerRecord]:
        """Filtered scan over the ledger, ordered by append sequence.

        See :class:`~capsule_ledger.ledger.api.ScanQuery` for field semantics.
        """
        if query is None:
            query = ScanQuery()

        # The query + row materialization happen entirely under the lock, then
        # this generator yields from a plain list — holding the store lock
        # across caller-controlled iteration (which may pause indefinitely
        # between `next()` calls) would let one slow consumer block every
        # other thread's access to the store.
        with self._lock:
            self._conn.row_factory = sqlite3.Row
            clauses: list[str] = []
            params: list[Any] = []
            if query.agent is not None:
                clauses.append("developer = ?")
                params.append(query.agent)
            if query.counterparty is not None:
                clauses.append("operator = ?")
                params.append(query.counterparty)
            if query.verdict is not None:
                clauses.append("verdict_class = ?")
                params.append(query.verdict)
            if query.action_type is not None:
                clauses.append("action_type = ?")
                params.append(query.action_type)
            # Time bounds compare instants, not strings: "...23:59:59Z" and
            # "...23:59:59.999999Z" are two spellings that string order gets
            # wrong ('Z' > '.'), as do offsets. SQL only narrows by date, a
            # day wider on each side (safe for any UTC offset); the exact
            # comparison runs on each row's parsed time below.
            since = _bound_instant(query.since, "since") if query.since is not None else None
            until = _bound_instant(query.until, "until") if query.until is not None else None
            if since is not None:
                clauses.append("timestamp >= ?")
                params.append((since - timedelta(days=1)).date().isoformat())
            if until is not None:
                clauses.append("timestamp < ?")
                params.append((until + timedelta(days=2)).date().isoformat())

            sql = "SELECT * FROM records"
            if clauses:
                sql += " WHERE " + " AND ".join(clauses)
            sql += " ORDER BY seq"
            timed = since is not None or until is not None
            if query.limit is not None and not timed:
                sql += " LIMIT ?"
                params.append(query.limit)

            cur = self._conn.execute(sql, params)
            records = []
            for row in cur:
                if timed:
                    stamped = _instant(row["timestamp"], zoneless_is_utc=True)
                    if stamped is None or (since is not None and stamped < since) or (
                        until is not None and stamped > until
                    ):
                        continue
                    if query.limit is not None and len(records) >= query.limit:
                        break
                records.append(self._row_to_record(row))
            self._conn.row_factory = None
        yield from records

    def fetch(self, capsule_id: str) -> LedgerRecord | None:
        """Fetch a single record by exact ``capsule_id`` or an unambiguous prefix."""
        with self._lock:
            self._conn.row_factory = sqlite3.Row
            row = self._conn.execute(
                "SELECT * FROM records WHERE capsule_id = ?", (capsule_id,)
            ).fetchone()
            if row is None:
                row = self._conn.execute(
                    "SELECT * FROM records WHERE capsule_id LIKE ? ORDER BY seq LIMIT 1",
                    (capsule_id + "%",),
                ).fetchone()
            self._conn.row_factory = None
            if row is None:
                return None
            return self._row_to_record(row)

    def verify(self, capsule_id: str) -> VerificationResult | None:
        """``agent_action_capsule.verify`` for a stored capsule, PLUS the
        time-fenced key-revocation check (:mod:`cll.revocation`, rebuilt from
        this ledger's own ``key_rotation`` events) as a DEFAULT finding, plus
        any ``extra_findings`` checks this store was constructed with.

        The reference verifier is spec-level and payload-only — it has no
        notion of a caller's local signing keys or their rotation history.
        Revocation is checked unconditionally here (zero caller
        configuration): a counterparty's verify must be complete out of the
        box, not opt-in. ``extra_findings`` stays available for a caller's
        OWN additional store-level context checks — the same category as the
        parent-existence check below, but composed rather than hardcoded
        (see the module and ``__init__`` docstrings).
        """
        with self._lock:
            record = self.fetch(capsule_id)
            if record is None:
                return None
            all_ids = [r[0] for r in self._conn.execute("SELECT capsule_id FROM records")]
            result = _verify_capsule(record.capsule, store=all_ids)

            timeline = build_key_timeline(self)
            revocation = check_time_fenced_revocation(record.capsule, timeline)
            if not revocation.ok:
                result.findings.append(Finding("key_revoked_at_timestamp", revocation.reason, severity="error"))
                result.ok = False

            for check in self._extra_findings:
                finding = check(self, record)
                if finding is not None:
                    result.findings.append(finding)
                    result.ok = False

            return result

    # -- chain-gap detection ------------------------------------------------

    def find_gaps(self) -> list[ChainGap]:
        """Locate every ``chain.parent_capsule_id`` reference not found in the ledger.

        Each gap is a browsable window bounded by the ledger-position neighbors of
        the break (``edge_before``/``edge_after``), never a silent null.
        """
        with self._lock:
            self._conn.row_factory = sqlite3.Row
            rows = self._conn.execute(
                "SELECT * FROM records WHERE parent_capsule_id IS NOT NULL ORDER BY seq"
            ).fetchall()
            gaps: list[ChainGap] = []
            for row in rows:
                parent_id = row["parent_capsule_id"]
                exists = self._conn.execute(
                    "SELECT 1 FROM records WHERE capsule_id = ?", (parent_id,)
                ).fetchone()
                if exists is not None:
                    continue

                child = self._row_to_record(row)
                edge_before = None
                if row["seq"] > 1:
                    before_row = self._conn.execute(
                        "SELECT * FROM records WHERE seq = ?", (row["seq"] - 1,)
                    ).fetchone()
                    if before_row is not None:
                        edge_before = self._row_to_record(before_row)

                duration = None
                if edge_before is not None:
                    t_before = _parse_ts(edge_before.capsule.get("timestamp"))
                    t_after = _parse_ts(child.capsule.get("timestamp"))
                    if t_before is not None and t_after is not None:
                        duration = (t_after - t_before).total_seconds()

                before_label = f"#{edge_before.seq}" if edge_before is not None else "⊥"
                window = f"{before_label} → #{child.seq}"

                gaps.append(
                    ChainGap(
                        missing_parent_id=parent_id,
                        child=child,
                        relation=row["chain_relation"],
                        edge_before=edge_before,
                        edge_after=child,
                        window=window,
                        duration_seconds=duration,
                        browsable_from_either_edge=True,
                    )
                )
            self._conn.row_factory = None
            return gaps

    # -- lookup index ---------------------------------------------------------

    def _resolve_lookup_hit(self, seq: int, segment: str, byte_offset: int, record_digest: str) -> LedgerRecord:
        """Turn one ``index.sqlite`` hit into a full :class:`LedgerRecord`,
        reading directly from the segment at ``byte_offset`` -- independent
        of the capsule-schema ``index.sqlite3`` table, so this index stays
        useful even if that one is the thing that's corrupt. Honors mount
        state (:meth:`_require_mounted` raises :class:`SegmentUnmounted`
        exactly as every other read path does). Raises :class:`_StaleLookupHit`
        unless the line there is the record ``record_digest`` names.

        ``consequential`` cannot be recovered from a record's own content --
        it is ledger-side bookkeeping, not part of the stored payload -- so
        this defaults it to ``True``, the same known limitation
        :meth:`reindex` already accepts for the same reason.

        ``authenticity`` is verified now, with this store's ``candidate_keys``;
        :meth:`fetch` and :meth:`scan` return the grade the records index holds
        from the last append or rebuild.
        """
        self._require_mounted(segment)
        try:
            fh = self._get_fh(segment, mode="r")
            fh.seek(byte_offset)
            capsule = json.loads(fh.readline())
            if not isinstance(capsule, dict):
                raise _StaleLookupHit(f"seq {seq}: no record at {segment}:{byte_offset}")
            capsule_id = capsule.get("capsule_id") or compute_capsule_id(capsule)
        except (FileNotFoundError, IsADirectoryError, NotADirectoryError, TypeError, ValueError) as exc:
            raise _StaleLookupHit(f"seq {seq}: no record at {segment}:{byte_offset}") from exc
        if capsule_id != record_digest:
            raise _StaleLookupHit(f"seq {seq}: {segment}:{byte_offset} holds another record")
        authenticity = self._reindex_authenticity(capsule)
        return LedgerRecord(
            seq=seq,
            capsule_id=capsule_id,
            capsule=capsule,
            segment=segment,
            consequential=True,
            authenticity=authenticity,
            envelopes=self._bundled_envelopes(capsule, authenticity),
        )

    def _from_lookup(
        self, name: str, query: Callable[[LookupIndex], list[tuple[int, str, int, str]]]
    ) -> list[LedgerRecord] | None:
        """The records ``query``'s hits name, or ``None`` when the caller must
        scan instead: there is no ``index.sqlite``, it is corrupt (and is then
        disabled), or any hit is stale. A stale index stays enabled, since
        every hit is checked; ``cll index rebuild`` repairs it. Called with
        :attr:`_lock` held."""
        if self._lookup is None:
            return None
        try:
            return [self._resolve_lookup_hit(*hit) for hit in query(self._lookup)]
        except sqlite3.DatabaseError:
            _LOG.warning("lookup index corrupt -- falling back to a full scan for %s", name)
            self._lookup = None
        except _StaleLookupHit as exc:
            _LOG.warning(
                "lookup index stale (%s) -- falling back to a full scan for %s; run `cll index rebuild`", exc, name
            )
        return None

    def by_time(self, start: str | None = None, end: str | None = None) -> list[LedgerRecord]:
        """Records with ``timestamp`` in ``[start, end]`` (either bound
        optional), ordered by ``seq``. Falls back to a full :meth:`scan` if
        ``index.sqlite`` is absent or corrupt, or a hit in it does not lead to
        the record it names."""
        with self._lock:
            found = self._from_lookup("by_time", lambda i: i.by_time(start, end, with_digest=True))
            if found is not None:
                return found
            return [
                r
                for r in self.scan()
                if (start is None or (r.capsule.get("timestamp") or "") >= start)
                and (end is None or (r.capsule.get("timestamp") or "") <= end)
            ]

    def by_digest(self, record_digest: str) -> LedgerRecord | None:
        """The record whose content digest (``capsule_id``) is
        ``record_digest``, or ``None``. Falls back to a full :meth:`scan` if
        ``index.sqlite`` is absent or corrupt, or a hit in it does not lead to
        the record it names."""
        with self._lock:
            found = self._from_lookup(
                "by_digest", lambda i: [hit] if (hit := i.by_digest(record_digest, with_digest=True)) is not None else []
            )
            if found is not None:
                return found[0] if found else None
            for r in self.scan():
                if r.capsule_id == record_digest:
                    return r
            return None

    def by_correlation(self, correlation_id: str) -> list[LedgerRecord]:
        """Every record whose declared correlation fields (see
        ``correlation_fields`` on :meth:`__init__`) carry ``correlation_id``,
        ordered by ``seq``. Falls back to a full :meth:`scan` if
        ``index.sqlite`` is absent or corrupt, or a hit in it does not lead to
        the record it names."""
        with self._lock:
            found = self._from_lookup("by_correlation", lambda i: i.by_correlation(correlation_id, with_digest=True))
            if found is not None:
                return found
            return [
                r
                for r in self.scan()
                if correlation_id in extract_correlation_ids(r.capsule, self._correlation_fields)
            ]

    def by_seq_range(self, first: int, last: int) -> list[LedgerRecord]:
        """Records with ``seq`` in ``[first, last]``, ordered by ``seq``.
        Falls back to a full :meth:`scan` if
        ``index.sqlite`` is absent or corrupt, or a hit in it does not lead to
        the record it names."""
        with self._lock:
            found = self._from_lookup("by_seq_range", lambda i: i.by_seq_range(first, last, with_digest=True))
            if found is not None:
                return found
            return [r for r in self.scan() if first <= r.seq <= last]

    def rebuild_lookup_index(self) -> None:
        """Regenerate ``index.sqlite`` from the JSONL segments on disk --
        ``cll index rebuild``'s target. Deletes and reopens the index file
        first, so this also recovers from the corrupt-file case (rather than
        trying to ``rebuild()`` a connection that can't even run ``CREATE
        TABLE``). MUST reproduce exactly what incremental per-append updates
        would have produced for the same segments and the same
        ``correlation_fields`` (see ``lookup_config.json``, read here via
        :attr:`_correlation_fields` -- unchanged by this method).
        """
        self._refuse_read_only_unmanaged("rebuild its lookup index")
        with self._lock:
            if self._lookup is not None:
                self._lookup.close()
            index_path = self._root / "index.sqlite"
            for suffix in ("", "-wal", "-shm"):
                candidate = index_path.with_name(index_path.name + suffix)
                if candidate.exists():
                    candidate.unlink()
            self._lookup = LookupIndex(self._root, correlation_fields=self._correlation_fields)

            segments = (
                [s.name for s in self._manifest.segments]
                if self._rotate_at_checkpoint
                else self._existing_segments()
            )
            rows = [
                (seq, capsule.get("timestamp"), capsule_id, segment, offset, capsule)
                for seq, (segment, offset, capsule, capsule_id) in enumerate(self._leaves(segments), start=1)
            ]
            self._lookup.rebuild(rows)

    # -- segment archival ----------------------------------------------------

    def list_segments(self) -> list[SegmentEntry]:
        """Every segment this store has ever written, in append order,
        with its mounted state and (once closed) its manifest path.
        Requires ``rotate_at_checkpoint=True``."""
        if not self._rotate_at_checkpoint:
            raise ValueError("segment archival requires rotate_at_checkpoint=True")
        with self._lock:
            return list(self._manifest.segments)

    def unmount_segment(self, name: str) -> None:
        """Archive a closed segment: move its file out of ``segments/`` into
        a local archive directory and mark it unmounted. A read that later
        touches it raises :class:`~cll.ledger.segments.SegmentUnmounted`
        instead of silently reporting ``no_such_subject`` -- the chain still
        proves the record existed, it just isn't mounted here. Idempotent;
        refuses to unmount the active write segment."""
        with self._lock:
            if name == self._manifest.active_segment:
                raise ValueError(f"cannot unmount the active write segment {name!r}")
            entry = self._manifest.entry(name)
            if entry is None:
                raise ValueError(f"no such segment {name!r}")
            if not entry.mounted:
                return
            for mode in ("r", "rb"):
                fh = self._open_fhs.pop(f"{name}:{mode}", None)
                if fh is not None:
                    fh.close()
            archived_dir = self._segments_dir / ".archived"
            archived_dir.mkdir(exist_ok=True)
            (self._segments_dir / name).rename(archived_dir / name)
            entry.mounted = False
            self._save_store_manifest()

    def mount_segment(self, name: str) -> None:
        """Reverse :meth:`unmount_segment`. Idempotent."""
        with self._lock:
            entry = self._manifest.entry(name)
            if entry is None:
                raise ValueError(f"no such segment {name!r}")
            if entry.mounted:
                return
            archived_dir = self._segments_dir / ".archived"
            (archived_dir / name).rename(self._segments_dir / name)
            entry.mounted = True
            self._save_store_manifest()

    def verify_segment_standalone(self, name: str) -> tuple[bool, list[str]]:
        """Re-check a closed segment's records against its own closing
        checkpoint, using nothing but that segment's bytes and its own
        :class:`~cll.ledger.segments.SegmentManifest` -- see
        :func:`~cll.ledger.segments.verify_segment`. Works whether ``name``
        is currently mounted or archived."""
        with self._lock:
            entry = self._manifest.entry(name)
            if entry is None:
                return False, [f"no such segment {name!r}"]
            if entry.manifest is None:
                return False, [f"segment {name!r} has not been closed yet -- nothing to verify"]
            manifest_path = self._root / entry.manifest
            if not manifest_path.exists():
                return False, [f"segment manifest {entry.manifest} is missing"]
            seg_manifest = SegmentManifest.from_dict(json.loads(manifest_path.read_text()))
            segment_path = self._resolve_segment_path(name)
            if not segment_path.exists():
                return False, [f"segment file {segment_path} is missing"]
            return verify_segment(segment_path.read_bytes(), seg_manifest)


_RFC3339 = re.compile(r"(\d{4}-\d\d-\d\d)[Tt ](\d\d:\d\d:\d\d)(?:\.(\d+))?([Zz]|[+-]\d\d:\d\d)?")


def _instant(value: object, *, zoneless_is_utc: bool = False) -> datetime | None:
    """``value`` (an RFC 3339 time, any fraction length) as an aware instant,
    or ``None`` when it does not parse. A time with no offset is ``None``
    unless ``zoneless_is_utc``."""
    if not isinstance(value, str):
        return None
    match = _RFC3339.fullmatch(value.strip())
    if match is None:
        return None
    date, clock, fraction, offset = match.groups()
    if offset is None and not zoneless_is_utc:
        return None
    zone = "+00:00" if offset in (None, "Z", "z") else offset
    try:
        # fromisoformat on Python 3.9/3.10 takes only 3 or 6 fraction digits.
        return datetime.fromisoformat(f"{date}T{clock}.{(fraction or '')[:6].ljust(6, '0')}{zone}")
    except ValueError:
        return None


def _bound_instant(value: str, name: str) -> datetime:
    """A ``ScanQuery`` time bound as an instant. A date alone is midnight UTC;
    a time with no offset is UTC."""
    if isinstance(value, str) and re.fullmatch(r"\d{4}-\d\d-\d\d", value.strip()):
        try:
            return datetime.fromisoformat(value.strip()).replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    parsed = _instant(value, zoneless_is_utc=True)
    if parsed is None:
        raise ValueError(f"ScanQuery.{name} is not an RFC 3339 time or date: {value!r}")
    return parsed
