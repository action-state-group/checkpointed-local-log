# SPDX-License-Identifier: Apache-2.0
"""Signed peaks-checkpoint emission, TS registration, and offline verification.

A *checkpoint* is a signed, tamper-evident snapshot of one log's MMR peak set:
``{log_id, mmr_size, root, prev_size, prev_root, key_id, timestamp}``.
Registering its digest with a SCITT Transparency Service (TS)
yields a COSE Receipt that provides third-party freshness evidence up to that
checkpoint.

This is the CLL (Checkpointed Local Log) checkpoint shape: the
``capsule-ledger`` checkpoint shape (2026-08-18), plus ``log_id`` -- the field a multi-log or multi-peer
deployment (e.g. a mesh node checkpointing several independent streams) needs
to tell checkpoints apart. ``key_id`` doubles as a peer identifier in that
setting: it is whatever label the signer's own key is registered under, and a
per-peer signing key makes ``key_id`` and "which peer wrote this" the same
fact.

Verification chain (all links must hold):
  1. MMR inclusion-to-peak: any leaf under ``mmr_size`` is genuinely in the
     log (``MmrLedger.inclusion_proof`` + ``core.verify_inclusion``).
  2. Checkpoint signature: the peak set committed at ``mmr_size`` is
     operator-signed (``verify_checkpoint_signature`` for the producer's own
     round-trip check with a live ``Signer``; ``verify_checkpoint_signature_offline``
     for a stranger holding only the checkpoint bytes -- see below).
  3. TS receipt: the checkpoint digest appears in the TS's append-only log
     (``verify_receipt_offline`` via scitt-cose).
  4. Rollback detection: the current MMR's root at the *previous*
     checkpoint's size matches the previous checkpoint's stored root
     (``verify_checkpoint_consistency``).

These four links are still four separate, caller-composed primitives here --
this module never assembles them itself. ``capsule_emit.bundle.bundle()``
is what assembles all of them, plus the record's own
receipt and the prior checkpoint's consistency proof, into ONE
standalone-verifiable artifact for one record; ``capsule_emit.bundle
.verify_bundle()`` is the composed offline check. Reach for the primitives
directly only when you want something other than "verify one record's
bundle" (e.g. checking a checkpoint chain's rollback-freedom on its own).

These functions are OPTIONAL and OFF by default when used directly -- nothing
in this module makes a network call unless the caller invokes
``register_checkpoint`` or ``verify_receipt_offline(ts_base_url=...)``. Once
enabled: cadence and max-lag are declared via ``CheckpointConfig``; sizes are
monotonic; peak-consistency with the previous checkpoint is enforced before
each new checkpoint is accepted (``RollbackError``). The operator supplies
their own signing key and their own schedule (a cron, a timer, whatever the
deployment already has) -- timing-jitter or scheduling as an operated service
is explicitly out of scope here.

Since 0.5.0, ``capsule_emit.core.emit()``'s default path drives these same
functions automatically once a ledger forms a checkpoint-worthy stream --
see ``capsule_emit.witness``. That is a caller of this module, not a change
to it: everything above stays true for direct/manual use — nothing here
reaches for a signing key, a schedule, or the network on its own.

There is no default witness: a checkpoint is registered only with a URL
the caller passes (``register_checkpoint``) or lists (``CheckpointConfig
.ts_urls``, empty by default), and a witness stamp is trusted only under a key
the caller supplies (``verify_witness_stamp_tristate``). A public witness is,
for example, ``https://witness.agentactioncapsule.org``; a generated config
shows such a line commented out (``EXAMPLE_CONFIG_TOML``).

``register_checkpoint`` POSTs the checkpoint to the TS's ``/checkpoints``
route (single-host ruling, 2026-08-27) -- never ``/register``, the opt-in
per-record digest route; see :data:`_CHECKPOINT_ROUTE` below and
``capsule_emit.witness``'s no-egress guarantee. The checkpoint ``signature``
covers all fields except itself and ``witnesses`` (deterministic JSON,
``sort_keys=True``); the digest the TS's own receipt commits to is
``sha256(signing_body_utf8).hexdigest()`` -- exactly 64 hex chars.
"""
from __future__ import annotations

import json
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from enum import Enum
from typing import TYPE_CHECKING, Protocol, Sequence

from . import core
from .errors import HashFailureError, sha256

if TYPE_CHECKING:
    from .index import MmrLedger
    from .sigprofile import TrustedKey

__all__ = [
    "CheckpointConfig",
    "Grade",
    "StampVerdict",
    "WitnessRecord",
    "CheckpointRecord",
    "Signer",
    "CheckpointError",
    "RollbackError",
    "emit_checkpoint",
    "verify_checkpoint_signature",
    "verify_checkpoint_consistency",
    "register_checkpoint",
    "register_checkpoint_stub",
    "verify_receipt_offline",
    "verify_checkpoint_signature_offline",
    "verify_witness_stamp_offline",
    "verify_witness_stamp_tristate",
    "due_for_checkpoint",
    "lag_exceeded",
    "DEFAULT_TS_URL",
    "DEFAULT_TS_PUBLIC_KEY_PEM",
    "DEFAULT_TS_PUBLIC_KEY_ID",
    "STUB_TS_URL",
    "STUB_MARKER",
    "EXAMPLE_CONFIG_TOML",
]

#: Deprecated, used by nothing in this library: a public witness's URL and
#: key, kept only so code written against 0.4 still imports. Nothing is sent
#: to this URL unless a caller passes it, and no stamp is verified under this
#: key unless a caller passes it. Removed in a later release.
DEFAULT_TS_URL = "https://witness.agentactioncapsule.org"
DEFAULT_TS_PUBLIC_KEY_PEM = b"""-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAObtlTJ3Ar+HA7e8N7/qmkJm4UYg2ybom4EkVNYQPlrU=
-----END PUBLIC KEY-----
"""
DEFAULT_TS_PUBLIC_KEY_ID = "19a9ab3e02fad55c"

#: A generated-config snippet: the witness line is an example, shipped
#: COMMENTED OUT, so registration stays opt-in even when a caller copies this
#: block verbatim. Any conforming TS may be named.
EXAMPLE_CONFIG_TOML = """\
[checkpoint]
cadence_entries = 100
cadence_seconds = 900  # 15 minutes -- age leg; only fires with unwitnessed entries
max_lag_entries = 200
# ts_urls = ["https://witness.agentactioncapsule.org"]  # an example: name the witness(es) you choose
"""


class CheckpointError(RuntimeError):
    """A checkpoint operation failed for a non-integrity reason (config, network)."""


class RollbackError(RuntimeError):
    """The current MMR is inconsistent with a prior checkpoint (rollback detected)."""


class WitnessContinuityRefused(CheckpointError):
    """The witness refused a checkpoint with HTTP 409 because its continuity
    claim does not match what the witness last accepted for the ``log_id``:
    the ``prev_size``/``prev_root`` differ from the witness's last-accepted
    checkpoint, the ``consistency_proof`` does not verify, or (``code ==
    "consistency_proof_required"``) the checkpoint carries no proof.

    ``last_accepted_mmr_size``/``last_accepted_root`` are the witness's own
    view. A producer that holds a local checkpoint at that size (with that
    root) can catch the witness up by submitting its later checkpoints in
    order, each of which chains from the one before. A producer with no such
    checkpoint holds a different history (a fork, or a log restarted under a
    reused ``log_id``) and must start a new ``log_id``."""

    def __init__(
        self,
        message: str,
        *,
        last_accepted_mmr_size: int,
        last_accepted_root: str,
        code: str | None = None,
    ) -> None:
        super().__init__(message)
        self.last_accepted_mmr_size = last_accepted_mmr_size
        self.last_accepted_root = last_accepted_root
        self.code = code


class Signer(Protocol):
    """Any object with a stable ``key_id`` and a ``sign(digest_hex) -> str``
    method. Never imported concretely by this module -- bring your own key
    management."""

    key_id: str

    def sign(self, digest_hex: str) -> str: ...


@dataclass
class CheckpointConfig:
    """Operator-declared checkpointing policy: cadence, max lag, and which
    Transparency Service(s) to register with. ``ts_urls`` is empty by
    default -- registration is opt-in, never assumed."""

    ts_urls: list[str] = field(default_factory=list)
    cadence_entries: int = 100
    cadence_seconds: int = 900  # 15 minutes -- age leg, see due_for_checkpoint
    max_lag_entries: int = 200

    def to_dict(self) -> dict:
        return {
            "ts_urls": self.ts_urls,
            "cadence_entries": self.cadence_entries,
            "cadence_seconds": self.cadence_seconds,
            "max_lag_entries": self.max_lag_entries,
        }

    @classmethod
    def from_dict(cls, d: dict) -> CheckpointConfig:
        return cls(
            ts_urls=list(d.get("ts_urls", [])),
            cadence_entries=int(d.get("cadence_entries", 100)),
            cadence_seconds=int(d.get("cadence_seconds", 900)),
            max_lag_entries=int(d.get("max_lag_entries", 200)),
        )


def due_for_checkpoint(
    cfg: CheckpointConfig,
    entries_since_last: int,
    *,
    seconds_since_last: float | None = None,
) -> bool:
    """True once ``entries_since_last`` reaches the declared cadence, or
    ``seconds_since_last`` reaches ``cfg.cadence_seconds`` -- whichever comes
    first ("100 entries or 15 minutes", both configurable).

    The age leg only ever applies when there is at least one unwitnessed
    entry: with ``entries_since_last == 0`` this is always ``False``
    regardless of ``seconds_since_last`` -- an idle log is silent, never a
    heartbeat. Callers driving their own cron/timer should pass
    ``seconds_since_last`` as the time since the first unwitnessed entry
    (not since the last check) to get this behavior; omitting it falls back
    to the entry-count leg alone, matching the pre-existing signature.
    """
    if entries_since_last <= 0:
        return False
    if entries_since_last >= cfg.cadence_entries:
        return True
    return seconds_since_last is not None and seconds_since_last >= cfg.cadence_seconds


def lag_exceeded(cfg: CheckpointConfig, entries_since_last: int) -> bool:
    """True once ``entries_since_last`` exceeds the declared max lag -- the
    caller's signal that the checkpoint is now overdue, not just due."""
    return entries_since_last > cfg.max_lag_entries


class Grade(str, Enum):
    """A checkpoint's position on the ladder:
    ``self-attested`` until at least one REAL witness stamp lands, then
    ``witnessed`` -- an any-of transition (§2a.3): the first stamp flips the
    grade, additional stamps only ever compound independence, never gate it.
    A stub stamp (``WitnessRecord.is_stub``, see ``capsule_emit.witness``'s
    ``CAPSULE_WITNESS=stub`` mode) never counts toward this any-of -- frozen
    surface §1a.4: "stub stamps never reach rung 2, because a rung you can
    grant yourself isn't a rung." ``countersigned``, the ladder's third rung,
    is a distinct mechanism (a counterparty/operator receipt citing this one,
    not a witness stamp) and has no representation here."""

    SELF_ATTESTED = "self-attested"
    WITNESSED = "witnessed"


class StampVerdict(str, Enum):
    """Three-state per-stamp verdict --
    finer-grained than :func:`verify_witness_stamp_offline`'s ``bool``,
    which two-rung callers (``grade()``) still use unchanged. Callers that
    must tell "no trust anchor for this witness" apart from "this witness's
    signature is wrong" -- ``verify_bundle``/``verify_disclosure``, deciding
    whether an unverifiable stamp is fatal to the artifact -- read this
    instead. See :func:`verify_witness_stamp_tristate`.
    """

    WITNESSED = "witnessed"
    """Stamp verifies under a supplied or pinned trust-anchor key."""

    UNVERIFIED = "unverified"
    """A ``scrapi+`` record that cannot be checked (the older form, whose
    ``entry_hash`` is the checkpoint digest's hash, or no signed statement
    given), or a well-formed, checkpoint-bound stamp from a TS with no pin supplied --
    NOT evidence of forgery, just evidence we cannot check. A self-hosted/
    zero-egress TS a caller has not (yet) pinned lands here, never
    ``INVALID`` -- conflating the two false-accused exactly the deployments
    promised zero-egress operation."""

    INVALID = "invalid"
    """Either not even a well-formed, checkpoint-bound stamp (garbage bytes,
    wrong ``entry_hash``, undecodable COSE), or a stamp claiming a KNOWN/
    pinned TS whose signature fails to verify under that pin -- forgery."""


class _StatedNull(str):
    """A stored member that states ``null``: no digest and no position, so the
    record is rejected, and still written back as ``null`` so the persisted
    entry is unchanged."""


_STATED_NULL = _StatedNull()


def _stored_position(d: dict, name: str):
    """``d``'s ``leaf_index`` or ``tree_size``. A ``scrapi+`` record keeps what
    it states, so that a value that is no unsigned integer is rejected and not
    read as one."""
    ts_url = d.get("ts_url")
    if isinstance(ts_url, str) and ts_url.lower().startswith("scrapi+"):
        value = d.get(name)
        return _STATED_NULL if value is None and name in d else value
    return None if d.get(name) is None else int(d[name])


@dataclass
class WitnessRecord:
    """Evidence that a checkpoint's digest was seen by one Transparency Service.

    ``is_stub`` marks a record produced by the in-process stub witness
    (``CAPSULE_WITNESS=stub`` -- see ``capsule_emit.witness``) rather than a real Transparency Service. It is a
    convenience flag for this codebase's own grade computation
    (:meth:`CheckpointRecord.grade`) and rendering -- **not** the normative
    stub marker itself. The normative marker's name and value (``cll-stub``
    / ``true``, see ``STUB_MARKER``) are now fixed by the CLL I-D
    (draft-mih-scitt-checkpointed-local-log-00, "Stub Countersignatures"),
    but the wire encoding is still pending separate COSE-wire work -- once
    that lands, a stub-produced ``receipt_b64``/``entry_hash`` carries the
    real COSE protected-header parameter directly, so a third-party verifier
    who has never read this codebase can still tell a stub record apart from
    a real one from the bytes alone. Until then, ``receipt_b64`` holds an
    interim JSON placeholder using that same marker name/value (see
    :func:`register_checkpoint_stub`) -- it cannot pass as a real COSE
    Receipt, so ``verify_receipt_offline`` fails closed on it rather than
    mistaking it for one.
    """

    ts_url: str
    #: The digest the service logged, as its registration interface defines
    #: it: SHA-256 of the checkpoint digest for a ``cll`` witness, SHA-256 of
    #: the signed statement for a ``scrapi+`` one. ``None`` when not stated.
    entry_hash: str | None
    receipt_b64: str  # base64-encoded COSE Receipt (COSE_Sign1, CBOR tag 18)
    #: ``None`` when the record states no position.
    leaf_index: int | None
    tree_size: int | None
    is_stub: bool = False

    def to_dict(self) -> dict:
        d: dict = {"ts_url": self.ts_url}
        if self.entry_hash is not None:
            d["entry_hash"] = None if isinstance(self.entry_hash, _StatedNull) else self.entry_hash
        d["receipt_b64"] = self.receipt_b64
        for name in ("leaf_index", "tree_size"):
            value = getattr(self, name)
            if value is not None:
                d[name] = None if isinstance(value, _StatedNull) else value
        if self.is_stub:
            d["is_stub"] = True
        return d

    @classmethod
    def from_dict(cls, d: dict) -> WitnessRecord:
        return cls(
            ts_url=d["ts_url"],
            entry_hash=_STATED_NULL if d.get("entry_hash", "") is None else d.get("entry_hash"),
            receipt_b64=d["receipt_b64"],
            leaf_index=_stored_position(d, "leaf_index"),
            tree_size=_stored_position(d, "tree_size"),
            is_stub=bool(d.get("is_stub", False)),
        )


@dataclass
class CheckpointRecord:
    """A signed snapshot of one log's MMR peak set at ``mmr_size``.

    ``signature`` covers the signing body (every field below except
    ``signature`` and ``witnesses``, serialised as deterministic JSON).
    ``witnesses`` is populated after registration with one or more
    Transparency Services.
    """

    v: int
    kind: str
    log_id: str
    mmr_size: int
    root: str  # hex: root_from_peaks at mmr_size (32B)
    prev_size: int  # 0 for the first checkpoint
    prev_root: str  # hex root at prev_size; empty string for the first checkpoint
    key_id: str  # signer's key id; doubles as peer id in a multi-peer deployment
    timestamp: str  # ISO 8601 UTC
    signature: str  # hex signature (Ed25519 by default, see checkpoint.emit.Signer) over signing_body
    witnesses: list[WitnessRecord] = field(default_factory=list)

    def signing_body(self) -> str:
        """Canonical JSON over the fields covered by the signature."""
        body = {
            "v": self.v,
            "kind": self.kind,
            "log_id": self.log_id,
            "mmr_size": self.mmr_size,
            "root": self.root,
            "prev_size": self.prev_size,
            "prev_root": self.prev_root,
            "key_id": self.key_id,
            "timestamp": self.timestamp,
        }
        return json.dumps(body, sort_keys=True, separators=(",", ":"))

    def digest(self) -> str:
        """64-char lowercase hex: sha256 of the signing body (UTF-8 encoded).

        This is what gets registered with the Transparency Service.
        """
        return sha256(self.signing_body().encode()).hex()

    def entry_digest(self) -> str:
        """64-char lowercase hex: sha256 of the FULL persisted entry --
        ``to_dict()`` (signing body, ``signature``, and ``witnesses`` alike),
        canonical JSON, ``sort_keys=True``.

        This -- not ``digest()`` -- is the value the checkpoint's own ledger
        stamp commits to the MMR as (see ``capsule_emit.witness
        ._persist_checkpoint_stamp``): the stamp's leaf must cover the entry
        AS PERSISTED, including ``witnesses``, so that flipping or deleting a
        byte in a persisted stamp's ``witnesses`` changes this leaf and
        breaks the covering checkpoint's root. ``digest()`` deliberately
        excludes ``signature``/``witnesses`` (it is the value the signature
        itself covers, and what is registered with the TS) and stays
        unchanged for that purpose.
        """
        body = json.dumps(self.to_dict(), sort_keys=True, separators=(",", ":"))
        return sha256(body.encode()).hex()

    def grade(
        self,
        *,
        ts_pubkey_pem: bytes | str | None = None,
        checkpoint_cose: bytes | None = None,
        profile: str = "default",
    ) -> Grade:
        """Check the statement's signature first when passing
        ``checkpoint_cose``: it is not checked here.

        This checkpoint's ladder position: ``WITNESSED`` once any-of
        ``witnesses`` holds at least one REAL (non-stub) stamp that ALSO
        verifies as an authentic, checkpoint-bound TS Receipt via
        :func:`verify_witness_stamp_offline` -- not merely present in the
        list, and not a stub. A file-level forger who hand-appends a
        fabricated ``WitnessRecord`` (no real Transparency Service ever
        contacted) grades ``SELF_ATTESTED``: presence in ``witnesses`` alone
        no longer counts as "valid stamp" (closes the gap where
        presence-equals-success is a produce-side invariant that does not
        bind a file-level reader).
        Any-of semantics are unchanged (§2a.3): the first VALID, non-stub
        stamp flips the grade; additional stamps, valid or not, never gate
        it.

        Stub-sourced records (``is_stub=True``, ``CAPSULE_WITNESS=stub``)
        are excluded from this any-of explicitly, by design -- not merely
        as an incidental effect of their placeholder ``receipt_b64`` failing
        COSE-shape verification. The stub proves the mechanics work, never
        that a third party saw anything; a future
        real COSE-wire stub encoding that happened to parse structurally
        must still never grade WITNESSED.

        Without ``ts_pubkey_pem``, a stamp confirms structural +
        checkpoint-binding authenticity only, which is not enough to grade
        WITNESSED -- see :func:`verify_witness_stamp_offline` for exactly what
        each tier does and does not prove. Pass a caller-pinned/cached TS
        public key for the full identity-bound guarantee; no witness has a
        built-in key. A ``scrapi+`` stamp also needs ``checkpoint_cose`` (with
        the log's ``profile``), the signed statement its service logged.

        Two rungs here is correct, not a truncated ladder: the CLL ladder
        has three (self-attested / witnessed / countersigned), but
        ``countersigned`` is a receipt-level property produced by a
        counterparty/operator's countersign path over an already-issued
        receipt -- a fact about a receipt, not about a checkpoint -- so it
        has no representation on a `CheckpointRecord`'s own grade. A caller
        wanting the third rung reads it off the countersigned receipt
        directly, not off this method.
        """
        return (
            Grade.WITNESSED
            if any(
                not w.is_stub
                and verify_witness_stamp_offline(
                    self, w, ts_pubkey_pem=ts_pubkey_pem, checkpoint_cose=checkpoint_cose, profile=profile
                )[0]
                for w in self.witnesses
            )
            else Grade.SELF_ATTESTED
        )

    def to_dict(self) -> dict:
        d = {
            "v": self.v,
            "kind": self.kind,
            "log_id": self.log_id,
            "mmr_size": self.mmr_size,
            "root": self.root,
            "prev_size": self.prev_size,
            "prev_root": self.prev_root,
            "key_id": self.key_id,
            "timestamp": self.timestamp,
            "signature": self.signature,
        }
        if self.witnesses:
            d["witnesses"] = [w.to_dict() for w in self.witnesses]
        return d

    @classmethod
    def from_dict(cls, d: dict) -> CheckpointRecord:
        witnesses = [WitnessRecord.from_dict(w) for w in d.get("witnesses", [])]
        return cls(
            v=int(d["v"]),
            kind=d["kind"],
            log_id=d["log_id"],
            mmr_size=int(d["mmr_size"]),
            root=d["root"],
            prev_size=int(d["prev_size"]),
            prev_root=d.get("prev_root", ""),
            key_id=d["key_id"],
            timestamp=d["timestamp"],
            signature=d["signature"],
            witnesses=witnesses,
        )


# -- signing / verification --------------------------------------------------


def _root_hex(mmr: MmrLedger, size: int) -> str:
    from . import core

    return core.root_from_peaks(mmr.peak_hashes_at(size)).hex()


def emit_checkpoint(
    mmr: MmrLedger,
    signer: Signer,
    *,
    log_id: str,
    prev: CheckpointRecord | None = None,
    timestamp: str | None = None,
) -> CheckpointRecord:
    """Build and sign a checkpoint from ``mmr``'s current state for ``log_id``.

    ``prev`` is the previous checkpoint for this same ``log_id`` (for
    monotonicity + rollback detection). ``timestamp`` overrides the current
    UTC time (for deterministic tests). The default is whole-second UTC with
    no fraction (``2026-10-01T23:04:00Z``): the checkpoint's COSE
    ``issued_at``, in the one RFC 3339 form every verifier accepts (the
    TypeScript one refuses a trailing-zero fraction).

    Raises ``RollbackError`` if the MMR is inconsistent with ``prev``, or
    ``CheckpointError`` if ``prev`` belongs to a different log.
    """
    if timestamp is None:
        from datetime import datetime, timezone

        timestamp = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    current_size = mmr.size()
    if current_size == 0:
        raise CheckpointError("cannot checkpoint an empty MMR (no leaves appended yet)")

    prev_size = 0
    prev_root = ""

    if prev is not None:
        if prev.log_id != log_id:
            raise CheckpointError(
                f"prev checkpoint belongs to log_id={prev.log_id!r}, not {log_id!r}"
            )
        # Equal sizes are a heartbeat: CLL -02 lets a producer with no new
        # entries cut a checkpoint whose log_size equals its prev_size.
        if current_size < prev.mmr_size:
            raise RollbackError(
                f"MMR size {current_size} is less than previous checkpoint size "
                f"{prev.mmr_size} -- monotonicity violated"
            )
        # Rollback detection: the current MMR's root at prev_size must match.
        actual_prev_root = _root_hex(mmr, prev.mmr_size)
        adopt = getattr(mmr, "adopt_leaf_format", None)
        if actual_prev_root != prev.root and adopt is not None:
            # A log checkpointed with the other leaf format is not mutated:
            # continue it in the format that gives the recorded root.
            try:
                adopt(prev.mmr_size, prev.root)
                actual_prev_root = _root_hex(mmr, prev.mmr_size)
            except core.IntegrityError:
                pass
        if actual_prev_root != prev.root:
            raise RollbackError(
                f"MMR root at prev_size={prev.mmr_size} is {actual_prev_root!r} "
                f"but prior checkpoint recorded {prev.root!r} -- log has been mutated"
            )
        prev_size = prev.mmr_size
        prev_root = prev.root

    root_hex = _root_hex(mmr, current_size)

    # Build unsigned record so we can compute the signing body.
    cp = CheckpointRecord(
        v=1,
        kind="mmr_checkpoint",
        log_id=log_id,
        mmr_size=current_size,
        root=root_hex,
        prev_size=prev_size,
        prev_root=prev_root,
        key_id=signer.key_id,
        timestamp=timestamp,
        signature="",
    )
    sig = signer.sign(cp.digest())
    cp.signature = sig
    return cp


def verify_checkpoint_signature(cp: CheckpointRecord, signer: Signer) -> bool:
    """Recompute and compare the checkpoint's signature. Raises only HashFailureError."""
    try:
        expected = signer.sign(cp.digest())
        return cp.signature == expected
    except HashFailureError:
        raise
    except Exception:
        return False


def verify_checkpoint_signature_offline(cp: CheckpointRecord, *, trusted_keys=None, profile: str = "default") -> bool:
    """Verify ``cp.signature`` using ONLY ``cp`` itself -- no ``Signer``
    object, no private key, no network.

    ``verify_checkpoint_signature`` above needs a live ``Signer`` capable of
    reproducing the signature -- i.e. the producer's own private key (or the
    persisted key file). That is fine for the producer's own round-trip
    check, but useless to a stranger who holds only a built ``bundle()``
    (item 14): the whole reason the checkpoint signer moved to a persisted
    Ed25519 identity (`o16-14-precond-checkpoint-signer`) was so bundles
    handed to strangers could be verified. This function is that offline
    check: it reconstructs the Ed25519 public key straight from ``cp.key_id``
    (the raw public key, hex-encoded -- same convention as
    ``capsule_emit.signing.verify_capsule_signature`` for capsule content)
    and verifies ``cp.signature`` over ``cp.digest()``. It proves "the holder
    of this key signed this exact checkpoint"; it does NOT prove who that key
    belongs to -- same caveat as capsule-content signature verification.

    A checkpoint signed by a non-Ed25519 ``Signer`` (e.g. the retired
    in-process HMAC ``witness._AutoSigner``, whose ``key_id`` is an arbitrary
    label, not a public key) correctly fails here rather than false-passing.
    Raises only HashFailureError (the platform hash failed); any malformed
    input is a verification failure.

    **``trusted_keys``** (default ``None``: everything above) are
    :class:`~cll.checkpoint.sigprofile.TrustedKey` values the caller trusts,
    Ed25519 or ML-DSA-65/-87. The record verifies when one of them, trusted for
    ``cp.log_id``, has ``cp.key_id`` as its identifier (the raw key for
    Ed25519, the COSE Key Thumbprint for ML-DSA) and its algorithm's signature
    over ``cp.digest()`` is ``cp.signature``. An empty sequence trusts nothing.

    **``profile``** (default ``"default"``; ``"cnsa2"`` for CNSA 2.0, anything
    else ``ValueError``, checked first) is the -03 signature profile. Under
    ``"cnsa2"`` only an ML-DSA-87 key in ``trusted_keys`` verifies a record,
    named by its SHA-384 thumbprint, over a SHA-384 tree (``root`` and
    ``prev_root`` 48 bytes); with ``trusted_keys`` left as ``None`` nothing
    verifies, since the Ed25519 key a ``key_id`` carries is not a CNSA 2.0 key.
    """
    from .sigprofile import check_profile

    check_profile(profile)
    if trusted_keys is not None:
        from .sigprofile import select_key, verify_record_signature

        try:
            key = select_key(trusted_keys, cp.log_id, cp.key_id, profile)
            return key is not None and verify_record_signature(cp, key, profile)
        except HashFailureError:
            raise
        except Exception:
            return False
    if profile != "default":
        return False

    from ..ed25519 import verify

    try:
        return verify(bytes.fromhex(cp.key_id), cp.digest().encode("ascii"), bytes.fromhex(cp.signature))
    except HashFailureError:
        raise
    except Exception:
        return False


def verify_checkpoint_consistency(
    prev: CheckpointRecord, current: CheckpointRecord, mmr: MmrLedger
) -> bool:
    """Check that ``current`` extends ``prev`` (same ``log_id``) without rollback.
    A heartbeat (``current.mmr_size == prev.mmr_size``) extends it by nothing
    and must repeat its root.

    ``current.prev_root`` must be ``prev.root``. Recomputes the MMR's root at
    ``prev.mmr_size`` from the live node store and compares it against
    ``current.prev_root``. A mutated or rolled-back log produces a different
    root.
    """
    try:
        if current.log_id != prev.log_id:
            return False
        if current.prev_size != prev.mmr_size or current.prev_root != prev.root:
            return False
        if current.mmr_size < prev.mmr_size:
            return False
        if current.mmr_size == prev.mmr_size and current.root != current.prev_root:
            return False
        actual = _root_hex(mmr, prev.mmr_size)
        return actual == current.prev_root
    except HashFailureError:
        raise
    except Exception:
        return False


# -- TS registration -----------------------------------------------------


#: The witness-host's canonical checkpoint route (single-host ruling,
#: 2026-08-27): a TS that speaks the CLL checkpoint wire shape directly and
#: verifies the checkpoint's OWN signature server-side before counter-signing
#: -- strictly more verification than the plain-digest ``/register``
#: (``/v1/digest`` legacy alias) route, which treats the checkpoint's digest
#: as an opaque capsule_id. This is the ONLY route :func:`register_checkpoint`
#: ever calls -- see the module's default-emit no-egress guarantee
#: (``tests/test_witness_no_egress_to_register.py``): the default checkpoint
#: path must never touch ``/register``, mirroring the existing "default emit
#: never imports the checkpoint subpackage" layer-0 discipline.
_CHECKPOINT_ROUTE = "/checkpoints"


def _continuity_refusal(body: str, message: str) -> WitnessContinuityRefused | None:
    """Parse a witness's 409 body (``{"detail": {"error", "last_accepted_mmr_size",
    "last_accepted_root", "code"?}}``) into :class:`WitnessContinuityRefused`;
    ``None`` if it is not that shape."""
    try:
        detail = json.loads(body).get("detail")
        size = detail["last_accepted_mmr_size"]
        root = detail["last_accepted_root"]
    except (ValueError, AttributeError, KeyError, TypeError):
        return None
    if not isinstance(size, int) or isinstance(size, bool) or not isinstance(root, str):
        return None
    code = detail.get("code")
    return WitnessContinuityRefused(
        message,
        last_accepted_mmr_size=size,
        last_accepted_root=root,
        code=code if isinstance(code, str) else None,
    )


def register_checkpoint(
    checkpoint_cose: bytes,
    ts_url: str,
    *,
    timeout: float = 30.0,
    checkpoint_keys: Sequence[TrustedKey] | None = None,
    profile: str = "default",
) -> WitnessRecord:
    """POST a COSE-wire checkpoint statement to ``ts_url/checkpoints`` and
    return a WitnessRecord.

    ``checkpoint_cose`` is the COSE_Sign1 (CBOR tag 18) bytes produced by
    ``capsule_emit.checkpoint.cose_wire.checkpoint_to_cose`` -- the ONLY
    shape this route accepts (single-host witness ruling, 2026-08-27,
    aligned to the COSE wire form, superseding the earlier plain-JSON
    ``CheckpointRecord`` body). The witness-host route
    independently decodes and verifies this envelope (via scitt-cose) before
    ever counter-signing it -- never ``/register`` (the opt-in, plain-digest
    route; see ``_CHECKPOINT_ROUTE``). The TS returns a COSE Receipt over the
    checkpoint's digest, proving that this checkpoint was seen by the TS at
    some point in its log. This is called automatically once a checkpoint
    comes due on the default ``emit()`` path (see ``capsule_emit.witness``,
    which builds ``checkpoint_cose`` via ``checkpoint_to_cose`` while the
    live MMR and signer are both still in scope); a caller driving the
    checkpoint layer directly may also call it explicitly with its own
    ``checkpoint_to_cose()`` output.

    ``ts_url`` is the witness the caller chose: the request goes to exactly
    that URL (never rewritten), and it is recorded on the returned
    ``WitnessRecord``. There is no default.

    ``checkpoint_keys`` are public keys that sign this log's checkpoints. For
    an ML-DSA statement, the one matching its log, algorithm and ``kid`` is
    sent in the optional ``Checkpoint-Key`` request header
    (:func:`~cll.checkpoint.cose_wire.checkpoint_key_header`), which a witness
    holding no key for the log needs; the header is not forwarded across a
    redirect. An Ed25519 statement, or no matching key, sends no header. The
    statement itself is not verified here.

    ``profile`` (default ``"default"``; ``"cnsa2"`` for CNSA 2.0, anything else
    ``ValueError`` before any request) names the signature profile the key's
    ``kid`` is matched under: a CNSA 2.0 statement's SHA-384 thumbprint only
    matches under ``"cnsa2"``.
    """
    from .cose_wire import CLL_CHECKPOINT_CONTENT_TYPE, checkpoint_key_header
    from .sigprofile import check_profile

    check_profile(profile)
    url = ts_url.rstrip("/") + _CHECKPOINT_ROUTE
    req = urllib.request.Request(
        url,
        data=checkpoint_cose,
        method="POST",
        headers={"Content-Type": CLL_CHECKPOINT_CONTENT_TYPE, "Accept": "application/json"},
    )
    keys = None if checkpoint_keys is None else tuple(checkpoint_keys)
    for name, value in checkpoint_key_header(checkpoint_cose, keys, profile).items():
        req.add_unredirected_header(name, value)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = json.loads(resp.read())
    except urllib.error.HTTPError as exc:
        detail = exc.read().decode(errors="replace")
        message = f"TS returned HTTP {exc.code}: {detail}"
        if exc.code == 409:
            refused = _continuity_refusal(detail, message)
            if refused is not None:
                raise refused from exc
        raise CheckpointError(message) from exc

    return WitnessRecord(
        ts_url=ts_url,
        entry_hash=body["entry_hash"],
        receipt_b64=body["receipt_b64"],
        leaf_index=int(body["leaf_index"]),
        tree_size=int(body["tree_size"]),
    )


#: The (non-)URL recorded on a stub-produced ``WitnessRecord`` when the
#: caller supplies none -- never dialled, a plain label.
STUB_TS_URL = "stub://local"

#: The normative stub marker's name, now defined by the CLL I-D
#: (draft-mih-scitt-checkpointed-local-log-00, "Stub Countersignatures"):
#: a stub countersignature's COSE protected header MUST carry the parameter
#: ``cll-stub`` (label TBD1, pending IANA assignment) with value ``true``,
#: and MUST list that label in ``crit`` ({{Section 3.1 of RFC9052}}) -- a
#: verifier that recognizes it treats the countersignature as conferring no
#: witnessing; one that doesn't rejects it under ``crit`` processing. Either
#: way the result is unwitnessed, never witnessed, which is exactly
#: ``CheckpointRecord.grade()``'s stub exclusion below.
#:
#: capsule-emit does not yet speak real COSE for stub receipts -- that lands
#: with separate COSE-wire work -- so :func:`register_checkpoint_stub`'s
#: ``receipt_b64`` is still a JSON placeholder, not a COSE_Sign1
#: countersignature. It is built to be forward-compatible with the spec
#: now that the marker's name and value are fixed: the same key
#: (``STUB_MARKER`` == ``"cll-stub"``), the same value (``true``), and a
#: ``crit``-shaped list naming it -- so when the wire format lands, only the
#: encoding (JSON -> COSE protected header) changes, not the marker itself.
STUB_MARKER = "cll-stub"


def register_checkpoint_stub(cp: CheckpointRecord, ts_url: str | None = None) -> WitnessRecord:
    """Build a :class:`WitnessRecord` for ``cp`` via the in-process stub
    witness -- zero network, exercises the identical call shape a real
    ``register_checkpoint`` call would (same return type, same fields) so a
    caller (or test) driving the stub path runs the real code, not a mock.

    Never contacts ``ts_url`` -- it is recorded on the returned
    ``WitnessRecord`` purely as a label (``STUB_TS_URL`` when omitted), the
    same way a real TS URL is recorded, so ``status``/rendering code needs no
    special case to display it. ``is_stub=True`` is always set; grading
    (:meth:`CheckpointRecord.grade`) excludes stub records from the
    witnessed any-of, so a checkpoint registered only via this function stays
    ``Grade.SELF_ATTESTED``: the grade never leaves self-attested.
    """
    digest = cp.digest()
    entry_hash = sha256(bytes.fromhex(digest)).hex()
    stub_receipt = json.dumps(
        {
            STUB_MARKER: True,
            "crit": [STUB_MARKER],
            "note": "not a real COSE Receipt -- CAPSULE_WITNESS=stub was set; "
            "this checkpoint was never sent to a Transparency Service",
            "digest": digest,
        },
        sort_keys=True,
    ).encode()
    import base64

    return WitnessRecord(
        ts_url=ts_url or STUB_TS_URL,
        entry_hash=entry_hash,
        receipt_b64=base64.b64encode(stub_receipt).decode(),
        leaf_index=-1,
        tree_size=-1,
        is_stub=True,
    )


def _fetch_ts_authority_pubkey(ts_base_url: str, *, timeout: float = 15.0) -> bytes:
    """Fetch the raw 32-byte Ed25519 public key from the TS authority-pubkey endpoint."""
    url = ts_base_url.rstrip("/") + "/anchor/authority-pubkey"
    req = urllib.request.Request(url, headers={"Accept": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        body = json.loads(resp.read())
    hex_key = body["pubkey_hex"]
    return bytes.fromhex(hex_key)


def _raw_ed25519_to_pem(raw: bytes) -> bytes:
    """Convert a raw 32-byte Ed25519 public key to SubjectPublicKeyInfo PEM."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    key = Ed25519PublicKey.from_public_bytes(raw)
    return key.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)


def verify_receipt_offline(
    witness: WitnessRecord,
    *,
    ts_pubkey_pem: bytes | str | None = None,
    ts_base_url: str | None = None,
    timeout: float = 15.0,
) -> tuple[bool, list[str]]:
    """Verify a COSE Receipt offline (no network unless the pubkey must be fetched).

    Provide exactly one of ``ts_pubkey_pem`` (cached PEM bytes/str) or
    ``ts_base_url`` (fetches the key once; requires network and the
    ``cryptography`` package). Returns ``(ok, errors)`` -- never raises.
    """
    try:
        import scitt_cose  # noqa: F401

        from ..ed25519 import verify_receipt
    except ImportError:
        return False, ["scitt-cose is not installed; run: pip install 'capsule-emit[checkpoint]'"]

    try:
        import base64

        if ts_pubkey_pem is None:
            if ts_base_url is None:
                ts_base_url = witness.ts_url
            raw = _fetch_ts_authority_pubkey(ts_base_url, timeout=timeout)
            ts_pubkey_pem = _raw_ed25519_to_pem(raw)

        receipt_bytes = base64.b64decode(witness.receipt_b64)
        result = verify_receipt(
            receipt_bytes,
            leaf_entry_hex=witness.entry_hash,
            log_public_key_pem=ts_pubkey_pem,
        )
        return result.ok, result.errors
    except Exception as exc:
        return False, [str(exc)]


_structural_probe_pubkey_pem_cache: bytes | None = None


def _structural_probe_pubkey_pem() -> bytes:
    """A syntactically valid Ed25519 public key PEM, generated once per
    process and cached -- NOT a trust anchor, never used to accept a
    signature as authentic. Used only to drive ``scitt_cose.verify_receipt``
    far enough to reconstruct the inclusion proof's root (a purely
    structural, key-independent step that happens before the signature
    check) so :func:`verify_witness_stamp_offline` can tell "this receipt is
    garbage" apart from "this receipt is a well-formed Receipt shape, just
    not checked against a trusted signer" without reimplementing COSE
    decoding here.
    """
    global _structural_probe_pubkey_pem_cache
    if _structural_probe_pubkey_pem_cache is None:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

        public_key = Ed25519PrivateKey.generate().public_key()
        _structural_probe_pubkey_pem_cache = public_key.public_bytes(
            Encoding.PEM, PublicFormat.SubjectPublicKeyInfo
        )
    return _structural_probe_pubkey_pem_cache


def _is_scrapi(witness: object) -> bool:
    ts_url = getattr(witness, "ts_url", None)
    return isinstance(ts_url, str) and ts_url.lower().startswith("scrapi+")


def _statement_entry(cp: CheckpointRecord, statement: bytes, profile: str) -> str | None:
    """SHA-256 of the entry a SCRAPI service logs for ``statement``, or
    ``None`` when ``statement`` does not state the checkpoint ``cp``. Its
    signature is not checked here."""
    import cbor2

    from .cose_wire import _decode_claims, _verified_fields
    from .scrapi import entry_statement

    try:
        entry = entry_statement(statement)
        protected_bytes, _, payload, _ = cbor2.loads(entry).value
        fields = _verified_fields(entry, payload)
        kid = cbor2.loads(protected_bytes)[4]
        stated = _decode_claims(
            payload,
            issuer=fields["issuer"],
            subject=fields["subject"],
            key_id=kid.hex(),
            ml_dsa=fields["checkpoint_alg"] in (-49, -50),
            ordered=False,
            profile=profile,
        )
    except HashFailureError:
        raise
    except Exception:  # noqa: BLE001 -- unreadable states no checkpoint
        return None
    # the digest covers every signed member, ``v`` and ``kind`` included
    if stated.to_checkpoint_record().digest() != cp.digest():
        return None
    return sha256(entry).hex()


def _position_errors(witness: WitnessRecord, result: object) -> list[str]:
    """Why a position ``witness`` states differs from the inclusion proof's,
    empty when every stated one matches (draft -07, Stored Receipt Record)."""
    for name in ("leaf_index", "tree_size"):
        stated = getattr(witness, name)
        proven = getattr(result, name)
        if stated is None:
            continue
        if type(stated) is not int or stated < 0:  # not a bool, a float or text
            return [f"witness.{name} is not an unsigned integer"]
        if stated != proven:
            carried = "carries none" if proven is None else f"says {proven}"
            return [f"witness.{name} is {stated}, but the receipt's inclusion proof {carried}"]
    return []


def verify_witness_stamp_tristate(
    cp: CheckpointRecord,
    witness: WitnessRecord,
    *,
    ts_pubkey_pem: bytes | str | None = None,
    checkpoint_cose: bytes | None = None,
    profile: str = "default",
) -> tuple[StampVerdict, list[str]]:
    """Verify one witness stamp against ``cp``, returning the THREE-STATE
    verdict -- raises only HashFailureError. This is the
    finer-grained sibling of :func:`verify_witness_stamp_offline` (which
    collapses to a ``bool`` for ``grade()``'s two-rung ladder, correctly --
    see ``CheckpointRecord.grade``'s docstring). Callers that must decide
    whether an unverifiable stamp is FATAL to a hand-to-a-stranger artifact
    (``capsule_emit.bundle.verify_bundle``, ``capsule_emit.disclose
    .verify_disclosure``) need this distinction; ``grade()`` does not, since
    both non-WITNESSED states already mean SELF_ATTESTED to it.

    Always (no key needed): the stamp must be BOUND to this exact
    checkpoint, so a stamp copied or replayed from a different checkpoint is
    rejected. The leaf the Receipt proves comes from the checkpoint, and
    ``witness.entry_hash``, when stated, must equal it. A ``cll`` witness
    logs ``sha256(bytes.fromhex(cp.digest()))``. A ``scrapi+`` witness logs
    the signed statement, so ``checkpoint_cose`` (with the log's ``profile``)
    is needed; without it the stamp is not checked
    (:attr:`StampVerdict.UNVERIFIED`). A ``scrapi+`` record whose
    ``entry_hash`` is the hash of the checkpoint digest is an older form that
    cannot be bound; it is UNVERIFIED too. And ``receipt_b64``
    must decode as a structurally valid COSE Receipt (RFC 9942 /
    draft-ietf-cose-merkle-tree-proofs) whose inclusion proof reconstructs a
    Merkle root for that entry_hash (via a key-independent probe -- see
    :func:`_structural_probe_pubkey_pem`). A hand-fabricated stamp (garbage
    ``receipt_b64``, wrong ``entry_hash`` -- exactly what a file-level
    forger who never talked to a real Transparency Service would write)
    fails here, returning :attr:`StampVerdict.INVALID` regardless of
    pinning -- these are hygiene failures, not identity-ambiguity ones. So
    does a ``scrapi+`` record whose ``leaf_index`` or ``tree_size``, when
    stated, differs from the inclusion proof's.

    Check the statement's signature first: ``checkpoint_cose`` is read for
    what it states, and its signature is not checked here
    (:func:`~cll.checkpoint.bundle.verify_bundle_log_integrity` does).

    Structural validity alone is deliberately NOT enough to grade
    :attr:`StampVerdict.WITNESSED` -- root reconstruction is key-independent,
    so a *sophisticated* forger with the public ``scitt_cose.build_receipt``
    can mint a well-formed receipt over the correct ``entry_hash`` signed
    with a key of their own choosing (no producer or TS key needed), one
    level up from the garbage-bytes forger above. Three states resolve that,
    not two (supersedes an earlier two-state collapse that reported this
    same case as an unqualified failure -- fatal to a bundle when the ts_url
    happened to be unpinned, which false-accused every self-hosted/
    zero-egress TS deployment, indistinguishable at
    the wire from this forger):

    With ``ts_pubkey_pem`` (a caller-pinned/cached TS public key): the TS
    is KNOWN. The
    Receipt's COSE_Sign1 signature is checked under that specific key --
    verifies -> :attr:`StampVerdict.WITNESSED` (the full identity-bound
    guarantee); fails -> :attr:`StampVerdict.INVALID` (a KNOWN TS's
    signature not matching is forgery, not ambiguity).

    Without a pin, whatever the ``ts_url``: the TS is UNKNOWN (no witness
    has a built-in key) -- this
    function proves only that the stamp is a genuine, checkpoint-bound
    Receipt SHAPE, not a fabrication; it does NOT and cannot prove which
    Transparency Service produced it. That is :attr:`StampVerdict.UNVERIFIED`,
    not :attr:`StampVerdict.INVALID` -- a caller-supplied pin (or
    registering with the pinned default witness) upgrades it to the
    stronger guarantee; nothing about the shape being merely unverifiable
    justifies treating it as forged.
    """
    verdict, errors = _stamp_verdict(
        cp, witness, ts_pubkey_pem=ts_pubkey_pem, checkpoint_cose=checkpoint_cose, profile=profile
    )
    if verdict is StampVerdict.INVALID and _is_scrapi(witness):
        errors = [*errors[:-1], f"{errors[-1]}. It doesn't count as a witness."]
    return verdict, errors


def _stamp_verdict(
    cp: CheckpointRecord,
    witness: WitnessRecord,
    *,
    ts_pubkey_pem: bytes | str | None = None,
    checkpoint_cose: bytes | None = None,
    profile: str = "default",
) -> tuple[StampVerdict, list[str]]:
    import base64

    try:
        expected_entry_hash = sha256(bytes.fromhex(cp.digest())).hex()
    except HashFailureError:
        raise
    except Exception as exc:
        return StampVerdict.INVALID, [f"checkpoint digest could not be computed: {exc}"]
    if not isinstance(witness.ts_url, str):
        return StampVerdict.INVALID, ["witness.ts_url is not text"]
    if _is_scrapi(witness):
        if witness.entry_hash == expected_entry_hash:
            return StampVerdict.UNVERIFIED, [
                f"witnessed by {witness.ts_url} in an older record form: entry_hash is the "
                "hash of the checkpoint digest, not of the statement the service logged — "
                "not counted as a witness"
            ]
        if checkpoint_cose is None:
            return StampVerdict.UNVERIFIED, [
                f"witnessed by {witness.ts_url}, checkpoint statement not available — "
                "unverified stamp"
            ]
        leaf = _statement_entry(cp, checkpoint_cose, profile)
        if leaf is None:
            return StampVerdict.INVALID, [
                "the checkpoint statement does not state this checkpoint -- "
                "stamp is not bound to this checkpoint"
            ]
        if witness.entry_hash not in (None, leaf):
            return StampVerdict.INVALID, [
                "witness.entry_hash does not match this checkpoint's statement -- "
                "stamp is not bound to this checkpoint"
            ]
    else:
        leaf = expected_entry_hash
        if witness.entry_hash not in (None, leaf):
            return StampVerdict.INVALID, [
                "witness.entry_hash does not match this checkpoint's digest -- "
                "stamp is not bound to this checkpoint"
            ]

    try:
        receipt_bytes = base64.b64decode(witness.receipt_b64, validate=True)
    except Exception as exc:
        return StampVerdict.INVALID, [f"receipt_b64 is not valid base64: {exc}"]

    try:
        import scitt_cose  # noqa: F401

        from ..ed25519 import verify_receipt
    except ImportError:
        return StampVerdict.INVALID, [
            "scitt-cose is not installed; run: pip install 'capsule-emit[checkpoint]'"
        ]

    if ts_pubkey_pem is not None:
        try:
            result = verify_receipt(
                receipt_bytes, leaf_entry_hex=leaf, log_public_key_pem=ts_pubkey_pem
            )
        except Exception as exc:
            return StampVerdict.INVALID, [f"receipt could not be evaluated: {exc}"]
        if result.ok:
            if _is_scrapi(witness) and (mismatch := _position_errors(witness, result)):
                return StampVerdict.INVALID, mismatch
            return StampVerdict.WITNESSED, []
        return StampVerdict.INVALID, (
            list(result.errors) or ["receipt signature does not verify under the pinned/supplied key"]
        )

    try:
        probe = verify_receipt(
            receipt_bytes,
            leaf_entry_hex=leaf,
            log_public_key_pem=_structural_probe_pubkey_pem(),
        )
    except Exception as exc:
        return StampVerdict.INVALID, [f"receipt could not be evaluated: {exc}"]
    # scitt-cose names the failure stage: "signature" means a proof rebuilt a
    # root for this entry_hash and only the (random-key) signature check
    # failed, i.e. a well-formed receipt from an unknown key. Anything else is
    # malformed.
    if probe.failed_at != "signature":
        return StampVerdict.INVALID, [
            "receipt is not a structurally valid COSE Receipt bound to this checkpoint"
        ] + list(probe.errors)
    if _is_scrapi(witness) and (mismatch := _position_errors(witness, probe)):
        return StampVerdict.INVALID, mismatch
    return StampVerdict.UNVERIFIED, [
        f"witnessed by {witness.ts_url}, pin not supplied — unverified stamp"
    ]


def verify_witness_stamp_offline(
    cp: CheckpointRecord,
    witness: WitnessRecord,
    *,
    ts_pubkey_pem: bytes | str | None = None,
    checkpoint_cose: bytes | None = None,
    profile: str = "default",
) -> tuple[bool, list[str]]:
    """Verify one witness stamp is a cryptographically authentic TS Receipt
    bound to ``cp`` -- raises only HashFailureError. This is the read-side check that
    replaces the presence-only check: ``grade()`` calls this
    (not :func:`verify_witness_stamp_tristate`) because its two-rung ladder
    treats :attr:`StampVerdict.UNVERIFIED` and :attr:`StampVerdict.INVALID`
    identically (both mean SELF_ATTESTED) -- see ``CheckpointRecord.grade``'s
    docstring for why two rungs is correct there. ``capsule_emit.bundle
    .verify_bundle`` and ``capsule_emit.disclose.verify_disclosure`` need
    the finer THREE-STATE distinction (an unpinned witness is not fatal
    evidence; a known witness's failed signature is) and call
    :func:`verify_witness_stamp_tristate` directly instead.

    A thin ``bool`` projection of :func:`verify_witness_stamp_tristate`:
    ``True`` iff :attr:`StampVerdict.WITNESSED`, ``False`` for either
    non-witnessed state. See that function for the full tier documentation.

    Check the statement's signature first: ``checkpoint_cose`` is not checked
    here.
    """
    verdict, errors = verify_witness_stamp_tristate(
        cp, witness, ts_pubkey_pem=ts_pubkey_pem, checkpoint_cose=checkpoint_cose, profile=profile
    )
    return verdict is StampVerdict.WITNESSED, errors
