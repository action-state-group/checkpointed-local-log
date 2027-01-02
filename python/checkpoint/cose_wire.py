# SPDX-License-Identifier: Apache-2.0
"""COSE_Sign1 + CBOR wire form for CLL checkpoints (Decision 1, 2026-08-24).

Decision 1 scopes COSE to the WIRE boundary only, at the two stranger-facing
moments a checkpoint leaves the producer's own process: (a) registering a
checkpoint with a witness, (b) embedding a checkpoint in a ``bundle()``. The
internal dev API and dataclasses (``capsule_emit.checkpoint.emit
.CheckpointRecord`` and friends) are UNTOUCHED and keep their JSON
ergonomics -- this module is a pure translation layer at the wire boundary,
never imported by the internal signing/verification path itself. All
COSE/CBOR machinery is reused from ``scitt_cose`` (boundary rule: no
hand-rolled COSE, no capsule semantics leak into scitt-cose) -- specifically
``scitt_cose.statement`` (the generic SCITT Signed Statement: COSE_Sign1
with a CWT-Claims protected header, RFC 9597) and, transitively,
``scitt_cose.cose_sign1``.

**Field-mapping (Decision 1's mapping ruling -- chosen option: ship this
table, do NOT rename the internal
dataclass fields; ``CheckpointRecord`` stays exactly as it is).** CBOR claim
keys are the CLL I-D §3 spec names (draft-mih-scitt-checkpointed-local-log,
unchanged across -00 and -01 -- the -01 "Changes since -00" section records
this explicitly: no checkpoint claim name was renamed), plain UTF-8 text
keys in the claims map:

============================  ================================================
dev / JSON (CheckpointRecord)  wire / CBOR (this module)
============================  ================================================
``kind`` (``"mmr_checkpoint"``)  ``kind`` -- fixed to ``"cll-checkpoint"`` at
                                translation, never copied from the dev value
``mmr_size``                   ``log_size``
``root`` (hex, bagged fold --   ``commitment`` -- NOT the bagged root: the
  internal fast-path only)       conformant peak-list accumulator
                                (-04: the peak hashes at ``log_size``
                                concatenated, tallest first; -01 wrote
                                ``core.commitment_object``, a canonical CBOR
                                ``[ *bstr ]``, which is still read)
``prev_size``                  ``prev_size``
``prev_root`` (hex, ``""`` for  ``prev_commitment`` -- same peak-list
  the first checkpoint)          encoding at ``prev_size``, empty bstr for
                                the first checkpoint
``timestamp`` (ISO 8601 str)   ``issued_at`` (ISO 8601 str, unchanged --
                                confirmed against the I-D's CDDL as ``tstr``
                                per RFC3339 (-00 §3, unchanged in -01); this
                                table's first draft predated -00 landing and
                                called the type unconfirmed, which is now
                                resolved)
``log_id``                     CWT ``iss`` (claim 1) -- moves off a plaintext
                                field onto the SIGNED protected header
``log_id``                     CWT ``sub`` (claim 2) = ``log_id``, the same value
                                in every checkpoint of the log (-02 MUST NOT
                                vary per checkpoint), also signed
``key_id`` (hex)                COSE ``kid`` (protected header label 4, raw
                                32 bytes) -- same convention as the #107
                                producer-envelope profile
``signature``                  N/A -- superseded by the COSE_Sign1 envelope's
                                own signature over the claims map; the JSON
                                Ed25519 signature is over a *different*
                                message (the JSON signing_body) and is never
                                carried inside the CBOR claims
``CheckpointConfig.cadence_seconds``  ``cadence`` (optional, integer seconds)
============================  ================================================

**`iss`/`sub` semantics.** The I-D says CWT `iss` identifies the *producer* and
`sub` the *log*, and that `sub` MUST NOT vary per checkpoint. This module puts
``log_id`` on both: one log, one signing identity. The decoder also accepts the
pre-02 per-checkpoint ``"{log_id}#{mmr_size}"`` form so stored checkpoints keep
verifying; the writer never emits it.

**Commitment shape reconciled with the commitment-interop requirement (2026-08-27).**
``cp.root``/``cp.prev_root`` are this module's OWN internal fold
(``core.root_from_peaks``) -- convenient for a fast scalar comparison, but a
bespoke convention no external MMRIVER-family tool can reproduce (see
``core.commitment_object``'s docstring). The wire form's ``commitment``/
``prev_commitment`` claims therefore carry the CONFORMANT commitment object
instead -- the ordered peak-hash list itself (concatenated since -04, canonical-CBOR-encoded in -01) -- so a
stranger holding only the COSE bytes gets the same accumulator an
independent draft-bryce-cose-receipts-mmr-profile implementation signs.
``root_from_peaks`` is never removed from this module's OWN offline
verification: :func:`verify_checkpoint_cose_offline` recomputes it locally
from the decoded peak list to run ``core.verify_consistency`` -- the peak
list is the wire truth, the bagged root is a value derived FROM it, on both
the encode and decode sides. This means :func:`encode_checkpoint_claims`
now requires the caller to pass the checkpoint's own peak hashes at
``log_size`` (``new_peak_hashes``) and, when ``prev_size > 0``, at
``prev_size`` (``prev_peak_hashes``) -- there is no way to reconstruct
either peak list from ``cp.root``/``cp.prev_root`` alone, only verify a
candidate list against them. ``prev_peak_hashes`` is deliberately NOT
derived from ``consistency_proof.old_peaks`` even though an honest proof's
``old_peaks`` equal it exactly -- see :func:`encode_checkpoint_claims`'s
docstring for why sourcing it from the (possibly forged) proof itself would
make the decode-side consistency check tautological.

**Beyond Decision 1's literal claim-key list: ``consistency_proof``.** This
task's own directive requires the checkpoint's MMR consistency (extension)
proof to travel ON THE WIRE alongside the checkpoint, not just the
``prev_size``/``prev_commitment`` fields -- ruled for by the
checkpoint-aware witness's two-check design: field
equality of ``prev_*`` ALONE accepts a rewritten tree with honest-looking
``prev_*`` fields (the signature covers the lie, since ``prev_root`` is just
a claimed string with nothing forcing it to relate to the actual tree
producing ``root``); a genuine, independently-checkable
:class:`~capsule_emit.checkpoint.core.ConsistencyProof` closes that gap.
This is flagged here explicitly as an ADDITION beyond the base ticket's
field list, not smoothed over as if it were always part of it. See
:func:`verify_checkpoint_cose_offline`'s docstring for exactly what a
passing consistency proof does and does not establish (anti-REWRITE, not
anti-FORK -- same honest caveat as ``capsule_emit.bundle.verify_bundle``
and ``scitt_cose.cll.verify_checkpoint_chain``).

**Signing.** Building the COSE envelope needs the SIGNER's private key
material (to construct a real, cross-verifiable COSE_Sign1 -- unlike the
internal JSON path's ``checkpoint.emit.Signer`` protocol, which only ever
sees a bare ``sign(digest_hex) -> str``). This module therefore takes the
richer ``capsule_emit.signing.Signer`` directly (the same persisted Ed25519
:class:`~capsule_emit.signing.LocalKeypairSigner` #84 already made the
checkpoint path's default, via ``witness._PersistedCheckpointSigner`` --
never HMAC), duck-typing its ``sign_cose_statement`` capability the same way
``capsule_emit.signing.sign_producer_envelope`` duck-types ``sign_envelope``
for the #107 profile.

**Verification is fully offline and self-contained**, same trust model as
``checkpoint.emit.verify_checkpoint_signature_offline``: the signing key is
read straight from the envelope's own ``kid``, so a stranger holding only
the COSE bytes (no registry, no live MMR reader) can check both the
signature and, if present, the consistency proof.
"""
from __future__ import annotations

import base64
import re
from contextvars import ContextVar
from dataclasses import dataclass, field
from typing import Sequence

import cbor2

from .errors import HashFailureError
from ..cbor import loads as cbor_loads
from ..cbor import check_structure, strip_unprotected
from .core import MAX_MMR_SIZE, ConsistencyProof, commitment_object, root_from_peaks, verify_consistency
from .core import _find_containing_peak, leaf_count
from .core import peaks as mmr_peaks
from .emit import CheckpointRecord
from .sigprofile import (
    MAX_STATEMENT_BYTES,
    understands_critical,
    ALG_ML_DSA_65,
    ALG_ML_DSA_87,
    TrustedKey,
    accepted,
    check_profile,
    key_fits_alg,
    log_id_of,
    log_hash,
    node_size,
    signature_length,
    verify_signature_profile,
)
from .strictcbor import check_strict, claim_entries

__all__ = [
    "CLL_CHECKPOINT_CONTENT_TYPE",
    "WIRE_KIND",
    "CLAIMS_NOT_DETERMINISTIC",
    "CheckpointOutcomeDetail",
    "checkpoint_outcome_detail",
    "DecodedCheckpointCose",
    "CoseCheckpointVerification",
    "encode_checkpoint_claims",
    "checkpoint_to_cose",
    "verify_checkpoint_cose_offline",
    "checkpoint_outcome",
    "CHECKPOINT_KEY_HEADER",
    "checkpoint_key_header",
]

#: Pending IANA media-type registration -- same "pinned now, exact value
#: confirmed against the registered type later" posture as the #107
#: producer-envelope profile's ``CAPSULE_ID_MEDIA_TYPE``.
# Set while checkpoint_to_cose asks for the draft -01 form, whose consumers read
# nothing newer: the library's Ed25519 signer then names EdDSA (-8), not -19.
SIGNING_EARLIER_FORM: ContextVar[bool] = ContextVar("cll_signing_earlier_form", default=False)

CLL_CHECKPOINT_CONTENT_TYPE = "application/cll-checkpoint+cbor"

#: An optional witness request header: the ML-DSA public key of the statement
#: being submitted, in unpadded base64url. An ML-DSA ``kid`` is a thumbprint,
#: so a witness holding no key for the log needs it to check the statement.
#: Defined by the working draft -05 (not yet posted), section "The Checkpoint-Key Header Field"; any
#: witness may read it.
CHECKPOINT_KEY_HEADER = "Checkpoint-Key"

#: The CBOR claims map's ``kind`` value -- the CLL I-D §3 spec name, always
#: written on encode regardless of the internal ``CheckpointRecord.kind``
#: value (which stays ``"mmr_checkpoint"``, see the module docstring's
#: field-mapping table).
WIRE_KIND = "cll-checkpoint"

#: COSE protected-header label for `kid` (RFC 9052 §3.1) -- hardcoded here
#: rather than imported, matching the existing convention in
#: ``capsule_emit.signing.LocalKeypairSigner.sign_envelope``.
_HDR_CRIT = 2
_HDR_CONTENT_TYPE = 3
_ML_DSA_ALGS = (-49, -50)
_HDR_KID = 4

#: COSE header label for CWT_Claims (RFC 9597), whose map holds iss and sub.
_HDR_CWT_CLAIMS = 15


def _commitment(peaks: list, legacy: bool) -> bytes:
    """The ``commitment`` claim: the peaks concatenated, tallest first (-04), or
    a CBOR array of them (-01)."""
    return commitment_object(peaks) if legacy else b"".join(peaks)


def _covered_peaks(prev_size: int, log_size: int) -> int:
    """How many of the new accumulator's peaks hold a peak of the previous
    one: the consistency paths reach those, and the right-peaks are the rest."""
    new_positions = mmr_peaks(log_size)
    return len({_find_containing_peak(p, new_positions) for p in mmr_peaks(prev_size)})


def _profile_proof(p: ConsistencyProof) -> bytes:
    """The MMR profile's ``consistency-proof`` as a byte string: ``[tree-size-1,
    tree-size-2, consistency-paths, right-peaks]``. The package's own proof
    carries it losslessly: its per-old-peak witnesses are the paths and the
    right-peaks are the new peaks no path reaches."""
    new = [bytes.fromhex(h) for h in p.new_peaks]
    right = new[_covered_peaks(p.size_a, p.size_b):]
    paths = [[bytes.fromhex(h) for h in w] for w in p.witness]
    return cbor2.dumps([p.size_a, p.size_b, paths, right], canonical=True)


def _consistency_proof_to_cbor(p: ConsistencyProof) -> dict:
    return {
        "size_a": p.size_a,
        "size_b": p.size_b,
        "old_peaks": [bytes.fromhex(h) for h in p.old_peaks],
        "witness": [[bytes.fromhex(h) for h in w] for w in p.witness],
        "new_peaks": [bytes.fromhex(h) for h in p.new_peaks],
    }


#: No MMR over a 64-bit size has more peaks, or a longer path, than this.
_MAX_PROOF_ENTRIES = 64

#: The claims this library reads, ``cadence`` aside. -04 says a verifier ignores
#: any other.
_KNOWN_CLAIMS = (
    "kind", "log_size", "commitment", "prev_size", "prev_commitment", "issued_at", "consistency_proof",
    "leaf_count",
)
#: Every claim name the reader looks at; the value of any other is opaque.
_CLAIMS_READ = frozenset((*_KNOWN_CLAIMS, "cadence"))
_MAX_CADENCE = (1 << 53) - 1


def _proof_array(value: object, what: str) -> "list | tuple":
    if not isinstance(value, (list, tuple)) or len(value) > _MAX_PROOF_ENTRIES:
        raise ValueError(
            f"consistency_proof claim is malformed: {what} is not an array of at most "
            f"{_MAX_PROOF_ENTRIES} entries"
        )
    return value


def _proof_nodes(value: object, what: str, width: int = 32) -> tuple:
    """The hex form of an array of ``width``-byte nodes (check 8: the log hash's
    node size), every node checked before use: ``bytes(n)`` on an integer would
    allocate ``n`` bytes."""
    nodes = _proof_array(value, what)
    if not all(isinstance(n, bytes) and len(n) == width for n in nodes):
        raise ValueError(f"consistency_proof claim is malformed: a {what} node is not a {width}-byte string")
    return tuple(n.hex() for n in nodes)


def _proof_size(value: object, what: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value < MAX_MMR_SIZE:
        raise ValueError(f"consistency_proof claim is malformed: {what} is not an MMR size")
    return value


def _consistency_proof_from_cbor(d: dict, width: int = 32) -> ConsistencyProof:
    if not isinstance(d, dict):
        raise ValueError("consistency_proof claim is not a map")
    try:
        old_peaks = _proof_nodes(d["old_peaks"], "old_peaks", width)
        witness = tuple(_proof_nodes(w, "witness", width) for w in _proof_array(d["witness"], "witness"))
        new_peaks = _proof_nodes(d["new_peaks"], "new_peaks", width)
        return ConsistencyProof(
            v=1,
            kind="consistency",
            size_a=_proof_size(d["size_a"], "size_a"),
            size_b=_proof_size(d["size_b"], "size_b"),
            old_peaks=old_peaks,
            witness=witness,
            new_peaks=new_peaks,
        )
    except (KeyError, TypeError) as exc:
        raise ValueError(f"consistency_proof claim is malformed: {exc}") from exc


def encode_checkpoint_claims(
    cp: CheckpointRecord,
    new_peak_hashes: list,
    *,
    prev_peak_hashes: list | None = None,
    consistency_proof: ConsistencyProof | None = None,
    cadence_seconds: int | None = None,
    legacy: bool = False,
) -> dict:
    """Build the CBOR claims map (I-D §3 field names) for ``cp`` -- the
    payload that :func:`checkpoint_to_cose` wraps in a COSE_Sign1 envelope.
    Pure translation, no signing. See the module docstring's field-mapping
    table for the exact dev-name -> wire-name correspondence.

    ``new_peak_hashes`` is the MMR's own peak-hash list at ``cp.mmr_size``
    (e.g. ``MmrLedger.peak_hashes_at(cp.mmr_size)``) -- the ``commitment``
    claim is ``core.commitment_object(new_peak_hashes)``, NOT ``cp.root``
    (see the module docstring's "Commitment shape reconciled with the
    commitment-interop requirement" note). ``prev_peak_hashes`` is the same for
    ``cp.prev_size`` (required exactly when ``cp.prev_size > 0``) and backs
    the ``prev_commitment`` claim the SAME way.

    Both raise ``ValueError`` if they do not bag (``core.root_from_peaks``)
    to ``cp.root``/``cp.prev_root`` respectively -- passing any peak list
    other than the one that actually produced that field would silently
    mint a wire statement that lies about its own commitment.

    **Deliberately NOT derived from ``consistency_proof.old_peaks``, even
    though an honest proof's ``old_peaks`` equal ``prev_peak_hashes``
    exactly.** ``prev_commitment`` must be independently sourced from the
    checkpoint's OWN claimed prior state (anchored to ``cp.prev_root``) so
    that :func:`verify_checkpoint_cose_offline`'s later
    ``core.verify_consistency`` check is a REAL reconciliation between two
    independent claims, not a tautology against a proof that could itself
    be forged (see ``tests/checkpoint/test_cose_wire.py``'s RED-FIRST
    adversarial cases for exactly the attack this closes).

    Raises ``ValueError`` if ``consistency_proof`` is supplied but does not
    span exactly ``(cp.prev_size, cp.mmr_size)`` -- a proof for the wrong
    range would silently misrepresent what this checkpoint's continuity
    claim is backed by.

    The claims are the draft's current checkpoint form (-04, "The Checkpoint"):
    each commitment is the peaks concatenated, tallest first, and the
    ``consistency_proof`` is a byte string holding the MMR profile's
    ``[tree-size-1, tree-size-2, consistency-paths, right-peaks]``. ``legacy``
    writes the -01 form instead (a CBOR array of peaks and a map-shaped proof),
    which :func:`verify_checkpoint_cose_offline` still reads: it exists to build
    the -01 statements that stored logs and vectors hold. In that form
    ``Ed25519CheckpointSigner`` names EdDSA (-8), not -19.
    """
    if consistency_proof is not None and (
        consistency_proof.size_a != cp.prev_size or consistency_proof.size_b != cp.mmr_size
    ):
        raise ValueError(
            f"consistency_proof spans ({consistency_proof.size_a}, {consistency_proof.size_b}) "
            f"but checkpoint is (prev_size={cp.prev_size}, mmr_size={cp.mmr_size})"
        )

    if root_from_peaks(new_peak_hashes) != bytes.fromhex(cp.root):
        raise ValueError(
            "new_peak_hashes do not bag (core.root_from_peaks) to cp.root "
            f"({cp.root!r}) -- pass the SAME peak set this checkpoint's own root was "
            "computed from, e.g. MmrLedger.peak_hashes_at(cp.mmr_size)"
        )

    if cp.prev_size > 0:
        if prev_peak_hashes is None:
            raise ValueError(
                f"checkpoint has prev_size={cp.prev_size} > 0 but no prev_peak_hashes was "
                "supplied -- pass MmrLedger.peak_hashes_at(cp.prev_size) from the SAME MMR"
            )
        if root_from_peaks(prev_peak_hashes) != bytes.fromhex(cp.prev_root):
            raise ValueError(
                "prev_peak_hashes do not bag (core.root_from_peaks) to cp.prev_root "
                f"({cp.prev_root!r}) -- pass the SAME peak set the prior checkpoint's own "
                "root was computed from, e.g. MmrLedger.peak_hashes_at(cp.prev_size)"
            )
        prev_commitment = _commitment(prev_peak_hashes, legacy)
        # CLL -02 check 7: a log that did not grow repeats its commitment.
        if cp.prev_size == cp.mmr_size and prev_commitment != _commitment(new_peak_hashes, legacy):
            raise ValueError(
                f"checkpoint at mmr_size={cp.mmr_size} did not grow (prev_size == mmr_size) "
                "but prev_peak_hashes differ from new_peak_hashes"
            )
    else:
        prev_commitment = b""

    _check_sizes_and_peaks(cp.mmr_size, cp.prev_size, new_peak_hashes, prev_peak_hashes or [])

    claims: dict = {
        "kind": WIRE_KIND,
        "log_size": cp.mmr_size,
        "commitment": _commitment(new_peak_hashes, legacy),
        "prev_size": cp.prev_size,
        "prev_commitment": prev_commitment,
        "issued_at": cp.timestamp,
    }
    if cadence_seconds is not None:
        claims["cadence"] = cadence_seconds
    if consistency_proof is not None:
        claims["consistency_proof"] = (
            _consistency_proof_to_cbor(consistency_proof) if legacy else _profile_proof(consistency_proof)
        )
    return claims


def checkpoint_to_cose(
    cp: CheckpointRecord,
    signer,
    new_peak_hashes: list,
    *,
    prev_peak_hashes: list | None = None,
    consistency_proof: ConsistencyProof | None = None,
    cadence_seconds: int | None = None,
    legacy: bool = False,
) -> bytes:
    """Serialize ``cp`` as a COSE_Sign1 statement over the CBOR claims map
    (:func:`encode_checkpoint_claims`), signed by ``signer`` -- the wire
    form for the two stranger-facing moments (Decision 1).

    ``new_peak_hashes``/``prev_peak_hashes`` are threaded straight through
    to :func:`encode_checkpoint_claims` -- see its docstring.

    ``signer`` must be a ``capsule_emit.signing.Signer``-shaped object
    implementing ``sign_cose_statement`` (:class:`~capsule_emit.signing
    .LocalKeypairSigner` does) -- NOT ``checkpoint.emit.Signer``'s narrower
    ``sign(digest_hex) -> str`` adapter, which cannot build a real COSE
    envelope. Pass the SAME underlying signer identity used for ``cp``'s own
    JSON signature (e.g. what ``witness._PersistedCheckpointSigner`` wraps),
    so the wire form's ``kid`` matches ``cp.key_id``.

    Refuses (``ValueError``) to serialize a checkpoint whose log grew from a
    prior (``0 < cp.prev_size < cp.mmr_size``) without a ``consistency_proof`` -- continuity
    would otherwise be asserted only by the ``prev_size``/``prev_commitment``
    claim fields, which is exactly the field-equality gap this wire form
    exists to close (see the module docstring). Symmetrically refuses a
    ``consistency_proof`` on a first checkpoint (``prev_size == 0``), which
    has nothing to prove continuity with, and on a checkpoint whose log did
    not grow (``cp.prev_size == cp.mmr_size``), which CLL -02 check 7 says
    carries no proof and repeats its predecessor's commitment. Refuses a
    timestamp this module's verifier would not read, and a statement over its
    size limit.
    """
    if not isinstance(cp.log_id, str) or not cp.log_id:
        raise ValueError(
            "checkpoint log_id is empty: set a non-empty log_id (iss and sub are non-empty). "
            "A log named after an empty one is a new log identity, with no continuity from "
            "the empty-named checkpoints, which stay malformed"
        )
    if not isinstance(cp.timestamp, str) or not _is_issued_at(cp.timestamp):
        raise ValueError("checkpoint timestamp is not an RFC 3339 date-time")
    if 0 < cp.prev_size < cp.mmr_size and consistency_proof is None:
        raise ValueError(
            f"checkpoint at mmr_size={cp.mmr_size} has prev_size={cp.prev_size} > 0 but no "
            "consistency_proof was supplied -- refusing to wire-serialize a continuity claim "
            "that field-equality alone cannot back; pass "
            "capsule_emit.checkpoint.core.consistency_proof(reader, cp.prev_size, cp.mmr_size) "
            "built from the same MMR that produced this checkpoint"
        )
    if consistency_proof is not None and cp.prev_size == 0:
        raise ValueError(
            "checkpoint has no prior (prev_size == 0) but a consistency_proof was supplied"
        )
    if consistency_proof is not None and cp.prev_size == cp.mmr_size:
        raise ValueError(
            f"checkpoint at mmr_size={cp.mmr_size} did not grow (prev_size == mmr_size) "
            "but a consistency_proof was supplied"
        )

    claims = encode_checkpoint_claims(
        cp,
        new_peak_hashes,
        prev_peak_hashes=prev_peak_hashes,
        consistency_proof=consistency_proof,
        cadence_seconds=cadence_seconds,
        legacy=legacy,
    )
    payload = cbor2.dumps(claims, canonical=True)

    sign_cose_statement = getattr(signer, "sign_cose_statement", None)
    if not callable(sign_cose_statement):
        raise TypeError(
            f"{type(signer).__name__} cannot sign a COSE checkpoint statement -- pass the "
            "underlying capsule_emit.signing.Signer (e.g. LocalKeypairSigner), which "
            "implements sign_cose_statement, not the narrower checkpoint.emit.Signer "
            "adapter used for the JSON signing_body path"
        )
    # -02: `sub` is one value per log, never per checkpoint.
    subject = cp.log_id
    # The signer itself signs, so its own rules and state apply to either form.
    form = SIGNING_EARLIER_FORM.set(legacy)
    try:
        statement = sign_cose_statement(
            payload,
            content_type=CLL_CHECKPOINT_CONTENT_TYPE,
            issuer=cp.log_id,
            subject=subject,
        )
    finally:
        SIGNING_EARLIER_FORM.reset(form)
    if len(statement) > MAX_STATEMENT_BYTES:
        raise ValueError(f"checkpoint statement is larger than {MAX_STATEMENT_BYTES} bytes")
    return statement


@dataclass(frozen=True)
class DecodedCheckpointCose:
    """The JSON-shaped fields recovered from a verified COSE-wire checkpoint
    statement -- mirrors ``CheckpointRecord``'s verify-relevant fields (see
    the module docstring's field-mapping table), minus ``signature``
    (superseded by the COSE_Sign1 envelope's own signature, never carried
    inside the claims) and ``witnesses`` (a JSON-side, post-registration
    concept out of scope for this translation).

    ``root``/``prev_root`` are DERIVED here (``core.root_from_peaks`` over
    ``new_peak_hashes``/``prev_peak_hashes``), not carried directly -- the
    wire's own commitment is the peak list; the bagged root is this
    module's internal-only convenience value computed FROM it, same
    direction as the encode side. ``new_peak_hashes``/``prev_peak_hashes``
    are the actual interop-conformant commitment an
    external MMRIVER-profile verifier needs (``prev_peak_hashes`` is empty
    for the first checkpoint)."""

    log_id: str
    mmr_size: int
    root: str
    new_peak_hashes: tuple
    prev_size: int
    prev_root: str
    prev_peak_hashes: tuple
    timestamp: str
    key_id: str
    cadence_seconds: int | None
    consistency_proof: ConsistencyProof | None
    #: A ``cadence`` claim is present but is not an unsigned integer up to
    #: 2^53-1. The checkpoint still verifies; a verifier counting Receipts
    #: counts none for it.
    cadence_invalid: bool = False
    #: The claims are in the draft -01 form, not the current one.
    earlier_form: bool = False
    #: The signed ``iss``. A trusted key is held for one log of it. ``log_id``
    #: is ``iss`` when ``sub`` equals it (or has the pre-02 form), otherwise
    #: ``iss``, U+001F and ``sub``. No character is refused, so two logs can
    #: give one ``log_id``: compare ``(issuer, log_id)``.
    issuer: str = ""

    def to_checkpoint_record(self) -> CheckpointRecord:
        """Reconstruct a :class:`CheckpointRecord` from these fields --
        ``kind`` fixed back to the internal ``"mmr_checkpoint"`` convention,
        ``signature`` left empty (not recoverable here -- see the class
        docstring). Every OTHER field round-trips byte-for-byte against the
        JSON internal form a producer built this wire statement from."""
        return CheckpointRecord(
            v=1,
            kind="mmr_checkpoint",
            log_id=self.log_id,
            mmr_size=self.mmr_size,
            root=self.root,
            prev_size=self.prev_size,
            prev_root=self.prev_root,
            key_id=self.key_id,
            timestamp=self.timestamp,
            signature="",
        )


@dataclass
class CoseCheckpointVerification:
    """Outcome of :func:`verify_checkpoint_cose_offline`. Reports every
    failure here (a failing platform hash raises HashFailureError instead), the same total-verifier convention as
    ``core.verify_consistency``/``bundle.verify_bundle``."""

    ok: bool = False
    decoded: DecodedCheckpointCose | None = None
    errors: list = field(default_factory=list)
    #: The statement was not found bad, only unverifiable here: no key the
    #: caller supplied covers it (its ``kid`` or its log), an ML-DSA statement
    #: came with no ``trusted_keys``, or this runtime's cryptography cannot
    #: verify its algorithm. A configuration failure, not a bad signature.
    unverifiable: bool = False
    #: ``CLAIMS_NOT_DETERMINISTIC`` when the statement was refused for that
    #: alone and its signature holds under a key that covers it.
    #: ``EARLIER_FORM`` when a default verifier refused a statement only for its
    #: -01 form, and on an ``ok`` named read of that form. Else ``None``.
    reason: str | None = None


#: The reason code shared by every library: the signature holds, but the
#: claims map is not in the key order RFC 8949 Section 4.2.1 requires (the only
#: thing wrong with it).
CLAIMS_NOT_DETERMINISTIC = "claims-not-deterministic"

#: The outcome of a statement in the draft -01 claims form whose signature,
#: claims and proof check out: draft -06 does not define that form, so it is not
#: reported verified. :func:`verify_earlier_form_checkpoint_cose` reads it.
EARLIER_FORM = "earlier-form"
EARLIER_FORM_SENTENCE = (
    "This checkpoint is in the earlier form of draft -01. Its signature, its claims and any consistency proof "
    "it carries are valid, but it is not verified under the current checkpoint format."
)


def _snapshot(data: object) -> bytes:
    """One immutable copy of a statement, so every check reads the same bytes.
    The size is checked and the copy made through one view, which keeps a
    ``bytearray`` from being resized in between."""
    if isinstance(data, (bytes, bytearray, memoryview)):
        with memoryview(data) as view:
            if view.nbytes <= MAX_STATEMENT_BYTES:
                return view.tobytes()
    raise ValueError(f"statement is not a byte string of at most {MAX_STATEMENT_BYTES} bytes")


#: IV, Partial IV and the countersignature headers, none of which belongs in a
#: signed checkpoint's protected header.
_REFUSED_LABELS = frozenset({5, 6, 7, 9, 11, 12})
_HDR_TYP = 16


def _acceptable_labels(header: dict) -> bool:
    """The rule every library applies to the headers it does not read: none of
    :data:`_REFUSED_LABELS`, and a ``typ`` (RFC 9596) that is an unsigned
    integer or a ``type/subtype`` text."""
    if any(type(label) is int and label in _REFUSED_LABELS for label in header):
        return False
    if _HDR_TYP not in header:
        return True
    typ = header[_HDR_TYP]
    if type(typ) is int:
        return typ >= 0
    return isinstance(typ, str) and typ.count("/") == 1 and typ == typ.strip(" ")


def _read(data: object) -> bytes:
    """The statement as every reader below sees it: copied, its structure
    checked with its unprotected header read as sent, and that header, which is
    not signed and which a decoder might act on (a tag), replaced by an empty
    map. Raises ``ValueError`` for a statement that is not one."""
    cose = _snapshot(data)
    check_structure(cose, top_tag=18, unprotected_opaque=True)
    return strip_unprotected(cose)


def _extract_kid(cose_bytes: bytes) -> bytes | None:
    """Pull the raw ``kid`` bytes (protected header label 4) out of a
    COSE_Sign1 message WITHOUT verifying the signature -- needed to look up
    the public key to verify against in the first place (self-contained
    offline verify, same as ``checkpoint.emit.verify_checkpoint_signature
    _offline``'s ``key_id``-from-the-record-itself convention). Uses
    ``scitt_cose.cose_sign1.strict_decode`` for the outer structure (the
    same malleability-resistant decoder ``verify_sign1`` itself uses) --
    never a lenient/hand-rolled parse. Raises ``scitt_cose.CoseError`` on a
    malformed message, and ``ValueError`` on a map whose keys collide as
    Python values (:func:`cll.cbor.loads`) or a header label that is not an
    integer or text string; returns ``None`` if the message is well-formed
    but carries no ``kid``.
    """
    from scitt_cose.cose_sign1 import strict_decode

    # Every statement passes these checks before any other decoder reads it:
    # no tag but the outer 18, and each element of its own type (``bytes(n)``
    # on an integer would allocate ``n`` bytes).
    check_structure(cose_bytes, top_tag=18)
    value = getattr(cbor_loads(cose_bytes), "value", None)
    if not (
        isinstance(value, (list, tuple))
        and len(value) == 4
        and isinstance(value[0], bytes)
        and hasattr(value[1], "keys")
        and isinstance(value[2], bytes)
        and isinstance(value[3], bytes)
    ):
        raise ValueError("statement is not a COSE_Sign1 with a byte-string header, payload and signature")
    check_structure(value[0])
    strict_decode(cose_bytes)
    _check_labels(value[1], "unprotected header")
    protected_bstr = value[0]
    if not protected_bstr:
        return None
    protected = cbor_loads(protected_bstr)
    _check_labels(protected, "protected header")
    if hasattr(protected, "get"):
        _check_labels(protected.get(_HDR_CWT_CLAIMS, {}), "CWT claims")
        _check_text_fields(protected)
    # Strictly encoded in every library, with or without a key list; map order
    # is not judged, since the signature covers the bytes as sent.
    check_strict(protected_bstr, ordered=False, int64_only=True)
    if hasattr(protected, "keys") and not _acceptable_labels(protected):
        raise ValueError("protected header carries a header no checkpoint may")
    if hasattr(protected, "keys") and _HDR_CRIT in protected:
        if not understands_critical(protected):
            raise ValueError("crit names a header the checkpoint verifier does not process")
    kid = protected.get(_HDR_KID) if hasattr(protected, "get") else None
    return kid if isinstance(kid, bytes) else None


def _check_text_fields(protected) -> None:
    """The content type, ``iss`` and ``sub`` are text strings where present: a
    byte string holding the same characters is refused, not decoded."""
    claims = protected.get(_HDR_CWT_CLAIMS)
    values = [protected.get(_HDR_CONTENT_TYPE)]
    if hasattr(claims, "get"):
        values += [claims.get(1), claims.get(2)]
    stated = hasattr(protected, "get") and _HDR_CONTENT_TYPE in protected
    if (stated and not isinstance(values[0], str)) or any(isinstance(value, bytes) for value in values):
        raise ValueError("content type, CWT issuer and CWT subject must be text strings")


def _check_labels(header: object, what: str) -> None:
    """Refuse a header map (or the CWT claims map), or any map nested in one,
    with a label that is not an integer or a text string (RFC 9052 §3
    ``label = int / tstr``; RFC 8392 §3 claim keys). Without this, a ``true``
    label is found by a lookup of label 1 (``alg``, or ``iss`` among the CWT
    claims), since ``True == 1``. :func:`cll.cbor.loads` has already refused a
    repeated key."""
    if isinstance(header, (list, tuple)):
        for item in header:
            _check_labels(item, what)
    elif hasattr(header, "keys"):
        for label, value in header.items():
            if isinstance(label, bool) or not isinstance(label, (int, str)):
                raise ValueError(f"{what} has a label that is not an integer or a text string")
            _check_labels(value, what)


def _ed25519_pubkey_pem(raw: bytes) -> bytes:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    key = Ed25519PublicKey.from_public_bytes(raw)
    return key.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)


def _decode_commitment(raw: bytes, *, what: str, profile: str = "default") -> tuple:
    """Decode a ``core.commitment_object``-encoded bstr claim back into its
    peak-hash list. ``commitment_object`` is exactly ``cbor2.dumps(peaks,
    canonical=True)`` (see its docstring/tests), so decoding is the inverse:
    :func:`cll.cbor.loads`, then the same shape checks ``commitment_object`` itself
    enforces on encode (a list of strings of the log hash's node size: 32 bytes,
    48 under ``"cnsa2"``; check 4)."""
    width = node_size(profile)
    try:
        check_structure(raw)
        peaks = cbor_loads(raw)
    except Exception as exc:  # noqa: BLE001 -- total verifier, never raises
        raise ValueError(f"{what} is not valid CBOR: {exc}") from exc
    if isinstance(peaks, list) and len(peaks) > _MAX_PROOF_ENTRIES:
        raise ValueError(f"{what} holds more than {_MAX_PROOF_ENTRIES} peaks")
    if not isinstance(peaks, list) or not all(
        isinstance(p, (bytes, bytearray)) and len(p) == width for p in peaks
    ):
        raise ValueError(f"{what} is not a CBOR array of {width}-byte peak hashes")
    decoded = tuple(bytes(p) for p in peaks)
    if commitment_object(list(decoded), log_hash(profile)) != bytes(raw):
        raise ValueError(f"{what} is not in its shortest CBOR form")
    return decoded


def _split_commitment(raw: bytes, *, what: str, profile: str = "default") -> tuple:
    """The -04 ``commitment``: the peaks concatenated, tallest first. Its length
    is a whole number of the log hash's nodes (32 bytes, 48 under ``"cnsa2"``);
    the peak count is checked against the size by the caller."""
    width = node_size(profile)
    if len(raw) % width:
        raise ValueError(f"{what} is not a whole number of {width}-byte peak hashes")
    if len(raw) // width > _MAX_PROOF_ENTRIES:
        raise ValueError(f"{what} holds more than {_MAX_PROOF_ENTRIES} peaks")
    return tuple(bytes(raw[i : i + width]) for i in range(0, len(raw), width))


def _profile_proof_from_bytes(
    raw: object, prev_size: int, log_size: int, old_peaks: tuple, new_peaks: tuple, width: int
) -> ConsistencyProof:
    """The package's own proof from the MMR profile's ``consistency-proof`` byte
    string ``[tree-size-1, tree-size-2, consistency-paths, right-peaks]``. Its
    per-old-peak paths are the witness and the right-peaks must be the new
    peaks no path reaches; whether the proof then proves anything is checked
    by the caller, as for any proof."""
    if not isinstance(raw, (bytes, bytearray)):
        raise ValueError("consistency_proof claim is not a byte string")
    try:
        check_structure(bytes(raw))
        check_strict(bytes(raw), ordered=False)
        content = cbor_loads(bytes(raw))
    except Exception as exc:  # noqa: BLE001 -- total verifier, never raises
        raise ValueError(f"consistency_proof claim is not valid CBOR: {exc}") from exc
    if not isinstance(content, (list, tuple)) or len(content) != 4:
        raise ValueError("consistency_proof claim is malformed: not [size, size, paths, right-peaks]")
    size_a, size_b, paths, right = content
    size_a, size_b = _proof_size(size_a, "tree-size-1"), _proof_size(size_b, "tree-size-2")
    witness = tuple(_proof_nodes(path, "consistency-paths", width) for path in _proof_array(paths, "consistency-paths"))
    right_hex = _proof_nodes(right, "right-peaks", width)
    new_hex = tuple(p.hex() for p in new_peaks)
    covered = len(new_peaks) - len(right_hex)
    if covered < 0 or new_hex[covered:] != right_hex:
        raise ValueError("consistency_proof right-peaks are not the new peaks no path reaches")
    if size_a == prev_size and size_b == log_size and covered != _covered_peaks(prev_size, log_size):
        raise ValueError("consistency_proof right-peaks count does not match the sizes")
    return ConsistencyProof(
        v=1, kind="consistency", size_a=size_a, size_b=size_b,
        old_peaks=tuple(p.hex() for p in old_peaks), witness=witness, new_peaks=new_hex,
    )


def _check_sizes_and_peaks(log_size: int, prev_size: int, new_peaks, prev_peaks) -> None:
    """CLL -02 checks 3 and 4, applied to every checkpoint, including the ones
    that carry no consistency proof: both sizes are complete MMR sizes,
    ``prev_size`` does not exceed ``log_size``, and each commitment holds
    exactly one peak per peak of its size."""
    try:
        log_peaks = len(mmr_peaks(log_size))
        previous_peaks = len(mmr_peaks(prev_size))
    except Exception as exc:  # noqa: BLE001 -- any invalid size is the same refusal
        raise ValueError(f"checkpoint sizes ({prev_size}, {log_size}) are not complete MMR sizes") from exc
    if prev_size > log_size:
        raise ValueError(f"checkpoint prev_size={prev_size} is greater than log_size={log_size}")
    if len(new_peaks) != log_peaks or len(prev_peaks) != previous_peaks:
        raise ValueError("checkpoint commitment peak count does not match its size")


_ISSUED_AT = re.compile(
    r"([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.[0-9]+)?"
    r"(?:Z|([+-])([0-9]{2}):([0-9]{2}))"
)


def _is_issued_at(text: str) -> bool:
    """The rule every library applies to ``issued_at``: an RFC 3339 date-time
    with a real calendar date, upper-case T and Z, no leap second and an offset
    of at most 23:59, whose UTC year is 0000 to 9999. ``datetime`` has no year
    0000, so the date is checked here."""
    match = _ISSUED_AT.fullmatch(text)
    if match is None:
        return False
    year, month, day, hour, minute, second = (int(part) for part in match.groups()[:6])
    leap = year % 4 == 0 and (year % 100 != 0 or year % 400 == 0)
    days = (31, 29 if leap else 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31)
    sign, offset_hour, offset_minute = match.group(7), int(match.group(8) or 0), int(match.group(9) or 0)
    if not (1 <= month <= 12 and 1 <= day <= days[month - 1]):
        return False
    if hour > 23 or minute > 59 or second > 59 or offset_hour > 23 or offset_minute > 59:
        return False
    offset = (offset_hour * 60 + offset_minute) * (-1 if sign == "-" else 1)
    utc_minute = hour * 60 + minute - offset
    if (year, month, day) == (0, 1, 1) and utc_minute < 0:
        return False
    return not ((year, month, day) == (9999, 12, 31) and utc_minute >= 24 * 60)


def _signed_log_id(issuer: str, subject: str, mmr_size: object, ml_dsa: bool) -> str:
    """The log id a checkpoint's signed claims name."""
    legacy = not ml_dsa and subject == f"{issuer}#{mmr_size}"
    return issuer if legacy else log_id_of(issuer, subject)


def _decode_claims(
    payload: bytes,
    *,
    issuer: str | None,
    subject: str | None,
    key_id: str,
    ml_dsa: bool,
    ordered: bool = True,
    profile: str = "default",
) -> DecodedCheckpointCose:
    # A claim this library does not know is ignored, but the whole map must be
    # deterministically encoded.
    entries = claim_entries(payload, ordered=ordered, known=_CLAIMS_READ)
    claims = {name: cbor_loads(entries[name]) for name in _KNOWN_CLAIMS if name in entries}
    if claims.get("kind") != WIRE_KIND:
        raise ValueError(f"claims 'kind' is not {WIRE_KIND!r}")
    if not issuer:
        raise ValueError("statement carries no CWT issuer (log identity)")
    if not subject:
        raise ValueError("statement carries no CWT subject")

    mmr_size = claims.get("log_size")
    prev_size = claims.get("prev_size")
    commitment = claims.get("commitment")
    prev_commitment = claims.get("prev_commitment")
    issued_at = claims.get("issued_at")

    if not isinstance(mmr_size, int) or isinstance(mmr_size, bool) or mmr_size < 0:
        raise ValueError("log_size must be a non-negative integer")
    if not isinstance(prev_size, int) or isinstance(prev_size, bool) or prev_size < 0:
        raise ValueError("prev_size must be a non-negative integer")
    if not isinstance(commitment, (bytes, bytearray)):
        raise ValueError("commitment must be a CBOR byte string")
    algo = log_hash(profile)
    # Each statement is one of two forms, never a mix: -01 (a CBOR array of
    # peaks, a map-shaped proof) or -04 (the peaks concatenated, a proof byte
    # string). A proof claim decides it. Without one the commitment does: it is
    # -01 only if it is a canonical CBOR array holding exactly the peaks of
    # ``log_size``, since an array of peaks can also be read as a concatenation
    # of a different number of nodes.
    try:
        expected_peaks = len(mmr_peaks(mmr_size))
    except Exception as exc:  # noqa: BLE001 -- any invalid size is the same refusal
        raise ValueError(f"checkpoint sizes ({prev_size}, {mmr_size}) are not complete MMR sizes") from exc
    proof_claim = claims.get("consistency_proof")
    if "consistency_proof" in claims:
        legacy = not isinstance(proof_claim, (bytes, bytearray))
    else:
        try:
            array = _decode_commitment(commitment, what="commitment", profile=profile)
            # A wrong count is still the -01 fault unless the bytes are whole nodes.
            legacy = len(array) == expected_peaks or len(commitment) % node_size(profile) != 0
        except ValueError:
            # Not a -01 array. Whole nodes can still be -04's concatenation;
            # anything else is reported as the -01 fault.
            if len(commitment) % node_size(profile):
                raise
            legacy = False
    decode_peaks = _decode_commitment if legacy else _split_commitment
    new_peak_hashes = decode_peaks(commitment, what="commitment", profile=profile)
    root = root_from_peaks(list(new_peak_hashes), algo).hex()
    if not isinstance(prev_commitment, (bytes, bytearray)):
        raise ValueError("prev_commitment must be present, a CBOR byte string (empty for the first checkpoint)")
    if prev_commitment:
        prev_peak_hashes = decode_peaks(prev_commitment, what="prev_commitment", profile=profile)
        # "Zero-length for the first" checkpoint: an encoded empty array is not.
        if not prev_peak_hashes:
            raise ValueError("prev_commitment of a first checkpoint must be empty, not an empty array")
        prev_root = root_from_peaks(list(prev_peak_hashes), algo).hex()
    else:
        prev_peak_hashes = ()
        prev_root = ""
    if not isinstance(issued_at, str) or not _is_issued_at(issued_at):
        raise ValueError("issued_at must be an RFC 3339 date-time")

    # Writers sign sub equal to iss. Ed25519 checkpoints signed before -02 carry
    # "<iss>#<size>", which names the same log. Any other sub is another log of
    # the same issuer.
    log_id = _signed_log_id(issuer, subject, mmr_size, ml_dsa)

    # A cadence never fails a checkpoint. Major type 0 is an unsigned integer;
    # a float, null or negative integer is not one.
    cadence, cadence_invalid = None, False
    if "cadence" in entries:
        raw = entries["cadence"]
        value = cbor_loads(raw) if raw[0] >> 5 == 0 else None
        if value is not None and value <= _MAX_CADENCE:
            cadence = value
        else:
            cadence_invalid = True

    _check_sizes_and_peaks(mmr_size, prev_size, new_peak_hashes, prev_peak_hashes)
    if "leaf_count" in claims:
        # -04 check 5: an optional count that must be the leaves of log_size.
        leaves = claims["leaf_count"]
        if type(leaves) is not int or leaves != (leaf_count(mmr_size) if mmr_size else 0):
            raise ValueError("leaf_count does not match log_size")

    # Absence is the key's absence: an explicit null is a present proof.
    has_proof = "consistency_proof" in claims
    if prev_size > 0 and prev_size == mmr_size:
        # CLL -02 check 7: a log that did not grow carries no proof and
        # repeats its previous commitment.
        if has_proof:
            raise ValueError("checkpoint did not grow (prev_size == log_size) but carries a consistency_proof")
        if bytes(commitment) != bytes(prev_commitment):
            raise ValueError("checkpoint did not grow (prev_size == log_size) but commitment differs from prev_commitment")

    consistency_proof = None
    if has_proof:
        if legacy:
            consistency_proof = _consistency_proof_from_cbor(proof_claim, node_size(profile))
        else:
            consistency_proof = _profile_proof_from_bytes(
                proof_claim, prev_size, mmr_size, prev_peak_hashes, new_peak_hashes, node_size(profile)
            )
        if consistency_proof.size_a != prev_size or consistency_proof.size_b != mmr_size:
            raise ValueError(
                "consistency_proof does not span this checkpoint's own prev_size/log_size"
            )

    return DecodedCheckpointCose(
        log_id=log_id,
        issuer=issuer,
        mmr_size=mmr_size,
        root=root,
        new_peak_hashes=new_peak_hashes,
        prev_size=prev_size,
        prev_root=prev_root,
        prev_peak_hashes=prev_peak_hashes,
        timestamp=issued_at,
        key_id=key_id,
        cadence_seconds=cadence,
        consistency_proof=consistency_proof,
        cadence_invalid=cadence_invalid,
        earlier_form=legacy,
    )


def verify_checkpoint_cose_offline(
    cose_bytes: bytes, *, trusted_keys: Sequence[TrustedKey] | None = None, profile: str = "default"
) -> CoseCheckpointVerification:
    """:func:`_verify_either_form`, for the current form only. A statement in
    the draft -01 form that passes every check is not ``ok``: its ``reason`` is
    :data:`EARLIER_FORM` and it returns no claims."""
    result = _verify_either_form(cose_bytes, trusted_keys=trusted_keys, profile=profile)
    if result.ok and result.decoded.earlier_form:
        return CoseCheckpointVerification(errors=[EARLIER_FORM_SENTENCE], reason=EARLIER_FORM)
    return result


def verify_earlier_form_checkpoint_cose(
    cose_bytes: bytes, *, trusted_keys: Sequence[TrustedKey] | None = None, profile: str = "default"
) -> CoseCheckpointVerification:
    """The named read of a stored checkpoint in the draft -01 form, outside
    draft -06: every check :func:`verify_checkpoint_cose_offline` makes. An
    ``ok`` result has ``reason`` :data:`EARLIER_FORM`; a statement in the
    current form is not ``ok`` here."""
    result = _verify_either_form(cose_bytes, trusted_keys=trusted_keys, profile=profile)
    if not result.ok:
        return result
    if not result.decoded.earlier_form:
        return CoseCheckpointVerification(errors=["the checkpoint is not in the draft -01 form"])
    result.reason = EARLIER_FORM
    return result


def _verify_either_form(
    cose_bytes: bytes, *, trusted_keys: Sequence[TrustedKey] | None = None, profile: str = "default"
) -> CoseCheckpointVerification:
    """Verify a COSE-wire checkpoint statement using ONLY the bytes
    themselves -- no registry, no network, no live MMR reader. Raises only HashFailureError,
    when the platform hash fails: that is not an invalid statement, and ``ValueError``
    for an unknown ``profile``.

    The signing key is read straight from the envelope's own protected-
    header ``kid`` (raw 32-byte Ed25519 public key) -- this proves "the
    holder of this key signed this exact claims map", not who that key
    belongs to (same caveat as every other self-contained-verify function in
    this codebase).

    **If the claims carry a ``consistency_proof`` (``decoded.prev_size >
    0``), it is independently re-verified here** via ``core
    .verify_consistency`` against the claims' OWN ``commitment``/
    ``prev_commitment`` -- a REAL extension proof, not field equality: a
    checkpoint whose claimed ``prev_commitment`` does not actually bag up
    from the checkpoint's ``commitment`` peaks (a rewritten/forged tail
    presented with an honest-looking, copied ``prev_commitment`` label) is
    REJECTED here even though the signature itself is perfectly valid --
    the signature only proves the signer's identity, never that the claimed
    continuity is real. A checkpoint whose log grew (``0 < prev_size <
    log_size``) with NO ``consistency_proof`` at all is likewise rejected --
    continuity would be asserted, not proven, and this wire form exists
    specifically to close that gap (see the module docstring). A checkpoint
    whose log did not grow (``prev_size == log_size``, CLL -02 check 7) is
    the exception: it must carry no ``consistency_proof`` and its
    ``commitment`` must equal its ``prev_commitment``.

    **Honest scope, same as ``bundle.verify_bundle``/``scitt_cose.cll
    .verify_checkpoint_chain``:** a passing consistency proof rules out
    REWRITE (the presented history was not mutated/reordered/truncated
    between the two checkpoints) -- it does NOT rule out FORK/equivocation
    (a genuinely divergent second history extended from the same true
    prior, each side internally consistent). Detecting that requires an
    online witness that remembers per-log state across checkpoints
    (a checkpoint-aware witness, deferred stage 2) --
    out of scope for a single, self-contained COSE statement.

    **``trusted_keys``** (default ``None``: the paragraph above, Ed25519 under
    the statement's own ``kid``) makes the statement verify under keys the
    caller already trusts, Ed25519 (-8, -19) or ML-DSA-65/-87 (-49, -50): the
    key is the one whose :class:`~cll.checkpoint.sigprofile.TrustedKey`
    identifier is the statement's ``kid``, the algorithm, key fit, ``kid``,
    signature length and strictly encoded protected header follow
    :func:`~cll.checkpoint.sigprofile.verify_signature_profile`, and the
    claims' log must be the log that key is trusted for. An empty sequence
    trusts nothing. Every other check below is the same.

    **``profile``** (default ``"default"``; ``"cnsa2"`` is the CNSA 2.0
    profile, anything else ``ValueError``) is the -03 signature profile and
    the log hash it fixes. Under ``"cnsa2"`` only ML-DSA-87 verifies, the
    ``kid`` is the 48-byte SHA-384 thumbprint, the statement needs
    ``trusted_keys`` (there is no key to read out of a ``kid``), and the
    commitments, and the consistency proof's nodes, are 48 bytes per node
    over an MMR_SHA384 log: a statement over a SHA-256 tree is refused, as one
    that mixes the two widths.
    """
    from scitt_cose.cose_sign1 import CoseError
    from scitt_cose.statement import parse_signed_statement

    check_profile(profile)
    result = CoseCheckpointVerification()

    try:
        cose_bytes = _read(cose_bytes)
        kid = _extract_kid(cose_bytes)
    except CoseError as exc:
        result.errors.append(f"malformed COSE checkpoint statement: {exc}")
        return result
    except Exception as exc:  # noqa: BLE001 -- total verifier, never raises
        result.errors.append(f"could not read kid from COSE checkpoint statement: {exc}")
        return result

    if trusted_keys is not None:
        return _verify_trusted(cose_bytes, kid, trusted_keys, result, profile)

    if profile != "default":
        # Ed25519 is not a CNSA 2.0 algorithm, and an ML-DSA kid is a thumbprint, not a key.
        if _wrong_signature_shape(cose_bytes, profile):
            result.errors.append("COSE checkpoint statement has an unaccepted algorithm or a wrong signature length")
            return result
        # A malformed statement waits for no key: none would make it verify.
        result.unverifiable = _waits_for_a_key(cose_bytes, profile=profile)
        result.errors.append("a CNSA 2.0 checkpoint statement needs trusted_keys to verify")
        return result

    if kid is None or len(kid) != 32:
        result.errors.append(
            "COSE checkpoint statement carries no 32-byte kid (label 4) -- cannot self-verify offline"
        )
        return result

    if _header_alg(cose_bytes) in (-49, -50):
        # An ML-DSA statement names its key by thumbprint: the self-carried Ed25519 key it
        # does not have is not why it fails, a missing trusted key is.
        if _wrong_signature_shape(cose_bytes):
            result.errors.append("COSE checkpoint statement has a wrong signature length")
            return result
        # A malformed statement waits for no key: none would make it verify.
        result.unverifiable = _waits_for_a_key(cose_bytes)
        result.errors.append("an ML-DSA checkpoint statement needs trusted_keys to verify")
        return result

    from ..ed25519 import acceptable_signature, cose_sign1_signature

    if not acceptable_signature(kid, cose_sign1_signature(cose_bytes)):
        result.errors.append("COSE checkpoint signature does not verify under its own kid")
        return result

    try:
        pubkey_pem = _ed25519_pubkey_pem(kid)
    except Exception as exc:  # noqa: BLE001
        result.errors.append(f"kid is not a valid Ed25519 public key: {exc}")
        return result

    try:
        parsed = parse_signed_statement(cose_bytes, public_key_pem=pubkey_pem)
    except Exception as exc:  # noqa: BLE001
        result.errors.append(f"statement could not be parsed: {exc}")
        return result

    if not parsed["signature_verified"]:
        result.errors.append("COSE checkpoint signature does not verify under its own kid")
        return result

    return _check_parsed(parsed, kid, result)


#: The content type a later checkpoint form states, compared as written:
#: ``application/cll-checkpoint-v`` and a whole number from 2.
_LATER_FORM_CONTENT_TYPE = re.compile(r"application/cll-checkpoint-v(?:[2-9]|[1-9][0-9]+)")


def _states_later_form(cose_bytes: bytes) -> bool:
    try:
        content_type = cbor2.loads(cbor_loads(_read(cose_bytes)).value[0]).get(_HDR_CONTENT_TYPE)
    except HashFailureError:
        raise
    except Exception:  # noqa: BLE001 -- a statement that cannot be read states nothing
        return False
    return isinstance(content_type, str) and _LATER_FORM_CONTENT_TYPE.fullmatch(content_type) is not None


def _waits_for_a_key(cose_bytes: bytes, **options) -> bool:
    """Whether a key or a backend could still make a verifier accept the
    statement: not when it is malformed, nor when it is of a later form."""
    return not _states_later_form(cose_bytes) and checkpoint_outcome(cose_bytes, **options) != "malformed"


def _later_form_outcome(cose: bytes, kid: bytes, trusted_keys: Sequence[TrustedKey] | None, profile: str) -> str:
    """:func:`checkpoint_outcome` for a statement that states a later form's
    content type: its payload is not read."""
    try:
        protected_bstr, _, payload, _ = cbor_loads(cose).value
        fields = _verified_fields(cose, payload)
        alg, issuer, subject = fields["checkpoint_alg"], fields["issuer"], fields["subject"]
        if not isinstance(payload, bytes) or not issuer or not subject:
            return "malformed"
        log = log_id_of(issuer, subject)
        codes = [
            verify_signature_profile(cose, key, profile)[1]
            for key in trusted_keys or ()
            if isinstance(key, TrustedKey)
            and key.fits()
            and key.log_id == issuer
            and key.log_identity == log
            and key_fits_alg(key, alg, profile)
            and key.key_id(profile) == kid
        ]
    except HashFailureError:
        raise
    except Exception:  # noqa: BLE001 -- a statement that cannot be read
        return "malformed"
    if not codes:
        return "no-covering-key"
    if None in codes:
        return "later-form"
    if "backend-unavailable" in codes:
        from cryptography.exceptions import UnsupportedAlgorithm

        raise UnsupportedAlgorithm(f"this runtime cannot verify COSE algorithm {alg}")
    return "malformed" if "cose-malformed" in codes else "signature-invalid"


def checkpoint_outcome(
    cose_bytes: bytes, *, trusted_keys: Sequence[TrustedKey] | None = None, profile: str = "default"
) -> str:
    """Why :func:`verify_checkpoint_cose_offline` would or would not accept a
    statement, as one of:

    - ``"verified"``: it verifies;
    - ``"earlier-form"``: it would verify, but its claims are in the draft -01
      form (:data:`EARLIER_FORM_SENTENCE`);
    - ``"no-covering-key"``: it reads as a checkpoint, but no key given here
      covers it, so its signature was not checked;
    - ``"signature-invalid"``: a covering key's signature does not verify;
    - ``"malformed"``: it fails a check that needs no key (the COSE shape, the
      protected header, the claims), whatever keys are given;
    - ``"later-form"``: its protected header states the content type of a later
      checkpoint form (``application/cll-checkpoint-v2`` or a higher number)
      and a covering key's signature verifies. Its payload is not read and
      nothing in it is vouched for; it is not accepted. With no covering key
      such a statement is ``"no-covering-key"``, and with a bad signature
      ``"signature-invalid"``;
    - ``"claims-not-deterministic"``: the signature holds under a covering key
      (the statement's own ``kid`` for Ed25519 with no key list), but the
      claims map is not in the key order RFC 8949 Section 4.2.1 requires, and
      that is the only thing wrong with it. Without a covering key, or with a
      bad signature, such a statement is ``"malformed"``.

    A covering key is a :class:`~cll.checkpoint.sigprofile.TrustedKey` trusted
    for the statement's log, for its algorithm, with its ``kid`` as identifier.

    With ``trusted_keys`` left as ``None``, an Ed25519 statement (of today's
    form: a later one has no covering key) is checked
    under the key its own ``kid`` carries and an ML-DSA statement has no
    covering key. Once a sequence is given, even an empty one, the ``kid`` is
    never a key by itself.

    Raises ``cryptography.exceptions.UnsupportedAlgorithm`` when a covering
    ML-DSA key exists but this runtime has no ML-DSA: that says nothing about
    the statement. Raises HashFailureError when the platform hash fails, and
    ``ValueError`` for an unknown ``profile`` (checked first). Under
    ``"cnsa2"`` an algorithm other than ML-DSA-87, a ``kid`` that is not 48
    bytes and a statement over a SHA-256 tree are ``"malformed"``, and a
    covering key is an ML-DSA-87 key whose SHA-384 thumbprint is the ``kid``.
    """
    check_profile(profile)
    try:
        cose = _read(cose_bytes)
        kid = _extract_kid(cose)
        protected_bstr, _, payload, _ = cbor_loads(cose).value
        header = cbor2.loads(protected_bstr)
        alg = header.get(1)
        if (
            kid is None
            or len(kid) != node_size(profile)  # the kid is the key, or its hash under the profile
            or type(alg) is not int
            or _wrong_signature_shape(cose, profile)
        ):
            return "malformed"
        content_type = header.get(_HDR_CONTENT_TYPE)
        later = isinstance(content_type, str) and _LATER_FORM_CONTENT_TYPE.fullmatch(content_type) is not None
        if not later:
            claims = _check_parsed(_verified_fields(cose, payload), kid, CoseCheckpointVerification(), profile)
            order_only = claims.reason == CLAIMS_NOT_DETERMINISTIC
            if not claims.ok and not order_only:
                return "malformed"
    except HashFailureError:
        raise
    except Exception:  # noqa: BLE001 -- a statement that cannot be read
        return "malformed"
    if later:
        return _later_form_outcome(cose, kid, trusted_keys, profile)

    def named(outcome: str) -> str:
        if outcome == "verified" and not order_only and claims.decoded.earlier_form:
            return EARLIER_FORM
        # Out of key order, only a statement whose signature holds is named for
        # it; every other outcome is what any statement refused on its claims is.
        if not order_only:
            return outcome
        return CLAIMS_NOT_DETERMINISTIC if outcome == "verified" else "malformed"

    if trusted_keys is None:
        if alg in (ALG_ML_DSA_65, ALG_ML_DSA_87):
            return named("no-covering-key")
        offline = _verify_either_form(cose, profile=profile)
        holds = offline.ok or offline.reason == CLAIMS_NOT_DETERMINISTIC
        return named("verified" if holds else "signature-invalid")

    codes = [
        verify_signature_profile(cose, key, profile)[1]
        for key in trusted_keys
        if isinstance(key, TrustedKey)
        and key.fits()
        and _covers_log(key, cose)
        and key_fits_alg(key, alg, profile)
        and key.key_id(profile) == kid
    ]
    if not codes:
        return named("no-covering-key")
    if None in codes:
        return named("verified")
    if "backend-unavailable" in codes and not order_only:
        from cryptography.exceptions import UnsupportedAlgorithm

        raise UnsupportedAlgorithm(f"this runtime cannot verify COSE algorithm {alg}")
    return named("signature-invalid")


#: The top-level claim names, in wire order, that the Rust 0.2.0 writer
#: (``checkpoint_to_cose``) produced: the six it always writes, then
#: ``cadence`` when given, then ``consistency_proof`` when given. Rust 0.1.0
#: wrote the same prefix, so the same lists cover it.
_RUST_0_2_0_CLAIM_ORDERS = tuple(
    ("kind", "log_size", "commitment", "prev_size", "prev_commitment", "issued_at") + tail
    for tail in ((), ("cadence",), ("consistency_proof",), ("cadence", "consistency_proof"))
)


@dataclass(frozen=True)
class CheckpointOutcomeDetail:
    """:func:`checkpoint_outcome` and one fact more. ``rust_0_2_0_order`` is
    true only when ``outcome`` is ``"claims-not-deterministic"`` and the claims
    map's top-level keys are, in wire order, one of the four key lists the Rust
    0.2.0 writer produced (and earlier Rust releases). True when the claims are
    in the order the Rust 0.2.0 writer used. It does not show which software
    wrote the statement, never makes a statement valid, and is not a check to
    use in place of the outcome."""

    outcome: str
    rust_0_2_0_order: bool
    #: The claims as signed, for ``"claims-not-deterministic"`` only (its
    #: signature holds under a covering key and claim order is its only fault):
    #: what a verified statement's reader returns, with ``timestamp`` the
    #: original signed text. ``None`` for every other outcome.
    claims: DecodedCheckpointCose | None = None


def checkpoint_outcome_detail(
    cose_bytes: bytes, *, trusted_keys: Sequence[TrustedKey] | None = None, profile: str = "default"
) -> CheckpointOutcomeDetail:
    """:func:`checkpoint_outcome`, with whether a ``"claims-not-deterministic"``
    statement's claim order is one the Rust 0.2.0 writer produced. Raises what
    :func:`checkpoint_outcome` raises."""
    check_profile(profile)
    try:
        # One copy for both reads, so a buffer changed meanwhile cannot make
        # the order describe other bytes than the outcome did.
        cose = _read(cose_bytes)
    except ValueError:
        return CheckpointOutcomeDetail("malformed", False)
    outcome = checkpoint_outcome(cose, trusted_keys=trusted_keys, profile=profile)
    if outcome != CLAIMS_NOT_DETERMINISTIC:
        return CheckpointOutcomeDetail(outcome, False)
    payload = cbor_loads(cose).value[2]
    order = tuple(claim_entries(payload, ordered=False, known=_CLAIMS_READ)) in _RUST_0_2_0_CLAIM_ORDERS
    # The signature held and only the order failed, so the claims read as they
    # do for a verified statement once the order check is dropped.
    read = _check_parsed_with(_verified_fields(cose, payload), _extract_kid(cose), CoseCheckpointVerification(), ordered=False, profile=profile)
    return CheckpointOutcomeDetail(outcome, order, read.decoded if read.ok else None)


def checkpoint_key_header(
    statement: bytes, trusted_keys: Sequence[TrustedKey] | None, profile: str = "default"
) -> dict[str, str]:
    """The :data:`CHECKPOINT_KEY_HEADER` to send with ``statement``: the key in
    ``trusted_keys`` for the statement's log (CWT ``iss`` and ``sub``), algorithm and
    ``kid`` under ``profile``, for ML-DSA only (-49 and -50; -50 under
    ``"cnsa2"``). ``{}`` for any other statement, or when no key matches. This
    selects a key by what the statement says about itself and checks no
    signature: the witness does that. Raises only HashFailureError, when
    hashing a key identifier fails, and ``ValueError`` for an unknown
    ``profile``."""
    check_profile(profile)
    try:
        cose = _read(statement)
        kid = _extract_kid(cose)
        protected = cbor_loads(cbor_loads(cose).value[0])
        alg = protected.get(1)
        log_id = _text(protected.get(_HDR_CWT_CLAIMS).get(1))
        subject = _text(protected.get(_HDR_CWT_CLAIMS).get(2))
    except Exception:  # noqa: BLE001 -- an unreadable statement has no key to name
        return {}
    if alg not in (ALG_ML_DSA_65, ALG_ML_DSA_87) or not accepted(alg, profile):
        return {}
    for key in trusted_keys or ():
        if (
            isinstance(key, TrustedKey)
            and key.log_id == log_id
            and key.log_identity == log_id_of(log_id, subject)
            and key.fits()
            and key.alg == alg
            and key.key_id(profile) == kid
        ):
            encoded = base64.urlsafe_b64encode(key.public_key).rstrip(b"=").decode("ascii")
            return {CHECKPOINT_KEY_HEADER: encoded}
    return {}


def _header_alg(cose_bytes: bytes) -> object:
    """The protected header's ``alg`` of a statement ``_extract_kid`` accepted."""
    try:
        return cbor_loads(cbor_loads(cose_bytes).value[0]).get(1)
    except Exception:  # noqa: BLE001
        return None


def _wrong_signature_shape(cose_bytes: bytes, profile: str = "default") -> bool:
    """Whether the statement's algorithm is not accepted (under ``profile``) or
    its signature has the wrong length for it: both are known without any key,
    so such a statement is bad, not merely unverifiable here."""
    from ..ed25519 import cose_sign1_signature

    signature = cose_sign1_signature(cose_bytes)
    alg = _header_alg(cose_bytes)
    expected = signature_length(alg) if isinstance(alg, int) and not isinstance(alg, bool) and accepted(alg, profile) else 0
    return signature is None or expected == 0 or len(signature) != expected


def _verify_trusted(
    cose_bytes: bytes,
    kid: bytes | None,
    trusted_keys: Sequence[TrustedKey],
    result: CoseCheckpointVerification,
    profile: str = "default",
) -> CoseCheckpointVerification:
    """The ``trusted_keys`` branch of :func:`verify_checkpoint_cose_offline`.
    ``cose_bytes`` is the snapshot whose structure and labels ``_extract_kid``
    already checked."""
    if kid is None:
        result.errors.append("COSE checkpoint statement carries no kid (label 4)")
        return result
    candidates = [
        key
        for key in trusted_keys
        if isinstance(key, TrustedKey) and key.fits() and key.key_id(profile) == kid
    ]
    if not candidates:
        if _wrong_signature_shape(cose_bytes, profile):
            result.errors.append("COSE checkpoint statement has an unaccepted algorithm or a wrong signature length")
            return result
        # A malformed statement waits for no key: none would make it verify.
        result.unverifiable = _waits_for_a_key(cose_bytes, trusted_keys=[], profile=profile)
        result.errors.append("no trusted key has the statement's kid")
        return result
    errors: list = []
    reason = None
    unverifiable = True
    for key in candidates:
        payload, code = verify_signature_profile(cose_bytes, key, profile)
        if code is not None:
            unverifiable = unverifiable and code == "backend-unavailable"
            errors.append(f"COSE checkpoint signature profile: {code}")
            continue
        checked = _check_parsed(_verified_fields(cose_bytes, payload), kid, CoseCheckpointVerification(), profile)
        statement_log = checked.decoded.issuer if checked.ok else _statement_log(cose_bytes)
        if (checked.ok or checked.reason) and (statement_log != key.log_id or not _covers_log(key, cose_bytes)):
            errors.append("the statement's log is not the log its trusted key is for")
            continue
        unverifiable = False
        if checked.ok:
            return checked
        errors.extend(checked.errors)
        reason = reason or checked.reason
    # A key listed for another log covers nothing, whatever its check said.
    if not any(_covers_log(key, cose_bytes) for key in candidates):
        unverifiable = True
    # A malformed statement waits for no key or backend. With an empty key list
    # the outcome runs every check that needs neither.
    result.unverifiable = unverifiable and _waits_for_a_key(cose_bytes, trusted_keys=[], profile=profile)
    result.errors.extend(errors)
    result.reason = reason
    return result


def _covers_log(key: TrustedKey, cose_bytes: bytes) -> bool:
    """Whether ``key`` is held for the statement's log, ``(iss, sub)``."""
    fields = _verified_fields(cose_bytes, b"")
    issuer, subject = fields["issuer"], fields["subject"]
    if issuer != key.log_id or subject is None:
        return False
    size = None
    try:
        size = cbor2.loads(cbor2.loads(cose_bytes).value[2]).get("log_size")
    except Exception:  # noqa: BLE001 -- the claims' own checks refuse it
        pass
    ml_dsa = fields["checkpoint_alg"] in _ML_DSA_ALGS
    return _signed_log_id(issuer, subject, size, ml_dsa) == key.log_identity


def _statement_log(cose_bytes: bytes) -> str | None:
    """The log (CWT ``iss``) of a statement ``_extract_kid`` accepted."""
    return _verified_fields(cose_bytes, b"")["issuer"]


def _verified_fields(cose_bytes: bytes, payload: bytes) -> dict:
    """The ``parse_signed_statement`` fields of a statement whose signature
    ``verify_signature_profile`` verified: content type and CWT identity come
    from its protected header."""
    protected = cbor2.loads(cbor2.loads(cose_bytes).value[0])
    claims = protected.get(_HDR_CWT_CLAIMS)
    claims = claims if isinstance(claims, dict) else {}
    return {
        "checkpoint_alg": protected.get(1),
        "content_type": _text(protected.get(3)),
        "issuer": _text(claims.get(1)),
        "subject": _text(claims.get(2)),
        "payload": payload,
    }


def _text(value: object) -> str | None:
    """A header value that is a text string, else ``None``."""
    return value if isinstance(value, str) else None


def _check_parsed(
    parsed: dict, kid: bytes, result: CoseCheckpointVerification, profile: str = "default"
) -> CoseCheckpointVerification:
    """The checks after a verified signature: content type, claims, and the
    consistency proof the claims carry. A statement that fails only for the
    order of its claims (it passes every check with that one dropped) carries
    ``reason`` ``CLAIMS_NOT_DETERMINISTIC``."""
    _check_parsed_with(parsed, kid, result, ordered=True, profile=profile)
    if not result.ok and _check_parsed_with(parsed, kid, CoseCheckpointVerification(), ordered=False, profile=profile).ok:
        result.reason = CLAIMS_NOT_DETERMINISTIC
        result.errors.append(CLAIMS_NOT_DETERMINISTIC)
    return result


def _check_parsed_with(
    parsed: dict, kid: bytes, result: CoseCheckpointVerification, *, ordered: bool, profile: str = "default"
) -> CoseCheckpointVerification:
    # Draft -06 asks for no content type; one that is stated is the checkpoint's.
    if parsed["content_type"] not in (None, CLL_CHECKPOINT_CONTENT_TYPE):
        result.errors.append("unexpected content_type")
        return result

    try:
        decoded = _decode_claims(
            parsed["payload"], issuer=parsed["issuer"], subject=parsed["subject"], key_id=kid.hex(),
            # Absent on the keyless path, which reads Ed25519 only.
            ml_dsa=parsed.get("checkpoint_alg") in _ML_DSA_ALGS,
            ordered=ordered,
            profile=profile,
        )
    except HashFailureError:
        raise
    except Exception as exc:  # noqa: BLE001
        result.errors.append(f"claims map is malformed: {exc}")
        return result

    if decoded.consistency_proof is not None:
        try:
            root_a = bytes.fromhex(decoded.prev_root)
            root_b = bytes.fromhex(decoded.root)
        except Exception as exc:  # noqa: BLE001
            result.errors.append(f"commitment/prev_commitment is not valid hex: {exc}")
            return result
        if not verify_consistency(
            root_a, decoded.prev_size, root_b, decoded.mmr_size, decoded.consistency_proof, log_hash(profile)
        ):
            result.errors.append(
                f"consistency proof does not bridge prev_size={decoded.prev_size} to "
                f"log_size={decoded.mmr_size} -- checkpoint claims continuity it cannot "
                "cryptographically back (rewritten, truncated, or forged tail)"
            )
            return result
    elif decoded.prev_size not in (0, decoded.mmr_size):
        result.errors.append(
            f"checkpoint claims prev_size={decoded.prev_size} (not the log's first) but carries "
            "no consistency_proof -- continuity is asserted, not proven"
        )
        return result

    result.decoded = decoded
    result.ok = True
    return result
