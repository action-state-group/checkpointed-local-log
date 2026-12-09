# SPDX-License-Identifier: Apache-2.0
"""The three-state admission contract for :meth:`LedgerStore.append`.

A signed checkpoint proves *inclusion* and *log integrity* — that a leaf sits
under a witnessed root and the history between checkpoints was not rewritten.
It does **not** prove *per-capsule authenticity*: that the party who produced a
capsule actually held the key it claims. That is a separate, per-entry property,
and this module is where the ledger decides whether to require it.

**Admission dispatches on an EXPLICIT declared mode carried by the append
request — never inferred from whether a producer envelope happens to be
present.** Inference would be a silent-downgrade hole: an attacker who strips the
envelope off a submission that was *meant* to be signed would have it quietly
admitted as unsigned, erasing the very authenticity requirement the submitter
asked for. The declared mode is authoritative; envelope presence only ever
decides whether a *declared-signed* request passes or is rejected.

Three states:

  1. :data:`UNSIGNED` — no producer envelope is required or consulted. The entry
     is ADMITTED, and an explicit :data:`AUTHENTICITY_UNSIGNED` state is recorded
     on it so a later reader sees "this was never claimed to be authenticated",
     not "authentication was checked and there was nothing to find".
  2. :data:`SIGNED` — at least one Producer Envelope MUST verify against the
     **recomputed** ``capsule_id`` (recomputed the canonical way, so a tampered
     carried id cannot pre-satisfy the check). Missing OR invalid → REJECT.
     On success the entry records :data:`AUTHENTICITY_SIGNED` and is persisted
     *bundled* with the verifying envelope so re-verify-from-storage is clean.
  3. Never infer signedness from envelope presence — see above.

Capsule and envelope stay separate objects (a Capsule ID is signer-independent —
the same content yields the same id for any signer), but they are *bundled* at
ingest and at persistence for signed entries, so the stored record carries its
own proof.

The cryptographic work is **entirely delegated to the published verifiers** —
this module hand-rolls no COSE or signature logic. ``capsule_id`` is recomputed
with :func:`agent_action_capsule.compute_capsule_id` (which already excludes the
local-only ``signature``/``key_id`` envelope fields from the preimage), and each
candidate envelope is checked with
:func:`agent_action_capsule.producer_envelope.verify_producer_envelope`, the same
primitive ``capsule_emit.signing.verify_capsule_signature`` reuses.
"""
from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Literal

import cbor2
from agent_action_capsule import compute_capsule_id

if TYPE_CHECKING:
    from agent_action_capsule import cosekey

_COSE_EDDSA = -8
#: COSE ML-DSA algorithm -> (signature size, allowed kid sizes), as aac's
#: producer-envelope profile fixes them.
_COSE_MLDSA = {-49: (3309, (32,)), -50: (4627, (32, 48))}

__all__ = [
    "UNSIGNED",
    "SIGNED",
    "ADMISSION_MODES",
    "AUTHENTICITY_UNSIGNED",
    "AUTHENTICITY_SIGNED",
    "AUTHENTICITY_UNCHECKED",
    "AUTHENTICITY_INVALID",
    "AdmissionRequest",
    "AdmissionRejected",
    "ProducerEnvelope",
    "resolve_admission",
]

#: Declared admission modes. These are the ONLY authoritative signal for which
#: of the three states an append takes; envelope presence is never consulted to
#: pick between them.
UNSIGNED = "unsigned"
SIGNED = "signed"
ADMISSION_MODES = (UNSIGNED, SIGNED)

AdmissionModeLiteral = Literal["unsigned", "signed"]

#: Per-entry authenticity states, recorded on the stored capsule so a reader
#: never has to re-derive intent from envelope presence.
AUTHENTICITY_UNSIGNED = "unsigned"
AUTHENTICITY_SIGNED = "signed"
#: Only a re-grade from storage records these two (admission rejects instead).
#: ``unchecked`` establishes nothing: without the key, anyone can build an
#: envelope that grades this way. Trust only ``== AUTHENTICITY_SIGNED``.
AUTHENTICITY_UNCHECKED = "unchecked"
AUTHENTICITY_INVALID = "invalid"

#: The ledger-line key under which a signed entry's bundled proof is persisted.
BUNDLE_KEY = "admission"


class AdmissionRejected(Exception):
    """A declared-signed submission failed the per-capsule authenticity check.

    Raised for both failure modes the contract must reject: no envelope was
    supplied at all, and one or more envelopes were supplied but none verified
    against the recomputed ``capsule_id``. ``code`` distinguishes them for
    callers/tests; the message is human-readable and carries no secret material.
    """

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(detail)
        self.code = code
        self.detail = detail


@dataclass(frozen=True)
class ProducerEnvelope:
    """One Producer Envelope offered for a declared-signed submission.

    ``envelope`` is a hex-encoded COSE_Sign1 producer envelope over the raw
    32-byte ``capsule_id`` digest (the frozen AAC producer-envelope profile);
    ``key_id`` names the signing key, hex-encoded: the raw public key for Ed25519
    (COSE -8), the envelope's ``kid`` (a COSE Key Thumbprint) for ML-DSA-65 (-49)
    and ML-DSA-87 (-50). It is exactly that ``kid``: the thumbprint of the same key
    under another hash (SHA-384 where the ``kid`` is SHA-256, or the reverse) names
    no envelope and grades ``invalid``. For Ed25519 this is exactly the ``(signature, key_id)``
    pair ``capsule_emit.signing.sign_producer_envelope`` returns. It is kept as a separate object from the capsule because a Capsule ID is
    signer-independent — the capsule does not need to know who will sign it.
    """

    envelope: str
    key_id: str

    def as_bundled(self) -> dict:
        return {"envelope": self.envelope, "key_id": self.key_id}


@dataclass(frozen=True)
class AdmissionRequest:
    """The declared admission decision carried alongside a capsule at append.

    ``mode`` is authoritative and REQUIRED — the append path dispatches on it and
    never on ``envelopes``. ``envelopes`` is only consulted when ``mode`` is
    :data:`SIGNED`; supplying envelopes with ``mode == UNSIGNED`` is rejected so a
    caller cannot half-declare a signed submission.
    """

    mode: AdmissionModeLiteral
    envelopes: tuple[ProducerEnvelope, ...] = field(default_factory=tuple)

    def __post_init__(self) -> None:
        if self.mode not in ADMISSION_MODES:
            raise ValueError(
                f"admission mode must be one of {ADMISSION_MODES!r}, got {self.mode!r} — "
                "the mode is declared, never inferred"
            )
        if self.mode == UNSIGNED and self.envelopes:
            raise ValueError(
                "unsigned admission does not permit producer envelopes; declare "
                "mode='signed' to require authenticity"
            )


@dataclass(frozen=True)
class _Resolution:
    """Outcome of :func:`resolve_admission`: the authenticity state to record,
    the canonical recomputed ``capsule_id`` the decision was made against, and —
    for signed entries — the envelopes that actually verified (persisted bundled
    with the capsule). ``capsule_id`` is ``None`` for unsigned entries, where the
    contract does not recompute it (the store keeps its own id logic)."""

    authenticity: str
    verified_envelopes: tuple[ProducerEnvelope, ...]
    capsule_id: str | None = None


def _candidate_envelopes(capsule: dict, request: AdmissionRequest) -> list[ProducerEnvelope]:
    """Collect every envelope offered for a signed submission.

    Both delivery shapes are accepted, without ever *inferring* signedness from
    either: envelopes passed explicitly on the request, and — as a convenience
    for capsules already carrying an embedded ``signature``/``key_id`` pair (the
    shape ``capsule_emit.seal`` mints) — that embedded pair. The declared mode
    still gates whether these are consulted at all.
    """
    candidates = list(request.envelopes)
    embedded = capsule.get("signature")
    embedded_kid = capsule.get("key_id")
    if isinstance(embedded, str) and isinstance(embedded_kid, str):
        candidates.append(ProducerEnvelope(envelope=embedded, key_id=embedded_kid))
    return candidates


def _grade(capsule_id: str, env: ProducerEnvelope, keys: Sequence[cosekey.Key]) -> str:
    """Grade ``env`` as a Producer Envelope over ``capsule_id`` by the key
    ``env.key_id`` names: ``signed``, ``unchecked`` or ``invalid``. The one rule
    admission and every re-grade from storage share. Reuses the published aac
    verifier (no hand-rolled signature logic).

    ``keys`` are the ML-DSA public keys that resolve a ``kid``; Ed25519 needs
    none. ``unchecked`` is a well-formed envelope bound to ``capsule_id`` and
    ``key_id`` that this reader cannot check: no key for its ``kid``, or no
    ML-DSA backend. The verifier itself never raises on bad input, so anything
    it raises (such as a release without ``keys`` when keys were given)
    propagates rather than grading records.
    """
    from agent_action_capsule.producer_envelope import verify_producer_envelope

    try:
        envelope = bytes.fromhex(env.envelope)
        key_id = bytes.fromhex(env.key_id)
    except (ValueError, TypeError):
        return AUTHENTICITY_INVALID
    # keys is passed only when there are some, so Ed25519 keeps working on a
    # release that has no such argument (and no result.alg).
    result = verify_producer_envelope(capsule_id, envelope, **({"keys": keys} if keys else {}))
    # ok first: the verifier fills kid in before it checks the signature.
    if result.ok:
        # -8 is the only algorithm whose kid is the raw public key.
        signer = result.public_key if getattr(result, "alg", _COSE_EDDSA) == _COSE_EDDSA else result.kid
        return AUTHENTICITY_SIGNED if key_id == signer else AUTHENTICITY_INVALID
    if not hasattr(result, "signature_checked"):
        # A release that verifies only EdDSA has no ML-DSA backend at all.
        unchecked = _is_mldsa_envelope(envelope, capsule_id, key_id)
    else:
        unchecked = result.kid == key_id and (
            not result.signature_checked or any(f.code == "envelope_key_unresolved" for f in result.findings)
        )
    return AUTHENTICITY_UNCHECKED if unchecked else AUTHENTICITY_INVALID


def _is_mldsa_envelope(envelope: bytes, capsule_id: str, key_id: bytes) -> bool:
    """True iff ``envelope`` is shaped as an ML-DSA Producer Envelope whose
    ``kid`` is ``key_id`` and whose payload is ``capsule_id``. Used only with an
    aac release that cannot read ML-DSA envelopes; it verifies nothing. Decodes
    with the strict decoder that release uses."""
    from agent_action_capsule.media_types import CAPSULE_ID_MEDIA_TYPE
    from scitt_cose.cose_sign1 import strict_decode

    try:
        outer = strict_decode(envelope)
        protected_bytes, unprotected, payload, signature = outer.value
        protected = cbor2.loads(protected_bytes)
        if outer.tag != 18 or dict(unprotected.items()) or any(type(label) is not int for label in protected):
            return False
        if set(protected) != {1, 3, 4} or type(protected[1]) is not int:
            return False
        signature_size, kid_sizes = _COSE_MLDSA[protected[1]]
        return (
            protected[3] == CAPSULE_ID_MEDIA_TYPE
            and protected[4] == key_id
            and len(key_id) in kid_sizes
            and payload == bytes.fromhex(capsule_id)
            and isinstance(signature, bytes)
            and len(signature) == signature_size
        )
    except Exception:  # parser boundary: stored bytes are untrusted
        return False


def resolve_admission(
    capsule: dict, request: AdmissionRequest, keys: Sequence[cosekey.Key] = ()
) -> _Resolution:
    """Apply the three-state contract; return the authenticity state to record.

    Dispatches SOLELY on ``request.mode``:

      * UNSIGNED → admit with :data:`AUTHENTICITY_UNSIGNED`; envelopes are never
        consulted (and were rejected at request construction if present).
      * SIGNED → require ≥1 envelope that verifies against the RECOMPUTED
        ``capsule_id``; raise :class:`AdmissionRejected` if none was supplied or
        none verifies. On success, return :data:`AUTHENTICITY_SIGNED` plus the
        verifying envelopes for bundled persistence.

    Because dispatch is on the declared mode, stripping the envelope off a
    declared-signed submission does NOT silently downgrade it to unsigned — it
    lands in the SIGNED branch with no candidate and is REJECTED.
    """
    if request.mode == UNSIGNED:
        return _Resolution(authenticity=AUTHENTICITY_UNSIGNED, verified_envelopes=())

    # request.mode == SIGNED
    capsule_id = compute_capsule_id(capsule)
    candidates = _candidate_envelopes(capsule, request)
    if not candidates:
        raise AdmissionRejected(
            "envelope_missing",
            "declared-signed submission carried no producer envelope; a signed "
            "entry requires at least one envelope verifying against the recomputed "
            "capsule_id",
        )
    verified = tuple(env for env in candidates if _grade(capsule_id, env, keys) == AUTHENTICITY_SIGNED)
    if not verified:
        raise AdmissionRejected(
            "envelope_invalid",
            "declared-signed submission: no producer envelope verifies against the "
            "recomputed capsule_id",
        )
    return _Resolution(
        authenticity=AUTHENTICITY_SIGNED,
        verified_envelopes=verified,
        capsule_id=capsule_id,
    )
