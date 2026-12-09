# SPDX-License-Identifier: Apache-2.0
"""Which Transparency Service Receipts a verifier relying on continuity
counts: "Counting Receipts" of draft-mih-scitt-checkpointed-local-log-04
(in-tree, not yet posted).

Configure only services known to apply a Consistency Registration Policy;
``cll-continuity`` from any other service means nothing. Receipt keys are
Ed25519 only, and a service's log entry for a checkpoint is taken to be the
SHA-256 of the checkpoint's signed COSE_Sign1 bytes.
"""
from __future__ import annotations

import hashlib
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass

from ..cbor import receipt_item
from ..log import RejectedError
from .witness import MAX_WITNESS_RESPONSE_BYTES, _check_receipt_rules
from .wire02 import Wire02Checkpoint, Wire02Error, verify_wire02_checkpoint

__all__ = [
    "CLL_CONTINUITY_LABEL",
    "ContinuityPolicy",
    "ContinuityResult",
    "ContinuityService",
    "count_receipts",
]

#: The protected header label of ``cll-continuity``. A private-use stand-in
#: for the draft's ``TBD1``, to be replaced when IANA assigns a label.
CLL_CONTINUITY_LABEL = -65538

_ALG, _CWT, _CWT_IAT, _EDDSA = 1, 15, 6, -8


@dataclass(frozen=True)
class ContinuityPolicy:
    """The verifier's policy, in seconds. None of the values has a default.
    ``default_cadence`` is the cadence of a checkpoint with no ``cadence``
    claim; ``max_cadence`` caps the cadence a producer declares."""

    allowance: int
    max_cadence: int
    default_cadence: int

    def __post_init__(self) -> None:
        for name in ("allowance", "max_cadence", "default_cadence"):
            value = getattr(self, name)
            if type(value) is not int or value < 0:
                raise ValueError(f"{name} must be a non-negative integer")


@dataclass(frozen=True)
class ContinuityService:
    """A Transparency Service the verifier counts Receipts from, and the raw
    32-byte Ed25519 key it configured for it. Entries with one
    ``service_id`` are one service (an operator's services may share one)."""

    service_id: str
    public_key: bytes

    def __post_init__(self) -> None:
        if not isinstance(self.public_key, (bytes, bytearray)) or len(self.public_key) != 32:
            raise ValueError("public_key must be a raw 32-byte Ed25519 public key")


@dataclass(frozen=True)
class ContinuityResult:
    """``counted`` holds the ids of the services counted, each once.
    ``refused`` gives, for each Receipt not counted, its service id and why."""

    counted: frozenset
    refused: tuple


def count_receipts(
    checkpoint: bytes,
    receipts: Iterable[tuple[str, bytes]],
    *,
    services: Sequence[ContinuityService],
    policy: ContinuityPolicy,
    producer_key: bytes,
    now: int,
) -> ContinuityResult:
    """Count ``receipts`` (``(service_id, receipt bytes)``) for ``checkpoint``,
    a signed statement in the current wire form, as of ``now`` (integer
    seconds). ``producer_key`` is the Ed25519 key the verifier trusts for the
    log. A checkpoint that fails the checkpoint checks counts nothing."""
    if type(now) is not int:
        raise ValueError("now must be an integer")
    receipts = list(receipts)
    checkpoint = bytes(checkpoint)
    try:
        decoded = verify_wire02_checkpoint(checkpoint, producer_key)
        cadence = _cadence(decoded, policy)
    except Wire02Error as exc:
        return ContinuityResult(frozenset(), tuple((sid, f"checkpoint: {exc}") for sid, _ in receipts))
    entry = hashlib.sha256(checkpoint).hexdigest()
    counted, refused = set(), []
    for service_id, receipt in receipts:
        keys = [s.public_key for s in services if s.service_id == service_id]
        if not keys:
            refused.append((service_id, "service not configured"))
            continue
        reasons = [
            _refusal(decoded, receipt, entry, key, policy, cadence, now) for key in keys
        ]
        if None in reasons:
            counted.add(service_id)
        else:
            refused.append((service_id, reasons[0]))
    return ContinuityResult(frozenset(counted), tuple(refused))


def _cadence(decoded: Wire02Checkpoint, policy: ContinuityPolicy) -> int:
    if "cadence" not in decoded.claims:
        cadence = policy.default_cadence
    else:
        cadence = decoded.claims["cadence"]
        if type(cadence) is not int or cadence < 0:
            raise Wire02Error("cadence claim is not an unsigned integer")
    return min(cadence, policy.max_cadence)


def _refusal(
    decoded: Wire02Checkpoint,
    receipt: bytes,
    entry: str,
    key: bytes,
    policy: ContinuityPolicy,
    cadence: int,
    now: int,
) -> str | None:
    """Why this Receipt is not counted, or ``None``."""
    headers = _verified_headers(receipt, entry, key)
    if headers is None:
        return "receipt does not verify"
    value = headers.get(CLL_CONTINUITY_LABEL)
    if not (isinstance(value, (list, tuple)) and len(value) == 2 and type(value[0]) is int
            and isinstance(value[1], bytes) and len(value[1]) == 32):
        return "cll-continuity is absent or malformed"
    status, named = value
    if status not in (0, 1) or (status == 0 and decoded.prev_size != 0):
        return "cll-continuity status does not apply"
    if named != decoded.digest:
        return "cll-continuity names another checkpoint"
    cwt = headers.get(_CWT)
    iat = cwt.get(_CWT_IAT) if isinstance(cwt, Mapping) else None
    if type(iat) is not int:
        return "iat is absent or not an integer"
    if iat < now - cadence - policy.allowance:
        return "iat is stale"
    if iat > now + policy.allowance:
        return "iat is in the future"
    return None


def _verified_headers(receipt: bytes, entry: str, key: bytes) -> Mapping | None:
    """The protected header of a Receipt that verifies, under ``key``, as
    proof of inclusion of ``entry``; ``None`` for any other."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    from ..ed25519 import verify_receipt

    if not isinstance(receipt, (bytes, bytearray)) or not 1 <= len(receipt) <= MAX_WITNESS_RESPONSE_BYTES:
        return None
    receipt = bytes(receipt)
    try:
        _check_receipt_rules(receipt)
        pem = Ed25519PublicKey.from_public_bytes(bytes(key)).public_bytes(
            Encoding.PEM, PublicFormat.SubjectPublicKeyInfo
        )
        if not verify_receipt(receipt, leaf_entry_hex=entry, log_public_key_pem=pem).ok:
            return None
        protected = receipt_item(receipt, top_tag=True).value[0]
        headers = receipt_item(protected)
    except (RejectedError, ValueError, TypeError, AttributeError, IndexError, KeyError):
        return None
    if (
        not isinstance(headers, Mapping)
        or headers.get(_ALG) != _EDDSA
        # vds 1 (RFC9162_SHA256): the verifier above also takes CCF proofs.
        or headers.get(395) != 1
    ):
        return None
    return headers
