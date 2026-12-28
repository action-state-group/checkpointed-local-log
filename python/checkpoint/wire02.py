# SPDX-License-Identifier: Apache-2.0
"""Verify a checkpoint in the draft's current wire form, as of draft -04:
"Checking a Checkpoint". Verify only. This package still emits and stores the
-01 form (:mod:`cll.checkpoint.cose_wire`).

The producer key is a raw public key: Ed25519 (COSE -19 or -8), ML-DSA-65
(-49) or ML-DSA-87 (-50), told apart by its length. Under the ``"cnsa2"``
profile (CLL -05: ML-DSA-87 only, a SHA-384 ``kid``, an MMR_SHA384 log with
48-byte nodes) only an ML-DSA-87 key verifies. The digest, the SHA-256 of the
Sig_structure, is the same under both profiles.
"""
from __future__ import annotations

import hashlib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from .. import cbor as cll_cbor
from . import core
from .cose_wire import _is_issued_at
from .strictcbor import claim_entries
from .sigprofile import check_profile, key_fits_alg, log_hash, node_size, raw_trusted_key, verify_raw_signature

__all__ = ["Wire02Checkpoint", "Wire02Error", "verify_wire02_checkpoint"]

_ALG, _CRIT, _KID, _CWT = 1, 2, 4, 15
_CWT_ISS, _CWT_SUB = 1, 2
_UNDERSTOOD_LABELS = (1, 3, 4, 15)
#: The claims this verifier reads. The value of any other claim is opaque: a
#: tag or simple value in it is accepted, and a tag's content is not read.
_CLAIMS_READ = frozenset(
    (
        "kind", "log_size", "prev_size", "commitment", "prev_commitment", "issued_at", "leaf_count",
        "consistency_proof", "cadence",
    )
)
_MAX_CHECKPOINT_BYTES = 1 << 20
_MAX_UINT = (1 << 64) - 1


#: The message of a checkpoint whose only fault is the key order of its claims.
CLAIMS_OUT_OF_ORDER = "claims out of order"


class Wire02Error(ValueError):
    """The checkpoint fails the checkpoint checks."""


@dataclass(frozen=True)
class Wire02Checkpoint:
    """A checkpoint that passed the checks. ``claims`` is the signed payload
    map, so a claim keeps its CBOR type (``cadence`` in particular).
    ``digest`` is SHA-256 of the Sig_structure."""

    iss: str
    sub: str
    log_size: int
    prev_size: int
    commitment: bytes
    prev_commitment: bytes
    claims: Mapping
    digest: bytes


def verify_wire02_checkpoint(statement: bytes, producer_key: bytes, profile: str = "default") -> Wire02Checkpoint:
    """Check ``statement`` against ``producer_key``, the raw Ed25519, ML-DSA-65
    or ML-DSA-87 public key the caller already trusts for the log, under
    ``profile`` (``"default"`` or ``"cnsa2"``). Raises :class:`Wire02Error`, and
    ``ValueError`` for an unknown ``profile``, checked first. Under ``"cnsa2"``
    the key must be ML-DSA-87, the ``kid`` its SHA-384 thumbprint, and the
    commitments and consistency proof nodes 48 bytes (checks 4 and 8): a
    checkpoint over a SHA-256 tree, or mixing the two, is refused."""
    check_profile(profile)
    key = raw_trusted_key(producer_key)
    if key is None:
        raise Wire02Error("producer key must be a raw Ed25519 or ML-DSA public key")
    statement = bytes(statement)
    if len(statement) > _MAX_CHECKPOINT_BYTES:
        raise Wire02Error("checkpoint is too large")
    # The unprotected header is not signed. It is judged as the -01 form's is
    # (as an unknown claim's value is read, in any key order), and the rest of
    # the statement is checked with it empty.
    try:
        cll_cbor.check_structure(statement, top_tag=18, unprotected_opaque=True)
        statement = cll_cbor.strip_unprotected(statement)
    except Exception as exc:  # noqa: BLE001 -- any decode failure is a refusal
        raise Wire02Error(f"not valid CBOR: {exc}") from exc
    parts = _decode(statement, top_tag=18)
    if getattr(parts, "tag", None) != 18:
        raise Wire02Error("not a tagged COSE_Sign1")
    parts = parts.value
    if not isinstance(parts, (list, tuple)) or len(parts) != 4:
        raise Wire02Error("not a COSE_Sign1")
    protected, unprotected, payload, signature = parts
    if not (isinstance(protected, bytes) and isinstance(unprotected, Mapping)
            and isinstance(payload, bytes) and isinstance(signature, bytes)):
        raise Wire02Error("not a COSE_Sign1 with an attached payload")
    headers = _decode(protected)
    if not isinstance(headers, Mapping):
        raise Wire02Error("protected header is not a map")
    alg = headers.get(_ALG)
    if not key_fits_alg(key, alg, profile):
        raise Wire02Error("alg does not fit the trusted producer key")
    _check_crit(headers)
    if headers.get(_KID) != key.key_id(profile):
        raise Wire02Error("kid is not the trusted producer key")
    sig_structure = _sig_structure(protected, payload)
    if not verify_raw_signature(key, sig_structure, signature):
        raise Wire02Error("signature does not verify")
    cwt = headers.get(_CWT)
    if not isinstance(cwt, Mapping):
        raise Wire02Error("CWT_Claims is missing")
    iss, sub = cwt.get(_CWT_ISS), cwt.get(_CWT_SUB)
    if not isinstance(iss, str) or not isinstance(sub, str) or not iss or not sub:
        raise Wire02Error("CWT_Claims lacks a non-empty text iss and sub")

    claims = _decode(payload, known=_CLAIMS_READ)
    if not isinstance(claims, Mapping):
        raise Wire02Error("payload is not a map")
    if not all(type(name) is str for name in claims):
        raise Wire02Error("payload claim name is not text")
    checked = _check_claims(claims, iss, sub, hashlib.sha256(sig_structure).digest(), profile)
    # Last, so that the message means key order is the only fault.
    try:
        claim_entries(payload, known=_CLAIMS_READ)
    except ValueError as exc:
        try:
            claim_entries(payload, ordered=False, known=_CLAIMS_READ)
        except ValueError as other:
            raise Wire02Error(f"claims map is not deterministically encoded: {other}") from other
        raise Wire02Error(CLAIMS_OUT_OF_ORDER) from exc
    return checked


def _check_claims(claims: Mapping, iss: str, sub: str, digest: bytes, profile: str = "default") -> Wire02Checkpoint:
    if claims.get("kind") != "cll-checkpoint":
        raise Wire02Error("kind")
    log_size, prev_size = _uint(claims, "log_size"), _uint(claims, "prev_size")
    commitment, prev_commitment = _bstr(claims, "commitment"), _bstr(claims, "prev_commitment")
    issued_at = claims.get("issued_at")
    if not isinstance(issued_at, str) or not _is_issued_at(issued_at):
        raise Wire02Error("issued_at")
    peaks, prev_peaks = _peaks(log_size, "log_size"), _peaks(prev_size, "prev_size")
    if prev_size > log_size:
        raise Wire02Error("prev_size is greater than log_size")
    width = node_size(profile)
    if len(commitment) != width * len(peaks):
        raise Wire02Error("commitment length")
    if len(prev_commitment) != width * len(prev_peaks):
        raise Wire02Error("prev_commitment length")
    if "leaf_count" in claims:
        entries = core.leaf_count(log_size) if log_size else 0
        if _uint(claims, "leaf_count") != entries:
            raise Wire02Error("leaf_count")
    has_proof = "consistency_proof" in claims
    if prev_size == 0 or prev_size == log_size:
        if has_proof:
            raise Wire02Error("consistency_proof must be absent")
        if prev_size == log_size and commitment != prev_commitment:
            raise Wire02Error("commitment changed without growth")
    else:
        if not has_proof:
            raise Wire02Error("consistency_proof is missing")
        _check_consistency(claims["consistency_proof"], prev_size, log_size, prev_commitment, commitment, profile)
    return Wire02Checkpoint(iss, sub, log_size, prev_size, commitment, prev_commitment, claims, digest)


def _check_consistency(
    raw: object, prev_size: int, log_size: int, prev_commitment: bytes, commitment: bytes, profile: str = "default"
) -> None:
    """The MMR profile's consistency proof: [tree-size-1, tree-size-2,
    consistency-paths, right-peaks]."""
    if not isinstance(raw, bytes):
        raise Wire02Error("consistency_proof is not a byte string")
    content = _decode(raw)
    if not isinstance(content, (list, tuple)) or len(content) != 4:
        raise Wire02Error("consistency_proof shape")
    size_1, size_2, paths, right = content
    if type(size_1) is not int or type(size_2) is not int or (size_1, size_2) != (prev_size, log_size):
        raise Wire02Error("consistency_proof sizes")
    if not isinstance(paths, (list, tuple)) or not isinstance(right, (list, tuple)):
        raise Wire02Error("consistency_proof shape")
    if not all(isinstance(path, (list, tuple)) for path in paths):
        raise Wire02Error("consistency_proof path is not an array")
    width, algo = node_size(profile), log_hash(profile)
    if not all(isinstance(node, bytes) and len(node) == width for path in [*paths, right] for node in path):
        raise Wire02Error(f"consistency_proof node is not {width} bytes")
    old = [prev_commitment[i:i + width] for i in range(0, len(prev_commitment), width)]
    new = [commitment[i:i + width] for i in range(0, len(commitment), width)]
    # The right peaks are the new peaks no path reaches. The paths cover a
    # prefix of the new accumulator, so they are its tail.
    right_nodes = list(right)
    if len(right_nodes) > len(new) or new[len(new) - len(right_nodes):] != right_nodes:
        raise Wire02Error("consistency_proof right-peaks")
    new_positions = core.peaks(log_size)
    covered = {core._find_containing_peak(p, new_positions) for p in core.peaks(prev_size)}
    if len(new) - len(covered) != len(right_nodes):
        raise Wire02Error("consistency_proof right-peaks count")
    proof = core.ConsistencyProof(
        1, "consistency", prev_size, log_size,
        tuple(node.hex() for node in old),
        tuple(tuple(node.hex() for node in path) for path in paths),
        tuple(node.hex() for node in new),
    )
    if not core.verify_consistency(
        core.root_from_peaks(old, algo), prev_size, core.root_from_peaks(new, algo), log_size, proof, algo
    ):
        raise Wire02Error("consistency_proof does not verify")


def _peaks(size: int, name: str) -> list:
    try:
        return core.peaks(size) if size else []
    except (ValueError, RuntimeError) as exc:
        raise Wire02Error(f"{name} is not a complete MMR size") from exc


def _uint(claims: Mapping, name: str) -> int:
    value = claims.get(name)
    if type(value) is not int or not 0 <= value <= _MAX_UINT:
        raise Wire02Error(name)
    return value


def _bstr(claims: Mapping, name: str) -> bytes:
    value = claims.get(name)
    if not isinstance(value, bytes):
        raise Wire02Error(name)
    return value


def _check_crit(headers: Mapping) -> None:
    if _CRIT not in headers:
        return
    labels = headers[_CRIT]
    if not isinstance(labels, (list, tuple)) or not labels:
        raise Wire02Error("crit must be a non-empty array")
    for label in labels:
        if type(label) is not int or label not in _UNDERSTOOD_LABELS or label not in headers:
            raise Wire02Error("crit names a header this verifier does not understand")


def _check_encoding(data: bytes, spans: Sequence[tuple[int, int]] = ()) -> bytes:
    """Refuse an integer, tag or length not in its shortest form, an integer
    below -2^63 and a simple value other than false, true and null (floats are
    allowed). ``check_structure`` has already passed ``data``: definite
    lengths, depth and element limits. Inside ``spans``, the opaque values of
    claims this verifier does not read, any simple value but an extended one
    below 32 is allowed, as is an integer below -2^63. Returns ``data`` with the heads of the tags in those
    spans dropped, so a tag's number is never acted on when it is decoded."""
    out = bytearray()
    i = 0
    spans = sorted(spans)
    cursor = 0
    while i < len(data):
        start = i
        # Offsets only grow, so one cursor walks the sorted spans once.
        while cursor < len(spans) and spans[cursor][1] <= i:
            cursor += 1
        opaque = cursor < len(spans) and spans[cursor][0] <= i
        major, info = data[i] >> 5, data[i] & 31
        width = 1 << (info - 24) if 24 <= info <= 27 else 0
        arg = int.from_bytes(data[i + 1 : i + 1 + width], "big") if width else info
        i += 1 + width
        if major == 7:
            if opaque and (info < 24 or (info == 24 and arg >= 32)):
                pass
            elif info not in (20, 21, 22, 25, 26, 27):
                raise ValueError("a CBOR simple value is not allowed")
            elif info >= 25:
                cll_cbor._check_shortest(major, info, arg, data[start + 1 : i])
        else:
            if width and arg < (24, 1 << 8, 1 << 16, 1 << 32)[info - 24]:
                raise ValueError("a CBOR argument is not in its shortest form")
            if major == 1 and arg >= 1 << 63 and not opaque:
                raise ValueError("a CBOR integer is below -2^63")
            if major in (2, 3):
                i += arg
        if not (major == 6 and opaque):
            out += data[start:i]
    return bytes(out)


def _decode(data: bytes, top_tag: int | None = None, known: frozenset[str] | None = None):
    try:
        spans = cll_cbor.check_structure(data, top_tag, known=known)
        item = cll_cbor.loads(_check_encoding(data, spans))
    except Exception as exc:  # noqa: BLE001 -- any decode failure is a refusal
        raise Wire02Error(f"not valid CBOR: {exc}") from exc
    _check_keys(item)
    return item


def _check_keys(item: object) -> None:
    """Refuse a map key that is not an integer or text, at any depth: ``true``
    and ``1.0`` equal 1 in Python and must not stand for it as a label."""
    if isinstance(item, Mapping):
        if not all(type(key) in (int, str) for key in item):
            raise Wire02Error("map key is not an integer or text")
        item = list(item.values())
    elif getattr(item, "tag", None) is not None:
        item = [item.value]
    if isinstance(item, (list, tuple)):
        for child in item:
            _check_keys(child)


def _sig_structure(protected: bytes, payload: bytes) -> bytes:
    import cbor2

    return cbor2.dumps(["Signature1", protected, b"", payload])
