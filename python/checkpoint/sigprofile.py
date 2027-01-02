# SPDX-License-Identifier: Apache-2.0
"""The checkpoint signature profile of -03 ("Signature Algorithms and Key
Identifiers") for a verifier that holds the signing key already: which COSE
algorithms it accepts, the key each needs, the key identifier each key has, and
the signature length each algorithm fixes.

This is ``go/checkpoint/sigprofile.go``'s ``VerifySignatureProfile`` and
``KeyID``; ``cll-03-signature-vectors/`` pins every rule. The COSE_Sign1
signature itself is checked by ``scitt_cose.cose_sign1.verify_sign1``
(Ed25519, ML-DSA-65 and ML-DSA-87, pure ML-DSA with the empty context); what
is CLL's own is the algorithm allowlist, the key-type fit, the key identifier,
the log the key is trusted for, the signature length and the canonical
protected header, and the Ed25519 checks OpenSSL leaves out
(:mod:`cll.ed25519`).

Two profiles exist. ``"default"`` (the default of every ``profile`` argument)
accepts -19, -8, -49 and -50, hashes AKP identifiers with SHA-256 and has an
MMR_SHA256 log (32-byte nodes). ``"cnsa2"`` accepts -50 only, hashes AKP
identifiers with SHA-384 and has an MMR_SHA384 log (48-byte nodes; CLL -05,
"The Log Structure"). A profile name that is neither is a ``ValueError``,
never the default: :func:`check_profile` runs before anything else in every
function that takes one.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Sequence

from .errors import HashFailureError, sha256, sha384

__all__ = [
    "PROFILES",
    "accepted",
    "ALG_ED25519",
    "ALG_EDDSA",
    "ALG_ML_DSA_65",
    "ALG_ML_DSA_87",
    "TrustedKey",
    "check_profile",
    "key_id",
    "log_hash",
    "node_size",
    "select_key",
    "signature_length",
    "verify_record_signature",
    "verify_signature_profile",
]

ALG_EDDSA = -8  # EdDSA (RFC 9053), with an OKP Ed25519 key
ALG_ED25519 = -19  # Ed25519, fully specified (RFC 9864)
ALG_ML_DSA_65 = -49  # RFC 9964
ALG_ML_DSA_87 = -50  # RFC 9964

#: The profile names, ``"default"`` first.
PROFILES = ("default", "cnsa2")

_ED25519_ALGS = (ALG_ED25519, ALG_EDDSA)
_MLDSA_PUBLIC_LENGTH = {ALG_ML_DSA_65: 1952, ALG_ML_DSA_87: 2592}
_SIGNATURE_LENGTH = {ALG_EDDSA: 64, ALG_ED25519: 64, ALG_ML_DSA_65: 3309, ALG_ML_DSA_87: 4627}
_HDR_ALG = 1
_HDR_KID = 4
#: The protected-header labels the checkpoint statement processes (alg, crit,
#: content type, kid, CWT claims), so a header marked critical among them is
#: accepted and any other critical header is refused (RFC 9052 Section 3.1).
_UNDERSTOOD_LABELS = frozenset({1, 2, 3, 4, 15})


def check_profile(profile: object) -> str:
    """``profile`` itself when it is a known profile name, else ``ValueError``."""
    if type(profile) is not str or profile not in PROFILES:
        raise ValueError(f"unknown signature profile {profile!r}: use one of {', '.join(PROFILES)}")
    return profile


def log_hash(profile: str = "default") -> str:
    """The MMR hash the profile fixes, as :mod:`cll.checkpoint.core` names it:
    ``"sha256"`` (MMR_SHA256) by default, ``"sha384"`` (MMR_SHA384) under CNSA 2.0."""
    return "sha384" if check_profile(profile) == "cnsa2" else "sha256"


def node_size(profile: str = "default") -> int:
    """The node value size of the profile's log hash: 32 bytes, or 48 under
    CNSA 2.0 (checks 4 and 8 of "Checking a Checkpoint" use it)."""
    return 48 if check_profile(profile) == "cnsa2" else 32


def log_id_of(iss: str, sub: str) -> str:
    """The log id of ``(iss, sub)``: ``iss`` when they are equal, else both
    joined by U+001F, another log of the same issuer."""
    return iss if sub == iss else f"{iss}\x1f{sub}"


@dataclass(frozen=True)
class TrustedKey:
    """A public key a verifier trusts to sign checkpoints of one log.

    ``alg`` is the key's COSE algorithm: ``-8`` or ``-19`` for an Ed25519
    key (``public_key`` is the 32 raw bytes), ``-49`` or ``-50`` for an
    ML-DSA-65 or ML-DSA-87 key (the raw FIPS 204 public key). The verifiers
    refuse a key that does not fit its algorithm. ``log_id`` binds the key to
    the log it vouches for: a checkpoint of another log never verifies under
    it, whatever its signature. The log is ``(iss, sub)``: ``log_id`` is the
    ``iss``, and ``sub`` is given only when it differs from it, so a key given
    with the issuer only never counts for the issuer's other logs.
    """

    log_id: str
    alg: int
    public_key: bytes
    sub: str | None = None

    @property
    def log_identity(self) -> str:
        """The ``log_id`` a checkpoint of this key's log carries."""
        return log_id_of(self.log_id, self.log_id if self.sub is None else self.sub)

    def __post_init__(self) -> None:
        # One immutable copy, so the identifier comparison and the signature
        # check cannot read two different keys out of a bytearray a caller still holds.
        if isinstance(self.public_key, (bytes, bytearray, memoryview)):
            object.__setattr__(self, "public_key", bytes(self.public_key))

    def fits(self) -> bool:
        if not isinstance(self.log_id, str) or not self.log_id:
            return False
        if self.sub is not None and (not isinstance(self.sub, str) or not self.sub):
            return False
        if isinstance(self.alg, bool) or not isinstance(self.alg, int):
            return False
        if not isinstance(self.public_key, bytes):
            return False
        if self.alg in _ED25519_ALGS:
            return len(self.public_key) == 32
        return len(self.public_key) == _MLDSA_PUBLIC_LENGTH.get(self.alg, -1)

    def key_id(self, profile: str = "default") -> bytes:
        """The key identifier -03 assigns this key: the raw public key for
        Ed25519, and for ML-DSA the COSE Key Thumbprint (RFC 9679) of
        ``{1: 7, 3: alg, -1: public_key}`` (RFC 9964 Section 6), hashed with
        SHA-256 (SHA-384 under the ``"cnsa2"`` profile)."""
        return key_id(self, profile)


def key_id(key: TrustedKey, profile: str = "default") -> bytes:
    check_profile(profile)
    if key.alg in _ED25519_ALGS:
        return bytes(key.public_key)
    import cbor2

    encoded = cbor2.dumps({1: 7, 3: key.alg, -1: bytes(key.public_key)}, canonical=True)
    return (sha384 if profile == "cnsa2" else sha256)(encoded)


def raw_trusted_key(public_key: object) -> TrustedKey | None:
    """The key a raw public key is, its length giving the algorithm: 32 bytes
    Ed25519, 1952 ML-DSA-65, 2592 ML-DSA-87; ``None`` for any other input.
    ``log_id`` is empty: the caller binds the log itself."""
    if not isinstance(public_key, (bytes, bytearray)):
        return None
    alg = {32: ALG_ED25519, 1952: ALG_ML_DSA_65, 2592: ALG_ML_DSA_87}.get(len(public_key))
    return None if alg is None else TrustedKey("", alg, bytes(public_key))


def key_fits_alg(key: TrustedKey, alg: object, profile: str = "default") -> bool:
    """Whether ``key`` signs checkpoints and Receipts under COSE ``alg``, which
    ``profile`` accepts."""
    check_profile(profile)
    return type(alg) is int and _accepted(alg, profile) and _key_fits_alg(key, alg)


def verify_raw_signature(key: TrustedKey, message: bytes, signature: bytes) -> bool:
    """Check ``signature`` over ``message`` under ``key``: Ed25519 strictly,
    ML-DSA with the empty context. Never raises."""
    try:
        if len(signature) != signature_length(key.alg):
            return False
        if key.alg in _ED25519_ALGS:
            from ..ed25519 import verify

            return verify(bytes(key.public_key), message, signature)
        return _mldsa_verify(key.alg, bytes(key.public_key), message, signature)
    except Exception:
        return False


def signature_length(alg: int) -> int:
    """The signature length ``alg`` fixes, 0 outside the verify set."""
    return _SIGNATURE_LENGTH.get(alg, 0)


def _names_one_log(key: TrustedKey) -> bool:
    """Whether the key's ``log_id`` and ``sub`` leave no doubt which log it is
    for. A record carries only the joined id, so a name holding U+001F would
    also be the log of its two halves (#539)."""
    return "\x1f" not in key.log_id and (key.sub is None or "\x1f" not in key.sub)


def select_key(
    keys: Sequence[TrustedKey] | None, log_id: str, kid_hex: str, profile: str = "default"
) -> TrustedKey | None:
    """The trusted key for ``log_id`` whose identifier under ``profile`` is
    ``kid_hex``, or ``None``: a key the profile does not accept (ML-DSA-65
    under ``"cnsa2"``) is never selected, nor is one whose ``log_id`` or ``sub``
    holds U+001F. ``keys`` of ``None`` or empty selects nothing."""
    check_profile(profile)
    for key in keys or ():
        if (
            isinstance(key, TrustedKey)
            and key.fits()
            and _names_one_log(key)
            and key.log_identity == log_id
            and _accepted(key.alg, profile)
        ):
            if key_id(key, profile).hex() == kid_hex:
                return key
    return None


def accepted(alg: object, profile: str = "default") -> bool:
    """Whether ``profile`` accepts COSE algorithm ``alg``: -19, -8, -49 and -50
    by default, -50 only under ``"cnsa2"``."""
    return _accepted(alg, check_profile(profile))


def _accepted(alg: object, profile: str) -> bool:
    if type(alg) is not int:  # not a bool or a float that equals an algorithm
        return False
    if profile == "cnsa2":
        return alg == ALG_ML_DSA_87
    return alg in (ALG_ED25519, ALG_EDDSA, ALG_ML_DSA_65, ALG_ML_DSA_87)


def _key_fits_alg(key: TrustedKey, alg: int) -> bool:
    if not isinstance(key.public_key, bytes) or isinstance(key.alg, bool) or not isinstance(key.alg, int):
        return False
    if alg in _ED25519_ALGS:
        return key.alg in _ED25519_ALGS and len(key.public_key) == 32
    if alg in _MLDSA_PUBLIC_LENGTH:
        return key.alg == alg and len(key.public_key) == _MLDSA_PUBLIC_LENGTH[alg]
    return False


def _mldsa_verify(alg: int, public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Pure ML-DSA, empty context. A missing backend fails closed."""
    try:
        from cryptography.hazmat.primitives.asymmetric import mldsa

        cls = mldsa.MLDSA65PublicKey if alg == ALG_ML_DSA_65 else mldsa.MLDSA87PublicKey
        cls.from_public_bytes(bytes(public_key)).verify(bytes(signature), message)
        return True
    except Exception:
        return False


def verify_signature_profile(
    statement: bytes, key: TrustedKey, profile: str = "default"
) -> tuple[bytes | None, str | None]:
    """Check a checkpoint COSE_Sign1 against a key the caller trusts, in the
    order -03 gives: the algorithm is accepted, the key fits it, the ``kid``
    is the key's identifier, the signature has the algorithm's length, and the
    signature verifies. Returns ``(payload, None)``, or ``(None, code)`` with
    ``code`` one of ``cose-malformed``, ``alg-not-accepted``,
    ``alg-key-mismatch``, ``kid-mismatch``, ``signature-length``,
    ``signature-invalid``, or ``backend-unavailable`` (this runtime's
    cryptography cannot verify the algorithm: not a verdict on the signature).
    Raises only HashFailureError, when the platform hash fails, and
    ``ValueError`` for an unknown ``profile``.

    The caller still owns the checks that are not about the signature: the
    log identity, the content type and the claims.
    """
    check_profile(profile)
    try:
        return _verify(statement, key, profile)
    except HashFailureError:
        raise
    except Exception:
        return None, "cose-malformed"


#: The largest signed statement this implementation reads, in every library. It
#: is a limit of the implementation, not a rule of the draft.
MAX_STATEMENT_BYTES = 1 << 16


def understands_critical(header: dict) -> bool:
    """RFC 9052 Section 3.1: ``crit``, when present, lists at least one label,
    each present in the header and one the checkpoint verifier processes."""
    if 2 not in header:
        return True
    crit = header[2]
    return (
        isinstance(crit, (list, tuple))
        and len(crit) > 0
        and all(type(label) is int and label in header and label in _UNDERSTOOD_LABELS for label in crit)
    )


def _verify(statement: bytes, key: TrustedKey, profile: str) -> tuple[bytes | None, str | None]:
    import cbor2
    from cryptography.exceptions import UnsupportedAlgorithm
    from scitt_cose.cose_sign1 import CoseError, InvalidSignature, strict_decode, verify_sign1

    from ..cbor import check_structure, strip_unprotected
    from ..cbor import loads as cbor_loads
    from ..ed25519 import acceptable_signature
    from .strictcbor import check_strict

    if not isinstance(statement, (bytes, bytearray)) or not 0 < len(statement) <= MAX_STATEMENT_BYTES:
        return None, "cose-malformed"
    statement = bytes(statement)
    try:
        check_structure(statement, top_tag=18, unprotected_opaque=True)
        # The unprotected header is not signed and was read as sent above; the
        # decoders, which refuse or act on a tag, see it empty.
        statement = strip_unprotected(statement)
        strict_decode(statement)
        item = getattr(cbor_loads(statement), "value", None)
        if not (
            isinstance(item, (list, tuple))
            and len(item) == 4
            and isinstance(item[0], bytes)
            and isinstance(item[2], bytes)
            and isinstance(item[3], bytes)
        ):
            return None, "cose-malformed"
        protected_bstr, _, payload, signature = item
        # The signature covers the header bytes as sent, so their map order is
        # not judged: shipped signers write more than one.
        check_strict(protected_bstr, ordered=False)
        header = cbor2.loads(protected_bstr)
    except Exception:
        return None, "cose-malformed"
    # check_strict has refused any label that is not an integer or text.
    if not isinstance(header, dict) or not understands_critical(header):
        return None, "cose-malformed"

    alg = header.get(_HDR_ALG)
    if isinstance(alg, bool) or not isinstance(alg, int) or not _accepted(alg, profile):
        return None, "alg-not-accepted"
    if not _key_fits_alg(key, alg):
        return None, "alg-key-mismatch"
    kid = header.get(_HDR_KID)
    if not isinstance(kid, bytes) or kid != key_id(key, profile):
        return None, "kid-mismatch"
    if len(signature) != signature_length(alg):
        return None, "signature-length"

    if alg in _ED25519_ALGS:
        if not acceptable_signature(bytes(key.public_key), signature):
            return None, "signature-invalid"
        cose_key = {1: 1, -1: 6, -2: bytes(key.public_key)}
    else:
        cose_key = {1: 7, 3: alg, -1: bytes(key.public_key)}
    try:
        verify_sign1(statement, cose_key=cose_key, understood_labels=_UNDERSTOOD_LABELS)
    except (InvalidSignature, CoseError) as exc:
        # scitt-cose wraps a backend without the algorithm in the same error as a bad signature.
        if isinstance(exc.__cause__, UnsupportedAlgorithm):
            return None, "backend-unavailable"
        return None, "signature-invalid"
    return payload, None


def verify_record_signature(record: object, key: TrustedKey, profile: str = "default") -> bool:
    """Whether the JSON checkpoint record's ``signature`` verifies under
    ``key``: the record is of the log ``key`` is trusted for, its ``key_id`` is
    the key's identifier (hex) under ``profile``, and ``signature`` (hex) is the
    key's algorithm's signature over the ASCII checkpoint digest -- the bytes a
    producer's signer signs (``record.digest()``). Under ``"cnsa2"`` the key
    must be ML-DSA-87 and the record's ``root`` and ``prev_root`` (when it has
    one) the SHA-384 log's 48 bytes: a record over a SHA-256 tree is refused.
    A key whose ``log_id`` or ``sub`` holds U+001F verifies no record.
    Raises only HashFailureError, when the platform hash fails, and
    ``ValueError`` for an unknown ``profile``."""
    check_profile(profile)
    try:
        if not key.fits() or not _names_one_log(key) or getattr(record, "log_id", None) != key.log_identity:
            return False
        if not _accepted(key.alg, profile) or not _tree_fits(record, profile):
            return False
        if record.key_id != key_id(key, profile).hex():
            return False
        signature = bytes.fromhex(record.signature)
        alg = key.alg
        if len(signature) != signature_length(alg):
            return False
        message = record.digest().encode("ascii")
        if alg in _ED25519_ALGS:
            from ..ed25519 import verify

            return verify(bytes(key.public_key), message, signature)
        return _mldsa_verify(alg, bytes(key.public_key), message, signature)
    except HashFailureError:
        raise
    except Exception:
        return False


def _tree_fits(record: object, profile: str) -> bool:
    """Whether the record's roots are the profile's node size. The default
    profile reads them as it always has; CNSA 2.0 refuses another log hash."""
    if profile == "default":
        return True
    width = 2 * node_size(profile)

    def node(text: object) -> bool:
        # Exactly the node size in hex digits: no padding, whitespace or non-hex.
        return isinstance(text, str) and re.fullmatch("[0-9a-fA-F]{%d}" % width, text) is not None

    prev_size = getattr(record, "prev_size", None)
    if type(prev_size) is not int or prev_size < 0:
        return False
    # A first checkpoint has no previous root; every later one has one.
    return node(record.root) and (node(record.prev_root) if prev_size > 0 else record.prev_root == "")
