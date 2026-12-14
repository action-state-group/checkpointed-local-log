# SPDX-License-Identifier: Apache-2.0
"""``cll.checkpoint.errors`` -- the typed failure of a platform hash.

A verifier that cannot compute a hash cannot say its input is invalid: that
is not a negative result. ``sha256`` and ``sha384`` here turn a failing
platform hash into :class:`HashFailureError`, and the verifiers let it
propagate instead of returning ``False``. Matches TypeScript's
``HashFailureError`` (#311).
"""
from __future__ import annotations

import hashlib

from ..log import CllError

__all__ = ["HashFailureError", "as_bytes", "sha256", "sha384"]


class HashFailureError(CllError):
    """The platform hash failed, so a checkpoint, proof, receipt or signature
    could not be judged valid or invalid; ``__cause__`` is the platform error.
    The witness runner retries it instead of rejecting the row."""


def as_bytes(data: object) -> bytes:
    """``data`` as ``bytes``, so what is hashed afterwards cannot be a bad
    argument. ``TypeError`` for anything that is not bytes-like."""
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError(f"a bytes-like object is required, not {type(data).__name__!r}")
    return bytes(data)


def sha256(data: bytes) -> bytes:
    """``hashlib.sha256(data).digest()``, a failure raised as
    :class:`HashFailureError`. Only the hash itself is wrapped: the argument is
    made ``bytes`` first, so one that is not bytes-like raises its own
    ``TypeError``."""
    data = as_bytes(data)
    try:
        return hashlib.sha256(data).digest()
    except Exception as exc:
        raise HashFailureError("platform SHA-256 failed") from exc


def sha384(data: bytes) -> bytes:
    """As :func:`sha256`, for SHA-384."""
    data = as_bytes(data)
    try:
        return hashlib.sha384(data).digest()
    except Exception as exc:
        raise HashFailureError("platform SHA-384 failed") from exc
