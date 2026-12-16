# SPDX-License-Identifier: Apache-2.0
"""Leaf values and inclusion proofs of draft-ietf-scitt-receipts-mmr-profile-01.

The -01 profile fixes the leaf value (Section 4) and gives the inclusion proof
an optional third element, ts-leaf-data (Section 5). Interior node values,
tree sizes, accumulators and consistency proofs are unchanged from the
profile revisions :mod:`cll.checkpoint.core` already follows.

- :func:`leaf_value` is the -01 leaf value. A CLL entry is the profile's
  entry-digest and a CLL leaf has empty ts-leaf-data, so a CLL leaf is
  ``leaf_value(index, b"", entry)``. It is passed to
  :func:`cll.checkpoint.core.add_leaf` as the leaf, with ``index`` the store's
  size before the append (Section 9.1).
- :func:`included_peak` is the profile's ``included_root`` (Section 6.2): the
  peak an inclusion path implies for a node index and value.
- :func:`encode_inclusion_proof` and :func:`decode_inclusion_proof` are the
  ``inclusion-proof-content`` CBOR array ``[index, inclusion-path,
  ? ts-leaf-data]``.

The vectors in ``mmr-profile-01-vectors/`` pin every value these produce.
"""
from __future__ import annotations

import cbor2

from ..cbor import ReceiptEncodingError, receipt_item
from .core import InvalidArgumentError, height_at, interior_hash, node_size, positional_leaf_hash

__all__ = [
    "MAX_PEAK_HEIGHT",
    "leaf_value",
    "included_peak",
    "encode_inclusion_proof",
    "decode_inclusion_proof",
]

#: The greatest height of a peak (Section 2); Section 6.1 step 2 bounds
#: ``index_height(index) + len(path)`` by it.
MAX_PEAK_HEIGHT = 62


def _require_index(index: object) -> int:
    if not isinstance(index, int) or isinstance(index, bool) or not 0 <= index < 2**64 - 1:
        raise InvalidArgumentError(f"index must be an integer in [0, 2^64 - 1): {index!r}")
    return index


def _require_value(value: object, what: str, algo: str) -> bytes:
    size = node_size(algo)
    if not isinstance(value, (bytes, bytearray)) or len(value) != size:
        raise InvalidArgumentError(f"{what} must be {size} bytes")
    return bytes(value)


def leaf_value(index: int, ts_leaf_data: bytes, entry_digest: bytes, algo: str = "sha256") -> bytes:
    """H(0x00 || be64(index + 1) || H(ts_leaf_data) || entry_digest), with H
    SHA-256 or, for ``algo="sha384"`` (MMR_SHA384), SHA-384.

    ``index`` is the zero-based MMR node index the leaf occupies (Section 4.3).
    """
    _require_index(index)
    return positional_leaf_hash(index, ts_leaf_data, entry_digest, algo)


def included_peak(index: int, node_value: bytes, path: list[bytes], algo: str = "sha256") -> bytes:
    """The peak ``path`` implies for ``node_value`` at ``index`` (Section 6.2).

    Raises :class:`InvalidArgumentError` when a path element is not the node
    value size of ``algo`` (32 bytes for SHA-256, 48 for SHA-384) or the path
    is longer than Section 6.1 step 2 allows.
    """
    i = _require_index(index)
    root = _require_value(node_value, "node_value", algo)
    g = height_at(i)
    if g + len(path) > MAX_PEAK_HEIGHT:
        raise InvalidArgumentError("inclusion path is longer than any peak allows")
    for sibling in path:
        sibling = _require_value(sibling, "inclusion path element", algo)
        if height_at(i + 1) > g:
            i += 1  # the parent of a right sibling is stored immediately after it
            root = interior_hash(sibling, root, i, algo)
        else:
            i += 2 << g  # the parent of a left sibling follows its right sibling
            root = interior_hash(root, sibling, i, algo)
        g += 1
    return root


def encode_inclusion_proof(index: int, path: list[bytes], ts_leaf_data: bytes = b"", algo: str = "sha256") -> bytes:
    """Deterministic CBOR ``[index, inclusion-path, ? ts-leaf-data]``.

    ts-leaf-data is omitted when empty, so the proof has one encoding
    (Section 5). A receipt carries these bytes wrapped in a CBOR byte string.
    """
    node_size(algo)  # an unknown hash is an error even when the path is empty
    _require_index(index)
    elems = [_require_value(x, "inclusion path element", algo) for x in path]
    content: list = [index, elems]
    if ts_leaf_data:
        content.append(bytes(ts_leaf_data))
    return cbor2.dumps(content, canonical=True)


def decode_inclusion_proof(blob: bytes, algo: str = "sha256") -> tuple[int, list[bytes], bytes]:
    """Decode ``inclusion-proof-content``; return ``(index, path, ts_leaf_data)``.

    Refuses (with :class:`InvalidArgumentError`) bytes that are not one
    deterministically encoded array of an unsigned index, an array of node
    values of ``algo``'s size (32 bytes, or 48 for ``"sha384"``) and,
    optionally, a non-empty byte string. An empty
    ts-leaf-data element is refused because the profile requires it to be
    omitted, which gives a proof one encoding.
    """
    size = node_size(algo)  # an unknown hash is an error whatever the blob holds
    try:
        item = receipt_item(blob)
    except ReceiptEncodingError as exc:
        raise InvalidArgumentError(f"inclusion proof: {exc}") from None
    if not isinstance(item, list) or len(item) not in (2, 3):
        raise InvalidArgumentError("inclusion proof must be [index, inclusion-path, ? ts-leaf-data]")
    index, path = item[0], item[1]
    if not isinstance(index, int) or isinstance(index, bool) or index < 0:
        raise InvalidArgumentError("inclusion proof index must be an unsigned integer")
    if not isinstance(path, list):
        raise InvalidArgumentError("inclusion-path must be an array")
    if not all(isinstance(x, bytes) and len(x) == size for x in path):
        raise InvalidArgumentError(f"every inclusion-path element must be {size} bytes")
    ts = b""
    if len(item) == 3:
        ts = item[2]
        if not isinstance(ts, bytes):
            raise InvalidArgumentError("ts-leaf-data must be a byte string")
        if not ts:
            raise InvalidArgumentError("an empty ts-leaf-data must be omitted")
    if height_at(index) + len(path) > MAX_PEAK_HEIGHT:
        raise InvalidArgumentError("inclusion path is longer than any peak allows")
    return index, list(path), ts
