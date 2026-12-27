# SPDX-License-Identifier: Apache-2.0
"""The encoding rule every library applies to a checkpoint's claims map and,
except for map order, to its protected header under trusted keys: one CBOR item
with definite lengths, every argument and float in its shortest form, no tag, no
simple value but false, true and null, valid UTF-8, integer or text map keys
with none repeated, at most 16 levels and 10,000 array elements and map entries.
``ordered`` also requires the map keys of RFC 8949 Section 4.2.1: ascending by
their encoded bytes.

The value of a claim the reader does not know is opaque: it may also hold any
tag and any simple value from 0 to 19, 23, or 32 to 255, with a tag's content
one level deeper, as an array's is. Nothing else in it is relaxed.
"""
from __future__ import annotations

import struct

from ..cbor import check_minimal_bignum

__all__ = ["check_strict", "claim_entries"]

_MAX_DEPTH = 16
_MAX_ITEMS = 10_000


def check_strict(data: bytes, *, ordered: bool, int64_only: bool = False) -> None:
    """Raise ``ValueError`` unless ``data`` is one item meeting the rule.
    ``int64_only``, for the protected header, also refuses an integer outside
    int64."""
    _read(bytes(data), ordered, int64_only)


def claim_entries(data: bytes, *, ordered: bool = True, known: frozenset[str] | None = None) -> dict[str, bytes]:
    """The encoded value of each claim of a deterministically encoded claims
    map, whose keys are text strings. Raises ``ValueError`` otherwise.
    With ``known``, the value of a claim not in it is read as opaque (see above).
    ``ordered=False`` drops only the map key order, to tell a claims map out of
    order from any other that is not deterministically encoded."""
    data = bytes(data)
    if not data or data[0] >> 5 != 5:
        raise ValueError("claims payload is not a map")
    entries = {}
    for key, value in _read(data, ordered, known=known):
        if key[0] >> 5 != 3:
            raise ValueError("claim name is not a text string")
        entries[_text(key)] = value
    return entries


def _read(
    data: bytes, ordered: bool, int64_only: bool = False, known: frozenset[str] | None = None
) -> list[tuple[bytes, bytes]]:
    """Walk the item; return the encoded key and value of each entry when it
    is a map. With ``known``, the value of a top-level text key outside it is
    opaque."""
    top: list[tuple[bytes, bytes]] = []
    offset = 0
    left = _MAX_ITEMS

    def take(length: int) -> bytes:
        nonlocal offset
        if length > len(data) - offset:
            raise ValueError("CBOR item is truncated")
        offset += length
        return data[offset - length:offset]

    def item(depth: int, opaque: bool = False) -> None:
        nonlocal left
        if depth > _MAX_DEPTH:
            raise ValueError("CBOR nested too deeply")
        initial = take(1)[0]
        major, info = initial >> 5, initial & 0x1F
        if info > 27:
            raise ValueError("indefinite or reserved CBOR length")
        argument = info
        if info >= 24:
            raw = take(1 << (info - 24))
            if major == 7:
                # A simple value 32 to 255 is an extended one; below 32 it is not
                # in its shortest form.
                if (opaque and raw[0] >= 32) if info == 24 else _shortest_float(raw):
                    return
                raise ValueError("CBOR simple value or float is not in its shortest form")
            argument = int.from_bytes(raw, "big")
            if argument < (24, 1 << 8, 1 << 16, 1 << 32)[info - 24]:
                raise ValueError("CBOR argument is not in its shortest form")
        if int64_only and major <= 1 and argument >= 1 << 63:
            raise ValueError("CBOR integer is outside int64")
        if major == 7:
            if (info < 20 or info == 23) and not opaque:
                raise ValueError("CBOR simple value is not allowed")
        elif major == 2:
            take(argument)
        elif major == 3:
            take(argument).decode("utf-8")
        elif major == 6:
            if not opaque:
                raise ValueError("CBOR tag is not allowed")
            check_minimal_bignum(argument, data, offset)
            item(depth + 1, True)
        elif major in (4, 5):
            if argument > left:
                raise ValueError("CBOR item holds too many elements")
            left -= argument
            previous = None
            seen = set()
            for _ in range(argument):
                if major == 4:
                    item(depth + 1, opaque)
                    continue
                start = offset
                if start >= len(data) or data[start] >> 5 not in (0, 1, 3):
                    raise ValueError("CBOR map key is not an integer or text")
                item(depth + 1, opaque)
                key = data[start:offset]
                if ordered and previous is not None and previous >= key:
                    raise ValueError("CBOR map keys are not in deterministic order")
                # Every argument is in its shortest form: equal keys are equal bytes.
                if key in seen:
                    raise ValueError("CBOR map key is repeated")
                seen.add(key)
                previous = key
                start = offset
                value_opaque = opaque or (
                    depth == 0 and known is not None and key[0] >> 5 == 3 and _text(key) not in known
                )
                item(depth + 1, value_opaque)
                if depth == 0:
                    top.append((key, data[start:offset]))

    item(0)
    if offset != len(data):
        raise ValueError("trailing bytes after the CBOR item")
    return top


def _text(key: bytes) -> str:
    """The text of an encoded text-string key."""
    info = key[0] & 0x1F
    return key[1 if info < 24 else 1 + (1 << (info - 24)):].decode("utf-8")


def _shortest_float(raw: bytes) -> bool:
    """Whether no narrower float holds the same value, with 0x7e00 the one NaN
    (RFC 8949 Section 4.2.2)."""
    if len(raw) == 2:
        bits = int.from_bytes(raw, "big")
        return bits & 0x7C00 != 0x7C00 or bits & 0x3FF == 0 or bits == 0x7E00
    wide = len(raw) == 8
    value = struct.unpack(">d" if wide else ">f", raw)[0]
    if value != value:
        return False
    narrower = ">f" if wide else ">e"
    try:
        return struct.unpack(narrower, struct.pack(narrower, value))[0] != value
    except OverflowError:
        return True
