#!/usr/bin/env python3
"""Generate encoding-vectors.json: one well-signed checkpoint written in other
encodings (draft-mih-scitt-checkpointed-local-log-06, "The Checkpoint").

Each case is signed over the bytes it holds, so only its encoding is in
question. A case is "malformed" when an encoding breaks the rule,
"claims-not-deterministic" when key order is its only fault, and "verified"
(a control) when it keeps the rule. Run with --check to verify the
committed file.
"""
import argparse
import json
import pathlib
import struct
import sys

import cbor2
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

HERE = pathlib.Path(__file__).resolve().parent
OUTPUT = HERE / "encoding-vectors.json"
SOURCE = HERE / "outcome-vectors.json"
KEY = Ed25519PrivateKey.from_private_bytes(b"\x07" * 32)
PUBLIC = KEY.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


class Wide:
    """An item whose head is one step wider than it needs."""

    def __init__(self, value):
        self.value = value


class Indefinite:
    def __init__(self, value):
        self.value = value


class Float:
    def __init__(self, value, width):
        self.value, self.width = value, width


class Raw:
    def __init__(self, data):
        self.data = data


def head(major: int, argument: int, wide: bool = False) -> bytes:
    widths = [0, 1, 2, 4, 8]
    need = 0 if argument < 24 else next(w for w in widths[1:] if argument < 1 << 8 * w)
    width = widths[widths.index(need) + 1] if wide else need
    if width == 0:
        return bytes([major << 5 | argument])
    return bytes([major << 5 | 23 + widths.index(width)]) + argument.to_bytes(width, "big")


def enc(item, wide: bool = False) -> bytes:
    """``item`` in the given order, every head shortest unless it says otherwise."""
    if isinstance(item, Raw):
        return item.data
    if isinstance(item, Wide):
        return enc(item.value, True)
    if isinstance(item, Float):
        initial, code = {2: (0xF9, ">e"), 4: (0xFA, ">f"), 8: (0xFB, ">d")}[item.width]
        return bytes([initial]) + struct.pack(code, item.value)
    if isinstance(item, Indefinite):
        value = item.value
        if isinstance(value, dict):
            return b"\xbf" + b"".join(enc(k) + enc(v) for k, v in value.items()) + b"\xff"
        if isinstance(value, list):
            return b"\x9f" + b"".join(map(enc, value)) + b"\xff"
        return (b"\x5f" if isinstance(value, bytes) else b"\x7f") + enc(value) + b"\xff"
    if isinstance(item, int):
        return head(0, item, wide) if item >= 0 else head(1, -1 - item, wide)
    if isinstance(item, bytes):
        return head(2, len(item), wide) + item
    if isinstance(item, str):
        return head(3, len(item.encode()), wide) + item.encode()
    if isinstance(item, list):
        return head(4, len(item), wide) + b"".join(map(enc, item))
    if isinstance(item, dict):
        return head(5, len(item), wide) + b"".join(enc(k) + enc(v) for k, v in item.items())
    raise TypeError(item)


def ordered(entries: dict) -> dict:
    """``entries`` in the key order of RFC 8949 Section 4.2.1."""
    return {k: entries[k] for k in sorted(entries, key=enc)}


def base(statement_hex: str) -> tuple[dict, dict]:
    protected, _, payload, _ = cbor2.loads(bytes.fromhex(statement_hex)).value
    header, claims = cbor2.loads(protected), cbor2.loads(payload)
    assert enc(header) == protected and enc(claims) == payload
    return {**header, 4: PUBLIC}, claims


def build() -> dict:
    statements = json.loads(SOURCE.read_text())["statements"]
    header, claims = base(statements["ed25519 valid"])
    proof_header, proof_claims = base(statements["ed25519 rust 0.2.0 order, with proof"])
    proof = proof_claims["consistency_proof"]
    tree = cbor2.loads(proof)
    assert enc(tree) == proof

    def statement(protected=None, payload=None, unprotected=b"\xa0", tag=b"\xd2", array=None,
                  protected_item=None, payload_item=None, signature_item=None) -> str:
        protected = enc(header) if protected is None else protected
        payload = enc(claims) if payload is None else payload
        signature = KEY.sign(enc(["Signature1", protected, b"", payload]))
        items = b"".join([
            protected_item or enc(protected), unprotected, payload_item or enc(payload),
            signature_item(signature) if signature_item else enc(signature),
        ])
        return (tag + (array(items) if array else b"\x84" + items)).hex()

    def under(value, label=99) -> bytes:
        return enc({label: value})

    def extra_header(value) -> str:
        return statement(protected=enc({**header, 99: value}))

    def extra_claim(value) -> str:
        return statement(payload=enc(ordered({**claims, "x": value})))

    def with_proof(blob: bytes) -> str:
        return statement(
            protected=enc(proof_header), payload=enc(ordered({**proof_claims, "consistency_proof": blob}))
        )

    def with_entries(count: int, value) -> str:
        """A claims map of ``count`` entries, one unknown claim holding ``value``."""
        extra = {f"x{n:02}": 0 for n in range(count - len(claims) - 1)}
        entries = ordered({**claims, **extra, "y": value})
        assert len(entries) == count
        return statement(payload=enc(entries))

    lowest = Raw(b"\x3b" + b"\xff" * 8)  # -2^64, the lowest CBOR integer
    one = Raw(b"\xc2\x41\x01")  # the bignum 1
    leading_zero = Raw(b"\xc2\x49\x00\x01" + bytes(7))  # 2^56 with a leading zero byte
    large = Raw(b"\xc2\x49\x01" + bytes(8))  # 2^64, which no integer holds
    padded = Raw(b"\xc2\x4a\x00\x01" + bytes(8))  # 2^64 again, behind a leading zero byte

    cases = {
        "unchanged": statement(),
        "protected keys in another order": statement(protected=enc(dict(reversed(list(header.items()))))),
        "unprotected half-precision 1.5": statement(unprotected=under(Float(1.5, 2))),
        "protected half-precision 1.0": extra_header(Float(1.0, 2)),
        "payload half-precision 1.0": extra_claim(Float(1.0, 2)),
        "unprotected bignum no integer holds": statement(unprotected=under(large)),
        "consistency proof": with_proof(proof),
        "payload bignum no integer holds": extra_claim(large),
        "unprotected bignum tag around an integer": statement(unprotected=under(Raw(b"\xc2\x01"))),
        "unprotected byte string holding a wide integer": statement(unprotected=under([b"\x18\x01"], 394)),
    }
    # An unknown claim is ignored, however many entries the claims map holds
    # (22 to 24 cross its one-byte head) and whatever integer it carries.
    cases |= {"payload integer -2^64": extra_claim(lowest), "payload integer -2^64 in an array": extra_claim([lowest])}
    cases |= {"payload integer -2^64 in a tag": extra_claim(Raw(b"\xd9\x03\xe8" + lowest.data))}
    for count in (22, 23, 24):
        cases[f"{count} claims, one unknown holding a tag"] = with_entries(count, large)
        cases[f"{count} claims, one unknown holding -2^64"] = with_entries(count, lowest)
    # Setting one unknown claim aside leaves this many: the map head is then
    # one byte wider at 24 and again at 256.
    for kept in (24, 255, 256):
        cases[f"{kept} claims beside one holding a tag"] = with_entries(kept + 1, large)
    # A claim name is text (nested maps may still be keyed by integers).
    cases["claim holding an integer-keyed map"] = extra_claim({1: 0})
    # iss and sub are non-empty; any characters, spaces only included, pass.
    def named(iss: str, sub: str) -> str:
        return statement(protected=enc({**header, 15: {1: iss, 2: sub}}))

    cases["iss and sub of spaces"] = named(" ", " ")
    controls = list(cases)
    cases |= {"empty iss and sub": named("", ""), "empty iss": named("", "log"), "empty sub": named("log", "")}
    cases["integer claim name"] = statement(payload=enc(ordered({**claims, 1: 0})))
    cases |= {
        "wide tag head": statement(tag=b"\xd8\x12"),
        "wide array head": statement(array=lambda items: b"\x98\x04" + items),
        "indefinite array": statement(array=lambda items: b"\x9f" + items + b"\xff"),
        "wide protected string head": statement(protected_item=enc(Wide(enc(header)))),
        "wide payload string head": statement(payload_item=enc(Wide(enc(claims)))),
        "wide signature string head": statement(signature_item=lambda s: enc(Wide(s))),
        "indefinite signature string": statement(signature_item=lambda s: enc(Indefinite(s))),
        "wide protected map head": statement(protected=enc(Wide(header))),
        "indefinite protected map": statement(protected=enc(Indefinite(header))),
        "wide protected integer": statement(protected=enc({**header, 1: Wide(header[1])})),
        "protected double 1.0": extra_header(Float(1.0, 8)),
        "protected single 1.0": extra_header(Float(1.0, 4)),
        "wide unprotected map head": statement(unprotected=b"\xb8\x00"),
        "indefinite unprotected map": statement(unprotected=b"\xbf\xff"),
        "wide unprotected key": statement(unprotected=enc({Wide(99): 1})),
        "wide unprotected integer": statement(unprotected=under(Wide(1))),
        "indefinite unprotected array": statement(unprotected=under(Indefinite([1]))),
        "unprotected double 1.0": statement(unprotected=under(Float(1.0, 8))),
        "unprotected bignum 1": statement(unprotected=under(one)),
        "unprotected bignum with a leading zero": statement(unprotected=under(leading_zero)),
        "unprotected large bignum with a leading zero": statement(unprotected=under(padded)),
        "unprotected bignum 1 inside a tag": statement(unprotected=under(Raw(b"\xd9\x03\xe8\xc2\x41\x01"))),
        "unprotected bignum with an indefinite string": statement(unprotected=under(Raw(b"\xc2\x5f\x41\x01\xff"))),
        "payload large bignum with a leading zero": extra_claim(padded),
        "unprotected bignum with a truncated length": statement(unprotected=under(Raw(b"\xc2\x58"))),
        "unprotected bignum with truncated content": statement(unprotected=under(Raw(b"\xc2\x49\x01"))),
        "wide payload map head": statement(payload=enc(Wide(claims))),
        "indefinite payload map": statement(payload=enc(Indefinite(claims))),
        "wide log_size": statement(payload=enc({**claims, "log_size": Wide(claims["log_size"])})),
        "payload double 1.0": extra_claim(Float(1.0, 8)),
        "payload single 1.0": extra_claim(Float(1.0, 4)),
        "payload bignum 1": extra_claim(one),
        "wide consistency proof head": with_proof(enc(Wide(tree))),
        "indefinite consistency proof": with_proof(enc(Indefinite(tree))),
    }
    # A wire-form verifier refuses claims out of key order, at any depth.
    unordered = {
        "payload claims out of order": statement(payload=enc(dict(reversed(list(ordered(claims).items()))))),
        "nested map out of order in an unknown claim": extra_claim({"b": 0, "a": 0}),
    }
    cases |= unordered
    # A second fault keeps its own reason: order is named only when it is the only one.
    cases["claims out of order and a wrong issued_at"] = statement(
        payload=enc(dict(reversed(list(ordered({**claims, "issued_at": "yesterday"}).items())))))
    return {
        "format_version": 1,
        "note": "One well-signed checkpoint in other encodings. Every reader answers as `expected` says; "
        "a wire-form verifier accepts exactly the cases whose expected is `verified`.",
        "public_key_hex": PUBLIC.hex(),
        "cases": [
            {"name": name, "expected": "verified" if name in controls else
             "claims-not-deterministic" if name in unordered else "malformed", "statement_hex": value}
            for name, value in cases.items()
        ],
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="fail if the committed file differs")
    args = parser.parse_args()
    text = json.dumps(build(), indent=2) + "\n"
    if args.check:
        if OUTPUT.read_text() != text:
            print(f"{OUTPUT.name} is stale: run {pathlib.Path(__file__).name}", file=sys.stderr)
            return 1
        return 0
    OUTPUT.write_text(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
