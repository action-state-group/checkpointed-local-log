# SPDX-License-Identifier: Apache-2.0
"""Generate ``later-form-vectors.json``: what the checkpoint-outcome function
of each library that knows later forms says about a statement stating one.

A later form states the content type ``application/cll-checkpoint-v`` and a
whole number from 2. With a covering key's valid signature the outcome is
``later-form``; its payload is not read. The Rust crate does not read this
file. A case's ``keys`` is ``null`` for no key list and ``[]`` for an empty
one.

Run: ``python3 generate_later_form.py`` to rewrite the file, or
``python3 generate_later_form.py --check`` to fail if it is out of date.
"""
from __future__ import annotations

import json
import pathlib
import sys

import cbor2
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

OUTPUT = pathlib.Path(__file__).resolve().parent / "later-form-vectors.json"
ISSUER = "https://log.example"
KEY = Ed25519PrivateKey.from_private_bytes(bytes([7]) * 32)
PUBLIC = KEY.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def canonical(value: object) -> bytes:
    return cbor2.dumps(value, canonical=True)


def statement(
    content_type: str, *, payload: bytes | None = None, claims: bool = True, sub: str = ISSUER
) -> bytes:
    header = {1: -19, 3: content_type, 4: PUBLIC}
    if claims:
        header[15] = {1: ISSUER, 2: sub}
    protected = canonical(header)
    payload = canonical({"form": 2}) if payload is None else payload
    signature = KEY.sign(canonical(["Signature1", protected, b"", payload]))
    return canonical(cbor2.CBORTag(18, [protected, {}, payload, signature]))


def detached(signed: bytes) -> bytes:
    items = list(cbor2.loads(signed).value)
    items[2] = None
    return canonical(cbor2.CBORTag(18, items))


def build() -> dict:
    trusted = [{"log_id": ISSUER, "public_key_hex": PUBLIC.hex()}]
    other_log = [{"log_id": "https://other.example", "public_key_hex": PUBLIC.hex()}]
    v2 = statement("application/cll-checkpoint-v2")
    cases = [
        ("v2", v2, trusted, "later-form"),
        ("v12", statement("application/cll-checkpoint-v12"), trusted, "later-form"),
        ("v2, a payload that is no claims map", statement("application/cll-checkpoint-v2", payload=b"\x00"), trusted, "later-form"),
        ("v2, altered signature", v2[:-1] + bytes([v2[-1] ^ 1]), trusted, "signature-invalid"),
        ("v2, no key list", v2, None, "no-covering-key"),
        ("v2, empty key list", v2, [], "no-covering-key"),
        ("v2, key of another log", v2, other_log, "no-covering-key"),
        # a later form's claims are not read, so no sub is read as the pre-02 form
        *(
            (f"v2, sub {name}", statement("application/cll-checkpoint-v2", sub=ISSUER + name), trusted, "no-covering-key")
            for name in ("#0", "#1", "#undefined", "#null")
        ),
        ("v2, a number past 64 bits", statement("application/cll-checkpoint-v99999999999999999999999"), trusted, "later-form"),
        ("v2, no CWT claims", statement("application/cll-checkpoint-v2", claims=False), trusted, "malformed"),
        ("v2, detached payload", detached(v2), trusted, "malformed"),
    ]
    for name, content_type in (
        ("v1", "application/cll-checkpoint-v1"),
        ("v0", "application/cll-checkpoint-v0"),
        ("leading zero", "application/cll-checkpoint-v02"),
        ("no number", "application/cll-checkpoint-v"),
        ("upper case", "application/cll-checkpoint-V2"),
        ("trailing space", "application/cll-checkpoint-v2 "),
        ("trailing newline", "application/cll-checkpoint-v2\n"),
        ("a suffix", "application/cll-checkpoint-v2+cbor"),
        ("digits that are not ASCII", "application/cll-checkpoint-v\u0662"),
    ):
        cases.append((name, statement(content_type), trusted, "malformed"))
    return {
        "cases": [
            {"name": name, "cose_hex": cose.hex(), "keys": keys, "expected": expected}
            for name, cose, keys, expected in cases
        ]
    }


def main() -> int:
    text = json.dumps(build(), indent=1) + "\n"
    if "--check" in sys.argv[1:]:
        if OUTPUT.read_text(encoding="utf-8") != text:
            print(f"{OUTPUT.name} is out of date", file=sys.stderr)
            return 1
        return 0
    OUTPUT.write_text(text, encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
