# SPDX-License-Identifier: Apache-2.0
"""Generate ``outcome-vectors.json``: what the checkpoint-outcome function of
each library says about a statement under a key list.

An outcome is ``verified``, ``no-covering-key``, ``signature-invalid`` or
``malformed``. A case's ``keys`` is ``null`` when the caller gives no key list
(an Ed25519 statement then checks under its own ``kid``) and ``[]`` when the
caller gives an empty one (nothing is trusted). The two are different.

The Ed25519 (-8) and ML-DSA-65 statements and keys are the ones
``go/witness/testdata/checkpoint_key.json`` already holds, because ML-DSA
signing is hedged; one Ed25519 statement with an unordered header is
``cose-vectors.json``'s, and the ML-DSA one is
``mldsa-unordered-header.json``'s. Every other statement is derived from them
or signed here with a fixed seed, so the output is deterministic.

``cadence`` holds, for some verified statements, what a reader returns for the
claim: ``{"value": n}``, ``{"invalid": true}`` (present, but not an unsigned
integer up to 2^53-1) or ``{}`` (absent).

Run: ``python3 generate_outcome.py`` (needs ``cbor2`` and ``cryptography``) to
rewrite the file, or ``python3 generate_outcome.py --check`` to fail if it is
out of date.
"""
from __future__ import annotations

import json
import pathlib
import sys

import cbor2
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from cll.checkpoint.witness import _checkpoint_entry_hash

HERE = pathlib.Path(__file__).resolve().parent
OUTPUT = HERE / "outcome-vectors.json"
SIGNED = HERE.parent / "go" / "witness" / "testdata" / "checkpoint_key.json"
UNORDERED_MLDSA = HERE / "mldsa-unordered-header.json"
#: The largest statement every library reads.
SIZE_LIMIT = 1 << 16
CONTENT_TYPE = "application/cll-checkpoint+cbor"

VERIFIED, UNCOVERED, BAD, MALFORMED = "verified", "no-covering-key", "signature-invalid", "malformed"


def raw_public(seed: bytes) -> bytes:
    return Ed25519PrivateKey.from_private_bytes(seed).public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )


def canonical(value: object) -> bytes:
    return cbor2.dumps(value, canonical=True)


def parts(statement: bytes) -> list:
    return list(cbor2.loads(statement).value)


def sign1(items: list) -> bytes:
    return canonical(cbor2.CBORTag(18, items))


def flip_signature(statement: bytes) -> bytes:
    # The signature is the last item of the array, so its last byte is the statement's.
    return statement[:-1] + bytes([statement[-1] ^ 1])


def with_payload(statement: bytes, payload: bytes) -> bytes:
    protected, unprotected, _, signature = parts(statement)
    return sign1([protected, unprotected, payload, signature])


def with_short_signature(statement: bytes) -> bytes:
    protected, unprotected, payload, signature = parts(statement)
    return sign1([protected, unprotected, payload, signature[:-1]])


def with_alg(statement: bytes, alg: int) -> bytes:
    protected, unprotected, payload, signature = parts(statement)
    header = cbor2.loads(protected)
    header[1] = alg
    return sign1([canonical(header), unprotected, payload, signature])


def reverse_header(statement: bytes) -> bytes:
    """The statement with its protected header's entries in reverse order."""
    protected, unprotected, payload, signature = parts(statement)
    header = dict(reversed(list(cbor2.loads(protected).items())))
    return sign1([cbor2.dumps(header), unprotected, payload, signature])


def break_proof(statement: bytes) -> bytes:
    """The statement with one byte of its consistency proof's witness changed."""
    claims = dict(cbor2.loads(parts(statement)[2]))
    proof = dict(claims["consistency_proof"])
    witness = [list(path) for path in proof["witness"]]
    first = next(path for path in witness if path)
    first[0] = bytes([first[0][0] ^ 1]) + first[0][1:]
    proof["witness"] = witness
    claims["consistency_proof"] = proof
    return with_payload(statement, canonical(claims))


def head(major: int, argument: int) -> bytes:
    if argument < 24:
        return bytes([major << 5 | argument])
    for info, width in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if argument < 1 << (8 * width):
            return bytes([major << 5 | info]) + argument.to_bytes(width, "big")
    raise ValueError(argument)


class Raw(bytes):
    """An already encoded CBOR item."""


def deterministic(value: object) -> bytes:
    """RFC 8949 Section 4.2.1: map keys ascending by their encoded bytes (cbor2's
    canonical mode orders them by length first, the older rule)."""
    if isinstance(value, Raw):
        return bytes(value)
    if isinstance(value, dict):
        entries = sorted((deterministic(k), deterministic(v)) for k, v in value.items())
        return head(5, len(entries)) + b"".join(k + v for k, v in entries)
    if isinstance(value, list):
        return head(4, len(value)) + b"".join(map(deterministic, value))
    return canonical(value)


def raw_map(entries: list) -> bytes:
    """A map holding the encoded keys and values in the order given."""
    return head(5, len(entries)) + b"".join(k + v for k, v in entries)


def parts_after_header(statement: bytes) -> bytes:
    """The encoded unprotected header, payload and signature of ``statement``."""
    _, unprotected, payload, signature = cbor2.loads(statement).value
    return canonical(unprotected) + canonical(payload) + canonical(signature)


def sign_header_19(seed: bytes, protected: bytes, payload: bytes) -> bytes:
    """``payload`` signed under exactly the header bytes given."""
    to_sign = canonical(["Signature1", protected, b"", payload])
    signature = Ed25519PrivateKey.from_private_bytes(seed).sign(to_sign)
    return cbor2.dumps(cbor2.CBORTag(18, [protected, {}, payload, signature]), canonical=True)


def sign_minus_19(
    seed: bytes, log_id: str, payload: bytes, *, ordered: bool = True, extra: dict | None = None
) -> bytes:
    header = {1: -19, 3: CONTENT_TYPE, 4: raw_public(seed), 15: {1: log_id, 2: log_id}, **(extra or {})}
    protected = canonical(header) if ordered else cbor2.dumps(dict(reversed(list(header.items()))))
    to_sign = canonical(["Signature1", protected, b"", payload])
    signature = Ed25519PrivateKey.from_private_bytes(seed).sign(to_sign)
    return sign1([protected, {}, payload, signature])


def build() -> dict:
    signed = {log["alg"]: log for log in json.loads(SIGNED.read_text())["logs"]}
    keys: dict = {}
    statements: dict = {}
    cases: list = []

    def key(name: str, log_id: str, alg: int, public: bytes) -> str:
        keys[name] = {"log_id": log_id, "alg": alg, "public_key_hex": public.hex()}
        return name

    def case(statement: str, label: str, key_list: list | None, expected: str) -> None:
        cases.append(
            {"name": f"{statement}, {label}", "statement": statement, "keys": key_list, "expected": expected}
        )

    eddsa = signed[-8]
    mldsa = signed[-49]
    eddsa_statement = bytes.fromhex(eddsa["statements_hex"][0])
    mldsa_statement = bytes.fromhex(mldsa["statements_hex"][0])
    eddsa_public = bytes.fromhex(eddsa["public_key_hex"])
    mldsa_public = bytes.fromhex(mldsa["public_key_hex"])
    seed_19 = bytes([0x19]) * 32
    log_19 = "outcome-ed25519"
    statement_19 = sign_minus_19(seed_19, log_19, parts(eddsa_statement)[2])
    other_public = raw_public(bytes([0x42]) * 32)

    algorithms = [
        # name, statement, log id, key alg, public key, does the statement carry its own key
        ("eddsa", eddsa_statement, eddsa["log_id"], -8, eddsa_public, True),
        ("ed25519", statement_19, log_19, -19, raw_public(seed_19), True),
        ("ml-dsa-65", mldsa_statement, mldsa["log_id"], -49, mldsa_public, False),
    ]
    for name, statement, log_id, alg, public, self_keyed in algorithms:
        covering = key(f"{name}", log_id, alg, public)
        wrong_log = key(f"{name} for another log", "another-log", alg, public)
        other = key(f"another key for the {name} log", log_id, -8, other_public)
        for suffix, bytes_, with_covering, with_own in (
            ("valid", statement, VERIFIED, VERIFIED),
            ("bad signature", flip_signature(statement), BAD, BAD),
        ):
            label = f"{name} {suffix}"
            statements[label] = bytes_.hex()
            case(label, "no key list", None, with_own if self_keyed else UNCOVERED)
            case(label, "empty key list", [], UNCOVERED)
            case(label, "covering key", [covering], with_covering)
            case(label, "key for another log", [wrong_log], UNCOVERED)
            case(label, "another key", [other], UNCOVERED)
            case(label, "covering key after others", [other, wrong_log, covering], with_covering)

    # A statement no key could verify is malformed whatever the key list.
    broken = {
        "truncated": eddsa_statement[:40],
        "not COSE": b"checkpoint",
        "eddsa claims not a map": with_payload(eddsa_statement, canonical("claims")),
        "eddsa claims of another kind": with_payload(eddsa_statement, canonical({"kind": "other"})),
        "eddsa short signature": with_short_signature(eddsa_statement),
        "eddsa unaccepted algorithm": with_alg(eddsa_statement, -7),
        "ml-dsa-65 claims not a map": with_payload(mldsa_statement, canonical("claims")),
        "ml-dsa-65 short signature": with_short_signature(mldsa_statement),
    }
    for label, bytes_ in broken.items():
        statements[label] = bytes_.hex()
        covering = "ml-dsa-65" if label.startswith("ml-dsa") else "eddsa"
        case(label, "no key list", None, MALFORMED)
        case(label, "empty key list", [], MALFORMED)
        case(label, "covering key", [covering], MALFORMED)

    # A grown log's checkpoint carries a consistency proof, which is checked
    # before any key.
    for name, log, log_id, alg, public, self_keyed in (
        ("eddsa", eddsa, eddsa["log_id"], -8, eddsa_public, True),
        ("ml-dsa-65", mldsa, mldsa["log_id"], -49, mldsa_public, False),
    ):
        grown = bytes.fromhex(log["statements_hex"][1])
        for suffix, bytes_, own, none, covered in (
            ("grown", grown, VERIFIED if self_keyed else UNCOVERED, UNCOVERED, VERIFIED),
            ("grown, broken proof", break_proof(grown), MALFORMED, MALFORMED, MALFORMED),
        ):
            label = f"{name} {suffix}"
            statements[label] = bytes_.hex()
            case(label, "no key list", None, own)
            case(label, "empty key list", [], none)
            case(label, "covering key", [name], covered)

    # Header order is not judged: a statement signed over an unordered header
    # reads as any other. Reordering one after signing breaks its signature.
    def three(label: str, bytes_: bytes, covering: str, *, self_keyed: bool, expected: str = VERIFIED) -> None:
        statements[label] = bytes_.hex()
        if expected == MALFORMED:
            none = empty = covered = MALFORMED
        else:
            none = expected if self_keyed else UNCOVERED
            empty, covered = UNCOVERED, expected
        case(label, "no key list", None, none)
        case(label, "empty key list", [], empty)
        case(label, "covering key", [covering], covered)

    reference = json.loads((HERE / "cose-vectors.json").read_text())["cases"][0]
    unordered = bytes.fromhex(reference["cose_hex"])
    header = cbor2.loads(parts(unordered)[0])
    own = key("unordered header key", header[15][1], -8, header[4])
    three("eddsa header out of deterministic order", unordered, own, self_keyed=True)
    three(
        "ed25519 header out of deterministic order",
        sign_minus_19(seed_19, log_19, parts(eddsa_statement)[2], ordered=False),
        "ed25519",
        self_keyed=True,
    )
    mldsa_unordered = json.loads(UNORDERED_MLDSA.read_text())
    unordered_key = key(
        "ml-dsa-65 unordered", mldsa["log_id"], -49, bytes.fromhex(mldsa_unordered["public_key_hex"])
    )
    three(
        "ml-dsa-65 signed over an unordered header",
        bytes.fromhex(mldsa_unordered["statement_hex"]),
        unordered_key,
        self_keyed=False,
    )
    three(
        "ml-dsa-65 header reordered after signing",
        reverse_header(mldsa_statement),
        "ml-dsa-65",
        self_keyed=False,
        expected=BAD,
    )

    # Every statement below is signed with the -19 key, so only the property its
    # name gives can fail it.
    base = cbor2.loads(parts(statement_19)[2])

    def signed_claims(label: str, expected: str = VERIFIED, **changes: object) -> bytes:
        payload = deterministic({**base, **changes})
        statement = sign_minus_19(seed_19, log_19, payload)
        three(f"ed25519 {label}", statement, "ed25519", self_keyed=True, expected=expected)
        return statement

    def signed_payload(label: str, payload: bytes, expected: str = MALFORMED) -> None:
        three(
            f"ed25519 {label}",
            sign_minus_19(seed_19, log_19, payload),
            "ed25519",
            self_keyed=True,
            expected=expected,
        )

    def with_entry(name: str, encoded: bytes) -> bytes:
        return deterministic({**base, name: Raw(encoded)})

    # Claims the reader does not know are ignored; the whole map must still be
    # deterministically encoded.
    signed_claims("unknown claim", zz_extension="ignored")
    signed_claims("unknown claim named like a known one", Kind="other")
    # Bytewise order puts 24 (18 18) before -1 (20); length-first order would not.
    signed_claims("unknown nested map", zz_extension={24: [True, None, b"x", {"a": 1}], -1: 0})
    signed_payload(
        "unknown nested map in length-first order",
        with_entry("zz", raw_map([(canonical(-1), canonical(0)), (canonical(24), canonical(0))])),
    )
    signed_payload(
        "unknown nested map with a repeated key",
        with_entry("zz", raw_map([(canonical("a"), canonical(0)), (canonical("a"), canonical(1))])),
    )
    ordered_entries = sorted((deterministic(k), deterministic(v)) for k, v in base.items())
    signed_payload("claims out of order", raw_map(ordered_entries[::-1]))
    signed_payload(
        "claim name that is not text",
        raw_map([(canonical(1), canonical(0))] + ordered_entries),
    )
    signed_payload("unknown float in its shortest form", with_entry("zz", bytes.fromhex("f93e00")), VERIFIED)
    signed_payload("unknown float that fits fewer bytes", with_entry("zz", bytes.fromhex("fb3ff8000000000000")))
    signed_payload("unknown tagged value", with_entry("zz", bytes.fromhex("c100")))
    signed_payload("unknown integer not in its shortest form", with_entry("zz", bytes.fromhex("1801")))
    signed_payload("unknown indefinite-length array", with_entry("zz", bytes.fromhex("9fff")))
    signed_payload("unknown text that is not UTF-8", with_entry("zz", bytes.fromhex("61ff")))
    signed_payload("log_size written as a float", with_entry("log_size", bytes.fromhex("f93c00")))

    # issued_at: RFC 3339 with upper-case T and Z, no leap second, an offset up
    # to 23:59, and a UTC year of 0000 to 9999.
    # The witness entry hash covers issued_at as the signed text, so each of
    # these, which a UTC re-formatting would change, has its own.
    entry_hashes: dict[str, str] = {}
    for text in (
        "2026-10-02T02:40:00.000Z",
        "2026-10-02T02:40:00.1234567891Z",
        "2026-10-02T02:40:00+01:00",
        "2026-10-02T02:40:00+00:00",
        "2026-10-02T02:40:00+23:59",
        "2026-10-02T02:40:00-00:00",
        "0000-02-29T00:00:00Z",
        "9999-12-31T23:59:59Z",
    ):
        statement = signed_claims(f"issued_at {text}", issued_at=text)
        entry_hashes[f"ed25519 issued_at {text}"] = _checkpoint_entry_hash(statement)
    for text in (
        "yesterday",
        "",
        "2026-10-02 02:40:00Z",
        "2026-10-02t02:40:00z",
        "2026-12-31T23:59:60Z",
        "2026-02-30T00:00:00Z",
        "2026-10-02T24:00:00Z",
        "2026-10-02T2:40:00Z",
        "2026-10-02T02:40:00,5Z",
        "2026-10-02T02:40:00.Z",
        "2026-10-02T02:40:00+24:00",
        "2026-10-02T02:40:00+00:60",
        "2026-10-02T02:40:00Z\n",
        "0000-01-01T00:00:00+00:01",
        "9999-12-31T23:59:59-00:01",
    ):
        signed_claims(f"issued_at {text!r} refused", MALFORMED, issued_at=text)

    # cadence never fails a checkpoint; a value that is not an unsigned integer
    # up to 2^53-1 is reported as present and invalid.
    cadence: dict = {"ed25519 valid": {}}
    for label, encoded, read in (
        ("cadence 0", canonical(0), {"value": 0}),
        ("cadence 600", canonical(600), {"value": 600}),
        ("cadence 2^53-1", canonical(2**53 - 1), {"value": 2**53 - 1}),
        ("cadence 2^53", canonical(2**53), {"invalid": True}),
        ("cadence 2^64-1", canonical(2**64 - 1), {"invalid": True}),
        ("cadence -1", canonical(-1), {"invalid": True}),
        ("cadence 1.0", bytes.fromhex("f93c00"), {"invalid": True}),
        ("cadence null", canonical(None), {"invalid": True}),
        ("cadence text", canonical("600"), {"invalid": True}),
    ):
        signed_payload(label, with_entry("cadence", encoded), VERIFIED)
        cadence[f"ed25519 {label}"] = read

    # The size limit is on the whole statement.
    def padded(size: int) -> bytes:
        length = size - 400
        while True:
            statement = sign_minus_19(seed_19, log_19, deterministic({**base, "zz": bytes(length)}))
            if len(statement) == size:
                return statement
            length += size - len(statement)

    three("ed25519 statement of 65536 bytes", padded(SIZE_LIMIT), "ed25519", self_keyed=True)
    three(
        "ed25519 statement of 65537 bytes",
        padded(SIZE_LIMIT + 1),
        "ed25519",
        self_keyed=True,
        expected=MALFORMED,
    )

    # crit (RFC 9052 Section 3.1) may name only headers a checkpoint verifier
    # reads, each of them present.
    for label, crit, expected in (
        ("crit naming alg", [1], VERIFIED),
        ("crit naming every header it reads", [1, 2, 3, 4, 15], VERIFIED),
        ("crit that is empty", [], MALFORMED),
        ("crit that is not an array", 1, MALFORMED),
        ("crit naming an absent header", [5], MALFORMED),
        ("crit naming text", ["alg"], MALFORMED),
    ):
        statement = sign_minus_19(seed_19, log_19, parts(statement_19)[2], extra={2: crit})
        three(f"ed25519 {label}", statement, "ed25519", self_keyed=True, expected=expected)

    # A header that is not one well-formed map is malformed before any key is
    # looked for.
    header_19 = parts(statement_19)[0]
    entries_19 = cbor2.loads(header_19)
    pairs = [(canonical(label), canonical(value)) for label, value in entries_19.items()]
    for label, protected in (
        ("header with a repeated label", raw_map(pairs + [pairs[0]])),
        ("header of indefinite length", b"\xbf" + header_19[1:] + b"\xff"),
    ):
        statement = sign_header_19(seed_19, protected, parts(statement_19)[2])
        three(f"ed25519 {label}", statement, "ed25519", self_keyed=True, expected=MALFORMED)

    # The edges of the claims encoding rule, each in an unknown claim.
    def nested(levels: int) -> object:
        value: object = 0
        for _ in range(levels):
            value = [value]
        return value

    def elements(value: object) -> int:
        if isinstance(value, dict):
            return len(value) + sum(map(elements, value.values()))
        if isinstance(value, list):
            return len(value) + sum(map(elements, value))
        return 0

    signed_claims("unknown claim nested 16 levels deep", zz=nested(15))
    signed_claims("unknown claim nested 17 levels deep", MALFORMED, zz=nested(16))
    room = 10_000 - elements({**base, "zz": 0})
    signed_claims("claims with 10000 elements", zz=[0] * room)
    signed_claims("claims with 10001 elements", MALFORMED, zz=[0] * (room + 1))
    for label, encoded, expected in (
        ("negative zero", "f98000", VERIFIED),
        ("smallest half", "f90001", VERIFIED),
        ("smallest half written as a single", "fa33800000", MALFORMED),
        ("largest half", "f97bff", VERIFIED),
        ("largest half written as a single", "fa477fe000", MALFORMED),
        ("a single no half holds", "fa47c35000", VERIFIED),
        ("a double no single holds", "fb3ff0000000000001", VERIFIED),
        ("infinity", "f97c00", VERIFIED),
        ("infinity written as a single", "fa7f800000", MALFORMED),
        ("NaN", "f97e00", VERIFIED),
        ("NaN with a payload", "f97e01", MALFORMED),
        ("undefined", "f7", MALFORMED),
        ("an unassigned simple value", "f0", MALFORMED),
        ("a map with a boolean key", "a1f500", MALFORMED),
    ):
        signed_payload(f"unknown claim holding {label}", with_entry("zz", bytes.fromhex(encoded)), expected)

    # Header encodings no library may read, with or without keys.
    def signed_header(label: str, protected: bytes) -> None:
        statement = sign_header_19(seed_19, protected, parts(statement_19)[2])
        three(f"ed25519 {label}", statement, "ed25519", self_keyed=True, expected=MALFORMED)

    def header_with(label_: int, encoded: bytes) -> bytes:
        return raw_map([(k, encoded if k == canonical(label_) else v) for k, v in pairs])

    signed_header("header whose alg is a float", header_with(1, bytes.fromhex("f9ccc0")))
    cwt_pair = (canonical(1), canonical(log_19))
    signed_header(
        "header with a repeated CWT claim",
        header_with(15, raw_map([cwt_pair, (canonical(2), canonical(log_19)), cwt_pair])),
    )
    three(
        "ed25519 crit repeating a label 10000 times",
        sign_minus_19(seed_19, log_19, parts(statement_19)[2], extra={2: [1] * 10_000}),
        "ed25519",
        self_keyed=True,
        expected=MALFORMED,
    )
    # The header bytes written as an indefinite-length byte string.
    split = b"\xd2\x84\x5f" + canonical(header_19) + b"\xff" + parts_after_header(statement_19)
    three("ed25519 protected header in an indefinite-length string", split, "ed25519", self_keyed=True, expected=MALFORMED)

    # A protected header the verifier does not read is ignored (RFC 9052
    # Section 3.1), unless crit names it.
    payload_19 = parts(statement_19)[2]

    def signed_extra(label: str, extra: dict, expected: str = VERIFIED) -> None:
        three(
            f"ed25519 {label}",
            sign_minus_19(seed_19, log_19, payload_19, extra=extra),
            "ed25519",
            self_keyed=True,
            expected=expected,
        )

    signed_extra("unknown header label", {99: "x"})
    signed_extra("unknown header label that is text", {"x": 1})
    signed_extra("unknown header label that is negative", {-70000: b"x"})
    signed_extra("unknown header holding a float", {99: Raw(bytes.fromhex("f93c00"))})
    signed_extra("unknown header label named by crit", {2: [99], 99: "x"}, MALFORMED)
    signed_extra("unknown header label at the top of int64", {2**63 - 1: 1})
    signed_extra("header label past int64", {2**63: 1}, MALFORMED)
    # Every integer of the protected header is within int64.
    signed_extra("unknown header value at the top of int64", {99: 2**63 - 1})
    signed_extra("unknown header value at the bottom of int64", {99: -(2**63)})
    signed_extra("unknown header value past int64", {99: 2**63}, MALFORMED)
    signed_extra("unknown header value below int64", {99: -(2**63) - 1}, MALFORMED)
    signed_extra("typ past int64", {16: 2**63}, MALFORMED)
    signed_extra("CWT claim value past int64", {15: {1: log_19, 2: log_19, 99: 2**63}}, MALFORMED)
    # IV, Partial IV and countersignature headers do not belong in a signed
    # checkpoint's protected header.
    for number, name in (
        (5, "IV"),
        (6, "Partial IV"),
        (7, "counter signature"),
        (9, "CounterSignature0"),
        (11, "counter signature version 2"),
        (12, "CounterSignature0 version 2"),
    ):
        signed_extra(f"{name} header", {number: b"x"}, MALFORMED)
    signed_extra("typ that is a media type", {16: "application/cll-checkpoint+cose"})
    signed_extra("typ that is an unsigned integer", {16: 1})
    signed_extra("typ that is not a media type", {16: "x"}, MALFORMED)
    signed_extra("typ with a leading space", {16: " a/b"}, MALFORMED)
    signed_extra("typ that is a negative integer", {16: -1}, MALFORMED)
    signed_extra("typ that is bytes", {16: b"a/b"}, MALFORMED)

    # A CWT claim besides iss and sub is ignored (RFC 8392 Section 3). An iat
    # here is not a time any library reports: see signed_fields.
    def signed_cwt(label: str, claims: dict) -> None:
        signed_extra(label, {15: {1: log_19, 2: log_19, **claims}})

    signed_cwt("extra CWT claim iat", {6: 946684800})
    signed_cwt("extra CWT claim with a text key", {"x": "y"})

    # The protected header is strictly encoded, with or without a key list.
    for label, protected in (
        ("alg longer than its shortest form", header_with(1, bytes.fromhex("3812"))),
        ("kid length longer than its shortest form", header_with(4, b"\x59\x00\x20" + raw_public(seed_19))),
        (
            "header label longer than its shortest form",
            raw_map([(bytes.fromhex("1801") if k == canonical(1) else k, v) for k, v in pairs]),
        ),
        ("unknown header integer longer than its shortest form", raw_map(pairs + [(canonical(99), bytes.fromhex("1801"))])),
        ("unknown header float that fits fewer bytes", raw_map(pairs + [(canonical(99), bytes.fromhex("fb3ff8000000000000"))])),
    ):
        statement = sign_header_19(seed_19, protected, payload_19)
        three(f"ed25519 {label}", statement, "ed25519", self_keyed=True, expected=MALFORMED)

    # A member of consistency_proof the verifier does not read is ignored; the
    # ones it reads are still required.
    grown_claims = cbor2.loads(parts(bytes.fromhex(eddsa["statements_hex"][1]))[2])
    proof = grown_claims["consistency_proof"]
    signed_payload("grown claims", deterministic(grown_claims), VERIFIED)
    for label, members, expected in (
        ("unknown member", {**proof, "zz": 1}, VERIFIED),
        ("unknown member with an integer key", {**proof, 1: 0}, VERIFIED),
        ("unknown member holding a float", {**proof, "zz": Raw(bytes.fromhex("f93c00"))}, VERIFIED),
        ("unknown member holding a map", {**proof, "zz": {"a": [1]}}, VERIFIED),
        ("no old_peaks", {k: v for k, v in proof.items() if k != "old_peaks"}, MALFORMED),
        ("old_peaks null", {**proof, "old_peaks": None}, MALFORMED),
        ("new_peaks null", {**proof, "new_peaks": None}, MALFORMED),
        ("witness null", {**proof, "witness": None}, MALFORMED),
    ):
        signed_payload(
            f"consistency_proof with {label}",
            deterministic({**grown_claims, "consistency_proof": members}),
            expected,
        )

    # prev_commitment is required; it is empty for the first checkpoint.
    signed_payload("no prev_commitment", deterministic({k: v for k, v in base.items() if k != "prev_commitment"}))
    signed_claims("prev_commitment null", MALFORMED, prev_commitment=None)

    # What each library's reader returns for a verified statement, with no key
    # list: -19 reads exactly as -8 does.
    claims_19 = cbor2.loads(parts(statement_19)[2])
    signed_fields = {
        "ed25519 valid": {
            "log_id": log_19,
            "key_id": raw_public(seed_19).hex(),
            "alg": -19,
            "log_size": claims_19["log_size"],
            "prev_size": claims_19["prev_size"],
            "issued_at": claims_19["issued_at"],
        }
    }

    signed_fields["ed25519 extra CWT claim iat"] = signed_fields["ed25519 valid"]

    return {
        "format_version": "1",
        "note": "Generated by generate_outcome.py. keys: null is no key list, [] is an empty one.",
        "keys": keys,
        "statements": statements,
        "cases": cases,
        "signed_fields": signed_fields,
        "entry_hashes": entry_hashes,
        "cadence": cadence,
    }


def main() -> int:
    text = json.dumps(build(), indent=1) + "\n"
    if sys.argv[1:] == ["--check"]:
        if OUTPUT.read_text() != text:
            print(f"{OUTPUT.name} is out of date; run generate_outcome.py", file=sys.stderr)
            return 1
        return 0
    OUTPUT.write_text(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
