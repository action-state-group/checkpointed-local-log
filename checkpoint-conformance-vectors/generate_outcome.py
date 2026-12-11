# SPDX-License-Identifier: Apache-2.0
"""Generate ``outcome-vectors.json``: what the checkpoint-outcome function of
each library says about a statement under a key list.

An outcome is ``verified``, ``no-covering-key``, ``signature-invalid`` or
``malformed``. A case's ``keys`` is ``null`` when the caller gives no key list
(an Ed25519 statement then checks under its own ``kid``) and ``[]`` when the
caller gives an empty one (nothing is trusted). The two are different.

The Ed25519 (-8) and ML-DSA-65 statements and keys are the ones
``go/witness/testdata/checkpoint_key.json`` already holds, because ML-DSA
signing is hedged; the non-deterministic-header statement is
``cose-vectors.json``'s. Every other statement is derived from them here, and
the -19 one is signed with a fixed seed, so the output is deterministic.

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

HERE = pathlib.Path(__file__).resolve().parent
OUTPUT = HERE / "outcome-vectors.json"
SIGNED = HERE.parent / "go" / "witness" / "testdata" / "checkpoint_key.json"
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


def sign_minus_19(seed: bytes, log_id: str, payload: bytes, *, ordered: bool = True) -> bytes:
    header = {1: -19, 3: CONTENT_TYPE, 4: raw_public(seed), 15: {1: log_id, 2: log_id}}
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

    # A header out of deterministic order verifies under its own kid, and is
    # refused once the caller gives a key list.
    reference = json.loads((HERE / "cose-vectors.json").read_text())["cases"][0]
    unordered = bytes.fromhex(reference["cose_hex"])
    header = cbor2.loads(parts(unordered)[0])
    own = key("unordered header key", header[15][1], -8, header[4])
    label_19 = "ed25519 header out of deterministic order"
    statements[label_19] = sign_minus_19(seed_19, log_19, parts(eddsa_statement)[2], ordered=False).hex()
    case(label_19, "no key list", None, VERIFIED)
    case(label_19, "empty key list", [], MALFORMED)
    case(label_19, "covering key", ["ed25519"], MALFORMED)
    # The same for ML-DSA, which only a key list can verify: malformed with one
    # or without one.
    label_mldsa = "ml-dsa-65 header out of deterministic order"
    statements[label_mldsa] = reverse_header(mldsa_statement).hex()
    case(label_mldsa, "no key list", None, MALFORMED)
    case(label_mldsa, "empty key list", [], MALFORMED)
    case(label_mldsa, "covering key", ["ml-dsa-65"], MALFORMED)
    label = "eddsa header out of deterministic order"
    statements[label] = unordered.hex()
    case(label, "no key list", None, VERIFIED)
    case(label, "empty key list", [], MALFORMED)
    case(label, "covering key", [own], MALFORMED)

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

    return {
        "format_version": "1",
        "note": "Generated by generate_outcome.py. keys: null is no key list, [] is an empty one.",
        "keys": keys,
        "statements": statements,
        "cases": cases,
        "signed_fields": signed_fields,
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
