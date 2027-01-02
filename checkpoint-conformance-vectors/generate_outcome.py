# SPDX-License-Identifier: Apache-2.0
"""Generate ``outcome-vectors.json``: what the checkpoint-outcome function of
each library says about a statement under a key list.

An outcome is ``verified``, ``no-covering-key``, ``signature-invalid``,
``malformed`` or ``claims-not-deterministic`` (the signature holds under a
covering key, but the claims are out of key order and nothing else is wrong). A case's ``keys`` is ``null`` when the caller gives no key list
(an Ed25519 statement then checks under its own ``kid``) and ``[]`` when the
caller gives an empty one (nothing is trusted). The two are different.

The Ed25519 (-8), ML-DSA-65 and ML-DSA-87 statements and keys are the ones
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

from cll.checkpoint.core import add_leaf, commitment_object, consistency_proof, leaf_hash, peaks, root_from_peaks
from cll.checkpoint.cose_wire import _consistency_proof_to_cbor, _profile_proof
from cll.checkpoint.store import MemoryNodeStore
from cll.checkpoint.witness import _checkpoint_entry_hash

HERE = pathlib.Path(__file__).resolve().parent
OUTPUT = HERE / "outcome-vectors.json"
SIGNED = HERE.parent / "go" / "witness" / "testdata" / "checkpoint_key.json"
#: Statements in the draft -01 claims form, frozen: the writers no longer make
#: them, and the cases about that form are built from these.
EARLIER_STATEMENTS = HERE / "earlier-form-statements.json"
UNORDERED_MLDSA = HERE / "mldsa-unordered-header.json"
#: The largest statement every library reads.
SIZE_LIMIT = 1 << 16
CONTENT_TYPE = "application/cll-checkpoint+cbor"

VERIFIED, UNCOVERED, BAD, MALFORMED = "verified", "no-covering-key", "signature-invalid", "malformed"
#: A statement that would verify, but is in the draft -01 claims form.
EARLIER = "earlier-form"
#: A statement refused for the key order of its claims alone, whose signature holds.
UNORDERED = "claims-not-deterministic"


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


def flip_path(proof: object) -> object:
    """A consistency proof of either form with one byte of a path changed."""
    if isinstance(proof, bytes):
        size_a, size_b, paths, right = cbor2.loads(proof)
        first = next(path for path in paths if path)
        first[0] = bytes([first[0][0] ^ 1]) + first[0][1:]
        return canonical([size_a, size_b, paths, right])
    witness = [list(path) for path in proof["witness"]]
    first = next(path for path in witness if path)
    first[0] = bytes([first[0][0] ^ 1]) + first[0][1:]
    return {**proof, "witness": witness}


def break_proof(statement: bytes) -> bytes:
    """The statement with one byte of its consistency proof's witness changed."""
    claims = dict(cbor2.loads(parts(statement)[2]))
    claims["consistency_proof"] = flip_path(claims["consistency_proof"])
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


def sign_with_unprotected(seed: bytes, protected: bytes, unprotected: bytes, payload: bytes) -> bytes:
    """``payload`` signed under exactly the header bytes given, with the encoded
    unprotected header ``unprotected`` (which the signature does not cover)."""
    to_sign = canonical(["Signature1", protected, b"", payload])
    signature = Ed25519PrivateKey.from_private_bytes(seed).sign(to_sign)
    return b"\xd2\x84" + canonical(protected) + unprotected + canonical(payload) + canonical(signature)


# In ``extra``: the header label is left out.
ABSENT = object()


def sign_minus_19(
    seed: bytes, log_id: str, payload: bytes, *, ordered: bool = True, extra: dict | None = None
) -> bytes:
    header = {1: -19, 3: CONTENT_TYPE, 4: raw_public(seed), 15: {1: log_id, 2: log_id}, **(extra or {})}
    header = {label: value for label, value in header.items() if value is not ABSENT}
    protected = canonical(header) if ordered else cbor2.dumps(dict(reversed(list(header.items()))))
    to_sign = canonical(["Signature1", protected, b"", payload])
    signature = Ed25519PrivateKey.from_private_bytes(seed).sign(to_sign)
    return sign1([protected, {}, payload, signature])


def in_earlier_form(statement: bytes) -> bool:
    """Whether a statement's claims are in the -01 form: a map-shaped proof, or,
    with no proof, a commitment that is a CBOR array of exactly the peaks of
    ``log_size`` (the rule the readers use)."""
    try:
        claims = cbor2.loads(cbor2.loads(statement).value[2])
    except Exception:  # noqa: BLE001 -- a claim cbor2 reads by its tag, in a current-form case
        return False
    if "consistency_proof" in claims:
        return not isinstance(claims["consistency_proof"], bytes)
    commitment = claims["commitment"]
    size = claims["log_size"]
    try:
        array = cbor2.loads(commitment) if commitment else None
    except Exception:  # noqa: BLE001 -- peaks concatenated are not CBOR
        array = None
    if not isinstance(array, list):
        return len(commitment) % 32 != 0
    return len(array) == len(peaks(size)) if size else not array


def split_peaks(commitment: bytes) -> list:
    """The SHA-256 peaks of a commitment of either form: the current form
    concatenates them, -01 holds a CBOR array of them."""
    if len(commitment) % 32:
        return cbor2.loads(commitment)
    return [commitment[i : i + 32] for i in range(0, len(commitment), 32)]


class Nodes(MemoryNodeStore):
    """An in-memory MMR."""

    def __init__(self, leaves: int) -> None:
        super().__init__()
        for index in range(leaves):
            add_leaf(self, leaf_hash(bytes([index]) * 32))

    def commitment(self, size: int) -> bytes:
        return b"".join(self.node(pos) for pos in peaks(size))

    def proof(self, size_a: int, size_b: int) -> bytes:
        return _profile_proof(consistency_proof(self, size_a, size_b))

    def earlier_commitment(self, size: int) -> bytes:
        return commitment_object([self.node(pos) for pos in peaks(size)])

    def earlier_proof(self, size_a: int, size_b: int) -> dict:
        return _consistency_proof_to_cbor(consistency_proof(self, size_a, size_b))


def build() -> dict:
    signed = {log["alg"]: log for log in json.loads(SIGNED.read_text())["logs"]}
    keys: dict = {}
    statements: dict = {}
    cases: list = []

    def key(name: str, log_id: str, alg: int, public: bytes) -> str:
        keys[name] = {"log_id": log_id, "alg": alg, "public_key_hex": public.hex()}
        return name

    # Statements whose claim order is one the Rust 0.2.0 writer produced.
    rust_order: set = set()

    def case(statement: str, label: str, key_list: list | None, expected: str) -> None:
        # A statement in the -01 form that would verify is not reported verified
        # (draft -06): it has an outcome of its own.
        if expected == VERIFIED and in_earlier_form(bytes.fromhex(statements[statement])):
            expected = EARLIER
        entry = {"name": f"{statement}, {label}", "statement": statement, "keys": key_list, "expected": expected}
        if expected == UNORDERED:
            # Named only for the statements the 0.2.0 Rust writer's key order
            # produced; every other outcome is false and carries no field.
            entry["rust_0_2_0_order"] = statement in rust_order
        cases.append(entry)

    eddsa = signed[-8]
    mldsa = signed[-49]
    mldsa87 = signed[-50]
    eddsa_statement = bytes.fromhex(eddsa["statements_hex"][0])
    mldsa_statement = bytes.fromhex(mldsa["statements_hex"][0])
    eddsa_public = bytes.fromhex(eddsa["public_key_hex"])
    mldsa_public = bytes.fromhex(mldsa["public_key_hex"])
    mldsa87_statement = bytes.fromhex(mldsa87["statements_hex"][0])
    mldsa87_public = bytes.fromhex(mldsa87["public_key_hex"])
    seed_19 = bytes([0x19]) * 32
    log_19 = "outcome-ed25519"
    statement_19 = sign_minus_19(seed_19, log_19, parts(eddsa_statement)[2])
    other_public = raw_public(bytes([0x42]) * 32)
    earlier = {log["alg"]: log for log in json.loads(EARLIER_STATEMENTS.read_text())["logs"]}
    earlier_grown = dict(cbor2.loads(parts(bytes.fromhex(earlier[-8]["statements_hex"][1]))[2]))
    earlier_first = dict(cbor2.loads(parts(bytes.fromhex(earlier[-8]["statements_hex"][0]))[2]))

    algorithms = [
        # name, statement, log id, key alg, public key, does the statement carry its own key
        ("eddsa", eddsa_statement, eddsa["log_id"], -8, eddsa_public, True),
        ("ed25519", statement_19, log_19, -19, raw_public(seed_19), True),
        ("ml-dsa-65", mldsa_statement, mldsa["log_id"], -49, mldsa_public, False),
        ("ml-dsa-87", mldsa87_statement, mldsa87["log_id"], -50, mldsa87_public, False),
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

    # Whole checkpoints in the -01 form, first and grown: earlier-form only where
    # the current form would verify. A bad signature, no covering key and a
    # broken proof keep their names.
    for name, alg, self_keyed in (("eddsa", -8, True), ("ml-dsa-65", -49, False)):
        log = earlier[alg]
        covering = f"{name} -01 log"
        keys[covering] = {"log_id": log["log_id"], "alg": alg, "public_key_hex": log["public_key_hex"]}
        first, grown = (bytes.fromhex(h) for h in log["statements_hex"][:2])
        for suffix, bytes_, own, covered in (
            ("first", first, VERIFIED, VERIFIED),
            ("grown", grown, VERIFIED, VERIFIED),
            ("first, bad signature", flip_signature(first), BAD, BAD),
            ("grown, broken proof", break_proof(grown), MALFORMED, MALFORMED),
        ):
            label = f"{name} -01 form {suffix}"
            statements[label] = bytes_.hex()
            unheld = MALFORMED if own == MALFORMED else UNCOVERED
            case(label, "no key list", None, own if self_keyed else unheld)
            case(label, "empty key list", [], unheld)
            case(label, "covering key", [covering], covered)

    # A broken proof under a signature that holds: no read accepts it.
    grown_claims = dict(cbor2.loads(parts(bytes.fromhex(earlier[-8]["statements_hex"][1]))[2]))
    grown_claims["consistency_proof"] = flip_path(grown_claims["consistency_proof"])
    label = "ed25519 -19 -01 form grown, signed broken proof"
    statements[label] = sign_minus_19(seed_19, log_19, canonical(grown_claims)).hex()
    case(label, "no key list", None, MALFORMED)
    case(label, "covering key", ["ed25519"], MALFORMED)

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
        elif expected == UNORDERED:
            # Named only when a key that covers the statement verifies it; the
            # claims are checked before any key, so an empty list says malformed.
            none = UNORDERED if self_keyed else MALFORMED
            empty, covered = MALFORMED, UNORDERED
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
        UNORDERED,
    )
    signed_payload(
        "unknown nested map with a repeated key",
        with_entry("zz", raw_map([(canonical("a"), canonical(0)), (canonical("a"), canonical(1))])),
    )
    ordered_entries = sorted((deterministic(k), deterministic(v)) for k, v in base.items())
    signed_payload("claims out of order", raw_map(ordered_entries[::-1]), UNORDERED)
    # Named for the order alone: any other fault in the claims, or a signature
    # that does not hold, keeps it malformed.
    three(
        "ed25519 claims out of order with a flipped signature",
        flip_signature(sign_minus_19(seed_19, log_19, raw_map(ordered_entries[::-1]))),
        "ed25519",
        self_keyed=True,
        expected=MALFORMED,
    )
    signed_payload(
        "claims out of order with a repeated claim",
        raw_map(ordered_entries[::-1] + ordered_entries[:1]),
    )
    signed_payload(
        "claims out of order with a claim name that is not text",
        raw_map(ordered_entries[::-1] + [(canonical(1), canonical(0))]),
    )
    signed_payload(
        "claims out of order with an unknown tagged value",
        raw_map(ordered_entries[::-1] + [(canonical("zz"), bytes.fromhex("c100"))]),
        UNORDERED,
    )
    grown_claims = dict(cbor2.loads(parts(bytes.fromhex(eddsa["statements_hex"][1]))[2]))
    # Only the consistency proof's own map is out of order; the claims are in order
    # and the proof is the valid one.
    unordered_proof = raw_map(
        sorted((deterministic(k), deterministic(v)) for k, v in earlier_grown["consistency_proof"].items())[::-1]
    )
    signed_payload(
        "grown claims with the consistency proof's members out of order",
        deterministic({**earlier_grown, "consistency_proof": Raw(unordered_proof)}),
        UNORDERED,
    )
    # The key orders the Rust 0.2.0 writer produced (rust/cll/src/checkpoint.rs
    # at tag crates/checkpointed-local-log-v0.2.0, encode_checkpoint_claims):
    # the six claims it always writes, then cadence, then consistency_proof,
    # each only when given. The values are the vectors' own valid ones.
    six = ("kind", "log_size", "commitment", "prev_size", "prev_commitment", "issued_at")

    def in_wire_order(label: str, claims: dict, names: tuple, expected: str, *, historical: bool) -> None:
        payload = raw_map([(deterministic(name), deterministic(claims[name])) for name in names])
        statement = f"ed25519 {label}"
        if historical:
            rust_order.add(statement)
        signed_payload(label, payload, expected)

    first = {**base, "cadence": 600}
    grown = {**grown_claims, "cadence": 600}
    in_wire_order("rust 0.2.0 order, first checkpoint", first, six, UNORDERED, historical=True)
    in_wire_order("rust 0.2.0 order, first checkpoint with cadence", first, six + ("cadence",), UNORDERED, historical=True)
    in_wire_order("rust 0.2.0 order, with proof", grown, six + ("consistency_proof",), UNORDERED, historical=True)
    in_wire_order(
        "rust 0.2.0 order, with cadence and proof",
        grown,
        six + ("cadence", "consistency_proof"),
        UNORDERED,
        historical=True,
    )
    in_wire_order(
        "claims in the Rust 0.2.0 order with an unknown claim appended",
        {**first, "zz": 1},
        six + ("zz",),
        UNORDERED,
        historical=False,
    )
    in_wire_order(
        "claims in the Rust 0.2.0 order without prev_commitment",
        first,
        ("kind", "log_size", "commitment", "prev_size", "issued_at"),
        MALFORMED,
        historical=False,
    )
    in_wire_order(
        "claims with the proof before cadence",
        grown,
        six + ("consistency_proof", "cadence"),
        UNORDERED,
        historical=False,
    )
    in_wire_order(
        "claims with cadence first",
        first,
        ("cadence",) + six,
        UNORDERED,
        historical=False,
    )
    in_wire_order(
        "claims with two of the six swapped",
        first,
        ("kind", "log_size", "commitment", "prev_size", "issued_at", "prev_commitment"),
        UNORDERED,
        historical=False,
    )
    # An order-only statement's claims are returned as signed: issued_at keeps
    # its offset, trailing zeros and excess precision.
    for text in (
        "2026-10-02T02:40:00+01:00",
        "2026-10-02T02:40:00.100Z",
        "2026-10-02T02:40:00.1234567891Z",
    ):
        in_wire_order(
            f"rust 0.2.0 order with issued_at {text}",
            {**first, "issued_at": text},
            six,
            UNORDERED,
            historical=True,
        )
    historical_payload = raw_map([(deterministic(name), deterministic(first[name])) for name in six])
    three(
        "ed25519 rust 0.2.0 order with a flipped signature",
        flip_signature(sign_minus_19(seed_19, log_19, historical_payload)),
        "ed25519",
        self_keyed=True,
        expected=MALFORMED,
    )
    grown_claims["consistency_proof"] = flip_path(grown_claims["consistency_proof"])
    grown_entries = sorted((deterministic(k), deterministic(v)) for k, v in grown_claims.items())
    signed_payload("grown claims out of order with a broken proof", raw_map(grown_entries[::-1]))
    signed_payload(
        "claim name that is not text",
        raw_map([(canonical(1), canonical(0))] + ordered_entries),
    )
    signed_payload("unknown float in its shortest form", with_entry("zz", bytes.fromhex("f93e00")), VERIFIED)
    signed_payload("unknown float that fits fewer bytes", with_entry("zz", bytes.fromhex("fb3ff8000000000000")))
    signed_payload("unknown tagged value", with_entry("zz", bytes.fromhex("c100")), VERIFIED)
    signed_payload("unknown integer not in its shortest form", with_entry("zz", bytes.fromhex("1801")))
    signed_payload("unknown indefinite-length array", with_entry("zz", bytes.fromhex("9fff")))
    signed_payload("unknown text that is not UTF-8", with_entry("zz", bytes.fromhex("61ff")))
    signed_payload("log_size written as a float", with_entry("log_size", bytes.fromhex("f93c00")))
    # A claim the reader knows takes no tag, and cadence, which never fails a
    # checkpoint by value, still fails it when its encoding is not plain.
    signed_payload("log_size holding a tag", with_entry("log_size", bytes.fromhex("c1") + canonical(base["log_size"])))
    signed_payload("cadence holding a tag", with_entry("cadence", bytes.fromhex("c100")))
    signed_payload("kind holding a tag", with_entry("kind", bytes.fromhex("c1") + canonical(base["kind"])))

    # The empty log (size 0): -04 Commitment Encoding gives it a zero-length
    # commitment, and the -01 form's empty peak array is h'80'. The first
    # checkpoint's previous commitment is zero-length in both.
    empty_log = {"log_size": 0, "commitment": b"", "prev_size": 0, "prev_commitment": b""}
    signed_claims("empty log with a zero-length commitment", **empty_log)
    signed_claims("empty log with an empty peak array commitment", **{**empty_log, "commitment": b"\x80"})
    signed_payload(
        "empty log with a null commitment",
        deterministic({**base, **empty_log, "commitment": Raw(bytes.fromhex("f6"))}),
    )
    signed_claims("empty log with a peak in its commitment", MALFORMED, **{**empty_log, "commitment": bytes(32)})
    signed_claims("empty log with an empty array previous commitment", MALFORMED, **{**empty_log, "prev_commitment": b"\x80"})
    signed_claims(
        "empty log after a previous checkpoint", MALFORMED, **{**empty_log, "prev_size": 1, "prev_commitment": bytes(32)}
    )
    signed_claims("log of one leaf with a zero-length commitment", MALFORMED, **{**empty_log, "log_size": 1})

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
    # The entry hash's JSON text is ASCII: everything outside printable ASCII is
    # escaped (UTF-16 code units), and `&`, `<`, `>` are written as themselves.
    # One log name per case, so a library that writes one differently fails it.
    for label, name in (
        ("with a non-ASCII letter", "caf\u00e9"),
        ("above U+FFFF", "log-\U0001f600"),
        ("with an ampersand", "a&b"),
        ("with angle brackets", "<a>"),
        ("with control characters", "a\x01\b\t\n\x0c\rb"),
        ("with line separators", "a\u2028\u2029b"),
        ("with DEL", "a\x7fb"),
        ("with a quote and a backslash", 'a"b\\c'),
    ):
        statement = sign_minus_19(seed_19, name, deterministic(base))
        key = f"ed25519 log name {label}"
        # No key list only: the vectors' trusted key is bound to another name.
        statements[key] = statement.hex()
        case(key, "no key list", None, VERIFIED)
        entry_hashes[key] = _checkpoint_entry_hash(statement)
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
        ("undefined", "f7", VERIFIED),
        ("an unassigned simple value", "f0", VERIFIED),
        ("an extended simple value", "f820", VERIFIED),
        ("an extended simple value below 32", "f81f", MALFORMED),
        ("a map with a boolean key", "a1f500", MALFORMED),
        # A tag is opaque in an unknown claim: its number and content are not
        # interpreted, but its bytes still have to be deterministic CBOR.
        ("a tag with a number no registry assigns", "d9ffff00", VERIFIED),
        ("a recognized tag holding content it does not fit", "c000", VERIFIED),
        ("a tag in a tag", "c1c100", VERIFIED),
        ("a tag in an array", "81c100", VERIFIED),
        ("a tag holding a simple value", "c1f7", VERIFIED),
        ("a tag whose number is not in its shortest form", "d80100", MALFORMED),
        ("a tag with no content", "c1", MALFORMED),
        ("a tag holding an integer not in its shortest form", "c11801", MALFORMED),
        ("a tag holding a repeated map key", "c1a2616100616101", MALFORMED),
        ("a tag holding a map with a boolean key", "c1a1f500", MALFORMED),
        ("a tag holding a map in length-first order", "d903e8a220001818" + "00", UNORDERED),
        ("a tag holding an indefinite-length array", "c19fff", MALFORMED),
        ("a tag holding text that is not UTF-8", "c161ff", MALFORMED),
        ("a tag holding a float that fits fewer bytes", "c1fb3ff8000000000000", MALFORMED),
        ("15 tags in a row", "c1" * 15 + "00", VERIFIED),
        ("16 tags in a row", "c1" * 16 + "00", MALFORMED),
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

    signed_extra("no content type", {3: ABSENT})
    signed_extra("another content type", {3: "application/cose"}, MALFORMED)
    signed_extra("content type that is null", {3: None}, MALFORMED)
    signed_extra("content type that is an integer", {3: 0}, MALFORMED)
    signed_extra("no content type, named by crit", {2: [3], 3: ABSENT}, MALFORMED)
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

    # Every CBOR map of a statement (the protected and unprotected header, the
    # CWT claims, a map nested in a header value the verifier does not read)
    # has integer or text keys and repeats none (the map key rule of #338).
    bad_keys = (
        ("a byte string key", canonical(b"\x00")),
        ("a float key", bytes.fromhex("f93e00")),
        ("a boolean key", bytes.fromhex("f4")),
        ("an array key", bytes.fromhex("80")),
    )
    repeats = (
        ("a repeated integer key", [(canonical(99), canonical(0)), (canonical(99), canonical(1))]),
        ("a repeated text key", [(canonical("x"), canonical(0)), (canonical("x"), canonical(1))]),
    )
    # An integer and the text of the same digits are two keys.
    distinct = [(canonical(99), canonical(0)), (canonical(-99), canonical(1)), (canonical("99"), canonical(2))]

    def map_faults(where: str, build, control: bool = True) -> None:
        """``build(entries)`` is a statement whose map at ``where`` holds the extra
        entries, with a control of valid keys that every verifier accepts."""
        for label, key in bad_keys:
            three(f"ed25519 {where} with {label}", build([(key, canonical(0))]), "ed25519", self_keyed=True, expected=MALFORMED)
        for label, entries in repeats:
            three(f"ed25519 {where} with {label}", build(entries), "ed25519", self_keyed=True, expected=MALFORMED)
        if control:
            three(f"ed25519 {where} with an integer key and the same text key", build(distinct), "ed25519", self_keyed=True)

    def in_protected(entries: list) -> bytes:
        return sign_header_19(seed_19, raw_map(pairs + entries), payload_19)

    def in_unprotected(entries: list) -> bytes:
        return sign_with_unprotected(seed_19, header_19, raw_map(entries), payload_19)

    def in_cwt(entries: list) -> bytes:
        return sign_header_19(seed_19, header_with(15, raw_map([cwt_pair, (canonical(2), canonical(log_19))] + entries)), payload_19)

    def in_unprotected_cwt(entries: list) -> bytes:
        return sign_with_unprotected(seed_19, header_19, raw_map([(canonical(15), raw_map(entries))]), payload_19)

    map_faults("protected header", in_protected)
    map_faults("unprotected header", in_unprotected)
    map_faults("CWT claims", in_cwt)
    map_faults("unprotected CWT claims", in_unprotected_cwt)
    # The unprotected header is not signed and its contents never change the
    # verdict: a label this verifier does not read, a receipts label (394) and a
    # witness countersignature (11, draft -01 Witnessing) are accepted.
    for label, value in (("label 99", canonical(0)), ("receipts label 394", canonical([b"r"])), ("countersignature label 11", canonical([canonical({1: -8}), {}, bytes(64)]))):
        three(f"ed25519 unprotected header with {label}", in_unprotected([(canonical(int(label.split()[-1])), value)]), "ed25519", self_keyed=True)
    # The unprotected header is judged as sent: its map order, a value another
    # library would interpret (label 11 holding an integer) and a half float
    # are all accepted, and it nests at most 16 arrays, maps and tags, the map
    # itself included (draft -06, "The Checkpoint"), so 15 arrays fit in it and
    # 16 do not.
    three("ed25519 unprotected header out of key order", in_unprotected([(canonical(100), canonical(0)), (canonical(99), canonical(0))]), "ed25519", self_keyed=True)
    three("ed25519 unprotected header with label 11 holding an integer", in_unprotected([(canonical(11), canonical(0))]), "ed25519", self_keyed=True)
    three("ed25519 unprotected header with a half float value", in_unprotected([(canonical(99), bytes.fromhex("f93c00"))]), "ed25519", self_keyed=True)
    three("ed25519 unprotected header nested 16 levels", in_unprotected([(canonical(99), head(4, 1) * 14 + canonical([0]))]), "ed25519", self_keyed=True)
    three("ed25519 unprotected header nested 17 levels", in_unprotected([(canonical(99), head(4, 1) * 15 + canonical([0]))]), "ed25519", self_keyed=True, expected=MALFORMED)
    # The unprotected header's values are read as an unknown claim's value is
    # (#294), without the map order check: a tag, a big integer, `undefined`,
    # any simple value and an integer past 64 bits are accepted and ignored, and
    # so is a `crit` that names a label it holds. An argument, a key, a float or
    # a big integer not in its shortest form is refused.
    for label, value in (
        ("a tagged big integer no integer holds", bytes.fromhex("c249" "01" + "00" * 8)),
        ("the integer 1", bytes.fromhex("01")),
        ("the integer -2", bytes.fromhex("21")),
        ("undefined", bytes.fromhex("f7")),
        ("an unsigned integer past int64", bytes.fromhex("1bffffffffffffffff")),
        ("a negative integer past int64", bytes.fromhex("3bffffffffffffffff")),
        ("simple value 0", bytes.fromhex("e0")),
        ("simple value 32", bytes.fromhex("f820")),
        ("a tag around a tag", bytes.fromhex("d903e8d903e900")),
        ("a negative big integer no integer holds", bytes.fromhex("c349" "01" + "00" * 8)),
        ("null and true in an array", bytes.fromhex("82f6f5")),
        ("the NaN in its shortest form", bytes.fromhex("f97e00")),
        ("a single float with no half form", bytes.fromhex("fa47c35000")),
        ("undefined inside an array", bytes.fromhex("81f7")),
    ):
        three(f"ed25519 unprotected header with {label}", in_unprotected([(canonical(99), value)]), "ed25519", self_keyed=True)
    three("ed25519 unprotected header with a crit naming a label it holds", in_unprotected([(canonical(2), canonical([99])), (canonical(99), canonical(0))]), "ed25519", self_keyed=True)
    for label, entries in (
        ("an integer value not in shortest form", [(canonical(99), bytes.fromhex("1800"))]),
        ("a key not in shortest form", [(bytes.fromhex("1863" if False else "180a"), canonical(0))]),
        ("a float value not in shortest form", [(canonical(99), bytes.fromhex("fa3f800000"))]),
        ("an indefinite length value", [(canonical(99), bytes.fromhex("9fff"))]),
        ("a text value that is not UTF-8", [(canonical(99), bytes.fromhex("61ff"))]),
        ("an extended simple value below 32", [(canonical(99), bytes.fromhex("f800"))]),
        ("a double float that a single holds", [(canonical(99), bytes.fromhex("fb3ff0000000000000"))]),
        ("a NaN with a payload", [(canonical(99), bytes.fromhex("f97e01"))]),
        ("a big integer an integer can carry", [(canonical(99), bytes.fromhex("c24101"))]),
        ("a negative big integer an integer can carry", [(canonical(99), bytes.fromhex("c34101"))]),
        ("a key that is a byte string", [(bytes.fromhex("4100"), canonical(0))]),
        ("a repeated key", [(canonical(99), canonical(0)), (canonical(99), canonical(1))]),
    ):
        three(f"ed25519 unprotected header with {label}", in_unprotected(entries), "ed25519", self_keyed=True, expected=MALFORMED)
    # The unprotected header has an element budget of its own, 10,000 array
    # elements and map entries: the map's one entry and an array of 9,999 fit.
    three("ed25519 unprotected header with 10000 elements", in_unprotected([(canonical(99), head(4, 9999) + b"\x00" * 9999)]), "ed25519", self_keyed=True)
    three("ed25519 unprotected header with 10001 elements", in_unprotected([(canonical(99), head(4, 10000) + b"\x00" * 10000)]), "ed25519", self_keyed=True, expected=MALFORMED)
    # A map inside a header value the verifier does not read, directly or in an array.
    for where, nest in (("unknown header value", lambda m: m), ("unknown header value array", lambda m: head(4, 1) + m)):
        map_faults(
            f"protected {where}",
            lambda entries, nest=nest: sign_header_19(seed_19, raw_map(pairs + [(canonical(99), nest(raw_map(entries)))]), payload_19),
        )
        map_faults(
            f"unprotected {where}",
            lambda entries, nest=nest: sign_with_unprotected(seed_19, header_19, raw_map([(canonical(99), nest(raw_map(entries)))]), payload_19),
        )
    # Two levels down: a valid map around the faulty one.
    def deep(inner: bytes) -> bytes:
        return head(4, 1) + raw_map([(canonical("a"), inner)])

    for label, key in bad_keys[:3]:
        three(
            f"ed25519 protected unknown header value holding {label} two levels down",
            sign_header_19(seed_19, raw_map(pairs + [(canonical(99), deep(raw_map([(key, canonical(0))])))]), payload_19),
            "ed25519",
            self_keyed=True,
            expected=MALFORMED,
        )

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
    signed_payload("grown claims", deterministic(grown_claims), VERIFIED)
    proof = earlier_grown["consistency_proof"]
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
            deterministic({**earlier_grown, "consistency_proof": members}),
            expected,
        )

    # prev_commitment is required; it is empty for the first checkpoint.
    signed_payload("no prev_commitment", deterministic({k: v for k, v in base.items() if k != "prev_commitment"}))
    signed_claims("prev_commitment null", MALFORMED, prev_commitment=None)

    # The proof must cover exactly the checkpoint's own growth (draft check 8:
    # tree-size-1 equals prev_size and tree-size-2 equals log_size). Sizes 1, 3
    # and 7 each have one peak, so only that comparison can fail these.
    tree = Nodes(4)

    def growth(label: str, prev_size: int, log_size: int, proof: dict, expected: str) -> None:
        # The commitments are the ones the proof itself bridges.
        signed_claims(
            label,
            expected,
            prev_size=prev_size,
            prev_commitment=tree.commitment(cbor2.loads(proof)[0]),
            log_size=log_size,
            commitment=tree.commitment(cbor2.loads(proof)[1]),
            consistency_proof=proof,
        )

    growth("growth from 1 to 7", 1, 7, tree.proof(1, 7), VERIFIED)
    growth("proof ending before log_size", 1, 7, tree.proof(1, 3), MALFORMED)
    growth("proof starting before prev_size", 3, 7, tree.proof(1, 7), MALFORMED)

    # An old peak that is still a peak has an empty path, which is an array.
    for label, paths, expected in (
        ("an empty path", [[]], VERIFIED),
        ("a null path", [None], MALFORMED),
    ):
        size_a, size_b, written, right = cbor2.loads(tree.proof(3, 4))
        assert written == [[]]
        signed_claims(
            f"consistency_proof bytes with {label}",
            expected,
            prev_size=3,
            prev_commitment=tree.commitment(3),
            log_size=4,
            commitment=tree.commitment(4),
            consistency_proof=canonical([size_a, size_b, paths, right]),
        )
    unchanged = tree.earlier_proof(3, 4)
    assert unchanged["witness"] == [[]]
    for label, witness, expected in (
        ("an empty path", [[]], VERIFIED),
        ("a null path", [None], MALFORMED),
    ):
        signed_claims(
            f"consistency_proof with {label}",
            expected,
            prev_size=3,
            prev_commitment=tree.earlier_commitment(3),
            log_size=4,
            commitment=tree.earlier_commitment(4),
            consistency_proof={**unchanged, "witness": witness},
        )

    # iss, sub (draft check 1) and the content type are text strings.
    signed_extra("iss that is bytes", {15: {1: log_19.encode(), 2: log_19}}, MALFORMED)
    signed_extra("sub that is bytes", {15: {1: log_19, 2: log_19.encode()}}, MALFORMED)
    signed_extra("content type that is bytes", {3: CONTENT_TYPE.encode()}, MALFORMED)

    # Every head of the COSE_Sign1 itself is in its shortest form.
    protected, _, payload, signature = parts(statement_19)

    def long_string(value: bytes) -> bytes:
        return b"\x5a" + len(value).to_bytes(4, "big") + value

    items = [canonical(protected), b"\xa0", canonical(payload), canonical(signature)]
    for label, envelope in (
        ("tag", b"\xd8\x12\x84" + b"".join(items)),
        ("array", b"\xd2\x98\x04" + b"".join(items)),
        ("protected header length", b"\xd2\x84" + b"".join([long_string(protected), *items[1:]])),
        ("unprotected header length", b"\xd2\x84" + b"".join([items[0], b"\xb8\x00", *items[2:]])),
        ("payload length", b"\xd2\x84" + b"".join([*items[:2], long_string(payload), items[3]])),
        ("signature length", b"\xd2\x84" + b"".join([*items[:3], long_string(signature)])),
    ):
        three(f"ed25519 {label} longer than its shortest form", envelope, "ed25519", self_keyed=True, expected=MALFORMED)
    assert b"\xd2\x84" + b"".join(items) == statement_19

    # So is every head of the CBOR array a commitment holds.
    def long_commitments(encoded: bytes) -> tuple:
        assert encoded[:3] == b"\x81\x58\x20"
        return (
            ("array", b"\x98\x01" + encoded[1:]),
            ("peak length", b"\x81\x59\x00\x20" + encoded[3:]),
        )

    for label, encoded in long_commitments(earlier_first["commitment"]):
        signed_payload(
            f"commitment {label} longer than its shortest form",
            deterministic({**earlier_first, "commitment": encoded}),
        )
    for label, encoded in long_commitments(earlier_grown["prev_commitment"]):
        signed_payload(
            f"prev_commitment {label} longer than its shortest form",
            deterministic({**earlier_grown, "prev_commitment": encoded}),
        )

    # prev_commitment is "zero-length for the first" checkpoint (draft claims
    # table): an encoded empty array is one byte.
    assert base["prev_size"] == 0
    signed_claims("first prev_commitment that is an empty array", MALFORMED, prev_commitment=b"\x80")

    # Sizes stop below 2^50, the limit of the MMR profile code in every library
    # (MAX_MMR_SIZE). 2^50-1 and 2^51-1 have one peak, 2^50 has two.
    one_peak = base["commitment"]
    two_peaks = bytes(32) + bytes([1]) * 32
    signed_claims("log_size 2^50-1", log_size=2**50 - 1)
    signed_claims("log_size 2^50", MALFORMED, log_size=2**50, commitment=two_peaks)
    signed_claims("log_size 2^51-1", MALFORMED, log_size=2**51 - 1)
    signed_claims(
        "log_size and prev_size 2^51-1",
        MALFORMED,
        log_size=2**51 - 1,
        prev_size=2**51 - 1,
        prev_commitment=one_peak,
    )

    # A proof size is the unsigned integer written: a negative one that would
    # wrap to the checkpoint's size in 64 bits is not that size.
    for member, size in (("size_a", 1), ("size_b", 7)):
        signed_claims(
            f"consistency_proof with a negative {member} that wraps to the size",
            MALFORMED,
            prev_size=1,
            prev_commitment=tree.earlier_commitment(1),
            log_size=7,
            commitment=tree.earlier_commitment(7),
            consistency_proof={**tree.earlier_proof(1, 7), member: size - 2**64},
        )

    # Text is compared as written: a byte order mark is part of it.
    signed_extra("content type starting with a byte order mark", {3: "\ufeff" + CONTENT_TYPE}, MALFORMED)

    # Validly signed, but naming an algorithm no checkpoint uses.
    signed_extra("alg ES256", {1: -7}, MALFORMED)

    # "<log>#<size>" is the pre-02 subject, which no ML-DSA checkpoint carries: it
    # names another log there, which a key held for "<log>" does not cover.
    protected, unprotected, payload, signature = parts(mldsa_statement)
    header = cbor2.loads(protected)
    header[15] = {**header[15], 2: f"{mldsa['log_id']}#{cbor2.loads(payload)['log_size']}"}
    three(
        "ml-dsa-65 pre-02 subject",
        sign1([canonical(header), unprotected, payload, signature]),
        "ml-dsa-65",
        self_keyed=False,
        expected=UNCOVERED,
    )

    # A verifier rejects no iss or sub for its characters and compares them byte
    # for byte, without normalization (draft -06, "The Checkpoint"). A writer's
    # narrower identifiers are not a rule for a reader.
    for label, text in (
        ("with a space and punctuation", "not an id!"),
        ("starting with a byte order mark", "\ufefflog"),
        ("with a decomposed accent", "cafe\u0301"),
        ("of 200 characters", "a" * 200),
    ):
        covering = f"ed25519 log {label}"
        keys[covering] = {"log_id": text, "alg": -8, "public_key_hex": raw_public(seed_19).hex()}
        statement = sign_minus_19(seed_19, text, parts(statement_19)[2])
        three(f"ed25519 iss and sub {label}", statement, covering, self_keyed=True)
    composed = "ed25519 log with a composed accent"
    keys[composed] = {"log_id": "caf\u00e9", "alg": -8, "public_key_hex": raw_public(seed_19).hex()}
    case("ed25519 iss and sub with a decomposed accent", "a key for the composed spelling", [composed], UNCOVERED)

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

    # The claims a statement refused only for its claims' order returns beside
    # its outcome, as signed (the same fields as signed_fields).
    order_only_fields: dict = {}
    for entry in cases:
        if entry["expected"] != UNORDERED or entry["statement"] in order_only_fields:
            continue
        message = cbor2.loads(bytes.fromhex(statements[entry["statement"]]))
        header = cbor2.loads(message.value[0])
        claims = cbor2.loads(message.value[2])
        order_only_fields[entry["statement"]] = {
            "log_id": header[15][1],
            "key_id": header[4].hex(),
            "log_size": claims["log_size"],
            "prev_size": claims["prev_size"],
            "issued_at": claims["issued_at"],
            "root": root_from_peaks(split_peaks(claims["commitment"])).hex(),
            "prev_root": (
                root_from_peaks(split_peaks(claims["prev_commitment"])).hex() if claims["prev_size"] else ""
            ),
            "cadence": claims.get("cadence"),
        }

    return {
        "format_version": "1",
        "note": "Generated by generate_outcome.py. keys: null is no key list, [] is an empty one.",
        "keys": keys,
        "statements": statements,
        "cases": cases,
        "signed_fields": signed_fields,
        "order_only_fields": order_only_fields,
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
