"""Writes ``log-key-vectors.json``: the log id and issuer a verifier returns for a
checkpoint, by its CWT ``iss`` and ``sub`` (checkpointed-local-log#493).

``python3 generate_log_key.py`` rewrites the file; ``--check`` fails if it is stale.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import cbor2

from generate_outcome import raw_public, sign_minus_19

HERE = Path(__file__).resolve().parent
OUTPUT = HERE / "log-key-vectors.json"
SEP = "\x1f"
SEED = bytes(range(64, 96))
ISS = "https://producer.example"


def vectors() -> dict:
    source = json.loads((HERE / "outcome-vectors.json").read_text())["statements"]
    statement = source["eddsa valid"]
    statement = statement if isinstance(statement, str) else statement["cose_hex"]
    payload = cbor2.loads(bytes.fromhex(statement)).value[2]
    size = cbor2.loads(payload)["log_size"]
    cases = []

    def case(name: str, iss: str, sub: str, log_id: str) -> None:
        signed = sign_minus_19(SEED, iss, payload, extra={15: {1: iss, 2: sub}})
        expected = {"outcome": "verified", "issuer": iss, "log_id": log_id}
        cases.append({"name": name, "iss": iss, "sub": sub, "cose_hex": signed.hex(), "expected": expected})

    # sub names the log the issuer's id already names: the log id is iss, as before.
    case("sub equal to iss", ISS, ISS, ISS)
    case("pre-02 sub of this size", ISS, f"{ISS}#{size}", ISS)
    # Every other sub is a second log of the same issuer, "/logs/<N>" included: a
    # verifier cannot know who is enrolled with a service, so only the joined form
    # is free of collisions. A witness may key numbered logs by the sub alone:
    # never compare its key with this id without a mapping.
    case("a /logs/<N> sub", ISS, f"{ISS}/logs/3", f"{ISS}{SEP}{ISS}/logs/3")
    case("an unrelated sub", ISS, "urn:example:log:a", f"{ISS}{SEP}urn:example:log:a")
    case("a sub of another issuer's /logs/<N> form", ISS, "https://other.example/logs/3",
         f"{ISS}{SEP}https://other.example/logs/3")
    case("pre-02 form of another size", ISS, f"{ISS}#{size + 1}", f"{ISS}{SEP}{ISS}#{size + 1}")
    # Pairs that must be told apart. New code compares (issuer, log id), which is
    # unambiguous for any characters: a verifier rejects no checkpoint for them.
    # The log id alone does not separate the last two pairs; the issuer does.
    case("issuer a/logs/1, sub equal to iss", "a/logs/1", "a/logs/1", "a/logs/1")
    case("issuer a, sub a/logs/1", "a", "a/logs/1", f"a{SEP}a/logs/1")
    case("separator in sub", "a", f"b{SEP}c", f"a{SEP}b{SEP}c")
    case("separator in iss, another sub", f"a{SEP}b", "c", f"a{SEP}b{SEP}c")
    case("separator in iss, sub equal to iss", f"a{SEP}b", f"a{SEP}b", f"a{SEP}b")
    case("the joined pair giving that text", "a", "b", f"a{SEP}b")
    different_logs = [
        ["issuer a/logs/1, sub equal to iss", "issuer a, sub a/logs/1"],
        ["separator in sub", "separator in iss, another sub"],
        ["separator in iss, sub equal to iss", "the joined pair giving that text"],
    ]
    # A trusted key is held for one log, (iss, sub) together. "sub" absent is
    # the log whose sub equals iss: a key given with an issuer only never
    # counts for the issuer's other logs.
    trust = [
        {"case": case, "iss": iss, **({} if sub is None else {"sub": sub}), "outcome": outcome}
        for case, iss, sub, outcome in (
            ("sub equal to iss", ISS, None, "verified"),
            ("sub equal to iss", ISS, ISS, "verified"),
            ("pre-02 sub of this size", ISS, None, "verified"),
            ("an unrelated sub", ISS, None, "no-covering-key"),
            ("an unrelated sub", ISS, "urn:example:log:a", "verified"),
            ("an unrelated sub", ISS, f"{ISS}/logs/3", "no-covering-key"),
            ("sub equal to iss", ISS, "urn:example:log:a", "no-covering-key"),
            ("issuer a, sub a/logs/1", "a", None, "no-covering-key"),
            ("separator in sub", f"a{SEP}b", "c", "no-covering-key"),
            ("separator in sub", "a", f"b{SEP}c", "verified"),
        )
    ]
    return {"public_key_hex": raw_public(SEED).hex(), "cases": cases, "different_logs": different_logs,
            "trust": trust}


def main() -> int:
    text = json.dumps(vectors(), indent=2) + "\n"
    if sys.argv[1:] == ["--check"]:
        if OUTPUT.read_text() != text:
            print(f"{OUTPUT.name} is stale", file=sys.stderr)
            return 1
        return 0
    OUTPUT.write_text(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
