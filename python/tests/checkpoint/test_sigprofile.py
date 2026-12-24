# SPDX-License-Identifier: Apache-2.0
"""The -03 checkpoint signature profile (cll-03-signature-vectors/) against
``cll.checkpoint.sigprofile``, plus the rules around it: a key is trusted for
one log, both Ed25519 labels share one key, a missing ML-DSA backend never
passes."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from cll.checkpoint import sigprofile
from cll.checkpoint.sigprofile import TrustedKey, key_id, select_key, verify_signature_profile

ROOT = Path(__file__).parents[3]
VECTORS = json.loads((ROOT / "cll-03-signature-vectors" / "vectors.json").read_text())
LOG = "log-1"


def _key(spec: dict) -> TrustedKey:
    # An OKP key has no alg label of its own; -8 stands for Ed25519.
    alg = -8 if spec["kty"] == 1 else spec["alg"]
    return TrustedKey(LOG, alg, bytes.fromhex(spec["pub"]))


@pytest.mark.parametrize("case", VECTORS["cases"], ids=[c["id"] for c in VECTORS["cases"]])
def test_vectors(case):
    payloads = {p["id"]: bytes.fromhex(p["payload_hex"]) for p in VECTORS["payloads"]}
    key = _key(case["key"])
    payload, code = verify_signature_profile(bytes.fromhex(case["cose_hex"]), key, case["profile"])
    if case["expect"] == "valid":
        assert code is None
        assert payload == payloads[case["payload"]]
        assert key_id(key, case["profile"]).hex() == case["kid"]
    elif case["expect"] in ("commitment-length", "claims-missing", "payload-not-deterministic"):
        # Check 4 with the profile's node value size (32 or 48 bytes per peak),
        # and checks 1 (CWT_Claims) and 2 (deterministic claims), follow the
        # signature rules: test_cnsa2_profile.py applies them to these vectors
        # through the checkpoint verifier. Their signatures are valid, which is
        # what this layer checks.
        assert code is None
        assert payload == payloads[case["payload"]]
    else:
        assert (payload, code) == (None, case["expect"])


def _valid(alg):
    return next(c for c in VECTORS["cases"] if c["id"].endswith("-cp1") and c["alg"] == alg and c["profile"] == "default")


def test_both_ed25519_labels_verify_under_one_key():
    c19, c8 = _valid(-19), _valid(-8)
    assert c19["key"] == c8["key"]
    key = _key(c19["key"])
    assert verify_signature_profile(bytes.fromhex(c19["cose_hex"]), key)[1] is None
    assert verify_signature_profile(bytes.fromhex(c8["cose_hex"]), key)[1] is None
    # -19 as the key's own label is the same Ed25519 key.
    key19 = TrustedKey(LOG, -19, key.public_key)
    assert verify_signature_profile(bytes.fromhex(c8["cose_hex"]), key19)[1] is None
    assert select_key([key, key19], LOG, c8["kid"]) is key


def test_select_key_binds_the_log_and_the_kid():
    c = _valid(-49)
    key = _key(c["key"])
    assert select_key([key], LOG, c["kid"]) is key
    assert select_key([key], "other-log", c["kid"]) is None
    assert select_key([key], LOG, "00" * 32) is None
    assert select_key([], LOG, c["kid"]) is None
    assert select_key(None, LOG, c["kid"]) is None


def test_a_key_that_does_not_fit_is_never_selected():
    c = _valid(-49)
    short = TrustedKey(LOG, -49, bytes.fromhex(c["key"]["pub"])[:-1])
    assert not short.fits()
    assert select_key([short], LOG, key_id(short).hex()) is None


def test_ecdsa_is_not_accepted():
    # ES256 (-7) is a scitt-cose algorithm and not a -03 one.
    c = _valid(-49)
    import cbor2

    item = list(cbor2.loads(bytes.fromhex(c["cose_hex"])).value)
    header = cbor2.loads(item[0])
    header[1] = -7
    item[0] = cbor2.dumps(header, canonical=True)
    statement = cbor2.dumps(cbor2.CBORTag(18, item), canonical=True)
    assert verify_signature_profile(statement, _key(c["key"])) == (None, "alg-not-accepted")


def test_a_header_reordered_after_signing_does_not_verify():
    c = _valid(-19)
    import cbor2

    item = list(cbor2.loads(bytes.fromhex(c["cose_hex"])).value)
    header = cbor2.loads(item[0])
    # The same map with its labels in another order is a different signed byte
    # string: order is not judged, but the signature is over the other one.
    swapped = cbor2.dumps({k: header[k] for k in sorted(header, reverse=True)})
    assert swapped != item[0]
    item[0] = swapped
    statement = cbor2.dumps(cbor2.CBORTag(18, item), canonical=True)
    assert verify_signature_profile(statement, _key(c["key"])) == (None, "signature-invalid")


@pytest.mark.parametrize("garbage", [b"", b"\x00", b"\xd2\x80", None, 7])
def test_garbage_never_raises(garbage):
    assert verify_signature_profile(garbage, _key(_valid(-49)["key"])) == (None, "cose-malformed")


def test_missing_mldsa_backend_fails_closed(monkeypatch):
    from cryptography.exceptions import UnsupportedAlgorithm
    from cryptography.hazmat.primitives.asymmetric import mldsa

    def unsupported(data):
        raise UnsupportedAlgorithm("ML-DSA is not supported by this backend")

    # The same backend call scitt-cose's verify_sign1 and the JSON-record check make.
    monkeypatch.setattr(mldsa.MLDSA65PublicKey, "from_public_bytes", staticmethod(unsupported))
    c = _valid(-49)
    payload, code = verify_signature_profile(bytes.fromhex(c["cose_hex"]), _key(c["key"]))
    # Not a verdict on the signature: the runtime cannot check it.
    assert payload is None and code == "backend-unavailable"
    assert sigprofile._mldsa_verify(-49, b"\0" * 1952, b"m", b"\0" * 3309) is False
