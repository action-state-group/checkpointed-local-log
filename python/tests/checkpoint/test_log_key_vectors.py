"""The log id and issuer of a checkpoint, by its CWT ``iss`` and ``sub``."""

import json
from pathlib import Path

import pytest

from cll.checkpoint.cose_wire import checkpoint_outcome, verify_checkpoint_cose_offline
from cll.checkpoint.sigprofile import TrustedKey

VECTORS = json.loads(
    (Path(__file__).parents[3] / "checkpoint-conformance-vectors" / "log-key-vectors.json").read_text()
)
PUBLIC_KEY = bytes.fromhex(VECTORS["public_key_hex"])


@pytest.mark.parametrize("case", VECTORS["cases"], ids=lambda c: c["name"])
def test_log_key_vectors(case):
    cose = bytes.fromhex(case["cose_hex"])
    # The trusted key is held for the checkpoint's own log.
    sub = None if case["expected"]["log_id"] == case["iss"] else case["sub"]
    for keys in (None, [TrustedKey(log_id=case["iss"], public_key=PUBLIC_KEY, alg=-19, sub=sub)]):
        result = verify_checkpoint_cose_offline(cose, trusted_keys=keys)
        assert result.ok, result.errors
        expected = case["expected"]
        assert (result.decoded.issuer, result.decoded.log_id) == (expected["issuer"], expected["log_id"])


@pytest.mark.parametrize("trust", VECTORS["trust"], ids=lambda t: f"{t['case']}, key for {t['iss']} {t.get('sub')}")
def test_a_key_counts_for_one_log(trust):
    cose = next(bytes.fromhex(c["cose_hex"]) for c in VECTORS["cases"] if c["name"] == trust["case"])
    key = TrustedKey(log_id=trust["iss"], public_key=PUBLIC_KEY, alg=-19, sub=trust.get("sub"))
    assert checkpoint_outcome(cose, trusted_keys=[key]) == trust["outcome"]
    assert verify_checkpoint_cose_offline(cose, trusted_keys=[key]).ok == (trust["outcome"] == "verified")


def test_each_pair_is_two_logs():
    cases = {c["name"]: c["expected"] for c in VECTORS["cases"]}
    for first, second in VECTORS["different_logs"]:
        assert (cases[first]["issuer"], cases[first]["log_id"]) != (cases[second]["issuer"], cases[second]["log_id"])
