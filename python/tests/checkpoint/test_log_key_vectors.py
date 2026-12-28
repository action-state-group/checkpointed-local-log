"""The log id and issuer of a checkpoint, by its CWT ``iss`` and ``sub``."""

import json
from pathlib import Path

import pytest

from cll.checkpoint.cose_wire import verify_checkpoint_cose_offline
from cll.checkpoint.sigprofile import TrustedKey

VECTORS = json.loads(
    (Path(__file__).parents[3] / "checkpoint-conformance-vectors" / "log-key-vectors.json").read_text()
)
PUBLIC_KEY = bytes.fromhex(VECTORS["public_key_hex"])


@pytest.mark.parametrize("case", VECTORS["cases"], ids=lambda c: c["name"])
def test_log_key_vectors(case):
    cose = bytes.fromhex(case["cose_hex"])
    # The trusted key is the issuer's, whichever log of it the checkpoint names.
    for keys in (None, [TrustedKey(log_id=case["iss"], public_key=PUBLIC_KEY, alg=-19)]):
        result = verify_checkpoint_cose_offline(cose, trusted_keys=keys)
        assert result.ok, result.errors
        expected = case["expected"]
        assert (result.decoded.issuer, result.decoded.log_id) == (expected["issuer"], expected["log_id"])


def test_each_pair_is_two_logs():
    cases = {c["name"]: c["expected"] for c in VECTORS["cases"]}
    for first, second in VECTORS["different_logs"]:
        assert (cases[first]["issuer"], cases[first]["log_id"]) != (cases[second]["issuer"], cases[second]["log_id"])
