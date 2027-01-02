"""``later-form``: a checkpoint that states a later form's content type."""

import json
from pathlib import Path

import pytest

from cll.checkpoint.cose_wire import checkpoint_outcome, verify_checkpoint_cose_offline
from cll.checkpoint.sigprofile import TrustedKey

from .test_mldsa_checkpoint_verification import MlDsaSigner

VECTORS = json.loads(
    (Path(__file__).parents[3] / "checkpoint-conformance-vectors" / "later-form-vectors.json").read_text()
)


def _keys(case):
    if case["keys"] is None:
        return None
    return [TrustedKey(k["log_id"], -19, bytes.fromhex(k["public_key_hex"])) for k in case["keys"]]


@pytest.mark.parametrize("case", VECTORS["cases"], ids=[c["name"] for c in VECTORS["cases"]])
def test_vector(case):
    cose = bytes.fromhex(case["cose_hex"])
    assert checkpoint_outcome(cose, trusted_keys=_keys(case)) == case["expected"]
    # the label never makes a statement verify
    assert not verify_checkpoint_cose_offline(cose, trusted_keys=_keys(case)).ok


@pytest.mark.parametrize("alg, profile", [(-49, "default"), (-50, "cnsa2")])
def test_ml_dsa(alg, profile):
    signer = MlDsaSigner(alg)
    log = "https://log.example"
    cose = signer.sign_cose_statement(
        b"\x00", content_type="application/cll-checkpoint-v2", issuer=log, subject=log
    )
    key = signer.trusted(log)
    if profile == "cnsa2":  # its kid is a SHA-384 thumbprint, which this signer does not write
        assert checkpoint_outcome(cose, trusted_keys=[key], profile=profile) == "malformed"
    else:
        assert checkpoint_outcome(cose, trusted_keys=[key], profile=profile) == "later-form"
        assert checkpoint_outcome(cose) == "no-covering-key"


@pytest.mark.parametrize("case", VECTORS["cases"], ids=[c["name"] for c in VECTORS["cases"]])
def test_a_later_form_waits_for_no_key(case):
    """As before this outcome had a name, no verifier asks to try again later."""
    result = verify_checkpoint_cose_offline(bytes.fromhex(case["cose_hex"]), trusted_keys=_keys(case))
    if case["expected"] in ("later-form", "signature-invalid", "no-covering-key"):
        assert not result.unverifiable
