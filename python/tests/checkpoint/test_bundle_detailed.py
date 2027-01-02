# SPDX-License-Identifier: Apache-2.0
"""``verify_bundle_log_integrity_detailed`` keeps a bundle's fatal errors apart
from its notices; ``verify_bundle_log_integrity`` returns them joined."""
from __future__ import annotations

import dataclasses
from types import SimpleNamespace

from cll.checkpoint import (
    verify_bundle_log_integrity,
    verify_bundle_log_integrity_detailed,
)
from cll.checkpoint import emit
from tests.checkpoint.test_mldsa_checkpoint_verification import Ed25519Signer, _bundle


def _detailed(bundle):
    """The detailed result, after checking the joined one against it."""
    ok, errors, notices = verify_bundle_log_integrity_detailed(bundle)
    assert verify_bundle_log_integrity(bundle) == (ok, errors + notices)
    assert ok is (not errors)
    return ok, errors, notices


def _witnessed(bundle, *urls):
    witnesses = [SimpleNamespace(ts_url=url) for url in urls]
    return dataclasses.replace(bundle, checkpoint=dataclasses.replace(bundle.checkpoint, witnesses=witnesses))


def _stamps(monkeypatch):
    """A stamp from https://good verifies; any other is invalid."""

    def verdict(checkpoint, witness, ts_pubkey_pem=None, **_):
        if witness.ts_url == "https://good":
            return emit.StampVerdict.WITNESSED, []
        return emit.StampVerdict.INVALID, ["bad signature"]

    monkeypatch.setattr(emit, "verify_witness_stamp_tristate", verdict)


def test_a_passing_bundle_has_notices_and_no_errors():
    ok, errors, notices = _detailed(_bundle(Ed25519Signer()))
    assert ok and errors == []
    assert any("independently verified" in note for note in notices)


def test_a_failing_bundle_without_a_notice():
    bundle = dataclasses.replace(_bundle(Ed25519Signer(), with_cose=False), prior_checkpoint=None)
    ok, errors, notices = _detailed(bundle)
    assert not ok and errors and notices == []


def test_a_failing_bundle_keeps_its_notices_apart():
    bundle = _bundle(Ed25519Signer())
    checkpoint = dataclasses.replace(bundle.checkpoint, signature="00" * 64)
    ok, errors, notices = _detailed(dataclasses.replace(bundle, checkpoint=checkpoint))
    assert not ok
    assert errors == ["covering checkpoint signature does not verify"]
    assert notices


def test_a_bad_stamp_beside_a_good_one_is_a_notice(monkeypatch):
    _stamps(monkeypatch)
    ok, errors, notices = _detailed(_witnessed(_bundle(Ed25519Signer()), "https://good", "https://bad"))
    assert ok and errors == []
    assert "witness stamp (https://bad) INVALID: bad signature" in notices


def test_a_bad_stamp_alone_is_an_error(monkeypatch):
    _stamps(monkeypatch)
    ok, errors, notices = _detailed(_witnessed(_bundle(Ed25519Signer()), "https://bad"))
    assert not ok
    assert "witness stamp (https://bad) INVALID: bad signature" in errors
    assert not any("INVALID" in note for note in notices)


def test_an_unexpected_exception_is_an_error_and_keeps_the_notices_so_far(monkeypatch):
    def explode(*args, **kwargs):
        raise RuntimeError("boom")

    monkeypatch.setattr(emit, "verify_witness_stamp_tristate", explode)
    ok, errors, notices = _detailed(_witnessed(_bundle(Ed25519Signer()), "https://any"))
    assert not ok
    assert errors == ["unexpected error: boom"]
    assert notices
