"""A key whose names hold U+001F is not taken for a JSON checkpoint record (#539)."""

from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from cll.checkpoint.sigprofile import TrustedKey, select_key, verify_record_signature

DIGEST = "00" * 32


def _signed(private, log_id):
    public = private.public_key().public_bytes_raw()
    record = SimpleNamespace(
        log_id=log_id,
        key_id=public.hex(),
        signature=private.sign(DIGEST.encode("ascii")).hex(),
        digest=lambda: DIGEST,
    )
    return public, record


@pytest.mark.parametrize("names", [("a\x1fb", None), ("a", "b\x1fc"), ("a\x1fb", "c")])
def test_a_name_holding_the_separator_takes_no_record(names):
    log_id, sub = names
    private = Ed25519PrivateKey.generate()
    key = TrustedKey(log_id, -19, private.public_key().public_bytes_raw(), sub)
    public, record = _signed(private, key.log_identity)
    assert select_key([key], record.log_id, public.hex()) is None
    assert not verify_record_signature(record, key)


def test_the_two_names_apart_still_do():
    private = Ed25519PrivateKey.generate()
    key = TrustedKey("a", -19, private.public_key().public_bytes_raw(), "b")
    public, record = _signed(private, "a\x1fb")
    assert select_key([key], record.log_id, public.hex()) == key
    assert verify_record_signature(record, key)
