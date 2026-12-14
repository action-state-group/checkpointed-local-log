# SPDX-License-Identifier: Apache-2.0
"""A failing platform hash cannot say an input is invalid: every verifier that
used to read it as a negative raises ``HashFailureError`` (cause kept), and an
input that really is invalid still gets its negative."""
from __future__ import annotations

import dataclasses
import hashlib
import pathlib
import re

import pytest

from cll.checkpoint import core, emit
from cll.checkpoint.bundle import verify_bundle_log_integrity_detailed
from cll.checkpoint.cose_wire import (
    checkpoint_key_header,
    checkpoint_outcome,
    checkpoint_to_cose,
    verify_checkpoint_cose_offline,
)
from cll.checkpoint.errors import HashFailureError
from cll.checkpoint.index import RangeProof as SeqRangeProof
from cll.checkpoint.index import verify_range as verify_seq_range
from cll.checkpoint.sigprofile import ALG_ML_DSA_65, TrustedKey, key_id, verify_record_signature
from cll.checkpoint.store import MemoryNodeStore
from cll.signing import LocalSigner
from tests.checkpoint.conftest import Ed25519TestSigner
from tests.checkpoint.test_mldsa_checkpoint_verification import Ed25519Signer, _bundle


class _Sha256:
    """``hashlib.sha256`` that raises at call ``at`` (every call from ``at`` on
    when ``persistent``); ``at=0`` only counts."""

    def __init__(self, monkeypatch, at: int = 0, persistent: bool = False) -> None:
        self.calls = 0
        self.errors: list = []
        real = hashlib.sha256

        def sha256(*args, **kwargs):
            self.calls += 1
            if at and (self.calls == at or (persistent and self.calls > at)):
                self.errors.append(RuntimeError(f"platform hash down, call {self.calls}"))
                raise self.errors[-1]
            return real(*args, **kwargs)

        monkeypatch.setattr(hashlib, "sha256", sha256)


def _calls(monkeypatch, run) -> int:
    with monkeypatch.context() as patched:
        counter = _Sha256(patched)
        run()
    return counter.calls


def _assert_every_call_failure_raises(monkeypatch, run, *, first: int = 1, last: int | None = None) -> None:
    """One failure at each hash call in turn raises ``HashFailureError`` whose
    cause is the platform error."""
    total = last or _calls(monkeypatch, run)
    assert total >= first
    for at in range(first, total + 1):
        with monkeypatch.context() as patched:
            failing = _Sha256(patched, at)
            with pytest.raises(HashFailureError) as raised:
                run()
            assert raised.value.__cause__ is failing.errors[0], at


# -- the MMR proofs ------------------------------------------------------------


def _mmr(n: int, seed: int = 0) -> tuple[MemoryNodeStore, list[bytes]]:
    store = MemoryNodeStore()
    digests = [hashlib.sha256(f"{seed}:{i}".encode()).digest() for i in range(n)]
    for digest in digests:
        core.add_leaf(store, core.leaf_hash(digest))
    return store, digests


def _root(store: MemoryNodeStore, size: int) -> bytes:
    return core.root_from_peaks([store.node(p) for p in core.peaks(size)])


def test_verify_inclusion_raises_when_the_hash_fails(monkeypatch):
    store, digests = _mmr(7)
    size = store.size()
    root = _root(store, size)
    proof = core.inclusion_proof(store, 4, size)
    run = lambda: core.verify_inclusion(root, size, 4, digests[4], proof)  # noqa: E731
    assert run() is True
    _assert_every_call_failure_raises(monkeypatch, run)


def test_verify_inclusion_still_rejects_an_invalid_proof(monkeypatch):
    store, digests = _mmr(7)
    size = store.size()
    root = _root(store, size)
    proof = core.inclusion_proof(store, 4, size)
    assert core.verify_inclusion(root, size, 4, digests[3], proof) is False
    assert core.verify_inclusion(root, size, 4, b"short", proof) is False


def test_verify_consistency_raises_when_the_hash_fails(monkeypatch):
    store, _ = _mmr(7)
    size_a, size_b = core.node_count(3), store.size()
    proof = core.consistency_proof(store, size_a, size_b)
    roots = _root(store, size_a), _root(store, size_b)
    run = lambda: core.verify_consistency(roots[0], size_a, roots[1], size_b, proof)  # noqa: E731
    assert run() is True
    _assert_every_call_failure_raises(monkeypatch, run)


def test_verify_consistency_still_rejects_a_fork(monkeypatch):
    store, _ = _mmr(7)
    fork, _ = _mmr(7, seed=1)
    size_a, size_b = core.node_count(3), store.size()
    proof = core.consistency_proof(store, size_a, size_b)
    assert not core.verify_consistency(_root(fork, size_a), size_a, _root(store, size_b), size_b, proof)


def test_verify_range_raises_when_the_hash_fails(monkeypatch):
    store, digests = _mmr(7)
    size = store.size()
    root = _root(store, size)
    proof = core.range_proof(store, 1, 4, size)
    run = lambda: core.verify_range(root, size, 1, 4, digests[1:5], proof)  # noqa: E731
    assert run() is True
    _assert_every_call_failure_raises(monkeypatch, run)
    assert core.verify_range(root, size, 1, 4, [digests[0], *digests[2:5]], proof) is False


def test_the_seq_range_wrapper_raises_when_the_hash_fails(monkeypatch):
    store, digests = _mmr(5)
    size = store.size()
    root = _root(store, size)
    core_proof = core.range_proof(store, 1, 4, size)
    proof = SeqRangeProof(2, 5, size, 1, 4, core_proof.witness)
    run = lambda: verify_seq_range(root, 2, 5, digests[1:5], proof)  # noqa: E731
    assert run() is True
    _assert_every_call_failure_raises(monkeypatch, run)
    assert verify_seq_range(root, 2, 5, [digests[0], *digests[2:5]], proof) is False


# -- COSE checkpoints ----------------------------------------------------------


def _signed_checkpoint(signer: Ed25519TestSigner, *, tamper: bool = False) -> bytes:
    store, _ = _mmr(3, seed=1)
    size_a = store.size()
    root_a = _root(store, size_a).hex()
    for i in range(4):
        core.add_leaf(store, core.leaf_hash(hashlib.sha256(f"1:{i + 3}".encode()).digest()))
    size_b = store.size()
    proof = core.consistency_proof(store, size_a, size_b)
    cp = emit.CheckpointRecord(
        v=1, kind="mmr_checkpoint", log_id="log-a", mmr_size=size_b, root=_root(store, size_b).hex(),
        prev_size=size_a, prev_root=root_a, key_id=signer.key_id, timestamp="2026-08-26T00:00:00Z",
        signature="",
    )  # fmt: skip
    peaks = lambda size: [store.node(p) for p in core.peaks(size)]  # noqa: E731
    statement = checkpoint_to_cose(cp, signer, peaks(size_b), prev_peak_hashes=peaks(size_a), consistency_proof=proof)
    if tamper:
        statement = statement[:-1] + bytes([statement[-1] ^ 0xFF])
    return statement


def test_cose_checkpoint_verification_raises_when_the_hash_fails(monkeypatch):
    statement = _signed_checkpoint(Ed25519TestSigner())
    assert verify_checkpoint_cose_offline(statement).ok
    assert checkpoint_outcome(statement) == "verified"
    # One failure at each hash call in turn (the peak roots, the consistency
    # proof, the key check): none reads as a malformed or invalid statement.
    _assert_every_call_failure_raises(monkeypatch, lambda: verify_checkpoint_cose_offline(statement))
    _assert_every_call_failure_raises(monkeypatch, lambda: checkpoint_outcome(statement))


def test_cose_checkpoint_hashes_failing_everywhere_raise(monkeypatch):
    statement = _signed_checkpoint(Ed25519TestSigner())
    for run in (lambda: verify_checkpoint_cose_offline(statement), lambda: checkpoint_outcome(statement)):
        with monkeypatch.context() as patched:
            failing = _Sha256(patched, 1, persistent=True)
            with pytest.raises(HashFailureError) as raised:
                run()
            assert raised.value.__cause__ is failing.errors[0]


def test_cose_checkpoint_verification_still_rejects_an_invalid_statement():
    statement = _signed_checkpoint(Ed25519TestSigner(), tamper=True)
    result = verify_checkpoint_cose_offline(statement)
    assert result.ok is False and result.errors


# -- key identifiers and signatures --------------------------------------------

ML_DSA_KEY = TrustedKey("log-a", ALG_ML_DSA_65, bytes(1952))


@pytest.mark.parametrize("profile", ["default", "cnsa2"])
def test_key_id_raises_when_the_hash_fails(monkeypatch, profile):
    real = hashlib.sha384
    errors: list = []

    def fail(*args, **kwargs):
        errors.append(RuntimeError("platform hash down"))
        raise errors[-1]

    with monkeypatch.context() as patched:
        patched.setattr(hashlib, "sha256", fail)
        patched.setattr(hashlib, "sha384", fail)
        with pytest.raises(HashFailureError) as raised:
            key_id(ML_DSA_KEY, profile)
        assert raised.value.__cause__ is errors[0]
    assert key_id(ML_DSA_KEY, profile) == (real if profile == "cnsa2" else hashlib.sha256)(
        __import__("cbor2").dumps({1: 7, 3: ML_DSA_KEY.alg, -1: ML_DSA_KEY.public_key}, canonical=True)
    ).digest()


def test_the_key_identifier_of_an_ed25519_key_needs_no_hash(monkeypatch):
    _Sha256(monkeypatch, 1, persistent=True)
    assert key_id(TrustedKey("log-a", -8, bytes(range(32)))) == bytes(range(32))


def test_a_trusted_key_check_raises_when_the_hash_fails(monkeypatch):
    statement = _signed_checkpoint(Ed25519TestSigner())
    with monkeypatch.context() as patched:
        failing = _Sha256(patched, 1, persistent=True)
        with pytest.raises(HashFailureError) as raised:
            verify_checkpoint_cose_offline(statement, trusted_keys=[ML_DSA_KEY])
        assert raised.value.__cause__ is failing.errors[0]
    assert not verify_checkpoint_cose_offline(statement, trusted_keys=[ML_DSA_KEY]).ok


def test_the_key_header_raises_when_hashing_the_key_identifier_fails(monkeypatch):
    pytest.importorskip("cryptography.hazmat.primitives.asymmetric.mldsa")
    from tests.checkpoint.test_mldsa_checkpoint_verification import MlDsaSigner

    signer = MlDsaSigner()
    keys = [signer.trusted("log-a")]
    statement = signer.sign_cose_statement(b"x", content_type="application/cbor", issuer="log-a", subject="s")
    assert checkpoint_key_header(statement, keys)  # a key header for the ML-DSA key
    with monkeypatch.context() as patched:
        failing = _Sha256(patched, 1)
        with pytest.raises(HashFailureError) as raised:
            checkpoint_key_header(statement, keys)
        assert raised.value.__cause__ is failing.errors[0]
    # A statement no key covers gets no header, with no hash needed.
    assert checkpoint_key_header(statement, [ML_DSA_KEY]) == {}


def test_a_bad_argument_is_not_a_hash_failure():
    from cll.checkpoint.errors import sha256

    with pytest.raises(TypeError):
        sha256(None)  # type: ignore[arg-type]
    # A buffer that is not contiguous is read, not a platform failure.
    assert sha256(memoryview(b"abcdef")[::2]) == hashlib.sha256(b"ace").digest()
    assert sha256(memoryview(b"abc")) == hashlib.sha256(b"abc").digest()
    assert LocalSigner(key_id="k", secret=memoryview(b"s" * 32)).sign("ab")
    with pytest.raises(TypeError):
        LocalSigner(key_id="k", secret=None).sign("ab")  # type: ignore[arg-type]
    cp = emit.CheckpointRecord(
        v=1, kind="mmr_checkpoint", log_id="log-a", mmr_size=1, root="aa" * 32, prev_size=0, prev_root="",
        key_id="k", timestamp="2026-10-01T00:00:00Z", signature="",
    )  # fmt: skip
    assert emit.verify_checkpoint_signature(cp, LocalSigner(key_id="k", secret=None)) is False  # type: ignore[arg-type]


def _record(signer: Ed25519Signer) -> emit.CheckpointRecord:
    cp = emit.CheckpointRecord(
        v=1, kind="mmr_checkpoint", log_id="log-a", mmr_size=1, root="aa" * 32, prev_size=0, prev_root="",
        key_id=signer.key_id, timestamp="2026-10-01T00:00:00Z", signature="",
    )  # fmt: skip
    return dataclasses.replace(cp, signature=signer.sign(cp.digest()))


def test_record_signature_checks_raise_when_the_hash_fails(monkeypatch):
    signer = Ed25519Signer()
    cp = _record(signer)
    trusted = [signer.trusted("log-a")]
    runs = (
        lambda: verify_record_signature(cp, trusted[0]),
        lambda: emit.verify_checkpoint_signature_offline(cp),
        lambda: emit.verify_checkpoint_signature_offline(cp, trusted_keys=trusted),
    )
    for run in runs:
        assert run() is True
        _assert_every_call_failure_raises(monkeypatch, run)
    forged = dataclasses.replace(cp, signature="00" * 64)
    assert not any(
        check(forged)
        for check in (
            lambda c: verify_record_signature(c, trusted[0]),
            lambda c: emit.verify_checkpoint_signature_offline(c),
            lambda c: emit.verify_checkpoint_signature_offline(c, trusted_keys=trusted),
        )
    )


def test_the_hmac_signature_checks_raise_when_the_hash_fails(monkeypatch):
    from tests.ledger.test_checkpoint import _make_mmr_with_leaves
    from cll.ledger import checkpoint as ledger_checkpoint

    signer = LocalSigner(key_id="k", secret=b"s" * 32)
    cp = emit.CheckpointRecord(
        v=1, kind="mmr_checkpoint", log_id="log-a", mmr_size=1, root="aa" * 32, prev_size=0, prev_root="",
        key_id="k", timestamp="2026-10-01T00:00:00Z", signature="",
    )  # fmt: skip
    cp = dataclasses.replace(cp, signature=signer.sign(cp.digest()))
    assert emit.verify_checkpoint_signature(cp, signer)
    _assert_every_call_failure_raises(monkeypatch, lambda: emit.verify_checkpoint_signature(cp, signer))
    assert not emit.verify_checkpoint_signature(dataclasses.replace(cp, signature="aa" * 32), signer)

    mmr, store, _ = _make_mmr_with_leaves(3)
    ledger_signer = LocalSigner(key_id="k", secret=b"t" * 32)
    ledger_cp = ledger_checkpoint.emit_checkpoint(mmr, ledger_signer)
    store.close()
    assert ledger_checkpoint.verify_checkpoint_signature(ledger_cp, ledger_signer)
    _assert_every_call_failure_raises(
        monkeypatch, lambda: ledger_checkpoint.verify_checkpoint_signature(ledger_cp, ledger_signer)
    )
    other = dataclasses.replace(ledger_cp, signature="aa" * 32)
    assert not ledger_checkpoint.verify_checkpoint_signature(other, ledger_signer)


def test_the_witness_stamp_check_raises_when_the_hash_fails(monkeypatch):
    signer = Ed25519Signer()
    cp = _record(signer)
    stamp = emit.register_checkpoint_stub(cp)
    run = lambda: emit.verify_witness_stamp_tristate(cp, stamp)  # noqa: E731
    assert run()[0] is emit.StampVerdict.INVALID  # a stub is no real receipt
    _assert_every_call_failure_raises(monkeypatch, run)
    unbound = dataclasses.replace(stamp, entry_hash="cd" * 32)
    verdict, errors = emit.verify_witness_stamp_tristate(cp, unbound)
    assert verdict is emit.StampVerdict.INVALID and errors


# -- bundles and segments --------------------------------------------------------


def test_bundle_verification_raises_when_the_hash_fails(monkeypatch):
    bundle = _bundle(Ed25519Signer())
    assert verify_bundle_log_integrity_detailed(bundle)[0]
    run = lambda: verify_bundle_log_integrity_detailed(bundle)  # noqa: E731
    _assert_every_call_failure_raises(monkeypatch, run)
    with monkeypatch.context() as patched:
        failing = _Sha256(patched, 1, persistent=True)
        with pytest.raises(HashFailureError) as raised:
            run()
        assert raised.value.__cause__ is failing.errors[0]
    broken = dataclasses.replace(_bundle(Ed25519Signer(), with_cose=False), prior_checkpoint=None)
    assert verify_bundle_log_integrity_detailed(broken)[0] is False


def test_segment_verification_raises_when_the_hash_fails(tmp_path, monkeypatch):
    import json

    from cll.ledger.segments import SegmentManifest, verify_segment
    from tests.ledger.test_segments import _append_n, _managed_store

    store, _, _ = _managed_store(tmp_path)
    _append_n(store, 30)
    closed = [s for s in store.list_segments() if s.manifest is not None]
    manifest = SegmentManifest.from_dict(json.loads((store.root / closed[0].manifest).read_text()))
    store.unmount_segment(closed[0].name)
    data = (store.root / "segments" / ".archived" / closed[0].name).read_bytes()
    store.close()
    run = lambda: verify_segment(data, manifest)  # noqa: E731
    assert run()[0] is True
    # The segment's own digest and the range proof raise on a single failure.
    # The capsule ids come from agent_action_capsule, which reads a failure as
    # an error: only a failure that persists is probed and raised.
    with monkeypatch.context() as patched:
        failing = _Sha256(patched, 1)
        with pytest.raises(HashFailureError) as raised:
            run()
        assert raised.value.__cause__ is failing.errors[0]
    total = _calls(monkeypatch, run)
    for at in range(1, total + 1):
        with monkeypatch.context() as patched:
            failing = _Sha256(patched, at, persistent=True)
            with pytest.raises(HashFailureError) as raised:
                run()
            assert raised.value.__cause__ in failing.errors, at
    tampered = bytearray(data)
    tampered[len(data) // 2] ^= 0xFF
    ok, errors = verify_segment(bytes(tampered), manifest)
    assert ok is False and errors
    assert verify_segment(None, manifest)[0] is False  # type: ignore[arg-type]
    assert verify_segment("text", manifest)[0] is False  # type: ignore[arg-type]


# -- completeness ----------------------------------------------------------------

#: Raw hash uses outside the helper, each pinned to its exact code so a new one
#: on a verifier path fails here. They hash on a path that is not a verifier,
#: or raise the platform error themselves rather than turning it into a negative.
_RAW_HASH_ALLOWED = {
    "checkpoint/profile01.py": {
        "_EMPTY_TS_DIGEST = hashlib.sha256(b\"\").digest()",
        "ts_digest = _EMPTY_TS_DIGEST if not ts_leaf_data else hashlib.sha256(ts_leaf_data).digest()",
        "return hashlib.sha256(b\"\\x00\" + (index + 1).to_bytes(8, \"big\") + ts_digest + digest).digest()",
    },
    "checkpoint/continuity.py": {"entry = hashlib.sha256(checkpoint).hexdigest()"},
    "checkpoint/wire02.py": {"return _check_claims(claims, iss, sub, hashlib.sha256(sig_structure).digest())"},
    "ledger/store.py": {"sha256_of_segment=hashlib.sha256(segment_bytes).hexdigest(),"},
    "signing.py": {"return hmac.new(secret, message, hashlib.sha256).hexdigest()"},
}


def test_no_verifier_path_hashes_outside_the_shared_helper():
    root = pathlib.Path(__file__).resolve().parents[1]
    pattern = re.compile(r"hashlib\.sha(?:256|384)\b|hmac\.new\(")
    found: dict = {}
    for path in sorted(root.glob("**/*.py")):
        rel = path.relative_to(root)
        if rel.parts[0] in ("tests", "build", "dist") or rel.parts[0].startswith("."):
            continue
        if rel.as_posix() == "checkpoint/errors.py":
            continue  # the helper
        for line in path.read_text().splitlines():
            code = line.split("#")[0].strip()
            if pattern.search(code) and not code.startswith(('"', "`")):
                found.setdefault(rel.as_posix(), set()).add(code)
    assert found == _RAW_HASH_ALLOWED


# -- the witness runner -------------------------------------------------------------


def _second_checkpoint_delivery():
    """A runner whose next row is a checkpoint with a consistency proof."""
    from cll.checkpoint.runner import CheckpointRunner
    from cll.log import AppendInput
    from tests.checkpoint.test_runner import RECEIPT, T0, _delivery, _Fixed, _signer, _store

    store = _store(2)
    checkpoints = CheckpointRunner(store, _signer(), "log", witness_ids=("w-a",), cadence_entries=2)
    assert checkpoints.run_once(T0)
    runner = _delivery(store, _Fixed(RECEIPT))
    assert runner.run_once(T0) == 1
    for byte in (9, 10):
        store.append(AppendInput(bytes([byte]) * 32, T0))
    assert checkpoints.run_once(T0)
    return store, runner


def test_one_transient_hash_failure_in_the_stored_checkpoint_check_stays_retryable(monkeypatch):
    from datetime import timedelta

    from tests.checkpoint.test_runner import T0

    store, runner = _second_checkpoint_delivery()
    with monkeypatch.context() as patched:
        # The only hash this row's check makes is its consistency proof's.
        failing = _Sha256(patched, 1)
        assert runner.run_once(T0 + timedelta(days=1)) == 0
        assert failing.calls == 1
    row = store.load_cll().witnesses[-1]
    assert not row.permanent and row.receipt is None and row.attempts == 1
    assert "SHA-256 failed" in row.last_error
    assert runner.run_once(T0 + timedelta(days=1, minutes=5)) == 1
    assert store.load_cll().witnesses[-1].receipt is not None
