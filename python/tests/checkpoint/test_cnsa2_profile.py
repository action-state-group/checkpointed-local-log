# SPDX-License-Identifier: Apache-2.0
"""The CNSA 2.0 profile (``profile="cnsa2"``) in every public checkpoint
verification path: ML-DSA-87 only, a SHA-384 ``kid`` and an MMR_SHA384 log of
48-byte nodes (CLL -05), against ``mmr-sha384-vectors/`` and
``cll-03-signature-vectors/``, plus the default profile alongside it and an
unknown profile name, which is an error in every path."""
from __future__ import annotations

import base64
import dataclasses
import hashlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import cbor2
import pytest
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives.asymmetric import mldsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from cll.checkpoint import core, index, profile01, sigprofile
from cll.checkpoint.bundle import Bundle, verify_bundle_log_integrity, verify_bundle_log_integrity_detailed
from cll.checkpoint.continuity import ContinuityPolicy, ContinuityService, count_receipts
from cll.checkpoint.cose_wire import (
    CHECKPOINT_KEY_HEADER,
    CLL_CHECKPOINT_CONTENT_TYPE,
    WIRE_KIND,
    _consistency_proof_to_cbor,
    checkpoint_key_header,
    checkpoint_outcome,
    checkpoint_outcome_detail,
    EARLIER_FORM_SENTENCE,
    verify_earlier_form_checkpoint_cose,
)
from cll.checkpoint.emit import CheckpointRecord, verify_checkpoint_signature_offline
from cll.checkpoint.runner import CheckpointRunner
from cll.checkpoint.sigprofile import TrustedKey, key_id, node_size, raw_trusted_key
from cll.checkpoint.store import MemoryNodeStore
from cll.checkpoint.wire02 import Wire02Error, _check_consistency, verify_wire02_checkpoint
from cll.checkpoint.witness import HttpWitnessClient, ReceiptVerifier, WitnessDeliveryRunner
from cll.log import AppendInput, CorruptError, InvalidError, RejectedError, WitnessReceipt, WitnessState
from cll.log.memory import MemoryStore
from tests.checkpoint.conftest import FakeLogSource

ROOT = Path(__file__).parents[3]
SIG = json.loads((ROOT / "cll-03-signature-vectors" / "vectors.json").read_text())
MMR = json.loads((ROOT / "mmr-sha384-vectors" / "vectors.json").read_text())
LOGV = MMR["log"]
NODES = [bytes.fromhex(n) for n in LOGV["nodes"]]
ENTRY_DIGESTS = [bytes.fromhex(leaf["entry_digest"]) for leaf in LOGV["leaves"]]
ACC = [bytes.fromhex(a) for a in LOGV["accumulator"]]
SIZE_A, SIZE_B = 11, 39
LOG = "log-a"
T0 = datetime(2026, 10, 1, 12, 0, tzinfo=timezone.utc)
BAD_PROFILES = ["bogus", "CNSA2", "", None, 384, b"cnsa2", ["cnsa2"]]


class _Reader:
    """The vectors' 48-byte nodes as a ``core.NodeReader``."""

    def size(self) -> int:
        return len(NODES)

    def node(self, pos: int) -> bytes:
        return NODES[pos]


def _peaks(size: int) -> list:
    return [NODES[p] for p in core.peaks(size)]


def _root(size: int, algo: str = "sha384") -> bytes:
    return core.root_from_peaks(_peaks(size), algo)


def _nodes256(leaves: int) -> MemoryNodeStore:
    """A real SHA-256 log of ``leaves`` entries, the tree CNSA 2.0 refuses."""
    store = MemoryNodeStore()
    for i in range(leaves):
        core.add_leaf(store, core.leaf_hash(hashlib.sha256(f"entry-{i}".encode()).digest()))
    return store


def _peaks256(store: MemoryNodeStore, size: int) -> list:
    return [store.node(p) for p in core.peaks(size)]


# -- the vectors, through the primitives ------------------------------------------


def test_leaf_and_interior_values_are_the_vectors():
    for leaf in LOGV["leaves"]:
        value = profile01.leaf_value(leaf["index"], b"", bytes.fromhex(leaf["entry_digest"]), "sha384")
        assert value.hex() == leaf["leaf_value"] == NODES[leaf["index"]].hex()
    for pos, node in enumerate(NODES):
        height = core.height_at(pos)
        if height:
            assert core.interior_hash(NODES[pos - (1 << height)], NODES[pos - 1], pos, "sha384") == node
    assert [a.hex() for a in ACC] == LOGV["accumulator"]
    assert b"".join(ACC).hex() == LOGV["commitment"]
    assert core.commitment_object(ACC, "sha384") == cbor2.dumps(ACC, canonical=True)


def test_the_sha256_default_is_unchanged_beside_it():
    entry = hashlib.sha256(b"x").digest()
    assert profile01.leaf_value(3, b"", entry) == profile01.leaf_value(3, b"", entry, "sha256")
    assert profile01.leaf_value(3, b"", entry) != core.leaf_hash(entry)
    assert len(profile01.leaf_value(3, b"", entry)) == 32 and len(core.root_from_peaks([])) == 32
    assert core.root_from_peaks([], "sha384") == bytes(48)
    # A leaf of the other hash is a width error, never silently hashed.
    with pytest.raises(core.InvalidArgumentError):
        profile01.leaf_value(3, b"", entry, "sha384")
    with pytest.raises(core.InvalidArgumentError):
        profile01.leaf_value(3, b"", ENTRY_DIGESTS[0])


@pytest.mark.parametrize("case", LOGV["inclusion"], ids=lambda c: f"leaf-{c['index']}")
def test_inclusion_vectors(case):
    index_ = case["index"]
    leaf = bytes.fromhex(LOGV["leaves"][[x["index"] for x in LOGV["leaves"]].index(index_)]["leaf_value"])
    decoded_index, path, ts = profile01.decode_inclusion_proof(bytes.fromhex(case["inclusion_proof_content"]), "sha384")
    assert (decoded_index, ts) == (index_, b"")
    assert [p.hex() for p in path] == case["inclusion_path"]
    assert profile01.included_peak(index_, leaf, path, "sha384") in ACC
    assert profile01.encode_inclusion_proof(index_, path, b"", "sha384").hex() == case["inclusion_proof_content"]
    if path:  # a leaf that is itself a peak has no nodes to be the wrong width
        with pytest.raises(core.InvalidArgumentError):
            profile01.decode_inclusion_proof(bytes.fromhex(case["inclusion_proof_content"]))
        with pytest.raises(core.InvalidArgumentError):
            profile01.included_peak(index_, leaf, path, "sha256")


@pytest.mark.parametrize("leaf_index", range(21))
def test_core_verifies_every_leaf_under_sha384_only(leaf_index):
    proof = core.inclusion_proof(_Reader(), leaf_index, SIZE_B)
    root, digest = _root(SIZE_B), ENTRY_DIGESTS[leaf_index]
    assert core.verify_inclusion(root, SIZE_B, leaf_index, digest, proof, "sha384")
    wrong = bytes([digest[0] ^ 1]) + digest[1:]
    assert not core.verify_inclusion(root, SIZE_B, leaf_index, wrong, proof, "sha384")
    # The default hash reads 48-byte nodes as the wrong width.
    assert not core.verify_inclusion(root, SIZE_B, leaf_index, digest, proof)


def test_core_range_and_index_verify_under_sha384():
    store = MemoryNodeStore()
    store.append_nodes(NODES)
    ledger = index.MmrLedger(FakeLogSource(), node_store=store)
    assert ledger.root_at(SIZE_B, "sha384") == _root(SIZE_B)
    assert ledger.commitment_at(SIZE_B, "sha384") == core.commitment_object(ACC, "sha384")
    proof = core.range_proof(_Reader(), 3, 9, SIZE_B)
    digests = ENTRY_DIGESTS[3:10]
    assert core.verify_range(_root(SIZE_B), SIZE_B, 3, 9, digests, proof, "sha384")
    assert not core.verify_range(_root(SIZE_B), SIZE_B, 3, 9, digests, proof)
    broken = list(digests)
    broken[4] = bytes([broken[4][0] ^ 1]) + broken[4][1:]
    assert not core.verify_range(_root(SIZE_B), SIZE_B, 3, 9, broken, proof, "sha384")
    # Sequence-numbered range: the leaves 4 to 6 of a log whose MMR ends at their own size.
    to_seq = 7
    size = core.node_count(to_seq)
    inner = core.range_proof(_Reader(), 3, 6, size)
    seq_proof = index.RangeProof(4, to_seq, size, 3, 6, inner.witness)
    assert index.verify_range(_root(size), 4, to_seq, ENTRY_DIGESTS[3:7], seq_proof, "sha384")
    assert not index.verify_range(_root(size), 4, to_seq, ENTRY_DIGESTS[3:7], seq_proof)


@pytest.mark.parametrize("case", LOGV["consistency"], ids=lambda c: f"{c['tree_size_1']}-{c['tree_size_2']}")
def test_consistency_vectors(case):
    size_1, size_2 = case["tree_size_1"], case["tree_size_2"]
    old = b"".join(bytes.fromhex(a) for a in case["accumulator_1"])
    _check_consistency(bytes.fromhex(case["consistency_proof_content"]), size_1, size_2, old, b"".join(ACC), "cnsa2")
    proof = core.consistency_proof(_Reader(), size_1, size_2)
    assert core.verify_consistency(_root(size_1), size_1, _root(size_2), size_2, proof, "sha384")
    assert not core.verify_consistency(_root(size_1), size_1, _root(size_2), size_2, proof)
    # Under the default hash the same bytes are not 32-byte nodes.
    with pytest.raises(Wire02Error):
        _check_consistency(bytes.fromhex(case["consistency_proof_content"]), size_1, size_2, old, b"".join(ACC))


def test_an_empty_path_does_not_let_a_supplied_leaf_value_stand_for_the_entry():
    """Leaf 20 of 21 is a peak by itself (node 38): its proof has no path."""
    size = MMR["log"]["mmr_size"]
    root = _root(size)
    proof = core.inclusion_proof(_Reader(), 20, size)
    entry, leaf = (bytes.fromhex(MMR["log"]["leaves"][20][k]) for k in ("entry_digest", "leaf_value"))

    def verify(leaf_index, value):
        claimed = dataclasses.replace(proof, leaf_index=leaf_index)
        return core.verify_inclusion(root, size, leaf_index, value, claimed, "sha384", leaf_format="mmr-profile-01")

    assert not proof.witness and verify(20, entry)
    assert not verify(20, leaf)  # computed from the value given, not taken as the leaf
    assert not any(verify(other, entry) for other in range(20))


@pytest.mark.parametrize("case", MMR["negatives"], ids=lambda c: c["id"])
def test_the_mixed_hash_negatives_are_refused(case):
    if case["kind"] == "inclusion":
        trusted = [bytes.fromhex(a) for a in case["trusted_accumulator"]]
        leaf = bytes.fromhex(case["leaf_value"])
        if "entry_digest" in case:  # the verifier computes the leaf value itself
            leaf = profile01.leaf_value(case["index"], b"", bytes.fromhex(case["entry_digest"]), "sha384")
        try:
            _, path, _ = profile01.decode_inclusion_proof(bytes.fromhex(case["inclusion_proof_content"]), "sha384")
            if len(leaf) != 48 or any(len(a) != 48 for a in trusted):
                raise core.InvalidArgumentError("node size")
            got = "valid" if profile01.included_peak(case["index"], leaf, path, "sha384") in trusted else "inclusion-mismatch"
        except core.InvalidArgumentError:
            got = "node-size"
        assert got == case["expect"]
        return
    old = b"".join(bytes.fromhex(a) for a in case["accumulator_1"])
    new = b"".join(bytes.fromhex(a) for a in case["trusted_accumulator_2"])
    with pytest.raises(Wire02Error):
        _check_consistency(
            bytes.fromhex(case["consistency_proof_content"]), case["tree_size_1"], case["tree_size_2"], old, new, "cnsa2"
        )


# -- the cll-03 vectors at checkpoint level (the draft-form verifier) --------------

WIRE02_FAILURE = {
    "alg-not-accepted": "alg does not fit",
    "alg-key-mismatch": "alg does not fit",
    "kid-mismatch": "kid is not",
    "signature-length": "signature does not verify",
    "signature-invalid": "signature does not verify",
    "commitment-length": "commitment length",
    "claims-missing": "CWT_Claims is missing",
    "payload-not-deterministic": "not in its shortest form",
}


def _raw_key_is_the_case_key(case) -> bool:
    key = case["key"]
    raw = raw_trusted_key(bytes.fromhex(key["pub"]))
    # A raw key's algorithm is told by its length, so a key whose label
    # disagrees with its length (fail-akp-key-alg-label) is not a raw key.
    return raw is not None and (raw.alg == sigprofile.ALG_ED25519 if key["kty"] == 1 else raw.alg == key["alg"])


@pytest.mark.parametrize("case", SIG["cases"], ids=lambda c: c["id"])
def test_cll03_vectors_through_the_checkpoint_verifier(case):
    if not _raw_key_is_the_case_key(case):
        pytest.skip("the trusted key is not a raw key")
    statement, producer = bytes.fromhex(case["cose_hex"]), bytes.fromhex(case["key"]["pub"])
    profile = case["profile"]
    if case["expect"] == "valid":
        verified = verify_wire02_checkpoint(statement, producer, profile)
        peaks = len(core.peaks(verified.claims["log_size"]))
        assert len(verified.commitment) == node_size(profile) * peaks
        assert len(verified.digest) == 32  # the checkpoint digest is SHA-256 under both profiles
        other = "cnsa2" if profile == "default" else "default"
        with pytest.raises(Wire02Error):
            verify_wire02_checkpoint(statement, producer, other)
    else:
        with pytest.raises(Wire02Error, match=WIRE02_FAILURE[case["expect"]]):
            verify_wire02_checkpoint(statement, producer, profile)


@pytest.mark.parametrize("case", SIG["cases"], ids=lambda c: c["id"])
def test_cll03_vectors_through_the_signature_layer(case):
    key = TrustedKey(LOG, -8 if case["key"]["kty"] == 1 else case["key"]["alg"], bytes.fromhex(case["key"]["pub"]))
    payload, code = sigprofile.verify_signature_profile(bytes.fromhex(case["cose_hex"]), key, case["profile"])
    if case["expect"] in ("valid", "commitment-length", "claims-missing", "payload-not-deterministic"):
        assert code is None
        # Checks 1 (CWT_Claims), 2 and 4 are not the signature's: they are the checkpoint-level test above.
        assert payload == bytes.fromhex(next(p for p in SIG["payloads"] if p["id"] == case["payload"])["payload_hex"])
        assert sigprofile.select_key([key], LOG, case["kid"], case["profile"]) is key
    else:
        assert (payload, code) == (None, case["expect"])


# -- COSE statements (the -01 wire form this package reads) -------------------------


class Signer:
    """An ML-DSA key signing checkpoint statements, its ``kid`` named under ``profile``."""

    def __init__(self, alg: int = -50, profile: str = "cnsa2", log: str = LOG) -> None:
        cls = {-49: mldsa.MLDSA65PrivateKey, -50: mldsa.MLDSA87PrivateKey}[alg]
        self.alg, self.log = alg, log
        self._private = cls.generate()
        self.public_key = self._private.public_key().public_bytes_raw()
        self.key = TrustedKey(log, alg, self.public_key)
        self.kid = self.key.key_id(profile)

    def sign(self, digest_hex: str) -> str:
        return self._private.sign(digest_hex.encode("ascii")).hex()

    def statement(self, claims: dict, *, kid: bytes | None = None, alg: int | None = None, log: str | None = None) -> bytes:
        log = log or self.log
        header = {1: alg or self.alg, 3: CLL_CHECKPOINT_CONTENT_TYPE, 4: kid or self.kid, 15: {1: log, 2: log}}
        protected = cbor2.dumps(header, canonical=True)
        payload = cbor2.dumps(claims, canonical=True)
        signature = self._private.sign(cbor2.dumps(["Signature1", protected, b"", payload], canonical=True))
        return cbor2.dumps(cbor2.CBORTag(18, [protected, {}, payload, signature]), canonical=True)


def _claims(size, prev_size=0, *, peaks=None, prev_peaks=None, algo="sha384", proof=None) -> dict:
    peaks = _peaks(size) if peaks is None else peaks
    prev = ([] if prev_size == 0 else _peaks(prev_size)) if prev_peaks is None else prev_peaks
    claims = {
        "kind": WIRE_KIND,
        "log_size": size,
        "commitment": core.commitment_object(peaks, algo),
        "prev_size": prev_size,
        "prev_commitment": core.commitment_object(prev, algo) if prev else b"",
        "issued_at": "2026-12-06T00:00:00Z",
    }
    if 0 < prev_size < size:
        claims["consistency_proof"] = proof or _consistency_proof_to_cbor(core.consistency_proof(_Reader(), prev_size, size))
    return claims


@pytest.fixture(scope="module")
def signer() -> Signer:
    return Signer()


def _verify(statement, signer, profile="cnsa2"):
    return verify_earlier_form_checkpoint_cose(statement, trusted_keys=[signer.key], profile=profile)


def test_first_checkpoint_growth_and_heartbeat_verify(signer):
    for size, prev in ((SIZE_A, 0), (SIZE_B, SIZE_A), (SIZE_B, SIZE_B), (SIZE_A, SIZE_A)):
        result = _verify(signer.statement(_claims(size, prev)), signer)
        assert result.ok, (size, prev, result.errors)
        assert result.decoded.root == _root(size).hex() and len(result.decoded.root) == 96
        assert result.decoded.prev_root == (_root(prev).hex() if prev else "")
        assert result.decoded.key_id == signer.kid.hex() and len(signer.kid) == 48
        assert checkpoint_outcome(signer.statement(_claims(size, prev)), trusted_keys=[signer.key], profile="cnsa2") == "earlier-form"


def test_a_cnsa2_statement_does_not_verify_under_the_default_profile(signer):
    statement = signer.statement(_claims(SIZE_B, SIZE_A))
    # Its kid is a SHA-384 thumbprint and its tree is 48 bytes wide: it is no default-profile checkpoint.
    assert not _verify(statement, signer, "default").ok
    assert checkpoint_outcome(statement, trusted_keys=[signer.key]) == "malformed"
    sha256_kid = Signer(profile="default")
    assert not _verify(sha256_kid.statement(_claims(SIZE_B, SIZE_A)), sha256_kid, "default").ok
    assert _verify(sha256_kid.statement(_claims(SIZE_B, SIZE_A)), sha256_kid, "default").errors[0].endswith("peak hashes")


def test_a_sha256_tree_is_refused_under_cnsa2(signer):
    store = _nodes256(21)
    claims = _claims(SIZE_B, SIZE_A, peaks=_peaks256(store, SIZE_B), prev_peaks=_peaks256(store, SIZE_A), algo="sha256",
                     proof=_consistency_proof_to_cbor(core.consistency_proof(store, SIZE_A, SIZE_B)))
    statement = signer.statement(claims)
    result = _verify(statement, signer)
    assert not result.ok and "48-byte peak hashes" in result.errors[0]
    assert checkpoint_outcome(statement, trusted_keys=[signer.key], profile="cnsa2") == "malformed"
    # The same statement is a sound default-profile checkpoint once its kid is SHA-256.
    default = Signer(profile="default")
    assert verify_earlier_form_checkpoint_cose(
        default.statement(claims), trusted_keys=[default.key]
    ).ok


def test_widths_must_agree_between_the_current_and_the_previous_commitment(signer):
    store = _nodes256(21)
    mixed = _claims(SIZE_B, SIZE_A)
    # prev_commitment is 32-byte peaks while commitment is 48.
    mixed["prev_commitment"] = core.commitment_object(_peaks256(store, SIZE_A))
    result = _verify(signer.statement(mixed), signer)
    assert not result.ok and "prev_commitment" in result.errors[0] and "48-byte" in result.errors[0]
    first_32 = _claims(SIZE_A, 0)
    first_32["commitment"] = core.commitment_object(_peaks256(store, SIZE_A))
    assert not _verify(signer.statement(first_32), signer).ok
    heartbeat = _claims(SIZE_B, SIZE_B)
    heartbeat["commitment"] = heartbeat["prev_commitment"] = core.commitment_object(_peaks256(store, SIZE_B))
    assert not _verify(signer.statement(heartbeat), signer).ok


def test_the_consistency_proof_nodes_are_48_bytes(signer):
    good = _consistency_proof_to_cbor(core.consistency_proof(_Reader(), SIZE_A, SIZE_B))
    row = next(i for i, path in enumerate(good["witness"]) if path)

    def with_witness(node: bytes) -> dict:
        proof = {**good, "witness": [list(w) for w in good["witness"]]}
        proof["witness"][row][0] = node
        return proof

    # A 32-byte sibling beside right peaks of 48 bytes.
    short = _verify(signer.statement(_claims(SIZE_B, SIZE_A, proof=with_witness(good["witness"][row][0][:32]))), signer)
    assert not short.ok and "48-byte string" in short.errors[0]
    # A tampered 48-byte sibling is the right width and still not the tree.
    flipped = bytes([good["witness"][row][0][0] ^ 1]) + good["witness"][row][0][1:]
    tampered = _verify(signer.statement(_claims(SIZE_B, SIZE_A, proof=with_witness(flipped))), signer)
    assert not tampered.ok and "consistency proof does not bridge" in tampered.errors[0]
    # Old peaks of the wrong width are refused the same way.
    old = {**good, "old_peaks": [p[:32] for p in good["old_peaks"]]}
    assert not _verify(signer.statement(_claims(SIZE_B, SIZE_A, proof=old)), signer).ok


def test_only_ml_dsa_87_with_a_48_byte_kid_verifies_under_cnsa2(signer):
    claims = _claims(SIZE_B, SIZE_A)
    other_alg = Signer(-49)
    assert checkpoint_outcome(other_alg.statement(claims), trusted_keys=[other_alg.key], profile="cnsa2") == "malformed"
    assert not _verify(other_alg.statement(claims), other_alg).ok
    short_kid = signer.statement(claims, kid=hashlib.sha256(signer.public_key).digest())
    assert checkpoint_outcome(short_kid, trusted_keys=[signer.key], profile="cnsa2") == "malformed"
    assert not _verify(short_kid, signer).ok
    # A missing covering key, and a key trusted for another log, cover nothing.
    statement = signer.statement(claims)
    assert checkpoint_outcome(statement, trusted_keys=[], profile="cnsa2") == "no-covering-key"
    elsewhere = TrustedKey("other-log", -50, signer.public_key)
    assert checkpoint_outcome(statement, trusted_keys=[elsewhere], profile="cnsa2") == "no-covering-key"
    unkeyed = verify_earlier_form_checkpoint_cose(statement, profile="cnsa2")
    assert not unkeyed.ok and unkeyed.unverifiable and "needs trusted_keys" in unkeyed.errors[0]
    assert checkpoint_outcome(statement, profile="cnsa2") == "no-covering-key"
    assert checkpoint_outcome_detail(statement, trusted_keys=[signer.key], profile="cnsa2").outcome == "earlier-form"
    flipped = statement[:-1] + bytes([statement[-1] ^ 1])
    assert checkpoint_outcome(flipped, trusted_keys=[signer.key], profile="cnsa2") == "signature-invalid"


def test_an_unavailable_ml_dsa_backend_is_not_a_verdict(signer, monkeypatch):
    statement = signer.statement(_claims(SIZE_A))

    def unsupported(data):
        raise UnsupportedAlgorithm("no ML-DSA")

    monkeypatch.setattr(mldsa.MLDSA87PublicKey, "from_public_bytes", staticmethod(unsupported))
    assert sigprofile.verify_signature_profile(statement, signer.key, "cnsa2") == (None, "backend-unavailable")
    result = _verify(statement, signer)
    assert not result.ok and result.unverifiable
    with pytest.raises(UnsupportedAlgorithm):
        checkpoint_outcome(statement, trusted_keys=[signer.key], profile="cnsa2")


def test_the_key_header_names_the_key_by_its_sha384_kid(signer):
    statement = signer.statement(_claims(SIZE_A))
    expected = base64.urlsafe_b64encode(signer.public_key).rstrip(b"=").decode()
    assert checkpoint_key_header(statement, [signer.key], "cnsa2") == {CHECKPOINT_KEY_HEADER: expected}
    assert checkpoint_key_header(statement, [signer.key]) == {}  # the default kid is the SHA-256 one
    assert checkpoint_key_header(statement, [], "cnsa2") == {}
    assert checkpoint_key_header(statement, [TrustedKey("other-log", -50, signer.public_key)], "cnsa2") == {}
    ml65 = Signer(-49)
    assert checkpoint_key_header(ml65.statement(_claims(SIZE_A)), [ml65.key], "cnsa2") == {}


# -- the JSON record and the bundle ---------------------------------------------------


def _record(signer: Signer, size: int, prev_size: int = 0, *, root=None, prev_root=None) -> CheckpointRecord:
    cp = CheckpointRecord(
        v=1,
        kind="mmr_checkpoint",
        log_id=signer.log,
        mmr_size=size,
        root=_root(size).hex() if root is None else root,
        prev_size=prev_size,
        prev_root=(_root(prev_size).hex() if prev_size else "") if prev_root is None else prev_root,
        key_id=signer.kid.hex(),
        timestamp="2026-12-06T00:00:00Z",
        signature="",
    )
    return dataclasses.replace(cp, signature=signer.sign(cp.digest()))


def test_the_record_signature_under_cnsa2(signer):
    cp = _record(signer, SIZE_B, SIZE_A)
    assert verify_checkpoint_signature_offline(cp, trusted_keys=[signer.key], profile="cnsa2")
    assert not verify_checkpoint_signature_offline(cp, trusted_keys=[signer.key])  # default kid is SHA-256
    assert not verify_checkpoint_signature_offline(cp, trusted_keys=[], profile="cnsa2")
    assert not verify_checkpoint_signature_offline(cp, trusted_keys=[TrustedKey("x", -50, signer.public_key)], profile="cnsa2")
    # No key to read out of a kid: the self-keyed Ed25519 path is not a CNSA 2.0 path.
    assert not verify_checkpoint_signature_offline(cp, profile="cnsa2")
    ed = Ed25519PrivateKey.generate()
    raw = ed.public_key().public_bytes_raw()
    ed_cp = dataclasses.replace(cp, key_id=raw.hex(), signature="")
    ed_cp = dataclasses.replace(ed_cp, signature=ed.sign(ed_cp.digest().encode("ascii")).hex())
    assert verify_checkpoint_signature_offline(ed_cp)
    assert not verify_checkpoint_signature_offline(ed_cp, profile="cnsa2")
    assert not verify_checkpoint_signature_offline(ed_cp, trusted_keys=[TrustedKey(LOG, -19, raw)], profile="cnsa2")
    # ML-DSA-65 is not a CNSA 2.0 key, though its thumbprint could be named by SHA-384.
    ml65 = Signer(-49)
    assert not verify_checkpoint_signature_offline(_record(ml65, SIZE_B, SIZE_A), trusted_keys=[ml65.key], profile="cnsa2")
    assert sigprofile.select_key([ml65.key], LOG, ml65.kid.hex(), "cnsa2") is None
    # A record over a SHA-256 tree is refused even when well signed.
    root256 = core.root_from_peaks(_peaks256(_nodes256(21), SIZE_B)).hex()
    assert not verify_checkpoint_signature_offline(_record(signer, SIZE_B, root=root256), trusted_keys=[signer.key], profile="cnsa2")
    assert not verify_checkpoint_signature_offline(
        _record(signer, SIZE_B, SIZE_A, prev_root=root256), trusted_keys=[signer.key], profile="cnsa2"
    )


def _bundle(signer: Signer, leaf: int = 5, *, log_id: str = LOG) -> Bundle:
    covering = _record(signer, SIZE_B, SIZE_A)
    return Bundle(
        v=1,
        capsule_id=ENTRY_DIGESTS[leaf].hex(),
        seq=leaf + 1,
        receipt={},
        inclusion_proof=core.inclusion_proof(_Reader(), leaf, SIZE_B),
        checkpoint=covering,
        prior_checkpoint=_record(signer, SIZE_A),
        consistency_proof=core.consistency_proof(_Reader(), SIZE_A, SIZE_B),
        checkpoint_cose=signer.statement(_claims(SIZE_B, SIZE_A)),
    )


def test_a_bundle_over_an_mmr_sha384_log_verifies_under_cnsa2(signer):
    bundle = _bundle(signer)
    ok, errors, notices = verify_bundle_log_integrity_detailed(bundle, checkpoint_keys=[signer.key], profile="cnsa2", accept_earlier_form=True)
    assert ok and errors == [], errors
    assert any("history intact" in n for n in notices) and EARLIER_FORM_SENTENCE in notices
    assert not any(n.endswith("(signature + ") for n in notices)
    assert verify_bundle_log_integrity(bundle, checkpoint_keys=[signer.key], profile="cnsa2", accept_earlier_form=True)[0]
    # Without the named option the -01 checkpoint is neither ok nor an error.
    ok_default, errors_default, notices_default = verify_bundle_log_integrity_detailed(
        bundle, checkpoint_keys=[signer.key], profile="cnsa2"
    )
    assert (ok_default, errors_default) == (False, []) and EARLIER_FORM_SENTENCE in notices_default
    # The default profile reads the same bundle as a SHA-256 one, and keyless it trusts nothing under cnsa2.
    assert not verify_bundle_log_integrity(bundle, checkpoint_keys=[signer.key])[0]
    assert not verify_bundle_log_integrity(bundle, profile="cnsa2")[0]
    ml65 = Signer(-49)
    assert not verify_bundle_log_integrity(bundle, checkpoint_keys=[ml65.key], profile="cnsa2")[0]


def test_a_tampered_cnsa2_bundle_does_not_verify(signer):
    bundle = _bundle(signer)
    leaf = bytes.fromhex(bundle.capsule_id)
    wrong = dataclasses.replace(bundle, capsule_id=(bytes([leaf[0] ^ 1]) + leaf[1:]).hex())
    assert not verify_bundle_log_integrity(wrong, checkpoint_keys=[signer.key], profile="cnsa2")[0]
    node = bytearray(bytes.fromhex(bundle.consistency_proof.new_peaks[0]))
    node[0] ^= 1
    forged = dataclasses.replace(bundle.consistency_proof, new_peaks=(node.hex(), *bundle.consistency_proof.new_peaks[1:]))
    bad = verify_bundle_log_integrity(dataclasses.replace(bundle, consistency_proof=forged), checkpoint_keys=[signer.key], profile="cnsa2")
    assert not bad[0]


def _bundle256(signer: Signer) -> Bundle:
    """A coherent, fully signed bundle over a real SHA-256 log: roots, proofs,
    prior checkpoint and COSE statement all agree, as they would for MMR_SHA256."""
    store = _nodes256(21)
    root = lambda size: core.root_from_peaks(_peaks256(store, size)).hex()  # noqa: E731
    covering = dataclasses.replace(_record(signer, SIZE_B, SIZE_A, root=root(SIZE_B), prev_root=root(SIZE_A)))
    claims = _claims(
        SIZE_B, SIZE_A, peaks=_peaks256(store, SIZE_B), prev_peaks=_peaks256(store, SIZE_A), algo="sha256",
        proof=_consistency_proof_to_cbor(core.consistency_proof(store, SIZE_A, SIZE_B)),
    )
    return Bundle(
        v=1, capsule_id=hashlib.sha256(b"entry-5").hexdigest(), seq=6, receipt={},
        inclusion_proof=core.inclusion_proof(store, 5, SIZE_B), checkpoint=covering,
        prior_checkpoint=_record(signer, SIZE_A, root=root(SIZE_A), prev_root=""),
        consistency_proof=core.consistency_proof(store, SIZE_A, SIZE_B),
        checkpoint_cose=signer.statement(claims),
    )


def test_a_sha256_bundle_is_refused_for_its_tree_alone(signer):
    # Under the default profile (a SHA-256 kid) the same construction is a sound bundle...
    default = Signer(profile="default")
    ok, errors, _ = verify_bundle_log_integrity_detailed(
        _bundle256(default), checkpoint_keys=[default.key], profile="default", accept_earlier_form=True
    )
    assert ok, errors
    # ...and with a correct SHA-384 kid and ML-DSA-87 key, only its 32-byte tree is wrong under cnsa2.
    bundle = _bundle256(signer)
    ok, errors, _ = verify_bundle_log_integrity_detailed(bundle, checkpoint_keys=[signer.key], profile="cnsa2", accept_earlier_form=True)
    assert not ok
    assert any("inclusion proof does not verify" in e for e in errors)
    assert any("covering checkpoint signature does not verify" in e for e in errors)
    assert any("COSE-wire statement failed to verify" in e and "48-byte" in e for e in errors)
    # Its signatures are good: the record and the statement each verify as SHA-256 once their kid fits.
    assert not any("kid" in e for e in errors)


def test_a_record_over_a_malformed_root_is_refused_under_cnsa2(signer):
    good = _record(signer, SIZE_B, SIZE_A)
    assert verify_checkpoint_signature_offline(good, trusted_keys=[signer.key], profile="cnsa2")
    root256 = core.root_from_peaks(_peaks256(_nodes256(21), SIZE_B)).hex()
    for fields in (
        {"root": root256 + " " * 32},  # a 32-byte root padded to 96 characters
        {"root": "zz" * 48},  # 96 characters that are not hex
        {"root": good.root.upper().replace("A", " ")} if any(c in "abcdef" for c in good.root) else {"root": " " * 96},
        {"prev_root": ""},  # a later checkpoint with no previous root
        {"prev_root": root256 + " " * 32},
        {"prev_root": "zz" * 48},
    ):
        cp = dataclasses.replace(good, **fields, signature="")
        cp = dataclasses.replace(cp, signature=signer.sign(cp.digest()))
        assert not verify_checkpoint_signature_offline(cp, trusted_keys=[signer.key], profile="cnsa2"), fields
    # A first checkpoint must have none, and the default profile reads roots as before.
    first = _record(signer, SIZE_A, prev_root=_root(SIZE_A).hex())
    assert not verify_checkpoint_signature_offline(first, trusted_keys=[signer.key], profile="cnsa2")
    default = Signer(profile="default")
    odd = dataclasses.replace(_record(default, SIZE_A, root="ab"), signature="")
    odd = dataclasses.replace(odd, signature=default.sign(odd.digest()))
    assert verify_checkpoint_signature_offline(odd, trusted_keys=[default.key])


def test_algorithm_must_be_an_int_not_a_float_or_bool():
    for profile in sigprofile.PROFILES:
        assert not sigprofile.accepted(-50.0, profile)
        assert not sigprofile.accepted(True, profile)
    assert sigprofile.accepted(-50, "cnsa2") and not sigprofile.accepted(-49, "cnsa2")
    assert sigprofile.accepted(-8) and not sigprofile.accepted(-8.0)


def test_an_unknown_hash_is_refused_with_an_empty_path_too():
    for call in (
        lambda: profile01.encode_inclusion_proof(0, [], b"", "typo"),
        lambda: profile01.decode_inclusion_proof(cbor2.dumps([0, []]), "typo"),
        lambda: profile01.decode_inclusion_proof(b"", "typo"),
        lambda: profile01.included_peak(0, bytes(32), [], "typo"),
    ):
        with pytest.raises(core.InvalidArgumentError, match="unknown MMR hash"):
            call()
    assert profile01.encode_inclusion_proof(0, [], b"", "sha384") == cbor2.dumps([0, []])
    assert profile01.decode_inclusion_proof(cbor2.dumps([0, []]), "sha384") == (0, [], b"")


def test_register_checkpoint_sends_the_key_header_for_a_cnsa2_statement(signer):
    from cll.checkpoint.emit import register_checkpoint

    statement = signer.statement(_claims(SIZE_A))
    body = json.dumps({"entry_hash": "ab" * 32, "receipt_b64": "cg==", "leaf_index": 0, "tree_size": 1}).encode()
    expected = base64.urlsafe_b64encode(signer.public_key).rstrip(b"=").decode()
    seen = []

    from http.server import BaseHTTPRequestHandler, HTTPServer
    import threading

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            seen.append(self.headers.get(CHECKPOINT_KEY_HEADER))
            self.rfile.read(int(self.headers["Content-Length"]))
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = HTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    url = f"http://127.0.0.1:{server.server_port}"
    try:
        register_checkpoint(statement, url, checkpoint_keys=[signer.key], profile="cnsa2")
        register_checkpoint(statement, url, checkpoint_keys=[signer.key])
        with pytest.raises(ValueError, match="unknown signature profile"):
            register_checkpoint(statement, url, checkpoint_keys=[signer.key], profile="bogus")
    finally:
        server.shutdown()
    assert seen == [expected, None]


# -- witness, continuity and the runner ------------------------------------------------


def _serve_receipt(body: bytes):
    from tests.checkpoint.test_runner import _serve

    return _serve(200, body)


def _witness_receipt(statement: bytes, key: Ed25519PrivateKey, decoded) -> WitnessReceipt:
    from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat
    from scitt_cose import build_receipt

    entry = hashlib.sha256(bytes.fromhex(decoded.to_checkpoint_record().digest())).hexdigest()
    pem = key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
    raw = build_receipt(leaf_entry_hex=entry, leaf_index=0, tree_entries_hex=[entry], alg="EdDSA", log_private_key_pem=pem)
    return WitnessReceipt(raw, entry, "legacy", 0, 1)


def test_witness_client_and_receipt_verifier_under_cnsa2(signer):
    statement = signer.statement(_claims(SIZE_B, SIZE_A))
    authority = Ed25519PrivateKey.from_private_bytes(bytes([3]) * 32)
    public = authority.public_key().public_bytes_raw()
    decoded = _verify(statement, signer).decoded
    receipt = _witness_receipt(statement, authority, decoded)
    body = json.dumps({
        "receipt_b64": base64.b64encode(receipt.bytes).decode(), "entry_hash": receipt.entry_hash,
        "entry_hash_scheme": "legacy", "leaf_index": 0, "tree_size": 1,
    }).encode()
    server, requests = _serve_receipt(body)
    try:
        client = HttpWitnessClient(f"http://127.0.0.1:{server.server_port}", checkpoint_keys=[signer.key], profile="cnsa2")
        assert client.submit(statement) == receipt
        sent_default = HttpWitnessClient(f"http://127.0.0.1:{server.server_port}", checkpoint_keys=[signer.key])
        with pytest.raises(RejectedError):
            sent_default.submit(statement)  # refused before anything is sent
        with pytest.raises(RejectedError):
            HttpWitnessClient(f"http://127.0.0.1:{server.server_port}", profile="cnsa2").submit(statement)
    finally:
        server.shutdown()
    assert len(requests) == 1 and requests[0][2] == statement
    ReceiptVerifier(public, checkpoint_keys=[signer.key], profile="cnsa2").verify(statement, receipt)
    with pytest.raises(RejectedError):
        ReceiptVerifier(public, checkpoint_keys=[signer.key]).verify(statement, receipt)
    # The checkpoint's entry hash is SHA-256 under cnsa2 too: one 32-byte hash of the record digest.
    assert len(bytes.fromhex(receipt.entry_hash)) == 32


class _Rows:
    """The witness-state methods a ``WitnessDeliveryRunner`` reads and writes."""

    def __init__(self, *rows: WitnessState) -> None:
        self.rows = {(r.witness_id, r.checkpoint_size): r for r in rows}

    def pending_witnesses_for(self, witness_id, now, limit):
        return [r for r in self.rows.values() if r.witness_id == witness_id and r.receipt is None and not r.permanent
                and r.next_attempt_at <= now][:limit]

    def get_witness(self, witness_id, size):
        return self.rows.get((witness_id, size))

    def commit_witness(self, expected_attempts, next_row):
        self.rows[(next_row.witness_id, next_row.checkpoint_size)] = next_row


class _Client:
    def __init__(self, receipt) -> None:
        self.receipt = receipt

    def submit(self, checkpoint):
        return self.receipt


class _Accepts:
    def verify(self, checkpoint, receipt):
        return None


def test_witness_delivery_runner_verifies_stored_checkpoints_under_cnsa2(signer):
    statement = signer.statement(_claims(SIZE_A))
    row = WitnessState("w-a", SIZE_A, statement, 0, T0)
    receipt = WitnessReceipt(b"r", "ab" * 32, "legacy", 0, 1)
    # A default-profile runner finds a 48-byte tree malformed (permanent); a cnsa2 one with no
    # key cannot judge it, which is configuration (not permanent).
    for profile, keys, delivered, permanent in (
        ("cnsa2", [signer.key], 1, False),
        ("default", [signer.key], 0, True),
        ("cnsa2", None, 0, False),
    ):
        rows = _Rows(row)
        runner = WitnessDeliveryRunner(
            rows, {"w-a": _Client(receipt)}, {"w-a": _Accepts()}, jitter=False, checkpoint_keys=keys, profile=profile
        )
        assert runner.run_once(T0) == delivered
        stored = rows.rows[("w-a", SIZE_A)]
        assert (stored.receipt is not None) is bool(delivered)
        assert delivered or stored.permanent is permanent
        assert delivered or ("cannot be verified here" in stored.last_error) is not permanent


def _continuity_receipt(statement: bytes, digest: bytes, status: int, key: Ed25519PrivateKey, iat: int) -> bytes:
    entry = hashlib.sha256(statement).digest()
    leaf = hashlib.sha256(b"\x00" + entry).digest()
    protected = cbor2.dumps({1: -8, 395: 1, 15: {6: iat}, -65538: [status, digest]}, canonical=True)
    signature = key.sign(cbor2.dumps(["Signature1", protected, b"", leaf], canonical=True))
    proof = cbor2.dumps([1, 0, []], canonical=True)
    unprotected = {396: {-1: [proof]}}
    return cbor2.dumps(cbor2.CBORTag(18, [protected, unprotected, None, signature]), canonical=True)


def test_counting_receipts_for_a_cnsa2_checkpoint():
    case = next(c for c in SIG["cases"] if c["id"] == "cnsa2-ml-dsa-87-cp2")
    statement, producer = bytes.fromhex(case["cose_hex"]), bytes.fromhex(case["key"]["pub"])
    protected, _, payload, _ = cbor2.loads(statement).value
    # The digest a Receipt's cll-continuity names: SHA-256 of the Sig_structure, 32 bytes, under cnsa2 too.
    digest = hashlib.sha256(cbor2.dumps(["Signature1", protected, b"", payload])).digest()
    assert len(digest) == 32 and verify_wire02_checkpoint(statement, producer, "cnsa2").digest == digest
    service = Ed25519PrivateKey.from_private_bytes(bytes([9]) * 32)
    services = [ContinuityService("ts-a", service.public_key().public_bytes_raw())]
    policy = ContinuityPolicy(allowance=60, max_cadence=7200, default_cadence=3600)
    now = 1_800_000_000
    receipt = _continuity_receipt(statement, digest, 1, service, now)

    def count(profile=None, receipt=receipt, producer_key=producer):
        extra = {} if profile is None else {"profile": profile}
        return count_receipts(statement, [("ts-a", receipt)], services=services, policy=policy,
                              producer_key=producer_key, now=now, **extra)

    assert count("cnsa2").counted == {"ts-a"}, count("cnsa2").refused
    other = count("default")
    assert not other.counted and other.refused[0][1].startswith("checkpoint:")
    assert not count().counted
    assert not count("cnsa2", receipt=_continuity_receipt(statement, bytes(32), 1, service, now)).counted
    # A key of another algorithm or length is not the CNSA 2.0 producer key.
    assert not count("cnsa2", producer_key=Ed25519PrivateKey.generate().public_key().public_bytes_raw()).counted


def test_a_cnsa2_runner_only_verifies_and_changes_nothing():
    from tests.checkpoint.test_runner import _checkpointed, _signer, _store

    fresh = _store(3)
    before = fresh.load_cll()
    runner = CheckpointRunner(fresh, _signer(), "log", cadence_entries=1, profile="cnsa2")
    with pytest.raises(InvalidError, match="only verifies"):
        runner.run_once(T0)
    assert fresh.load_cll() == before and before.size == 0 and before.checkpoint is None
    # Its unnamed leaf format is the -01 one; SHA-384 has no other.
    with pytest.raises(InvalidError, match="configuration"):
        CheckpointRunner(fresh, _signer(), "log", profile="cnsa2", leaf_format="cll-02")
    # A stored SHA-256 checkpoint is refused on load, and the store is as it was.
    store, signer_, _ = _checkpointed()
    state = store.load_cll()
    with pytest.raises(CorruptError):
        CheckpointRunner(store, signer_, "log", profile="cnsa2").run_once(T0)
    assert store.load_cll() == state
    # The default profile still restarts from the same state.
    restarted = CheckpointRunner(store, signer_, "log", profile="default")
    assert restarted.run_once(T0) is False
    store.append(AppendInput(bytes([9]) * 32, T0))
    assert CheckpointRunner(store, signer_, "log", cadence_entries=1).run_once(T0 + timedelta(seconds=1))


# -- an unknown profile is an error in every path -----------------------------------


def _bad_profile_calls(signer: Signer) -> dict:
    from tests.checkpoint.test_runner import _signer, _store

    statement = signer.statement(_claims(SIZE_A))
    record = _record(signer, SIZE_A)
    bundle = _bundle(signer)
    key = signer.key
    return {
        "cose-keyless": lambda p: verify_earlier_form_checkpoint_cose(statement, profile=p),
        "cose-empty-keys": lambda p: verify_earlier_form_checkpoint_cose(statement, trusted_keys=[], profile=p),
        "cose-keys": lambda p: verify_earlier_form_checkpoint_cose(statement, trusted_keys=[key], profile=p),
        "cose-malformed": lambda p: verify_earlier_form_checkpoint_cose(b"", trusted_keys=[], profile=p),
        "outcome-keyless": lambda p: checkpoint_outcome(statement, profile=p),
        "outcome-empty-keys": lambda p: checkpoint_outcome(b"", trusted_keys=[], profile=p),
        "outcome-keys": lambda p: checkpoint_outcome(statement, trusted_keys=[key], profile=p),
        "detail-malformed": lambda p: checkpoint_outcome_detail(b"\xff", profile=p),
        "detail-keys": lambda p: checkpoint_outcome_detail(statement, trusted_keys=[key], profile=p),
        "key-header-empty": lambda p: checkpoint_key_header(statement, [], p),
        "key-header-malformed": lambda p: checkpoint_key_header(b"", None, p),
        "record-keyless": lambda p: verify_checkpoint_signature_offline(record, profile=p),
        "record-empty-keys": lambda p: verify_checkpoint_signature_offline(record, trusted_keys=[], profile=p),
        "record-keys": lambda p: verify_checkpoint_signature_offline(record, trusted_keys=[key], profile=p),
        "bundle": lambda p: verify_bundle_log_integrity(bundle, profile=p),
        "bundle-detailed": lambda p: verify_bundle_log_integrity_detailed(bundle, checkpoint_keys=[key], profile=p),
        "wire02-malformed": lambda p: verify_wire02_checkpoint(b"", b"", p),
        "wire02": lambda p: verify_wire02_checkpoint(statement, signer.public_key, p),
        "count-receipts": lambda p: count_receipts(
            b"", [], services=[], policy=ContinuityPolicy(1, 1, 1), producer_key=b"", now=0, profile=p
        ),
        "sig-key-id": lambda p: key_id(key, p),
        "sig-key-id-method": lambda p: key.key_id(p),
        "sig-select-key-empty": lambda p: sigprofile.select_key([], LOG, "", p),
        "sig-select-key-none": lambda p: sigprofile.select_key(None, LOG, "", p),
        "sig-key-fits-alg": lambda p: sigprofile.key_fits_alg(key, -50, p),
        "sig-verify-profile": lambda p: sigprofile.verify_signature_profile(b"", key, p),
        "sig-record": lambda p: sigprofile.verify_record_signature(record, key, p),
        "sig-accepted": lambda p: sigprofile.accepted(-50, p),
        "sig-log-hash": lambda p: sigprofile.log_hash(p),
        "sig-node-size": lambda p: node_size(p),
        "witness-client": lambda p: HttpWitnessClient("http://127.0.0.1:1", profile=p),
        "receipt-verifier": lambda p: ReceiptVerifier(bytes(32), profile=p),
        "delivery-runner": lambda p: WitnessDeliveryRunner(
            MemoryStore(), {"w-a": _Client(None)}, {"w-a": _Accepts()}, profile=p
        ),
        "checkpoint-runner": lambda p: CheckpointRunner(_store(1), _signer(), "log", profile=p),
    }


@pytest.mark.parametrize("profile", BAD_PROFILES, ids=repr)
def test_an_unknown_profile_is_a_value_error_in_every_path(signer, profile):
    calls = _bad_profile_calls(signer)
    for name, call in calls.items():
        with pytest.raises(ValueError, match="unknown signature profile"):
            call(profile)
        assert name


@pytest.mark.parametrize("algo", ["sha512", "SHA384", "", None, 384, ["sha384"]], ids=repr)
def test_an_unknown_mmr_hash_is_an_error_not_the_default(algo):
    node = bytes(32)
    proof = core.inclusion_proof(_nodes256(3), 0, 3)
    cproof = core.consistency_proof(_nodes256(3), 1, 3)
    rproof = core.range_proof(_nodes256(3), 0, 1, 3)
    seq_proof = index.RangeProof(1, 2, 3, 0, 1, rproof.witness)
    for call in (
        lambda: core.interior_hash(node, node, 2, algo),
        lambda: core.root_from_peaks([], algo),
        lambda: core.commitment_object([], algo),
        lambda: core.node_size(algo),
        lambda: core.positional_leaf_hash(0, b"", node, algo),
        lambda: core.verify_inclusion(node, 3, 0, node, proof, algo),
        lambda: core.verify_inclusion(b"short", 3, 0, node, None, algo),
        lambda: core.verify_consistency(node, 1, node, 3, cproof, algo),
        lambda: core.verify_range(node, 3, 0, 1, [node, node], rproof, algo),
        lambda: index.verify_range(node, 1, 2, [node, node], seq_proof, algo),
        lambda: profile01.leaf_value(0, b"", node, algo),
        lambda: profile01.included_peak(0, node, [], algo),
    ):
        with pytest.raises(core.InvalidArgumentError, match="unknown MMR hash"):
            call()


def test_a_failing_sha384_is_a_hash_failure_not_a_negative(signer, monkeypatch):
    from cll.checkpoint.errors import HashFailureError

    # Every input is built before SHA-384 is made to fail, so only the verifier hashes.
    statement = signer.statement(_claims(SIZE_B, SIZE_A))
    proof = core.inclusion_proof(_Reader(), 5, SIZE_B)
    root, record = _root(SIZE_B), _record(signer, SIZE_A)
    verifiers = {
        "cose": lambda: verify_earlier_form_checkpoint_cose(statement, trusted_keys=[signer.key], profile="cnsa2").ok,
        "inclusion": lambda: core.verify_inclusion(root, SIZE_B, 5, ENTRY_DIGESTS[5], proof, "sha384"),
        "record": lambda: verify_checkpoint_signature_offline(record, trusted_keys=[signer.key], profile="cnsa2"),
    }
    for name, verify in verifiers.items():
        assert verify() is True, name  # each passes unpatched
    failure = RuntimeError("platform SHA-384 down")
    calls = []

    def failing(*args, **kwargs):
        calls.append(args)
        raise failure

    monkeypatch.setattr(hashlib, "sha384", failing)
    for name, verify in verifiers.items():
        before = len(calls)
        with pytest.raises(HashFailureError) as raised:
            verify()
        # The verifier itself reached the failing hash, and its error is the cause.
        assert len(calls) > before and raised.value.__cause__ is failure, name
