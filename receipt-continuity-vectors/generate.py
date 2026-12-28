# SPDX-License-Identifier: Apache-2.0
"""Deterministic generator for the Receipt continuity vectors.

    python3 receipt-continuity-vectors/generate.py            # rewrite vectors.json and SHA256SUMS
    python3 receipt-continuity-vectors/generate.py --check    # exit 1 if the committed bytes differ

Vectors for the "Receipt Requirements" and "Counting Receipts" sections of
draft-mih-scitt-checkpointed-local-log-04: what a Transparency Service
applying a Consistency Registration Policy puts in a Receipt for a
checkpoint, and which Receipts a verifier relying on continuity counts.

These vectors follow those two sections. The checkpoints and the CBOR and
COSE code come from
``../cll-02-vectors`` (``cll02``, itself written from the draft); no
checkpointed-local-log implementation code is imported. Keys are fixed seeds
and Ed25519 is deterministic (RFC 8032), so every byte reproduces.
"""
from __future__ import annotations

import hashlib
import json
import struct
import sys
from pathlib import Path

from cryptography.exceptions import InvalidSignature

HERE = Path(__file__).resolve().parent
CLL02 = HERE.parent / "cll-02-vectors"
sys.path.insert(0, str(CLL02))
import cll02 as c  # noqa: E402

# The draft requests a COSE header parameter label (TBD1). Until one is
# assigned these vectors use a private-use label.
LABEL = -65538
HDR_ALG, HDR_CRIT, HDR_CWT, HDR_VDS, HDR_VDP = 1, 2, 15, 395, 396
ALG_EDDSA, VDS_RFC9162_SHA256, CWT_IAT = -8, 1, 6
NIL = b"\xf6"

PRODUCER_SEED = bytes([0x07] * 32)  # the cll-02-vectors producer key
SERVICES = {"ts-a": bytes([0x11] * 32), "ts-b": bytes([0x22] * 32), "ts-unknown": bytes([0x33] * 32)}
CONFIGURED = ("ts-a", "ts-b")  # services the verifier knows apply the policy

T0 = 1791849600  # 2026-10-13T00:00:00Z, the first checkpoint's issued_at
POLICY = {"allowance": 300, "max_cadence": 86400, "default_cadence": 3600}
# A second policy, so that no value of the first can be hardcoded.
OTHER_POLICY = {"allowance": 60, "max_cadence": 7200, "default_cadence": 1800}


def sha(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


def hx(b: bytes) -> str:
    return b.hex()


# -- checkpoints ------------------------------------------------------------------

def split(cose: bytes):
    protected, _unprotected, payload, sig = c.decode(cose[1:])
    return protected, payload, sig


def digest(cose: bytes) -> bytes:
    """SHA-256 of the checkpoint's Sig_structure (RFC 9052 Section 4.4)."""
    protected, payload, _sig = split(cose)
    return sha(c.cbor(["Signature1", protected, b"", payload]))


def resign(cose: bytes, **changes) -> bytes:
    """The same checkpoint with some claims replaced (None removes one),
    signed again by the producer."""
    protected, payload, _sig = split(cose)
    claims = c.decode(payload)
    for k, v in changes.items():
        if v is None:
            claims.pop(k, None)
        else:
            claims[k] = v
    return c.sign1(c.signing_key(PRODUCER_SEED), protected, c.cbor(claims))


# -- a second valid signature ---------------------------------------------------------
#
# Ed25519 as RFC 8032 specifies it derives its nonce from the key and the
# message, so signing the same bytes twice gives the same signature. Any nonce
# gives a valid signature, though, and a randomized scheme (ML-DSA) gives a new
# one every time. To get "the same checkpoint, signed again" deterministically,
# this signs with a nonce derived from an extra salt. Arithmetic follows RFC 8032
# Section 6.

_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, _P - 2, _P) % _P


def _pt_add(a, b):
    A, B = (a[1] - a[0]) * (b[1] - b[0]) % _P, (a[1] + a[0]) * (b[1] + b[0]) % _P
    C, Dd = 2 * a[3] * b[3] * _D % _P, 2 * a[2] * b[2] % _P
    E, F, G, H = B - A, Dd - C, Dd + C, B + A
    return E * F % _P, G * H % _P, F * G % _P, E * H % _P


def _pt_mul(k: int, pt):
    out = (0, 1, 1, 0)
    while k:
        if k & 1:
            out = _pt_add(out, pt)
        pt = _pt_add(pt, pt)
        k >>= 1
    return out


def _pt_bytes(pt) -> bytes:
    zinv = pow(pt[2], _P - 2, _P)
    x, y = pt[0] * zinv % _P, pt[1] * zinv % _P
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


_GY = 4 * pow(5, _P - 2, _P) % _P
_GX = 15112221349535400772501151409588531511454012693041857206046113283949847762202
_G = (_GX, _GY, 1, _GX * _GY % _P)


def sign_with_other_nonce(seed: bytes, message: bytes, salt: bytes) -> bytes:
    h = hashlib.sha512(seed).digest()
    a = (int.from_bytes(h[:32], "little") & ((1 << 254) - 8)) | (1 << 254)
    public = _pt_bytes(_pt_mul(a, _G))
    r = int.from_bytes(hashlib.sha512(salt + h[32:] + message).digest(), "little") % _L
    big_r = _pt_bytes(_pt_mul(r, _G))
    k = int.from_bytes(hashlib.sha512(big_r + public + message).digest(), "little") % _L
    return big_r + ((r + k * a) % _L).to_bytes(32, "little")


def signed_again(cose: bytes, salt: bytes) -> bytes:
    """The same protected header and payload under a different valid signature."""
    protected, payload, sig = split(cose)
    other = sign_with_other_nonce(PRODUCER_SEED, c.cbor(["Signature1", protected, b"", payload]), salt)
    if other == sig:
        raise SystemExit("signed_again produced the original signature")
    return b"\xd2" + c.cbor([protected, {}, payload, other])


def fork_checkpoint(like: bytes, issued_at: str) -> bytes:
    """A checkpoint with the sizes and log identity of ``like`` over another
    log: other entries, so the same prev_size with a different
    prev_commitment. It passes the checkpoint checks on its own."""
    protected, payload, _sig = split(like)
    claims = c.decode(payload)
    entries = [sha(f"receipt-continuity fork entry {k}".encode()) for k in range(claims["leaf_count"])]
    nodes, _sizes = c.build_log(entries)
    size, prev = claims["log_size"], claims["prev_size"]
    fork = c.claims_map(
        log_size=size, commit=c.commitment(c.accumulator(nodes, size)),
        prev_size=prev, prev_commit=c.commitment(c.accumulator(nodes, prev)),
        issued_at=issued_at, cadence=claims["cadence"], leaf_count=claims["leaf_count"],
        proof_content=c.consistency_proof_content(nodes, prev, size))
    c.check_claims(fork)
    return c.sign1(c.signing_key(PRODUCER_SEED), protected, c.cbor(fork))


def load_checkpoints() -> dict[str, bytes]:
    chain = json.loads((CLL02 / "vectors.json").read_text())["checkpoints"]
    cps = {cp["id"]: bytes.fromhex(cp["cose_hex"]) for cp in chain}
    cps["cp1-resigned"] = resign(cps["cp1"], issued_at="2026-10-13T04:00:00Z")
    cps["cp3-again"] = resign(cps["cp3"], issued_at="2026-10-13T02:30:00Z")
    # The first checkpoint of a second log of the same producer: another sub.
    hdr = c.decode(split(cps["cp1"])[0])
    cwt = hdr[c.HDR_CWT_CLAIMS]
    other_log = c.protected_header(hdr[c.HDR_KID], cwt[c.CWT_ISS], cwt[c.CWT_SUB][:-1] + "2")
    cps["log2-cp1"] = c.sign1(c.signing_key(PRODUCER_SEED), other_log, split(cps["cp1"])[1])
    cps["cp4-fork"] = fork_checkpoint(cps["cp4"], "2026-10-13T02:59:00Z")
    cps["cp2-signed-again"] = signed_again(cps["cp2"], b"again")
    cps["cp3-signed-again"] = signed_again(cps["cp3"], b"again")
    # cp4's signed bytes in an envelope whose unprotected header is not empty.
    protected, payload, sig = split(cps["cp4"])
    cps["cp4-other-unprotected"] = b"\xd2" + c.cbor([protected, {99: b"retry"}, payload, sig])
    # cp2's signed bytes in an envelope whose unprotected header gained a header
    # after registration: label 99, a Receipts label (394) and a countersignature
    # label (11). None changes the entry.
    protected2, payload2, sig2 = split(cps["cp2"])
    for label, value in ((99, 0), (394, []), (11, [])):
        cps[f"cp2-unprotected-{label}"] = b"\xd2" + c.cbor([protected2, {label: value}, payload2, sig2])
    cps["cp2-long-cadence"] = resign(cps["cp2"], cadence=10**9)
    cps["cp2-no-cadence"] = resign(cps["cp2"], cadence=None)
    cps["cp2-text-cadence"] = resign(cps["cp2"], cadence="3600")
    cps["cp2-cadence-7200"] = resign(cps["cp2"], cadence=7200)
    cps["cp2-negative-cadence"] = resign(cps["cp2"], cadence=-1)
    # An integer where the consistency proof holds a node value: fails the
    # checkpoint checks.
    proof = c.decode(c.decode(split(cps["cp2"])[1])["consistency_proof"])
    proof[2][0][0] = 5
    cps["cp2-bad-proof"] = resign(cps["cp2"], consistency_proof=c.cbor(proof))
    return cps


# -- the service's RFC 9162 log and its Receipts -------------------------------------

def leaf_hash(entry: bytes) -> bytes:
    return sha(b"\x00" + entry)


def root_of(leaves: list[bytes]) -> bytes:
    if len(leaves) == 1:
        return leaves[0]
    k = 1
    while k * 2 < len(leaves):
        k *= 2
    return sha(b"\x01" + root_of(leaves[:k]) + root_of(leaves[k:]))


def audit_path(index: int, leaves: list[bytes]) -> list[bytes]:
    if len(leaves) == 1:
        return []
    k = 1
    while k * 2 < len(leaves):
        k *= 2
    if index < k:
        return audit_path(index, leaves[:k]) + [root_of(leaves[k:])]
    return audit_path(index - k, leaves[k:]) + [root_of(leaves[:k])]


def root_from_path(leaf: bytes, index: int, size: int, path: list[bytes]):
    """RFC 9162 Section 2.1.3.2; None if the proof is malformed or does not fit."""
    if type(size) is not int or type(index) is not int or not 0 <= index < size:
        return None
    if not isinstance(path, list) or any(not isinstance(p, bytes) or len(p) != 32 for p in path):
        return None
    fn, sn, r = index, size - 1, leaf
    for p in path:
        if sn == 0:
            return None
        if fn & 1 or fn == sn:
            r = sha(b"\x01" + p + r)
            while not fn & 1 and fn:
                fn >>= 1
                sn >>= 1
        else:
            r = sha(b"\x01" + r + p)
        fn >>= 1
        sn >>= 1
    return r if sn == 0 else None


def raw_map(pairs: list[tuple[bytes, bytes]]) -> bytes:
    """A map from already-encoded keys and values, keys in deterministic order."""
    pairs = sorted(pairs)
    return bytes([0xA0 | len(pairs)]) + b"".join(k + v for k, v in pairs)


def protected_header(*, iat=None, continuity=None, iat_raw: bytes | None = None,
                     continuity_raw: bytes | None = None) -> bytes:
    pairs = [(c.cbor(HDR_ALG), c.cbor(ALG_EDDSA)), (c.cbor(HDR_VDS), c.cbor(VDS_RFC9162_SHA256))]
    if iat_raw is not None:
        pairs.append((c.cbor(HDR_CWT), raw_map([(c.cbor(CWT_IAT), iat_raw)])))
    elif iat is not None:
        pairs.append((c.cbor(HDR_CWT), c.cbor({CWT_IAT: iat})))
    if continuity_raw is not None:
        pairs.append((c.cbor(LABEL), continuity_raw))
    elif continuity is not None:
        pairs.append((c.cbor(LABEL), c.cbor(continuity)))
    return raw_map(pairs)


def receipt(service: str, protected: bytes, leaves: list[bytes], index: int,
            proof: list | None = None, unprotected_extra: dict | None = None) -> bytes:
    """A Receipt for leaf ``index`` of the service's log ``leaves``. ``proof``
    replaces the inclusion proof; the signature still covers the real root.
    ``unprotected_extra`` adds entries to the unprotected header."""
    proof = c.cbor([len(leaves), index, audit_path(index, leaves)] if proof is None else proof)
    unprotected = c.cbor({HDR_VDP: {-1: [proof]}, **(unprotected_extra or {})})
    sig = c.signing_key(SERVICES[service]).sign(
        c.cbor(["Signature1", protected, b"", root_of(leaves)]))
    return b"\xd2\x84" + c.cbor(protected) + unprotected + NIL + c.cbor(sig)


def entry_statement(cose: bytes) -> bytes:
    """The statement as a log entry: tag 18 kept, the unprotected header replaced
    by an empty map, the protected header, payload and signature as received
    (CCF profile -07 data-hash; MMR profile -01 section 4.1;
    checkpointed-local-log#348). The signature covers none of the unprotected
    header, so a header added after registration does not change the entry."""
    protected, payload, sig = split(cose)
    return b"\xd2" + c.cbor([protected, {}, payload, sig])


def entry_leaf(cose: bytes) -> bytes:
    return leaf_hash(sha(entry_statement(cose)))


# -- Receipt Requirements: what the service does ----------------------------------

class Service:
    """A Transparency Service applying a Consistency Registration Policy."""

    def __init__(self, name: str):
        self.name = name
        self.leaves: list[bytes] = []
        self.state: dict = {}       # log identity -> (log_size, commitment)
        self.registered: dict = {}  # (protected, payload, signature) -> (index, iat, status)
        self.digests: set = set()   # (log identity, Sig_structure digest) of every registration

    def submit(self, cose: bytes, now: int) -> dict:
        # A resubmission: the protected, payload and signature byte strings of a
        # checkpoint already registered. It is recognized before any check, so
        # nothing is checked or added (the protected header carries the log
        # identity, so equal bytes are the same log identity).
        same_bytes = split(cose)
        if same_bytes in self.registered:
            index, iat, status = self.registered[same_bytes]
            return self._outcome("resubmission", cose, index, iat, status, registered=False)
        # Only a new submission is checked.
        identity, claims = c.parse_and_verify_signature(cose, c.raw_public(c.signing_key(PRODUCER_SEED)))
        c.check_claims(claims)
        d = digest(cose)
        last = self.state.get(identity)
        if last is None:
            case, status = ("first checkpoint", 0) if claims["prev_size"] == 0 else ("start of history", None)
        elif (claims["prev_size"], claims["prev_commitment"]) == last:
            case, status = "continuity checked", 1
        else:
            return {"case": "not continuous", "registered": False, "receipt": None}
        # The same Sig_structure under another signature is not a resubmission.
        # It is checked as above and registered, with no assertion.
        if (identity, d) in self.digests:
            case, status = "signed again", None
        self.leaves.append(entry_leaf(cose))
        index = len(self.leaves) - 1
        self.state[identity] = (claims["log_size"], claims["commitment"])
        self.registered[same_bytes] = (index, now, status)
        self.digests.add((identity, d))
        return self._outcome(case, cose, index, now, status, registered=True)

    def _outcome(self, case, cose, index, iat, status, *, registered) -> dict:
        continuity = None if status is None else [status, digest(cose)]
        raw = receipt(self.name, protected_header(iat=iat, continuity=continuity), list(self.leaves), index)
        # The service MUST NOT list cll-continuity in crit.
        if LABEL in parse_receipt(raw)[1].get(HDR_CRIT, []):
            raise SystemExit(f"{self.name}: a Receipt lists cll-continuity in crit")
        return {"case": case, "registered": registered,
                "receipt": {"iat": iat, "status": status, "leaf_index": index,
                            "tree_size": len(self.leaves), "receipt_hex": hx(raw)}}


# (service, checkpoint id, seconds after T0, expected case, expected status,
# expected registration time in seconds after T0, or None for a refusal).
# The expectations are written here by hand; the reference service must agree,
# and so must the signed header of the Receipt it issues.
SUBMISSIONS = [
    ("ts-a", "cp1", 10, "first checkpoint", 0, 10),  # first checkpoint
    ("ts-a", "cp2", 3610, "continuity checked", 1, 3610),  # continuity checked
    ("ts-a", "log2-cp1", 3650, "first checkpoint", 0, 3650),  # another log identity: its own state
    ("ts-a", "cp1", 3700, "resubmission", 0, 10),  # the same bytes again: the original registration
    ("ts-a", "cp1-resigned", 3800, "not continuous", None, None),  # an earlier checkpoint signed again: refused
    ("ts-a", "cp3", 7210, "continuity checked", 1, 7210),  # the log did not grow: continuity checked
    ("ts-a", "cp3", 9000, "resubmission", 1, 7210),  # the idle checkpoint again: no new registration time
    ("ts-a", "cp3-signed-again", 9003, "signed again", None, 9003),  # same claims, new signature: no assertion
    ("ts-a", "cp3", 9005, "resubmission", 1, 7210),  # the original bytes still give the original registration
    ("ts-a", "cp3-signed-again", 9007, "resubmission", None, 9003),  # and so do the second ones
    ("ts-a", "cp3-again", 9010, "continuity checked", 1, 9010),  # a different idle checkpoint: registered
    ("ts-a", "cp4-fork", 10800, "not continuous", None, None),  # right prev_size, another prev_commitment
    ("ts-a", "cp4", 10810, "continuity checked", 1, 10810),  # the real successor is still accepted
    ("ts-a", "cp4-other-unprotected", 10900, "resubmission", 1, 10810),  # only the unprotected header differs
    ("ts-a", "cp2-signed-again", 11000, "not continuous", None, None),  # signed again after the state advanced
    ("ts-a", "cp2", 11010, "resubmission", 1, 3610),  # the original bytes are still a resubmission
    ("ts-b", "cp2", 3620, "start of history", None, 3620),  # first seen mid-history: no assertion
    ("ts-b", "cp2", 5000, "resubmission", None, 3620),  # again: still no assertion
    ("ts-b", "cp3", 7220, "continuity checked", 1, 7220),
    ("ts-b", "cp1", 7300, "not continuous", None, None),  # state held and prev_size 0: refused
]


def service_cases(cps: dict[str, bytes]) -> list[dict]:
    services = {name: Service(name) for name in CONFIGURED}
    out = []
    for name, cp, dt, case, status, registered_at in SUBMISSIONS:
        leaves_before = len(services[name].leaves)
        result = services[name].submit(cps[cp], T0 + dt)
        got = (result["case"], (result["receipt"] or {}).get("status"))
        if got != (case, status):
            raise SystemExit(f"{name} {cp}: expected {(case, status)}, reference service says {got}")
        added = len(services[name].leaves) - leaves_before
        if added != (1 if result["registered"] else 0):
            raise SystemExit(f"{name} {cp}: {case} added {added} entries")
        if registered_at is None:
            if result["receipt"] is not None:
                raise SystemExit(f"{name} {cp}: a refusal issued a Receipt")
        else:
            # What the Receipt's signature covers, read back from its bytes.
            header = parse_receipt(bytes.fromhex(result["receipt"]["receipt_hex"]))[1]
            want = None if status is None else [status, digest(cps[cp])]
            if header.get(HDR_CWT) != {CWT_IAT: T0 + registered_at} or header.get(LABEL) != want:
                raise SystemExit(f"{name} {cp}: the issued Receipt's protected header is not the expected one")
        out.append({"service": name, "checkpoint": cp, "submitted_at": T0 + dt, **result})
    return out


# -- Counting Receipts: what the verifier does ----------------------------------------

def parse_receipt(raw: bytes):
    """(protected bytes, protected map, [tree_size, leaf_index, path], signature)."""
    if raw[:2] != b"\xd2\x84":
        raise c.CheckpointError("receipt-encoding")
    protected, i = c._dec(raw, 2)
    unprotected, i = c._dec(raw, i)
    if raw[i:i + 1] != NIL:
        raise c.CheckpointError("receipt-encoding", "payload is not detached")
    sig, i = c._dec(raw, i + 1)
    if i != len(raw) or not isinstance(protected, bytes) or not isinstance(sig, bytes):
        raise c.CheckpointError("receipt-encoding")
    proof = c.decode(unprotected[HDR_VDP][-1][0])
    return protected, c.decode(protected), proof, sig


def count(cose: bytes, raw: bytes, service: str, now: int, policy: dict = POLICY,
          claims: dict | None = None) -> tuple[bool, str]:
    """Whether a verifier relying on continuity counts this Receipt.

    This tests the continuity conditions only. It is not a general Receipt
    verifier: it ignores ``crit``, tries only the first inclusion proof, and
    reads the Receipt with the strict -02 decoder, which also refuses map
    keys out of order. ``../checkpoint-conformance-vectors`` covers those
    rules."""
    # Receipts are counted only for a checkpoint that passes the checkpoint checks.
    # ``claims`` is given for a checkpoint already checked elsewhere (the CNSA 2.0
    # ones, which cll02 cannot check).
    if claims is None:
        try:
            _identity, claims = c.parse_and_verify_signature(cose, c.raw_public(c.signing_key(PRODUCER_SEED)))
            c.check_claims(claims)
        except c.CheckpointError as exc:
            return False, "checkpoint-" + exc.code
    cadence = claims.get("cadence", policy["default_cadence"])
    if isinstance(cadence, bool) or not isinstance(cadence, int) or cadence < 0:
        return False, "cadence-not-uint"
    if service not in CONFIGURED:
        return False, "service-not-configured"
    # 1. proof of inclusion of the checkpoint under the service's key
    try:
        protected, header, proof, sig = parse_receipt(raw)
        size, index, path = proof
        root = root_from_path(entry_leaf(cose), index, size, path)
        if root is None:
            return False, "receipt-not-verified"
        key = c.signing_key(SERVICES[service]).public_key()
        key.verify(sig, c.cbor(["Signature1", protected, b"", root]))
    except c.CheckpointError:
        return False, "receipt-encoding"
    except (InvalidSignature, KeyError, IndexError, TypeError, ValueError):
        return False, "receipt-not-verified"
    if not isinstance(header, dict):
        return False, "receipt-encoding"
    if header.get(HDR_ALG) != ALG_EDDSA or header.get(HDR_VDS) != VDS_RFC9162_SHA256:
        return False, "receipt-not-verified"
    # 2. the continuity assertion, for this checkpoint
    value = header.get(LABEL)
    if value is None:
        return False, "no-assertion"
    if not (isinstance(value, list) and len(value) == 2 and type(value[0]) is int
            and isinstance(value[1], bytes) and len(value[1]) == 32):
        return False, "assertion-malformed"
    status, named = value
    if status not in (0, 1):
        return False, "status-unknown"
    if named != digest(cose):
        return False, "checkpoint-digest-mismatch"
    if status == 0 and claims["prev_size"] != 0:
        return False, "status-not-valid-for-prev-size"
    # 3 and 4. the registration time
    cwt = header.get(HDR_CWT)
    iat = cwt.get(CWT_IAT) if isinstance(cwt, dict) else None
    if iat is None:
        return False, "iat-missing"
    if type(iat) is not int:
        return False, "iat-not-integer"
    if iat < now - min(cadence, policy["max_cadence"]) - policy["allowance"]:
        return False, "iat-stale"
    if iat > now + policy["allowance"]:
        return False, "iat-future"
    return True, "counted"


# The reason each negative case must be refused for, written here by hand; the
# reference verifier must agree.
EXPECTED_REASON = {
    "neg-other-policy-configured-cadence": "iat-stale",
    "neg-other-policy-maximum": "iat-stale",
    "neg-other-policy-future": "iat-future",
    "neg-proof-for-another-entry": "receipt-not-verified",
    "neg-receipt-for-signed-again": "receipt-not-verified",
    "neg-receipt-for-other-payload": "receipt-not-verified",
    "neg-receipt-for-other-protected-header": "receipt-not-verified",
    "neg-assertion-only-unprotected": "no-assertion",
    "neg-status-true": "receipt-encoding",
    "neg-status-float": "receipt-encoding",
    "neg-iat-only-unprotected": "iat-missing",
    "neg-iat-integral-float": "receipt-encoding",
    "neg-declared-cadence-stale": "iat-stale",
    "neg-cadence-absent-stale": "iat-stale",
    "neg-cadence-negative": "cadence-not-uint",
    "neg-no-assertion": "no-assertion",
    "neg-first-status-on-later-checkpoint": "status-not-valid-for-prev-size",
    "neg-status-unknown": "status-unknown",
    "neg-assertion-bare-integer": "assertion-malformed",
    "neg-assertion-short-digest": "assertion-malformed",
    "neg-digest-of-another-checkpoint": "checkpoint-digest-mismatch",
    "neg-header-moved-to-an-earlier-checkpoint": "checkpoint-digest-mismatch",
    "neg-iat-missing": "iat-missing",
    "neg-iat-stale": "iat-stale",
    "neg-iat-future": "iat-future",
    "neg-iat-float": "receipt-encoding",
    "neg-iat-tagged": "receipt-encoding",
    "neg-cadence-above-maximum": "iat-stale",
    "neg-cadence-not-uint": "cadence-not-uint",
    "neg-proof-negative-index": "receipt-not-verified",
    "neg-proof-path-not-an-array": "receipt-not-verified",
    "neg-checkpoint-fails-its-checks": "checkpoint-proof-not-profile-encoding",
    "neg-service-not-configured": "service-not-configured",
    "neg-signed-by-another-service": "receipt-not-verified",
}


def counting_cases(cps: dict[str, bytes]) -> list[dict]:
    out = []
    iat = T0 + 3610

    def one(cp: str, service: str, header: bytes) -> bytes:
        return receipt(service, header, [entry_leaf(cps[cp])], 0)

    def std(cp: str, status=1, at: int = iat) -> bytes:
        return protected_header(iat=at, continuity=[status, digest(cps[cp])])

    def case(cid, why, cp, raw, *, service="ts-a", now=iat + 600, policy=None):
        counted, reason = count(cps[cp], raw, service, now, policy or POLICY)
        if reason != EXPECTED_REASON.get(cid, "counted") or counted != cid.startswith("pos-"):
            raise SystemExit(f"{cid}: reference verifier says {reason}")
        out.append({"id": cid, "why": why, "checkpoint": cp, "service": service, "now": now,
                    **({"policy": policy} if policy else {}),
                    "receipt_hex": hx(raw), "counted": counted, "reason": reason})

    case("pos-continuity-checked", "status 1 for a later checkpoint, with a fresh registration time",
         "cp2", one("cp2", "ts-a", std("cp2")))
    case("pos-first-checkpoint", "status 0 for a checkpoint whose prev_size is 0",
         "cp1", one("cp1", "ts-a", std("cp1", 0)))
    case("pos-first-checkpoint-status-1", "status 1 is valid whatever prev_size is",
         "cp1", one("cp1", "ts-a", std("cp1", 1)))
    case("pos-idle-checkpoint", "status 1 for a checkpoint whose log did not grow",
         "cp3", one("cp3", "ts-a", std("cp3")))
    case("pos-iat-at-the-limit", "registration time exactly cadence plus allowance old",
         "cp2", one("cp2", "ts-a", std("cp2")), now=iat + 3600 + 300)
    case("pos-cadence-absent", "no cadence claim: the verifier's configured cadence applies",
         "cp2-no-cadence", one("cp2-no-cadence", "ts-a", std("cp2-no-cadence")), now=iat + 3600 + 300)
    case("pos-declared-cadence-used", "a declared cadence of 7200, neither the configured value nor the maximum",
         "cp2-cadence-7200", one("cp2-cadence-7200", "ts-a", std("cp2-cadence-7200")), now=iat + 7200 + 300)
    case("pos-cadence-above-maximum-inside-the-cap",
         "declared cadence above the maximum; still fresh by the maximum",
         "cp2-long-cadence", one("cp2-long-cadence", "ts-a", std("cp2-long-cadence")), now=iat + 86400 + 300)
    case("pos-iat-at-the-future-limit", "registration time exactly the allowance later than now",
         "cp2", one("cp2", "ts-a", std("cp2", at=iat + 600 + 300)))
    # Under OTHER_POLICY: configured cadence 1800, maximum 7200, allowance 60.
    case("pos-other-policy-configured-cadence", "no cadence claim, at the configured cadence plus the allowance",
         "cp2-no-cadence", one("cp2-no-cadence", "ts-a", std("cp2-no-cadence")),
         now=iat + 1800 + 60, policy=OTHER_POLICY)
    case("pos-other-policy-maximum", "declared cadence above the maximum, at the maximum plus the allowance",
         "cp2-long-cadence", one("cp2-long-cadence", "ts-a", std("cp2-long-cadence")),
         now=iat + 7200 + 60, policy=OTHER_POLICY)
    # The Receipt for cp2 as registered with an empty unprotected header counts
    # for the same checkpoint after a header is added (checkpointed-local-log#348).
    for label, why in ((99, "label 99"), (394, "the Receipts label 394"), (11, "the countersignature label 11")):
        case(f"pos-header-added-{label}", f"the Receipt for cp2 still counts after {why} is added to its unprotected header",
             f"cp2-unprotected-{label}", one("cp2", "ts-a", std("cp2")))
    case("neg-receipt-for-signed-again", "the Receipt for cp2, presented for cp2 under another valid signature",
         "cp2-signed-again", one("cp2", "ts-a", std("cp2")))
    case("neg-receipt-for-other-payload", "the Receipt for cp2, presented for cp2 with another cadence claim",
         "cp2-cadence-7200", one("cp2", "ts-a", std("cp2")))
    case("neg-receipt-for-other-protected-header",
         "the Receipt for cp1, presented for the same payload under another log identity",
         "log2-cp1", one("cp1", "ts-a", std("cp1", 0)))
    case("neg-no-assertion", "a later checkpoint whose Receipt has no cll-continuity",
         "cp2", one("cp2", "ts-a", protected_header(iat=iat)))
    case("neg-first-status-on-later-checkpoint", "status 0 for a checkpoint whose prev_size is greater than 0",
         "cp2", one("cp2", "ts-a", std("cp2", 0)))
    case("neg-status-unknown", "a status other than 0 or 1",
         "cp2", one("cp2", "ts-a", std("cp2", 2)))
    case("neg-assertion-bare-integer", "cll-continuity is an integer, not the array",
         "cp2", one("cp2", "ts-a", protected_header(iat=iat, continuity=1)))
    case("neg-assertion-short-digest", "the checkpoint digest is not 32 bytes",
         "cp2", one("cp2", "ts-a", protected_header(iat=iat, continuity=[1, digest(cps["cp2"])[:31]])))
    case("neg-digest-of-another-checkpoint", "the assertion names cp4, the Receipt is presented for cp2",
         "cp2", one("cp2", "ts-a", std("cp4")))
    # The protected header and signature of the Receipt for cp4, with an
    # inclusion proof for cp1 under the same root.
    both = [entry_leaf(cps["cp1"]), entry_leaf(cps["cp4"])]
    case("neg-header-moved-to-an-earlier-checkpoint",
         "the header of the Receipt for cp4 with an inclusion proof for cp1 under the same root",
         "cp1", receipt("ts-a", std("cp4"), both, 0))
    case("neg-assertion-only-unprotected", "cll-continuity is in the unprotected header only",
         "cp2", receipt("ts-a", protected_header(iat=iat), [entry_leaf(cps["cp2"])], 0,
                        unprotected_extra={LABEL: [1, digest(cps["cp2"])]}))
    case("neg-status-true", "status is the CBOR value true",
         "cp2", one("cp2", "ts-a", protected_header(
             iat=iat, continuity_raw=b"\x82\xf5" + c.cbor(digest(cps["cp2"])))))
    case("neg-status-float", "status is the float 1.0",
         "cp2", one("cp2", "ts-a", protected_header(
             iat=iat, continuity_raw=b"\x82\xf9\x3c\x00" + c.cbor(digest(cps["cp2"])))))
    case("neg-iat-only-unprotected", "iat is in the unprotected header only",
         "cp2", receipt("ts-a", protected_header(continuity=[1, digest(cps["cp2"])]),
                        [entry_leaf(cps["cp2"])], 0, unprotected_extra={HDR_CWT: {CWT_IAT: iat}}))
    case("neg-iat-integral-float", "iat is a float with no fraction",
         "cp2", one("cp2", "ts-a", protected_header(
             iat_raw=b"\xfb" + struct.pack(">d", float(iat)), continuity=[1, digest(cps["cp2"])])))
    case("neg-iat-missing", "no registration time",
         "cp2", one("cp2", "ts-a", protected_header(continuity=[1, digest(cps["cp2"])])))
    case("neg-iat-stale", "registration time one second older than cadence plus allowance",
         "cp2", one("cp2", "ts-a", std("cp2")), now=iat + 3600 + 300 + 1)
    case("neg-iat-future", "registration time later than now plus the allowance",
         "cp2", one("cp2", "ts-a", std("cp2", at=iat + 600 + 300 + 1)))
    case("neg-iat-float", "iat is a float",
         "cp2", one("cp2", "ts-a", protected_header(
             iat_raw=b"\xfb" + struct.pack(">d", iat + 0.5),
             continuity=[1, digest(cps["cp2"])])))
    case("neg-iat-tagged", "iat is an epoch time (tag 1)",
         "cp2", one("cp2", "ts-a", protected_header(
             iat_raw=b"\xc1" + c.cbor(iat), continuity=[1, digest(cps["cp2"])])))
    case("neg-cadence-above-maximum",
         "declared cadence above the verifier's maximum; stale by the maximum, fresh by the declared value",
         "cp2-long-cadence", one("cp2-long-cadence", "ts-a", std("cp2-long-cadence")),
         now=iat + 86400 + 300 + 1)
    case("neg-declared-cadence-stale", "a declared cadence of 7200, one second past it plus the allowance",
         "cp2-cadence-7200", one("cp2-cadence-7200", "ts-a", std("cp2-cadence-7200")),
         now=iat + 7200 + 300 + 1)
    case("neg-cadence-absent-stale",
         "no cadence claim: stale by the configured cadence, though fresh by the maximum",
         "cp2-no-cadence", one("cp2-no-cadence", "ts-a", std("cp2-no-cadence")), now=iat + 3600 + 300 + 1)
    case("neg-cadence-negative", "the cadence claim is -1; evaluated at the registration time itself",
         "cp2-negative-cadence", one("cp2-negative-cadence", "ts-a", std("cp2-negative-cadence")), now=iat)
    case("neg-other-policy-configured-cadence", "no cadence claim, one second past the configured cadence",
         "cp2-no-cadence", one("cp2-no-cadence", "ts-a", std("cp2-no-cadence")),
         now=iat + 1800 + 60 + 1, policy=OTHER_POLICY)
    case("neg-other-policy-maximum", "declared cadence above the maximum, one second past the maximum",
         "cp2-long-cadence", one("cp2-long-cadence", "ts-a", std("cp2-long-cadence")),
         now=iat + 7200 + 60 + 1, policy=OTHER_POLICY)
    case("neg-other-policy-future", "registration time one second past the allowance in the future",
         "cp2", one("cp2", "ts-a", std("cp2", at=iat + 600 + 60 + 1)), policy=OTHER_POLICY)
    case("neg-cadence-not-uint", "the cadence claim is a text string",
         "cp2-text-cadence", one("cp2-text-cadence", "ts-a", std("cp2-text-cadence")))
    case("neg-proof-for-another-entry",
         "the right service and a correct fresh assertion for cp2, with an inclusion proof for cp1",
         "cp2", receipt("ts-a", std("cp2"), [entry_leaf(cps["cp1"])], 0))
    case("neg-proof-negative-index", "an inclusion proof whose leaf index is -1",
         "cp2", receipt("ts-a", std("cp2"), [entry_leaf(cps["cp2"])], 0, proof=[1, -1, []]))
    case("neg-proof-path-not-an-array", "an inclusion proof whose path is a byte string",
         "cp2", receipt("ts-a", std("cp2"), [entry_leaf(cps["cp2"])], 0, proof=[1, 0, b""]))
    case("neg-checkpoint-fails-its-checks",
         "a correct Receipt for a signed checkpoint whose consistency proof holds an integer for a node",
         "cp2-bad-proof", one("cp2-bad-proof", "ts-a", std("cp2-bad-proof")))
    case("neg-service-not-configured", "a valid Receipt from a service the verifier has not configured",
         "cp2", one("cp2", "ts-unknown", std("cp2")), service="ts-unknown")
    case("neg-signed-by-another-service", "presented as ts-a's, signed with ts-b's key",
         "cp2", one("cp2", "ts-b", std("cp2")))
    return out


def set_cases(cps: dict[str, bytes]) -> list[dict]:
    """At most one counted Receipt per Transparency Service."""
    iat, now = T0 + 10810, T0 + 11000
    leaf = [entry_leaf(cps["cp4"])]

    def r(service: str, at: int) -> dict:
        header = protected_header(iat=at, continuity=[1, digest(cps["cp4"])])
        return {"service": service, "receipt_hex": hx(receipt(service, header, leaf, 0))}

    out = []
    for sid, why, receipts, expected in (
        ("two-services", "one Receipt from each of two services",
         [r("ts-a", iat), r("ts-b", iat)], ["ts-a", "ts-b"]),
        ("one-service-twice", "two valid Receipts from one service count once",
         [r("ts-a", iat), r("ts-a", iat + 5)], ["ts-a"]),
        ("one-valid-one-stale", "a fresh Receipt does not carry a stale one",
         [r("ts-a", iat), r("ts-b", iat - 10**6)], ["ts-a"]),
    ):
        counted = sorted({x["service"] for x in receipts
                          if count(cps["cp4"], bytes.fromhex(x["receipt_hex"]), x["service"], now)[0]})
        if counted != expected:
            raise SystemExit(f"{sid}: expected {expected}, reference verifier counts {counted}")
        out.append({"id": sid, "why": why, "checkpoint": "cp4", "now": now, "receipts": receipts,
                    "counted_services": counted, "meets_q_2": len(counted) >= 2})
    return out


def unprotected_header_cases(cps: dict[str, bytes]) -> list[dict]:
    """cp2 with its unprotected header replaced by raw CBOR, and the verdict of
    every library's -04 checkpoint verifier on it.

    The -04 form judges that header as the -01 form does, as an unknown claim's
    value is read and in any key order (checkpointed-local-log#346): a tag, a
    simple value or an integer of any size is accepted and ignored, and a bad
    or repeated key, a non-shortest form, an indefinite length, bad UTF-8, a
    non-map and nesting past the limit are refused. The signature covers
    neither the header nor its bytes, so every statement verifies the same.
    """
    protected, payload, sig = split(cps["cp2"])
    k = lambda n: bytes([0x18, n])  # noqa: E731 - a label 24..255 in its shortest form
    nest = lambda depth: b"\x81" * depth + b"\x00"  # noqa: E731 - arrays nested `depth` deep around 0
    cases = [
        ("accept-empty", "the empty map", b"\xa0", True),
        ("accept-label-99", "{99: 0}", b"\xa1" + k(99) + b"\x00", True),
        ("accept-label-394", "a countersignature-style label 394 holding an empty array", b"\xa1\x19\x01\x8a\x80", True),
        ("accept-label-11", "a countersignature label 11 holding an empty array", b"\xa1\x0b\x80", True),
        ("accept-tag", "a tag in a value", b"\xa1" + k(99) + b"\xc1\x00", True),
        ("accept-bignum", "a tagged big integer", b"\xa1" + k(99) + b"\xc2\x49" + b"\x01" + b"\x00" * 8, True),
        ("accept-undefined", "the simple value undefined", b"\xa1" + k(99) + b"\xf7", True),
        ("accept-simple-0", "simple value 0", b"\xa1" + k(99) + b"\xe0", True),
        ("accept-simple-32", "simple value 32 in its two-byte form", b"\xa1" + k(99) + b"\xf8\x20", True),
        ("accept-below-int64", "an integer below -2^63", b"\xa1" + k(99) + b"\x3b\x80" + b"\x00" * 7, True),
        ("accept-above-int64", "the largest unsigned integer", b"\xa1" + k(99) + b"\x1b" + b"\xff" * 8, True),
        ("accept-crit-held", "a crit naming a label the header holds", b"\xa2\x02\x81" + k(99) + k(99) + b"\x00", True),
        ("accept-key-order", "keys in descending order", b"\xa2" + k(99) + b"\x00\x01\x00", True),
        ("accept-float-shortest", "the float 1.0 in half precision", b"\xa1" + k(99) + b"\xf9\x3c\x00", True),
        ("accept-text-key", "a text key", b"\xa1\x61a\x00", True),
        ("accept-depth-16", "a value nested 15 arrays deep in the header map, 16 levels, the most a verifier must accept", b"\xa1" + k(99) + nest(15), True),
        ("refuse-depth-17", "a value nested 16 arrays deep in the header map, 17 levels", b"\xa1" + k(99) + nest(16), False),
        ("refuse-not-a-map", "an empty array", b"\x80", False),
        ("refuse-value-not-shortest", "the value 0 as a one-byte argument", b"\xa1" + k(99) + b"\x18\x00", False),
        ("refuse-key-not-shortest", "the key 99 as a two-byte argument", b"\xa1\x19\x00\x63\x00", False),
        ("refuse-float-not-shortest", "the float 1.0 in single precision", b"\xa1" + k(99) + b"\xfa\x3f\x80\x00\x00", False),
        ("refuse-nan-payload", "a half-precision NaN with a payload bit set", b"\xa1" + k(99) + b"\xf9\x7e\x01", False),
        ("refuse-indefinite-array", "an indefinite-length array value", b"\xa1" + k(99) + b"\x9f\xff", False),
        ("refuse-indefinite-map", "an indefinite-length header map", b"\xbf" + k(99) + b"\x00\xff", False),
        ("refuse-bad-utf8", "a text value that is not UTF-8", b"\xa1" + k(99) + b"\x61\xff", False),
        ("refuse-repeated-key", "label 99 twice", b"\xa2" + k(99) + b"\x00" + k(99) + b"\x01", False),
        ("refuse-bytes-key", "a byte-string key", b"\xa1\x41\x00\x00", False),
        ("refuse-nested-bytes-key", "a byte-string key in a nested map", b"\xa1" + k(99) + b"\xa1\x41\x00\x00", False),
        ("refuse-nested-repeated-key", "a repeated key in a nested map", b"\xa1" + k(99) + b"\xa2\x01\x00\x01\x01", False),
    ]
    out = []
    for cid, why, header, accepted in cases:
        statement = b"\xd2\x84" + c.cbor(protected) + header + c.cbor(payload) + c.cbor(sig)
        out.append({"id": cid, "why": why, "header_hex": hx(header),
                    "statement_hex": hx(statement), "accepted": accepted})
    return out


# -- manifest ----------------------------------------------------------------------

# The text every library gives a Receipt it does not count.
LIBRARY_REASON = {
    "iat-stale": "iat is stale",
    "status-not-valid-for-prev-size": "cll-continuity status does not apply",
    "checkpoint-digest-mismatch": "cll-continuity names another checkpoint",
    "receipt-not-verified": "receipt does not verify",
}


def cnsa2_cases() -> list[dict]:
    """Counting under the CNSA 2.0 profile: an ML-DSA-87 checkpoint over an
    MMR_SHA384 log. The checkpoints are ../cll-03-signature-vectors', whose own
    generator verifies them. Only the checkpoint follows the profile: the entry
    a Receipt proves, and the digest it names, stay SHA-256."""
    signature = json.loads((HERE.parent / "cll-03-signature-vectors" / "vectors.json").read_text())
    vectors = {case["id"]: case for case in signature["cases"]}
    iat = T0 + 3610
    out = []

    def receipt_for(cid: str, service: str, status: int, *, at: int = iat, named=None, entry=None) -> bytes:
        cose = bytes.fromhex(vectors[cid]["cose_hex"])
        header = protected_header(iat=at, continuity=[status, named or digest(cose)])
        return receipt(service, header, [leaf_hash(entry or sha(entry_statement(cose)))], 0)

    def case(case_id, why, cid, profile, receipts, *, refuses_checkpoint=False, expected):
        cose = bytes.fromhex(vectors[cid]["cose_hex"])
        claims = c.decode(split(cose)[1])
        counted, refused = [], []
        for service, raw in receipts:
            if refuses_checkpoint:
                refused.append([service, "checkpoint: "])
                continue
            ok, reason = count(cose, raw, service, iat + 600, claims=claims)
            if ok:
                counted.append(service)
            else:
                refused.append([service, LIBRARY_REASON[reason]])
        if counted != expected:
            raise SystemExit(f"{case_id}: reference verifier counts {counted}")
        out.append({"id": case_id, "why": why, "profile": profile, "checkpoint_hex": hx(cose),
                    "producer_key": vectors[cid]["key"]["pub"], "now": iat + 600,
                    "receipts": [{"service": service, "receipt_hex": hx(raw)} for service, raw in receipts],
                    "counted": counted, "refused": refused})

    cp1, cp2 = "cnsa2-ml-dsa-87-cp1", "cnsa2-ml-dsa-87-cp2"
    case("pos-first-checkpoint", "status 0 for the first checkpoint of an MMR_SHA384 log",
         cp1, "cnsa2", [("ts-a", receipt_for(cp1, "ts-a", 0))], expected=["ts-a"])
    case("pos-later-checkpoint", "a checkpoint with a consistency proof of 48-byte nodes, two services",
         cp2, "cnsa2", [("ts-a", receipt_for(cp2, "ts-a", 1)), ("ts-b", receipt_for(cp2, "ts-b", 1))],
         expected=["ts-a", "ts-b"])
    case("one-of-two-stale", "only the fresh Receipt counts",
         cp2, "cnsa2", [("ts-a", receipt_for(cp2, "ts-a", 1)),
                        ("ts-b", receipt_for(cp2, "ts-b", 1, at=iat - 86400))], expected=["ts-a"])
    case("neg-first-status-on-later-checkpoint", "status 0 although prev_size is not 0",
         cp2, "cnsa2", [("ts-a", receipt_for(cp2, "ts-a", 0))], expected=[])
    cose2 = bytes.fromhex(vectors[cp2]["cose_hex"])
    protected, payload, _ = split(cose2)
    sig_structure = c.cbor(["Signature1", protected, b"", payload])
    case("neg-digest-sha384", "the assertion names a truncated SHA-384 of the Sig_structure, not its SHA-256",
         cp2, "cnsa2", [("ts-a", receipt_for(cp2, "ts-a", 1, named=hashlib.sha384(sig_structure).digest()[:32]))],
         expected=[])
    case("neg-entry-sha384", "the service logged a truncated SHA-384 of the entry statement",
         cp2, "cnsa2",
         [("ts-a", receipt_for(cp2, "ts-a", 1, entry=hashlib.sha384(entry_statement(cose2)).digest()[:32]))],
         expected=[])
    case("neg-default-profile-refuses-cnsa2", "a verifier not applying the profile counts nothing",
         cp2, "default", [("ts-a", receipt_for(cp2, "ts-a", 1))], refuses_checkpoint=True, expected=[])
    plain = "ml-dsa-87-cp2"
    case("pos-default-control", "the same producer algorithm over the MMR_SHA256 log, default profile",
         plain, "default", [("ts-a", receipt_for(plain, "ts-a", 1))], expected=["ts-a"])
    case("neg-cnsa2-profile-refuses-default", "a verifier applying the profile counts nothing for a SHA-256 log",
         plain, "cnsa2", [("ts-a", receipt_for(plain, "ts-a", 1))], refuses_checkpoint=True, expected=[])
    return out


def manifest() -> dict:
    cps = load_checkpoints()
    pub = {name: hx(c.raw_public(c.signing_key(seed))) for name, seed in SERVICES.items()}
    return {
        "version": 1,
        "text": "draft-mih-scitt-checkpointed-local-log-04, sections Receipt Requirements and "
                "Counting Receipts",
        "conventions": {
            "label": f"cll-continuity is carried under private-use label {LABEL} until a label is assigned",
            "cll-continuity": "[status, SHA-256 of the checkpoint's Sig_structure]",
            "receipt": "COSE_Sign1, alg -8, vds 1 (RFC9162_SHA256), detached payload, "
                       "one inclusion proof [tree_size, leaf_index, path] under vdp (396) key -1; "
                       "CWT_Claims (15) {6: iat}",
            "entry": "the service's log entry for a checkpoint is SHA-256 of its COSE_Sign1 with tag 18 "
                     "kept and the unprotected header replaced by an empty map (the protected header, "
                     "payload and signature as received); a convention of these vectors, not of the draft",
            "checkpoints": "cp1..cp4 are ../cll-02-vectors' chain; the others are those claims "
                           "with one change, signed by the same producer key",
            "producer_key": hx(c.raw_public(c.signing_key(PRODUCER_SEED))),
        },
        "services": {name: {"public_key": pub[name], "configured": name in CONFIGURED} for name in SERVICES},
        "policy": POLICY,
        "other_policy": OTHER_POLICY,
        "checkpoints": {cid: {"cose_hex": hx(cose), "digest": hx(digest(cose))} for cid, cose in cps.items()},
        "service": service_cases(cps),
        "counting": counting_cases(cps),
        "sets": set_cases(cps),
        "unprotected_header": unprotected_header_cases(cps),
        "cnsa2_counting": cnsa2_cases(),
    }


def write(check: bool) -> int:
    data = (json.dumps(manifest(), indent=2, sort_keys=False) + "\n").encode("utf-8")
    sums = f"{hashlib.sha256(data).hexdigest()}  vectors.json\n".encode("ascii")
    targets = {HERE / "vectors.json": data, HERE / "SHA256SUMS": sums}
    if check:
        stale = [p.name for p, b in targets.items() if not p.exists() or p.read_bytes() != b]
        if stale:
            print("stale:", ", ".join(stale))
            return 1
        print("receipt-continuity-vectors: up to date")
        return 0
    for p, b in targets.items():
        p.write_bytes(b)
    print("wrote", ", ".join(p.name for p in targets))
    return 0


if __name__ == "__main__":
    sys.exit(write("--check" in sys.argv[1:]))
