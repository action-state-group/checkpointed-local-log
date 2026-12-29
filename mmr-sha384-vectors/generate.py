# SPDX-License-Identifier: Apache-2.0
"""Deterministic generator for the MMR_SHA384 vectors of CLL -05.

    python3 mmr-sha384-vectors/generate.py            # rewrite vectors.json and SHA256SUMS
    python3 mmr-sha384-vectors/generate.py --check    # exit 1 if any committed byte differs

MMR_SHA384 is the MMR of draft-ietf-scitt-receipts-mmr-profile-01 with H =
SHA-384 (COSE algorithm -43) and 48-byte node values, as
the MMR profile registers it; draft-mih-scitt-checkpointed-local-log-05 ("The
Log Structure") uses it and makes no registration. IANA has not assigned its
value in the COSE Verifiable Data Structure Algorithms registry, so the vectors
carry the profile's TBD_3 (profile commit 4bfcd0134723404bf4ae7adc9caf32aa5610d492),
not an integer.

Every value comes from the -01 python blocks as posted
(``../mmr-profile-01-vectors/mmr01_profile.py``), loaded a second time with
its ``hashlib.sha256`` bound to SHA-384. No block is edited. No
checkpointed-local-log implementation code is imported. Standard library only.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
import types
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
PROFILE01 = ROOT / "mmr-profile-01-vectors" / "mmr01_profile.py"

# The name the MMR profile registers; IANA has not assigned the value (TBD_3).
IDENTIFIER = "MMR_SHA384"
REGISTRY_VALUE = "TBD_3"
NODE_SIZE = {"SHA-256": 32, "SHA-384": 48}


def _profile(hash_name: str):
    """The -01 blocks as a fresh module whose H is hash_name."""
    spec = importlib.util.spec_from_file_location(f"mmr01_{hash_name}", PROFILE01)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    h = {"SHA-256": hashlib.sha256, "SHA-384": hashlib.sha384}[hash_name]
    # The blocks call hashlib.sha256() for H; nothing else of hashlib.
    mod.hashlib = types.SimpleNamespace(sha256=h)
    return mod


P384 = _profile("SHA-384")
P256 = _profile("SHA-256")


def hx(b: bytes) -> str:
    return b.hex()


def digest(hash_name: str, b: bytes) -> bytes:
    return hashlib.new(hash_name.replace("-", "").lower(), b).digest()


# -- deterministic CBOR, the three major types the proofs use ----------------


def _head(major: int, n: int) -> bytes:
    if n < 24:
        return bytes([major << 5 | n])
    for ai, width in ((24, 1), (25, 2), (26, 4), (27, 8)):
        if n < 1 << (8 * width):
            return bytes([major << 5 | ai]) + n.to_bytes(width, "big")
    raise ValueError("uint too large")


def cbor(v) -> bytes:
    if isinstance(v, bool):
        raise TypeError("no booleans in a proof")
    if isinstance(v, int):
        return _head(0, v)
    if isinstance(v, (bytes, bytearray)):
        return _head(2, len(v)) + bytes(v)
    if isinstance(v, list):
        return _head(4, len(v)) + b"".join(cbor(x) for x in v)
    raise TypeError(type(v))


# -- one log -----------------------------------------------------------------


class _DB:
    def __init__(self):
        self.nodes: list[bytes] = []

    def append(self, v: bytes) -> int:
        self.nodes.append(v)
        return len(self.nodes)

    def get(self, i: int) -> bytes:
        return self.nodes[i]


def build_log(p, entry_digests):
    db = _DB()
    leaves, sizes = [], []
    for k, d in enumerate(entry_digests):
        i = len(db.nodes)
        f = p.leaf_value(i, b"", d)
        sizes.append(p.add_leaf_hash(db, f))
        leaves.append({"leaf": k, "index": i, "entry_digest": hx(d), "leaf_value": hx(f)})
    return db, leaves, sizes


def accumulator(p, db, size):
    return [db.get(i) for i in p.peaks(size - 1)] if size else []


def consistency(p, db, size_from, size_to):
    acc_from = accumulator(p, db, size_from)
    paths = [[db.get(j) for j in path] for path in p.consistency_proof_paths(size_from - 1, size_to - 1)]
    roots, _ = p.consistent_roots(size_from, size_to, acc_from, paths)
    right = accumulator(p, db, size_to)[len(roots):]
    return acc_from, paths, right


# -- reference verifier ------------------------------------------------------
# Codes, in the order checked: "node-size" (an element is not the node value
# size of H, Sections 5 and 7 of -01), then "inclusion-mismatch" or
# "consistency-mismatch" (the proof does not reach the trusted accumulator).


def verify_inclusion(hash_name, index, leaf_value, path, trusted_acc):
    n = NODE_SIZE[hash_name]
    if any(len(x) != n for x in [leaf_value, *path, *trusted_acc]):
        return "node-size"
    p = P384 if hash_name == "SHA-384" else P256
    return "valid" if p.included_root(index, leaf_value, path) in trusted_acc else "inclusion-mismatch"


def verify_consistency(hash_name, size_from, size_to, acc_from, paths, right, trusted_acc_to):
    n = NODE_SIZE[hash_name]
    elems = [*acc_from, *right, *trusted_acc_to] + [x for path in paths for x in path]
    if any(len(x) != n for x in elems):
        return "node-size"
    p = P384 if hash_name == "SHA-384" else P256
    roots, _ = p.consistent_roots(size_from, size_to, acc_from, paths)
    return "valid" if roots + right == trusted_acc_to else "consistency-mismatch"


# -- vectors -----------------------------------------------------------------

ENTRIES = [n.to_bytes(8, "big") for n in range(21)]


def build() -> dict:
    d384 = [digest("SHA-384", e) for e in ENTRIES]
    d256 = [digest("SHA-256", e) for e in ENTRIES]
    db, leaves, sizes = build_log(P384, d384)
    db256, _, _ = build_log(P256, d256)
    # The rebinding changes nothing else: with SHA-256 the same entries give
    # exactly the -01 vectors' wg-mmr39 log.
    wg = next(c for c in json.loads((ROOT / "mmr-profile-01-vectors" / "vectors.json").read_text())["logs"]
              if c["name"] == "wg-mmr39")
    if [hx(x) for x in db256.nodes] != wg["nodes"]:
        raise SystemExit("SHA-256 rebinding does not reproduce mmr-profile-01-vectors wg-mmr39")
    mmr_size = len(db.nodes)
    acc = accumulator(P384, db, mmr_size)

    inclusion = []
    for leaf in leaves:
        i = leaf["index"]
        path = [db.get(j) for j in P384.inclusion_proof_path(i, mmr_size - 1)]
        assert verify_inclusion("SHA-384", i, bytes.fromhex(leaf["leaf_value"]), path, acc) == "valid"
        inclusion.append({"index": i, "inclusion_path": [hx(x) for x in path],
                          "inclusion_proof_content": hx(cbor([i, path]))})

    consist = []
    for size_from in sizes[:-1]:
        acc_from, paths, right = consistency(P384, db, size_from, mmr_size)
        assert verify_consistency("SHA-384", size_from, mmr_size, acc_from, paths, right, acc) == "valid"
        consist.append({"tree_size_1": size_from, "tree_size_2": mmr_size,
                        "accumulator_1": [hx(a) for a in acc_from],
                        "consistency_proof_content": hx(cbor([size_from, mmr_size, paths, right]))})

    # Negatives: material of the SHA-256 log (MMR_SHA256, same entries) mixed
    # into a SHA-384 check. One log never mixes the two hashes.
    s1 = 11
    acc1_256 = accumulator(P256, db256, s1)
    acc1, paths, right = consistency(P384, db, s1, mmr_size)
    one_256 = [list(p) for p in paths]
    k = next(k for k, p in enumerate(one_256) if p)
    pos = P384.consistency_proof_paths(s1 - 1, mmr_size - 1)[k][0]
    one_256[k][0] = db256.get(pos)
    leaf0_256 = db256.get(0)
    path0 = [db.get(j) for j in P384.inclusion_proof_path(0, mmr_size - 1)]
    path0_256 = [db256.get(j) for j in P256.inclusion_proof_path(0, mmr_size - 1)]
    acc_256 = accumulator(P256, db256, mmr_size)
    tampered = [list(p) for p in paths]
    tampered[k][0] = bytes([tampered[k][0][0] ^ 1]) + tampered[k][0][1:]

    neg = []

    def add_c(cid, desc, a_from, ps, rt, trusted):
        got = verify_consistency("SHA-384", s1, mmr_size, a_from, ps, rt, trusted)
        neg.append({"id": cid, "description": desc, "kind": "consistency", "hash": "SHA-384",
                    "tree_size_1": s1, "tree_size_2": mmr_size,
                    "accumulator_1": [hx(a) for a in a_from],
                    "consistency_proof_content": hx(cbor([s1, mmr_size, ps, rt])),
                    "trusted_accumulator_2": [hx(a) for a in trusted], "expect": got})

    def add_i(cid, desc, i, lv, ps, trusted):
        got = verify_inclusion("SHA-384", i, lv, ps, trusted)
        neg.append({"id": cid, "description": desc, "kind": "inclusion", "hash": "SHA-384",
                    "index": i, "leaf_value": hx(lv), "inclusion_proof_content": hx(cbor([i, ps])),
                    "trusted_accumulator": [hx(a) for a in trusted], "expect": got})

    add_c("fail-mixed-accumulator-1-sha256",
          "The trusted accumulator at size 11 is the SHA-256 log's; the proof to 39 is SHA-384.",
          acc1_256, paths, right, acc)
    add_c("fail-mixed-path-element-sha256",
          "One consistency path element is the SHA-256 node at the same position.",
          acc1, one_256, right, acc)
    add_c("fail-sha256-trusted-accumulator-2",
          "The SHA-384 proof is checked against the SHA-256 log's accumulator at 39.",
          acc1, paths, right, acc_256)
    add_c("fail-sha384-tampered-path",
          "One consistency path element has a bit flipped: sizes are right, the hash is not.",
          acc1, tampered, right, acc)
    add_i("fail-sha256-leaf-under-sha384",
          "Leaf 0's SHA-256 leaf value with the SHA-384 path.", 0, leaf0_256, path0, acc)
    add_i("fail-sha256-inclusion-proof-under-sha384",
          "The SHA-256 log's whole inclusion proof for leaf 0, checked as SHA-384.",
          0, leaf0_256, path0_256, acc)
    leaf0 = db.get(0)
    add_i("fail-sha384-tampered-leaf",
          "Leaf 0's SHA-384 leaf value with a bit flipped: sizes are right, the hash is not.",
          0, bytes([leaf0[0] ^ 1]) + leaf0[1:], path0, acc)
    # Index 38 is a peak: its path is empty, and included_root returns whatever
    # value it is given. A verifier that takes the supplied leaf_value accepts
    # both of these; one that computes it from entry_digest and index does not.
    def add_supplied(cid, desc, i, entry):
        supplied = db.get(38)
        assert verify_inclusion("SHA-384", i, supplied, [], acc) == "valid"
        add_i(cid, desc, i, supplied, [], acc)
        neg[-1]["entry_digest"] = hx(entry)
        neg[-1]["expect"] = verify_inclusion("SHA-384", i, P384.leaf_value(i, b"", entry), [], acc)

    add_supplied("fail-sha384-supplied-leaf-wrong-entry",
                 "Index 38, empty path: the supplied leaf value is not that of the entry digest given.",
                 38, d384[0])
    add_supplied("fail-sha384-supplied-leaf-wrong-index",
                 "Leaf 20's entry digest and leaf value claimed at index 37, with an empty path.",
                 37, d384[20])
    want = {"fail-sha384-tampered-path": "consistency-mismatch", "fail-sha384-tampered-leaf": "inclusion-mismatch",
            "fail-sha384-supplied-leaf-wrong-entry": "inclusion-mismatch",
            "fail-sha384-supplied-leaf-wrong-index": "inclusion-mismatch"}
    for c in neg:
        assert c["expect"] == want.get(c["id"], "node-size"), c["id"]

    return {
        "description": "MMR_SHA384 vectors for draft-mih-scitt-checkpointed-local-log-05: the MMR of "
                       "draft-ietf-scitt-receipts-mmr-profile-01 with H = SHA-384, and negatives that mix in "
                       "SHA-256 material.",
        "identifier": IDENTIFIER,
        "registry_value": REGISTRY_VALUE,
        "hash": {"name": "SHA-384", "cose_alg": -43, "node_value_size": 48},
        "profile": "draft-ietf-scitt-receipts-mmr-profile-01, Section 3 (further values), python blocks as "
                   "posted, H bound to SHA-384",
        "conventions": {
            "leaf_value": "SHA-384(0x00 || pos || SHA-384(ts-leaf-data) || entry-digest), ts-leaf-data empty",
            "node_value": "SHA-384(pos || left || right)",
            "entry_digest": "SHA-384 of the entry (Section 4.1 of -01: H of the entry bytes), 48 bytes",
            "commitment": "the concatenation of the accumulator's peaks, 48 bytes each",
            "commitment_sha256": "SHA-256 of the commitment bytes, lowercase hex: the payload-binding digest "
                                 "of the cll-checkpoint artifact type (as-transmitted), which is SHA-256 for "
                                 "MMR_SHA384 logs too",
            "cbor": "deterministic encoding, RFC 8949 Section 4.2.1",
            "codes": "node-size, then inclusion-mismatch or consistency-mismatch",
        },
        "log": {
            "name": "sha384-mmr39",
            "description": "21 leaves, MMR(39), the entries of mmr-profile-01-vectors wg-mmr39 (entry n is n "
                           "as 8-byte big-endian) with SHA-384 entry digests.",
            "entries": [hx(e) for e in ENTRIES],
            "leaves": leaves,
            "nodes": [hx(x) for x in db.nodes],
            "mmr_size": mmr_size,
            "leaf_count": len(leaves),
            "accumulator": [hx(a) for a in acc],
            "commitment": hx(b"".join(acc)),
            "commitment_sha256": hashlib.sha256(b"".join(acc)).hexdigest(),
            "inclusion": inclusion,
            "consistency": consist,
        },
        "negatives": neg,
    }


def render(data: dict) -> bytes:
    return (json.dumps(data, indent=1, ensure_ascii=False) + "\n").encode("utf-8")


def main(argv: list[str]) -> int:
    check = "--check" in argv
    body = render(build())
    sums = f"{hashlib.sha256(body).hexdigest()}  vectors.json\n".encode()
    errs = []
    for path, want in {HERE / "vectors.json": body, HERE / "SHA256SUMS": sums}.items():
        if check:
            if not path.exists() or path.read_bytes() != want:
                errs.append(f"{path.relative_to(ROOT)}: differs from the generator's output")
        else:
            path.write_bytes(want)
    for e in errs:
        print(f"FAIL {e}", file=sys.stderr)
    if not errs:
        print("ok" if check else "wrote mmr-sha384-vectors/vectors.json, mmr-sha384-vectors/SHA256SUMS")
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
