# SPDX-License-Identifier: Apache-2.0
"""Deterministic generator for the MMR profile -01 leaf-alignment vectors.

    python3 mmr-profile-01-vectors/generate.py            # rewrite vectors.json, SHA256SUMS, pinned copies
    python3 mmr-profile-01-vectors/generate.py --check    # exit 1 if any committed byte differs

Optional cross-checks against the primary sources (each takes a local copy):

    --check-posted draft-ietf-scitt-receipts-mmr-profile-01.txt
        the python blocks in mmr01_profile.py are byte-identical to the posted text's
    --check-wg known-answers.json
        (tools/known-answers.json of the working group repository at the -01 tag)
        the wg-mmr39 log's 39 node values equal the working group's mmr39 values
    --check-dfr merkle-vectors.json
        (conformance/merkle-vectors.json of data-fidelity-register/spec at v0.2.1)
        every dfr-* log uses that file's sorted leaves and records its RFC 6962 root

Every value comes from ``mmr01_profile`` (the -01 python blocks as posted).
No checkpointed-local-log implementation code is imported, so the four
implementations are checked against these vectors rather than producing them.
Standard library only.
"""
from __future__ import annotations

import hashlib
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(HERE))
import mmr01_profile as p  # noqa: E402

POSTED_TXT_SHA256 = "5d8e56915bc1598adae6104cda7346871afe1a0eea352e56275a37c3638f0116"
WG_REPO = "https://github.com/ietf-wg-scitt/draft-ietf-scitt-receipts-mmr-profile"
WG_TAG_COMMIT = "674e251f251bda638e807d44cb2f7dd81033c824"
DFR_REPO = "https://github.com/data-fidelity-register/spec"
DFR_TAG = "v0.2.1"
DFR_TAG_COMMIT = "5345122d5e2ba62d24e78e69e611569c48768ef1"
PINNED_COPIES = ("go/mmr/testdata/mmr01_vectors.json", "ts/test/testdata/mmr-profile-01-vectors.json")

# Appendix A of the posted -01, copied from the text. build() fails unless
# leaf_value reproduces each one.
APPENDIX_A = [
    ("", 0, "60221d6ea9c3744053e7d4d82925dfef8c95e2dc23b89a19000b83a020a34823"),
    ("", 7, "3c3d7e81366a85002245413041b304e7fa4e9f4b2b1909bed538b85484848293"),
    ("010102030405060708", 0, "a6e76b79ceb889049edbc78abd0b144c9b414759e7d36a6fca6bce9a0a6d7176"),
    ("010102030405060708", 7, "ce6e7a53b94b5a566fc8c006a352b8a3afa69b97d56fd25f4486bd99de18714b"),
]
APPENDIX_A_ENTRY = b"content-1"
APPENDIX_A_ENTRY_DIGEST = "1ef0ae7bbe4ce6c99ab744fe8c27582178d69c660538ef6a4b201cf5a944e17a"

# The five distinct seals of DFR v0.2.1 merkle-vectors.json (leaves_5,
# sorted ascending, as DFR commits them), and the RFC 6962 roots that file
# records. DFR's RFC 6962 leaf input is the UTF-8 hex string of the seal; the
# MMR entry below is the same bytes.
DFR_SEALS = [
    "80394ac42b30a4ed3bad2649c4744802d084f3156f93393bb3d32f42e8234700",
    "8b9da2ee5892fa15932b00bd06e05aa41b797d157471aeb83be14f48a6f08d6e",
    "8bc8c04caf29999a681b15683f4b8821b2d65cd32c104f605f9eb5aeec2c471b",
    "9b3ace7f6aed1e89e10b35e933fb5adb51ecde3f2f19965ece953d9bda19f5fc",
    "c84a0d9cd231a4937ee14d311d02f40b53d24bee1fd706e7735e2eecd64d0c81",
]
DFR_CASES = [
    # (DFR vector name, sorted leaves, RFC 6962 root DFR records)
    ("leaves_0", [], "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
    ("leaves_1", ["8bc8c04caf29999a681b15683f4b8821b2d65cd32c104f605f9eb5aeec2c471b"],
     "d03d7ad27b7535db4194fc709ea2254bead6d0ecc8f6b72869eda7ae7f33a6a1"),
    ("leaves_2", [DFR_SEALS[0], DFR_SEALS[2]],
     "14f81889e7730a490211ac29cb79c6bbc44cfe7c54e87d23f814a81bbbcddbcc"),
    ("leaves_3", [DFR_SEALS[0], DFR_SEALS[2], DFR_SEALS[3]],
     "bdbf9c3c947b024b47fb1034df61deae4a78f7dbbeb1de5ce457e0ecbb9fa2b0"),
    ("leaves_4", [DFR_SEALS[0], DFR_SEALS[1], DFR_SEALS[2], DFR_SEALS[3]],
     "29b7a200d385524129a1e61ff7da3b6769d24b5528c022c513c9ac02131067ae"),
    ("leaves_5", list(DFR_SEALS), "23fdf9ddbaf460d8f95c63d3638df8df99fa03fe1fcc98e33851622e6f350e21"),
    ("duplicate_seals", [DFR_SEALS[0], DFR_SEALS[2], DFR_SEALS[2]],
     "6b20a88f8302ed64c4d7bc2530dc4797f038c286420eed15e21834793892eeb4"),
]


def hx(b: bytes) -> str:
    return b.hex()


def sha256(b: bytes) -> bytes:
    return hashlib.sha256(b).digest()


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


# -- RFC 6962 Merkle Tree Hash, independent of DFR's code --------------------


def rfc6962_root(leaf_inputs: list[bytes]) -> bytes:
    def mth(d):
        if len(d) == 0:
            return sha256(b"")
        if len(d) == 1:
            return sha256(b"\x00" + d[0])
        k = 1
        while k * 2 < len(d):
            k *= 2
        return sha256(b"\x01" + mth(d[:k]) + mth(d[k:]))
    return mth(leaf_inputs)


# -- one log -----------------------------------------------------------------


class _DB:
    """The append/get store add_leaf_hash expects: append returns the new size."""

    def __init__(self):
        self.nodes: list[bytes] = []

    def append(self, v: bytes) -> int:
        self.nodes.append(v)
        return len(self.nodes)

    def get(self, i: int) -> bytes:
        return self.nodes[i]


def log_case(name, description, entries, entry_digests, ts_leaf_data):
    """Append every entry with add_leaf_hash and record what a verifier checks."""
    db = _DB()
    leaves = []
    sizes = []
    for k, (digest, ts) in enumerate(zip(entry_digests, ts_leaf_data)):
        i = len(db.nodes)  # the index the leaf will occupy (Section 9.1)
        f = p.leaf_value(i, ts, digest)
        size = p.add_leaf_hash(db, f)
        leaves.append({"leaf": k, "index": i, "ts_leaf_data": hx(ts), "entry_digest": hx(digest), "leaf_value": hx(f)})
        sizes.append(size)
    mmr_size = len(db.nodes)
    peak_ix = p.peaks(mmr_size - 1) if mmr_size else []
    accumulator = [db.get(i) for i in peak_ix]
    case = {
        "name": name,
        "description": description,
        "entries": entries,
        "leaves": leaves,
        "nodes": [hx(n) for n in db.nodes],
        "mmr_size": mmr_size,
        "leaf_count": len(leaves),
        "peaks": peak_ix,
        "accumulator": [hx(a) for a in accumulator],
        "commitment": hx(b"".join(accumulator)),
    }
    if len(accumulator) == 1:
        case["root"] = hx(accumulator[0])

    # Inclusion proofs at the final size, one per leaf (Section 5, 5.1, 6.2).
    inclusion = []
    for leaf in leaves:
        i = leaf["index"]
        path_ix = p.inclusion_proof_path(i, mmr_size - 1)
        path = [db.get(j) for j in path_ix]
        ts = bytes.fromhex(leaf["ts_leaf_data"])
        content = [i, path] + ([ts] if ts else [])  # MUST omit ts-leaf-data when empty
        peak = p.included_root(i, bytes.fromhex(leaf["leaf_value"]), path)
        assert peak in accumulator, (name, i)
        assert p.index_height(i) + len(path) <= 62  # Section 6.1 step 2
        inclusion.append({
            "index": i,
            "path_indices": path_ix,
            "inclusion_path": [hx(x) for x in path],
            "peak": hx(peak),
            "peak_index": peak_ix[accumulator.index(peak)],
            "inclusion_proof_content": hx(cbor(content)),
            "inclusion_proof": hx(cbor(cbor(content))),
        })
    case["inclusion"] = inclusion

    # Consistency proofs from every earlier non-empty size to the final size
    # (Section 7, 7.1, 8.1.1).
    consistency = []
    for size_from in sizes[:-1]:
        if size_from == mmr_size:
            continue
        acc_from = [db.get(i) for i in p.peaks(size_from - 1)]
        paths = [[db.get(j) for j in path] for path in p.consistency_proof_paths(size_from - 1, mmr_size - 1)]
        roots, nright = p.consistent_roots(size_from, mmr_size, acc_from, paths)
        right = accumulator[len(roots):]
        assert len(right) == nright and roots + right == accumulator, (name, size_from)
        content = [size_from, mmr_size, paths, right]
        consistency.append({
            "tree_size_1": size_from,
            "tree_size_2": mmr_size,
            "accumulator_1": [hx(a) for a in acc_from],
            "consistency_paths": [[hx(x) for x in path] for path in paths],
            "right_peaks": [hx(x) for x in right],
            "consistency_proof_content": hx(cbor(content)),
            "consistency_proof": hx(cbor(cbor(content))),
        })
    case["consistency"] = consistency
    return case


def build() -> dict:
    # Appendix A, reproduced from leaf_value alone.
    digest = sha256(APPENDIX_A_ENTRY)
    assert hx(digest) == APPENDIX_A_ENTRY_DIGEST
    appendix = []
    for ts_hex, i, want in APPENDIX_A:
        got = hx(p.leaf_value(i, bytes.fromhex(ts_hex), digest))
        if got != want:
            raise SystemExit(f"Appendix A mismatch at i={i} ts={ts_hex!r}: {got} != {want}")
        appendix.append({"entry": APPENDIX_A_ENTRY.decode(), "entry_digest": hx(digest), "index": i,
                         "ts_leaf_data": ts_hex, "ts_leaf_data_digest": hx(sha256(bytes.fromhex(ts_hex))),
                         "leaf_value": got})

    logs = []
    # The working group's known-answer tree: leaf n is
    # leaf_value(i, empty, SHA-256(n as 8-byte big-endian)).
    wg_digests = [sha256(n.to_bytes(8, "big")) for n in range(21)]
    logs.append(log_case(
        "wg-mmr39",
        "21 leaves, MMR(39). Entry n (n = 0..20) is n as 8-byte big-endian; entry-digest is SHA-256 of it; "
        "ts-leaf-data is empty. The node values equal tools/known-answers.json mmr39 of the working group "
        "repository at the -01 tag.",
        [n.to_bytes(8, "big").hex() for n in range(21)], wg_digests, [b""] * 21))

    # Appendix A's entry, five times: indices 0 and 7 are Appendix A's leaves.
    for ts_hex, label in (("", "empty"), ("010102030405060708", "010102030405060708")):
        ts = bytes.fromhex(ts_hex)
        logs.append(log_case(
            f"appendix-a-ts-{label}",
            f"Five leaves, each the entry \"content-1\", ts-leaf-data {label}. The leaves at indices 0 and 7 "
            "are the Appendix A values; the five leaf values all differ because each commits its position.",
            [hx(APPENDIX_A_ENTRY)] * 5, [digest] * 5, [ts] * 5))

    # DFR companions: the same leaf input bytes as DFR's RFC 6962 vectors.
    for dfr_name, seals, rfc6962 in DFR_CASES:
        entries = [s.encode("ascii") for s in seals]
        recomputed = hx(rfc6962_root(entries))
        if rfc6962 is not None and recomputed != rfc6962:
            raise SystemExit(f"RFC 6962 root mismatch for DFR {dfr_name}: {recomputed} != {rfc6962}")
        case = log_case(
            f"dfr-{dfr_name}",
            f"DFR v0.2.1 merkle-vectors.json \"{dfr_name}\": entry k is the UTF-8 hex string of the k-th sorted "
            "seal (DFR's RFC 6962 leaf input bytes); entry-digest is SHA-256 of it (Section 4.1, other "
            "applications); ts-leaf-data is empty.",
            [hx(e) for e in entries], [sha256(e) for e in entries], [b""] * len(entries))
        case["rfc6962_root"] = recomputed
        case["rfc6962_root_source"] = (f"{DFR_REPO} {DFR_TAG} conformance/merkle-vectors.json \"{dfr_name}\""
                                       if rfc6962 is not None else
                                       "computed here; DFR v0.2.1 records no root for this leaf set")
        logs.append(case)

    return {
        "description": "Known-answer vectors for leaf values, node values, accumulators, inclusion proofs and "
                       "consistency proofs under draft-ietf-scitt-receipts-mmr-profile-01, MMR_SHA256, "
                       "generated from the draft's python blocks as posted.",
        "profile": {
            "draft": "draft-ietf-scitt-receipts-mmr-profile-01",
            "posted": "2026-11-29",
            "url": "https://www.ietf.org/archive/id/draft-ietf-scitt-receipts-mmr-profile-01.txt",
            "txt_sha256": POSTED_TXT_SHA256,
            "wg_repository": WG_REPO,
            "wg_tag_commit": WG_TAG_COMMIT,
        },
        "vds": "MMR_SHA256",
        "conventions": {
            "leaf_value": "SHA-256(0x00 || pos || SHA-256(ts-leaf-data) || entry-digest), pos = index + 1 as "
                          "8 bytes big-endian (Section 4, 4.3)",
            "node_value": "SHA-256(pos || left || right) (Section 9.2, 9.2.1)",
            "index": "zero-based MMR node index; a leaf's index is the MMR size before it is appended (Section 9.1)",
            "accumulator": "peak node values, descending height (Section 7, 10.2); commitment is their "
                           "concatenation, the detached payload of a receipt of consistency and CLL's "
                           "commitment claim",
            "root": "present only when the accumulator has one peak, the single peak value",
            "inclusion_proof_content": "CBOR [index, inclusion-path, ? ts-leaf-data], ts-leaf-data omitted when "
                                       "empty (Section 5); inclusion_proof is the bstr .cbor wrapping a receipt "
                                       "carries",
            "consistency_proof_content": "CBOR [tree-size-1, tree-size-2, consistency-paths, right-peaks] "
                                         "(Section 7); consistency_proof is the bstr .cbor wrapping",
            "cbor": "deterministic encoding, RFC 8949 Section 4.2.1",
            "cll": "a CLL entry is the profile's entry-digest and CLL ts-leaf-data is empty, so a CLL whose "
                   "entries are the entry_digest values below builds exactly these logs",
        },
        "appendix_a": appendix,
        "logs": logs,
    }


# -- primary-source cross-checks ---------------------------------------------


def extract_posted_blocks(text: str) -> str:
    """The python blocks of the posted .txt, page furniture removed, indent stripped."""
    lines = [ln for ln in text.split("\n")
             if "\f" not in ln and not re.match(r"^(Bryce & Geater|Internet-Draft)\s", ln)]
    blocks, i = [], 0
    while i < len(lines):
        if not re.match(r"^     def \w+\(", lines[i]):
            i += 1
            continue
        start = i
        i += 1
        while i < len(lines) and not re.match(r"^ {0,4}\S", lines[i]):
            ln = lines[i]
            if ln.strip() and not ln.startswith("      ") and not re.match(r"^     (def |sizefrom)", ln):
                break
            i += 1
        block = [ln[5:] if ln.strip() else "" for ln in lines[start:i]]
        while block and not block[-1].strip():
            block.pop()
        blocks.append("\n".join(block))
    return "".join(b + "\n\n" for b in blocks)


def transcribed_blocks() -> str:
    src = (HERE / "mmr01_profile.py").read_text(encoding="utf-8")
    body = src.split("# --- begin transcribed blocks ---\n\n", 1)[1]
    return body.split("# --- end transcribed blocks ---", 1)[0]


def check_posted(path: str) -> list[str]:
    raw = Path(path).read_bytes()
    errs = []
    if hashlib.sha256(raw).hexdigest() != POSTED_TXT_SHA256:
        errs.append(f"{path}: not the posted -01 (SHA-256 {hashlib.sha256(raw).hexdigest()})")
    if extract_posted_blocks(raw.decode("utf-8")) != transcribed_blocks():
        errs.append("mmr01_profile.py: transcribed blocks differ from the posted text")
    return errs


def check_wg(path: str, data: dict) -> list[str]:
    wg = json.loads(Path(path).read_text(encoding="utf-8"))
    ours = next(c for c in data["logs"] if c["name"] == "wg-mmr39")
    errs = []
    if wg["mmr39"]["leaves"] != ours["leaf_count"]:
        errs.append("wg-mmr39: leaf count differs from the working group's mmr39")
    if wg["mmr39"]["nodes"] != ours["nodes"]:
        errs.append("wg-mmr39: node values differ from the working group's mmr39")
    # The working group also records inclusion of interior nodes and
    # consistency to smaller sizes; recompute each from our node values.
    nodes = [bytes.fromhex(n) for n in ours["nodes"]]
    for want in wg["inclusion"]:
        i, c = want["index"], want["size"] - 1
        path_ix = p.inclusion_proof_path(i, c)
        path = [nodes[j] for j in path_ix]
        got = (path_ix, [hx(x) for x in path], hx(nodes[i]), hx(p.included_root(i, nodes[i], path)))
        if got != (want["path_indices"], want["path"], want["node"], want["root"]):
            errs.append(f"wg-mmr39: inclusion of index {i} in MMR({c + 1}) differs from the working group's")
    for want in wg["consistency"]:
        s1, s2 = want["sizefrom"], want["sizeto"]
        acc1 = [hx(nodes[i]) for i in p.peaks(s1 - 1)] if s1 else []
        acc2 = [hx(nodes[i]) for i in p.peaks(s2 - 1)]
        paths = ([[hx(nodes[j]) for j in path] for path in p.consistency_proof_paths(s1 - 1, s2 - 1)]
                 if s1 else [])
        if (acc1, acc2, paths) != (want["accumulatorfrom"], want["accumulatorto"], want["proofs"]):
            errs.append(f"wg-mmr39: consistency from {s1} to {s2} differs from the working group's")
    return errs


def check_dfr(path: str, data: dict) -> list[str]:
    dfr = {v["name"]: v for v in json.loads(Path(path).read_text(encoding="utf-8"))["vectors"]}
    errs = []
    for name, seals, root in DFR_CASES:
        v = dfr.get(name)
        if v is None:
            errs.append(f"DFR {name}: not in {path}")
            continue
        if v.get("leaves_sorted") != seals:
            errs.append(f"DFR {name}: sorted leaves differ")
        if root is not None and v.get("root") != root:
            errs.append(f"DFR {name}: root differs")
    return errs


# -- write / check -----------------------------------------------------------


def render(data: dict) -> bytes:
    return (json.dumps(data, indent=1, ensure_ascii=False) + "\n").encode("utf-8")


def main(argv: list[str]) -> int:
    check = "--check" in argv
    data = build()
    errs: list[str] = []
    for flag, fn in (("--check-posted", lambda a: check_posted(a)),
                     ("--check-wg", lambda a: check_wg(a, data)),
                     ("--check-dfr", lambda a: check_dfr(a, data))):
        if flag in argv:
            errs += fn(argv[argv.index(flag) + 1])
    body = render(data)
    sums = f"{hashlib.sha256(body).hexdigest()}  vectors.json\n".encode()
    targets = {HERE / "vectors.json": body, HERE / "SHA256SUMS": sums}
    targets.update({ROOT / rel: body for rel in PINNED_COPIES})
    for path, want in targets.items():
        if check:
            if not path.exists() or path.read_bytes() != want:
                errs.append(f"{path.relative_to(ROOT)}: differs from the generator's output")
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(want)
    for e in errs:
        print(f"FAIL {e}", file=sys.stderr)
    if not errs:
        print("ok" if check else "wrote " + ", ".join(str(p.relative_to(ROOT)) for p in targets))
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
