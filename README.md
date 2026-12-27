<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/aac-mark-dark.svg">
    <img src="docs/assets/aac-mark.svg" alt="Agent Action Capsule mark" width="80">
  </picture>
  &nbsp;&nbsp;&nbsp;
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/aac-secretary-bird-dark.svg">
    <img src="docs/assets/aac-secretary-bird.svg" alt="secretary bird" title="secretary bird" width="88">
  </picture>
</p>

<h1 align="center">Checkpointed Local Log (CLL)</h1>

<p align="center">An append-only local log with signed checkpoints that anyone can check offline.</p>

<p align="center">
  <a href="https://pypi.org/project/checkpointed-local-log/"><img alt="PyPI checkpointed-local-log" src="https://img.shields.io/pypi/v/checkpointed-local-log?label=PyPI&color=0B8F6C"></a>
  <a href="#license"><img alt="License: Apache-2.0 code, BSD-3-Clause spec" src="https://img.shields.io/badge/license-Apache--2.0%20code%20%7C%20BSD--3--Clause%20spec-blue"></a>
  <a href="https://github.com/action-state-group/checkpointed-local-log/actions/workflows/python.yml"><img alt="Build" src="https://img.shields.io/github/actions/workflow/status/action-state-group/checkpointed-local-log/python.yml?branch=main&label=build"></a>
</p>

<p align="center">
  <a href="https://agentactioncapsule.org">agentactioncapsule.org</a> ·
  <a href="https://agentactioncapsule.org/docs/specifications.html">Read the drafts</a> ·
  <a href="https://agentactioncapsule.org/docs/verify-a-capsule.html">Verify a capsule</a>
</p>

<p align="center"><b>New here?</b> To record what your agent did, start with
<a href="https://github.com/action-state-group/capsule-evidence">capsule-evidence</a>.
To verify records, ask for records or implement the spec, start with
<a href="https://github.com/action-state-group/agent-action-capsule">agent-action-capsule</a>.</p>

**For AI agents:** [llms.txt](https://agentactioncapsule.org/llms.txt) indexes
the project's documentation as plain text.

## Part of Agent Action Capsule

Agent Action Capsule is [proposed to AAIF](https://github.com/aaif/project-proposals/issues/80)
as one project with four verbs: **RECORD** what an agent did, **ASK** another party for exactly
the records you need, **VERIFY** them offline without trusting the sender, and **SHOW** them to
a person. Six repositories carry it:

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/aac-six-repositories-dark.svg">
    <img src="docs/assets/aac-six-repositories.svg" width="440" alt="Four verbs, six repositories. RECORD seals what an agent did, through a hook in its harness: capsule-evidence. ASK asks the other party for exactly the records it needs: agent-action-capsule, capsule-evidence. VERIFY checks records offline, without trusting the sender: agent-action-capsule, checkpointed-local-log, scitt-cose, scitt-payload-binding, capsule-anchor. SHOW lets a person read the same records: the viewers in capsule-evidence and scitt-cose. Highlighted: checkpointed-local-log, this repository.">
  </picture>
</p>

| Repository | Use it when |
|---|---|
| [capsule-evidence](https://github.com/action-state-group/capsule-evidence) (start here to record) | **RECORD, ASK, SHOW.** You run an agent and want a capsule for each action it takes, sealed through a hook in its harness ([adapters for agent frameworks](https://github.com/action-state-group/capsule-evidence/tree/main/docs/adapters)), or you need to answer another party's request for records. |
| [agent-action-capsule](https://github.com/action-state-group/agent-action-capsule) (start here to verify, ask or implement) | **ASK, VERIFY.** You check capsules someone else made, ask another party for records, or implement the format yourself: verifiers in Python, TypeScript, Go and Rust, and the conformance vectors. |
| [checkpointed-local-log](https://github.com/action-state-group/checkpointed-local-log) (**this repository**) | **VERIFY.** Lower-level plumbing: use it directly only when you build your own log layer. An append-only log whose signed checkpoints witnesses check; capsule-evidence already uses it. |
| [scitt-cose](https://github.com/action-state-group/scitt-cose) | **VERIFY, SHOW.** Lower-level plumbing: use it directly only when you build your own receipt layer. A transparency log's receipt that a record is included in it: a COSE Receipt (RFC 9942), as used in SCITT (RFC 9943), and a viewer for the records. |
| [scitt-payload-binding](https://github.com/action-state-group/scitt-payload-binding) | **VERIFY.** Lower-level plumbing: use it directly only when you build your own canonicalization layer. A record declares which canonicalization produced its digest, so anyone holding the content can recompute it. |
| [capsule-anchor](https://github.com/action-state-group/capsule-anchor) | **VERIFY.** You want to run your own Transparency Service that witnesses checkpoints. Optional: anyone can run it, and using it is not required. |

Keep an append-only log on your own machine and publish only small signed
checkpoints. Anyone holding a checkpoint can check that a record you show them
is in the log, and that a later checkpoint extends an earlier one without
rewriting it. The records themselves never leave you.

> **Status.** CLL is an individual IETF Internet-Draft,
> [draft-mih-scitt-checkpointed-local-log](https://datatracker.ietf.org/doc/draft-mih-scitt-checkpointed-local-log/).
> It is not a Working Group document and not an RFC. This repository holds the
> draft source (`spec/`), implementations in Python, Rust, Go and TypeScript,
> and the conformance vectors they all pass.

## Who this is for

- **Producers** who need a record others can check later, without publishing
  the records: append each record's digest, checkpoint on a schedule, hand out
  proofs when asked.
- **Verifiers** handed a record, an inclusion proof and a checkpoint: check
  them offline, with no access to the producer's log.
- **Implementers** in another language: the conformance vectors below are the
  contract every implementation here passes.

## Install

```sh
# Python (import cll)
pip install checkpointed-local-log

# TypeScript
npm install @action-state-group/cll

# Go
G=github.com/action-state-group
go get \
  $G/checkpointed-local-log/go@latest

# Rust (library cll)
cargo add checkpointed-local-log
```

Run `go get` and `cargo add` inside the project that will use the library
(start one with `go mod init` or `cargo init` if you have none). `npm install`
builds no native code; a project that imports one of the stores (`/jsonl`,
`/sqlite`, `/mysql`, `/postgres`) also installs that store's driver
([ts/README.md](ts/README.md#install)).

## Quickstart (Python)

Append three records, sign a checkpoint, prove one record is in it, and verify
that proof as a stranger would. Python 3.9.2 or newer; the JSONL log uses POSIX
`flock`, so run it on Linux or macOS.

**1. Install**, in a new directory:

```sh
python3 -m venv .venv
. .venv/bin/activate
pip install checkpointed-local-log
```

The snippet checks `hasattr` so that it also runs on 0.18.0 and earlier; from 0.19.0 a proof is checked in the leaf format the log was written in. Always name that format: a Python call that names none is deprecated, and a later release requires the argument.

**2. Save this as `quickstart.py`**, then **3. run it:** `python quickstart.py` prints the block after the code.

```python
import hashlib
import os
import tempfile
from datetime import datetime, timezone

from cryptography.hazmat.primitives \
    .asymmetric.ed25519 import (
        Ed25519PrivateKey,
    )

from cll.checkpoint import core
from cll.checkpoint.cose_wire import (
    verify_checkpoint_cose_offline,
)
from cll.checkpoint.runner import (
    CheckpointRunner,
    Ed25519CheckpointSigner,
)
from cll.checkpoint.store import (
    MemoryNodeStore,
)
from cll.log import AppendInput, jsonl

# 1. Append. The log stores 32-byte
# digests; the records stay with you.
records = [
    b"order 1001 created",
    b"order 1001 paid",
    b"order 1001 shipped",
]
# a new log each run
path = os.path.join(
    tempfile.mkdtemp(), "demo.jsonl")
jsonl.init(path)
log = jsonl.open(path)
for record in records:
    log.append(AppendInput(
        hashlib.sha256(record).digest(),
        datetime.now(timezone.utc)))

# 2. Checkpoint: sign a COSE_Sign1
# commitment to the whole log so far.
signer = Ed25519CheckpointSigner(
    Ed25519PrivateKey.generate())
CheckpointRunner(
    log, signer, "demo-log",
    cadence_entries=len(records),
).run_once()
state = log.load_cll()
# the only thing you publish
checkpoint = state.checkpoint.bytes
log.close()

# 3. Prove one record: an inclusion
# proof for "order 1001 paid" (leaf 1).
nodes = MemoryNodeStore()
nodes.append_nodes(list(state.nodes))
proof = core.inclusion_proof(
    nodes, 1, state.checkpoint.size)

# 4. Verify, holding only the
# checkpoint, the proof and the record.
# Pin what you expect:
trusted_key, expected_log = signer.key_id, "demo-log"
verified = (
    verify_checkpoint_cose_offline(
        checkpoint))
if not verified.ok:
    raise SystemExit(
        f"checkpoint rejected: "
        f"{verified.errors}")
cp = verified.decoded
if (cp.key_id != trusted_key
        or cp.log_id != expected_log):
    raise SystemExit(
        "checkpoint is from another key"
        " or log")
root = bytes.fromhex(cp.root)
# Releases after 0.18.0 name the leaf
# format; verify in the one written.
new_leaf = (
    {"leaf_format":
         core.DEFAULT_LEAF_FORMAT}
    if hasattr(core,
               "DEFAULT_LEAF_FORMAT")
    else {})
paid = hashlib.sha256(
    records[1]).digest()
refunded = hashlib.sha256(
    b"order 1001 refunded").digest()
print("record included:",
      core.verify_inclusion(
          root, cp.mmr_size, 1,
          paid, proof,
          **new_leaf))
print("altered record included:",
      core.verify_inclusion(
          root, cp.mmr_size, 1,
          refunded, proof,
          **new_leaf))
```

```text
record included: True
altered record included: False
```

What this shows, and what it does not:

- The checkpoint signature proves that the holder of the key in its `kid`
  signed this commitment. It does not say whose key that is, so a verifier
  pins the key it expects (step 4).
- The inclusion proof proves that this record's digest is in the log the
  checkpoint commits to. The next checkpoint carries a consistency proof
  from the earlier size and root it names, so a chain of checkpoints can be
  checked step by step. Offline verification checks that proof against the
  size and root the new checkpoint itself names; a verifier holding the
  earlier checkpoint also checks that they match it.
- One producer could still sign two different histories. Registering each
  checkpoint with an independent witness (a SCITT Transparency Service,
  [RFC 9943](https://www.rfc-editor.org/rfc/rfc9943)) gives a third party's
  receipt for it. `CheckpointRunner(..., witness_ids=...)` queues each
  checkpoint for the witnesses you name, and
  `cll.checkpoint.witness.WitnessDeliveryRunner` delivers it. Nothing is sent
  unless you configure a witness.

For the other languages, see the [Go](go/README.md),
[TypeScript](ts/README.md) and
[Rust](rust/checkpointed-local-log/README.md) READMEs.

## What the Python package ships

- **Storage backends** (`cll.log`): the storage contract shared with Go and
  TypeScript and Rust, with memory, JSONL, SQLite, MySQL and PostgreSQL backends
  ([`docs/backend-contract.md`](docs/backend-contract.md)).
- **Merkle Mountain Range** (`cll.checkpoint.core`): position math,
  domain-separated hashing, and inclusion, consistency and range proofs.
- **Signed COSE checkpoints** (`cll.checkpoint.runner`, `.cose_wire`,
  `.witness`): signing on an entry-count or age cadence, offline
  verification, and witness delivery.
- **Disclosure bundles** (`cll.checkpoint.bundle`): one record with its
  inclusion proof, covering checkpoint, witness receipt and consistency
  proof, packaged to hand to someone else.
- **Ledger layer** (`cll.ledger`, `cll.revocation`): Python only, see below.

[`docs/module-map.md`](docs/module-map.md) maps each section of the draft to
the module that implements it.

The log is a Merkle Mountain Range whose COSE proof formats are specified in
`I-D.bryce-cose-receipts-mmr-profile`. The CLL draft specifies the log
discipline and the checkpoint structure on top of it; it defines no new proof
formats, no Transparency Service behavior and no payload semantics.

### The Rust crate

`rust/checkpointed-local-log/` (crates.io:
[`checkpointed-local-log`](https://crates.io/crates/checkpointed-local-log);
the name `cll` there belongs to an unrelated crate, but the library is
imported as `cll`) covers the same substrate as the Go and TypeScript
implementations: the MMR, the peak-list commitment, range-membership proofs,
signed COSE_Sign1 checkpoints, a `checkpoints.jsonl` reader and writer, and a
witness-registration client. Rust and Python regenerate and verify the same
pinned bytes in the vector sets below (roots, proofs, checkpoint digests and
Ed25519 signatures, which are deterministic per RFC 8032).

The witness-receipt boundary, a checkpoint digest round-tripping through
scitt-cose's COSE Receipt build and verify path, is checked in Python only:
`rust/checkpointed-local-log/tests/scitt_cose_receipt_interop.rs` (opt in
with `cargo test --features python-interop-tests`) runs the Python
`reference_verifier.py`, which builds and verifies a receipt for each vector,
and passes when that script does. It shells out because the Rust verifier,
[`scitt-cose-receipt`](https://crates.io/crates/scitt-cose-receipt), verifies
receipts but does not build them.

### Cross-language scope: the ledger layer is Python-only, by decision

The Go, TypeScript and Rust implementations are the **checkpoint, MMR and
storage substrate only**: the append-only log, the MMR with inclusion and
consistency proofs, signed COSE checkpoints, witness delivery, and the storage
backends. They do not interpret record bodies.

The **ledger layer**, `cll.ledger` (three-state admission control, segment
closing and manifests, the rebuildable lookup index, the append-only capsule
store) and `cll.revocation` (the key-validity timeline), is **not ported to
Go, TypeScript or Rust, and this is a decision rather than a gap.** It decides
who may write and how records are admitted, archived, queried and
key-checked. Cross-language byte parity is required for the substrate and is
not claimed for the ledger layer. Porting it is a separate decision, made
when a consumer in another language needs it.

## Conformance vectors

- `mmr-conformance-vectors/`: MMR roots and inclusion, consistency and range proofs, byte for byte (the Python package is the reference). Checked by `rust/checkpointed-local-log/tests/`, the Python tests.
- `checkpoint-conformance-vectors/`: `CheckpointRecord` signing bodies, digests and Ed25519 signatures, and COSE checkpoint vectors. Checked by `rust/checkpointed-local-log/tests/`, the Python tests.
- `commitment-conformance-vectors/`: The byte encoding of a checkpoint's MMR accumulator: a deterministic CBOR array of 32-byte peaks, tallest first. This is the -01 claims encoding, which the libraries read by name only and do not report verified; they write the -04 form, the same peaks concatenated, unless asked for -01 (Python `legacy=True`, Go `SignCheckpointLegacy`, Rust `checkpoint_to_cose_legacy`, TypeScript `legacy: true`). 7 positive and 5 must-fail cases, with a standalone `reference_verifier.py`. Checked by `rust/checkpointed-local-log/tests/mmr_conformance_vectors.rs`, `python/tests/checkpoint/test_commitment_object.py`, CI (`rust.yml`).
- `receipt-continuity-vectors/`: The Receipts a verifier relying on continuity counts, per draft -04. Checked by the Python, Go and TypeScript tests, `rust/checkpointed-local-log/tests/receipt_continuity.rs`.
- `mmr-sha384-vectors/`: MMR_SHA384 (SHA-384 node values), the log hash of the CNSA 2.0 profile in the working draft -05: a 21-leaf log, its payload-binding digest, proofs and negatives that mix in SHA-256 material. The Go and Rust libraries build such a log (see `cnsa2-log-vectors/`). Checked by `generate.py --check` (the reference verifier) and the Rust tests (`tests/mmr_sha384_vectors.rs`); `cll-03-signature-vectors/` signs checkpoints over it.
- `cnsa2-log-vectors/`: An MMR_SHA384 log and the ML-DSA-87 CNSA 2.0 checkpoints the Go runner wrote over it, the second with its consistency proof. Python builds no such log, so its CNSA 2.0 verifier is the independent check. Checked by the Python tests (`tests/checkpoint/test_cnsa2_go_log.py`), the Rust tests (`tests/cnsa2_profile.rs`), `go run ./test/cnsa2vectors -check`.
- `mmr-profile-vectors/`: 30 known-answer vectors for `draft-bryce-cose-receipts-mmr-profile-03`, derived from that draft's text alone. They are the draft's values, not this repository's: CLL uses a different leaf hash and proof format, so they do **not** test CLL; one test checks that CLL's node array equals the draft's tree when the leaf preimage is `0x00 || body_digest` (the `cll-02` leaf format). `STATUS-03.md` records which review findings -03 fixed. Checked by `python/tests/checkpoint/test_mmr_profile_vectors.py`, CI (`research-vectors.yml`).

To run them, clone the repository and, from its root:

```sh
python3 -m pip install \
  -e './python[dev]'
V=commitment-conformance-vectors
python3 $V/reference_verifier.py
M=mmr-profile-vectors
python3 $M/generate.py --check
cd python
python3 -m pytest tests/checkpoint
```

## Building the draft

The build toolchain is [`kramdown-rfc`](https://github.com/cabo/kramdown-rfc)
(Markdown → RFCXML v2) and [`xml2rfc`](https://pypi.org/project/xml2rfc/)
(v2 → v3 → text):

```sh
cd spec
D=draft-mih-scitt-checkpointed-local-log
make DRAFT=$D-04 \
     KDRFC=kramdown-rfc2629 \
     XML2RFC=xml2rfc \
     $D-04.xml $D-04.txt
```

`spec/` holds `-00` to `-04` as posted and `-05` as a working copy; set `DRAFT` to the one you want.
`spec/.refcache/` is committed so the build never depends on `bib.ietf.org`
being reachable. See comments in `spec/Makefile` for `rebuild` and
`refresh-refs` targets.

## Related

- [Agent Action Capsule](https://agentactioncapsule.org)
  ([action-state-group/agent-action-capsule](https://github.com/action-state-group/agent-action-capsule)):
  a SCITT profile for records of agent actions. Its Python producer,
  [capsule-evidence](https://github.com/action-state-group/capsule-evidence), keeps
  its log with this package. The substrate (`cll.log`, `cll.checkpoint` and
  the other languages) is content-agnostic: it stores fixed-width digests (32 bytes, or 48 for an MMR_SHA384 log in Go and Rust) of any
  record type. The Python ledger layer verifies Agent Action Capsules today.
- [scitt-cose](https://github.com/action-state-group/scitt-cose): the SCITT
  Signed Statement and COSE Receipt library the Python checkpoints are built
  and verified with.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for development setup, the DCO
sign-off, and what changes need review. How decisions are made is in
[GOVERNANCE.md](GOVERNANCE.md); report vulnerabilities as described in
[SECURITY.md](SECURITY.md). Participation is under the
[Code of Conduct](CODE_OF_CONDUCT.md). Releases follow
[RELEASING.md](RELEASING.md).

## License

- **Implementation code** in `python/`, `go/`, `ts/`, `rust/`, plus tests and tooling, is licensed under Apache-2.0
  unless a file-specific notice says otherwise: see [LICENSE-APACHE](LICENSE-APACHE)
  and the component license files. The Rust crate manifests declare `Apache-2.0`.
- **The specification text** under `spec/` is under the Revised BSD License:
  see [LICENSE](LICENSE). As an Internet-Draft it is also governed by
  [BCP 78](https://www.rfc-editor.org/info/bcp78) and the IETF Trust's Legal
  Provisions.

- **Extracted code, vectors and third-party material** retain their file-specific
  licenses and provenance notices. For example, `mmr-profile-vectors/draft03.py`
  declares BSD-3-Clause and carries IETF Trust attribution. A directory name
  does not determine a file's license, and the presence of BSD and Apache license
  files does not grant a choice of either license for every file.
