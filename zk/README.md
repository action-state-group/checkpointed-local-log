<!-- SPDX-License-Identifier: Apache-2.0 -->
# A zero-knowledge proof over a log interval

An experiment with a toy predicate, not for production use. It is not part of
the draft, and none of its crates is published.

Phase 2 of issue #271. A log owner proves, without revealing entries:

> Between checkpoint C1 and checkpoint C2 of log L, the log grew by
> appending, and every record added in that interval satisfies predicate P.

The proof is a RISC Zero zkVM receipt. A verifier holds L, C1, C2 and the
digest of P, and nothing else.

## What is proved

The statement is `Target` of [`../formal/CLL/Interval.lean`](../formal/CLL/Interval.lean),
the Lean model of Phase 1:

- the public inputs name the predicate and one log;
- appending the digests of some records to C1's peaks gives C2;
- `result` says whether every one of those records satisfies P.

The check is appending, not a consistency proof: the prover holds the
records added after C1, and C1's peaks are all that appending needs. By
`appends_unique` in the Lean model, C1 and C2 fix the entries between them,
so there is one answer.

As the Lean model says of `Target`, this does not show that a log stands
behind C1, and nothing in the proof ties C1 or C2 to L: the log identity is
copied to the journal, not checked. The verifier must take **both** C1 and
C2 from signed checkpoints whose `iss` and `sub` are L, each checked as the
draft's "Checking a Checkpoint" says, and with whatever Receipts it requires.
A proof over checkpoints the verifier did not get that way says nothing
about L.

## Public and private

| | |
|---|---|
| Public (the journal) | `(L, C1, C2, digest(P), result)`: the log identity (`iss`, `sub`); each checkpoint's `log_size` and the peaks of its `commitment`; the predicate's digest; the result |
| Private | the records, and so the entries (their digests) |
| What a verifier learns | the result; from the two sizes, how many entries were added; from a composite receipt, the number of segments of the execution, which grows with the total size of the records |

A composite receipt holds one proof for each segment, so its size shows
roughly how much the guest computed, and with the entry count known that
says something about how long the records are. A succinct receipt is one
proof of constant size and does not.

That the receipt reveals nothing else about the records is RISC Zero's claim,
not something this repository shows. RISC Zero states that it targets perfect
zero-knowledge but has not written a mathematical proof of it, and urges
those with critical privacy requirements to take caution; it also states that
receipts not passed through its recursion prover leak information about the
length of the execution
([security model](https://dev.risczero.com/api/security-model)).
For private records, make succinct receipts (`prove(..., true)`; the
`prove_interval` example makes a composite one unless it is given
`succinct`).

The verifier also checks the image ID: the receipt is a proof of this guest
program and no other. The ID is the constant `IMAGE_ID` in
`host/src/lib.rs`, the same for every verifier.

## Two ways to be refused

- **No proof exists** when the statement about the log is false: the records
  do not take C1 to C2, or C1 is no checkpoint (a size no MMR has, or the
  wrong number of peaks). The guest stops, and there is no receipt.
- **A proof exists with `result = false`** when the log did grow as claimed
  and some record does not satisfy P. A verifier accepts only
  `result = true`.

A verifier with other public inputs (another log identity, other
checkpoints, another predicate digest) refuses, because the journal does not
match what it holds.

## Layout

| Directory | What |
|---|---|
| `checker/` | The check, `no_std`, with no zkVM in it. `check` is the whole statement |
| `methods/` | Builds the guest (`methods/guest/`), which runs `check` and commits the journal |
| `host/` | `prove`, `verify` and `execute`; the examples and the zkVM tests |

`zk/` is its own Cargo workspace with its own lockfile, outside `rust/`,
which keeps the RISC Zero dependency tree out of `rust/Cargo.lock`. It does
not depend on the crate `checkpointed-local-log`: that crate cannot run in
the guest, and the tests build their logs with a small reference MMR of
their own (`checker/tests/common/`).

## Build and test

Rust, Docker, and the RISC Zero toolchain through `rzup`
(<https://dev.risczero.com/api/zkvm/install>), at the versions the lockfiles
hold:

```sh
rzup install rust 1.97.0
rzup install r0vm 3.2.0
rzup install cargo-risczero 3.2.0
```

The guest is built in RISC Zero's Docker image, so that it has the same
image ID wherever it is built; the first build pulls the image. A change to
the guest or the checker changes the ID: `cargo run --release --example
image_id` prints the value to put in `IMAGE_ID`, and `tests/verify.rs` fails
until it is there.

From `zk/`:

```sh
cargo test -p cll-interval-checker                         # no zkVM needed
cargo test --release -p cll-interval-proof --test verify   # the verifier's refusals, the image ID
cargo test --release -p cll-interval-proof --test guest    # the guest, in the executor
cargo test --release -p cll-interval-proof --test receipt -- --ignored   # real proofs, about a minute
cargo run --release --example cycles                       # guest cycles, no proving
cargo run --release --example prove_interval 1000          # prove, verify, report
cargo run --release --example prove_interval 1000 succinct # the same, one constant-size proof
```

CI (`.github/workflows/zk.yml`) runs the first three and the lints, from
the committed lockfiles. It proves nothing.

The host builds `risc0-zkvm` without its default features. `bonsai` is off:
with it, the prover sends the private records to a remote service whenever
`BONSAI_API_URL` and `BONSAI_API_KEY` are set. Dev mode is compiled out
(`disable-dev-mode`): with it, a verifier whose environment sets
`RISC0_DEV_MODE` accepts receipts that prove nothing.

## What the tests cover

- `checker/tests/vectors.rs`: every interval of the nine logs of
  [`../mmr-profile-01-vectors/`](../mmr-profile-01-vectors/) whose leaves have
  empty ts-leaf-data (340 intervals). Those vectors are made from the MMR
  profile's own python and none of this repository's code. The log with
  ts-leaf-data, a C2 of another log and a dropped entry are refused.
- `checker/tests/check.rs`: the checker against the tests' reference MMR,
  which keeps every node and shares no code with the checker, for every
  interval of up to 40 + 40 entries, a 1,000-entry interval, and the
  refusals. `vectors.rs` checks that the reference MMR builds the vectors'
  node values.
- `checker/tests/framing.rs`: the framing of the private records.
- `host/tests/verify.rs`: without proving, each comparison of the journal
  with the public inputs, `result = false`, and a fake receipt with the right
  image ID and journal, which is never accepted. Also that the build gives
  the committed image ID.
- `host/tests/guest.rs`: the guest in the zkVM executor commits the public
  inputs; a failing record gives `result = false`; a C2 that does not extend
  C1 and a withheld record stop the guest.
- `host/tests/receipt.rs`: real receipts. The verifier accepts the proof and
  refuses a wrong log identity, a wrong predicate digest, other checkpoints, a
  journal changed after proving, and `result = false`. A C2 that does not
  extend C1 has no proof.

These are the negative cases issue #271 lists: an entry that fails P, a C2
that does not extend C1, a wrong P digest, a wrong log identity.

## Cost

An interval of 1,000 entries, added to a log of 337, takes 3,407,475 zkVM
cycles: about 3,300 an entry over a fixed 103,000. For the benchmark's
short records (nine or ten bytes) each entry costs five SHA-256 blocks: one
for the record digest, and four that the log's structure fixes (the leaf,
and on average one node). A record of 56 bytes or more costs one more
block, and one more for each further 64 bytes.

Measured on one laptop, once each (`prove_interval 1000`): Intel Core
i7-13620H (16 threads), 24 GB of memory, NVIDIA GeForce RTX 5050 Laptop GPU
with 8 GB, RISC Zero 3.2.0.

| Prover | Receipt | Proving time | Proof size | Verify time |
|---|---|---|---|---|
| CPU | composite | 450.4 s | 1,115,280 bytes | 49.5 ms |
| CPU | succinct | 509.7 s | 226,170 bytes | 11.7 ms |
| GPU, `CLL_ZK_SEGMENT_PO2=19` | composite | 13.4 s | 2,124,072 bytes | 89.1 ms |
| GPU, `CLL_ZK_SEGMENT_PO2=19` | succinct | 18.3 s | 226,170 bytes | 9.9 ms |

The table was measured before the guest was built in Docker, on a build
that took one cycle fewer. The last row, measured again on the Docker build,
gave 18.9 s and the same size.

Proof size is the bincode encoding of the receipt, journal included. The CPU
prover's processes held about 9 GB at their peak.

- **Composite or succinct.** A composite receipt holds one proof for each
  segment of the execution, so it grows with the interval and with smaller
  segments. A succinct receipt is one proof of constant size, for more
  proving. For 8 entries a succinct receipt is 225,914 bytes.
- **GPU.** Build with `--features cuda`. With CUDA 13.5 the build of
  RISC Zero's Groth16 kernels stops on an `assert` in device code; it builds
  with `NVCC_APPEND_FLAGS=-DNDEBUG`. An 8 GB card runs out of memory at the
  default segment size of 2^20 cycles and proves at 2^19
  (`CLL_ZK_SEGMENT_PO2=19`).
- **The private input is bytes.** The guest reads the records as one framed
  byte string. Read as a decoded list they cost about 1,700 more cycles an
  entry (5,020,960 cycles for the same interval).

No second zkVM was measured.

## The example predicate and record

The issue leaves P as a parameter. The one here is a toy:

- a record is `len || kind || body`, `len` one byte;
- an entry is the SHA-256 digest of the record;
- `Predicate::KindIn(kinds)` holds when the record's kind is one of `kinds`;
- its digest is SHA-256 over a tag and the kinds in the order given, each
  with its length.

The predicate is data the guest interprets, so one guest program, and one
image ID, serves every `KindIn` predicate.

## Not done

- Any predicate or record format beyond the toy above.
- A path that checks a consistency proof from C1 to C2 in place of
  appending. Appending needs less and binds the same checkpoints.
- Checking the checkpoints' signatures or Receipts inside the proof: the
  verifier is assumed to hold C1 and C2 already.
- A Groth16 receipt for on-chain verification.
- Logs whose hash is not SHA-256 (the CNSA 2.0 profile's SHA-384 log).
- Hiding how many entries were added: the two sizes are public.
