<!-- SPDX-License-Identifier: Apache-2.0 -->
# Receipt continuity vectors

Known-answer vectors for two sections of the CLL draft,
`draft-mih-scitt-checkpointed-local-log-04` (`../spec/`): **Receipt
Requirements**, what a Transparency Service applying a Consistency
Registration Policy puts in a Receipt for a checkpoint, and **Counting
Receipts**, which Receipts a verifier relying on continuity counts.

The cases were written from an earlier text of those two sections, as the
draft's Implementation Status says. The posted -04 (15 December 2026) differs
from that text in two clarifications, and neither changes a case. A producer
that signs a checkpoint again after a registration whose response it did not
receive gets a Receipt that is not counted, or a refusal: `cp3-signed-again`
and `cp2-signed-again` pin both. The checkpoint digest is SHA-256 whatever the
checkpoint's signature profile: every case here is Ed25519 and hashes with
SHA-256, so none exercises the CNSA 2.0 profile.

They are generated **without importing any of this repository's
implementations**. The `counting` and `sets` cases are also run
by the Python, Go, TypeScript and Rust test suites against each library's
counting API. `generate.py` evaluates every case with its own
reference service and verifier on each run, against expectations written by
hand in the generator, and fails on a mismatch:

- a `counting` case must give the verdict its `pos-` or `neg-` id states,
  and a negative one the pinned `reason`;
- a `service` submission must give its pinned case and status, and the
  Receipt issued must carry the pinned registration time and assertion in
  its signed header; a registration adds exactly one entry and a refusal
  none;
- a `sets` case must count exactly its pinned services.

```
generate.py     deterministic generator; --check verifies every committed byte
vectors.json    the vectors
SHA256SUMS      digest of vectors.json
```

```
python3 receipt-continuity-vectors/generate.py --check
```

needs `cryptography` (for Ed25519) and `../cll-02-vectors/` (the checkpoints,
and `cll02.py` for deterministic CBOR and COSE_Sign1).

The reference verifier in `generate.py` tests the continuity conditions
only. It is not a general Receipt verifier: it ignores `crit`, tries only the
first inclusion proof, and reads a Receipt with the strict decoder of
`cll02.py`, which also refuses map keys that are merely out of order. The
general Receipt rules are pinned by `../checkpoint-conformance-vectors/`
(`receipt-vectors.json`).

## Conventions

- `cll-continuity` is `[status, checkpoint]`: `status` 0 (first checkpoint)
  or 1 (continuity checked), and `checkpoint` the SHA-256 of the
  checkpoint's Sig_structure (RFC 9052 Section 4.4, empty external_aad).
- **The label is a placeholder.** The draft requests a COSE header parameter
  label (TBD1). These vectors carry `cll-continuity` under the private-use
  label -65538 and must be regenerated when a label is assigned.
- A Receipt is a COSE_Sign1 with alg -8, vds 1 (RFC9162_SHA256), a detached
  payload, one inclusion proof `[tree_size, leaf_index, path]`, and
  `iat` in CWT_Claims (label 15, claim 6).
- The service's log entry for a checkpoint is the SHA-256 of its COSE_Sign1
  with tag 18 kept and the unprotected header replaced by an empty map, the
  protected header, payload and signature as received (CCF profile -07
  data-hash; MMR profile -01 section 4.1; checkpointed-local-log#348). That is a
  convention of these vectors; the draft leaves it to the service. A Receipt
  issued for a checkpoint with an empty header still counts after a header
  (label 99, 394 or 11) is added (`pos-header-added-*`), and is refused for
  the same checkpoint under another signature, payload or protected header
  (`neg-receipt-for-*`). A Receipt issued for a statement that already
  carried an unprotected header was bound to the hash of the whole statement
  and no longer counts.
- `cp1` to `cp4` are the chain of `../cll-02-vectors/`. The other
  checkpoints are those claims with one change, signed by the same producer
  key (seed `0x07` repeated). Service keys are fixed seeds, and Ed25519 is
  deterministic, so every Receipt is a byte-exact pin.
- The `-signed-again` checkpoints carry a second valid Ed25519 signature over
  the same bytes, made with a nonce other than the one RFC 8032 derives. They
  stand in for a randomized signature scheme and are as deterministic as the
  rest.
- Verifier policy: allowance 300 seconds, maximum cadence 86400, configured
  cadence 3600, services `ts-a` and `ts-b` configured. A case that carries a
  `policy` member is evaluated under that one instead (`other_policy`:
  allowance 60, maximum 7200, configured 1800), so that none of the three
  values can be hardcoded.

## Cases

`service` is a sequence of submissions to two services and the outcome of
each, covering the registration cases. A **resubmission** is a checkpoint
whose `protected`, `payload` and `signature` byte strings equal those of one
the service already registered; the same Sig_structure under a different
valid signature is not one.

| Submission | Outcome |
|---|---|
| `cp1` to a service with no state | first checkpoint, status 0 |
| `log2-cp1`: the first checkpoint of a second log (another `sub`), to a service that holds state for the first | first checkpoint, status 0: state is kept per log identity |
| `cp2`, `cp4`: `prev` equals the state | continuity checked, status 1 |
| `cp3`: the log did not grow | continuity checked, status 1 |
| `cp1`, `cp2` or `cp3` again, same bytes | resubmission: the original registration time and status, nothing added |
| `cp4-other-unprotected`: `cp4` with a different unprotected header | resubmission: the unprotected header is not part of the comparison |
| `cp3-signed-again` while it still equals the state | signed again: registered with a new registration time and no assertion; the original Receipt is unchanged |
| `cp2-signed-again` after the state advanced | not continuous: refused, no Receipt |
| `cp1` signed again after the state advanced | not continuous: refused, no Receipt |
| `cp4-fork`: `cp4`'s sizes over a different history: the expected `prev_size`, a different `prev_commitment` | not continuous: refused; `cp4` is then registered |
| `cp3-again`: a different idle checkpoint | continuity checked, a new registration |
| `cp2` to a service that has not seen this log before | start of history: registered, no assertion; the same on resubmission |

`unprotected_header` is cp2 with its unprotected header replaced by raw CBOR
(`header_hex`), as a whole statement (`statement_hex`), and whether each
library's -04 checkpoint verifier accepts it (`accepted`). The signature does
not cover that header, so every statement verifies alike. The -04 form judges
the header as the -01 form does (checkpointed-local-log#346, the ruling
recorded on the issue): as sent, in any key order, as an unknown claim's value is read. A tag,
a simple value, an integer of any size and a `crit` it holds are accepted and
ignored; a non-map, a bad or repeated key at any depth, a non-shortest integer
or float, a NaN with a payload, an indefinite length, bad UTF-8 and nesting
past 16 arrays, maps and tags, the header map counted, are refused (an empty
array or map as a 17th level is accepted, which -06 allows). All four suites run every case.

`counting` gives one Receipt, the checkpoint it is presented for, the time
of evaluation and the verdict. Positive cases: status 1 on a later
checkpoint, status 0 and status 1 on a first checkpoint, an idle checkpoint,
a registration time exactly at each limit (cadence plus allowance old, and
the allowance in the future), a checkpoint with no `cadence` claim, a
declared cadence of 7200 (neither the configured value nor the maximum), and
a declared cadence above the maximum that is still fresh by the maximum. Negative cases, each changing one thing:

| id | not counted because |
|---|---|
| `neg-no-assertion` | no `cll-continuity` |
| `neg-first-status-on-later-checkpoint` | status 0 with `prev_size` greater than 0 |
| `neg-status-unknown`, `neg-status-true`, `neg-status-float` | status 2, `true`, or the float 1.0 |
| `neg-assertion-only-unprotected`, `neg-iat-only-unprotected` | the value is in the unprotected header, which the signature does not cover |
| `neg-assertion-bare-integer` | the value is an integer, not the array |
| `neg-assertion-short-digest` | the value is the array, with a 31-byte digest |
| `neg-digest-of-another-checkpoint` | the assertion names another checkpoint |
| `neg-header-moved-to-an-earlier-checkpoint` | the header and signature of the Receipt for `cp4`, with an inclusion proof for `cp1` under the same root. The Receipt verifies as proof of inclusion of `cp1`; only the digest tells the two apart |
| `neg-proof-for-another-entry` | the assertion is correct and fresh for `cp2`, but the Receipt proves inclusion of `cp1`: the inclusion condition alone (condition 1 of Counting Receipts) |
| `neg-proof-negative-index`, `neg-proof-path-not-an-array` | the inclusion proof is malformed |
| `neg-checkpoint-fails-its-checks` | the checkpoint itself fails the checkpoint checks |
| `neg-iat-missing`, `neg-iat-stale`, `neg-iat-future` | the registration time |
| `neg-iat-float`, `neg-iat-integral-float`, `neg-iat-tagged` | `iat` is not an untagged integer, including a float with no fraction |
| `neg-cadence-above-maximum` | stale by the verifier's maximum cadence, fresh by the declared one |
| `neg-declared-cadence-stale` | one second past a declared cadence of 7200 plus the allowance |
| `neg-cadence-absent-stale` | no `cadence` claim: stale by the configured cadence, fresh by the maximum |
| `neg-other-policy-configured-cadence`, `neg-other-policy-maximum`, `neg-other-policy-future` | one second past each limit of the second policy; the matching `pos-other-policy-*` cases sit exactly on the limits |
| `neg-cadence-not-uint`, `neg-cadence-negative` | the `cadence` claim is a text string, or -1 |
| `neg-service-not-configured`, `neg-signed-by-another-service` | the service or its key |

`sets` gives several Receipts for one checkpoint and the services counted:
two services, one service twice (counts once), and one fresh with one stale.

`reason`, on `counting` cases only, is this generator's name for the first
condition that fails. It is informative; `counted` is the verdict.

For a resubmission the `service` cases give the Receipt of the original
registration. A service may instead refuse a resubmission as a duplicate;
`receipt_hex` is therefore not the only conforming answer. What is fixed is
that nothing is registered and no new registration time or assertion is
issued.

For `cp4-other-unprotected` that Receipt is for the entry registered
originally. Under the entry convention above (the hash of the statement with its
unprotected header emptied) the resubmitted envelope has the same entry, so
the Receipt proves inclusion of that entry whichever unprotected header it
carries.

## `cnsa2_counting`

Counting under the CNSA 2.0 profile: an ML-DSA-87 checkpoint over an MMR_SHA384
log, taken from `../cll-03-signature-vectors`, with Receipts from the same
services. Each case gives the `profile` the verifier applies, the services it
counts and, for each Receipt it does not count, the start of the reason. Only the
checkpoint follows the profile: the entry a Receipt proves and the digest it
names are SHA-256.
