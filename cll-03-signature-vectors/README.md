# Checkpoint signature vectors for draft-mih-scitt-checkpointed-local-log-03

Known-answer vectors for the checkpoint signature profile of CLL -03
(section "Signature Algorithms and Key Identifiers"): which COSE algorithms a
verifier accepts, which key each needs, the `kid` each key has, and the
signature length each algorithm fixes. The two profiles are the default and
CNSA 2.0. Each profile also fixes the log's hash, and so the commitment
length of check 4 of "Checking a Checkpoint": MMR_SHA256 (32 bytes per peak)
by default, MMR_SHA384 (48) under CNSA 2.0. The vectors are generated with the Go standard library
(`crypto/mldsa`, `crypto/ed25519`) **without importing any of this
repository's packages**, so the implementations are checked against them
rather than producing them.

| | |
|---|---|
| CLL draft | `draft-mih-scitt-checkpointed-local-log-03` (`../spec/`), except that the CNSA 2.0 profile's log hash, MMR_SHA384, and so its 48-byte commitments and a separate log identity for the MMR_SHA384 chain, are from the working draft `-05` |
| ML-DSA in COSE | RFC 9964: `kty` AKP = 7, ML-DSA-65 = -49, ML-DSA-87 = -50, AKP thumbprints (Section 6), sizes (Table 1) |
| Ed25519 in COSE | RFC 9864: Ed25519 = -19; EdDSA = -8 (RFC 9053), which the IANA registry marks Deprecated |
| Key thumbprint | RFC 9679 |
| Payloads | the MMR_SHA256 `wg-mmr39` log of `../mmr-profile-01-vectors/` and the MMR_SHA384 `sha384-mmr39` log of `../mmr-sha384-vectors/`, so node values are -03 node values (-05 for the MMR_SHA384 log) |

## Files

```
generate.go   deterministic generator and reference verifier; -check verifies every committed byte
vectors.json  the vectors
SHA256SUMS    digest of vectors.json
```

`generate.go` also writes the pinned copy the Go test reads
(`go/checkpoint/testdata/cll03_signature_vectors.json`), and `-check` fails
if it differs from `vectors.json` by a byte. It needs Go 1.27 or later and
nothing outside the standard library. Run it from the repository root:

```
go run cll-03-signature-vectors/generate.go -check
```

Every run also reproduces the three COSE `kid` values of RFC 9964 Appendix
A.2 (the all-zero-seed ML-DSA-44, -65 and -87 keys), and re-evaluates every
case with the reference verifier. It fails if any conclusion differs from the
case's `expect`.

## Conventions

- Checkpoints are COSE_Sign1 (tag 18) with an empty unprotected header and
  empty external_aad. The protected header is
  `{1: alg, 4: kid, 15: {1: iss, 2: sub}}` (except in
  `fail-cwt-claims-missing`, which has no label 15), with the log identity of
  `../cll-02-vectors/` (the MMR_SHA384 chain uses the same `iss` and a separate
  `sub`, `https://producer.example/logs/1-sha384`). CBOR is deterministic (RFC 8949 Section 4.2.1).
- Every key comes from the 32-byte seed `0x07` repeated, as in
  `../cll-02-vectors/`: Ed25519 per RFC 8032, ML-DSA by FIPS 204 key
  generation from the seed.
- Signatures are deterministic. Ed25519 is deterministic by construction;
  ML-DSA uses rnd = 0 (`SignDeterministic`) and the empty context, as RFC
  9964 Section 5 requires. So `cose_hex` is a byte-exact pin.
- `kid` is the raw 32-byte public key for OKP. For AKP it is the COSE Key
  Thumbprint of `{1: 7, 3: alg, -1: pub}`: SHA-256 (32 bytes) under the
  `default` profile, SHA-384 (48 bytes) under `cnsa2`. `cose_key` is the
  thumbprint input.
- `key` is the verifier's trust input, the key it already trusts for the
  log identity. Its `pub` member (hex) is the public key: for OKP the value
  COSE calls `x` (-2), for AKP the COSE `pub` (-1). `expect` is `valid` or the code of the first rule broken, in
  the order of -03:

| code | rule |
|---|---|
| `alg-not-accepted` | `alg` is not in the profile's set: `default` -19, -8, -49, -50; `cnsa2` -50 |
| `alg-key-mismatch` | the key does not fit `alg`: OKP Ed25519 for -19 and -8; AKP with the same `alg` and a `pub` of that parameter set's length for -49 and -50 |
| `kid-mismatch` | `kid` is not the key's identifier under the profile |
| `signature-length` | the signature is not 64, 3309 or 4627 bytes as `alg` fixes |
| `signature-invalid` | the signature does not verify |
| `claims-missing` | the signature checks pass, but the protected header has no CWT_Claims with text `iss` and `sub` (check 1 of "Checking a Checkpoint") |
| `payload-not-deterministic` | the signature checks pass, but the payload is not deterministically encoded CBOR (RFC 8949 Section 4.2.1), so its claims cannot be read (check 2) |
| `commitment-length` | the signature checks pass, but `commitment` or `prev_commitment` is not the profile's node value size (32, or 48 under `cnsa2`) times the number of peaks of its size |

## Cases

`cp1` is a first checkpoint (size 11). `cp2` follows it at size 39 and
carries the 11 → 39 consistency proof. Both are over the MMR_SHA256 log.
`cp1-sha384` and `cp2-sha384` are the same chain over the MMR_SHA384 log, and
`cp2-mixed` is `cp2-sha384` with the MMR_SHA256 `prev_commitment` of `cp1`.
`cp2-not-deterministic` is `cp2` with `log_size` (39) written in a two-byte
head, `0x19 0x00 0x27`, where deterministic CBOR needs `0x18 0x27`; nothing
else changes.
Each valid case is signed over both checkpoints of its log.

| id | profile | alg | signature bytes | expect |
|---|---|---|---|---|
| `ml-dsa-65-cp1`, `-cp2` | default | -49 | 3309 | valid |
| `ml-dsa-87-cp1`, `-cp2` | default | -50 | 4627 | valid |
| `cnsa2-ml-dsa-87-cp1`, `-cp2` (over `cp1-sha384`, `cp2-sha384`) | cnsa2 | -50 | 4627 | valid |
| `ed25519-19-cp1`, `-cp2` | default | -19 | 64 | valid |
| `ed25519-8-cp1`, `-cp2` | default | -8 | 64 | valid |
| `fail-ml-dsa-65-with-okp-key` | default | -49 | 64 | alg-key-mismatch |
| `fail-ed25519-with-akp-key` | default | -19 | 3309 | alg-key-mismatch |
| `fail-ml-dsa-level-mismatch` | default | -49 | 4627 | alg-key-mismatch |
| `fail-akp-key-alg-label` | default | -49 | 3309 | alg-key-mismatch |
| `fail-ml-dsa-65-truncated-signature` | default | -49 | 3308 | signature-length |
| `fail-ml-dsa-87-truncated-signature` | default | -50 | 4626 | signature-length |
| `fail-ml-dsa-65-extended-signature` | default | -49 | 3310 | signature-length |
| `fail-ml-dsa-65-tampered-signature` | default | -49 | 3309 | signature-invalid |
| `fail-ed25519-tampered-signature` | default | -19 | 64 | signature-invalid |
| `fail-ml-dsa-65-nonempty-context` | default | -49 | 3309 | signature-invalid |
| `fail-ml-dsa-44-not-accepted` | default | -48 | 2420 | alg-not-accepted |
| `fail-akp-kid-raw-key` | default | -49 | 3309 | kid-mismatch |
| `fail-default-kid-sha384` | default | -50 | 4627 | kid-mismatch |
| `fail-cnsa2-kid-sha256` | cnsa2 | -50 | 4627 | kid-mismatch |
| `fail-cnsa2-ml-dsa-65` | cnsa2 | -49 | 3309 | alg-not-accepted |
| `fail-cnsa2-ed25519` | cnsa2 | -19 | 64 | alg-not-accepted |
| `fail-cnsa2-sha256-log` | cnsa2 | -50 | 4627 | commitment-length |
| `fail-default-sha384-log` | default | -50 | 4627 | commitment-length |
| `fail-cnsa2-mixed-hashes` | cnsa2 | -50 | 4627 | commitment-length |
| `fail-cwt-claims-missing` | default | -19 | 64 | claims-missing |
| `fail-payload-not-deterministic` (over `cp2-not-deterministic`) | default | -19 | 64 | payload-not-deterministic |

`fail-akp-key-alg-label` carries a valid ML-DSA-65 signature. Its trusted key
has the ML-DSA-65 `pub` but labels it `alg` -50, so only the label is wrong
(RFC 9964 Section 7.4). `fail-ml-dsa-level-mismatch` uses a real ML-DSA-87
key, which the `pub` length alone would also refuse. The other `cnsa2`
negatives are over `cp2-sha384`. The three `commitment-length` cases carry
valid signatures, so only the log hash is wrong.

`fail-cwt-claims-missing` and `fail-payload-not-deterministic` also carry
valid Ed25519 signatures over their own bytes, so a verifier that checks
only the signature accepts them; only checks 1 and 2 of "Checking a
Checkpoint" refuse them. Justin Dobson (sebbi.pro) suggested both in his
independent run of these vectors at
`78343b59fd4084b576006857b50679818531c0b5` (#272); they close the vector gap
of #304, item 1. He is a listed Contributor to
draft-mih-scitt-common-layer.

## Implementations

| implementation | verifier | test |
|---|---|---|
| Go | `checkpoint.VerifySignatureProfile`, `checkpoint.KeyID`, `checkpoint.CheckCommitmentLengths` | `go/checkpoint/sigprofile_vectors_test.go` |
| Python | `cll.checkpoint.sigprofile.verify_signature_profile`, `key_id` (both profiles: the checkpoint verifiers take `profile="cnsa2"`; the `commitment-length` cases are checked as valid signatures here, and check 4 with each profile's node value size is tested at the checkpoint level in `python/tests/checkpoint/test_cnsa2_profile.py`) | `python/tests/checkpoint/test_sigprofile.py` |
| Rust | `cll::wire02::verify_wire02_checkpoint` under each case's raw public key for the `default` cases, and `verify_wire02_checkpoint_with_profile` under the CNSA 2.0 profile for the `cnsa2` cases: `valid` cases verify, the others do not, and a valid `cnsa2` case is refused under the default profile. It does not check `fail-akp-key-alg-label`, because a raw key carries no AKP `alg` label. `MlDsaSigner::from_seed` (with `with_profile` for CNSA 2.0) reproduces the ML-DSA public keys and `kid`s. | `rust/checkpointed-local-log/tests/mldsa_signer.rs`, `rust/checkpointed-local-log/tests/cnsa2_profile.rs` |

Checks 1 and 2 are checkpoint checks, not signature rules: for
`claims-missing` and `payload-not-deterministic` each test above requires
the signature layer to pass and the -03 checkpoint verifier (Go
`checkpoint.VerifyWire02`, Python `cll.checkpoint.wire02.verify_wire02_checkpoint`,
Rust `cll::wire02::verify_wire02_checkpoint`) to refuse, for that reason.
TypeScript reads the Ed25519 `default` cases only, through
`verifyWire02Checkpoint` (`ts/test/cll03-checkpoint-refusals.test.ts`):
the valid ones verify and these two are refused.

TypeScript verifies ML-DSA checkpoints under trusted keys
(`ts/src/checkpoint-verify.ts`), but its tests do not read the ML-DSA cases. The Go
and Rust checkpoint writers can sign with ML-DSA (Go `MLDSASigner`, Rust
`MlDsaSigner`). The Python and TypeScript writers still sign with Ed25519
under -8.
