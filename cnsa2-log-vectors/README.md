# CNSA 2.0 checkpoints over an MMR_SHA384 log, written by Go

An MMR_SHA384 log of 21 entries and the two ML-DSA-87 checkpoints (CLL -05,
CNSA 2.0 profile) the Go checkpoint runner cut over it: the first at 7 leaves
(MMR size 11), the second at 21 leaves (size 39) with the consistency proof from
the first. The log is built and persisted by `go/checkpoint` and the Go memory
store, so this is what the Go writer produces.

Python builds no MMR_SHA384 log and signs no ML-DSA checkpoint, so its existing
CNSA 2.0 verifier is the independent check:
`python/tests/checkpoint/test_cnsa2_go_log.py` re-verifies each statement
(signature, 48-byte `kid`, 48-byte commitments, consistency proof) with
`profile="cnsa2"`, rebuilds the tree from the entries with its own hashing, and
checks that the nodes are the Go nodes and the first 39 nodes of
`../mmr-sha384-vectors/`. The Rust crate checks them too
(`rust/checkpointed-local-log/tests/cnsa2_profile.rs`): it rebuilds the log
node for node and verifies both statements under the CNSA 2.0 profile only.
The statements are in the draft -05 claim form: each commitment is the peaks
concatenated, and the second carries the MMR profile `consistency-proof`, so
the Rust `wire02` verifier accepts them too.

| | |
|---|---|
| Entries | entry n is SHA-384(n as 8 bytes big-endian), n = 0..20: the entry digests of `../mmr-sha384-vectors/` |
| Key | ML-DSA-87 (COSE -50) from the 32-byte seed `0x07` repeated; `kid` is its SHA-384 COSE key thumbprint |
| Log | `cnsa2-sha384-log`, a log hash of `sha384` in the store |

## Files

```
vectors.json  the log, key and statements
SHA256SUMS    digest of vectors.json
```

`vectors.json` is written by `go/test/cnsa2vectors`. ML-DSA signatures are
hedged, so a rebuild signs again and its `cose_hex` differs; `-check` therefore
does not compare signature bytes. It verifies the committed statements with the
Go verifier and rebuilds the log, and fails if the key, entries, nodes, sizes or
commitments differ. From `go/`, with Go 1.27 or later:

```
go run ./test/cnsa2vectors          # write ../cnsa2-log-vectors/vectors.json
go run ./test/cnsa2vectors -check
```
