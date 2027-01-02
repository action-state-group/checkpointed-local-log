---
title: "The Checkpointed Local Log (CLL)"
abbrev: "CLL"
docname: draft-mih-scitt-checkpointed-local-log-07
date: 2027-01-01
category: std
ipr: trust200902
area: Security
workgroup: SCITT
keyword:
  - transparency
  - merkle mountain range
  - receipts
  - audit log
stand_alone: yes
pi: [toc, sortrefs, symrefs]

author:
 - ins: S. Mih
   name: Steven Mih
   organization: Action State Group
   email: steven@actionstate.ai

normative:
  RFC2119:
  RFC3339:
  RFC4648:
  RFC5234:
  RFC8032:
  RFC8174:
  RFC8392:
  RFC8949:
  RFC9052:
  RFC9110:
  RFC9053:
  RFC9597:
  RFC9942:
  I-D.ietf-scitt-receipts-mmr-profile:
  RFC9943:
  RFC9679:
  RFC9864:
  RFC9964:
  RFC10103:

informative:
  RFC9162:
  I-D.mih-sokolov-scitt-payload-binding:
  I-D.mih-scitt-agent-action-capsule:
  CNSA2:
    title: "The Commercial National Security Algorithm Suite 2.0 and Quantum Computing FAQ"
    author:
      org: National Security Agency
    target: https://media.defense.gov/2022/Sep/07/2003071836/-1/-1/0/CSI_CNSA_2.0_FAQ_.PDF
    date: 2024-12
  CLL-VECTORS:
    title: "draft-mih-scitt-checkpointed-local-log-02 test vectors"
    target: https://github.com/action-state-group/checkpointed-local-log/tree/main/cll-02-vectors
    date: 2026-10
  MMR01-VECTORS:
    title: "draft-ietf-scitt-receipts-mmr-profile-01 leaf and root vectors"
    target: https://github.com/action-state-group/checkpointed-local-log/tree/main/mmr-profile-01-vectors
    date: 2026-12
  CLL03-SIG-VECTORS:
    title: "draft-mih-scitt-checkpointed-local-log-03 checkpoint signature vectors"
    target: https://github.com/action-state-group/checkpointed-local-log/tree/main/cll-03-signature-vectors
    date: 2026-12
  CLL-CONTINUITY-VECTORS:
    title: "Receipt continuity vectors for the checkpointed local log"
    target: https://github.com/action-state-group/checkpointed-local-log/tree/2c31c51236a82d0d254a075e2dd9cc22fc747f57/receipt-continuity-vectors
    date: 2026-12
  MMR-SHA384-VECTORS:
    title: "MMR_SHA384 log and proof vectors"
    target: https://github.com/action-state-group/checkpointed-local-log/tree/main/mmr-sha384-vectors
    date: 2026-12

--- abstract

Many systems emit individually signed records — receipts, attestations,
statements — and store them locally. Each record verifies on its own, but the
collection proves nothing: records can be deleted, reordered, or created after
the fact without detection. This document specifies the Checkpointed Local Log
(CLL): a producer-operated append-only log that is a Merkle Mountain Range as
defined by the COSE Receipts profile for Merkle Mountain Ranges, together with
a small signed checkpoint that commits to the log's entire history. A
checkpoint carries the content of that profile's Receipt of consistency — the
accumulator and the consistency proof — inside a SCITT Signed Statement, so it
can be registered with one or more independent Transparency Services without
any change to them. A CLL upgrades a set of point receipts into a stream with
provable order, contemporaneity, and completeness, and states precisely what
it does not establish. It defines no new proof format and no payload
semantics. A Transparency Service that checks the continuity of checkpoints
adds a registration time and a continuity assertion to the Receipts it
issues for them.

--- middle

# Introduction

A signed record proves that its issuer produced those bytes. It does not prove
when the record was produced relative to its neighbors, that no record between
two others was deleted, or that the set presented to a verifier is the set
that existed. In current practice, producers of agent receipts, decision
records, build attestations, SBOM and other supply-chain artifact revisions,
and similar records sign each record and store the results in ordinary
storage — a "log" whose integrity rests entirely on the operator's word. A
relying party examining such a collection cannot distinguish an honest
archive from a curated one. The problem is payload-neutral: a stream of SBOM
revisions and a stream of agent action receipts fail in exactly the same way,
and this document treats them identically.

Transparency logs in the style of {{RFC9162}} address this by publishing
entries to a small number of large, centrally operated logs, where anyone can
audit the whole. That model asks two things the local case cannot give: that
the entries themselves be published to a log the producer does not control,
which is unacceptable when the content is private; and that each record be
registered with a central service as it is produced, which a producer emitting
thousands of records a day will not sustain in cost or latency. The need is a
construction that keeps entries local and private and still lets a relying
party check order and completeness.

The Checkpointed Local Log occupies the middle position: the log is local and
private; only a small **checkpoint** — a signed commitment to the log's entire
history — ever leaves the producer. The local log makes the record set
tamper-evident to anyone who trusts the producer; the checkpoint collapses
that history, however many entries, into one commitment cheap enough to
publish on every emission; and a Transparency Service whose published
Registration Policy admits a checkpoint only when it is consistent with the
one before is what removes "trust the producer" from existence and ordering
claims.

{{I-D.ietf-scitt-receipts-mmr-profile}} (the "MMR profile") defines the
Merkle Mountain Range (MMR) structure, its accumulator, and the COSE Receipts
{{RFC9942}} that prove inclusion and consistency over it. An MMR suits a local
log: appends are streaming and never restructure earlier entries, and proofs
are logarithmic. This document is a companion to the MMR profile. It takes the
structure, the accumulator encoding, and the consistency proof unchanged, and
adds what a producer-operated log needs on top: how entries become leaves, a
checkpoint that carries the profile's accumulator and consistency proof as a
SCITT Signed Statement {{RFC9943}}, the discipline that makes a sequence of
checkpoints meaningful, and the claims a relying party can and cannot draw
from them. {{relationship}} states the relationship in full, including the
path from a checkpointed local log to full Registration at a Transparency
Service.

## Conventions and Definitions

{::boilerplate bcp14-tagged}

The terms tree size, accumulator, node value, index, ts-leaf-data,
entry-digest, inclusion proof, consistency proof, Receipt of consistency,
`leaf_value`, `add_leaf_hash`, `included_root`, `leaf_count`, `peaks` and
`consistent_roots` are used as defined in
{{I-D.ietf-scitt-receipts-mmr-profile}}.

**Entry:** a digest appended to the log: 32 bytes, typically the SHA-256
digest of a signed record produced by the operator or received from another
party, or 48 bytes, a SHA-384 digest, in an MMR_SHA384 log
({{log-structure}}).
Entries are otherwise opaque to this specification. The binding between an
entry and the record it commits to MAY be expressed using a declared digest
context (e.g., {{I-D.mih-sokolov-scitt-payload-binding}}), including contexts
that commit to already-signed bytes exactly as transmitted.

**Log:** an append-only sequence of entries held as an MMR per
{{log-structure}}.

**Log size:** the tree size of the log's MMR: its number of nodes, not its
number of entries. A log of 21 entries has log size 39.

**Checkpoint:** a Signed Statement committing to the log's state at a given
log size, structured per {{checkpoint}}.

**Consistency Registration Policy:** a Registration Policy
({{Section 5.1.1 of RFC9943}}), published by a Transparency Service operated
by a party other than the log operator, that admits a checkpoint only if it is
consistent ({{registration}}) with the last checkpoint that service registered
for the same log identity.

**Producer / operator:** the party that appends entries and signs checkpoints.
This specification assumes they are the same party ({{claims}}).

**Log identity:** the pair (`iss`, `sub`) carried in the checkpoint's
CWT_Claims ({{registration}}). All continuity requirements in this document
are per log identity.

## Relation to SCITT Terms {#scitt-terms}

This document uses the terms of {{RFC9943}}. The party that signs a record is
an Issuer, and a signed record is a Signed Statement (COSE_Sign1). A
checkpoint is a Signed Statement whose Issuer is the producer and whose
Artifact is the log. A service that registers Signed Statements and returns
Receipts {{RFC9942}} is a Transparency Service; a Receipt proves inclusion in
that service's log, not agreement with the statement. The check a
Transparency Service makes before registering is its published Registration
Policy. Independence comes from registering the same Signed Statement with
more than one Transparency Service. A party that independently recomputes
checks over records it is given works in the manner of an Auditor. SCITT
defines no "witness" role and this document defines none; earlier revisions
of this document used that word for what is now a Transparency Service
applying a Consistency Registration Policy. One party signing another
operator's log head is a separate layer outside SCITT and outside this
document.

# The Log Discipline {#discipline}

1. **Append at production time.** An entry SHOULD be appended when the record
   it commits to is produced or received, not batched for later assembly. The
   evidentiary difference is the point of this document: an entry appended at
   time t is committed by every subsequent checkpoint, so contemporaneity
   becomes checkable; end-of-period assembly permits curation that no later
   verification can detect.
2. **Append-only.** Entries MUST NOT be modified or removed. Erasure of the
   *content* an entry commits to is a separate act on separate storage and
   does not touch the log; the entry (a digest) remains.
3. **One log, one signing identity.** A log's checkpoints are signed under one
   key at a time. Key rotation is announced by an entry declaring the
   rotation — produced under the outgoing key and naming the incoming key
   identifier — appended before the first checkpoint signed under the new
   key. The log identity ({{registration}}) is unchanged by rotation.

**Segmentation and archival (non-normative).** A conforming implementation MAY
store the log as a sequence of segments rather than one unbounded file. This
specification imposes no segment format; the only checkpoint-relevant
discipline is that any segment boundary a producer defines SHOULD coincide
with a checkpoint boundary, never a calendar boundary: closing a segment at
the log's state at a checkpoint's declared size means the segment plus that
checkpoint is independently verifiable without the rest of the log, using
inclusion proofs against the checkpoint's accumulator. A store's own manifest
of which segments exist, and whether each is presently retrievable
("mounted") or has been archived elsewhere, is local bookkeeping, not itself
evidence a verifier trusts — only a checkpoint (and what it commits to)
carries that property. A verifier presented with a reference to an entry
whose segment is not presently retrievable receives a distinct, honest
refusal (e.g., "retention expired") rather than being told the entry never
existed, since the checkpoint chain already proves it did.

# The Log Structure {#log-structure}

A CLL is an MMR as specified by {{I-D.ietf-scitt-receipts-mmr-profile}}, with
verifiable data structure algorithm MMR_SHA256 (SHA-256 node values) by
default, or MMR_SHA384 (below) under the CNSA 2.0 profile ({{signature}}):
interior nodes formed by `hash_pospair64`, leaf values formed by
`leaf_value`, and nodes added by `add_leaf_hash`, each with the log's hash H.
This document changes none of that. It fixes only the two inputs of
`leaf_value` that the profile leaves
to the application ({{Section 4 of I-D.ietf-scitt-receipts-mmr-profile}}):

* **entry-digest** is the entry. An entry is already a digest under the
  log's hash H (32 bytes for MMR_SHA256, 48 for MMR_SHA384), so it is used
  as the profile's entry-digest unchanged. When the entry is the H digest of
  a record, as it typically is, the record is the
  profile's entry ({{Section 4.1 of I-D.ietf-scitt-receipts-mmr-profile}},
  other applications), and the leaf is the one the profile computes for that
  record at the same index with empty ts-leaf-data.
* **ts-leaf-data** is the empty byte string. A producer commits nothing
  beyond the entry in a leaf; the time a CLL claims for an entry comes from
  registration of a checkpoint ({{claims}}), not from the leaf.

The leaf at index `i` is therefore

    leaf value = H(0x00 || pos || H("") || entry)

where H is SHA-256 for MMR_SHA256 and SHA-384 for MMR_SHA384, and `pos` is
`i + 1` as 8 bytes big-endian. The leaf value is the input `f`
to `add_leaf_hash`, and `i` is the log size before the append. Because the
leaf commits its position, the same entry appended twice gives two different
leaf values. Inclusion proofs for CLL leaves never carry ts-leaf-data, because
the profile omits it when empty
({{Section 5 of I-D.ietf-scitt-receipts-mmr-profile}}).

The log size is always a complete MMR size: `add_leaf_hash` returns one after
every append, and a checkpoint is only ever taken between appends. The
number of entries at log size `s` is `leaf_count(s - 1)` (0 when `s` is 0).

**MMR_SHA384.** MMR_SHA384 is the same MMR with H = SHA-384 and a node value
size of 48 bytes. The posted -01 of
{{I-D.ietf-scitt-receipts-mmr-profile}} registers only MMR_SHA256; the working
group's editors' copy adds MMR_SHA384, and no posted version carries it yet.
This document makes no registration for it. A checkpoint carries no identifier
of the hash, so this document needs no number for it.

**One hash per log.** A log uses one hash for its lifetime
({{Section 12.4 of I-D.ietf-scitt-receipts-mmr-profile}}). Its entries, node
values, commitments and proofs are all values of that hash. A checkpoint
carries no identifier of the hash. The verifier holds it with the key it
trusts for the log identity: MMR_SHA256, or MMR_SHA384 when it applies the
CNSA 2.0 profile to the log ({{signature}}). A producer that moves to the
profile starts a new log, with a new log identity ({{registration}}) and a
first checkpoint whose `prev_size` is 0. Checkpoints the old log signed under
the default rules still verify under MMR_SHA256.

# The Checkpoint {#checkpoint}

A checkpoint is a COSE_Sign1 {{RFC9052}} with an attached payload. The
payload is a CBOR map {{RFC8949}} whose keys are text strings, encoded
deterministically ({{Section 4.2.1 of RFC8949}}), with the following claims:

| Claim | Type | Description |
|---|---|---|
| `kind` | tstr | MUST be `"cll-checkpoint"` |
| `log_size` | uint | the log size: the MMR tree size (node count) the checkpoint commits to |
| `leaf_count` | uint | OPTIONAL: the number of entries, `leaf_count(log_size - 1)` |
| `commitment` | bstr | the accumulator at `log_size`, encoded per {{commitment}} |
| `prev_size` | uint | `log_size` of this log's previous checkpoint; 0 for the first |
| `prev_commitment` | bstr | the previous checkpoint's `commitment`; zero-length for the first |
| `consistency_proof` | bstr | the MMR profile consistency proof from `prev_size` to `log_size` ({{consistency}}); present if and only if 0 < `prev_size` < `log_size` |
| `issued_at` | tstr | issuance time per {{RFC3339}}, restricted as below |
| `cadence` | uint | OPTIONAL: declared maximum seconds between checkpoints ({{constraints}}) |
{: #claims-table title="Checkpoint claims"}

The protected header carries the signature algorithm and the key identifier
of the log's signing identity ({{signature}}), and the CWT_Claims of
{{registration}}.
Additional claims MAY be present; verifiers MUST ignore claims they do not
understand.

A checkpoint in the form this document defines that states a content
type (COSE header parameter 3) states `application/cll-checkpoint+cbor`
in the protected header. A later form that the checks of "Checking a
Checkpoint" cannot read MUST state, in the protected header, a content
type of its own: `application/cll-checkpoint-v` followed by a decimal
integer of 2 or more, without leading zeros and with nothing after it. A
verifier that does not know the form MUST NOT accept the checkpoint. It
reports the form as unknown to it, and not the checkpoint as altered,
only when the checkpoint is a COSE_Sign1 with an attached payload,
carries the `alg`, `kid` and CWT_Claims this document requires, has its
outer tag, COSE_Sign1 array and header maps encoded as this section
requires, and its signature verifies under the key the verifier trusts
for the log identity, not merely under a key the checkpoint names. A
later form SHOULD meet these conditions. A verifier MUST reject a
checkpoint that states any other content type.

`issued_at` MUST be a `date-time` of {{Section 5.6 of RFC3339}} with an
upper-case `T` and, where it is used, an upper-case `Z`, a `time-second` of
00 to 59 (no leap second), and a year from 0000 to 9999 once converted to UTC.
A verifier MUST reject a checkpoint with any other value as malformed.

A producer, and anyone who adds to the unprotected header, MUST encode the
outer tag, the COSE_Sign1 array, the lengths of its byte strings, both header
maps, the payload and the CBOR that `consistency_proof` carries, each with
everything nested in it, with definite lengths and in preferred serialization
({{Section 4.1 of RFC8949}}): every integer, tag number, length and
floating-point value in its shortest form. An integer that major type 0 or 1
can carry is not written as a bignum, and a bignum has no leading zero byte
({{Section 3.4.3 of RFC8949}}). The rule does not reach inside any other byte
string, such as a Receipt carried in the unprotected header, whose contents
follow their own specification. A verifier MUST reject a checkpoint that is not
so encoded as malformed, even when its signature holds. The order of the keys
in a header map is not restricted.

Every CBOR map in a checkpoint MUST have only integer or text-string keys,
and MUST NOT repeat a key. This applies to the protected and unprotected
header maps, the CWT_Claims map, the payload, and any map nested at any depth
within them, including in a claim the verifier does not understand. The
payload's own keys, the claim names, MUST be text strings. A verifier MUST
reject a checkpoint that breaks this rule as malformed.

A verifier MUST accept an otherwise valid checkpoint of at most 65,536 bytes
in which the protected header, the payload and the unprotected header each
nest at most 16 arrays, maps and tags, the outer tag 18 not counted, and each
hold at most 10,000 array elements and map entries in all. It MAY reject a
larger one as malformed, and a producer MUST NOT write one.

`log_size` and `prev_size` are tree sizes in the sense of the MMR profile.
They count nodes, not entries. A producer that wants to state the entry count
carries it in `leaf_count`, never in `log_size`.

## Signature Algorithms and Key Identifiers {#signature}

The `alg` header parameter takes its value from the IANA "COSE Algorithms"
registry. A verifier MUST support verifying checkpoints signed with each
algorithm of {{alg-table}}.

| Algorithm | `alg` | Key | Signature length (bytes) |
|---|---|---|---|
| Ed25519 {{RFC9864}} | -19 | OKP, `crv` Ed25519 | 64 |
| EdDSA {{RFC9053}} | -8 | OKP, `crv` Ed25519 | 64 |
| ML-DSA-65 {{RFC9964}} | -49 | AKP, `alg` -49 | 3309 |
| ML-DSA-87 {{RFC9964}} | -50 | AKP, `alg` -50 | 4627 |
{: #alg-table title="Checkpoint signature algorithms"}

A signer SHOULD use ML-DSA-65 (-49); this is the default of this document. A
signer that uses Ed25519 SHOULD identify it with -19. The registry marks -8
Deprecated in favor of fully specified identifiers {{RFC9864}}; verifiers
accept it so that logs whose checkpoints already use it can still be
checked.

A verifier holding the key it trusts for the log's signing identity MUST
reject the checkpoint, in this order, when:

1. `alg` is not in {{alg-table}} (or, under the CNSA 2.0 profile below, is
   not -50);
2. the key does not fit `alg`: -19 and -8 need an OKP key with `crv`
   Ed25519, and -49 and -50 need an AKP key whose `alg` parameter equals the
   header's `alg` and whose `pub` has the length {{Section 5 of RFC9964}}
   gives for it (see {{Section 7.4 of RFC9964}} on mismatched parameters);
3. `kid` is not the key identifier of that key (below);
4. the signature's length is not the length {{alg-table}} gives for `alg`;
   or
5. the signature does not verify. ML-DSA signatures use the empty context
   string ({{Section 5 of RFC9964}}); HashML-DSA is not used
   ({{Section 7.2 of RFC9964}}).

**Ed25519 verification.** For both -19 and -8, a verifier MUST reject a
public key or an R that is not a canonical encoding or is of small order, and
an S that is not less than L, and MUST check the cofactorless equation
[S]B = R + \[k\]A ({{Section 5.1.7 of RFC8032}}).

**Key identifier.** `kid` identifies the log's signing key:

- for an OKP key, it is the 32-byte public key, as in -02;
- for an AKP key, it is the COSE Key Thumbprint {{RFC9679}} of the public
  key, computed over the parameters {{Section 6 of RFC9964}} requires
  (`kty`, `alg` and `pub`), with SHA-256: 32 bytes.

`kid` names a key; it does not make the key trusted. A verifier compares it
with the identifier of the key it already trusts for the log identity.

**Key discovery.** An ML-DSA public key (1952 or 2592 bytes) is not carried
in a checkpoint. A verifier obtains the public key for a log identity and
`kid` by a means outside this document, such as its own configuration or a
key set the producer publishes, and MUST check that the identifier of the key
it obtains equals `kid` before relying on it. A producer that registers a
checkpoint over HTTP can send the key to a Transparency Service in the
`Checkpoint-Key` header field ({{checkpoint-key}}), which supplies the key
and does not make it trusted. This document defines no other discovery
protocol.

**CNSA 2.0 profile.** A deployment that follows {{CNSA2}} uses this profile.
The signer uses ML-DSA-87 (-50) only, and the AKP `kid` is the COSE Key
Thumbprint computed with SHA-384 (48 bytes) in place of SHA-256, which
{{Section 3 of RFC9679}} permits. A verifier applying the profile MUST reject
any other `alg`, and any `kid` that is not the SHA-384 thumbprint. The profile
also uses MMR_SHA384 as the log's hash: a log under it is an MMR_SHA384 log
({{log-structure}}), so its entries, node values and commitments are SHA-384
values of 48 bytes, and a verifier applying it rejects a checkpoint whose
commitments are not 48 bytes per peak (check 4 of {{checkpoint-checks}}).
SHA-256 (MMR_SHA256) remains the default for every other log. A checkpoint
under the profile has a 48-byte `kid`, so a verifier that does not apply the
profile to the log rejects it under the rules above, and no verifier reads
an MMR_SHA384 log as an MMR_SHA256 one.

**Changing the signing key or algorithm.** The log identity is (`iss`,
`sub`), not the key. A producer that moves a log to a new key or algorithm,
for example from Ed25519 to ML-DSA, continues the log: the first checkpoint
signed with the new key carries the `log_size` and `commitment` of the last
checkpoint signed with the old one as its `prev_size` and `prev_commitment`,
and passes {{checkpoint-checks}} against the new key. A move to the CNSA 2.0
profile also changes the log's hash, so it starts a new log instead
({{log-structure}}). How a relying party
comes to trust the new key is outside this document. Extending the
evidential life of checkpoints registered under an algorithm that no longer
holds is re-anchoring. This document defines no re-anchoring mechanism;
{{Section 5.4.2 of I-D.mih-scitt-agent-action-capsule}} specifies one for
registered Agent Action Capsules, and a deployment can apply the same
pattern to registered checkpoints.

## Commitment Encoding {#commitment}

`commitment` and `prev_commitment` carry the MMR profile accumulator for
their size: the node values of the peaks, concatenated in descending height
order (tallest first), with no length prefix, separator, or further
combination. Each node value is N bytes, where N is the node value size of
the log's hash: 32 for MMR_SHA256 and 48 for MMR_SHA384 ({{log-structure}}).
The encoding is therefore N times the number of peaks long, and the empty
log (size 0) has a zero-length commitment.

These are exactly the bytes {{Section 7 of I-D.ietf-scitt-receipts-mmr-profile}}
specifies as the detached payload of a Receipt of consistency for that size. A verifier recovers the
accumulator by splitting the value into N-byte node values; the number of
node values is fixed by the size and MUST match it.

An implementation MAY additionally fold the accumulator into a single "bagged
root" for its own fast comparisons between local log states. No such fold is
specified by this document or by the MMR profile, and a bagged root MUST NOT
be carried in `commitment` or `prev_commitment`.

## Consistency Proof {#consistency}

When 0 < `prev_size` < `log_size`, the checkpoint MUST carry
`consistency_proof`, whose value is the MMR profile's `consistency-proof`:

    consistency-proof = bstr .cbor consistency-proof-content
    consistency-proof-content = [
      tree-size-1: uint,            ; = prev_size
      tree-size-2: uint,            ; = log_size
      consistency-paths: [ * consistency-path ],
      right-peaks: [ * hash ]
    ]

as defined in {{I-D.ietf-scitt-receipts-mmr-profile}}. It is the same proof
a Receipt of consistency carries in its unprotected header, here carried
inside the signed payload. When `prev_size` is 0, or when `prev_size` equals
`log_size` (the log did not grow between checkpoints), `consistency_proof`
MUST be absent.

Carrying the proof in the checkpoint makes every checkpoint independently
checkable from its predecessor with no further exchange with the producer,
and gives a Transparency Service everything its Consistency Registration
Policy needs in the Signed Statement it registers.

## Checking a Checkpoint {#checkpoint-checks}

A verifier holding a checkpoint and the public key of the log's signing
identity MUST reject the checkpoint unless all of the following hold:

1. The COSE_Sign1 signature verifies under {{signature}}, and the protected header carries
   CWT_Claims with non-empty text-string `iss` and `sub` ({{registration}}).
2. `kind` is `"cll-checkpoint"`, and `log_size`, `prev_size`, `commitment`,
   `prev_commitment` and `issued_at` are present with the types of
   {{claims-table}}, `issued_at` has the form and the checkpoint the encoding
   {{checkpoint}} requires, and every map in the checkpoint obeys the map key
   rule of {{checkpoint}}.
3. `log_size` and `prev_size` are complete MMR sizes, and `prev_size` is not
   greater than `log_size`.
4. The length of `commitment` is N times the number of peaks of `log_size`,
   and the length of `prev_commitment` is N times the number of peaks of
   `prev_size`, where N is the node value size of the log's hash
   ({{commitment}}).
5. If `leaf_count` is present, it equals `leaf_count(log_size - 1)` (0 when
   `log_size` is 0).
6. If `prev_size` is 0, `consistency_proof` is absent.
7. If `prev_size` equals `log_size`, `consistency_proof` is absent and
   `commitment` equals `prev_commitment`.
8. Otherwise `consistency_proof` is present and is a `consistency-proof`;
   its tree-size-1 equals `prev_size` and its tree-size-2 equals
   `log_size`; and applying the verification steps of the MMR profile for a
   Receipt of consistency — `consistent_roots` from `prev_size` and the
   accumulator in `prev_commitment`, followed by the right-peaks — yields an
   accumulator whose encoding ({{commitment}}) equals `commitment`. Every
   node value in the proof is N bytes
   ({{Section 5 of I-D.ietf-scitt-receipts-mmr-profile}}).

A checkpoint that mixes the two hashes fails these checks: a `commitment` or
`prev_commitment` of the other hash's size fails step 4, and a consistency
proof with a node value of the other hash's size fails step 8.

Step 8 is the step a Receipt of consistency verifier performs before checking
its signature, with `prev_commitment` as the trusted accumulator. It
establishes that the log at `log_size` extends the log at `prev_size` without
modification. It does not establish that `prev_commitment` is the commitment
of a checkpoint anyone else has seen; that is the role of Registration
({{registration}}).

A verifier that also reads the form of -01 does so outside this document, and
MUST NOT report such a checkpoint as verified under it.

## Required Constraints — Elected Once, Then Binding {#constraints}

Publishing checkpoints is OPTIONAL. **Once a producer elects to publish, the
following are REQUIREMENTS**, because a checkpoint regime with discretionary
gaps supports none of the claims in {{claims}}:

1. **Declared cadence.** The producer MUST declare a maximum interval between
   checkpoints (and MAY declare a maximum entry lag). The declaration SHOULD
   be carried in the checkpoint's `cadence` claim; however conveyed, it MUST
   be available to every Transparency Service the checkpoints are registered
   with. A missing checkpoint at any of them is thereby a detectable event,
   not an ambiguity. A producer with no new entries meets the cadence with a
   checkpoint whose `log_size` equals its `prev_size`.
2. **Continuity.** Each checkpoint MUST pass {{checkpoint-checks}} with its
   `prev_size` and `prev_commitment` equal to the `log_size` and
   `commitment` of the producer's previous checkpoint for the same log
   identity. This *internal* relation is checkable offline by any verifier
   holding the two checkpoints; it establishes that the presented history was
   not rewritten between them. It does **not**, by itself, establish that no
   divergent history exists: a forking producer can satisfy the internal
   relation on each fork separately. Detecting that requires state across
   time, which a single offline verifier does not have, and is what a
   Consistency Registration Policy adds ({{registration}}).
3. **Named, independent Transparency Services.** A producer representing a
   log's checkpoints as independently registered MUST name the Transparency
   Services it relies on and the Registration Policy each publishes. A
   Transparency Service operated by the producer confers no independence; it
   is a replica.
4. **No claims beyond the last registered checkpoint.** Entries appended
   after the most recent registered checkpoint are, to a relying party,
   exactly as strong as a log with no registered checkpoint. Producers MUST
   NOT represent them otherwise.

## Checkpoint Registration {#registration}

The checkpoint's protected header MUST carry the CWT_Claims header parameter
{{RFC9597}} with the claims {{RFC9943}} requires of a Signed Statement:
`iss` (the CWT Issuer claim {{RFC8392}}) identifies the producer, and `sub`
(the CWT Subject claim) identifies the log. `sub` MUST be
the same value in every checkpoint of a log, and MUST NOT vary per
checkpoint: a checkpoint is a new Signed Statement about the same Artifact,
which {{Section 6.3 of RFC9943}} asks an Issuer to register under the same
`iss` and `sub`. The pair (`iss`, `sub`) is the **log identity** every
continuity check keys on. A `sub` that changes with every checkpoint (for
example, one that embeds the log size) gives each checkpoint a new log
identity, so a Transparency Service never finds a predecessor to check it
against, and continuity is silently never enforced.

`iss` and `sub` MUST each be a non-empty text string; a verifier rejects a
checkpoint with an empty one as malformed. A verifier MUST NOT reject a
checkpoint for the characters in them, and compares them byte for byte, without
normalization.

The checkpoint is registered as a Signed Statement per {{RFC9943}}. The
interoperable transport for registering it is the registration endpoint of
the SCITT Reference APIs ({{Section 2.3 of RFC10103}}):
`POST /entries`, with the checkpoint COSE_Sign1 as the Signed Statement. A
producer SHOULD support registering checkpoints over this transport, and MAY
support other transports. A Transparency Service applying a Consistency
Registration Policy SHOULD accept checkpoints over this transport. A
Transparency Service unaware of this document can register a checkpoint as
an ordinary Signed Statement, over this transport or any other it accepts.
The transport changes nothing about the checks of {{checkpoint-checks}}, the
continuity check below, or the meaning of the Receipt.

A Transparency Service applying a Consistency Registration Policy performs
the checks of {{checkpoint-checks}} and, in addition, keeps for each log
identity the `log_size` and `commitment` of the last checkpoint *it itself
registered*. For a checkpoint whose log identity it holds state for, other
than a resubmission (below), it MUST verify that `prev_size` and
`prev_commitment` equal that state, and on failure MUST refuse registration
and MUST treat the failure as evidence of log mutation, never as an error to
be retried. For a log identity it holds no state for, it MAY register the
checkpoint as the start of that log's history at the service; continuity at
that service is then established from that checkpoint forward and says
nothing about the history before it. This is the MMR profile's "empty tree
as trusted state" case, applied per log identity.

A party that did not receive the response to a registration (for example,
after a timeout) can submit the same checkpoint again. When the log grew
(`log_size` greater than `prev_size`), registering a checkpoint moves the
service's state past that checkpoint's `prev_size` and `prev_commitment`, so
the check above would refuse the second submission. A resubmission is a
Signed Statement whose `protected`, `payload` and `signature` byte strings
({{Section 4.2 of RFC9052}}) are identical, byte for byte, to those of a
Signed Statement the service has already registered under its Consistency
Registration Policy for that log identity; the unprotected header, which the
signature does not cover, is not compared. A resubmission is recognized
before the checks of {{checkpoint-checks}} and the continuity check, which
it does not repeat: it asks for an existing registration, not a new one, so
a later change, such as the retirement of the key that signed it, does not
turn it into a refusal. For a resubmission, the service MUST NOT treat it as
log mutation, MUST NOT register it again, and MUST NOT change the state it
holds. It SHOULD answer as for a successful registration of that statement,
with a Receipt for the same registered entry or with the means the transport
provides to obtain one. Otherwise it MUST refuse the resubmission as a
duplicate, never as log mutation. Any registration time in such a Receipt is
the time of the earlier registration, not of the resubmission, and the
Receipt remains a valid inclusion proof after the service has registered
later checkpoints of the log. The service decides whether a Signed Statement
is a resubmission within the atomic step below, so that of identical copies
submitted at the same time at most one is registered, and once one is, every
other is a resubmission. A Signed Statement that differs in any of those
parts, including one with the same claims and a different signature, is not
a resubmission: it is checked as above against the state the service holds,
and refused as evidence of log mutation when its `prev_size` and
`prev_commitment` do not equal that state. When they do equal it, the
statement is registered, and {{receipt-requirements}} says what its Receipt
carries.

Checkpoints for one log identity can be submitted at the same time. For each
log identity, a Transparency Service applying a Consistency Registration
Policy MUST, as one atomic step, determine the state it holds, or that it
holds none, determine whether the checkpoint is a resubmission and, if it
is not, whether it is one already registered and signed again
({{receipt-requirements}}), apply the check above, or the rule for a log
identity it holds no state for, and, if it accepts the checkpoint, register it and update the
state. Each submission is therefore
checked against the state left by the one accepted before it. The service
MUST NOT issue a Receipt for a checkpoint before both its registration and
the state update are committed. Without this, two forks of one predecessor,
or two different first checkpoints of one log, could each pass the check and
each get a Receipt.

The {{RFC9942}} Receipt the Transparency Service returns proves that the
checkpoint is included in the Transparency Service's log. A Receipt is an
inclusion proof; by itself it is not the service's agreement with the
checkpoint. A Transparency Service that registers a checkpoint without the
continuity check returns a Receipt that proves inclusion and nothing about
continuity. {{receipt-requirements}} defines what a Transparency Service
applying a Consistency Registration Policy adds to the Receipt, so that a
verifier can tell from the Receipt that the check ran, and when.
{{counting}} defines which Receipts a verifier relying on continuity
counts.

**Scope of the Consistency Registration Policy.** {{RFC9943}} defines a
Registration Policy over the non-opaque header and metadata of the COSE
Envelope, permits the service to validate the payload of a Signed Statement
({{Section 6.3 of RFC9943}}), and leaves the scope of checks beyond the
mandatory ones to the implementation ({{Section 5.1.1 of RFC9943}}). A
Consistency Registration Policy reads the log identity from the protected
header's CWT_Claims and the claims of {{checkpoint}} from the payload. This
document does not copy those claims into the protected header. Because the
consistency proof is carried in the checkpoint, the Signed Statement itself
is the material {{Section 5.1.1.2 of RFC9943}} requires the service to make
available for Auditors to reproduce its continuity check. That section also
requires the collateral data needed to authenticate the Signed Statement.
An ML-DSA checkpoint carries only its key's identifier ({{signature}}), so
for one the service also makes available the public key it verified the
checkpoint under, whether that key came from its configuration or from the
`Checkpoint-Key` field ({{checkpoint-key}}).

Registering the same checkpoint with more than one Transparency Service
({{Section 6.3 of RFC9943}}) strengthens the log against equivocation
(presenting different histories to different parties): an equivocating
producer must present a consistent history to every one of them
({{security}}).

## The Checkpoint-Key Header Field {#checkpoint-key}

An ML-DSA `kid` is a key thumbprint ({{signature}}), so a Transparency
Service that holds no key for a log cannot check that log's ML-DSA
checkpoint from the checkpoint alone. The `Checkpoint-Key` HTTP request
header field carries the public key with a registration request made over
HTTP: the registration endpoint of {{RFC10103}} or any other
HTTP transport ({{registration}}). It supplies a key; it does not make the
key trusted for the log identity. A transport other than HTTP can carry the
same key by its own means, which this document does not define.

The field's value is the `pub` parameter of the AKP key
({{Section 3 of RFC9964}}), the raw public key, in the base64url encoding of
{{Section 5 of RFC4648}} without padding:

~~~ abnf
Checkpoint-Key = 1*( ALPHA / DIGIT / "-" / "_" )
~~~

ALPHA and DIGIT are defined in {{RFC5234}}. The field is a singleton field
({{Section 5.5 of RFC9110}}), not a list, and is not a Structured Field.

**Sender.** A producer that registers a checkpoint whose `alg` is -49 or -50
over HTTP SHOULD send the field, in one field line, with the public key that
signed the checkpoint. It MAY omit the field when it knows the service
already holds that key for the log identity. It MUST NOT send the field with
a checkpoint whose `alg` is any other value: an Ed25519 `kid` is the public
key itself.

**Receiver.** A Transparency Service that supports the field first decides
whether the submission is a resubmission ({{registration}}). It does not read
the field of a resubmission, so the field never changes how a resubmission
is answered or the state the service holds. For any other submission that
carries the field, the service MUST refuse the registration when:

1. the field occurs more than once, in separate field lines or combined in
   one;
2. the value does not match the syntax above, does not decode under
   {{Section 5 of RFC4648}}, or does not have the length of the unpadded
   encoding of a public key of the length {{Section 5 of RFC9964}} gives for
   the checkpoint's `alg` (1952 bytes, 2603 characters, for -49; 2592 bytes,
   3456 characters, for -50);
3. the checkpoint's `alg` is not -49 or -50; or
4. the identifier of the AKP key formed from the checkpoint's `alg` and the
   decoded key, computed as {{signature}} specifies for the profile that
   applies to the log (the SHA-256 thumbprint, or the SHA-384 thumbprint
   under the CNSA 2.0 profile), is not the checkpoint's `kid`.

Such a refusal is not evidence of log mutation. A key that passes these
checks is a candidate key for the log identity; the checks of {{signature}}
and {{checkpoint-checks}} then apply unchanged, with the key chosen as
follows.

**The key the service uses.** A Transparency Service authenticates a Signed
Statement against the trust anchors of its Registration Policy
({{Section 5.1.1.1 of RFC9943}}), and the field does not change that. The
service uses a key received in the field for a log identity only when its
Registration Policy authorizes that key for that identity. When the service
already holds a key for the log identity, from its configuration or from the
checkpoints it registered for it, it uses that key, and MUST refuse a
registration whose field carries a different key unless its Registration
Policy authorizes the change of key ({{signature}}). A Registration Policy
MAY authorize, for a log identity the service holds no state for, the key
received with that identity's first registration at the service;
{{security}} says what that establishes. When the service holds no
authorized key for the checkpoint, whether or not the field was sent, it
MUST refuse the registration. A service that verifies a checkpoint under a
key received in the field makes that key available to Auditors
({{registration}}).

## Receipt Requirements {#receipt-requirements}

A checkpoint submitted to a Transparency Service applying a Consistency
Registration Policy is in one of the cases of {{continuity-cases}}, decided
in the order given ({{registration}}). A resubmission is recognized before
the checks of {{checkpoint-checks}}; every other case is that of a
checkpoint that passes them.

| Case | Service state for the log identity | The checkpoint | Outcome |
|---|---|---|---|
| resubmission | held | a resubmission as {{registration}} defines it | not registered again; the Receipt of the earlier registration, or refused as a duplicate |
| signed again | held | not a resubmission; its digest (below) equals that of a checkpoint the service registered under its Consistency Registration Policy for the log identity, and `prev_size` and `prev_commitment` equal the state | registered; no assertion |
| first checkpoint | none | `prev_size` is 0 | may be registered; status 0 |
| start of history | none | `prev_size` is greater than 0 | may be registered; no assertion |
| continuity checked | held | `prev_size` and `prev_commitment` equal the state | registered; status 1 |
| not continuous | held | anything else | refused; no Receipt |
{: #continuity-cases title="Registration outcomes under a Consistency Registration Policy"}

In the protected header of every Receipt it issues for a checkpoint, such a
service:

1. MUST include the CWT_Claims header parameter {{RFC9597}} with an `iat`
   claim {{RFC8392}}, encoded as an untagged integer number of seconds: the
   service's own clock when it registered the checkpoint. It is never taken from the checkpoint's `issued_at`, which
   the producer asserts, and it does not change if the service issues a
   Receipt for the same registration again later.
2. MUST include the `cll-continuity` header parameter ({{iana-continuity}})
   with status 0 in the first-checkpoint case and status 1 in the
   continuity-checked case, and MUST NOT include it in any other Receipt.
   The Receipt returned for a resubmission is the Receipt of the earlier
   registration, with that registration's `iat` and its `cll-continuity` or
   lack of one.
3. MUST NOT list `cll-continuity` in the `crit` header parameter. A Receipt
   verifier that does not process it can then still use the Receipt as proof
   of inclusion.

The value of `cll-continuity` is:

    cll-continuity = [
      status: 0 / 1,
      checkpoint: bstr .size 32
    ]

where `checkpoint` is the SHA-256 digest of the checkpoint's Sig_structure
({{Section 4.4 of RFC9052}}, with empty external_aad): the bytes its
signature is computed over, which cover its protected header and its
payload.

The digest is SHA-256 for every checkpoint, including one signed under the
CNSA 2.0 profile of {{signature}}, whose `kid` uses SHA-384 and whose log is
an MMR_SHA384 log: the digest names a Signed Statement the service
registered, and is not a value of the producer's log.

The digest is what ties the assertion to one checkpoint. A Receipt's
signature covers its protected header and the root of the service's log; the
inclusion proof travels in the unprotected header ({{RFC9942}}). Without the
digest, the protected header of a Receipt for one checkpoint, and with it the
assertion and the `iat`, could be presented with an inclusion proof for any
other entry under the same root, such as an earlier checkpoint of the same
log.

A checkpoint whose `log_size` equals its `prev_size` (the log did not grow)
is treated like any other: it is the continuity-checked case when its
`prev_size` and `prev_commitment` equal the service's state, which by check
7 of {{checkpoint-checks}} means its `commitment` equals that state too.

A checkpoint that is not a resubmission, but whose digest equals that of a
checkpoint the service has already registered under its Consistency
Registration Policy for the log identity, has the same protected header and
payload under a different signature: the same checkpoint, signed again. As
for a resubmission, a registration made before the service applied the
policy does not count for this. The service checks it as any other checkpoint
({{registration}}). If it passes, the service registers it. The Receipt
carries the time of this new registration and MUST NOT carry
`cll-continuity`, so it cannot be counted ({{counting}}); the Receipt of the
earlier registration and the state the service holds are unchanged. The
service looks the digest up within the atomic step of {{registration}}, so
that of copies submitted at the same time at most one receives an assertion.
One digest therefore never has two registrations that assert continuity, and
signing a checkpoint again never yields a later registration time that
counts. That matters for a checkpoint whose log did not grow, which still
equals the state after it is registered. A different checkpoint for the same
log state has a new `issued_at`, so a new digest, and is registered as usual.

A producer that did not receive the response to a registration therefore
retries with the same bytes. If the first submission was registered, one
that signs the checkpoint again instead gets a Receipt that is not counted
if it still passes the checks, and is refused otherwise.

A Receipt carrying `cll-continuity` and registration time t states that the
named checkpoint became that service's state for the log identity at t. A
copy of an earlier checkpoint, signed again and submitted after the state
advanced, is the not-continuous case: the service refuses it and issues no
Receipt.

## Stored Receipt Record {#stored-receipt}

Where a Receipt for a checkpoint is exchanged as JSON, it is an object with
these members:

* `ts_url` (string, REQUIRED): the URL of the Transparency Service that issued
  the Receipt.

* `receipt_b64` (string, REQUIRED): the Receipt (a COSE_Sign1, CBOR tag 18), in
  base64 as in {{Section 4 of RFC4648}}, with padding and without line breaks.

* `leaf_index`, `tree_size` (unsigned integers, OPTIONAL): the leaf index and
  tree size of the Receipt's inclusion proof. They are absent when that proof's
  verifiable data structure does not carry both.

* `entry_hash` (string, OPTIONAL): lowercase hexadecimal, the digest the
  service logged, as its registration interface defines it. A verifier can
  check it only by verifying the inclusion proof with it; a verifier that does
  not verify the proof MUST NOT rely on it.

A verifier that verifies the Receipt MUST compare `leaf_index` and `tree_size`,
when present, with the inclusion proof. A record is invalid when `receipt_b64`
is not such a Receipt; when `leaf_index` or `tree_size` differs from the
inclusion proof's, or is present where the proof carries none; or when
`entry_hash` differs from the logged entry the proof was verified for, which
only a verifier that knows that entry can check. A verifier MUST reject an
invalid record: the record gives no evidence of registration. Rejecting it
does not make the checkpoint or the log invalid.

A reader MUST ignore members it does not know.

This record is for a Receipt that is kept or passed on. The response of a
registration interface is defined by that interface.

## Counting Receipts {#counting}

A verifier relying on continuity requires counted Receipts for a checkpoint
from a number of distinct Transparency Services. For this purpose it
configures only Transparency Services it knows to apply a Consistency
Registration Policy; `cll-continuity` in a Receipt from any other service has
no meaning defined here. It MAY treat services run by one operator as one
service.

Receipts are counted only for a checkpoint that passes
{{checkpoint-checks}}. The verifier counts at most one Receipt per
Transparency Service, and counts a Receipt only if all of the following
hold. They are evaluated for each Receipt separately, so a fresh Receipt
does not carry a stale one.

1. The Receipt verifies, under a key the verifier has configured for that
   Transparency Service, as proof of inclusion of the checkpoint.
2. `cll-continuity` is present in the Receipt's protected header and is the
   array of {{receipt-requirements}}. Its `checkpoint` equals the digest the
   verifier computes from the checkpoint presented. Its `status` is 1, or,
   only if the checkpoint's `prev_size` is 0, either 0 or 1.
3. `iat` is present in the Receipt's protected CWT_Claims and is an untagged
   integer.
4. `iat` is no older, at the time of evaluation, than the cadence plus an
   allowance, and no later than the time of evaluation plus the allowance.

A Receipt that fails any of these MUST NOT be counted. That includes a
Receipt with no `cll-continuity`, with a `status` other than 0 or 1, with
status 0 for a checkpoint whose `prev_size` is greater than 0, with no
`iat`, with an `iat` that is not an untagged integer, or with a stale `iat`.

The allowance is verifier policy; this document gives no default. The
cadence is the checkpoint's `cadence` claim when present, and the verifier's
own configured value otherwise. A verifier MUST also configure a maximum
cadence and use the lower of the two: the producer signs the `cadence`
claim, and could otherwise declare one so long that no Receipt goes stale.
If the `cadence` claim is present and is not an unsigned integer, the
verifier counts no Receipt for that checkpoint.

Freshness means that only a recent checkpoint can have counted Receipts. A
verifier examining an older entry relies on a recent checkpoint that
includes it ({{verification}}), not on the Receipts of the checkpoint that
first covered it.

A verifier that does not rely on continuity can use a Receipt that fails
only conditions 2 to 4 as proof of inclusion, which is all {{RFC9942}} gives
it.

# Relationship to the MMR Profile {#relationship}

This section is non-normative. It states how a CLL relates to
{{I-D.ietf-scitt-receipts-mmr-profile}}, what a checkpoint gives a relying
party and what it does not, and how a CLL's entries can later receive full
Registration at a Transparency Service.

## What Each Document Defines

| | MMR profile | This document |
|---|---|---|
| Tree, node values, `add_leaf_hash` | defines | uses unchanged |
| Leaf value | defines `leaf_value`; entry-digest and ts-leaf-data are the application's | entry-digest is the entry, ts-leaf-data is empty ({{log-structure}}) |
| Tree size | defines (node count) | `log_size`, `prev_size` |
| Accumulator and its encoding | defines | `commitment`, `prev_commitment` |
| Consistency proof format and verification | defines | `consistency_proof`, step 8 of {{checkpoint-checks}} |
| Inclusion proof format and verification | defines | used for entries ({{verification}}) |
| Who signs the accumulator | the log, in a Receipt | the producer, in a Signed Statement |
| Continuity across signers and time | out of scope | Registration under a Consistency Registration Policy |
| Append discipline, cadence, claims | out of scope | {{discipline}}, {{constraints}}, {{claims}} |
{: title="Division of labor"}

## A Checkpoint and a Receipt of Consistency

A Receipt of consistency for an MMR_SHA256 or MMR_SHA384 log is a COSE_Sign1 whose detached
payload is the accumulator at tree-size-2, whose protected header carries
tree-size-2, and whose unprotected header carries one or more consistency
proofs. A checkpoint carries the same three things — `commitment` is the
payload bytes, `log_size` is tree-size-2, `consistency_proof` is the proof —
with three differences:

* **Signer.** A Receipt is signed by the operator of the verifiable data
  structure in its role as a Transparency Service, over that service's own
  log. A checkpoint is signed by the producer as an Issuer, over the
  producer's local log. It is a Signed Statement, not a Receipt in the sense
  of {{RFC9943}}, and it becomes transparent only by being registered.
* **Placement.** The Receipt detaches its payload and carries the proof in
  the unprotected header. The checkpoint attaches the accumulator and puts
  the proof, `log_size` and the previous state inside the signed payload, so
  a Transparency Service registering it receives everything its Registration
  Policy evaluates in one Signed Statement, and the proof is covered by the
  producer's signature.
* **Previous state.** A Receipt of consistency leaves the trusted
  accumulator to the verifier. A checkpoint names its predecessor
  (`prev_size`, `prev_commitment`), which is what lets a Transparency
  Service detect a fork or a skipped checkpoint by comparing it with the
  state it holds.

Because the bytes coincide, a producer that also operates its log as a
Receipt-issuing service can issue a Receipt of consistency over the same
sizes, and a verifier that has checked one has checked the other's
accumulator. Nothing in this document requires that.

## What a Checkpoint Establishes

Given one checkpoint, any verifier can check entries against it: an entry is
in the log at a position (an MMR profile inclusion proof against the
accumulator in `commitment`), and a presented range of entries is complete.
Given two checkpoints of one log, any verifier can check that the later log
extends the earlier one without modification ({{checkpoint-checks}}, step 8).
All of this holds to the extent the verifier trusts the producer, because the
producer signed every checkpoint and chose what to present.

Registered under a Consistency Registration Policy at one or more
Transparency Services the verifier regards as independent of the producer,
the same checkpoints additionally establish, against a producer the verifier
does not trust: that each committed entry existed no later than the
registration of the first checkpoint covering it; that no registered
checkpoint was followed by a rewritten, reordered, or truncated history; and,
across services, that the producer did not show divergent histories to them
({{claims}}). Registration alone does not show this: a service can register
a checkpoint as the start of a log's history without having checked anything
before it. A verifier establishes the first two for a checkpoint with
counted Receipts ({{counting}}), to the extent it trusts the services that
issued them to apply their policy. Counted Receipts do not by themselves
establish the last: two verifiers that each require Receipts from any two of
four services can be served by disjoint pairs. That claim holds between
verifiers whose required services overlap, in a service that applies its
policy and keeps its state ({{security}}).

## What a Checkpoint Does Not Establish

A checkpoint does not make any entry transparent. A Transparency Service that
registers checkpoints never receives the entries; it cannot be queried for a
record, and verifying a particular entry still requires the producer (or
another holder) to present the entry and its inclusion proof. A checkpoint
says nothing about the truth of an entry's content, about whether the
producer has other logs, or about records the producer never appended
({{claims}}). And a checkpoint is not a Receipt: a relying party that needs a
Transparency Service's own signed proof about a specific record needs that
record registered.

## The Path to Full Registration

A CLL is designed so that its records can later receive full Registration
without losing what the local log already proved:

1. **Checkpoints only (this document).** The producer registers checkpoints;
   records stay local and private. Relying parties get order, completeness,
   and an upper bound on creation time for every entry, at the cost of one
   small Signed Statement per cadence interval.
2. **Selected records registered.** When a record needs independent,
   per-record transparency — it is disclosed to a counterparty, or contested
   — the producer registers that record itself, as a Signed Statement, with a
   Transparency Service ({{Section 6.3 of RFC9943}}). The record gains its own
   Receipt and becomes a Transparent Statement. Its CLL inclusion proof
   against an earlier registered checkpoint is retained as evidence that the
   record existed, in that position, before the later Registration; the
   later Receipt does not by itself establish that.
3. **The log operated as a Transparency Service.** A producer that wants
   every record registered as it is produced can operate (or delegate) its
   log as a Transparency Service whose verifiable data structure is
   MMR_SHA256, or MMR_SHA384 once that is registered ({{log-structure}}). Its Receipts of inclusion and
   of consistency then come directly from the MMR profile, and checkpoints become unnecessary for
   that log; the continuity a Consistency Registration Policy gave is then
   given by Receipts of consistency verified from trusted state. The log's
   existing nodes need no conversion, since they were built with the
   profile's algorithms from the start.

Each step keeps the leaf values, node values, and accumulators of the step
before it, so a relying party's earlier verification remains valid.

## Profile Revisions

This document cites {{I-D.ietf-scitt-receipts-mmr-profile}} at -01, the
working group revision that succeeds draft-bryce-cose-receipts-mmr-profile.
Every part of the profile this document depends on is in -01, except
MMR_SHA384, which the CNSA 2.0 profile uses and -01 does not yet define
({{log-structure}}). Those parts in -01 are the leaf value
(Section 4), the inclusion proof with its optional ts-leaf-data (Section 5),
the detached payload of a Receipt of consistency as the accumulator's node
values concatenated in descending height order (Section 7, the encoding
{{commitment}} uses), and `consistent_roots` with the exact proof shape
checks step 8 of {{checkpoint-checks}} relies on (Section 8.1.1). -02 of this
document followed an editors' copy that predates the -01 leaf value; the
change is listed under "Changes since -02". The checkpoint carries its tree
size in the signed payload, so it does not depend on the protected
tree-size-2 header of a Receipt of consistency.

# Verification {#verification}

Given a checkpoint that passes {{checkpoint-checks}}, a verifier can check,
using only the proof formats of {{I-D.ietf-scitt-receipts-mmr-profile}}:

- **Inclusion:** a given entry is committed at a given position under
  `commitment`: the verifier computes the leaf value of {{log-structure}}
  from the entry and the index of the inclusion proof, and `included_root`
  applied to it and the proof's inclusion-path reaches one of the
  accumulator's node values. The verifier computes the leaf value itself; a
  leaf value taken from the presenter shows only that some node is in the
  log ({{Section 12.1 of I-D.ietf-scitt-receipts-mmr-profile}}).
- **Consistency:** a later checkpoint's log extends an earlier
  checkpoint's log without modification: step 8 of {{checkpoint-checks}},
  applied across one or more consecutive checkpoints.
- **Range completeness:** the entries between positions i and j under a
  checkpoint are exactly the presented set — nothing between them was
  omitted: an inclusion proof for every position in the range against the
  same accumulator. Implementations MAY use a more compact multi-leaf proof;
  this document does not define one.

Given a checkpoint registered under a Consistency Registration Policy, each
of these claims additionally holds against a party who does not trust the
producer, to the extent the verifier trusts that the Transparency Services
are independent of the producer and apply their published policy. A verifier
establishes that with counted Receipts ({{counting}}). Registration alone is
not enough: a service can register a checkpoint as the start of a log's
history without having checked anything before it.

# What a CLL Does and Does Not Establish {#claims}

A CLL whose checkpoints are registered under a Consistency Registration
Policy establishes: that each committed entry existed no later than the first
registered checkpoint covering it (**contemporaneity**); that the committed
sequence has not been reordered, had entries removed, or been rewritten
(**order and integrity**); and that a presented range is complete
(**completeness**).

These claims come from what the Transparency Service registers, which is
**only checkpoints, not entries**. A Transparency Service registering
checkpoints receives commitments; it does not receive, index, or retain the
entries themselves. Its log therefore records the *shape* of the committed
history — existence, order, completeness of the committed sequence — and
nothing about any individual entry beyond its membership. Two consequences a
reader familiar with per-record transparency logs must not overlook: it
cannot be queried as an independent index or lookup for a particular record,
because it never held one; and verifying any individual entry still requires
the producer, or another holder, to present that entry and its inclusion
proof — the registered checkpoint is the commitment they resolve against, not
the entry. A deployment that needs per-record lookup registers those records
directly with a Transparency Service ({{relationship}}, step 2 of the path to
full Registration); that is a different trade — publication and per-record
registration cost in exchange for independent per-record lookup.

A CLL establishes **nothing about the truth of any entry's content**. A log
of false records with every checkpoint registered is still a set of false
records. Whether a record's content is accurate, whether its signer was
authorized, and whether any claimed real-world effect occurred are separate
claims requiring separate evidence (counterparty confirmation, external
corroboration), outside this document's scope. Producers and tools MUST NOT
present registration of checkpoints as evidence of content accuracy.

A CLL likewise does not establish that the log is the producer's *only* log,
nor that all records the producer created were appended. It bounds omission
*within* the committed history; it cannot prove a parallel uncommitted
history does not exist. Deployments for which that distinction matters bind
the log identity to an accountable party by mechanisms outside this document.

# Implementation Status
{:removeinrfc="true"}

This section records the status of known implementations at the time of
writing. It is not a conformance statement.

Four implementations (Python, Go, TypeScript, and Rust) maintained in one
repository each provide the profile's `leaf_value`, `included_root` and
inclusion proof encoding, and reproduce, byte for byte, the leaf values,
node values, accumulators, inclusion proofs and consistency proofs of the
vectors {{MMR01-VECTORS}}. Those vectors are generated from the python
blocks of {{I-D.ietf-scitt-receipts-mmr-profile}} as posted, without using
any of the implementations; they reproduce the profile's Appendix A and the
working group repository's known answers, and include logs built from the
same leaf inputs as a set of published RFC 6962 vectors. Each
implementation's consistency proof maps onto the MMR profile's
`consistency-proof` without loss.

The Go, Python and Rust implementations also verify checkpoint signatures under
{{signature}}, for both profiles. Go and Python pass every case of the vectors
{{CLL03-SIG-VECTORS}}; Rust passes every case except one, which it does not run
because the case turns on a key's `alg` label that its key type does not carry.
The TypeScript implementation verifies Ed25519 and ML-DSA checkpoint signatures
under the default profile only; of those vectors it runs the valid Ed25519
cases of that profile and the two negative cases for a missing CWT_Claims
header and a payload that is not deterministically encoded. Those vectors are
generated with the Go standard library's ML-DSA without using any of the
implementations, reproduce the key
identifiers of {{RFC9964}} Appendix A, and cover ML-DSA-65 and ML-DSA-87,
Ed25519 under -19 and -8, the CNSA 2.0 profile, and a negative case for each
signature rejection rule of -03. Under the CNSA 2.0 profile those vectors sign checkpoints
of an MMR_SHA384 log, and they include checkpoints that mix the two hashes;
the Go, Python and Rust implementations apply check 4 of {{checkpoint-checks}}
with the profile's node value size to them. The MMR_SHA384 log, its inclusion and
consistency proofs, and proofs that mix in SHA-256 node values are in
{{MMR-SHA384-VECTORS}}, generated from the python blocks of
{{I-D.ietf-scitt-receipts-mmr-profile}} with H = SHA-384. The Go and Rust
implementations build an MMR_SHA384 log, with the positional leaf of the MMR
profile only, and sign ML-DSA-87 checkpoints over it under the CNSA 2.0
profile. The Python implementation verifies such a log's proofs and
checkpoints but does not build or persist it, and the TypeScript implementation
refuses it as unsupported. The Go and Rust implementations can also sign
checkpoints with ML-DSA-65 or ML-DSA-87 under the default profile; their CNSA
2.0 signers refuse their own MMR_SHA256 logs. The other two sign checkpoints
with Ed25519 under -8 only.

The witness client of each of the four sends the `Checkpoint-Key` field of
{{checkpoint-key}} with an ML-DSA checkpoint when its caller supplies the
checkpoint's public key, and no field with an Ed25519 one. It sends the
field on the registration request of a witness interface of their own, not on the registration endpoint of {{RFC10103}}; the Go and Rust
clients for that endpoint send it too. A Transparency Service
implementation applies the receiver checks of {{checkpoint-key}} on its own
registration interface, accepting the first key for a log identity it holds
no state for, and makes an ML-DSA key received there available to Auditors.
It does not yet apply every rule of {{checkpoint-checks}}, {{registration}}
and {{checkpoint-key}} to every checkpoint it registers.

As of this revision, the released packages of all four append the leaf value
of {{log-structure}} to a new MMR_SHA256 log in their memory, JSONL, SQLite,
MySQL and PostgreSQL stores, when the writer names no leaf format. A caller can select the leaf
value of -02 (`SHA-256(0x00 || entry)`) for such a log, and the checkpoint
runner of each continues a log in the leaf value of its first leaf. A
verification call that names no leaf format still checks the leaf value of -02
on an MMR_SHA256 log; a caller verifying a log built with the leaf value of
{{log-structure}} names that format. All four emit the checkpoint wire
form specified here, with the commitment of {{commitment}} and the
consistency proof of {{consistency}}; each still reads the
form of -01, a CBOR array of node values with an implementation-specific
consistency proof. The tests of each implementation compare the checkpoint
claims it emits byte for byte with the checkpoint vectors {{CLL-VECTORS}}, apart
from the optional `leaf_count` claim, which none writes. Every
check of {{checkpoint-checks}} reads only accumulators and proofs, never a
leaf, so those vectors apply to this revision; their logs were built with
the -02 leaf value, so their node values are not those of a log built as
{{log-structure}} specifies.

Each of the four also has a
verify-only path that reads a checkpoint in the form specified here and
applies {{counting}} to Receipts, with Ed25519, ML-DSA-65 and ML-DSA-87
producer and Transparency Service keys. In Go, Rust and TypeScript that path
reads checkpoints of MMR_SHA256 logs only and rejects those of an MMR_SHA384
log. Until IANA assigns TBD1, each
reads `cll-continuity` under the private-use label -65538, and each takes the service's log entry for a checkpoint to be the
SHA-256 of the checkpoint's COSE_Sign1 statement with tag 18 kept, its unprotected
header replaced by an empty map and its protected header, payload and signature
as received, so a header added after registration, such as a witness
countersignature, does not change the entry
({{Section 4.1 of I-D.ietf-scitt-receipts-mmr-profile}}). That is a convention
of the vectors that this document leaves to the service. The four emit the
checkpoint form specified here and still read the form of -01, so Receipts for
the checkpoints they emit under the default profile are counted.

Some verifiers of these implementations still refuse a checkpoint this
document accepts: one whose `sub` differs from its `iss`, or one with no COSE
content type header parameter.

The test suite of each of the four runs all 48 `counting` cases and 3 `sets`
cases of the known-answer vectors for {{receipt-requirements}} and
{{counting}} {{CLL-CONTINUITY-VECTORS}}. None of the four issues a Receipt, so
none runs the vectors' `service` cases. The vectors' generator checks every
case against expectations written by hand, using its own reference
Transparency Service and reference verifier, which are written from an earlier
text of those two sections and use none of the four implementations.

# Security Considerations {#security}

The security considerations of {{I-D.ietf-scitt-receipts-mmr-profile}} apply.

**Small-order Ed25519 keys.** A signature that verifies under a small-order
public key can be made without any private key. A verifier that does not
apply the Ed25519 checks of {{signature}} can therefore accept a checkpoint
that nobody signed.

**Leaf and interior values.** A CLL leaf pre-image is 73 bytes and an
interior pre-image 72 bytes under MMR_SHA256 (105 and 104 under MMR_SHA384),
so a leaf value equal to an interior node value is a collision of the log's
hash H, and every node value commits its position
({{Section 12.1 of I-D.ietf-scitt-receipts-mmr-profile}}). An inclusion
proof for an entry therefore cannot be replayed at another position.

**Equivocation.** A producer maintaining two divergent logs under one log
identity must present each Transparency Service a consistent view. With k
independent Transparency Services and a verifier that checks Receipts from
any subset of them, sustained equivocation requires controlling or
partitioning every Transparency Service that verifier relies on. The
cheapness of checking a checkpoint (a logarithmic proof from the previous
commitment, holding no entry data) is what makes registration with a
meaningful number of independent Transparency Services economically
plausible. Verifiers SHOULD require Receipts from more than one Transparency
Service where the threat model includes collusion between the producer and a
service operator.

**Counted Receipts.** Take two verifiers configured with the same n
Transparency Services, each requiring counted Receipts ({{counting}}) from q
distinct services. The services whose Receipts they count overlap in at
least 2q - n. Each of those, if it applies its policy and keeps its state,
holds one state per log identity, because the check and the state update are
one atomic step ({{registration}}). Showing the two verifiers incompatible
histories of one log identity therefore takes at least max(0, 2q - n)
colluding services. Two verifiers that accept a checkpoint and its successor
within the freshness window hold different, compatible histories, which
takes no collusion.

That bound is a number of services. It is a number of operators only when
the n services have n different operators, none of them the producer. An
operator that runs several of the services can supply all of their Receipts
alone: with q = n = 3 and one operator running all three, that operator
alone can show two histories; with n = 4, q = 3 and one operator running two
of the services, one colluding operator is enough. A verifier that wants a
bound in operators treats the services of one operator as one service
({{counting}}). That bound holds only if the services counted as one keep
one state per log identity between them. Otherwise the grouping only stops
one operator from supplying several of the counted Receipts, and gives no
bound in operators. This document gives a verifier no way to check that
services share that state. The bound is zero unless 2q is greater than n,
and it says nothing about verifiers that rely on different sets of services.
It does not protect a
verifier that sees a log for the first time from being shown a fork, unless
verifiers compare the (`log_size`, `commitment`) pairs they accepted; this
document does not specify that exchange.

**Log identity.** Continuity is enforced per (`iss`, `sub`). A producer that
changes `sub` between checkpoints, or registers a checkpoint under a new log
identity, starts a new history at every Transparency Service. A verifier
SHOULD treat a log identity that first appears at a service with
`prev_size` greater than 0 as a log whose earlier history that service did
not check.

**Declared sizes.** The MMR profile notes that a consistency proof does not
by itself fix tree-size-2. A checkpoint signs `log_size` in its payload and
step 8 of {{checkpoint-checks}} requires the proof's tree-size-2 to equal it,
so a presenter cannot choose the size a verifier records.

**Backdating.** An entry can be created with any internal timestamp, but its
position in the log bounds its creation time from above by the first
registered checkpoint covering it. The backdating window is therefore the
declared cadence plus registration latency. Producers wanting a smaller window
declare a shorter cadence.

**Key compromise.** A stolen signing key permits forged future checkpoints
but cannot rewrite history already registered: a forged checkpoint
inconsistent with a registered predecessor fails the Consistency Registration
Policy. Each Transparency Service's append-only log retains every registered
checkpoint, which is part of the security function.

**Keys received at registration.** A Transparency Service whose
Registration Policy authorizes the key received in the `Checkpoint-Key`
field with a log identity's first registration ({{checkpoint-key}}) binds
that identity, at that service, to whichever key registers first. Anyone can
register first under a chosen (`iss`, `sub`) with a key of their own; the
legitimate producer's checkpoints for that identity are then refused at
that service as signed by another key. Such a binding shows that later
checkpoints registered there were signed with the same key as the first,
until a change of key its Registration Policy authorizes, and nothing about
who holds the key. A relying party authenticates the producer with the key it trusts for
the log identity: {{counting}} counts Receipts only for a checkpoint that
passes {{checkpoint-checks}} under that key, so a Receipt for a checkpoint
an impostor registered is not counted. A service that must authenticate
producers authorizes their keys by other means, such as its configuration.

**Signature algorithm.** A checkpoint signed with Ed25519 can be forged by
an attacker able to compute discrete logarithms, which a cryptographically
relevant quantum computer could do; one signed with ML-DSA is not exposed to
that attack. A verifier that still accepts Ed25519 for a log accepts
checkpoints such an attacker could forge, so a verifier SHOULD stop
accepting Ed25519 for a log once its producer has moved the log to ML-DSA
({{signature}}). Registered checkpoints keep their registration-time
evidence only to the extent the Transparency Service's own Receipt algorithm
holds, which re-anchoring addresses ({{signature}}). The verifier checks of
{{signature}} reject an `alg` that does not fit the key, a key whose
parameters do not fit its `alg`, and a signature of the wrong length before
any signature is computed.

**Cryptographic agility.** {{signature}} sets the signature algorithm, and the
log's hash is MMR_SHA256, or MMR_SHA384 under the CNSA 2.0 profile
({{log-structure}}). The node value size, and therefore the commitment length
rule of {{checkpoint-checks}}, follows from the hash. A verifier that checked
a consistency proof without fixing the log's hash could be left holding
peaks computed with two hashes
({{Section 12.4 of I-D.ietf-scitt-receipts-mmr-profile}}). Fixing the hash
per log, and checking the size of every node value, prevents that. A log
using another verifiable data structure algorithm registered for the MMR
profile in the future would need a profile naming it; this document does not
define one.

# Privacy Considerations

A checkpoint reveals the log's size and cadence and nothing else; entries
are digests, and content never leaves the producer. Deployments for which
entry *count* is sensitive MAY pad with reserved entries; this document does
not define a padding scheme. The privacy considerations of
{{I-D.ietf-scitt-receipts-mmr-profile}} on low-entropy leaf pre-images apply
to entries: an entry that is the digest of a guessable record can be
confirmed by anyone who obtains an inclusion proof for it.

A Receipt issued under {{receipt-requirements}} discloses the time the
checkpoint was registered. Its `checkpoint` digest lets anyone who holds
Receipts from different Transparency Services tell that they are for the
same checkpoint.

# IANA Considerations

## COSE Header Parameter {#iana-continuity}

IANA is requested to register the following in the "COSE Header Parameters"
registry {{RFC9052}}:

Name:
: `cll-continuity`

Label:
: TBD1

Value Type:
: array

Value Registry:
: none

Description:
: continuity assertion of a Transparency Service for a checkpoint
  ({{receipt-requirements}} of this document)

Reference:
: this document

## HTTP Field Name {#iana-checkpoint-key}

IANA is requested to register the following in the "Hypertext Transfer
Protocol (HTTP) Field Name Registry" ({{Section 16.3.1 of RFC9110}}):

Field Name:
: `Checkpoint-Key`

Status:
: permanent

Structured Type:
: (none; the field is not a Structured Field)

Reference:
: {{checkpoint-key}} of this document

Comments:
: the public key of an ML-DSA checkpoint, sent with its registration

## Artifact Type Declaration for Payload Binding

This section declares, for use with
{{I-D.mih-sokolov-scitt-payload-binding}}, the digest context of the
`cll-checkpoint` artifact type. It is a declaration by the owning
specification, not an IANA registration.

Artifact type:
: `cll-checkpoint`

Digest context:
: the log state a checkpoint commits to.

Canonicalization algorithm:
: `as-transmitted`.

Byte-boundary selector:
: the value of the `commitment` claim of a checkpoint ({{commitment}} of this
  document): the accumulator at `log_size`, which
  {{I-D.ietf-scitt-receipts-mmr-profile}} names the detached payload of a
  Receipt of consistency.

Hash function and representation:
: SHA-256; 64-character lowercase hexadecimal, as the `as-transmitted`
  registration fixes, for an MMR_SHA256 and an MMR_SHA384 log alike. The
  selected bytes are the commitment of either size ({{commitment}}); the
  digest names them for payload binding and is not a value of the log.

Composite:
: no. The commitment embeds no other artifact type's payload bytes;
  `prev_commitment` refers to the previous log state by value, not by
  digest reference.

The test vectors {{CLL-VECTORS}} give this digest for every log size of the
example log (`commitment_sha256`), and {{MMR-SHA384-VECTORS}} gives it for
the MMR_SHA384 log.

--- back

# Changes since -06
{:removeinrfc="true"}

* {{stored-receipt}} names the members of a Receipt kept as JSON.
* {{checkpoint}} names the checkpoint's content type, and the one a later
  checkpoint form states.

# Changes since -05
{:removeinrfc="true"}

* -05 said that the MMR profile registers MMR_SHA384; its posted -01 does not,
  and {{log-structure}} now says so.

* {{signature}} requires strict Ed25519 verification for -19 and -8, and
  {{security}} gives the reason.

* `iss` and `sub` are non-empty, and a verifier does not reject a checkpoint
  for the characters in them and compares them byte for byte.

* A verifier that reads the form of -01 does so outside this document.

* {{checkpoint}} states the size, nesting and item limits a verifier accepts
  and a producer keeps within.

* {{checkpoint}} restricts `issued_at` to upper-case `T` and `Z` with no leap
  second, and requires a producer, and anyone who adds to the unprotected
  header, to encode a checkpoint with definite lengths and in preferred
  serialization, and a verifier to reject one that is not.

# Changes since -04
{:removeinrfc="true"}

* The SCITT Reference APIs are now {{RFC10103}}, and the normative reference
  names the RFC.

* {{security}}, "Counted Receipts": the bound in operators that a verifier
  gets by treating one operator's services as one service now holds only if
  those services keep one state per log identity between them, and the
  document says that a verifier has no way to check this. -04 stated the
  bound without the condition.

* {{checkpoint-key}} defines the `Checkpoint-Key` HTTP request header field,
  with which a producer registering an ML-DSA checkpoint over HTTP sends its
  public key, and how a Transparency Service checks it: one field line,
  unpadded base64url of the key, length and thumbprint checked against `alg`
  and `kid`, never with Ed25519, and never read for a resubmission. The field
  supplies a key; the service's Registration Policy decides whether the key
  is trusted for the log identity, and {{security}} describes first-use
  acceptance. This document requests the field's registration in the HTTP
  Field Name Registry.
  -04 left the key's discovery entirely outside the document.

* {{checkpoint}} states the map key rule for every map in the checkpoint: the
  protected and unprotected header maps, the CWT_Claims map, the payload and any
  map nested within them, an ignored claim's value included, have only integer
  or text-string keys and repeat none; the payload's own keys are text strings;
  check 2 of {{checkpoint-checks}} includes the rule. -04 said only that the
  payload has text-string keys.

* The CNSA 2.0 profile of {{signature}} uses MMR_SHA384 as the log's hash
  ({{log-structure}}); this document makes no registration for it. Entries,
  node values and commitments of such a log are 48 bytes per value, checks 4
  and 8 of {{checkpoint-checks}} use that size, and a log never mixes the two
  hashes. MMR_SHA256 stays the default, and every MMR_SHA256 checkpoint
  outside the CNSA 2.0 profile is unchanged. The -04 statement that it defines checkpoints for MMR_SHA256
  logs only, and that under the CNSA 2.0 profile the log's node values and
  commitment are SHA-256 values, is replaced: the CNSA 2.0 profile fixes
  SHA-384 as the log's hash, and every other log stays SHA-256. A CNSA 2.0
  checkpoint over an MMR_SHA256 log, which -04 allowed, is rejected under this
  revision. Such a log cannot continue under the profile; the producer starts
  a new log. The payload-binding declaration covers MMR_SHA384 logs, with the
  same SHA-256 digest.
* Added MMR_SHA384 vectors {{MMR-SHA384-VECTORS}}; the checkpoint signature
  vectors {{CLL03-SIG-VECTORS}} sign CNSA 2.0 checkpoints over an MMR_SHA384
  log.

# Changes since -03
{:removeinrfc="true"}

* {{registration}} states what a Transparency Service applying a Consistency
  Registration Policy does with a resubmission, a Signed Statement whose
  protected header, payload and signature are identical byte for byte to
  those of one it already registered for the log identity (for example, a
  producer retrying after it lost the response): it does not treat it as log
  mutation, does not check or register it again or change its state, and
  SHOULD answer with the Receipt of the earlier registration or the means to
  obtain it, and otherwise MUST refuse it as a duplicate, never as log
  mutation. Under -03, such a retry was refused as log mutation once the
  state had advanced, and registered a second time when the log had not
  grown. Deciding whether a checkpoint is a resubmission is part of the
  atomic step per log identity. Any other checkpoint is checked against the
  held state as before.
* {{receipt-requirements}}: a Transparency Service applying a Consistency
  Registration Policy MUST put a registration time (`iat`) in the protected
  header of the Receipt, and a `cll-continuity` assertion naming the
  checkpoint when it checked continuity or registered a first checkpoint. -03
  said a Receipt proves the time of registration only if it carries a signed
  time claim, and left continuity to knowledge of the service's policy.
* {{counting}}: which Receipts a verifier relying on continuity counts: one
  per Transparency Service known to apply the policy, with an assertion for
  the checkpoint presented and a registration time that is fresh against a
  capped cadence. New security consideration on counted Receipts.
* {{receipt-requirements}}: the Receipt returned for a resubmission keeps
  its registration time and assertion. A checkpoint already registered and
  signed again is checked and registered like any other, and its Receipt
  carries no `cll-continuity`.
* {{iana-continuity}} requests a COSE header parameter. -03 made no IANA
  request. The abstract no longer says the document changes nothing about
  Receipts.

# Changes since -02
{:removeinrfc="true"}

* {{registration}} names the registration endpoint of the SCITT Reference
  APIs (`POST /entries`) as the interoperable transport for registering a
  checkpoint: a producer SHOULD support it and MAY support others, and a
  Transparency Service applying a Consistency Registration Policy SHOULD
  accept it. -02 said only "by any transport the Transparency Service
  accepts". The transport changes nothing about the checks, the continuity
  check, or the meaning of the Receipt.
* Added the SCITT Reference APIs Internet-Draft as a normative reference.
* {{registration}}: under a Consistency Registration Policy, reading the
  state, the check, registration and the state update are one atomic step per
  log identity, with no Receipt before they are committed. -02 did not say
  how concurrent submissions are handled.

Wire change (a break from -02 for producers and verifiers):

* The leaf value is the `leaf_value` of
  {{I-D.ietf-scitt-receipts-mmr-profile}} -01 with entry-digest = the entry
  and empty ts-leaf-data: `SHA-256(0x00 || pos || SHA-256("") || entry)`,
  73 bytes of pre-image. -02 specified `SHA-256(0x00 || entry)`, 33 bytes,
  which the profile then left to the application. Every leaf value, and
  every node value above it, changes; tree sizes, the accumulator encoding,
  the consistency proof, the checkpoint claims and the checkpoint checks do
  not. A log begun under -02 cannot be continued under -03 with leaves that
  verify under one rule.
* {{signature}} sets the checkpoint signature algorithms: a verifier MUST
  verify Ed25519 (-19, and -8 with an Ed25519 key), ML-DSA-65 (-49) and
  ML-DSA-87 (-50); a signer SHOULD use ML-DSA-65; the signature length
  follows `alg`; `kid` is the raw key for OKP and the SHA-256 COSE Key
  Thumbprint for AKP; and a CNSA 2.0 profile uses ML-DSA-87 with a SHA-384
  thumbprint. -02 defined no signature algorithm. A checkpoint signed with
  Ed25519 and a raw-key `kid` verifies as before; a verifier that supports
  Ed25519 only rejects an ML-DSA checkpoint.

Other changes:

* Cite {{I-D.ietf-scitt-receipts-mmr-profile}} -01, the working group
  revision, in place of draft-bryce-cose-receipts-mmr-profile-03 and its
  editors' copy, which -01 supersedes.
* {{log-structure}} states both application inputs of `leaf_value`;
  {{verification}} states that a verifier computes the leaf value itself;
  new security consideration on leaf and interior values.
* An inclusion proof follows {{Section 5 of
  I-D.ietf-scitt-receipts-mmr-profile}}; for a CLL leaf it never carries
  ts-leaf-data.
* {{signature}} cites the cross-algorithm re-anchoring of
  {{I-D.mih-scitt-agent-action-capsule}} for checkpoints registered under an
  algorithm that no longer holds, and a new security consideration on the
  signature algorithm.
* Added {{RFC9053}}, {{RFC9679}} and {{RFC9964}} as normative references,
  moved {{RFC9864}} to normative, and added {{CNSA2}}.
* New checkpoint signature vectors {{CLL03-SIG-VECTORS}}.
* New leaf and root vectors {{MMR01-VECTORS}}. The checkpoint vectors
  {{CLL-VECTORS}} still exercise every check of {{checkpoint-checks}}; their
  node values are -02 node values.

# Changes since -01
{:removeinrfc="true"}

Wire changes (each is a break from -01 for producers and verifiers):

* `commitment` and `prev_commitment` are the accumulator's node values
  concatenated in descending height order, the encoding the MMR profile's
  editors' copy specifies for the payload of a Receipt of consistency. -01
  said "canonical-CBOR-encoded exactly as the commitment object" of the
  profile, which no published revision of the profile defines. A
  verifier reading -01 checkpoints sees a CBOR array of byte strings.
* `log_size` and `prev_size` are stated to be MMR tree sizes (node counts),
  matching the profile's tree size and what every known implementation
  already writes. -01 described `log_size` as the number of entries. Added
  the OPTIONAL `leaf_count` claim for the entry count.
* Added the `consistency_proof` claim, carrying the MMR profile's
  `consistency-proof`, REQUIRED when the log grew since a previous
  checkpoint. -01 required the proof to be "made available" without saying
  how.
* `sub` is the log and MUST be the same in every checkpoint of a log, per
  {{Section 6.3 of RFC9943}}. A `sub` that varies per checkpoint defeats
  continuity.

Other changes:

* New {{log-structure}}: a CLL is an MMR_SHA256 MMR; the leaf value is
  `SHA-256(0x00 || entry)` with a 32-byte entry.
* New {{checkpoint-checks}}: the complete list of checks on one checkpoint,
  including a checkpoint where the log did not grow.
* {{registration}} states what a Consistency Registration Policy checks, and
  what a service does with a log identity it has not seen.
* New {{relationship}}: the division of labor with the MMR profile, a
  checkpoint compared with a Receipt of consistency, what a checkpoint does
  and does not establish, and the path to full Registration.
* Aligned terminology with {{RFC9943}}. Removed the "Witness" definition.
  The role is now a Transparency Service that registers checkpoints under a
  Consistency Registration Policy; added {{scitt-terms}}. Stated that a
  Receipt proves inclusion (and the time of registration only if it carries
  a signed time claim), not agreement, and carries no continuity meaning of
  its own. Replaced the multiple-witness text with registering the same
  checkpoint with more than one Transparency Service
  ({{Section 6.3 of RFC9943}}).
* Removed the direct checkpoint countersignature form (RFC 9338), the "Stub
  Countersignatures — Future Work" section, and the IANA sentence
  forecasting a COSE header parameter for stub countersignatures.
* Removed the SHOULD that each checkpoint holder retain every checkpoint: a
  Transparency Service's append-only log already retains every registered
  checkpoint.
* Added the `cll-checkpoint` artifact type declaration for payload binding,
  moved here from the payload-binding provisional registry.
* Added Implementation Status, Privacy Considerations, and security
  considerations on log identity, declared sizes, and the signature
  algorithm.
* New test vectors {{CLL-VECTORS}}.

# Changes since -00
{:removeinrfc="true"}

* Clarified the commitment representation: named the bagged-root fold as an
  explicit, non-wire, implementation-internal alternative to the peak-list
  commitment, and stated the peak-list encoding as the required wire form.
* Downgraded the stub countersignature section (removed in -02) from a
  normatively-specified mechanism to a Future Work note, and removed the
  corresponding IANA registration request.
* No checkpoint claim names were renamed.

# Acknowledgments
{:numbered="false"}

The Merkle Mountain Range structure and its COSE proof formats are the work
of the authors of {{I-D.ietf-scitt-receipts-mmr-profile}}; this document
exists because that structure makes streaming local commitment practical.
