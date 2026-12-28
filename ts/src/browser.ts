// Browser condition: the MMR substrate and checkpoint verification. Storage,
// checkpoint signing, witnesses and runners require Node.
import {
  MmrTree as CoreMmrTree,
  commitmentObject,
  consistencyProof,
  inclusionProof,
  leafCount,
  rangeProof,
  rootFromPeaks as coreRootFromPeaks,
  verifyConsistency as coreVerifyConsistency,
  verifyHexInclusion as coreVerifyHexInclusion,
  verifyInclusionValue as coreVerifyInclusionValue,
  verifyRange as coreVerifyRange,
  type MmrConsistencyProof,
  type MmrHash,
  type MmrInclusionProof,
  type MmrRangeProof,
  type MmrStructuredConsistencyProof,
  type MmrTreeOptions,
} from "./mmr.js";
import type { LeafFormat } from "./profile01.js";
import {
  checkpointMetadataWith,
  earlierFormCheckpointMetadataWith,
  verifyEarlierFormCheckpointWith,
  checkpointOutcomeDetailWith,
  checkpointOutcomeWith,
  checkpointRejectionFieldWith,
  verifyCheckpointWith,
  type CheckpointCrypto,
  type CheckpointMetadata,
  type CheckpointOutcome,
  type CheckpointOutcomeDetail,
} from "./checkpoint-verify.js";
export { EARLIER_FORM_SENTENCE } from "./checkpoint-verify.js";
import type { TrustedKey } from "./signature.js";
import { verifyEd25519 } from "./ed25519.js";
import { sha256 } from "./sha256.js";

const join = (...parts: readonly Uint8Array[]): Uint8Array => {
  const value = new Uint8Array(
    parts.reduce((length, part) => length + part.length, 0),
  );
  let offset = 0;
  for (const part of parts) {
    value.set(part, offset);
    offset += part.length;
  }
  return value;
};
type Subtle = {
  digest(algorithm: "SHA-256", data: Uint8Array): Promise<ArrayBuffer>;
};
// WebCrypto's digest where the page has it; SubtleCrypto exists only in a
// secure context, so a page in a non-secure or opaque origin (an http: or
// data: page, some apps' attachment viewers) hashes with the plain
// implementation instead. Both are SHA-256.
const hash: MmrHash = async (...parts) => {
  const subtle = (globalThis as { crypto?: { subtle?: Subtle } }).crypto
    ?.subtle;
  return typeof subtle?.digest === "function"
    ? new Uint8Array(await subtle.digest("SHA-256", join(...parts)))
    : sha256(join(...parts));
};

export {
  commitmentObject,
  consistencyProof,
  inclusionProof,
  leafCount,
  rangeProof,
};
export type {
  MmrConsistencyProof,
  MmrHash,
  MmrInclusionProof,
  MmrRangeProof,
  MmrStructuredConsistencyProof,
  MmrTreeOptions,
};
export class MmrTree extends CoreMmrTree {
  public constructor(
    nodes: readonly Uint8Array[] = [],
    options: MmrTreeOptions = {},
  ) {
    super(hash, nodes, options);
  }
}
export const rootFromPeaks = (peaks: readonly Uint8Array[]) =>
  coreRootFromPeaks(hash, peaks);
/**
 * `leafFormat` is the format the log was written with (`tree.leafFormat`) and
 * has no default: a call that names none rejects with MissingLeafFormatError.
 */
export const verifyInclusionValue = (
  root: Uint8Array,
  size: bigint,
  leafIndex: bigint,
  value: Uint8Array,
  proof: readonly Uint8Array[],
  leafFormat: LeafFormat,
) =>
  coreVerifyInclusionValue(
    hash,
    root,
    size,
    leafIndex,
    value,
    proof,
    leafFormat,
  );
/**
 * `leafFormat` is the format the log was written with (`tree.leafFormat`) and
 * has no default: a call that names none rejects with MissingLeafFormatError.
 */
export const verifyHexInclusion = (
  root: Uint8Array,
  size: bigint,
  leafIndex: bigint,
  identity: string,
  proof: readonly Uint8Array[],
  leafFormat: LeafFormat,
) =>
  coreVerifyHexInclusion(
    hash,
    root,
    size,
    leafIndex,
    identity,
    proof,
    leafFormat,
  );
export const verifyConsistency = (
  oldRoot: Uint8Array,
  newRoot: Uint8Array,
  proof: MmrConsistencyProof,
) => coreVerifyConsistency(hash, oldRoot, newRoot, proof);
/**
 * `leafFormat` is the format the log was written with (`tree.leafFormat`) and
 * has no default: a call that names none rejects with MissingLeafFormatError.
 */
export const verifyRange = (
  root: Uint8Array,
  size: bigint,
  fromIndex: bigint,
  toIndex: bigint,
  bodyDigests: readonly Uint8Array[],
  proof: MmrRangeProof,
  leafFormat: LeafFormat,
) =>
  coreVerifyRange(
    hash,
    root,
    size,
    fromIndex,
    toIndex,
    bodyDigests,
    proof,
    leafFormat,
  );

export {
  DEFAULT_LEAF_FORMAT,
  MAX_PEAK_HEIGHT,
  cllLeaf,
  decodeInclusionProof,
  detectLeafFormat,
  encodeInclusionProof,
  includedPeak,
  leafValue,
  requireLeafFormat,
  type InclusionProofContent,
  type LeafFormat,
} from "./profile01.js";
export { HashFailureError, MissingLeafFormatError } from "./errors.js";
export { CHECKPOINT_CONTENT_TYPE } from "./checkpoint-verify.js";
export { verifyEd25519 } from "./ed25519.js";
export { verifyWire02Checkpoint } from "./wire02.js";
export type { Wire02Checkpoint } from "./wire02.js";
export type { SignatureProfile } from "./signature.js";
export type {
  CheckpointMetadata,
  CheckpointOutcome,
  CheckpointOutcomeDetail,
  TrustedKey,
};
const checkpointCrypto: CheckpointCrypto = {
  hash,
  verifyEd25519: async (publicKey, message, signature) =>
    verifyEd25519(publicKey, message, signature),
};
/** Name `issued_at` when it alone failed its format and the signature verifies. */
export const checkpointRejectionField = (
  cose: Uint8Array,
): Promise<"issued_at" | undefined> =>
  checkpointRejectionFieldWith(checkpointCrypto, cose);
// A value that is not a list trusts nothing.
const keyList = (
  trustedKeys: readonly TrustedKey[] | undefined,
): readonly TrustedKey[] | undefined =>
  trustedKeys === undefined || Array.isArray(trustedKeys) ? trustedKeys : [];
/**
 * Without `trustedKeys`, an Ed25519 statement verifies under its own `kid` and
 * an ML-DSA statement does not verify. With them it verifies only under a key
 * trusted for its log (Ed25519, ML-DSA-65 or ML-DSA-87), and an empty list
 * trusts nothing.
 */
export const verifyCheckpoint = (
  cose: Uint8Array,
  trustedKeys?: readonly TrustedKey[],
): Promise<boolean> =>
  verifyCheckpointWith(checkpointCrypto, cose, keyList(trustedKeys));
/** Return linkage metadata only after the complete checkpoint validates. */
export const checkpointMetadata = (
  cose: Uint8Array,
  trustedKeys?: readonly TrustedKey[],
): Promise<CheckpointMetadata | undefined> =>
  checkpointMetadataWith(checkpointCrypto, cose, keyList(trustedKeys));
/** The named read of a stored draft -01 checkpoint, outside draft -06. */
export const verifyEarlierFormCheckpoint = (
  cose: Uint8Array,
  trustedKeys?: readonly TrustedKey[],
): Promise<boolean> =>
  verifyEarlierFormCheckpointWith(checkpointCrypto, cose, keyList(trustedKeys));
/** `checkpointMetadata` as the named read of the draft -01 form. */
export const earlierFormCheckpointMetadata = (
  cose: Uint8Array,
  trustedKeys?: readonly TrustedKey[],
): Promise<CheckpointMetadata | undefined> =>
  earlierFormCheckpointMetadataWith(
    checkpointCrypto,
    cose,
    keyList(trustedKeys),
  );
/**
 * Why a checkpoint does or does not verify: `verified`, `no-covering-key`,
 * `signature-invalid`, `malformed`, `earlier-form` or
 * `claims-not-deterministic`, as in the
 * Node entry. Without
 * `trustedKeys` a readable ML-DSA statement is `no-covering-key`.
 */
export const checkpointOutcome = (
  cose: Uint8Array,
  trustedKeys?: readonly TrustedKey[],
): Promise<CheckpointOutcome> =>
  checkpointOutcomeWith(checkpointCrypto, cose, keyList(trustedKeys));

/**
 * `checkpointOutcome`, with `rust020Order`: whether a
 * `claims-not-deterministic` statement's claim order is one the Rust 0.2.0
 * writer produced. It does not show which software wrote the statement.
 */
export const checkpointOutcomeDetail = (
  cose: Uint8Array,
  trustedKeys?: readonly TrustedKey[],
): Promise<CheckpointOutcomeDetail> =>
  checkpointOutcomeDetailWith(checkpointCrypto, cose, keyList(trustedKeys));
