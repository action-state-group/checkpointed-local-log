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
} from "./mmr.js";
import {
  checkpointMetadataWith,
  checkpointOutcomeWith,
  checkpointRejectionFieldWith,
  verifyCheckpointWith,
  type CheckpointCrypto,
  type CheckpointMetadata,
  type CheckpointOutcome,
} from "./checkpoint-verify.js";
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
};
export class MmrTree extends CoreMmrTree {
  public constructor(nodes: readonly Uint8Array[] = []) {
    super(hash, nodes);
  }
}
export const rootFromPeaks = (peaks: readonly Uint8Array[]) =>
  coreRootFromPeaks(hash, peaks);
export const verifyInclusionValue = (
  root: Uint8Array,
  size: bigint,
  leafIndex: bigint,
  value: Uint8Array,
  proof: readonly Uint8Array[],
) => coreVerifyInclusionValue(hash, root, size, leafIndex, value, proof);
export const verifyHexInclusion = (
  root: Uint8Array,
  size: bigint,
  leafIndex: bigint,
  identity: string,
  proof: readonly Uint8Array[],
) => coreVerifyHexInclusion(hash, root, size, leafIndex, identity, proof);
export const verifyConsistency = (
  oldRoot: Uint8Array,
  newRoot: Uint8Array,
  proof: MmrConsistencyProof,
) => coreVerifyConsistency(hash, oldRoot, newRoot, proof);
export const verifyRange = (
  root: Uint8Array,
  size: bigint,
  fromIndex: bigint,
  toIndex: bigint,
  bodyDigests: readonly Uint8Array[],
  proof: MmrRangeProof,
) => coreVerifyRange(hash, root, size, fromIndex, toIndex, bodyDigests, proof);

export {
  MAX_PEAK_HEIGHT,
  decodeInclusionProof,
  encodeInclusionProof,
  includedPeak,
  leafValue,
  type InclusionProofContent,
} from "./profile01.js";
export { CHECKPOINT_CONTENT_TYPE } from "./checkpoint-verify.js";
export { verifyWire02Checkpoint } from "./wire02.js";
export type { Wire02Checkpoint } from "./wire02.js";
export type { CheckpointMetadata, CheckpointOutcome, TrustedKey };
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
// This entry verifies under Ed25519 keys only: any other key covers nothing,
// and a value that is not a list trusts nothing.
const ed25519Keys = (
  trustedKeys: readonly TrustedKey[] | undefined,
): readonly TrustedKey[] | undefined => {
  if (trustedKeys === undefined) return undefined;
  return Array.isArray(trustedKeys)
    ? (trustedKeys as readonly TrustedKey[]).filter(
        ({ publicKey }) => publicKey.length === 32,
      )
    : [];
};
// `statements.map(verifyCheckpoint)` passes the index and the array after the
// statement: that call gives no key list.
const isMapCall = (
  cose: Uint8Array,
  second: unknown,
  rest: readonly unknown[],
): boolean => {
  const [array] = rest;
  return (
    typeof second === "number" && Array.isArray(array) && array[second] === cose
  );
};
/**
 * Without `trustedKeys`, an Ed25519 statement verifies under its own `kid`.
 * With them it verifies only under an Ed25519 key trusted for its log, and an
 * empty list trusts nothing.
 */
export const verifyCheckpoint: (
  cose: Uint8Array,
  trustedKeys?: readonly TrustedKey[],
) => Promise<boolean> = (
  cose: Uint8Array,
  trustedKeys?: readonly TrustedKey[],
  ...rest: unknown[]
) =>
  verifyCheckpointWith(
    checkpointCrypto,
    cose,
    isMapCall(cose, trustedKeys, rest) ? undefined : ed25519Keys(trustedKeys),
  );
/** Return linkage metadata only after the complete checkpoint validates. */
export const checkpointMetadata: (
  cose: Uint8Array,
  trustedKeys?: readonly TrustedKey[],
) => Promise<CheckpointMetadata | undefined> = (
  cose: Uint8Array,
  trustedKeys?: readonly TrustedKey[],
  ...rest: unknown[]
) =>
  checkpointMetadataWith(
    checkpointCrypto,
    cose,
    isMapCall(cose, trustedKeys, rest) ? undefined : ed25519Keys(trustedKeys),
  );
/**
 * Why a checkpoint does or does not verify: `verified`, `no-covering-key`,
 * `signature-invalid` or `malformed`. This entry takes Ed25519 keys only, so a
 * readable ML-DSA statement is always `no-covering-key` here.
 */
export const checkpointOutcome = (
  cose: Uint8Array,
  trustedKeys?: readonly TrustedKey[],
): Promise<CheckpointOutcome> =>
  checkpointOutcomeWith(checkpointCrypto, cose, ed25519Keys(trustedKeys));
