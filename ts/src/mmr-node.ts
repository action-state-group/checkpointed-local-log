import { createHash } from "node:crypto";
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

const hash: MmrHash = async (...parts) =>
  createHash("sha256").update(Buffer.concat(parts)).digest();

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
