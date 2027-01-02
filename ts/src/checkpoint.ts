import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { keyId as coseKeyId } from "./signature.js";
import {
  createHash,
  createPrivateKey,
  createPublicKey,
  sign as edSign,
} from "node:crypto";
import { canonicalJson } from "./canonical-json.js";
import { guardHash } from "./errors.js";
import {
  checkpointMetadataWith,
  earlierFormCheckpointMetadataWith,
  verifyEarlierFormCheckpointWith,
  checkpointOutcomeDetailWith,
  checkpointOutcomeWith,
  encodeCanonical,
  formatTime,
  checkpointRejectionFieldWith,
  peakCount,
  verifyCheckpointWith,
  type CheckpointCrypto,
  type CheckpointMetadata,
  type CheckpointOutcome,
  type CheckpointOutcomeDetail,
} from "./checkpoint-verify.js";
import type { TrustedKey } from "./signature.js";
import { verifyEd25519 } from "./ed25519.js";
import { rootFromPeaks } from "./mmr-node.js";
import { commitmentObject, coveredPeaks } from "./mmr.js";
import {
  CllError,
  limits,
  validateIdentifier,
  type CheckpointSigningIdentity,
  type MlDsa65SigningIdentity,
} from "./types.js";

export {
  CHECKPOINT_CONTENT_TYPE,
  EARLIER_FORM_SENTENCE,
  type CheckpointMetadata,
  type CheckpointOutcome,
  type CheckpointOutcomeDetail,
} from "./checkpoint-verify.js";
export interface ConsistencyProof {
  readonly sizeA: bigint;
  readonly sizeB: bigint;
  readonly oldPeaks: readonly Uint8Array[];
  readonly witness: readonly (readonly Uint8Array[])[];
  readonly newPeaks: readonly Uint8Array[];
}
export interface CheckpointInput {
  readonly logId: string;
  readonly mmrSize: bigint;
  readonly peaks: readonly Uint8Array[];
  readonly previousSize: bigint;
  readonly previousPeaks: readonly Uint8Array[];
  readonly timestamp: Date | string;
  readonly identity: CheckpointSigningIdentity;
  readonly consistencyProof?: ConsistencyProof;
  readonly cadence?: number;
  /**
   * Write the draft -01 claim form (each commitment a CBOR array of peaks, the
   * consistency proof a map) instead of the -04 form, as Python's
   * `checkpoint_to_cose(..., legacy=True)` does. The claims differ, and an
   * Ed25519 statement names EdDSA (-8) instead of -19.
   */
  readonly legacy?: boolean;
}
/** `CheckpointInput` whose signer may be an ML-DSA-65 identity. */
export type SignCheckpointInput = Omit<CheckpointInput, "identity"> & {
  readonly identity: CheckpointSigningIdentity | MlDsa65SigningIdentity;
};
export interface SignedCheckpoint {
  readonly json: Uint8Array;
  readonly cose: Uint8Array;
  readonly digest: string;
  readonly logId: string;
  readonly mmrSize: bigint;
  readonly root: string;
  readonly previousSize: bigint;
  readonly previousRoot: string;
  readonly keyId: string;
  readonly timestamp: string;
}
export interface CheckpointProjectionInput {
  readonly logId: string;
  readonly mmrSize: bigint | number;
  readonly peaks: readonly Uint8Array[];
  readonly previousSize: bigint | number;
  readonly previousPeaks: readonly Uint8Array[];
  readonly keyId: string;
  readonly timestamp: string;
}

const ed25519Pkcs8Prefix = Buffer.from(
  "302e020100300506032b657004220420",
  "hex",
);

/** Create an Ed25519 checkpoint signer from a 32-byte seed. */
export function createCheckpointIdentity(
  seed: Uint8Array,
): CheckpointSigningIdentity {
  if (seed.length !== 32) throw new TypeError("Ed25519 seed must be 32 bytes");
  const privateKey = createPrivateKey({
    key: Buffer.concat([ed25519Pkcs8Prefix, seed]),
    format: "der",
    type: "pkcs8",
  });
  const der = createPublicKey(privateKey).export({
    format: "der",
    type: "spki",
  });
  return Object.freeze({
    privateKey,
    publicKey: Uint8Array.from(der.subarray(der.length - 32)),
  });
}

/** Create an ML-DSA-65 checkpoint signer from a 32-byte seed. */
export function createMlDsa65CheckpointIdentity(
  seed: Uint8Array,
): MlDsa65SigningIdentity {
  if (seed.length !== 32)
    throw new TypeError("ML-DSA-65 seed must be 32 bytes");
  const { secretKey, publicKey } = ml_dsa65.keygen(seed);
  return Object.freeze({ secretKey, publicKey });
}

const taggedSign1 = (items: unknown[]): Uint8Array =>
  Buffer.concat([Uint8Array.of(0xd2), encodeCanonical(items)]);
// The draft -04 commitment: the peaks concatenated, tallest first.
// With `legacy`, the draft -01 commitment: a CBOR array of the peaks.
const commitment = (
  peaks: readonly Uint8Array[],
  legacy = false,
): Uint8Array => {
  if (peaks.some((peak) => peak.length !== 32))
    throw new CllError("invalid", "checkpoint peak must be 32 bytes");
  return legacy ? commitmentObject(peaks) : Buffer.concat(peaks);
};
// The draft -01 consistency_proof: a map of the proof's fields. It repeats
// both peak lists, so they must be the checkpoint's own: a proof naming other
// peaks would sign a statement no verifier accepts.
const samePeaks = (
  a: readonly Uint8Array[],
  b: readonly Uint8Array[],
): boolean => {
  if (a.length !== b.length) return false;
  // An indexed loop: every() skips the holes of a sparse array.
  for (let i = 0; i < a.length; i++) {
    const left = a[i];
    if (!(left instanceof Uint8Array) || Buffer.compare(left, b[i]!) !== 0)
      return false;
  }
  return true;
};
const proofMap01 = (
  proof: ConsistencyProof,
  peaks: readonly Uint8Array[],
  previousPeaks: readonly Uint8Array[],
): Map<string, unknown> => {
  if (
    !samePeaks(proof.oldPeaks, previousPeaks) ||
    !samePeaks(proof.newPeaks, peaks)
  )
    throw new CllError(
      "invalid",
      "consistency proof peaks are not the checkpoint's own peaks",
    );
  return new Map<string, unknown>([
    ["size_a", Number(proof.sizeA)],
    ["size_b", Number(proof.sizeB)],
    ["old_peaks", proof.oldPeaks],
    ["witness", proof.witness],
    ["new_peaks", proof.newPeaks],
  ]);
};
// The draft -04 consistency_proof: a byte string holding
// [size-1, size-2, consistency-paths, right-peaks]. The paths are the proof's
// per-old-peak witness; the right peaks are the new peaks no path reaches.
const proofWire = (proof: ConsistencyProof): Uint8Array => {
  const covered = coveredPeaks(proof.sizeA, proof.sizeB);
  if (covered === undefined || covered > proof.newPeaks.length)
    throw new CllError("invalid", "invalid consistency proof sizes");
  return encodeCanonical([
    Number(proof.sizeA),
    Number(proof.sizeB),
    proof.witness,
    proof.newPeaks.slice(covered),
  ]);
};

/** Canonical JSON projection whose double hash is the legacy witness entry. */
export async function checkpointProjection(input: CheckpointProjectionInput) {
  const previousSize = BigInt(input.previousSize);
  return {
    v: 1,
    kind: "mmr_checkpoint",
    log_id: input.logId,
    mmr_size: Number(input.mmrSize),
    root: Buffer.from(await rootFromPeaks(input.peaks)).toString("hex"),
    prev_size: Number(previousSize),
    prev_root:
      previousSize === 0n
        ? ""
        : Buffer.from(await rootFromPeaks(input.previousPeaks)).toString("hex"),
    key_id: input.keyId,
    timestamp: input.timestamp,
  };
}

// The Ed25519 signature is the last overload, so that
// `Parameters<typeof signCheckpoint>[0]` stays `CheckpointInput`.
export function signCheckpoint(
  input: SignCheckpointInput,
): Promise<SignedCheckpoint>;
export function signCheckpoint(
  input: CheckpointInput,
): Promise<SignedCheckpoint>;
export async function signCheckpoint(
  input: SignCheckpointInput,
): Promise<SignedCheckpoint> {
  validateIdentifier(input.logId);
  if (
    input.cadence !== undefined &&
    (!Number.isSafeInteger(input.cadence) || input.cadence < 1)
  )
    throw new CllError(
      "invalid",
      "checkpoint cadence must be a positive portable integer",
    );
  if (
    input.mmrSize <= 0n ||
    input.mmrSize > BigInt(Number.MAX_SAFE_INTEGER) ||
    input.previousSize < 0n ||
    input.previousSize > input.mmrSize ||
    input.peaks.length !== peakCount(input.mmrSize) ||
    input.previousPeaks.length !== peakCount(input.previousSize)
  )
    throw new CllError("invalid", "invalid checkpoint sizes");
  const identity = input.identity;
  // An Ed25519 identity is told by its privateKey: a caller's object may carry
  // other properties too.
  const mlDsa = !("privateKey" in identity);
  if (identity.publicKey.length !== (mlDsa ? 1952 : 32))
    throw new CllError("invalid", "invalid checkpoint identity");
  if (input.previousSize === 0n && input.consistencyProof !== undefined)
    throw new CllError(
      "invalid",
      "first checkpoint must not carry consistency proof",
    );
  if (input.previousSize === input.mmrSize) {
    // CLL -02 check 7: a checkpoint whose log did not grow carries no proof
    // and repeats its previous commitment.
    if (input.consistencyProof !== undefined)
      throw new CllError(
        "invalid",
        "checkpoint whose log did not grow must not carry consistency proof",
      );
    if (
      Buffer.compare(
        commitment(input.peaks, input.legacy),
        commitment(input.previousPeaks, input.legacy),
      ) !== 0
    )
      throw new CllError(
        "invalid",
        "checkpoint whose log did not grow must repeat its previous peaks",
      );
  } else if (
    input.previousSize > 0n &&
    (input.consistencyProof === undefined ||
      input.consistencyProof.sizeA !== input.previousSize ||
      input.consistencyProof.sizeB !== input.mmrSize)
  )
    throw new CllError(
      "invalid",
      "non-first checkpoint requires matching consistency proof",
    );
  const root = Buffer.from(await rootFromPeaks(input.peaks)).toString("hex");
  const previousRoot = Buffer.from(
    await rootFromPeaks(input.previousPeaks),
  ).toString("hex");
  const timestamp = formatTime(input.timestamp);
  // The -01 form's consumers read nothing newer than EdDSA (-8), which names
  // the same Ed25519 signature.
  const alg = mlDsa ? -49n : input.legacy ? -8n : -19n;
  const kid = coseKeyId(identity.publicKey, alg);
  const keyId = Buffer.from(kid).toString("hex");
  const projection = await checkpointProjection({
    logId: input.logId,
    mmrSize: input.mmrSize,
    peaks: input.peaks,
    previousSize: input.previousSize,
    previousPeaks: input.previousPeaks,
    keyId,
    timestamp,
  });
  const json = canonicalJson(projection);
  const digest = createHash("sha256").update(json).digest("hex");
  const claims: Record<string, unknown> = {
    kind: "cll-checkpoint",
    log_size: Number(input.mmrSize),
    commitment: commitment(input.peaks, input.legacy),
    prev_size: Number(input.previousSize),
    prev_commitment:
      input.previousSize === 0n
        ? new Uint8Array()
        : commitment(input.previousPeaks, input.legacy),
    issued_at: timestamp,
  };
  if (input.cadence !== undefined) claims.cadence = input.cadence;
  if (input.consistencyProof !== undefined)
    claims.consistency_proof = input.legacy
      ? proofMap01(input.consistencyProof, input.peaks, input.previousPeaks)
      : proofWire(input.consistencyProof);
  const payload = encodeCanonical(claims);
  const protectedBytes = encodeCanonical(
    new Map<unknown, unknown>([
      [1, Number(alg)],
      [3, "application/cll-checkpoint+cbor"],
      [4, kid],
      [
        15,
        new Map([
          [1, input.logId],
          [2, input.logId],
        ]),
      ],
    ]),
  );
  const sigStructure = encodeCanonical([
    "Signature1",
    protectedBytes,
    new Uint8Array(),
    payload,
  ]);
  const signature =
    "privateKey" in identity
      ? edSign(null, sigStructure, identity.privateKey)
      : ml_dsa65.sign(sigStructure, identity.secretKey);
  const cose = taggedSign1([protectedBytes, new Map(), payload, signature]);
  if (cose.length > limits.checkpointPayload)
    throw new CllError("invalid", "signed checkpoint is too large");
  return {
    json,
    cose,
    digest,
    logId: input.logId,
    mmrSize: input.mmrSize,
    root,
    previousSize: input.previousSize,
    previousRoot: input.previousSize === 0n ? "" : previousRoot,
    keyId,
    timestamp,
  };
}

const nodeCrypto: CheckpointCrypto = {
  hash: async (...parts) =>
    createHash("sha256").update(Buffer.concat(parts)).digest(),
  verifyEd25519: async (publicKey, message, signature) =>
    verifyEd25519(publicKey, message, signature),
};
// A failing platform hash rejects with HashFailureError, not a negative.
const guardedNodeHash = guardHash(nodeCrypto.hash);

/** Name `issued_at` when it alone failed its format and the signature verifies. */
export const checkpointRejectionField = (
  cose: Uint8Array,
): Promise<"issued_at" | undefined> =>
  checkpointRejectionFieldWith(nodeCrypto, cose);
export const verifyCheckpoint = (
  cose: Uint8Array,
  trustedKeys?: readonly TrustedKey[],
): Promise<boolean> => verifyCheckpointWith(nodeCrypto, cose, trustedKeys);

/**
 * Why a checkpoint does or does not verify: `verified`, `no-covering-key`,
 * `signature-invalid`, `malformed`, `earlier-form` (it checks out but is in
 * the draft -01 form), `later-form` (it states a later checkpoint form and a
 * given key verifies its signature) or `claims-not-deterministic` (the
 * signature holds, but the claims are not in deterministic CBOR key order and
 * that is the only fault). Without `trustedKeys` an Ed25519
 * statement is checked under its own `kid` (one of a later form has no covering
 * key); an empty list trusts nothing.
 */
export const checkpointOutcome = (
  cose: Uint8Array,
  trustedKeys?: readonly TrustedKey[],
): Promise<CheckpointOutcome> =>
  checkpointOutcomeWith(nodeCrypto, cose, trustedKeys);

/**
 * `checkpointOutcome`, with `rust020Order`: whether a
 * `claims-not-deterministic` statement's claim order is one the Rust 0.2.0
 * writer produced. It does not show which software wrote the statement.
 */
export const checkpointOutcomeDetail = (
  cose: Uint8Array,
  trustedKeys?: readonly TrustedKey[],
): Promise<CheckpointOutcomeDetail> =>
  checkpointOutcomeDetailWith(nodeCrypto, cose, trustedKeys);

/** Return linkage metadata only after the complete checkpoint validates. */
export const checkpointMetadata = (
  cose: Uint8Array,
  trustedKeys?: readonly TrustedKey[],
): Promise<CheckpointMetadata | undefined> =>
  checkpointMetadataWith(nodeCrypto, cose, trustedKeys);

/** The named read of a stored draft -01 checkpoint, outside draft -06. */
export const verifyEarlierFormCheckpoint = (
  cose: Uint8Array,
  trustedKeys?: readonly TrustedKey[],
): Promise<boolean> =>
  verifyEarlierFormCheckpointWith(nodeCrypto, cose, trustedKeys);

/** `checkpointMetadata` as the named read of the draft -01 form. */
export const earlierFormCheckpointMetadata = (
  cose: Uint8Array,
  trustedKeys?: readonly TrustedKey[],
): Promise<CheckpointMetadata | undefined> =>
  earlierFormCheckpointMetadataWith(nodeCrypto, cose, trustedKeys);

/** Return the RFC 9162 checkpoint entry hash after full checkpoint validation. */
export async function checkpointEntryHash(
  cose: Uint8Array,
  trustedKeys?: readonly TrustedKey[],
): Promise<Uint8Array | undefined> {
  const metadata = await checkpointMetadata(cose, trustedKeys);
  if (metadata === undefined) return undefined;
  return entryHashOfMetadata(metadata);
}

/** The entry hash of a checkpoint already verified to `metadata`. */
export async function entryHashOfMetadata(
  metadata: CheckpointMetadata,
): Promise<Uint8Array> {
  const projection = await checkpointProjection({
    logId: metadata.logId,
    mmrSize: metadata.size,
    peaks: metadata.peaks,
    previousSize: metadata.previousSize,
    previousPeaks: metadata.previousPeaks,
    keyId: metadata.keyId,
    timestamp: metadata.timestamp,
  });
  const hash = guardedNodeHash;
  const json = Buffer.from(canonicalJson(projection));
  return hash(await hash(json));
}
