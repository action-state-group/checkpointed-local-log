import { createHash } from "node:crypto";
import { encode, rfc8949EncodeOptions } from "cborg";
import {
  CborMap,
  CborTag,
  type CborValue,
  decodeReceiptItem,
} from "./cbor-strict.js";
import { entryStatement } from "./checkpoint-verify.js";
import { readContinuity, type ReceiptContinuity } from "./continuity.js";
import { HashFailureError } from "./errors.js";
import type { TrustedKey } from "./signature.js";
import {
  copyTrustedKeys,
  requireCoveringKey,
  storedCheckpointMetadata,
  storedCheckpointEntryHash,
} from "./trusted.js";
import { verifyEd25519 } from "./ed25519.js";
import { limits } from "./types.js";
import type { WitnessReceipt } from "./witness.js";

const encodeCanonical = (value: unknown): Uint8Array =>
  encode(value, rfc8949EncodeOptions);
// A throwing platform hash is a HashFailureError, never a negative result.
const sha = (...parts: readonly Uint8Array[]): Uint8Array => {
  // Only the hash itself is wrapped: a part that is not bytes is a caller's
  // bug and throws as a TypeError.
  const input = Buffer.concat(parts);
  try {
    return createHash("sha256").update(input).digest();
  } catch (error) {
    throw new HashFailureError(error);
  }
};
const nodeHash = (left: Uint8Array, right: Uint8Array): Uint8Array =>
  sha(Uint8Array.of(1), left, right);
const MAX_TREE_SIZE = 1n << 62n;
const MAX_INCLUSION_PROOFS = 16;
const ALG = 1n;
const CRIT = 2n;
const CWT_CLAIMS = 15n;
const VDS = 395n;
const VDP = 396n;
// Protected labels this verifier processes, for RFC 9052 crit enforcement.
const UNDERSTOOD = new Set([ALG, CRIT, VDS, CWT_CLAIMS]);

const largestPowerBelow = (value: bigint): bigint => {
  let power = 1n;
  while (power * 2n < value) power *= 2n;
  return power;
};
const expectedPath = (size: bigint, index: bigint): number => {
  let count = 0;
  let nodes = size;
  let position = index;
  while (nodes > 1n) {
    count += 1;
    const split = largestPowerBelow(nodes);
    if (position < split) nodes = split;
    else {
      nodes -= split;
      position -= split;
    }
  }
  return count;
};

interface InclusionProof {
  readonly size: bigint;
  readonly index: bigint;
  readonly path: readonly Uint8Array[];
}

/**
 * CBOR [tree_size, leaf_index, [audit_path...]], decoded under the receipt
 * encoding rule as the message around it is.
 */
function inclusionProof(blob: Uint8Array): InclusionProof {
  const value = decodeReceiptItem(blob, false);
  if (!Array.isArray(value) || value.length !== 3)
    throw new SyntaxError(
      "inclusion proof must be [tree_size, leaf_index, [path]]",
    );
  const [size, index, path] = value as readonly CborValue[];
  if (typeof size !== "bigint" || typeof index !== "bigint")
    throw new SyntaxError("inclusion proof sizes must be integers");
  if (
    !Array.isArray(path) ||
    !(path as readonly CborValue[]).every(
      (node) => node instanceof Uint8Array && node.length === 32,
    )
  )
    throw new SyntaxError("inclusion proof path nodes must be 32 bytes");
  if (index < 0n || index >= size || size > MAX_TREE_SIZE)
    throw new SyntaxError("invalid tree size or leaf index");
  if (path.length !== expectedPath(size, index))
    throw new SyntaxError("invalid inclusion proof path length");
  return { size, index, path: path as Uint8Array[] };
}

function proofRoot(entry: Uint8Array, proof: InclusionProof): Uint8Array {
  const siblings = [...proof.path];
  const leaf = sha(Uint8Array.of(0), entry);
  const fold = (nodes: bigint, position: bigint): Uint8Array => {
    if (nodes === 1n) return leaf;
    // inclusionProof checked the path length, so a sibling is always left.
    const sibling = siblings.pop()!;
    const split = largestPowerBelow(nodes);
    if (position < split) return nodeHash(fold(split, position), sibling);
    return nodeHash(sibling, fold(nodes - split, position - split));
  };
  return fold(proof.size, proof.index);
}

/** RFC 9052 section 3.1: crit names present, understood protected labels. */
function criticalUnderstood(headers: CborMap): boolean {
  if (!headers.has(CRIT)) return true;
  const crit = headers.get(CRIT);
  return (
    Array.isArray(crit) &&
    crit.length > 0 &&
    (crit as readonly CborValue[]).every(
      (label) =>
        typeof label === "bigint" &&
        label >= 0n &&
        UNDERSTOOD.has(label) &&
        headers.has(label),
    )
  );
}

/**
 * The protected header and verified proof of a receipt that proves, under
 * `publicKey`, the inclusion of `entry`; `undefined` otherwise. Throws on a
 * receipt that breaks the encoding rule.
 */
export function verifyReceiptInclusion(
  publicKey: Uint8Array,
  entry: Uint8Array,
  receiptBytes: Uint8Array,
  // The protected `alg` values accepted and the signature check. The default
  // is the witness profile; counting passes its service key's.
  algorithms: {
    readonly algs: readonly bigint[];
    readonly verify: (
      publicKey: Uint8Array,
      alg: bigint,
      message: Uint8Array,
      signature: Uint8Array,
    ) => boolean;
  } = {
    algs: [-8n, -19n],
    verify: (key, _alg, message, signature) =>
      verifyEd25519(key, message, signature),
  },
): { headers: CborMap; proof: InclusionProof } | undefined {
  // agent-action-capsule's VerifyCOSEReceipt profile, so both accept the
  // same receipts (checkpoint-conformance-vectors/receipt-vectors.json).
  const message = decodeReceiptItem(receiptBytes, true);
  if (!(message instanceof CborTag) || message.tag !== 18n) return undefined;
  const items = message.value;
  if (
    !Array.isArray(items) ||
    items.length !== 4 ||
    !(items[0] instanceof Uint8Array) ||
    !(items[1] instanceof CborMap) ||
    // An attached payload binds nothing: the signature must cover the
    // root rebuilt from the proof.
    items[2] !== null ||
    !(items[3] instanceof Uint8Array)
  )
    return undefined;
  const [protectedBytes, unprotected, , signature] = items as [
    Uint8Array,
    CborMap,
    null,
    Uint8Array,
  ];
  const protectedHeaders =
    protectedBytes.length === 0
      ? new CborMap([])
      : decodeReceiptItem(protectedBytes, false);
  if (
    !(protectedHeaders instanceof CborMap) ||
    !algorithms.algs.includes(protectedHeaders.get(ALG) as bigint) ||
    protectedHeaders.get(VDS) !== 1n ||
    !criticalUnderstood(protectedHeaders)
  )
    return undefined;
  const vdp = unprotected.get(VDP);
  if (!(vdp instanceof CborMap)) return undefined;
  const blobs = vdp.get(-1n);
  if (
    !Array.isArray(blobs) ||
    blobs.length === 0 ||
    blobs.length > MAX_INCLUSION_PROOFS ||
    !(blobs as readonly CborValue[]).every((blob) => blob instanceof Uint8Array)
  )
    return undefined;
  // Decode every proof before verifying any: a valid proof must not hide
  // a malformed later entry in this unauthenticated array.
  const proofs = (blobs as readonly Uint8Array[]).map(inclusionProof);
  for (const proof of proofs) {
    const root = proofRoot(entry, proof);
    // The strict verifier, not Node's OpenSSL, which on some builds
    // accepts a signature by a small-order key that needs no private key.
    if (
      !algorithms.verify(
        publicKey,
        protectedHeaders.get(ALG) as bigint,
        encodeCanonical(["Signature1", protectedBytes, new Uint8Array(), root]),
        signature,
      )
    )
      continue;
    return { headers: protectedHeaders, proof };
  }
  return undefined;
}

// The digest cll-continuity names: SHA-256 of the Sig_structure of a
// statement whose signature was already checked.
function signedDigest(statement: Uint8Array): Uint8Array {
  // The unprotected header is not signed and may hold what the receipt
  // decoder refuses, so it is emptied first.
  const message = decodeReceiptItem(entryStatement(statement)!, true);
  const parts = (message as CborTag).value as readonly Uint8Array[];
  return sha(
    encodeCanonical(["Signature1", parts[0], new Uint8Array(), parts[2]]),
  );
}

/**
 * The logged entry of `statement` that `receipt.entryHash` names. A service
 * logs either the checkpoint digest (scheme "legacy") or SHA-256 of the
 * statement with its unprotected header emptied (`POST /entries`, which names
 * no scheme). The scheme is unsigned, so it is only a hint: when it is absent
 * or unknown both forms are tried, and the Receipt's signature over its
 * inclusion proof decides.
 */
function boundEntry(
  statement: Uint8Array,
  digest: Uint8Array,
  receipt: WitnessReceipt,
): Uint8Array | undefined {
  const names = (entry: Uint8Array) =>
    Buffer.from(entry).toString("hex") === receipt.entryHash;
  if (names(digest)) return digest;
  if ((receipt.entryHashScheme as string | undefined) === "legacy")
    return undefined;
  const emptied = entryStatement(statement);
  if (emptied === undefined) return undefined;
  const entry = createHash("sha256").update(emptied).digest();
  return names(entry) ? entry : undefined;
}

/**
 * Offline RFC 9162 receipt verifier under a pinned Ed25519 authority key.
 * A pass is about the receipt, in either form; it is not the checkpoint's
 * verdict.
 */
export class ReceiptVerifier {
  private readonly publicKey: Uint8Array;
  private readonly trustedKeys: readonly TrustedKey[] | undefined;
  /**
   * `trustedKeys` are the keys the checkpoint a receipt covers must verify
   * under, as for `HttpWitnessClient`; an ML-DSA checkpoint needs them.
   */
  public constructor(
    publicKey: Uint8Array,
    trustedKeys?: readonly TrustedKey[],
  ) {
    if (publicKey.length !== 32)
      throw new TypeError("pinned Ed25519 authority key must be 32 bytes");
    this.publicKey = Uint8Array.from(publicKey);
    this.trustedKeys = copyTrustedKeys(trustedKeys);
  }

  public async verify(
    checkpoint: Uint8Array,
    receipt: WitnessReceipt,
  ): Promise<boolean> {
    return (await this.verified(checkpoint, receipt)) !== undefined;
  }

  /**
   * Verify `receipt` as {@link verify} does and report its continuity
   * assertion about `checkpoint`; undefined when the Receipt does not verify.
   * Freshness (`iat`) is not judged; `countReceipts` counts Receipts.
   */
  public async continuity(
    checkpoint: Uint8Array,
    receipt: WitnessReceipt,
  ): Promise<ReceiptContinuity | undefined> {
    const verified = await this.verified(checkpoint, receipt);
    if (verified === undefined) return undefined;
    const { statement, headers } = verified;
    const metadata = await storedCheckpointMetadata(
      statement,
      this.trustedKeys,
    );
    if (metadata === undefined) return undefined;
    return readContinuity(
      headers,
      signedDigest(statement),
      metadata.previousSize,
    ).continuity;
  }

  // The statement as read and the Receipt's protected headers, when the
  // Receipt verifies.
  private async verified(
    checkpoint: Uint8Array,
    receipt: WitnessReceipt,
  ): Promise<{ statement: Uint8Array; headers: CborMap } | undefined> {
    // The verifier reads no larger statement, so none is copied.
    if (checkpoint.length > limits.checkpointPayload) return undefined;
    // Every check below reads the bytes as they were at the call.
    const statement = Uint8Array.from(checkpoint);
    // A statement no key covers is a configuration gap, not a bad receipt.
    await requireCoveringKey(statement, this.trustedKeys);
    try {
      if (
        receipt.bytes.length === 0 ||
        receipt.bytes.length > limits.receipt ||
        typeof receipt.entryHash !== "string" ||
        !/^[0-9a-f]{64}$/u.test(receipt.entryHash) ||
        !Number.isSafeInteger(receipt.treeSize) ||
        !Number.isSafeInteger(receipt.leafIndex)
      )
        return undefined;
      const digest = await storedCheckpointEntryHash(
        statement,
        this.trustedKeys,
      );
      if (digest === undefined) return undefined;
      const entry = boundEntry(statement, digest, receipt);
      if (entry === undefined) return undefined;
      const verified = verifyReceiptInclusion(
        this.publicKey,
        entry,
        receipt.bytes,
      );
      // The runner stores the response's position, so it must be the one the
      // verified proof carries.
      return verified !== undefined &&
        verified.proof.size === BigInt(receipt.treeSize!) &&
        verified.proof.index === BigInt(receipt.leafIndex!)
        ? { statement, headers: verified.headers }
        : undefined;
    } catch (error) {
      // A failed platform hash cannot say the receipt is invalid.
      if (error instanceof HashFailureError) throw error;
      return undefined;
    }
  }
}
