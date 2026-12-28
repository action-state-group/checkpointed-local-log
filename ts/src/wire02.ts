// Verify-only support for the checkpoint wire form of
// draft-mih-scitt-checkpointed-local-log-04, "Checking a Checkpoint". This
// package still signs and reads the -01 form.
import {
  CborMap,
  CborTag,
  type CborValue,
  decodeReceiptItem,
} from "./cbor-strict.js";
import { encode, rfc8949EncodeOptions } from "cborg";
import {
  claimsInOrder,
  entryStatement,
  isRfc3339,
} from "./checkpoint-verify.js";
import { sha384 } from "@noble/hashes/sha2.js";
import { sha256 } from "./sha256.js";
import {
  checkProfile,
  keyAlgs,
  keyId,
  type SignatureProfile,
  verifySignature,
} from "./signature.js";
import { leafCount, rootFromPeaks, verifyConsistency } from "./mmr.js";

export const MAX_CHECKPOINT_BYTES = 1 << 20;
const join = (parts: readonly Uint8Array[]): Uint8Array => {
  const joined = new Uint8Array(parts.reduce((n, part) => n + part.length, 0));
  let at = 0;
  for (const part of parts) {
    joined.set(part, at);
    at += part.length;
  }
  return joined;
};
/** The log hash of each profile, and its node width in bytes. */
const LOG_HASH = {
  default: {
    width: 32,
    hash: (...parts: readonly Uint8Array[]): Promise<Uint8Array> =>
      Promise.resolve(sha256(join(parts))),
  },
  cnsa2: {
    width: 48,
    hash: (...parts: readonly Uint8Array[]): Promise<Uint8Array> =>
      Promise.resolve(sha384(join(parts))),
  },
};
const bytesEqual = (a: Uint8Array, b: Uint8Array): boolean =>
  a.length === b.length && a.every((byte, i) => byte === b[i]);

/** A checkpoint in the current wire form that passed the checkpoint checks. */
export interface Wire02Checkpoint {
  readonly iss: string;
  readonly sub: string;
  readonly logSize: bigint;
  readonly previousSize: bigint;
  readonly commitment: Uint8Array;
  readonly previousCommitment: Uint8Array;
  /** The signed payload, so a claim keeps its CBOR type (`cadence`). */
  readonly claims: CborMap;
  /** SHA-256 of the Sig_structure. */
  readonly digest: Uint8Array;
}

/** One separately encoded CBOR object of a checkpoint, under every library's limits. */
const decode = (
  data: Uint8Array,
  topTag = false,
  opaqueValue?: (key: string) => boolean,
): CborValue => decodeReceiptItem(data, topTag, true, 10_000, opaqueValue);

// The claims this form reads; the value of any other is opaque.
const READ_CLAIMS = new Set([
  "kind",
  "log_size",
  "commitment",
  "prev_size",
  "prev_commitment",
  "issued_at",
  "consistency_proof",
  "leaf_count",
  "cadence",
]);

const fail = (reason: string): never => {
  throw new SyntaxError(`checkpoint ${reason}`);
};
const asMap = (value: CborValue, name: string): CborMap =>
  value instanceof CborMap ? value : fail(`${name} is not a map`);
const bytes = (value: CborValue | undefined, name: string): Uint8Array =>
  value instanceof Uint8Array ? value : fail(`${name} is not a byte string`);
const uint = (value: CborValue | undefined, name: string): bigint =>
  typeof value === "bigint" && value >= 0n
    ? value
    : fail(`${name} is not an unsigned integer`);

const split = (commitment: Uint8Array, width: number): Uint8Array[] => {
  if (commitment.length % width !== 0) fail("commitment length");
  const peaks: Uint8Array[] = [];
  for (let i = 0; i < commitment.length; i += width)
    peaks.push(commitment.subarray(i, i + width));
  return peaks;
};

/** The leaf count of each peak of a log of `leaves` entries, tallest first. */
const mountains = (leaves: bigint): bigint[] => {
  const out: bigint[] = [];
  for (let bit = 1n << 62n; bit > 0n; bit >>= 1n)
    if ((leaves & bit) !== 0n) out.push(bit);
  return out;
};

/** The message of a checkpoint whose only fault is the key order of its claims. */
export const CLAIMS_OUT_OF_ORDER = "claims out of order";

/**
 * Check `statement` against `producerKey`, the raw public key the caller
 * already trusts for the log: Ed25519 (COSE -19 or -8), ML-DSA-65 (-49) or
 * ML-DSA-87 (-50), told apart by its length. Under `profile` `"cnsa2"` only an
 * ML-DSA-87 key, a SHA-384 `kid` and an MMR_SHA384 log (48-byte commitment
 * peaks and proof nodes) pass. Throws when a check fails.
 */
export async function verifyWire02Checkpoint(
  statement: Uint8Array,
  producerKey: Uint8Array,
  options: { readonly profile?: SignatureProfile } = {},
): Promise<Wire02Checkpoint> {
  // Only an absent profile is the default: a null is refused, as Python does.
  const profile = options.profile === undefined ? "default" : options.profile;
  checkProfile(profile);
  const { width, hash: mmrHash } = LOG_HASH[profile];
  const algs = keyAlgs(producerKey);
  if (algs === undefined) fail("producer key is not an Ed25519 or ML-DSA key");
  if (statement.length > MAX_CHECKPOINT_BYTES) fail("is too large");
  // Copies: the caller may reuse its buffers while this awaits.
  statement = new Uint8Array(statement);
  producerKey = new Uint8Array(producerKey);
  // The unprotected header is not signed. It is judged as the -01 form's is
  // (as an unknown claim's value is read, in any key order), and the rest of
  // the statement is checked with it empty.
  const emptied = entryStatement(statement);
  if (emptied === undefined)
    fail("is not a tagged COSE_Sign1 with a well-formed unprotected header");
  const message = decode(emptied!, true);
  if (!(message instanceof CborTag) || message.tag !== 18n)
    fail("is not a tagged COSE_Sign1");
  const items = (message as CborTag).value;
  if (!Array.isArray(items) || items.length !== 4) fail("is not a COSE_Sign1");
  const [protectedRaw, unprotected, payloadRaw, signatureRaw] =
    items as readonly CborValue[];
  const protectedBytes = bytes(protectedRaw, "protected header");
  const payload = bytes(payloadRaw, "payload");
  const signature = bytes(signatureRaw, "signature");
  asMap(unprotected!, "unprotected header");
  const headers = asMap(decode(protectedBytes), "protected header");
  const alg = headers.get(1n);
  if (
    typeof alg !== "bigint" ||
    !algs!.includes(alg) ||
    (profile === "cnsa2" && alg !== -50n)
  )
    fail("alg does not fit the trusted producer key");
  if (headers.has(2n)) {
    const crit = headers.get(2n);
    // Looked up once: crit may repeat a label many times.
    const present = new Set(
      [1n, 3n, 4n, 15n].filter((label) => headers.has(label)),
    );
    if (
      !Array.isArray(crit) ||
      crit.length === 0 ||
      !(crit as readonly CborValue[]).every(
        (label) => typeof label === "bigint" && present.has(label),
      )
    )
      fail("crit names a header this verifier does not understand");
  }
  if (
    !bytesEqual(
      bytes(headers.get(4n), "kid"),
      keyId(producerKey, alg as bigint, profile),
    )
  )
    fail("kid is not the trusted producer key");
  const sigStructure = encode(
    ["Signature1", protectedBytes, new Uint8Array(), payload],
    rfc8949EncodeOptions,
  );
  if (!verifySignature(producerKey, alg as bigint, sigStructure, signature))
    fail("signature does not verify");
  const cwt = asMap(headers.get(15n) ?? null, "CWT claims");
  const iss = cwt.get(1n);
  const sub = cwt.get(2n);
  if (typeof iss !== "string" || typeof sub !== "string")
    fail("CWT claims lack a text iss and sub");
  if (iss === "" || sub === "") fail("CWT claims lack a non-empty iss and sub");

  const claims = asMap(
    decode(payload, false, (key) => !READ_CLAIMS.has(key)),
    "payload",
  );
  if (claims.entries.some(([name]) => typeof name !== "string"))
    fail("payload claim name is not text");
  if (claims.get("kind") !== "cll-checkpoint") fail("kind");
  const logSize = uint(claims.get("log_size"), "log_size");
  const previousSize = uint(claims.get("prev_size"), "prev_size");
  const commitment = bytes(claims.get("commitment"), "commitment");
  const previousCommitment = bytes(
    claims.get("prev_commitment"),
    "prev_commitment",
  );
  const issuedAt = claims.get("issued_at");
  if (typeof issuedAt !== "string" || !isRfc3339(issuedAt)) fail("issued_at");
  // MMR sizes are below 2^50 in every library.
  if (logSize >= 1n << 50n || previousSize >= 1n << 50n)
    fail("size is too large");
  const leaves = leafCount(logSize);
  const previousLeaves = leafCount(previousSize);
  if (leaves === undefined || previousLeaves === undefined)
    fail("size is not a complete MMR size");
  if (previousSize > logSize) fail("prev_size is greater than log_size");
  const peaks = split(commitment, width);
  const previousPeaks = split(previousCommitment, width);
  if (
    peaks.length !== mountains(leaves!).length ||
    previousPeaks.length !== mountains(previousLeaves!).length
  )
    fail("commitment length does not match its size");
  if (claims.has("leaf_count") && claims.get("leaf_count") !== leaves)
    fail("leaf_count");
  const hasProof = claims.has("consistency_proof");
  if (previousSize === 0n || previousSize === logSize) {
    if (hasProof) fail("consistency_proof must be absent");
    if (previousSize === logSize && !bytesEqual(commitment, previousCommitment))
      fail("commitment changed without growth");
  } else {
    const content = decode(
      bytes(claims.get("consistency_proof"), "consistency_proof"),
    );
    if (!Array.isArray(content) || content.length !== 4)
      fail("consistency_proof shape");
    const [size1, size2, paths, right] = content as readonly CborValue[];
    if (size1 !== previousSize || size2 !== logSize)
      fail("consistency_proof sizes");
    const nodes = (value: CborValue | undefined): Uint8Array[] => {
      if (!Array.isArray(value)) return fail("consistency_proof path");
      return (value as readonly CborValue[]).map((node) => {
        const out = bytes(node, "consistency_proof node");
        return out.length === width ? out : fail("consistency_proof node");
      });
    };
    if (!Array.isArray(paths)) fail("consistency_proof paths");
    const witness = (paths as readonly CborValue[]).map(nodes);
    const rightPeaks = nodes(right);
    // The right peaks are the new peaks no path reaches. The paths cover a
    // prefix of the new accumulator (every new peak starting before the old
    // log ended), so they are its tail.
    let start = 0n;
    let covered = 0;
    for (const size of mountains(leaves!)) {
      if (start < previousLeaves!) covered += 1;
      start += size;
    }
    if (
      rightPeaks.length !== peaks.length - covered ||
      !rightPeaks.every((node, i) => bytesEqual(node, peaks[covered + i]!))
    )
      fail("consistency_proof right-peaks");
    const proof = {
      oldSize: previousSize,
      newSize: logSize,
      oldPeaks: previousPeaks,
      witness,
      newPeaks: peaks,
    };
    const oldRoot = await rootFromPeaks(mmrHash, previousPeaks);
    const newRoot = await rootFromPeaks(mmrHash, peaks);
    if (!(await verifyConsistency(mmrHash, oldRoot, newRoot, proof, width)))
      fail("consistency_proof does not verify");
  }
  // Last, so that the message means key order is the only fault: the decode of
  // the payload above already applied every other encoding rule, to the same
  // claims (READ_CLAIMS), and threw.
  if (!claimsInOrder(payload)) fail(CLAIMS_OUT_OF_ORDER);
  return {
    iss: iss as string,
    sub: sub as string,
    logSize,
    previousSize,
    commitment,
    previousCommitment,
    claims,
    digest: sha256(sigStructure),
  };
}
