// Checkpoint verification shared by the Node and browser entries. It uses no
// Node API: the entries pass in their SHA-256 and Ed25519 primitives, so every
// structural check below runs identically in both and the entries can differ
// only inside those two primitives.
import { decode, encode, rfc8949EncodeOptions } from "cborg";
import {
  leafCount,
  rootFromPeaks,
  verifyConsistency,
  type MmrHash,
} from "./mmr.js";
import {
  copyTrustedKeys,
  keyAlgs,
  keyId,
  verifySignature,
  type TrustedKey,
} from "./signature.js";
import { CllError, limits, validateIdentifier } from "./types.js";

export const CHECKPOINT_CONTENT_TYPE = "application/cll-checkpoint+cbor";

/** Ed25519 verification of `signature` over `message` by a raw 32-byte key. */
export type Ed25519Verify = (
  publicKey: Uint8Array,
  message: Uint8Array,
  signature: Uint8Array,
) => Promise<boolean>;

export interface CheckpointCrypto {
  readonly hash: MmrHash;
  readonly verifyEd25519: Ed25519Verify;
}

export interface CheckpointMetadata {
  readonly logId: string;
  readonly size: bigint;
  readonly peaks: readonly Uint8Array[];
  readonly previousSize: bigint;
  readonly previousPeaks: readonly Uint8Array[];
  readonly root: string;
  readonly previousRoot: string;
  readonly keyId: string;
  readonly timestamp: string;
  readonly cadence?: number;
}

export const encodeCanonical = (value: unknown): Uint8Array =>
  encode(value, rfc8949EncodeOptions);

export const toHex = (bytes: Uint8Array): string =>
  Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");

/**
 * Number of peaks of a complete MMR size (CLL -02 check 4), or -1 when the
 * size is not a complete MMR size (check 3), which no peak list matches.
 */
export function peakCount(size: bigint): number {
  const leaves = leafCount(size);
  if (leaves === undefined) return -1;
  let count = 0;
  for (let value = leaves; value !== 0n; value >>= 1n)
    count += Number(value & 1n);
  return count;
}

const bytesEqual = (a: Uint8Array, b: Uint8Array): boolean =>
  a.length === b.length && a.every((byte, i) => byte === b[i]);

export const formatTime = (value: Date | string): string => {
  if (value instanceof Date) {
    if (Number.isNaN(value.valueOf()))
      throw new CllError("invalid", "invalid checkpoint timestamp");
    return value
      .toISOString()
      .replace(/\.000Z$/u, "Z")
      .replace(/(\.\d*?[1-9])0+Z$/u, "$1Z");
  }
  const match =
    /^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?:\.(\d{1,9}))?(Z|[+-]\d\d:\d\d)$/u.exec(
      value,
    );
  if (match === null)
    throw new CllError("invalid", "invalid checkpoint timestamp");
  const fraction = (match[2] ?? "").padEnd(9, "0");
  const parsed = new Date(`${match[1]}.${fraction.slice(0, 3)}${match[3]}`);
  if (Number.isNaN(parsed.valueOf()))
    throw new CllError("invalid", "invalid checkpoint timestamp");
  const trimmed = fraction.replace(/0+$/u, "");
  return `${parsed.toISOString().slice(0, 19)}${trimmed === "" ? "" : `.${trimmed}`}Z`;
};

// The draft requires issued_at "per RFC3339" and nothing more, and the Go,
// Rust and Python readers accept RFC 3339 text, so a checkpoint whose zero
// fraction was written out (":00.000Z") stays valid. The check follows the
// RFC 3339 grammar, so Go's extra leniencies (a comma before the fraction,
// offsets such as +24:00) stay rejected. The calendar check rejects dates such
// as February 30 that Date would roll over; a fraction longer than formatTime's
// nine digits is cut to nine, since only the shape matters here.
const isRfc3339 = (value: string): boolean => {
  const match =
    /^(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)(?:\.(\d+))?(Z|[+-]\d\d:\d\d)$/u.exec(
      value,
    );
  if (match === null) return false;
  const [year, month, day, hour, minute, second] = match
    .slice(1, 7)
    .map(Number) as [number, number, number, number, number, number];
  const date = new Date(0);
  date.setUTCFullYear(year, month - 1, day);
  if (
    date.getUTCFullYear() !== year ||
    date.getUTCMonth() !== month - 1 ||
    date.getUTCDate() !== day ||
    hour > 23 ||
    minute > 59 ||
    second > 59
  )
    return false;
  try {
    formatTime(
      `${value.slice(0, 19)}${match[7] === undefined ? "" : `.${match[7].slice(0, 9)}`}${match[8]}`,
    );
    return true;
  } catch {
    return false;
  }
};

// Only an omitted list means "no list": null, from an untyped caller, trusts
// nothing.
const keysAtCall = (
  trustedKeys: readonly TrustedKey[] | undefined,
): readonly TrustedKey[] | undefined =>
  trustedKeys === undefined ? undefined : (copyTrustedKeys(trustedKeys) ?? []);

// Ed25519 under either of its COSE identifiers: the algorithms a statement can
// be checked under with no trusted key, since its `kid` is the public key.
const ED25519_ALGORITHMS: readonly number[] = [-8, -19];
const ALGORITHMS: readonly number[] = [...ED25519_ALGORITHMS, -49, -50];

/**
 * The part of verification every checkpoint check shares: the COSE shape, the
 * protected header, the content type and the canonical claims map with its
 * allowed members and `kind`. It checks no signature and none of the claims'
 * values. `verifyCheckpointWith` and `checkpointRejectionFieldWith` both start
 * here, so the second can name a field only for a statement the first would
 * have carried that far. Throws on malformed CBOR or identifiers.
 */
function decodeCheckpointStatement(
  cose: Uint8Array,
  trusted = false,
  algorithms: readonly number[] = trusted ? ALGORITHMS : ED25519_ALGORITHMS,
):
  | {
      items: [Uint8Array, Map<unknown, unknown>, Uint8Array, Uint8Array];
      kid: Uint8Array;
      logId: string;
      subject: string;
      claims: Map<unknown, unknown>;
      alg: number;
    }
  | undefined {
  if (
    cose.length < 2 ||
    cose.length > limits.checkpointPayload ||
    cose[0] !== 0xd2
  )
    return undefined;
  const items = decode(cose.subarray(1), {
    allowIndefinite: false,
    coerceUndefinedToNull: false,
    useMaps: true,
  }) as unknown[];
  if (
    !Array.isArray(items) ||
    items.length !== 4 ||
    !(items[0] instanceof Uint8Array) ||
    !(items[1] instanceof Map) ||
    items[1].size !== 0 ||
    !(items[2] instanceof Uint8Array) ||
    !(items[3] instanceof Uint8Array)
  )
    return undefined;
  const headers = decode(items[0], {
    allowIndefinite: false,
    useMaps: true,
  }) as unknown;
  if (!(headers instanceof Map)) return undefined;
  const kid = headers.get(4);
  const cwt = headers.get(15);
  const alg = headers.get(1) as unknown;
  // Only a caller with trusted keys reads the other algorithms, and for it the
  // protected header must be deterministically encoded, as in the other
  // libraries.
  if (
    headers.size !== 4 ||
    !algorithms.includes(alg as number) ||
    (trusted && !bytesEqual(encodeCanonical(headers), items[0])) ||
    // A wrong length is bad whatever keys the caller holds.
    (trusted && items[3].length !== signatureLength(alg as number)) ||
    headers.get(3) !== CHECKPOINT_CONTENT_TYPE ||
    !(kid instanceof Uint8Array) ||
    kid.length !== 32 ||
    !(cwt instanceof Map) ||
    cwt.size !== 2
  )
    return undefined;
  const logId = cwt.get(1);
  const subject = cwt.get(2);
  if (typeof logId !== "string" || typeof subject !== "string")
    return undefined;
  validateIdentifier(logId);

  const claims = decode(items[2], {
    allowIndefinite: false,
    coerceUndefinedToNull: false,
    useMaps: true,
  }) as unknown;
  if (
    !(claims instanceof Map) ||
    !bytesEqual(encodeCanonical(claims), items[2])
  )
    return undefined;
  const allowedClaims = new Set([
    "kind",
    "log_size",
    "commitment",
    "prev_size",
    "prev_commitment",
    "issued_at",
    "cadence",
    "consistency_proof",
  ]);
  if (
    claims.size < 6 ||
    claims.size > 8 ||
    [...claims.keys()].some(
      (key) => typeof key !== "string" || !allowedClaims.has(key),
    ) ||
    claims.get("kind") !== "cll-checkpoint"
  )
    return undefined;
  return {
    items: items as [Uint8Array, Map<unknown, unknown>, Uint8Array, Uint8Array],
    kid,
    logId,
    subject,
    claims,
    alg: alg as number,
  };
}

const signatureLength = (alg: number): number =>
  alg === -49 ? 3309 : alg === -50 ? 4627 : 64;

/**
 * The key in `trustedKeys` that covers the statement: trusted for its log,
 * for its algorithm, with its `kid` as identifier. `null` when the statement
 * reads as a checkpoint but no key covers it, `undefined` when it does not.
 * It checks no signature.
 */
export function coveringKey(
  cose: Uint8Array,
  trustedKeys: readonly TrustedKey[],
): TrustedKey | null | undefined {
  try {
    const statement = decodeCheckpointStatement(cose, true);
    if (statement === undefined) return undefined;
    return selectKey(statement, trustedKeys) ?? null;
  } catch {
    return undefined;
  }
}

/**
 * Whether the checkpoint decoder reads the statement as an ML-DSA checkpoint,
 * which only a trusted key can verify. It checks no signature.
 */
export function isMlDsaStatement(cose: Uint8Array): boolean {
  try {
    const alg = decodeCheckpointStatement(cose, true)?.alg;
    return alg === -49 || alg === -50;
  } catch {
    return false;
  }
}

function selectKey(
  statement: { kid: Uint8Array; logId: string; alg: number },
  trustedKeys: readonly TrustedKey[],
): TrustedKey | undefined {
  const alg = BigInt(statement.alg);
  return trustedKeys.find(
    ({ logId, publicKey }) =>
      logId === statement.logId &&
      keyAlgs(publicKey)?.includes(alg) === true &&
      bytesEqual(keyId(publicKey, alg), statement.kid),
  );
}

/** The COSE Sig_structure the checkpoint's Ed25519 signature covers. */
const signatureMessage = (
  items: readonly [Uint8Array, Map<unknown, unknown>, Uint8Array, Uint8Array],
): Uint8Array =>
  encodeCanonical(["Signature1", items[0], new Uint8Array(), items[2]]);

/**
 * Name the field when `verifyCheckpoint` refuses a checkpoint because its
 * `issued_at` is not RFC 3339 text: a format rejection, not a failed signature.
 * It names `issued_at` only when the statement passes the shared structure
 * checks (`decodeCheckpointStatement`), `issued_at` is malformed, and the
 * Ed25519 signature over the statement verifies under its own key, so the
 * "not a failed signature" claim is true. A tampered or forged statement, or
 * one broken elsewhere, returns `undefined` and the caller keeps its generic
 * failure. It changes nothing about what verifies.
 */
export async function checkpointRejectionFieldWith(
  crypto: CheckpointCrypto,
  cose: Uint8Array,
): Promise<"issued_at" | undefined> {
  try {
    const statement = decodeCheckpointStatement(cose);
    if (statement === undefined) return undefined;
    const issuedAt = statement.claims.get("issued_at");
    if (typeof issuedAt === "string" && isRfc3339(issuedAt)) return undefined;
    const { items, kid } = statement;
    // Only an exact `true` counts, as in verifyCheckpointWith.
    return (await crypto.verifyEd25519(
      kid,
      signatureMessage(items),
      items[3],
    )) === true
      ? "issued_at"
      : undefined;
  } catch {
    return undefined;
  }
}

/**
 * The checks on a decoded statement's claims, which need no key: sizes, the
 * subject, `issued_at`, the commitments, the consistency proof and `cadence`.
 */
async function checkpointClaimsHold(
  crypto: CheckpointCrypto,
  statement: NonNullable<ReturnType<typeof decodeCheckpointStatement>>,
): Promise<boolean> {
  const { logId, subject, claims } = statement;
  const logSize = claims.get("log_size");
  const previousSize = claims.get("prev_size");
  const issuedAt = claims.get("issued_at");
  if (
    !Number.isSafeInteger(logSize) ||
    (logSize as number) < 1 ||
    !Number.isSafeInteger(previousSize) ||
    (previousSize as number) < 0 ||
    (previousSize as number) > (logSize as number) ||
    typeof issuedAt !== "string" ||
    !isRfc3339(issuedAt) ||
    (subject !== logId && subject !== `${logId}#${logSize as number}`)
  )
    return false;
  const decodePeaks = (value: unknown): Uint8Array[] | undefined => {
    if (!(value instanceof Uint8Array)) return undefined;
    const decoded = decode(value, {
      allowIndefinite: false,
      coerceUndefinedToNull: false,
    }) as unknown;
    if (
      !Array.isArray(decoded) ||
      decoded.some(
        (peak) => !(peak instanceof Uint8Array) || peak.length !== 32,
      ) ||
      !bytesEqual(encodeCanonical(decoded), value)
    )
      return undefined;
    return decoded as Uint8Array[];
  };
  const peaks = decodePeaks(claims.get("commitment"));
  if (peaks === undefined) return false;
  if (peaks.length !== peakCount(BigInt(logSize as number))) return false;

  const previousCommitment = claims.get("prev_commitment");
  if (!(previousCommitment instanceof Uint8Array)) return false;
  if ((previousSize as number) === 0) {
    if (previousCommitment.length !== 0 || claims.has("consistency_proof"))
      return false;
  } else if ((previousSize as number) === (logSize as number)) {
    // CLL -02 check 7: a log that did not grow carries no proof and
    // repeats its previous commitment.
    if (
      claims.has("consistency_proof") ||
      !bytesEqual(previousCommitment, claims.get("commitment") as Uint8Array)
    )
      return false;
  } else {
    const previousPeaks = decodePeaks(previousCommitment);
    if (
      previousPeaks === undefined ||
      previousPeaks.length !== peakCount(BigInt(previousSize as number))
    )
      return false;
    const proof = claims.get("consistency_proof");
    if (previousPeaks === undefined || !(proof instanceof Map)) return false;
    const sizeA = proof.get("size_a");
    const sizeB = proof.get("size_b");
    const oldPeaks = proof.get("old_peaks");
    const witness = proof.get("witness");
    const newPeaks = proof.get("new_peaks");
    if (
      proof.size !== 5 ||
      sizeA !== previousSize ||
      sizeB !== logSize ||
      !Array.isArray(oldPeaks) ||
      !Array.isArray(newPeaks) ||
      !Array.isArray(witness) ||
      oldPeaks.some(
        (peak) => !(peak instanceof Uint8Array) || peak.length !== 32,
      ) ||
      newPeaks.some(
        (peak) => !(peak instanceof Uint8Array) || peak.length !== 32,
      ) ||
      witness.some(
        (path) =>
          !Array.isArray(path) ||
          path.some(
            (hash) => !(hash instanceof Uint8Array) || hash.length !== 32,
          ),
      ) ||
      !bytesEqual(encodeCanonical(oldPeaks), encodeCanonical(previousPeaks)) ||
      !bytesEqual(encodeCanonical(newPeaks), encodeCanonical(peaks)) ||
      !(await verifyConsistency(
        crypto.hash,
        await rootFromPeaks(crypto.hash, previousPeaks),
        await rootFromPeaks(crypto.hash, peaks),
        {
          oldSize: BigInt(previousSize as number),
          newSize: BigInt(logSize as number),
          oldPeaks: oldPeaks as Uint8Array[],
          witness: witness as Uint8Array[][],
          newPeaks: newPeaks as Uint8Array[],
        },
      ))
    )
      return false;
  }
  if (claims.has("cadence")) {
    const cadence = claims.get("cadence");
    if (!Number.isSafeInteger(cadence) || (cadence as number) < 1) return false;
  }
  return true;
}

/**
 * Without `trustedKeys`, an Ed25519 statement verifies under the key its
 * `kid` carries. With them it verifies only under a key trusted for its log,
 * Ed25519 or ML-DSA-65/-87, and an empty list trusts nothing.
 */
export async function verifyCheckpointWith(
  crypto: CheckpointCrypto,
  cose: Uint8Array,
  trustedKeys?: readonly TrustedKey[],
): Promise<boolean> {
  try {
    // The keys as they stand at the call: a caller changing the list or a key's
    // bytes during an await changes nothing.
    const keys = keysAtCall(trustedKeys);
    const statement = decodeCheckpointStatement(
      Uint8Array.from(cose),
      keys !== undefined,
    );
    if (
      statement === undefined ||
      !(await checkpointClaimsHold(crypto, statement))
    )
      return false;
    const { items, kid } = statement;
    // Only an exact `true` passes, so a primitive that returns anything else
    // cannot make a statement verify.
    if (keys === undefined)
      return (
        (await crypto.verifyEd25519(kid, signatureMessage(items), items[3])) ===
        true
      );
    const key = selectKey(statement, keys);
    return (
      key !== undefined &&
      verifySignature(
        key.publicKey,
        BigInt(statement.alg),
        signatureMessage(items),
        items[3],
      )
    );
  } catch {
    return false;
  }
}

/**
 * Why a checkpoint does or does not verify. `no-covering-key`: it reads as a
 * checkpoint, but no key given here covers it, so its signature was not
 * checked. `signature-invalid`: a covering key's signature does not verify.
 * `malformed`: it fails a check that needs no key (the COSE shape, the
 * protected header, the claims), whatever keys are given.
 */
export type CheckpointOutcome =
  | "verified"
  | "no-covering-key"
  | "signature-invalid"
  | "malformed";

/**
 * A covering key is one trusted for the statement's log, for its algorithm,
 * with its `kid` as identifier. Without `trustedKeys`, an Ed25519 statement
 * (-8 or -19) is checked under the key its `kid` carries and an ML-DSA
 * statement has no covering key. Once a list is given, even an empty one, the
 * `kid` is never a key by itself.
 */
export async function checkpointOutcomeWith(
  crypto: CheckpointCrypto,
  cose: Uint8Array,
  trustedKeys?: readonly TrustedKey[],
): Promise<CheckpointOutcome> {
  try {
    const keys = keysAtCall(trustedKeys);
    const bytes = Uint8Array.from(cose);
    let statement = decodeCheckpointStatement(
      bytes,
      keys !== undefined,
      ALGORITHMS,
    );
    // Only a key list can verify ML-DSA, so its rules apply to such a
    // statement even when the caller gave none.
    if (statement?.alg === -49 || statement?.alg === -50)
      statement = decodeCheckpointStatement(bytes, true);
    if (
      statement === undefined ||
      statement.items[3].length !== signatureLength(statement.alg) ||
      !(await checkpointClaimsHold(crypto, statement))
    )
      return "malformed";
    const { items, kid, alg } = statement;
    const message = signatureMessage(items);
    if (keys === undefined) {
      if (!ED25519_ALGORITHMS.includes(alg)) return "no-covering-key";
      return (await crypto.verifyEd25519(kid, message, items[3])) === true
        ? "verified"
        : "signature-invalid";
    }
    const key = selectKey(statement, keys);
    if (key === undefined) return "no-covering-key";
    return verifySignature(key.publicKey, BigInt(alg), message, items[3])
      ? "verified"
      : "signature-invalid";
  } catch {
    return "malformed";
  }
}

/** Return linkage metadata only after the complete checkpoint validates. */
export async function checkpointMetadataWith(
  crypto: CheckpointCrypto,
  statement: Uint8Array,
  trustedKeys?: readonly TrustedKey[],
): Promise<CheckpointMetadata | undefined> {
  // One copy, so a caller changing its buffer during the await changes nothing.
  const cose = Uint8Array.from(statement);
  if (!(await verifyCheckpointWith(crypto, cose, trustedKeys)))
    return undefined;
  const items = decode(cose.subarray(1), {
    allowIndefinite: false,
    coerceUndefinedToNull: false,
    useMaps: true,
  }) as unknown[];
  const headers = decode(items[0] as Uint8Array, {
    allowIndefinite: false,
    useMaps: true,
  }) as Map<number, unknown>;
  const claims = decode(items[2] as Uint8Array, {
    allowIndefinite: false,
    coerceUndefinedToNull: false,
    useMaps: true,
  }) as Map<string, unknown>;
  const decodeCommittedPeaks = (value: Uint8Array): Uint8Array[] =>
    decode(value, {
      allowIndefinite: false,
      coerceUndefinedToNull: false,
    }) as Uint8Array[];
  const cwt = headers.get(15) as Map<number, unknown>;
  const previousSize = BigInt(claims.get("prev_size") as number);
  const previousCommitment = claims.get("prev_commitment") as Uint8Array;
  const peaks = decodeCommittedPeaks(claims.get("commitment") as Uint8Array);
  const previousPeaks =
    previousSize === 0n ? [] : decodeCommittedPeaks(previousCommitment);
  return {
    logId: cwt.get(1) as string,
    size: BigInt(claims.get("log_size") as number),
    peaks,
    previousSize,
    previousPeaks,
    root: toHex(await rootFromPeaks(crypto.hash, peaks)),
    previousRoot:
      previousSize === 0n
        ? ""
        : toHex(await rootFromPeaks(crypto.hash, previousPeaks)),
    keyId: toHex(headers.get(4) as Uint8Array),
    timestamp: claims.get("issued_at") as string,
    ...(claims.has("cadence")
      ? { cadence: claims.get("cadence") as number }
      : {}),
  };
}
