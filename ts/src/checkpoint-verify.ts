// Checkpoint verification shared by the Node and browser entries. It uses no
// Node API: the entries pass in their SHA-256 and Ed25519 primitives, so every
// structural check below runs identically in both and the entries can differ
// only inside those two primitives.
import { decode, encode, rfc8949EncodeOptions } from "cborg";
import { minimalBignum, shortestFloat } from "./cbor-strict.js";
import { guardHash, HashFailureError } from "./errors.js";
import {
  coveredPeaks,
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
import { CllError, limits } from "./types.js";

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

// The verifiers reject with a HashFailureError when the platform hash fails,
// so a failed hash never reads as an invalid checkpoint.
const guardedCrypto = (crypto: CheckpointCrypto): CheckpointCrypto => ({
  hash: guardHash(crypto.hash),
  verifyEd25519: crypto.verifyEd25519,
});

export interface CheckpointMetadata {
  /**
   * The signed `iss` when the signed `sub` equals it (or has the pre-02 form),
   * otherwise `iss`, U+001F and `sub`. No character is refused, so two logs can
   * give one `logId`: compare `(issuer, logId)`.
   */
  readonly logId: string;
  /** The signed `iss`. A trusted key is held for one log of it. */
  readonly issuer: string;
  readonly size: bigint;
  readonly peaks: readonly Uint8Array[];
  readonly previousSize: bigint;
  readonly previousPeaks: readonly Uint8Array[];
  readonly root: string;
  readonly previousRoot: string;
  readonly keyId: string;
  readonly timestamp: string;
  /** The declared maximum checkpoint interval in seconds, 0 included. */
  readonly cadence?: number;
  /**
   * The statement has a `cadence` claim that is not an unsigned integer up to
   * 2^53-1. It still verifies; a verifier counting Receipts counts none for it.
   */
  readonly cadenceInvalid?: true;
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

// The rule every library applies to issued_at: an RFC 3339 date-time with a
// real calendar date, upper-case T and Z, no leap second and an offset of at
// most 23:59, whose UTC year is 0000 to 9999. The calendar check rejects dates
// such as February 30 that Date would roll over.
export const isRfc3339 = (value: string): boolean => {
  const match =
    /^(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)(?:\.\d+)?(Z|[+-](\d\d):(\d\d))$/u.exec(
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
    second > 59 ||
    Number(match[8] ?? 0) > 23 ||
    Number(match[9] ?? 0) > 59
  )
    return false;
  // A fraction never moves an instant across a year, so it is left out.
  const utcYear = new Date(`${value.slice(0, 19)}${match[7]}`).getUTCFullYear();
  return utcYear >= 0 && utcYear <= 9999;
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

const MAX_DEPTH = 16;
const MAX_ITEMS = 10_000;
const utf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

const compareBytes = (a: Uint8Array, b: Uint8Array): number => {
  for (let i = 0; i < a.length && i < b.length; i += 1)
    if (a[i] !== b[i]) return a[i]! - b[i]!;
  return a.length - b.length;
};

/**
 * The encoding rule every library applies to a checkpoint's claims map and,
 * except for map order, to its protected header: one CBOR
 * item with definite lengths, every argument and float in its shortest form,
 * no tag, no simple value but false, true and null, valid UTF-8, integer or
 * text map keys with none repeated, at most 16 levels and 10000 array elements
 * and map entries. `ordered` also requires the map keys of RFC 8949 Section
 * 4.2.1: ascending by their encoded bytes. `int64Only`, for the protected
 * header, refuses an integer outside int64. `claims` marks `data` as a claims
 * map: the value of a top-level claim the library does not read is opaque,
 * where any tag and any simple value but an extended one below 32 is accepted
 * and a tag's content is not interpreted, but every other rule above still
 * holds. Returns the encoded key and value of each entry when the item is a
 * map; throws when the rule is broken.
 */
function readStrictCbor(
  data: Uint8Array,
  ordered: boolean,
  int64Only = false,
  claims = false,
  startDepth = 0,
  // Read the first item only, set `end` to where it stops, and read it as an
  // unknown claim's value is: tags and simple values are accepted.
  prefix?: { end: number; opaque: boolean },
): [key: Uint8Array, value: Uint8Array][] {
  let offset = 0;
  let left = MAX_ITEMS;
  const top: [Uint8Array, Uint8Array][] = [];
  const bad = (): never => {
    throw new SyntaxError("CBOR is not strictly encoded");
  };
  const take = (length: number): Uint8Array => {
    if (length > data.length - offset) bad();
    offset += length;
    return data.subarray(offset - length, offset);
  };
  const item = (depth: number, opaque = false): void => {
    if (depth > MAX_DEPTH) bad();
    const first = take(1)[0]!;
    const major = first >>> 5;
    const info = first & 31;
    if (info > 27) bad();
    let argument = info;
    if (info >= 24) {
      const bytes = take(1 << (info - 24));
      if (major === 7) {
        if (info === 24) {
          // An extended simple value: 0..31 is written in one byte.
          if (!opaque || bytes[0]! < 32) bad();
        } else if (!shortestFloat(bytes)) bad();
        return;
      }
      let wide = 0n;
      for (const byte of bytes) wide = (wide << 8n) | BigInt(byte);
      if (wide < [24n, 1n << 8n, 1n << 16n, 1n << 32n][info - 24]!) bad();
      // Rounding a huge value keeps it huge, and so out of range below.
      argument = Number(wide);
    }
    // The first byte of an 8-byte argument holds int64's sign bit.
    if (int64Only && major <= 1 && info === 27 && data[offset - 8]! > 127)
      bad();
    if (major === 7) {
      if (!opaque && (info < 20 || info === 23)) bad();
    } else if (major === 2) {
      take(argument);
    } else if (major === 3) {
      utf8.decode(take(argument));
    } else if (major === 6) {
      // The tag number is read; its content is one level deeper, as an
      // array's elements are, and not interpreted.
      if (!opaque || !minimalBignum(argument, data.subarray(offset))) bad();
      item(depth + 1, true);
    } else if (major === 4 || major === 5) {
      if (argument > left) bad();
      left -= argument;
      let previous: Uint8Array | undefined;
      const seen = new Set<string>();
      for (let i = 0; i < argument; i += 1) {
        if (major === 4) {
          item(depth + 1, opaque);
          continue;
        }
        const start = offset;
        const keyType = (data[offset] ?? 0xff) >>> 5;
        if (keyType !== 0 && keyType !== 1 && keyType !== 3) bad();
        item(depth + 1, opaque);
        const key = data.subarray(start, offset);
        if (ordered && previous && compareBytes(previous, key) >= 0) bad();
        // Every argument is in its shortest form: equal keys are equal bytes.
        const identity = toHex(key);
        if (seen.has(identity)) bad();
        seen.add(identity);
        previous = key;
        const valueStart = offset;
        item(
          depth + 1,
          opaque || (claims && depth === startDepth && unknownClaim(key)),
        );
        if (depth === startDepth)
          top.push([key, data.subarray(valueStart, offset)]);
      }
    }
  };
  item(startDepth, prefix?.opaque ?? false);
  if (prefix) prefix.end = offset;
  else if (offset !== data.length) bad();
  return top;
}

// The claims this library reads. -04 says a verifier ignores any other.
const KNOWN_CLAIMS = [
  "kind",
  "log_size",
  "commitment",
  "prev_size",
  "prev_commitment",
  "issued_at",
  "leaf_count",
  "consistency_proof",
] as const;

// Whether an encoded top-level claim name is one this library does not read:
// text that is neither a known claim nor `cadence`.
const unknownClaim = (key: Uint8Array): boolean =>
  key[0]! >>> 5 === 3 &&
  ![...KNOWN_CLAIMS, "cadence"].some((name) =>
    bytesEqual(key, encodeCanonical(name)),
  );

const PROOF_MEMBERS = [
  "size_a",
  "size_b",
  "old_peaks",
  "witness",
  "new_peaks",
] as const;

const decodeItem = (data: Uint8Array): unknown =>
  decode(data, {
    allowIndefinite: false,
    coerceUndefinedToNull: false,
    useMaps: true,
  }) as unknown;

/** Whether a claims map that passed every other check also has its keys in order. */
export function claimsInOrder(payload: Uint8Array): boolean {
  try {
    readStrictCbor(payload, true, false, true);
    return true;
  } catch {
    return false;
  }
}

/**
 * The claims of a deterministically encoded claims map with text keys. A claim
 * this library knows must have exactly its own encoding; the others are
 * ignored. A `cadence` that is not an unsigned integer up to 2^53-1 is reported,
 * never refused.
 */
function decodeClaims(
  payload: Uint8Array,
  ordered = true,
):
  | {
      claims: Map<string, unknown>;
      cadence: Pick<CheckpointMetadata, "cadence" | "cadenceInvalid">;
    }
  | undefined {
  if ((payload[0] ?? 0) >>> 5 !== 5) return undefined;
  const entries = readStrictCbor(payload, ordered, false, true);
  if (entries.some(([key]) => key[0]! >>> 5 !== 3)) return undefined;
  const raw = (name: string): Uint8Array | undefined => {
    const encoded = encodeCanonical(name);
    return entries.find(([key]) => bytesEqual(key, encoded))?.[1];
  };
  const claims = new Map<string, unknown>();
  // A known value must have exactly its own encoding.
  const exact = (encoded: Uint8Array): { value: unknown } | undefined => {
    const value = decodeItem(encoded);
    return bytesEqual(encodeCanonical(value), encoded) ? { value } : undefined;
  };
  for (const name of KNOWN_CLAIMS) {
    const encoded = raw(name);
    if (encoded === undefined) continue;
    if (name === "consistency_proof" && encoded[0]! >>> 5 === 5) {
      // Only the members read here are held to that; any other is ignored.
      const proof = new Map<string, unknown>();
      for (const [key, value] of readStrictCbor(encoded, ordered)) {
        const member = PROOF_MEMBERS.find((m) =>
          bytesEqual(key, encodeCanonical(m)),
        );
        if (member === undefined) continue;
        const read = exact(value);
        if (read === undefined) return undefined;
        proof.set(member, read.value);
      }
      claims.set(name, proof);
      continue;
    }
    const read = exact(encoded);
    if (read === undefined) return undefined;
    claims.set(name, read.value);
  }
  const encoded = raw("cadence");
  if (encoded === undefined) return { claims, cadence: {} };
  // Major type 0 is an unsigned integer; a float, null or negative one is not.
  const value = encoded[0]! >>> 5 === 0 ? decodeItem(encoded) : undefined;
  return {
    claims,
    cadence: Number.isSafeInteger(value)
      ? { cadence: value as number }
      : { cadenceInvalid: true },
  };
}

// RFC 9052 Section 3.1: crit, when present, lists at least one label, each
// present in the header and one this verifier reads (alg, crit, content type,
// kid, CWT claims).
const understandsCritical = (headers: Map<unknown, unknown>): boolean => {
  if (!headers.has(2)) return true;
  const labels = headers.get(2);
  return (
    Array.isArray(labels) &&
    labels.length > 0 &&
    labels.every(
      (label) =>
        [1, 2, 3, 4, 15].includes(label as number) && headers.has(label),
    )
  );
};

// The statement with its unprotected header cut out and an empty one put in
// its place, or undefined when the header is not one. The header is not signed,
// so nothing in it is read or reported, and the draft lets it carry a witness
// countersignature. It is read as sent, nesting as deep as the other parts (its
// own map counted, the tag and array not), as an unknown claim's value is
// (tags, simple values and integers of any size are accepted and ignored), in
// any map order, with the map key rule and every encoding rule. The rest is
// decoded as before.
const UNPROTECTED_DEPTH = 0;

/**
 * A signed checkpoint as a log entry: tag 18 kept, the unprotected header
 * replaced by an empty map, the protected header, payload and signature as
 * received. The signature covers none of the unprotected header, so a header
 * added after registration does not change the entry. Its SHA-256 is the entry
 * hash a Receipt binds. Undefined when the unprotected header is not well formed.
 */
export const entryStatement = (cose: Uint8Array): Uint8Array | undefined => {
  if (cose[0] !== 0xd2) return undefined;
  const body = withEmptyUnprotected(cose);
  if (body === undefined) return undefined;
  const out = new Uint8Array(body.length + 1);
  out[0] = 0xd2;
  out.set(body, 1);
  return out;
};

const withEmptyUnprotected = (cose: Uint8Array): Uint8Array | undefined => {
  const body = cose.subarray(1);
  try {
    if (body[0] !== 0x84) return undefined;
    const protectedEnd = { end: 0, opaque: false };
    readStrictCbor(body.subarray(1), false, false, false, 1, protectedEnd);
    const start = 1 + protectedEnd.end;
    if (body[start]! >>> 5 !== 5) return undefined;
    const unprotectedEnd = { end: 0, opaque: true };
    readStrictCbor(
      body.subarray(start),
      false,
      false,
      false,
      UNPROTECTED_DEPTH,
      unprotectedEnd,
    );
    const rest = start + unprotectedEnd.end;
    const out = new Uint8Array(body.length - unprotectedEnd.end + 1);
    out.set(body.subarray(0, start));
    out[start] = 0xa0;
    out.set(body.subarray(rest), start + 1);
    return out;
  } catch {
    return undefined;
  }
};

// The rule every library applies to the headers it does not read: no IV,
// Partial IV or countersignature header, and a `typ` (RFC 9596) that is an
// unsigned integer or a `type/subtype` text.
const REFUSED_LABELS = [5, 6, 7, 9, 11, 12];

const isType = (encoded: Uint8Array): boolean => {
  const major = encoded[0]! >>> 5;
  if (major === 0) return true;
  if (major !== 3) return false;
  const text = decodeItem(encoded) as string;
  return (
    text.split("/").length === 2 && !text.startsWith(" ") && !text.endsWith(" ")
  );
};

// The content type a later checkpoint form states: this and a whole number
// from 2, compared as bytes like today's.
const LATER_FORM_CONTENT_TYPE =
  /^application\/cll-checkpoint-v([2-9]|[1-9][0-9]+)$/;

const statesLaterForm = (
  encoded: Uint8Array | undefined,
  value: unknown,
): boolean =>
  encoded !== undefined &&
  typeof value === "string" &&
  LATER_FORM_CONTENT_TYPE.test(value) &&
  bytesEqual(encoded, encodeCanonical(value));

// Strict CBOR in any map order, with `alg` and the `crit` labels written as
// integers: cborg reads a float that holds an integer, such as -19.0, as that
// integer.
const isStrictHeader = (
  encoded: Uint8Array,
  headers: Map<unknown, unknown>,
  later = false,
): boolean => {
  const integer = new Map(
    readStrictCbor(encoded, false, true).map(([key, value]) => [
      decodeItem(key),
      value,
    ]),
  );
  const alg = integer.get(1);
  const contentType = integer.get(3);
  const crit = integer.get(2);
  const typ = integer.get(16);
  return (
    // Draft -06 asks for no content type; one that is stated is the
    // checkpoint's, compared as bytes: decoding drops a leading byte order mark.
    (later
      ? statesLaterForm(contentType, headers.get(3))
      : contentType === undefined ||
        bytesEqual(contentType, encodeCanonical(CHECKPOINT_CONTENT_TYPE))) &&
    !REFUSED_LABELS.some((label) => integer.has(label)) &&
    (typ === undefined || isType(typ)) &&
    alg !== undefined &&
    alg[0]! >>> 5 <= 1 &&
    (crit === undefined ||
      encodeCanonical(headers.get(2)).length === crit.length)
  );
};

// `iss` and `sub` exactly as written in a header whose CWT claims hold both as
// text: the CBOR decoder drops a leading byte order mark.
const cwtIdentity = (header: Uint8Array): [string, string] => {
  const entry = (map: Uint8Array, label: number): Uint8Array =>
    readStrictCbor(map, false, true).find(([key]) =>
      bytesEqual(key, encodeCanonical(label)),
    )![1];
  const claims = entry(header, 15);
  const text = (label: number): string => {
    const encoded = entry(claims, label);
    const info = encoded[0]! & 31;
    return utf8.decode(encoded.subarray(info < 24 ? 1 : 1 + 2 ** (info - 24)));
  };
  return [text(1), text(2)];
};

/**
 * The part of verification every checkpoint check shares: the COSE shape, the
 * protected header, the content type and the deterministic claims map with its
 * `kind`. It checks no signature and none of the other claims' values. `verifyCheckpointWith` and `checkpointRejectionFieldWith` both start
 * here, so the second can name a field only for a statement the first would
 * have carried that far. Throws on malformed CBOR or identifiers.
 */
function decodeCheckpointStatement(
  cose: Uint8Array,
  trusted = false,
  algorithms: readonly number[] = trusted ? ALGORITHMS : ED25519_ALGORITHMS,
  ordered = true,
  later = false,
):
  | {
      items: [Uint8Array, Map<unknown, unknown>, Uint8Array, Uint8Array];
      kid: Uint8Array;
      logId: string;
      subject: string;
      claims: Map<string, unknown>;
      cadence: Pick<CheckpointMetadata, "cadence" | "cadenceInvalid">;
      alg: number;
    }
  | undefined {
  if (
    cose.length < 2 ||
    cose.length > limits.checkpointPayload ||
    cose[0] !== 0xd2
  )
    return undefined;
  const emptied = withEmptyUnprotected(cose);
  if (emptied === undefined) return undefined;
  const items = decode(emptied, {
    allowIndefinite: false,
    coerceUndefinedToNull: false,
    useMaps: true,
  }) as unknown[];
  if (
    !Array.isArray(items) ||
    items.length !== 4 ||
    !(items[0] instanceof Uint8Array) ||
    !(items[1] instanceof Map) ||
    !(items[2] instanceof Uint8Array) ||
    !(items[3] instanceof Uint8Array) ||
    // Every head of the envelope is in its shortest form.
    !bytesEqual(encodeCanonical(items), emptied)
  )
    return undefined;
  const headers = decode(items[0], {
    allowIndefinite: false,
    rejectDuplicateMapKeys: true,
    useMaps: true,
  }) as unknown;
  if (!(headers instanceof Map)) return undefined;
  const kid = headers.get(4);
  const cwt = headers.get(15);
  const alg = headers.get(1) as unknown;
  // Only a caller with trusted keys reads the other algorithms. The header is
  // strictly encoded for every caller; its map order is not judged, since the
  // signature covers the bytes as sent. A header not read here is ignored.
  if (
    !understandsCritical(headers) ||
    !algorithms.includes(alg as number) ||
    !isStrictHeader(items[0], headers, later) ||
    // A wrong length is bad whatever keys the caller holds.
    (trusted && items[3].length !== signatureLength(alg as number)) ||
    !(kid instanceof Uint8Array) ||
    kid.length !== 32 ||
    // iss and sub are read below; any other CWT claim is ignored (RFC 8392).
    !(cwt instanceof Map)
  )
    return undefined;
  if (typeof cwt.get(1) !== "string" || typeof cwt.get(2) !== "string")
    return undefined;
  const [logId, subject] = cwtIdentity(items[0]);
  // Neither claim is refused for its characters (draft -06); each has to name
  // something.
  if (logId === "" || subject === "") return undefined;
  // A later form's payload is not read.
  if (later)
    return {
      items: items as [
        Uint8Array,
        Map<unknown, unknown>,
        Uint8Array,
        Uint8Array,
      ],
      kid,
      logId,
      subject,
      claims: new Map(),
      cadence: {},
      alg: alg as number,
    };

  const decoded = decodeClaims(items[2], ordered);
  if (decoded?.claims.get("kind") !== "cll-checkpoint") return undefined;
  return {
    items: items as [Uint8Array, Map<unknown, unknown>, Uint8Array, Uint8Array],
    kid,
    logId,
    subject,
    claims: decoded.claims,
    cadence: decoded.cadence,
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
 * Whether the statement states a later form's content type and is otherwise a
 * checkpoint envelope. No key would make a verifier accept it.
 */
export function isLaterFormStatement(cose: Uint8Array): boolean {
  try {
    return (
      decodeCheckpointStatement(cose, true, ALGORITHMS, true, true) !==
      undefined
    );
  } catch {
    return false;
  }
}

/**
 * Whether the protected header names an ML-DSA algorithm, which only a trusted
 * key can verify. It judges nothing else, so a statement that is malformed in
 * any other way is one too.
 */
export function isMlDsaStatement(cose: Uint8Array): boolean {
  try {
    // The protected header is read whatever the rest holds: the statement as
    // a whole when the decoder reads it, else its first element alone, so a
    // malformed or tagged unprotected header does not hide the algorithm.
    let header: Uint8Array;
    try {
      [header] = decode(cose.subarray(1), { useMaps: true }) as [Uint8Array];
    } catch {
      const body = cose.subarray(1);
      if (body[0]! >>> 5 !== 4) return false;
      const head = 1 << ((body[0]! & 31) - 24);
      const protectedEnd = { end: 0, opaque: false };
      const start = (body[0]! & 31) < 24 ? 1 : 1 + head;
      readStrictCbor(
        body.subarray(start),
        false,
        false,
        false,
        1,
        protectedEnd,
      );
      header = decode(body.subarray(start, start + protectedEnd.end), {
        useMaps: true,
      }) as Uint8Array;
    }
    const alg = (
      decode(header, { useMaps: true }) as Map<unknown, unknown>
    ).get(1);
    return cose[0] === 0xd2 && (alg === -49 || alg === -50);
  } catch {
    return false;
  }
}

function selectKey(
  statement: {
    kid: Uint8Array;
    logId: string;
    subject: string;
    claims: Map<string, unknown>;
    alg: number;
  },
  trustedKeys: readonly TrustedKey[],
): TrustedKey | undefined {
  const alg = BigInt(statement.alg);
  const signed = signedLogId(statement);
  return trustedKeys.find(
    ({ logId, sub, publicKey }) =>
      logId === statement.logId &&
      logIdOf(logId, sub ?? logId) === signed &&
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

// The first size the MMR profile code of every CLL library refuses
// (MAX_MMR_SIZE). prev_size is at most log_size, so one bound covers both.
const MAX_LOG_SIZE = 2 ** 50;

// The draft -01 commitment is a canonical array of 32-byte nodes; the draft
// -04 one is the nodes concatenated. A commitment that reads as the first is
// the first form, any other the second, and the whole claims set must then
// keep to that form: the consistency proof is a map in -01 and a byte
// string in -04.
const decodePeaks01 = (value: unknown): Uint8Array[] | undefined => {
  if (!(value instanceof Uint8Array)) return undefined;
  let decoded: unknown;
  try {
    decoded = decode(value, {
      allowIndefinite: false,
      coerceUndefinedToNull: false,
    });
  } catch {
    return undefined;
  }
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
const decodePeaks04 = (value: unknown): Uint8Array[] | undefined => {
  if (!(value instanceof Uint8Array) || value.length % 32 !== 0)
    return undefined;
  const out: Uint8Array[] = [];
  for (let i = 0; i < value.length; i += 32)
    out.push(value.subarray(i, i + 32));
  return out;
};

/**
 * The wire form of a statement's claims and the peaks its commitments hold, or
 * undefined when they are neither form. The two forms can read the same bytes
 * (a canonical array of 31 peaks is also 33 concatenated ones), so the form is
 * chosen by what the claims say and then held to: a consistency proof that is
 * a map is -01 and a byte string is -04; with no proof, the commitment is -01
 * when it reads as an array of exactly the peaks `log_size` has, else -04.
 * Every commitment and the proof must keep to that one form.
 */
function claimPeaks(claims: Map<string, unknown>):
  | {
      form01: boolean;
      peaks: Uint8Array[];
      previousPeaks: Uint8Array[];
    }
  | undefined {
  const logSize = claims.get("log_size");
  const previousSize = claims.get("prev_size");
  if (!Number.isSafeInteger(logSize) || !Number.isSafeInteger(previousSize))
    return undefined;
  const commitment = claims.get("commitment");
  const previousCommitment = claims.get("prev_commitment");
  const proof = claims.get("consistency_proof");
  const form01 =
    proof instanceof Map
      ? true
      : proof instanceof Uint8Array
        ? false
        : decodePeaks01(commitment)?.length ===
          peakCount(BigInt(logSize as number));
  const decodePeaks = form01 ? decodePeaks01 : decodePeaks04;
  const peaks = decodePeaks(commitment);
  if (peaks === undefined || !(previousCommitment instanceof Uint8Array))
    return undefined;
  // Empty is the first checkpoint's (or the empty log's) commitment in both forms.
  const previousPeaks =
    previousCommitment.length === 0 ? [] : decodePeaks(previousCommitment);
  if (previousPeaks === undefined) return undefined;
  return { form01, peaks, previousPeaks };
}

/**
 * The checks on a decoded statement's claims, which need no key: sizes, the
 * subject, `issued_at`, the commitments and the consistency proof.
 */
async function checkpointClaimsHold(
  crypto: CheckpointCrypto,
  statement: NonNullable<ReturnType<typeof decodeCheckpointStatement>>,
): Promise<boolean> {
  const { claims } = statement;
  const logSize = claims.get("log_size");
  const previousSize = claims.get("prev_size");
  const issuedAt = claims.get("issued_at");
  if (
    !Number.isSafeInteger(logSize) ||
    (logSize as number) < 0 ||
    (logSize as number) >= MAX_LOG_SIZE ||
    !Number.isSafeInteger(previousSize) ||
    (previousSize as number) < 0 ||
    (previousSize as number) > (logSize as number) ||
    typeof issuedAt !== "string" ||
    !isRfc3339(issuedAt)
  )
    return false;
  const logSizeBig = BigInt(logSize as number);
  const previousSizeBig = BigInt(previousSize as number);
  const commitmentClaim = claims.get("commitment");
  const leaves = claims.get("leaf_count");
  // CLL -04 check 5: an entry count that is stated must be the log size's.
  if (leaves !== undefined && leaves !== Number(leafCount(logSizeBig)))
    return false;
  const selected = claimPeaks(claims);
  if (selected === undefined) return false;
  const { form01, peaks } = selected;
  const decodePeaks = form01 ? decodePeaks01 : decodePeaks04;
  if (peaks.length !== peakCount(logSizeBig)) return false;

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
      !bytesEqual(previousCommitment, commitmentClaim as Uint8Array)
    )
      return false;
  } else {
    const previousPeaks = decodePeaks(previousCommitment);
    if (
      previousPeaks === undefined ||
      previousPeaks.length !== peakCount(previousSizeBig)
    )
      return false;
    const proof = claims.get("consistency_proof");
    let witness: Uint8Array[][];
    if (form01) {
      if (!(proof instanceof Map)) return false;
      const sizeA = proof.get("size_a");
      const sizeB = proof.get("size_b");
      const oldPeaks = proof.get("old_peaks");
      const wit = proof.get("witness");
      const newPeaks = proof.get("new_peaks");
      if (
        sizeA !== previousSize ||
        sizeB !== logSize ||
        !Array.isArray(oldPeaks) ||
        !Array.isArray(newPeaks) ||
        !Array.isArray(wit) ||
        oldPeaks.some(
          (peak) => !(peak instanceof Uint8Array) || peak.length !== 32,
        ) ||
        newPeaks.some(
          (peak) => !(peak instanceof Uint8Array) || peak.length !== 32,
        ) ||
        wit.some(
          (path) =>
            !Array.isArray(path) ||
            path.some(
              (hash) => !(hash instanceof Uint8Array) || hash.length !== 32,
            ),
        ) ||
        !bytesEqual(
          encodeCanonical(oldPeaks),
          encodeCanonical(previousPeaks),
        ) ||
        !bytesEqual(encodeCanonical(newPeaks), encodeCanonical(peaks))
      )
        return false;
      witness = wit as Uint8Array[][];
    } else {
      // [size-1, size-2, consistency-paths, right-peaks], canonically encoded.
      if (!(proof instanceof Uint8Array)) return false;
      let content: unknown;
      try {
        content = decode(proof, {
          allowIndefinite: false,
          coerceUndefinedToNull: false,
        });
      } catch {
        return false;
      }
      const isNode = (node: unknown): boolean =>
        node instanceof Uint8Array && node.length === 32;
      if (
        !Array.isArray(content) ||
        content.length !== 4 ||
        !bytesEqual(encodeCanonical(content), proof) ||
        content[0] !== previousSize ||
        content[1] !== logSize
      )
        return false;
      const [, , paths, right] = content as [
        unknown,
        unknown,
        unknown,
        unknown,
      ];
      if (
        !Array.isArray(paths) ||
        !Array.isArray(right) ||
        paths.some((path) => !Array.isArray(path) || !path.every(isNode)) ||
        !right.every(isNode)
      )
        return false;
      // The right peaks are the new peaks no path reaches: the tail of them.
      const covered = coveredPeaks(previousSizeBig, logSizeBig);
      if (
        covered === undefined ||
        right.length !== peaks.length - covered ||
        !right.every((node, i) =>
          bytesEqual(node as Uint8Array, peaks[covered + i]!),
        )
      )
        return false;
      witness = paths as Uint8Array[][];
    }
    if (
      !(await verifyConsistency(
        crypto.hash,
        await rootFromPeaks(crypto.hash, previousPeaks),
        await rootFromPeaks(crypto.hash, peaks),
        {
          oldSize: previousSizeBig,
          newSize: logSizeBig,
          oldPeaks: previousPeaks,
          witness,
          newPeaks: peaks,
        },
      ))
    )
      return false;
  }
  return true;
}

/**
 * The sentence a reader is shown for the outcome `earlier-form`: a checkpoint
 * in the draft -01 claims form whose signature, claims and proof check out.
 * Draft -06 does not define that form, so it is not reported verified.
 */
export const EARLIER_FORM_SENTENCE =
  "This checkpoint is in the earlier form of draft -01. Its signature, its claims and any consistency proof it carries are valid, but it is not verified under the current checkpoint format.";

/**
 * Without `trustedKeys`, an Ed25519 statement verifies under the key its
 * `kid` carries. With them it verifies only under a key trusted for its log,
 * Ed25519 or ML-DSA-65/-87, and an empty list trusts nothing. A statement in
 * the draft -01 form does not verify here (`EARLIER_FORM_SENTENCE`).
 */
export function verifyCheckpointWith(
  platform: CheckpointCrypto,
  cose: Uint8Array,
  trustedKeys?: readonly TrustedKey[],
): Promise<boolean> {
  return verifyFormWith(false, platform, cose, trustedKeys);
}

/**
 * The named read of a stored checkpoint in the draft -01 form, outside draft
 * -06: every check `verifyCheckpointWith` makes, for that form alone.
 */
export function verifyEarlierFormCheckpointWith(
  platform: CheckpointCrypto,
  cose: Uint8Array,
  trustedKeys?: readonly TrustedKey[],
): Promise<boolean> {
  return verifyFormWith(true, platform, cose, trustedKeys);
}

async function verifyFormWith(
  earlierForm: boolean,
  platform: CheckpointCrypto,
  cose: Uint8Array,
  trustedKeys?: readonly TrustedKey[],
): Promise<boolean> {
  const crypto = guardedCrypto(platform);
  try {
    // Before the copy, so a huge input costs nothing.
    if (cose.length > limits.checkpointPayload) return false;
    // The keys as they stand at the call: a caller changing the list or a key's
    // bytes during an await changes nothing.
    const keys = keysAtCall(trustedKeys);
    const statement = decodeCheckpointStatement(
      Uint8Array.from(cose),
      keys !== undefined,
    );
    if (
      statement === undefined ||
      !(await checkpointClaimsHold(crypto, statement)) ||
      claimPeaks(statement.claims)!.form01 !== earlierForm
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
  } catch (error) {
    if (error instanceof HashFailureError) throw error;
    return false;
  }
}

/**
 * Why a checkpoint does or does not verify. `no-covering-key`: it reads as a
 * checkpoint, but no key given here covers it, so its signature was not
 * checked. `signature-invalid`: a covering key's signature does not verify.
 * `malformed`: it fails a check that needs no key (the COSE shape, the
 * protected header, the claims), whatever keys are given.
 * `claims-not-deterministic`: the signature holds under a covering key (the
 * statement's own `kid` for Ed25519 with no key list), but the claims map is
 * not in the key order RFC 8949 Section 4.2.1 requires, and that is the only
 * thing wrong with it. Without a covering key, or with a bad signature, such a
 * statement is `malformed`. `later-form`: the protected header states the
 * content type of a later checkpoint form
 * (`application/cll-checkpoint-v2` or a higher number) and a covering key's
 * signature verifies; the payload is not read and the statement is not
 * accepted. `earlier-form`: it would verify, but its claims
 * are in the draft -01 form (`EARLIER_FORM_SENTENCE`).
 */
export type CheckpointOutcome =
  | "verified"
  | "earlier-form"
  | "no-covering-key"
  | "signature-invalid"
  | "malformed"
  | "claims-not-deterministic"
  | "later-form";

/**
 * A covering key is one trusted for the statement's log, for its algorithm,
 * with its `kid` as identifier. Without `trustedKeys`, an Ed25519 statement
 * (-8 or -19) is checked under the key its `kid` carries and an ML-DSA
 * statement has no covering key. Once a list is given, even an empty one, the
 * `kid` is never a key by itself.
 */
export async function checkpointOutcomeWith(
  platform: CheckpointCrypto,
  cose: Uint8Array,
  trustedKeys?: readonly TrustedKey[],
): Promise<CheckpointOutcome> {
  const crypto = guardedCrypto(platform);
  try {
    if (cose.length > limits.checkpointPayload) return "malformed";
    const keys = keysAtCall(trustedKeys);
    const bytes = Uint8Array.from(cose);
    const later = decodeCheckpointStatement(
      bytes,
      true,
      ALGORITHMS,
      true,
      true,
    );
    if (later !== undefined) {
      const key = keys && selectKey(later, keys);
      if (key === undefined) return "no-covering-key";
      return verifySignature(
        key.publicKey,
        BigInt(later.alg),
        signatureMessage(later.items),
        later.items[3],
      )
        ? "later-form"
        : "signature-invalid";
    }
    const read = (ordered: boolean) => {
      const statement = decodeCheckpointStatement(
        bytes,
        keys !== undefined,
        ALGORITHMS,
        ordered,
      );
      // Only a key list can verify ML-DSA, so its rules apply to such a
      // statement even when the caller gave none.
      return statement?.alg === -49 || statement?.alg === -50
        ? decodeCheckpointStatement(bytes, true, undefined, ordered)
        : statement;
    };
    // Reading throws when the claims break the encoding rule. Without the key
    // order it reads only a statement whose claims are out of order and
    // nothing else.
    let orderOnly = false;
    let statement: ReturnType<typeof read>;
    try {
      statement = read(true);
    } catch {
      statement = read(false);
      orderOnly = true;
    }
    if (
      statement === undefined ||
      statement.items[3].length !== signatureLength(statement.alg) ||
      !(await checkpointClaimsHold(crypto, statement))
    )
      return "malformed";
    // Out of key order, only a statement whose signature holds is named for
    // it; every other outcome is what any statement refused on its claims is.
    const { form01 } = claimPeaks(statement.claims)!;
    const named = (outcome: CheckpointOutcome): CheckpointOutcome =>
      !orderOnly
        ? outcome === "verified" && form01
          ? "earlier-form"
          : outcome
        : outcome === "verified"
          ? "claims-not-deterministic"
          : "malformed";
    const { items, kid, alg } = statement;
    const message = signatureMessage(items);
    if (keys === undefined) {
      if (!ED25519_ALGORITHMS.includes(alg)) return named("no-covering-key");
      return named(
        (await crypto.verifyEd25519(kid, message, items[3])) === true
          ? "verified"
          : "signature-invalid",
      );
    }
    const key = selectKey(statement, keys);
    if (key === undefined) return named("no-covering-key");
    return named(
      verifySignature(key.publicKey, BigInt(alg), message, items[3])
        ? "verified"
        : "signature-invalid",
    );
  } catch (error) {
    if (error instanceof HashFailureError) throw error;
    return "malformed";
  }
}

/**
 * The top-level claim names, in wire order, that the Rust 0.2.0 writer
 * (`checkpoint_to_cose`) produced: the six it always writes, then `cadence`
 * when given, then `consistency_proof` when given. Rust 0.1.0 wrote the same
 * prefix, so the same lists cover it.
 */
const RUST_0_2_0_CLAIM_ORDERS: readonly (readonly string[])[] = [
  [],
  ["cadence"],
  ["consistency_proof"],
  ["cadence", "consistency_proof"],
].map((tail) => [
  "kind",
  "log_size",
  "commitment",
  "prev_size",
  "prev_commitment",
  "issued_at",
  ...tail,
]);

/**
 * `checkpointOutcome` and one fact more. `rust020Order` is true only when
 * `outcome` is `claims-not-deterministic` and the claims map's top-level keys
 * are, in wire order, one of the four key lists the Rust 0.2.0 writer produced
 * (and earlier Rust releases). True when the claims are in the order the Rust
 * 0.2.0 writer used. It does not show which software wrote the statement,
 * never makes a statement valid, and is not a check to use in place of
 * `outcome`.
 */
export interface CheckpointOutcomeDetail {
  readonly outcome: CheckpointOutcome;
  readonly rust020Order: boolean;
  /**
   * The claims as signed, for `claims-not-deterministic` only (its signature
   * holds under a covering key and claim order is its only fault): what
   * `checkpointMetadata` returns for a verified statement, with `timestamp`
   * the original signed text. Absent for every other outcome.
   */
  readonly claims?: CheckpointMetadata;
}

/**
 * `checkpointOutcomeWith`, with whether a `claims-not-deterministic`
 * statement's claim order is one the Rust 0.2.0 writer produced.
 */
export async function checkpointOutcomeDetailWith(
  platform: CheckpointCrypto,
  cose: Uint8Array,
  trustedKeys?: readonly TrustedKey[],
): Promise<CheckpointOutcomeDetail> {
  let bytes: Uint8Array;
  try {
    // One copy, so a caller changing its buffer during the await changes
    // nothing; a statement over the size limit is refused before the copy.
    if (cose.length > limits.checkpointPayload)
      return { outcome: "malformed", rust020Order: false };
    bytes = Uint8Array.from(cose);
  } catch {
    return { outcome: "malformed", rust020Order: false };
  }
  const outcome = await checkpointOutcomeWith(platform, bytes, trustedKeys);
  if (outcome !== "claims-not-deterministic")
    return { outcome, rust020Order: false };
  try {
    const statement = decodeCheckpointStatement(bytes, true, undefined, false)!;
    const names = readStrictCbor(statement.items[2], false, false, true).map(
      ([key]) => decodeItem(key) as string,
    );
    return {
      outcome,
      rust020Order: RUST_0_2_0_CLAIM_ORDERS.some(
        (order) =>
          order.length === names.length &&
          order.every((name, i) => name === names[i]),
      ),
      // The signature held and only the order failed, so the claims read as
      // they do for a verified statement once the order check is dropped.
      claims: await metadataOf(guardedCrypto(platform), statement),
    };
  } catch (error) {
    if (error instanceof HashFailureError) throw error;
    return { outcome, rust020Order: false };
  }
}

/** Return linkage metadata only after the complete checkpoint validates. */
export async function checkpointMetadataWith(
  platform: CheckpointCrypto,
  statement: Uint8Array,
  trustedKeys?: readonly TrustedKey[],
): Promise<CheckpointMetadata | undefined> {
  const crypto = guardedCrypto(platform);
  if (statement.length > limits.checkpointPayload) return undefined;
  // One copy, so a caller changing its buffer during the await changes nothing.
  const cose = Uint8Array.from(statement);
  if (!(await verifyCheckpointWith(crypto, cose, trustedKeys)))
    return undefined;
  // It verified, so it decodes.
  return metadataOf(
    crypto,
    decodeCheckpointStatement(cose, trustedKeys !== undefined)!,
  );
}

/** `checkpointMetadataWith` as the named read of the draft -01 form. */
export async function earlierFormCheckpointMetadataWith(
  platform: CheckpointCrypto,
  statement: Uint8Array,
  trustedKeys?: readonly TrustedKey[],
): Promise<CheckpointMetadata | undefined> {
  const crypto = guardedCrypto(platform);
  if (statement.length > limits.checkpointPayload) return undefined;
  const cose = Uint8Array.from(statement);
  if (!(await verifyEarlierFormCheckpointWith(crypto, cose, trustedKeys)))
    return undefined;
  // It verified, so it decodes.
  return metadataOf(
    crypto,
    decodeCheckpointStatement(cose, trustedKeys !== undefined)!,
  );
}

/** The linkage metadata of a decoded statement, the claims as signed. */
/** The log id of `(iss, sub)`: both, joined by U+001F, when they differ. */
const logIdOf = (iss: string, sub: string): string =>
  sub === iss ? iss : `${iss}\u001f${sub}`;

/**
 * The log id a checkpoint's signed claims name. Writers sign sub equal to iss.
 * Ed25519 checkpoints signed before -02 carry "<iss>#<size>", which names the
 * same log. Any other sub is another log of the same issuer.
 */
const signedLogId = ({
  logId: iss,
  subject,
  claims,
  alg,
}: {
  logId: string;
  subject: string;
  claims: Map<string, unknown>;
  alg: number;
}): string =>
  ED25519_ALGORITHMS.includes(alg) &&
  // A later form's claims are not read, so it has no pre-02 subject.
  claims.has("log_size") &&
  subject === `${iss}#${claims.get("log_size") as number}`
    ? iss
    : logIdOf(iss, subject);

async function metadataOf(
  crypto: CheckpointCrypto,
  decoded: NonNullable<ReturnType<typeof decodeCheckpointStatement>>,
): Promise<CheckpointMetadata> {
  const { claims, kid, logId: issuer, subject, alg } = decoded;
  const previousSize = BigInt(claims.get("prev_size") as number);
  const { peaks, previousPeaks } = claimPeaks(claims)!;
  return {
    logId: signedLogId({ logId: issuer, subject, claims, alg }),
    issuer,
    size: BigInt(claims.get("log_size") as number),
    peaks,
    previousSize,
    previousPeaks,
    root: toHex(await rootFromPeaks(crypto.hash, peaks)),
    previousRoot:
      previousSize === 0n
        ? ""
        : toHex(await rootFromPeaks(crypto.hash, previousPeaks)),
    keyId: toHex(kid),
    timestamp: claims.get("issued_at") as string,
    ...decoded.cadence,
  };
}
