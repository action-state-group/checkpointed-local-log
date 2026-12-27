// A CBOR decoder for witness receipts under the receipt encoding rule of
// action-state-group/agent-action-capsule ts/src/cose-receipt.ts
// (decodeReceiptItem) at c4b83db74b311af1c2c816f8866a940bff4f2347,
// agent-action-capsule#523 (BSD-3-Clause, Copyright (c) 2026 Action State
// Group, Inc.), so the two receipt verifiers decode the same bytes the same
// way (checkpoint-conformance-vectors/receipt-vectors.json).

// Whether no narrower float holds the same value, with 0x7e00 the one NaN
// (RFC 8949 Section 4.2.2).
export const shortestFloat = (bytes: Uint8Array): boolean => {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.length);
  if (bytes.length === 2) {
    const bits = view.getUint16(0);
    return (
      (bits & 0x7c00) !== 0x7c00 || (bits & 0x3ff) === 0 || bits === 0x7e00
    );
  }
  const value = bytes.length === 4 ? view.getFloat32(0) : view.getFloat64(0);
  if (Number.isNaN(value)) return false;
  return bytes.length === 4 ? !fitsHalf(value) : Math.fround(value) !== value;
};

const fitsHalf = (value: number): boolean => {
  if (value === 0 || !Number.isFinite(value)) return true;
  const size = Math.abs(value);
  if (size < 2 ** -14) return Number.isInteger(size * 2 ** 24);
  if (size > 65504) return false;
  // A half keeps 10 fraction bits of the 52.
  const view = new DataView(new ArrayBuffer(8));
  view.setFloat64(0, value);
  return view.getUint32(4) === 0 && (view.getUint32(0) & 0x3ff) === 0;
};

// Whether data, what follows the head of tag, is not a bignum written wider
// than preferred serialization allows (RFC 8949 Section 3.4.3): one that major
// type 0 or 1 can carry, or one with a leading zero.
export const minimalBignum = (
  tag: number | bigint,
  data: Uint8Array,
): boolean => {
  if (Number(tag) !== 2 && Number(tag) !== 3) return true;
  if (data.length === 0 || data[0]! >>> 5 !== 2) return true;
  const info = data[0]! & 31;
  if (info > 27) return false;
  const width = info < 24 ? 0 : 1 << (info - 24);
  let length = info < 24 ? info : 0;
  for (let i = 1; i <= width; i += 1) length = length * 256 + (data[i] ?? 0);
  return length > 8 && !!data[1 + width];
};

/** The deepest nesting the receipt encoding rule allows. */
const MAX_DEPTH = 16;
const COSE_SIGN1_TAG = 18n;
const INT64_MIN = -(1n << 63n);

/** A decoded CBOR item under the receipt encoding rule. */
export type CborValue =
  | bigint
  | boolean
  | null
  | string
  | Uint8Array
  | readonly CborValue[]
  | CborMap
  | CborTag
  | CborFloat;
/** A float, decoded only where the caller allows floats; never read. */
export class CborFloat {}
/** A simple value other than false, true and null, decoded only inside an opaque claim value; never read. */
export class CborSimple {}
export class CborMap {
  public constructor(
    public readonly entries: readonly (readonly [CborValue, CborValue])[],
  ) {}
  public has(key: bigint | string): boolean {
    return this.entries.some(([k]) => k === key);
  }
  public get(key: bigint | string): CborValue | undefined {
    return this.entries.find(([k]) => k === key)?.[1];
  }
}
export class CborTag {
  public constructor(
    public readonly tag: bigint,
    public readonly value: CborValue,
  ) {}
}

const utf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

/**
 * Decode one CBOR item under the receipt encoding rule of
 * agent-action-capsule's interop profile v1 section 6.2.2: no trailing bytes,
 * definite lengths, the shortest form of every argument, no repeated map key,
 * integers from -2^63 to 2^64 - 1 (down to -2^64 inside an opaque value),
 * integer or text map keys, valid UTF-8, no
 * float, no simple value but false, true and null, no tag but an outer 18
 * when `topTag`, and at most 16 levels. Map order is not checked. Throws
 * otherwise. `floats` accepts floats, as {@link CborFloat}: a checkpoint may
 * carry claims a verifier must ignore. `maxItems` bounds the array elements
 * and map entries, all levels together. `opaqueValue`, called with each text
 * key of the top-level map, says whether that entry's value is opaque: any tag
 * (its content one level deeper, not interpreted) and any simple value but an
 * extended one below 32 is accepted in it, as {@link CborTag} and
 * {@link CborSimple}; every other rule holds.
 */
export function decodeReceiptItem(
  data: Uint8Array,
  topTag: boolean,
  floats = false,
  maxItems = Number.POSITIVE_INFINITY,
  opaqueValue?: (key: string) => boolean,
): CborValue {
  let offset = 0;
  let items = 0;
  const byte = (): number => {
    const value = data[offset++];
    if (value === undefined) throw new SyntaxError("truncated CBOR");
    return value;
  };
  const take = (length: bigint): Uint8Array => {
    if (BigInt(offset) + length > BigInt(data.length))
      throw new SyntaxError("truncated CBOR");
    const value = data.slice(offset, offset + Number(length));
    offset += Number(length);
    return value;
  };
  const argument = (add: number): bigint => {
    if (add < 24) return BigInt(add);
    const width = [1, 2, 4, 8][add - 24];
    if (width === undefined)
      throw new SyntaxError("indefinite or reserved CBOR length");
    let value = 0n;
    for (let i = 0; i < width; i += 1) value = (value << 8n) | BigInt(byte());
    if (value < [24n, 1n << 8n, 1n << 16n, 1n << 32n][add - 24]!)
      throw new SyntaxError("CBOR argument is not in its shortest form");
    return value;
  };
  const item = (depth: number, opaque = false): CborValue => {
    if (depth > MAX_DEPTH) throw new SyntaxError("CBOR nesting too deep");
    const first = byte(),
      major = first >>> 5,
      add = first & 31;
    if (major === 7) {
      if (add === 20) return false;
      if (add === 21) return true;
      if (add === 22) return null;
      if (opaque && (add < 20 || add === 23)) return new CborSimple();
      if (opaque && add === 24) {
        if (byte() < 32) throw new SyntaxError("an extended simple value < 32");
        return new CborSimple();
      }
      if (floats && add >= 25 && add <= 27) {
        if (!shortestFloat(take(BigInt(1 << (add - 24)))))
          throw new SyntaxError("a float that is not in its shortest form");
        return new CborFloat();
      }
      throw new SyntaxError("a float or a simple value");
    }
    const length = argument(add);
    if (major === 0) return length;
    if (major === 1) {
      if (!opaque && -1n - length < INT64_MIN)
        throw new SyntaxError("an integer below -2^63");
      return -1n - length;
    }
    if (major === 2) return take(length);
    if (major === 3) return utf8.decode(take(length));
    if (major === 6) {
      if (opaque) {
        if (!minimalBignum(length, data.subarray(offset)))
          throw new SyntaxError("a bignum that is not in its shortest form");
        return new CborTag(length, item(depth + 1, true));
      }
      if (!(depth === 0 && topTag && length === COSE_SIGN1_TAG))
        throw new SyntaxError("a tag other than the outer tag 18");
      return new CborTag(length, item(depth + 1));
    }
    // Every element takes at least one byte: refuse a count the rest of the
    // input cannot hold before looping over it.
    if (length > BigInt(data.length - offset))
      throw new SyntaxError("truncated CBOR");
    // Array elements plus map entries, all levels together.
    items += Number(length);
    if (items > maxItems) throw new SyntaxError("too many CBOR elements");
    if (major === 4) {
      const out: CborValue[] = [];
      for (let i = 0n; i < length; i += 1n) out.push(item(depth + 1, opaque));
      return out;
    }
    const entries: [CborValue, CborValue][] = [],
      keys = new Set<string>();
    for (let i = 0n; i < length; i += 1n) {
      const key = item(depth + 1, opaque);
      if (typeof key !== "bigint" && typeof key !== "string")
        throw new SyntaxError("a map key that is not an integer or text");
      const identity =
        typeof key === "bigint" ? `i${key}` : `t${JSON.stringify(key)}`;
      if (keys.has(identity)) throw new SyntaxError("duplicate CBOR map key");
      keys.add(identity);
      entries.push([
        key,
        item(
          depth + 1,
          opaque ||
            (depth === 0 && typeof key === "string" && !!opaqueValue?.(key)),
        ),
      ]);
    }
    return new CborMap(entries);
  };
  const value = item(0);
  if (offset !== data.length) throw new SyntaxError("trailing CBOR bytes");
  return value;
}
