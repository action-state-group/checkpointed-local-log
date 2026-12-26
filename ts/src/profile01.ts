// Leaf values and inclusion proofs of draft-ietf-scitt-receipts-mmr-profile-01,
// mirroring python/checkpoint/profile01.py.
//
// The -01 profile fixes the leaf value (Section 4) and gives the inclusion
// proof an optional third element, ts-leaf-data (Section 5). Interior node
// values, sizes, accumulators and consistency proofs are unchanged. A CLL
// entry is the profile's entry-digest and a CLL leaf has empty ts-leaf-data;
// `MmrTree.append(entry)` appends one when the tree's leaf format is
// `"mmr-profile-01"` (the default), as does
// `MmrTree.appendLeafValue(leafValue(tree.size, new Uint8Array(), entry))`. The vectors in mmr-profile-01-vectors/ pin every value here.
import { MissingLeafFormatError } from "./errors.js";
import { decodeReceiptItem, type CborValue } from "./cbor-strict.js";
import { sha256 } from "./sha256.js";

/** The greatest height of a peak (Section 2); bounds a path's length. */
export const MAX_PEAK_HEIGHT = 62;

const DIGEST_LEN = 32;
const INDEX_LIMIT = (1n << 64n) - 1n;

function requireIndex(index: bigint): bigint {
  if (typeof index !== "bigint" || index < 0n || index >= INDEX_LIMIT)
    throw new RangeError("index must be a bigint in [0, 2^64 - 1)");
  return index;
}
function requireValue(value: Uint8Array, what: string): Uint8Array {
  if (!(value instanceof Uint8Array) || value.length !== DIGEST_LEN)
    throw new TypeError(`${what} must be ${DIGEST_LEN} bytes`);
  return Uint8Array.from(value);
}
const concat = (...parts: readonly Uint8Array[]): Uint8Array => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
};
const be64 = (n: bigint): Uint8Array => {
  const x = new Uint8Array(8);
  new DataView(x.buffer).setBigUint64(0, n);
  return x;
};
// Height (0 = leaf level) of the node at zero-based index `pos`.
function heightAt(pos: bigint): number {
  let pos1 = pos + 1n,
    h = 0n;
  while ((1n << (h + 1n)) - 1n < pos1) h += 1n;
  while (h > 0n) {
    if (pos1 === (1n << (h + 1n)) - 1n) return Number(h);
    const leftSize = (1n << h) - 1n;
    if (pos1 > leftSize) pos1 -= leftSize;
    h -= 1n;
  }
  return 0;
}

/**
 * SHA-256(0x00 || be64(index + 1) || SHA-256(tsLeafData) || entryDigest),
 * with `index` the zero-based MMR node index the leaf occupies (Section 4.3).
 */
export function leafValue(
  index: bigint,
  tsLeafData: Uint8Array,
  entryDigest: Uint8Array,
): Uint8Array {
  requireIndex(index);
  if (!(tsLeafData instanceof Uint8Array))
    throw new TypeError("tsLeafData must be a Uint8Array");
  const digest = requireValue(entryDigest, "entryDigest");
  return sha256(
    concat(Uint8Array.of(0), be64(index + 1n), sha256(tsLeafData), digest),
  );
}

/**
 * How a CLL turns an entry into a leaf node. `"mmr-profile-01"` is the leaf
 * the posted CLL -03 and -04 specify: `leafValue(index, empty, entry)`.
 * `"cll-02"` is the leaf of CLL -02, `SHA-256(0x00 || entry)`, which logs
 * written before the -01 leaf became the default carry.
 */
export type LeafFormat = "mmr-profile-01" | "cll-02";
/**
 * The leaf of a tree built without a store. A runner's default is its store's
 * (`LeafFormatDefault`).
 */
export const DEFAULT_LEAF_FORMAT: LeafFormat = "mmr-profile-01";
const LEAF_FORMATS: readonly string[] = ["mmr-profile-01", "cll-02"];

/** Throws unless `format` is one of the two leaf formats. */
export function requireLeafFormat(format: unknown): LeafFormat {
  if (format === undefined || format === null || format === "")
    throw new MissingLeafFormatError();
  if (typeof format !== "string" || !LEAF_FORMATS.includes(format))
    throw new TypeError(
      `leaf format must be "mmr-profile-01" or "cll-02": ${String(format)}`,
    );
  return format as LeafFormat;
}

/**
 * The leaf node of `entry` in `format`, with `index` the zero-based MMR node
 * index the leaf occupies (the log's size before the append). `"cll-02"`
 * ignores `index`.
 */
export function cllLeaf(
  format: LeafFormat,
  index: bigint,
  entry: Uint8Array,
): Uint8Array {
  if (requireLeafFormat(format) === "mmr-profile-01")
    return leafValue(index, new Uint8Array(), entry);
  return sha256(concat(Uint8Array.of(0), requireValue(entry, "entry")));
}

/**
 * The leaf format of a log, read from its first leaf: `node0` is the node at
 * index 0 and `entry1` the entry it was made from. Throws when `node0` is the
 * leaf of `entry1` in neither format.
 */
export function detectLeafFormat(
  node0: Uint8Array,
  entry1: Uint8Array,
): LeafFormat {
  const node = requireValue(node0, "node0");
  const same = (x: Uint8Array): boolean => x.every((b, i) => b === node[i]);
  if (same(cllLeaf("mmr-profile-01", 0n, entry1))) return "mmr-profile-01";
  if (same(cllLeaf("cll-02", 0n, entry1))) return "cll-02";
  throw new RangeError(
    "the log's first node is not the leaf of its first entry in either leaf format",
  );
}

/**
 * The peak `path` implies for `nodeValue` at `index` (the profile's
 * included_root, Section 6.2). Throws when a path element is not 32 bytes or
 * the path is longer than Section 6.1 step 2 allows.
 */
export function includedPeak(
  index: bigint,
  nodeValue: Uint8Array,
  path: readonly Uint8Array[],
): Uint8Array {
  let i = requireIndex(index);
  let root = requireValue(nodeValue, "nodeValue");
  let g = heightAt(i);
  if (g + path.length > MAX_PEAK_HEIGHT)
    throw new RangeError("inclusion path is longer than any peak allows");
  for (const element of path) {
    const sibling = requireValue(element, "inclusion path element");
    if (heightAt(i + 1n) > g) {
      // The parent of a right sibling is stored immediately after it.
      i += 1n;
      root = sha256(concat(be64(i + 1n), sibling, root));
    } else {
      // The parent of a left sibling follows its right sibling.
      i += 2n << BigInt(g);
      root = sha256(concat(be64(i + 1n), root, sibling));
    }
    g += 1;
  }
  return root;
}

// The shortest-form CBOR head of major type `major` with argument `n`.
function head(major: number, n: bigint): Uint8Array {
  const m = major << 5;
  if (n < 24n) return Uint8Array.of(m | Number(n));
  const [add, width] =
    n < 1n << 8n
      ? [24, 1]
      : n < 1n << 16n
        ? [25, 2]
        : n < 1n << 32n
          ? [26, 4]
          : [27, 8];
  const out = new Uint8Array(1 + width);
  out[0] = m | add;
  for (let k = 0; k < width; k += 1)
    out[width - k] = Number((n >> BigInt(8 * k)) & 0xffn);
  return out;
}

/**
 * Deterministic CBOR `[index, inclusion-path, ? ts-leaf-data]`. ts-leaf-data
 * is omitted when empty, so a proof has one encoding (Section 5).
 */
export function encodeInclusionProof(
  index: bigint,
  path: readonly Uint8Array[],
  tsLeafData: Uint8Array = new Uint8Array(),
): Uint8Array {
  requireIndex(index);
  const elements = path.map((x) => requireValue(x, "inclusion path element"));
  if (!(tsLeafData instanceof Uint8Array))
    throw new TypeError("tsLeafData must be a Uint8Array");
  const parts = [
    head(4, tsLeafData.length ? 3n : 2n),
    head(0, index),
    head(4, BigInt(elements.length)),
    ...elements.flatMap((x) => [head(2, BigInt(x.length)), x]),
  ];
  if (tsLeafData.length)
    parts.push(head(2, BigInt(tsLeafData.length)), tsLeafData);
  return concat(...parts);
}

/** A decoded `inclusion-proof-content`. */
export interface InclusionProofContent {
  readonly index: bigint;
  readonly path: readonly Uint8Array[];
  /** Empty when the proof has no ts-leaf-data element. */
  readonly tsLeafData: Uint8Array;
}

/**
 * Decode `inclusion-proof-content`. Refuses bytes that are not one
 * deterministically encoded array of an unsigned index, an array of 32-byte
 * node values and, optionally, a non-empty byte string. An empty ts-leaf-data
 * element is refused because the profile requires it to be omitted.
 */
export function decodeInclusionProof(blob: Uint8Array): InclusionProofContent {
  let item: CborValue;
  try {
    item = decodeReceiptItem(blob, false);
  } catch (error) {
    throw new TypeError(`inclusion proof: ${(error as Error).message}`);
  }
  if (!Array.isArray(item) || (item.length !== 2 && item.length !== 3))
    throw new TypeError(
      "inclusion proof must be [index, inclusion-path, ? ts-leaf-data]",
    );
  const [index, path, ts] = item as readonly CborValue[];
  if (typeof index !== "bigint" || index < 0n)
    throw new TypeError("inclusion proof index must be an unsigned integer");
  if (!Array.isArray(path))
    throw new TypeError("inclusion-path must be an array");
  const elements = path as readonly CborValue[];
  if (
    !elements.every((x) => x instanceof Uint8Array && x.length === DIGEST_LEN)
  )
    throw new TypeError(
      `every inclusion-path element must be ${DIGEST_LEN} bytes`,
    );
  let tsLeafData: Uint8Array = new Uint8Array();
  if (item.length === 3) {
    if (!(ts instanceof Uint8Array))
      throw new TypeError("ts-leaf-data must be a byte string");
    if (ts.length === 0)
      throw new TypeError("an empty ts-leaf-data must be omitted");
    tsLeafData = ts;
  }
  if (heightAt(index) + elements.length > MAX_PEAK_HEIGHT)
    throw new RangeError("inclusion path is longer than any peak allows");
  return { index, path: elements as Uint8Array[], tsLeafData };
}
