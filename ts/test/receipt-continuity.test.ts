// SPDX-License-Identifier: Apache-2.0
import { decode, encode, rfc8949EncodeOptions } from "cborg";
import {
  createHash,
  createPrivateKey,
  createPublicKey,
  sign,
} from "node:crypto";
import { beforeAll, describe, expect, it } from "vitest";
import {
  checkpointEntryHash,
  CLL_CONTINUITY_LABEL,
  createCheckpointIdentity,
  MmrTree,
  ReceiptVerifier,
  signCheckpoint,
  type WitnessReceipt,
} from "../src/index.js";

const cbor = (value: unknown): Uint8Array =>
  encode(value, rfc8949EncodeOptions);
const sha = (...parts: Uint8Array[]): Buffer =>
  createHash("sha256").update(Buffer.concat(parts)).digest();

const key = createPrivateKey({
  key: Buffer.from(`302e020100300506032b657004220420${"07".repeat(32)}`, "hex"),
  format: "der",
  type: "pkcs8",
});
const publicKey = createPublicKey(key)
  .export({ format: "der", type: "spki" })
  .subarray(12);
const verifier = new ReceiptVerifier(publicKey);

/** A Receipt over the checkpoint's log entry, alone in the tree. */
async function receipt(
  cose: Uint8Array,
  claim: unknown,
): Promise<Required<Omit<WitnessReceipt, "unsignedWitnessReason">>> {
  const entry = (await checkpointEntryHash(cose))!;
  const headers = new Map<bigint, unknown>([
    [1n, -8n],
    [395n, 1n],
  ]);
  if (claim !== undefined) headers.set(CLL_CONTINUITY_LABEL, claim);
  const protectedBytes = cbor(headers);
  const root = sha(Uint8Array.of(0), entry);
  const signature = sign(
    null,
    cbor(["Signature1", protectedBytes, new Uint8Array(), root]),
    key,
  );
  const unprotected = new Map([[396, new Map([[-1, [cbor([1, 0, []])]]])]]);
  return {
    bytes: Uint8Array.of(
      0xd2,
      ...cbor([protectedBytes, unprotected, null, Uint8Array.from(signature)]),
    ),
    entryHash: Buffer.from(entry).toString("hex"),
    entryHashScheme: "legacy",
    leafIndex: 0,
    treeSize: 1,
  };
}

/** A signed checkpoint and the digest cll-continuity names it by. */
interface Signed {
  readonly cose: Uint8Array;
  readonly digest: Uint8Array;
}

async function proofSince(tree: MmrTree, size: bigint) {
  const proof = await tree.consistencyProof(size);
  return {
    sizeA: proof.oldSize,
    sizeB: proof.newSize,
    oldPeaks: proof.oldPeaks,
    witness: proof.witness,
    newPeaks: proof.newPeaks,
  };
}

// The first checkpoint of a log, and the one that follows it.
let first: Signed;
let later: Signed;

beforeAll(async () => {
  const identity = createCheckpointIdentity(Buffer.alloc(32, 9));
  const tree = new MmrTree();
  const signed = async (previous: {
    size: bigint;
    peaks: readonly Uint8Array[];
  }): Promise<Signed> => {
    const { cose } = await signCheckpoint({
      logId: "continuity-log",
      mmrSize: tree.size,
      peaks: tree.peakHashes(),
      previousSize: previous.size,
      previousPeaks: previous.peaks,
      ...(previous.size === 0n
        ? {}
        : { consistencyProof: await proofSince(tree, previous.size) }),
      timestamp: "2026-09-01T00:00:00Z",
      identity,
    });
    const items = decode(cose.subarray(1), { useMaps: true }) as Uint8Array[];
    const digest = sha(
      cbor(["Signature1", items[0], new Uint8Array(), items[2]]),
    );
    return { cose, digest };
  };
  await tree.append(Buffer.alloc(32, 1));
  const sized = tree.size;
  const before = { size: sized, peaks: tree.peakHashes() };
  first = await signed({ size: 0n, peaks: [] });
  await tree.append(Buffer.alloc(32, 2));
  later = await signed(before);
});

describe("ReceiptVerifier.continuity", () => {
  it.each([
    ["status 1", "later", (d: Uint8Array) => [1n, d], "checked"],
    [
      "status 0, first",
      "first",
      (d: Uint8Array) => [0n, d],
      "first_checkpoint",
    ],
    ["status 0, later", "later", (d: Uint8Array) => [0n, d], "not_asserted"],
    ["status 2", "later", (d: Uint8Array) => [2n, d], "not_asserted"],
    ["no label", "later", () => undefined, "not_asserted"],
    ["another digest", "later", () => [1n, first.digest], "not_asserted"],
    ["a short digest", "later", () => [1n, Uint8Array.of(1)], "not_asserted"],
    ["not a pair", "later", () => [1n], "not_asserted"],
  ])("reads %s", async (_, which, claim, want) => {
    const { cose, digest } = which === "first" ? first : later;
    const stamp = await receipt(cose, claim(digest));
    expect(await verifier.verify(cose, stamp)).toBe(true);
    expect(await verifier.continuity(cose, stamp)).toBe(want);
  });

  it("reads past what the unprotected header holds", async () => {
    const { cose, digest } = later;
    const [protectedBytes] = decode(cose.subarray(1), {
      useMaps: true,
    }) as Uint8Array[];
    const at = 2 + cbor(protectedBytes).length;
    expect(cose[at]).toBe(0xa0);
    // {100: 1(0)}: a tagged value, which the receipt decoder refuses.
    const tagged = Uint8Array.of(
      ...cose.subarray(0, at),
      ...[0xa1, 0x18, 0x64, 0xc1, 0x00],
      ...cose.subarray(at + 1),
    );
    const stamp = await receipt(tagged, [1n, digest]);
    expect(await verifier.verify(tagged, stamp)).toBe(true);
    expect(await verifier.continuity(tagged, stamp)).toBe("checked");
  });

  it("says nothing for a Receipt that does not verify", async () => {
    const { cose, digest } = later;
    const stamp = await receipt(cose, [1n, digest]);
    for (const bad of [
      { ...stamp, leafIndex: 1 },
      { ...stamp, treeSize: 2 },
      { ...stamp, bytes: stamp.bytes.subarray(0, -1) },
      await receipt(first.cose, [1n, digest]),
    ])
      expect(await verifier.continuity(cose, bad)).toBeUndefined();
  });
});
