// A failed platform hash makes the receipt verifier reject with
// HashFailureError; it never reads as an invalid receipt. A receipt that is
// really invalid still resolves false.
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";

// Node's `createHash` throws on its `failAt`th call while a test arms it.
const hashState = vi.hoisted(() => ({ calls: 0, failAt: 0 }));
vi.mock("node:crypto", async (importOriginal) => {
  const actual = await importOriginal<typeof import("node:crypto")>();
  return {
    ...actual,
    createHash: (...args: Parameters<typeof actual.createHash>) => {
      hashState.calls += 1;
      if (hashState.calls === hashState.failAt)
        throw new Error("digest unavailable");
      return actual.createHash(...args);
    },
  };
});

import {
  checkpointEntryHash,
  HashFailureError,
  ReceiptVerifier,
  type WitnessReceipt,
} from "../src/index.js";

const fixture = resolve("test/fixtures/capsule-anchor-leg1");
const checkpoint = readFileSync(resolve(fixture, "checkpoint.cose"));
const authorityKey = Buffer.from(
  "39bb654c9dc0afe1c0edef0deffaa69099b8518836c9ba26e0491535840f96b5",
  "hex",
);
const receipt: Required<Omit<WitnessReceipt, "unsignedWitnessReason">> = {
  bytes: readFileSync(resolve(fixture, "receipt.cose")),
  entryHash: "b16766df5e64792852c1da1210a448e6abf0eb9eef9d2a45b4172aafcb1eb2bb",
  entryHashScheme: "legacy",
  leafIndex: 581,
  treeSize: 582,
};

// The fixture above is in the draft -01 form, which the public entry hash does
// not take.
const current = Buffer.from(
  (
    JSON.parse(
      readFileSync(
        resolve("../checkpoint-conformance-vectors/cose-vectors.json"),
        "utf8",
      ),
    ) as { cases: { cose_hex: string }[] }
  ).cases[0]!.cose_hex,
  "hex",
);

afterEach(() => {
  hashState.calls = 0;
  hashState.failAt = 0;
});

describe("receipt verification and a failing platform hash", () => {
  it("rejects with HashFailureError at every hash call of a valid receipt", async () => {
    const verifier = new ReceiptVerifier(authorityKey);
    hashState.calls = 0;
    expect(await verifier.verify(checkpoint, receipt)).toBe(true);
    const total = hashState.calls;
    // Both the entry hash (checkpoint.ts) and the proof hashes (receipt.ts)
    // are among these calls.
    expect(total).toBeGreaterThan(2);
    for (let failAt = 1; failAt <= total; failAt += 1) {
      hashState.calls = 0;
      hashState.failAt = failAt;
      const error = await verifier.verify(checkpoint, receipt).then(
        () => undefined,
        (reason: unknown) => reason,
      );
      expect(error, `hash call ${failAt}`).toBeInstanceOf(HashFailureError);
      expect((error as HashFailureError).cause).toMatchObject({
        message: "digest unavailable",
      });
    }
  });

  it("rejects the entry hash with HashFailureError", async () => {
    hashState.failAt = hashState.calls + 1;
    await expect(checkpointEntryHash(current)).rejects.toBeInstanceOf(
      HashFailureError,
    );
  });

  it("gives no entry hash for the earlier form", async () => {
    expect(await checkpointEntryHash(checkpoint)).toBeUndefined();
    expect(await checkpointEntryHash(current)).toHaveLength(32);
  });

  it("still reads an invalid receipt as false", async () => {
    const verifier = new ReceiptVerifier(authorityKey);
    const signature = Uint8Array.from(receipt.bytes);
    signature[signature.length - 1] = signature[signature.length - 1]! ^ 1;
    expect(
      await verifier.verify(checkpoint, { ...receipt, bytes: signature }),
    ).toBe(false);
    expect(
      await verifier.verify(checkpoint, {
        ...receipt,
        entryHash: `0${receipt.entryHash.slice(1)}`,
      }),
    ).toBe(false);
    expect(
      await new ReceiptVerifier(Uint8Array.from(authorityKey, () => 0)).verify(
        checkpoint,
        receipt,
      ),
    ).toBe(false);
  });
});
