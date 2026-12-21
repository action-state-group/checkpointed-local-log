// SPDX-License-Identifier: Apache-2.0
// A failed platform hash makes the continuity check reject with
// HashFailureError; it never reads as an invalid receipt. A receipt whose
// proof really is invalid is still refused as "receipt does not verify".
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
  countReceipts,
  HashFailureError,
  verifyWire02Checkpoint,
} from "../src/index.js";

const v = JSON.parse(
  readFileSync(resolve("../receipt-continuity-vectors/vectors.json"), "utf8"),
) as {
  conventions: { producer_key: string };
  services: Record<string, { public_key: string; configured: boolean }>;
  policy: { allowance: number; max_cadence: number; default_cadence: number };
  checkpoints: Record<string, { cose_hex: string }>;
  counting: {
    checkpoint: string;
    service: string;
    receipt_hex: string;
    now: number;
    counted: boolean;
    policy?: {
      allowance: number;
      max_cadence: number;
      default_cadence: number;
    };
  }[];
};
const hex = (value: string): Uint8Array =>
  Uint8Array.from(Buffer.from(value, "hex"));
const producerKey = hex(v.conventions.producer_key);
const services = Object.entries(v.services)
  .filter(([, s]) => s.configured)
  .map(([serviceId, s]) => ({ serviceId, publicKey: hex(s.public_key) }));
const valid = v.counting.find((c) => c.counted)!;
const checkpoint = hex(v.checkpoints[valid.checkpoint]!.cose_hex);
const p = valid.policy ?? v.policy;
const options = {
  services,
  policy: {
    allowance: p.allowance,
    maxCadence: p.max_cadence,
    defaultCadence: p.default_cadence,
  },
  producerKey,
  now: valid.now,
};
const count = (receipt: Uint8Array) =>
  countReceipts(checkpoint, [{ serviceId: valid.service, receipt }], options);

afterEach(() => {
  hashState.calls = 0;
  hashState.failAt = 0;
});

describe("counting Receipts and a failing platform hash", () => {
  it("rejects with HashFailureError at every hash call of the receipt's proof", async () => {
    const receipt = hex(valid.receipt_hex);
    // The checkpoint check, then the entry hash, come before the receipt's.
    hashState.calls = 0;
    await verifyWire02Checkpoint(checkpoint, producerKey);
    const before = hashState.calls + 1;
    hashState.calls = 0;
    expect((await count(receipt)).counted.has(valid.service)).toBe(true);
    const total = hashState.calls;
    expect(total).toBeGreaterThan(before);
    for (let failAt = before + 1; failAt <= total; failAt += 1) {
      hashState.calls = 0;
      hashState.failAt = failAt;
      const error = await count(receipt).then(
        () => undefined,
        (reason: unknown) => reason,
      );
      expect(error, `hash call ${failAt}`).toBeInstanceOf(HashFailureError);
      expect((error as HashFailureError).cause).toMatchObject({
        message: "digest unavailable",
      });
    }
  });

  it("still refuses a receipt whose proof is invalid", async () => {
    const receipt = hex(valid.receipt_hex);
    receipt[receipt.length - 1]! ^= 1;
    const result = await count(receipt);
    expect(result.counted.size).toBe(0);
    expect(result.refused).toEqual([
      { serviceId: valid.service, reason: "receipt does not verify" },
    ]);
  });

  it("still refuses a receipt that is not parseable CBOR", async () => {
    // The decoder throws here, which the catch must still read as invalid.
    const result = await count(Uint8Array.of(0xff, 0x01, 0x02));
    expect(result.counted.size).toBe(0);
    expect(result.refused).toEqual([
      { serviceId: valid.service, reason: "receipt does not verify" },
    ]);
  });
});
