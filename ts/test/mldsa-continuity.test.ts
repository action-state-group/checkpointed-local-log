// SPDX-License-Identifier: Apache-2.0
// ML-DSA producer and Transparency Service keys in the draft-form checkpoint
// verifier and Counting Receipts, over the checkpoints and Receipts the Go
// library signed: testdata/mldsa_continuity.json, a copy of
// go/witness/testdata/mldsa_continuity.json that a Go test keeps current.
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";

import * as browser from "../src/browser.js";
import { countReceipts, verifyWire02Checkpoint } from "../src/index.js";
import { verifyReceiptInclusion } from "../src/receipt.js";
import { mldsaDocument, unhex, flip } from "./mldsa-cases.js";

const doc = mldsaDocument(
  JSON.parse(
    readFileSync(resolve("test/testdata/mldsa_continuity.json"), "utf8"),
  ),
);
const services = Object.entries(doc.services).map(([serviceId, key]) => ({
  serviceId,
  publicKey: unhex(key),
}));
const policy = {
  allowance: doc.policy.allowance,
  maxCadence: doc.policy.max_cadence,
  defaultCadence: doc.policy.default_cadence,
};

describe.each([
  ["node entry", verifyWire02Checkpoint],
  ["browser entry", browser.verifyWire02Checkpoint],
])("draft-form checkpoints (%s)", (_name, verify) => {
  it("accepts each producer key only", async () => {
    expect(Object.keys(doc.producers)).toHaveLength(2);
    for (const [name, key] of Object.entries(doc.producers)) {
      const cose = unhex(doc.checkpoints[name]!.cose_hex);
      const verified = await verify(cose, unhex(key));
      expect(Buffer.from(verified.digest).toString("hex")).toBe(
        doc.checkpoints[name]!.digest,
      );
      await expect(verify(flip(cose), unhex(key))).rejects.toThrow(
        /signature/u,
      );
      await expect(verify(cose, unhex(key).subarray(1))).rejects.toThrow();
      for (const [other, otherKey] of Object.entries(doc.producers))
        if (other !== name)
          await expect(verify(cose, unhex(otherKey))).rejects.toThrow();
    }
  });

  it("refuses", async () => {
    expect(doc.refused_checkpoints).toHaveLength(12);
    for (const c of doc.refused_checkpoints)
      await expect(
        verify(unhex(c.cose_hex), unhex(doc.producers[c.producer]!)),
        `${c.producer} ${c.why}`,
      ).rejects.toThrow();
  });
});

it("accepts and refuses the shared encodings", async () => {
  expect(doc.encodings).toHaveLength(85);
  for (const c of doc.encodings) {
    const verified = verifyWire02Checkpoint(
      unhex(c.cose_hex),
      unhex(doc.encoding_producer),
    );
    if (c.accepted) await expect(verified, c.why).resolves.toBeDefined();
    else await expect(verified, c.why).rejects.toThrow();
  }
});

it("counts Receipts under ML-DSA and Ed25519 service keys", async () => {
  expect(doc.receipts).toHaveLength(24);
  for (const c of doc.receipts) {
    const count = async (receipt: Uint8Array) =>
      (
        await countReceipts(
          unhex(doc.checkpoints[c.producer]!.cose_hex),
          [{ serviceId: c.service, receipt }],
          {
            services,
            policy,
            producerKey: unhex(doc.producers[c.producer]!),
            now: doc.now,
          },
        )
      ).counted.has(c.service);
    const receipt = unhex(c.receipt_hex);
    expect(await count(receipt), `${c.producer} ${c.why}`).toBe(c.counted);
    if (c.counted) expect(await count(flip(receipt))).toBe(false);
  }
});

it("takes the witness receipt profile at -8 and -19 (Ed25519)", () => {
  const ed = unhex(doc.services["ts-ed"]!);
  const seen: string[] = [];
  for (const c of doc.receipts) {
    if (!c.why.startsWith("Ed25519 service under")) continue;
    const entry = createHash("sha256")
      .update(unhex(doc.checkpoints[c.producer]!.cose_hex))
      .digest();
    const verified = verifyReceiptInclusion(ed, entry, unhex(c.receipt_hex));
    expect(verified !== undefined, c.why).toBe(true);
    seen.push(c.why);
  }
  expect(seen).toHaveLength(4);
});
