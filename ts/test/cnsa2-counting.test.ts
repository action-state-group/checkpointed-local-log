// The CNSA 2.0 counting cases of receipt-continuity-vectors, and every
// checkpoint of cll-03-signature-vectors on the wire-form path under its
// profile.
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  countReceipts,
  verifyWire02Checkpoint,
  type SignatureProfile,
} from "../src/index.js";

const read = <T>(path: string): T =>
  JSON.parse(readFileSync(resolve(path), "utf8")) as T;
const hex = (value: string): Uint8Array =>
  Uint8Array.from(Buffer.from(value, "hex"));

const v = read<{
  services: Record<string, { public_key: string; configured: boolean }>;
  policy: {
    allowance: number;
    max_cadence: number;
    default_cadence: number;
  };
  cnsa2_counting: {
    id: string;
    profile: SignatureProfile;
    checkpoint_hex: string;
    producer_key: string;
    now: number;
    receipts: { service: string; receipt_hex: string }[];
    counted: string[];
    refused: [string, string][];
  }[];
}>("../receipt-continuity-vectors/vectors.json");
const signature = read<{
  cases: {
    id: string;
    profile: SignatureProfile;
    expect: string;
    cose_hex: string;
    key: { pub?: string; x?: string };
  }[];
}>("../cll-03-signature-vectors/vectors.json");

const services = Object.entries(v.services)
  .filter(([, s]) => s.configured)
  .map(([serviceId, s]) => ({ serviceId, publicKey: hex(s.public_key) }));
const policy = {
  allowance: v.policy.allowance,
  maxCadence: v.policy.max_cadence,
  defaultCadence: v.policy.default_cadence,
};

describe("the CNSA 2.0 profile on the wire-form path", () => {
  it("has the vectors' cases", () => {
    expect(v.cnsa2_counting).toHaveLength(9);
    expect(signature.cases.some((c) => c.profile === "cnsa2")).toBe(true);
  });
  it.each(v.cnsa2_counting)("counts: $id", async (c) => {
    const result = await countReceipts(
      hex(c.checkpoint_hex),
      c.receipts.map((r) => ({
        serviceId: r.service,
        receipt: hex(r.receipt_hex),
      })),
      {
        services,
        policy,
        producerKey: hex(c.producer_key),
        now: c.now,
        profile: c.profile,
      },
    );
    expect([...result.counted].sort()).toEqual(c.counted);
    expect(result.refused.map((r) => r.serviceId)).toEqual(
      c.refused.map(([service]) => service),
    );
    result.refused.forEach((r, i) =>
      expect(r.reason.startsWith(c.refused[i]![1]), r.reason).toBe(true),
    );
  });
  it.each(signature.cases)("checks: $id", async (c) => {
    const check = verifyWire02Checkpoint(
      hex(c.cose_hex),
      hex(c.key.pub ?? c.key.x!),
      { profile: c.profile },
    );
    if (c.expect === "valid") await expect(check).resolves.toBeDefined();
    else await expect(check).rejects.toThrow();
  });
  it.each(["other", null])("refuses the profile %s", async (value) => {
    const other = value as SignatureProfile;
    const key = new Uint8Array(32);
    await expect(
      verifyWire02Checkpoint(key, key, { profile: other }),
    ).rejects.toThrow("profile");
    await expect(
      countReceipts(key, [], {
        services,
        policy,
        producerKey: key,
        now: 0,
        profile: other,
      }),
    ).rejects.toThrow("profile");
  });
});
