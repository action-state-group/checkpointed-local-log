import { decode, encode, rfc8949EncodeOptions } from "cborg";
import { createPrivateKey, sign } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  CLL_CONTINUITY_LABEL,
  countReceipts,
  verifyWire02Checkpoint,
  type ContinuityPolicy,
} from "../src/index.js";

type Policy = {
  allowance: number;
  max_cadence: number;
  default_cadence: number;
};
const read = <T>(path: string): T =>
  JSON.parse(readFileSync(resolve(path), "utf8")) as T;
const v = read<{
  conventions: { producer_key: string; label: string };
  services: Record<string, { public_key: string; configured: boolean }>;
  policy: Policy;
  checkpoints: Record<string, { cose_hex: string; digest: string }>;
  counting: {
    id: string;
    checkpoint: string;
    service: string;
    receipt_hex: string;
    now: number;
    counted: boolean;
    policy?: Policy;
  }[];
  unprotected_header: {
    id: string;
    statement_hex: string;
    accepted: boolean;
  }[];
  sets: {
    id: string;
    checkpoint: string;
    now: number;
    receipts: { service: string; receipt_hex: string }[];
    counted_services: string[];
    policy?: Policy;
  }[];
}>("../receipt-continuity-vectors/vectors.json");
const cll02 = read<{
  kid: string;
  checkpoints: { id: string; cose_hex: string }[];
  negative: { id: string; cose_hex: string }[];
}>("../cll-02-vectors/vectors.json");

const hex = (value: string): Uint8Array =>
  Uint8Array.from(Buffer.from(value, "hex"));
const producerKey = hex(v.conventions.producer_key);
import encodingVectors from "../../checkpoint-conformance-vectors/encoding-vectors.json" with { type: "json" };
const services = Object.entries(v.services)
  .filter(([, s]) => s.configured)
  .map(([serviceId, s]) => ({ serviceId, publicKey: hex(s.public_key) }));
const policy = (p: Policy = v.policy): ContinuityPolicy => ({
  allowance: p.allowance,
  maxCadence: p.max_cadence,
  defaultCadence: p.default_cadence,
});
const cose = (name: string): Uint8Array => hex(v.checkpoints[name]!.cose_hex);

describe("counting Receipts", () => {
  it("has the vectors' cases", () => {
    expect(v.counting).toHaveLength(48);
    expect(v.sets.length).toBeGreaterThan(0);
    expect(v.conventions.label).toContain(String(CLL_CONTINUITY_LABEL));
  });
  it.each(v.counting)("$id", async (c) => {
    const result = await countReceipts(
      cose(c.checkpoint),
      [{ serviceId: c.service, receipt: hex(c.receipt_hex) }],
      { services, policy: policy(c.policy), producerKey, now: c.now },
    );
    expect(result.counted.has(c.service)).toBe(c.counted);
    expect(result.refused.length > 0).toBe(!c.counted);
  });
  it.each(v.sets)("$id", async (c) => {
    const result = await countReceipts(
      cose(c.checkpoint),
      c.receipts.map((r) => ({
        serviceId: r.service,
        receipt: hex(r.receipt_hex),
      })),
      { services, policy: policy(c.policy), producerKey, now: c.now },
    );
    expect([...result.counted].sort()).toEqual([...c.counted_services].sort());
  });
  it("refuses a bad policy or service key", async () => {
    const options = { services, policy: policy(), producerKey, now: 0 };
    await expect(
      countReceipts(cose("cp1"), [], {
        ...options,
        policy: { ...policy(), allowance: -1 },
      }),
    ).rejects.toThrow(TypeError);
    await expect(
      countReceipts(cose("cp1"), [], {
        ...options,
        services: [{ serviceId: "x", publicKey: new Uint8Array(31) }],
      }),
    ).rejects.toThrow(TypeError);
  });
});

// The vectors' producer key, a public fixture of their generator.
const producerPrivate = createPrivateKey({
  key: Buffer.concat([
    hex("302e020100300506032b657004220420"),
    new Uint8Array(32).fill(7),
  ]),
  format: "der",
  type: "pkcs8",
});

/** cp1 with its claims changed, signed again. */
const variant = (
  change: (claims: Map<string, unknown>) => void,
  // The claims as encoded, rewritten before they are signed.
  patch: (encoded: Uint8Array) => Uint8Array = (encoded) => encoded,
) => {
  const tag = decode(cose("cp1"), {
    useMaps: true,
    tags: { 18: (value: () => unknown) => ({ value: value() }) },
  }) as { value: [Uint8Array, unknown, Uint8Array, Uint8Array] };
  const [protectedBytes, , payload] = tag.value;
  const claims = decode(payload, { useMaps: true }) as Map<string, unknown>;
  change(claims);
  const changed = patch(encode(claims, rfc8949EncodeOptions));
  const signature = sign(
    null,
    encode(
      ["Signature1", protectedBytes, new Uint8Array(), changed],
      rfc8949EncodeOptions,
    ),
    producerPrivate,
  );
  return Uint8Array.from([
    0xd2,
    ...encode(
      [protectedBytes, new Map(), changed, new Uint8Array(signature)],
      rfc8949EncodeOptions,
    ),
  ]);
};

describe("the current checkpoint wire form", () => {
  it("does not count a checkpoint whose claims are out of order", async () => {
    const found = encodingVectors.cases.find(
      (c) => c.name === "payload claims out of order",
    )!;
    const statement = Buffer.from(found.statement_hex, "hex");
    const key = Buffer.from(encodingVectors.public_key_hex, "hex");
    await expect(verifyWire02Checkpoint(statement, key)).rejects.toThrow(
      "claims out of order",
    );
    // A second fault keeps its own reason.
    const both = encodingVectors.cases.find(
      (c) => c.name === "claims out of order and a wrong issued_at",
    )!;
    await expect(
      verifyWire02Checkpoint(Buffer.from(both.statement_hex, "hex"), key),
    ).rejects.toThrow("issued_at");
    const result = await countReceipts(
      statement,
      [{ serviceId: "ts-a", receipt: Uint8Array.of(0) }],
      {
        services: [{ serviceId: "ts-a", publicKey: key }],
        policy: policy(),
        producerKey: key,
        now: 0,
      },
    );
    expect([...result.counted]).toEqual([]);
    expect(result.refused.map((r) => r.reason)).toEqual([
      "not counted: claims out of order",
    ]);
  });

  it.each(["yesterday", "", "2026-02-30T00:00:00Z"])(
    "refuses an issued_at that is not a date: %s",
    async (text) => {
      await expect(
        verifyWire02Checkpoint(
          variant((claims) => claims.set("issued_at", text)),
          producerKey,
        ),
      ).rejects.toThrow("issued_at");
    },
  );

  it("ignores an unknown float claim", async () => {
    await verifyWire02Checkpoint(
      variant((claims) => claims.set("x", 1.5)),
      producerKey,
    );
  });
  // The value of a claim this verifier does not read is opaque: any tag and
  // simple value, none interpreted, with the rest of the encoding rule held.
  const withUnknown = (hexValue: string) =>
    variant(
      (claims) => claims.set("zz", 0x77777777),
      (encoded) => {
        const marker = hex("1a77777777");
        for (let i = 0; i < encoded.length; i += 1)
          if (marker.every((byte, j) => encoded[i + j] === byte))
            return Uint8Array.from([
              ...encoded.subarray(0, i),
              ...hex(hexValue),
              ...encoded.subarray(i + marker.length),
            ]);
        throw new Error("marker not found");
      },
    );
  it.each([
    ["a tag", "c100"],
    ["a tag in a tag", "c1c100"],
    ["undefined", "f7"],
    ["an extended simple value", "f820"],
    ["15 tags", `${"c1".repeat(15)}00`],
  ])("ignores an unknown claim holding %s", async (_, value) => {
    await verifyWire02Checkpoint(withUnknown(value), producerKey);
  });
  it.each([
    ["an extended simple value below 32", "f81f"],
    ["a tag with no content", "c1"],
    ["a tag holding a non-shortest integer", "c11801"],
    ["16 tags", `${"c1".repeat(16)}00`],
  ])("refuses an unknown claim holding %s", async (_, value) => {
    await expect(
      verifyWire02Checkpoint(withUnknown(value), producerKey),
    ).rejects.toThrow();
  });
  it("refuses a tag in a claim it reads", async () => {
    await expect(
      verifyWire02Checkpoint(
        variant(
          (claims) => claims.set("issued_at", "QQQQ"),
          (encoded) => {
            const text = new TextEncoder().encode("QQQQ");
            for (let i = 1; i < encoded.length; i += 1)
              if (text.every((byte, j) => encoded[i + j] === byte))
                return Uint8Array.from([
                  ...encoded.subarray(0, i - 1),
                  0xc1,
                  ...encoded.subarray(i - 1),
                ]);
            throw new Error("marker not found");
          },
        ),
        producerKey,
      ),
    ).rejects.toThrow();
  });
  it("refuses a log size of 2^50", async () => {
    await expect(
      verifyWire02Checkpoint(
        variant((claims) => {
          claims.set("log_size", 1n << 50n);
          claims.set("commitment", new Uint8Array(64));
          claims.delete("leaf_count");
        }),
        producerKey,
      ),
    ).rejects.toThrow("too large");
  });
  it("hashes the bytes it verified, not a reused buffer", async () => {
    const c = v.counting.find((x) => x.id === "pos-continuity-checked")!;
    const buffer = cose(c.checkpoint);
    const pending = countReceipts(
      buffer,
      [{ serviceId: c.service, receipt: hex(c.receipt_hex) }],
      { services, policy: policy(c.policy), producerKey, now: c.now },
    );
    buffer.fill(0);
    expect((await pending).counted.has(c.service)).toBe(true);
  });
  it.each(["cp1", "cp2", "cp4"])("accepts vector %s", async (name) => {
    const decoded = await verifyWire02Checkpoint(cose(name), producerKey);
    expect(Buffer.from(decoded.digest).toString("hex")).toBe(
      v.checkpoints[name]!.digest,
    );
  });
  it("rejects the checkpoint that fails its checks", async () => {
    const c = v.counting.find(
      (x) => x.id === "neg-checkpoint-fails-its-checks",
    )!;
    await expect(
      verifyWire02Checkpoint(cose(c.checkpoint), producerKey),
    ).rejects.toThrow("consistency_proof");
  });
  it("refuses another producer key", async () => {
    await expect(
      verifyWire02Checkpoint(cose("cp1"), new Uint8Array(32)),
    ).rejects.toThrow("kid");
  });
  // The -04 form judges the unprotected header as the -01 form does (#346).
  it.each(v.unprotected_header)("unprotected header $id", async (c) => {
    const verdict = verifyWire02Checkpoint(hex(c.statement_hex), producerKey);
    if (c.accepted) await verdict;
    else await expect(verdict).rejects.toThrow();
  });
  it.each(cll02.checkpoints)("accepts cll-02 $id", async (c) => {
    await verifyWire02Checkpoint(hex(c.cose_hex), hex(cll02.kid));
  });
  // The other two negatives are the service's continuity state.
  const single = cll02.negative.filter(
    (n) =>
      n.id !== "fail-registration-not-continuous" &&
      n.id !== "sub-per-checkpoint-is-first-seen",
  );
  it("has 13 single-checkpoint negatives", () => {
    expect(single).toHaveLength(13);
  });
  it.each(single)("refuses cll-02 $id", async (c) => {
    await expect(
      verifyWire02Checkpoint(hex(c.cose_hex), hex(cll02.kid)),
    ).rejects.toThrow();
  });
});
