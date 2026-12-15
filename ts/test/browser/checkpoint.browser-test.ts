// The browser entry's checkpoint verifier in headless Chrome (vitest browser
// mode): the conformance vectors with and without crypto.subtle, one-bit
// changes, and the Ed25519 edge cases.
import { decode, encode, rfc8949EncodeOptions } from "cborg";
import { afterEach, describe, expect, it, vi } from "vitest";

import coseVectors from "../../../checkpoint-conformance-vectors/cose-vectors.json" with { type: "json" };
import checkpointVectors from "../../../checkpoint-conformance-vectors/vectors.json" with { type: "json" };
import outcomeVectors from "../../../checkpoint-conformance-vectors/outcome-vectors.json" with { type: "json" };
import mldsa from "../testdata/mldsa_continuity.json" with { type: "json" };
import checkpointKey from "../testdata/checkpoint_key.json" with { type: "json" };
import {
  checkpointMetadata,
  checkpointOutcome,
  checkpointOutcomeDetail,
  verifyCheckpoint,
  verifyWire02Checkpoint,
} from "../../src/browser.js";
import { verifyEd25519 } from "../../src/ed25519.js";
import {
  ed25519Cases,
  expectedMetadata,
  mutations,
  smallOrderKeyStatement,
} from "../browser-checkpoint-cases.js";
import { flip, mldsaDocument, unhex } from "../mldsa-cases.js";
import { outcomeCases } from "../outcome-cases.js";

const vectors = expectedMetadata(coseVectors, checkpointVectors);
const realSubtle = globalThis.crypto.subtle;
const modes: Record<string, () => () => void> = {
  "WebCrypto SHA-256": () => () =>
    expect(globalThis.crypto.subtle).toBe(realSubtle),
  "no crypto.subtle": () => {
    vi.stubGlobal("crypto", {});
    return () => expect(globalThis.crypto.subtle).toBeUndefined();
  },
};

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

it("runs in a browser", () => {
  expect((globalThis as { document?: unknown }).document).toBeDefined();
  expect(navigator.userAgent).toMatch(/Chrome/u);
});

for (const [mode, setUp] of Object.entries(modes)) {
  describe(mode, () => {
    for (const vector of vectors) {
      it(`accepts ${vector.name}`, async () => {
        const check = setUp();
        expect(await verifyCheckpoint(vector.cose)).toBe(true);
        expect(await checkpointMetadata(vector.cose)).toMatchObject(
          vector.metadata,
        );
        check();
      });

      it(`refuses a flip of the low or high bit of any byte of ${vector.name}`, async () => {
        setUp();
        const results = await Promise.all(
          mutations(vector.cose).map((cose) => verifyCheckpoint(cose)),
        );
        expect(results.every((result) => !result)).toBe(true);
      });
    }
  });
}

it("decides every Ed25519 edge case", () => {
  const differ = ed25519Cases()
    .filter(
      (edge) =>
        verifyEd25519(edge.publicKey, edge.message, edge.signature) !==
        edge.valid,
    )
    .map((edge) => edge.name);
  expect(differ).toEqual([]);
});

it("refuses a statement signed for a small-order key, which Chrome's WebCrypto Ed25519 accepts", async () => {
  const forged = smallOrderKeyStatement();
  expect(await verifyCheckpoint(forged)).toBe(false);
  expect(await checkpointMetadata(forged)).toBeUndefined();
  // Why WebCrypto's Ed25519 is not used: Chrome accepts this signature.
  const items = decode(forged.subarray(1), { useMaps: true }) as Uint8Array[];
  const key = await realSubtle.importKey(
    "raw",
    decode(items[0]!, { useMaps: true }).get(4),
    { name: "Ed25519" },
    false,
    ["verify"],
  );
  const message = encode(
    ["Signature1", items[0], new Uint8Array(), items[2]],
    rfc8949EncodeOptions,
  );
  expect(
    await realSubtle.verify({ name: "Ed25519" }, key, items[3]!, message),
  ).toBe(true);
});

// ML-DSA checkpoints under the caller's keys: the statements the Go library
// signed, for ML-DSA-65 (-49) and ML-DSA-87 (-50).
for (const [mode, setUp] of Object.entries(modes)) {
  it(`verifies ML-DSA checkpoints under a trusted key, ${mode}`, async () => {
    const check = setUp();
    const logs = checkpointKey.logs.filter((log) => log.alg !== -8);
    expect(logs.map((log) => log.alg).sort()).toEqual([-49, -50].sort());
    for (const log of logs) {
      const key = { logId: log.log_id, publicKey: unhex(log.public_key_hex) };
      const other = logs.find((each) => each.alg !== log.alg)!;
      const wrong = [
        [],
        [{ ...key, logId: "another-log" }],
        [{ logId: log.log_id, publicKey: unhex(other.public_key_hex) }],
      ];
      for (const hex of log.statements_hex) {
        const cose = unhex(hex);
        expect(await verifyCheckpoint(cose, [key])).toBe(true);
        await expect(checkpointMetadata(cose, [key])).resolves.toMatchObject({
          logId: log.log_id,
        });
        expect(await checkpointOutcome(cose, [key])).toBe("verified");
        expect(await verifyCheckpoint(flip(cose), [key])).toBe(false);
        expect(await checkpointOutcome(flip(cose), [key])).toBe(
          "signature-invalid",
        );
        expect(await verifyCheckpoint(cose)).toBe(false);
        expect(await checkpointOutcome(cose)).toBe("no-covering-key");
        for (const keys of wrong) {
          expect(await verifyCheckpoint(cose, keys)).toBe(false);
          await expect(checkpointMetadata(cose, keys)).resolves.toBeUndefined();
          expect(await checkpointOutcome(cose, keys)).toBe("no-covering-key");
        }
      }
    }
    check();
  });
}

// The draft-form verifier in the browser entry, with ML-DSA producer keys.
it("verifies ML-DSA checkpoints", async () => {
  const doc = mldsaDocument(mldsa);
  for (const [name, key] of Object.entries(doc.producers)) {
    const cose = unhex(doc.checkpoints[name]!.cose_hex);
    await expect(
      verifyWire02Checkpoint(cose, unhex(key)),
    ).resolves.toBeDefined();
    await expect(
      verifyWire02Checkpoint(flip(cose), unhex(key)),
    ).rejects.toThrow(/signature/u);
  }
  expect(Object.keys(doc.producers)).toHaveLength(2);
});

for (const [mode, setUp] of Object.entries(modes)) {
  it(`gives every checkpoint outcome, ${mode}`, async () => {
    const check = setUp();
    for (const { name, cose, keys, expected, rust020Order } of outcomeCases(
      outcomeVectors,
    )) {
      expect(await checkpointOutcome(cose, keys), name).toBe(expected);
      expect(await checkpointOutcomeDetail(cose, keys), name).toMatchObject({
        outcome: expected,
        rust020Order,
      });
    }
    check();
  });
}

it("returns the signed fields of a -19 checkpoint under its trusted key", async () => {
  const signed = outcomeCases(outcomeVectors).find(
    ({ name }) => name === "ed25519 valid, covering key",
  )!;
  await expect(
    checkpointMetadata(signed.cose, signed.keys),
  ).resolves.toMatchObject({ logId: signed.keys![0]!.logId });
  await expect(checkpointMetadata(signed.cose, [])).resolves.toBeUndefined();
  await expect(verifyCheckpoint(signed.cose, signed.keys)).resolves.toBe(true);
});

it("returns the signed fields of a -19 checkpoint with no key list", async () => {
  for (const [statement, fields] of Object.entries(
    outcomeVectors.signed_fields,
  )) {
    const { cose } = outcomeCases(outcomeVectors).find(
      (c) => c.statement === statement,
    )!;
    await expect(verifyCheckpoint(cose)).resolves.toBe(true);
    await expect(checkpointMetadata(cose)).resolves.toMatchObject({
      logId: fields.log_id,
      keyId: fields.key_id,
      size: BigInt(fields.log_size),
      previousSize: BigInt(fields.prev_size),
      timestamp: fields.issued_at,
    });
  }
});

// A JavaScript caller's map(verifyCheckpoint) passes the index as the second
// argument. An index is not a key list, so it trusts nothing, as in the Node
// entry (test/browser-checkpoint.test.ts).
it("trusts nothing as an Array.prototype.map callback", async () => {
  const cases = vectors.map(({ cose }) => cose);
  const unary = <T>(verify: unknown) =>
    cases.map(verify as (cose: Uint8Array) => Promise<T>);
  expect(await Promise.all(unary<boolean>(verifyCheckpoint))).toEqual(
    cases.map(() => false),
  );
  expect(await Promise.all(unary<unknown>(checkpointMetadata))).toEqual(
    cases.map(() => undefined),
  );
});

it("trusts nothing when the key list is not a list", async () => {
  const { cose } = vectors[0]!;
  for (const value of [null, 0, "keys", {}] as unknown as []) {
    await expect(verifyCheckpoint(cose, value)).resolves.toBe(false);
    await expect(checkpointMetadata(cose, value)).resolves.toBeUndefined();
    await expect(checkpointOutcome(cose, value)).resolves.toBe(
      await checkpointOutcome(cose, []),
    );
  }
});
