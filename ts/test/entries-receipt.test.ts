import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { encode, rfc8949EncodeOptions, Tagged } from "cborg";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  createCheckpointIdentity,
  ReceiptVerifier,
  ScrapiClient,
  signCheckpoint,
} from "../src/index.js";

const service = generateKeyPairSync("ed25519");
const publicKey = new Uint8Array(
  service.publicKey.export({ format: "der", type: "spki" }).subarray(-32),
);

const statement = async (): Promise<Uint8Array> =>
  (
    await signCheckpoint({
      logId: "log-a",
      mmrSize: 1n,
      peaks: [new Uint8Array(32).fill(1)],
      previousSize: 0n,
      previousPeaks: [],
      timestamp: "2026-10-01T00:00:00Z",
      identity: createCheckpointIdentity(new Uint8Array(32).fill(7)),
    })
  ).cose;

// A Receipt without cll-continuity for the only entry of a one-entry tree.
const receipt = (entry: Uint8Array): Uint8Array => {
  const root = createHash("sha256")
    .update(Uint8Array.of(0))
    .update(entry)
    .digest();
  const protectedBytes = encode(
    new Map([
      [1, -19],
      [395, 1],
    ]),
    rfc8949EncodeOptions,
  );
  const signature = sign(
    null,
    encode(
      ["Signature1", protectedBytes, new Uint8Array(), new Uint8Array(root)],
      rfc8949EncodeOptions,
    ),
    service.privateKey,
  );
  const proof = encode([1, 0, []], rfc8949EncodeOptions);
  return encode(
    new Tagged(18, [
      protectedBytes,
      new Map([[396, new Map([[-1, [proof]]])]]),
      null,
      new Uint8Array(signature),
    ]),
    rfc8949EncodeOptions,
  );
};

const answer = (status: number, body: Uint8Array) =>
  vi.stubGlobal(
    "fetch",
    vi.fn(
      async () =>
        new Response(Uint8Array.from(body), {
          status,
          headers: { "CLL-Continuity-Reason": "why" },
        }),
    ),
  );
const client = () => new ScrapiClient("ts", new URL("https://ts.example/"));

afterEach(() => vi.unstubAllGlobals());

describe("a POST /entries Receipt", () => {
  it("verifies without a scheme and asserts nothing", async () => {
    const cose = await statement();
    // signCheckpoint leaves the unprotected header empty.
    answer(201, receipt(createHash("sha256").update(cose).digest()));
    const got = await client().submit(cose);
    expect(got.unsignedWitnessReason).toBe("why");
    const verifier = new ReceiptVerifier(publicKey);
    for (const scheme of [undefined, "another"]) {
      const hinted = { ...got, entryHashScheme: scheme as "legacy" };
      expect(await verifier.verify(cose, hinted)).toBe(true);
      expect(await verifier.continuity(cose, hinted)).toBe("not_asserted");
    }
    expect(
      await verifier.verify(cose, { ...got, entryHashScheme: "legacy" }),
    ).toBe(false);
  });

  it("hands back the unsigned reason of a refusal", async () => {
    answer(409, new Uint8Array());
    await expect(client().submit(await statement())).rejects.toMatchObject({
      code: "rejected",
      unsignedWitnessReason: "why",
    });
  });
});
