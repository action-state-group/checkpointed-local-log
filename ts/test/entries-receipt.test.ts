import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { encode, rfc8949EncodeOptions, Tagged } from "cborg";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  countReceipts,
  createCheckpointIdentity,
  MemoryStore,
  ReceiptVerifier,
  ScrapiClient,
  signCheckpoint,
  WitnessDeliveryRunner,
} from "../src/index.js";
import { witnessToWire } from "../src/serde.js";
import { storedCheckpointEntryHash } from "../src/trusted.js";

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

describe("what is kept and counted of a POST /entries Receipt", () => {
  it("is stored without the unsigned reason and counts as zero", async () => {
    const identity = createCheckpointIdentity(new Uint8Array(32).fill(7));
    const cose = await statement();
    answer(201, receipt(createHash("sha256").update(cose).digest()));
    const got = await client().submit(cose);
    const row = witnessToWire({
      witnessId: "ts",
      checkpointSize: 1n,
      checkpoint: cose,
      attempts: 1,
      nextAttemptAt: new Date("2027-01-01T00:00:00Z"),
      receipt: got.bytes,
      entryHash: got.entryHash!,
      leafIndex: got.leafIndex!,
      treeSize: got.treeSize!,
      permanent: false,
    });
    expect(JSON.stringify(row)).not.toContain("why");
    const counted = await countReceipts(
      cose,
      [{ serviceId: "ts", receipt: got.bytes }],
      {
        services: [{ serviceId: "ts", publicKey }],
        policy: { allowance: 60, maxCadence: 3600, defaultCadence: 3600 },
        producerKey: identity.publicKey,
        now: 0,
      },
    );
    expect(counted.counted.size).toBe(0);
  });
});

describe("the delivery runner's mark", () => {
  it("is added to a row whose Receipt asserts no continuity", async () => {
    const store = new MemoryStore();
    const cose = await statement();
    await store.commitCll(0n, undefined, {
      size: 0n,
      nodes: [],
      indexedSeq: 0n,
      witnesses: [
        {
          witnessId: "ts",
          checkpointSize: 1n,
          checkpoint: cose,
          attempts: 0,
          nextAttemptAt: new Date(0),
          permanent: false,
          marks: { names: ["z", "a"] },
        },
      ],
    });
    answer(201, receipt(createHash("sha256").update(cose).digest()));
    const runner = new WitnessDeliveryRunner(
      store,
      new Map([["ts", client()]]),
      { verifiers: new Map([["ts", new ReceiptVerifier(publicKey)]]) },
    );
    expect(await runner.runOnce()).toBe(1);
    const row = await store.getWitness("ts", 1n);
    expect(row?.marks?.names).toEqual(["a", "not-countable", "z"]);
  });
});

describe("a checkpoint-digest Receipt without the scheme member", () => {
  it("verifies as with it", async () => {
    const cose = await statement();
    const entry = (await storedCheckpointEntryHash(cose))!;
    const got = {
      bytes: receipt(entry),
      entryHash: Buffer.from(entry).toString("hex"),
      leafIndex: 0,
      treeSize: 1,
    };
    expect(await new ReceiptVerifier(publicKey).verify(cose, got)).toBe(true);
  });
});
