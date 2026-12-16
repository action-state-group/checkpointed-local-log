// A verifier whose platform hash failed could not judge the receipt, so the
// runner keeps the row retryable. A receipt that really fails stays permanent.
import { describe, expect, it } from "vitest";
import {
  createCheckpointIdentity,
  HashFailureError,
  MemoryStore,
  MmrTree,
  signCheckpoint,
  WitnessDeliveryRunner,
  type WitnessClient,
} from "../src/index.js";

const receipt = {
  bytes: Uint8Array.of(1),
  entryHash: "11".repeat(32),
  entryHashScheme: "legacy" as const,
  leafIndex: 0,
  treeSize: 1,
};

async function setup() {
  const store = new MemoryStore();
  const tree = new MmrTree();
  await tree.append(Buffer.from("11".repeat(32), "hex"));
  const signed = await signCheckpoint({
    logId: "hash-failure",
    mmrSize: tree.size,
    peaks: tree.peakHashes(),
    previousSize: 0n,
    previousPeaks: [],
    timestamp: "2026-09-01T12:00:00Z",
    identity: createCheckpointIdentity(new Uint8Array(32)),
  });
  await store.commitCll(0n, undefined, {
    size: 0n,
    nodes: [],
    indexedSeq: 0n,
    witnesses: [
      {
        witnessId: "w",
        checkpointSize: 1n,
        checkpoint: signed.cose,
        attempts: 0,
        nextAttemptAt: new Date(0),
        permanent: false,
      },
    ],
  });
  const client: WitnessClient = { id: "w", submit: async () => receipt };
  return { store, client };
}

describe("witness runner and a failing platform hash", () => {
  it("keeps the row retryable, then completes it once the hash works", async () => {
    const { store, client } = await setup();
    let failing = true;
    let clock = new Date("2026-09-01T12:30:00Z");
    const cause = new Error("digest unavailable");
    const runner = new WitnessDeliveryRunner(store, new Map([["w", client]]), {
      verifiers: new Map([
        [
          "w",
          {
            verify: async () => {
              if (failing) throw new HashFailureError(cause);
              return true;
            },
          },
        ],
      ]),
      now: () => clock,
    });
    expect(await runner.runOnce()).toBe(0);
    const held = await store.getWitness("w", 1n);
    expect(held?.permanent).toBe(false);
    expect(held?.receipt).toBeUndefined();
    expect(held?.attempts).toBe(1);
    expect(held?.nextAttemptAt.valueOf()).toBeGreaterThan(clock.valueOf());
    expect(held?.lastError).toContain("HashFailureError");

    failing = false;
    clock = new Date(held!.nextAttemptAt.valueOf() + 1);
    expect(await runner.runOnce()).toBe(1);
    const done = await store.getWitness("w", 1n);
    expect(done?.permanent).toBe(false);
    expect(done?.receipt).toEqual(receipt.bytes);
    await store.close();
  });

  it("still records a receipt that fails verification as permanent", async () => {
    const { store, client } = await setup();
    const runner = new WitnessDeliveryRunner(store, new Map([["w", client]]), {
      verifiers: new Map([["w", { verify: async () => false }]]),
      now: () => new Date("2026-09-01T12:30:00Z"),
    });
    expect(await runner.runOnce()).toBe(0);
    expect((await store.getWitness("w", 1n))?.permanent).toBe(true);
    await store.close();
  });
});
