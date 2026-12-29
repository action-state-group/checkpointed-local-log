import { afterEach, describe, expect, it, vi } from "vitest";
import {
  HttpWitnessClient,
  CllError,
  limits,
  createCheckpointIdentity,
  MemoryStore,
  MmrTree,
  signCheckpoint,
  WitnessDeliveryRunner,
  type WitnessState,
} from "../src/index.js";

const client = () =>
  new HttpWitnessClient("anchor", new URL("https://anchor.example"), 1_000);
const response = (
  body: string | ReadableStream<Uint8Array>,
  status = 200,
): Response =>
  new Response(body, {
    status,
    headers: { "content-type": "application/json" },
  });

afterEach(() => vi.unstubAllGlobals());

describe("capsule-anchor HTTP client", () => {
  it("bounds a streaming receipt before buffering it", async () => {
    const body = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new Uint8Array(limits.receipt));
        controller.enqueue(Uint8Array.of(0));
        controller.close();
      },
    });
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => response(body)),
    );
    await expect(client().submit(Uint8Array.of(1))).rejects.toMatchObject({
      code: "rejected",
      message: "witness response too large",
    } satisfies Partial<CllError>);
  });

  it("supports a stricter caller-supplied response limit", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => response("{}")),
    );
    const bounded = new HttpWitnessClient(
      "anchor",
      new URL("https://anchor.example"),
      1_000,
      1,
    );
    await expect(bounded.submit(Uint8Array.of(1))).rejects.toMatchObject({
      code: "rejected",
      message: "witness response too large",
    } satisfies Partial<CllError>);
  });

  it.each([408, 429, 500, 503])(
    "classifies HTTP %i as retryable contention",
    async (status) => {
      vi.stubGlobal(
        "fetch",
        vi.fn(async () => response("failure", status)),
      );
      await expect(client().submit(Uint8Array.of(1))).rejects.toMatchObject({
        code: "contention",
      } satisfies Partial<CllError>);
    },
  );

  it("classifies other 4xx responses as permanent rejection", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => response("failure", 400)),
    );
    await expect(client().submit(Uint8Array.of(1))).rejects.toMatchObject({
      code: "rejected",
    } satisfies Partial<CllError>);
  });

  it("does not follow witness redirects", async () => {
    const fetchMock = vi.fn(
      async (_input: string | URL | Request, _init?: RequestInit) =>
        response("redirect", 302),
    );
    vi.stubGlobal("fetch", fetchMock);
    await expect(client().submit(Uint8Array.of(1))).rejects.toMatchObject({
      code: "rejected",
    } satisfies Partial<CllError>);
    expect(fetchMock).toHaveBeenCalledOnce();
    expect(fetchMock.mock.calls[0]?.[1]).toMatchObject({ redirect: "manual" });
  });

  it.each([
    "ftp://anchor.example",
    "https://user@anchor.example",
    "https://anchor.example?query=1",
    "https://anchor.example#fragment",
  ])("rejects an unsafe base URL %s", (url) => {
    expect(() => new HttpWitnessClient("anchor", new URL(url))).toThrow(
      "witness base URL",
    );
  });

  it.each([
    ["not JSON", "invalid witness JSON response"],
    [
      JSON.stringify({
        entry_hash_scheme: "legacy",
        entry_hash: "11".repeat(32),
        tree_size: 1,
        leaf_index: 0,
        receipt_b64: "x===",
      }),
      "invalid witness receipt_b64",
    ],
    [
      JSON.stringify({
        entry_hash_scheme: "legacy",
        entry_hash: "11".repeat(32),
        tree_size: 1,
        leaf_index: 1,
        receipt_b64: "AQ==",
      }),
      "invalid witness tree position",
    ],
  ])("rejects malformed success payloads", async (body, message) => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => response(body)),
    );
    await expect(client().submit(Uint8Array.of(1))).rejects.toMatchObject({
      code: "rejected",
      message,
    } satisfies Partial<CllError>);
  });
});

describe("one log per queue (#516)", () => {
  it("does not send a checkpoint of another log, and keeps it retryable", async () => {
    const rows: WitnessState[] = [];
    // The first row is for a witness with no client, so it does not name the
    // queue's log; the second log-a row is under another key.
    for (const [logId, entries, witnessId] of [
      ["log-b", 1, "gone"],
      ["log-a", 2, "w"],
      ["log-b", 3, "w"],
      ["log-a", 4, "w"],
    ] as const) {
      const tree = new MmrTree();
      for (let i = 1; i <= entries; i += 1)
        await tree.append(new Uint8Array(32).fill(i));
      const signed = await signCheckpoint({
        logId,
        mmrSize: tree.size,
        peaks: tree.peakHashes(),
        previousSize: 0n,
        previousPeaks: [],
        timestamp: "2026-09-01T12:00:00Z",
        identity: createCheckpointIdentity(new Uint8Array(32).fill(entries)),
      });
      rows.push({
        witnessId,
        checkpointSize: tree.size,
        checkpoint: signed.cose,
        attempts: 0,
        nextAttemptAt: new Date(0),
        permanent: false,
      });
    }
    const store = new MemoryStore();
    const queue = (witnesses: WitnessState[]) =>
      store.commitCll(0n, undefined, {
        size: 0n,
        nodes: [],
        indexedSeq: 0n,
        witnesses,
      });
    // The unconfigured witness's row is alone for the first pass, so it is
    // read before any row of the configured one.
    await queue(rows.slice(0, 1));
    let sent = 0;
    const runner = new WitnessDeliveryRunner(
      store,
      new Map([
        [
          "w",
          {
            id: "w",
            submit: async () => {
              sent += 1;
              return { bytes: Uint8Array.of(1) };
            },
          },
        ],
      ]),
      { verifiers: new Map([["w", { verify: async () => true }]]) },
    );
    expect(await runner.runOnce()).toBe(0);
    await queue(rows.slice(1));
    expect(await runner.runOnce()).toBe(2);
    expect(sent).toBe(2);
    const other = (await store.getWitness("w", rows[2]!.checkpointSize))!;
    expect(other.receipt).toBeUndefined();
    expect(other.permanent).toBe(false);
    expect(other.lastError).toContain("another log");
  });
});
