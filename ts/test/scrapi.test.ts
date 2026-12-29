import { readFileSync } from "node:fs";
import { encode, rfc8949EncodeOptions, Tagged } from "cborg";
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  type CheckpointInput,
  CheckpointRunner,
  createCheckpointIdentity,
  createMlDsa65CheckpointIdentity,
  MemoryStore,
  MmrTree,
  ScrapiClient,
  signCheckpoint,
  type SignCheckpointInput,
} from "../src/index.js";

const peaks = [new Uint8Array(32).fill(1)];
type Identity = SignCheckpointInput["identity"];
const statement = async (
  identity: Identity = createCheckpointIdentity(new Uint8Array(32).fill(7)),
): Promise<Uint8Array> =>
  (
    await signCheckpoint({
      logId: "log-a",
      mmrSize: 1n,
      peaks,
      previousSize: 0n,
      previousPeaks: [],
      timestamp: "2026-10-01T00:00:00Z",
      identity,
    })
  ).cose;

const receipt = (index = 2, path = 1, alg = -7): Uint8Array => {
  const proof = encode(
    [3, index, Array.from({ length: path }, () => new Uint8Array(32))],
    rfc8949EncodeOptions,
  );
  const protectedBytes = encode(
    new Map([
      [1, alg],
      [395, 1],
    ]),
    rfc8949EncodeOptions,
  );
  return encode(
    new Tagged(18, [
      protectedBytes,
      new Map([[396, new Map([[-1, [proof]]])]]),
      null,
      new Uint8Array([1]),
    ]),
    rfc8949EncodeOptions,
  );
};

type Reply = readonly [number, (string | undefined)?, Uint8Array?];
const answers = (...replies: Reply[]) => {
  const fetch = vi.fn(async (_url: URL, _init: RequestInit) => {
    const [status, location, body] = replies.shift()!;
    return new Response(status === 204 ? null : Uint8Array.from(body ?? []), {
      status,
      headers: location ? { location } : {},
    });
  });
  vi.stubGlobal("fetch", fetch);
  return fetch;
};
const client = (options = {}) =>
  new ScrapiClient("ts", new URL("https://ts.example/api/"), {
    pollIntervalMs: 0,
    ...options,
  });

afterEach(() => vi.unstubAllGlobals());

describe("SCRAPI client", () => {
  it("posts the statement to /entries and reads the Receipt", async () => {
    const cose = await statement();
    const fetch = answers([201, undefined, receipt()]);
    const got = await client().submit(cose);
    expect(got).toMatchObject({ leafIndex: 2, treeSize: 3 });
    expect(got.entryHashScheme).toBeUndefined();
    const [url, init] = fetch.mock.calls[0]!;
    expect(url.href).toBe("https://ts.example/api/entries");
    expect(Buffer.from(init.body as Uint8Array).equals(cose)).toBe(true);
  });

  it("follows the Location until the Receipt is there", async () => {
    const identity = createMlDsa65CheckpointIdentity(new Uint8Array(32));
    const fetch = answers(
      [202, "/api/op"],
      [204],
      [303, "/api/entries/1"],
      [200, undefined, receipt()],
    );
    const trustedKeys = [{ logId: "log-a", publicKey: identity.publicKey }];
    await client({ trustedKeys }).submit(await statement(identity));
    expect(fetch.mock.calls.map(([url]) => url.pathname)).toEqual([
      "/api/entries",
      "/api/op",
      "/api/op",
      "/api/entries/1",
    ]);
    expect(fetch.mock.calls[0]![1].headers).toHaveProperty("Checkpoint-Key");
  });

  it.each([
    ["another origin", [202, "https://else.example/op"], "rejected"],
    ["no Location", [202], "rejected"],
    ["204 to the POST", [204], "rejected"],
    ["refused", [400], "rejected"],
    ["busy", [429], "contention"],
    ["failing", [503], "contention"],
    ["no receipt", [201], "rejected"],
    ["receipt alg", [201, undefined, receipt(2, 1, -49)], "rejected"],
    ["proof path", [201, undefined, receipt(2, 2)], "rejected"],
    ["proof index", [201, undefined, receipt(3)], "rejected"],
  ] satisfies [string, Reply, string][])(
    "refuses an answer: %s",
    async (_name, reply, code) => {
      answers(reply);
      await expect(client().submit(await statement())).rejects.toMatchObject({
        code,
      });
    },
  );

  it("gives up after the poll budget", async () => {
    answers([202, "/api/op"], [202, "/api/op"], [202, "/api/op"]);
    await expect(
      client({ maxPolls: 2 }).submit(await statement()),
    ).rejects.toMatchObject({ code: "contention" });
  });
});

describe("ML-DSA-65 identity", () => {
  it("leaves an Ed25519 identity with extra properties alone", async () => {
    const plain = createCheckpointIdentity(new Uint8Array(32).fill(7));
    const extended = { ...plain, secretKey: new Uint8Array(1) };
    expect(await statement(extended)).toEqual(await statement(plain));
    // An old caller still reads the private key off the public input type.
    const input = { identity: plain } as Pick<CheckpointInput, "identity">;
    expect(input.identity.privateKey.asymmetricKeyType).toBe("ed25519");
    // And off the types derived from the signatures, checked by tsc.
    const signed: Parameters<typeof signCheckpoint>[0]["identity"] = plain;
    const run: ConstructorParameters<typeof CheckpointRunner>[1]["identity"] =
      plain;
    expect(signed.privateKey).toBe(run.privateKey);
  });

  it("signs with the kid the shared vectors give its key", async () => {
    const vectors = JSON.parse(
      readFileSync(
        new URL("../../cll-03-signature-vectors/vectors.json", import.meta.url),
        "utf8",
      ),
    ) as { rfc9964_kids: { alg: number; seed: string; kid: string }[] };
    const vector = vectors.rfc9964_kids.find((v) => Number(v.alg) === -49)!;
    const identity = createMlDsa65CheckpointIdentity(
      Buffer.from(vector.seed, "hex"),
    );
    expect(Buffer.from(await statement(identity)).toString("hex")).toContain(
      vector.kid,
    );
  });

  it("signs, and its runner reloads what it signed", async () => {
    const store = new MemoryStore();
    const runner = new CheckpointRunner(store, {
      logId: "log-a",
      identity: createMlDsa65CheckpointIdentity(new Uint8Array(32).fill(9)),
      entryCadence: 1,
    });
    for (const byte of [1, 2]) {
      await store.append({
        value: new Uint8Array(32).fill(byte),
        appendedAt: new Date(),
      });
      expect((await runner.runOnce())?.keyId).toHaveLength(64);
    }
  });
});

describe("runner keys", () => {
  const logId = "log-a";
  const key = (byte: number) =>
    createCheckpointIdentity(new Uint8Array(32).fill(byte));
  const entry = (byte: number) => ({
    value: new Uint8Array(32).fill(byte),
    appendedAt: new Date(),
  });

  it("continues under a new key only when given the old one", async () => {
    const store = new MemoryStore();
    const options = { logId, entryCadence: 1 };
    await store.append(entry(1));
    await new CheckpointRunner(store, {
      ...options,
      identity: key(7),
    }).runOnce();
    await store.append(entry(2));
    const another = new CheckpointRunner(store, {
      ...options,
      identity: key(9),
    });
    await expect(another.runOnce()).rejects.toMatchObject({ code: "corrupt" });
    const mlDsa = new CheckpointRunner(store, {
      ...options,
      identity: createMlDsa65CheckpointIdentity(new Uint8Array(32)),
    });
    await expect(mlDsa.runOnce()).rejects.toMatchObject({ code: "corrupt" });
    const signed = await new CheckpointRunner(store, {
      ...options,
      identity: key(9),
      priorKeys: [{ logId, publicKey: key(7).publicKey }],
    }).runOnce();
    expect(signed?.previousSize).toBe(1n);
  });

  it("reloads a stored earlier-form checkpoint under its key only", async () => {
    const store = new MemoryStore();
    const tree = new MmrTree([], { leafFormat: "cll-02" });
    const first = entry(1);
    await store.append(first);
    await tree.append(first.value);
    const old = await signCheckpoint({
      logId,
      mmrSize: tree.size,
      peaks: tree.peakHashes(),
      previousSize: 0n,
      previousPeaks: [],
      timestamp: "2026-10-01T00:00:00Z",
      identity: key(7),
      legacy: true,
    });
    await store.commitCll(0n, undefined, {
      size: tree.size,
      nodes: tree.nodes(),
      indexedSeq: 1n,
      checkpoint: old.cose,
      checkpointSize: tree.size,
      checkpointIndexedSeq: 1n,
      checkpointPeaks: tree.peakHashes(),
      witnesses: [],
    });
    // Its own identity reloads it, with nothing new configured.
    await expect(
      new CheckpointRunner(store, { logId, identity: key(7) }).runOnce(),
    ).resolves.toBeUndefined();
    await store.append(entry(2));
    const options = { logId, entryCadence: 1, leafFormat: "cll-02" as const };
    const priorKeys = [{ logId, publicKey: key(7).publicKey }];
    const another = new CheckpointRunner(store, {
      ...options,
      identity: key(9),
    });
    await expect(another.runOnce()).rejects.toMatchObject({ code: "corrupt" });
    const signed = await new CheckpointRunner(store, {
      ...options,
      identity: createMlDsa65CheckpointIdentity(new Uint8Array(32)),
      priorKeys,
    }).runOnce();
    expect(signed?.previousSize).toBe(1n);
  });

  it("refuses a prior key of another log", () => {
    expect(
      () =>
        new CheckpointRunner(new MemoryStore(), {
          logId,
          identity: key(7),
          priorKeys: [{ logId: "log-b", publicKey: key(8).publicKey }],
        }),
    ).toThrow(TypeError);
  });
});
