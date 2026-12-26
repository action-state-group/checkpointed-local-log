// SPDX-License-Identifier: Apache-2.0
import { createHash } from "node:crypto";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import * as node from "../src/mmr-node.js";
import * as browser from "../src/browser.js";
import { JsonlStore } from "../src/jsonl-store.js";
import { SqliteStore } from "../src/sqlite-store.js";
import {
  CheckpointRunner,
  CllError,
  DEFAULT_LEAF_FORMAT,
  MemoryStore,
  checkpointMetadata,
  cllLeaf,
  createCheckpointIdentity,
  detectLeafFormat,
  leafValue,
  verifyCheckpoint,
  type LeafFormat,
} from "../src/index.js";
import { tempDir } from "./temp-dir.js";
import { MissingLeafFormatError } from "../src/errors.js";
import { requireLeafFormat } from "../src/profile01.js";

// MMR profile -01 Appendix A: entry-digest SHA-256("content-1") at index 0
// with empty ts-leaf-data (mmr-profile-01-vectors/vectors.json appendix_a[0]).
const KAT_ENTRY = Uint8Array.from(
  Buffer.from(
    "1ef0ae7bbe4ce6c99ab744fe8c27582178d69c660538ef6a4b201cf5a944e17a",
    "hex",
  ),
);
const KAT_LEAF =
  "60221d6ea9c3744053e7d4d82925dfef8c95e2dc23b89a19000b83a020a34823";

const hex = (b: Uint8Array): string => Buffer.from(b).toString("hex");
const sha = (...parts: Uint8Array[]): Uint8Array => {
  const h = createHash("sha256");
  for (const p of parts) h.update(p);
  return new Uint8Array(h.digest());
};
// The leaf the code before this change wrote: SHA-256(0x00 || entry).
const cll02Leaf = (entry: Uint8Array): Uint8Array =>
  sha(Uint8Array.of(0), entry);
const entry = (n: number): Uint8Array =>
  sha(new TextEncoder().encode(`leaf-format-${n}`));
const at = (n: number): Date => new Date(Date.UTC(2026, 11, 1, 0, 0, n));

type Mmr = typeof node;

describe("leaf format", () => {
  it("is MMR profile -01 by default", () => {
    expect(DEFAULT_LEAF_FORMAT).toBe("mmr-profile-01");
    expect(hex(cllLeaf("mmr-profile-01", 0n, KAT_ENTRY))).toBe(KAT_LEAF);
    expect(cllLeaf("cll-02", 5n, KAT_ENTRY)).toEqual(cll02Leaf(KAT_ENTRY));
    expect(cllLeaf("mmr-profile-01", 7n, KAT_ENTRY)).toEqual(
      leafValue(7n, new Uint8Array(), KAT_ENTRY),
    );
  });

  it.each([
    ["node", node],
    ["browser", browser as unknown as Mmr],
  ])("MmrTree.append writes the -01 leaf by default (%s)", async (_, m) => {
    const tree = new m.MmrTree();
    expect(tree.leafFormat).toBe("mmr-profile-01");
    await tree.append(KAT_ENTRY);
    expect(hex(tree.nodes()[0]!)).toBe(KAT_LEAF);
    // Each leaf commits the node index it occupies (3 for the third leaf).
    await tree.append(entry(1));
    await tree.append(entry(2));
    expect(tree.nodes()[3]).toEqual(leafValue(3n, new Uint8Array(), entry(2)));
    const legacy = new m.MmrTree([], { leafFormat: "cll-02" });
    await legacy.append(KAT_ENTRY);
    expect(legacy.nodes()[0]).toEqual(cll02Leaf(KAT_ENTRY));
  });

  it("refuses an unknown leaf format", async () => {
    const bad = "cll-03" as unknown as LeafFormat;
    expect(() => new node.MmrTree([], { leafFormat: bad })).toThrow(TypeError);
    expect(() => cllLeaf(bad, 0n, KAT_ENTRY)).toThrow(TypeError);
    await expect(
      node.verifyInclusionValue(KAT_ENTRY, 1n, 0n, KAT_ENTRY, [], bad),
    ).rejects.toThrow(TypeError);
    expect(
      () =>
        new CheckpointRunner(new MemoryStore(), {
          logId: "leaf-format",
          identity: createCheckpointIdentity(new Uint8Array(32).fill(7)),
          leafFormat: bad,
        }),
    ).toThrow(TypeError);
  });

  it("detectLeafFormat reads the format of a log's first leaf", () => {
    expect(
      detectLeafFormat(cllLeaf("mmr-profile-01", 0n, KAT_ENTRY), KAT_ENTRY),
    ).toBe("mmr-profile-01");
    expect(detectLeafFormat(cll02Leaf(KAT_ENTRY), KAT_ENTRY)).toBe("cll-02");
    // The -01 leaf at another index is not the leaf at index 0.
    expect(() =>
      detectLeafFormat(cllLeaf("mmr-profile-01", 1n, KAT_ENTRY), KAT_ENTRY),
    ).toThrow(RangeError);
    expect(() => detectLeafFormat(cll02Leaf(KAT_ENTRY), entry(1))).toThrow(
      RangeError,
    );
  });
});

describe.each([
  ["node", node],
  ["browser", browser as unknown as Mmr],
])("verification follows the leaf format (%s)", (_, m) => {
  const build = async (leafFormat?: LeafFormat) => {
    const tree = new m.MmrTree(
      [],
      leafFormat === undefined ? {} : { leafFormat },
    );
    const entries = [1, 2, 3, 4, 5].map(entry);
    for (const e of entries) await tree.append(e);
    return { tree, entries, root: await tree.root() };
  };

  it.each([
    [undefined, "cll-02"],
    ["cll-02", "mmr-profile-01"],
  ] as const)(
    "an inclusion proof of a %s log verifies only under its own format",
    async (written, other) => {
      const { tree, entries, root } = await build(written);
      const proof = await tree.inclusionProof(3n);
      const args = [root, tree.size, 3n, entries[3]!, proof] as const;
      expect(
        await m.verifyInclusionValue(...args, written ?? "mmr-profile-01"),
      ).toBe(true);
      expect(await m.verifyInclusionValue(...args, other)).toBe(false);
      expect(
        await m.verifyHexInclusion(
          root,
          tree.size,
          3n,
          hex(entries[3]!),
          proof,
          other,
        ),
      ).toBe(false);
    },
  );

  it.each([
    [undefined, "cll-02"],
    ["cll-02", "mmr-profile-01"],
  ] as const)(
    "a range proof of a %s log verifies only under its own format",
    async (written, other) => {
      const { tree, entries, root } = await build(written);
      const proof = await m.rangeProof(tree, 1n, 3n);
      const args = [
        root,
        tree.size,
        1n,
        3n,
        entries.slice(1, 4),
        proof,
      ] as const;
      expect(await m.verifyRange(...args, written ?? "mmr-profile-01")).toBe(
        true,
      );
      expect(await m.verifyRange(...args, other)).toBe(false);
    },
  );
});

describe("checkpoint runner leaf format", () => {
  const identity = createCheckpointIdentity(new Uint8Array(32).fill(7));
  const runner = (
    store: ConstructorParameters<typeof CheckpointRunner>[0],
    leafFormat?: LeafFormat,
  ) =>
    new CheckpointRunner(store, {
      logId: "leaf-format",
      identity,
      entryCadence: 1,
      clock: () => at(60),
      ...(leafFormat === undefined ? {} : { leafFormat }),
    });

  it("writes the -01 leaf into a new log by default", async () => {
    const store = new MemoryStore();
    await store.append({ value: KAT_ENTRY, appendedAt: at(1) });
    await runner(store).runOnce();
    const state = await store.loadCll();
    expect(hex(state.nodes[0]!)).toBe(KAT_LEAF);
  });

  it("writes the -02 leaf into a store that declares nothing", async () => {
    const store = new MemoryStore();
    await store.append({ value: KAT_ENTRY, appendedAt: at(1) });
    const wrapper = {
      scanEntries: store.scanEntries.bind(store),
      loadCll: store.loadCll.bind(store),
      commitCll: store.commitCll.bind(store),
      getWitness: store.getWitness.bind(store),
      commitWitness: store.commitWitness.bind(store),
      pendingWitnesses: store.pendingWitnesses.bind(store),
      pendingWitnessesFor: store.pendingWitnessesFor.bind(store),
    };
    await runner(wrapper).runOnce();
    const state = await store.loadCll();
    expect(state.nodes[0]).toEqual(cll02Leaf(KAT_ENTRY));
  });

  it("is declared by the JSONL and SQLite stores", async () => {
    const dir = tempDir("leaf-default-");
    const jsonl = await JsonlStore.open(join(dir, "log.jsonl"));
    const sqlite = await SqliteStore.open(join(dir, "log.db"), "leaf-format");
    expect(jsonl.defaultsToMmr01).toBe(true);
    expect(sqlite.defaultsToMmr01).toBe(true);
    await jsonl.close();
    await sqlite.close();
  });

  it("continues a pre-01 log in its own leaf format and verifies its checkpoint", async () => {
    const store = new MemoryStore();
    for (const n of [1, 2, 3])
      await store.append({ value: entry(n), appendedAt: at(n) });
    // A log as the runner wrote it before -01 became the default.
    const first = await runner(store, "cll-02").runOnce();
    expect(first).toBeDefined();
    const before = await store.loadCll();
    expect(before.nodes[0]).toEqual(cll02Leaf(entry(1)));
    expect(before.nodes[1]).toEqual(cll02Leaf(entry(2)));

    // Reopened with the default configuration, it keeps the -02 leaf.
    for (const n of [4, 5])
      await store.append({ value: entry(n), appendedAt: at(n) });
    const reopened = runner(store);
    const second = await reopened.runOnce();
    expect(second).toBeDefined();
    const after = await store.loadCll();
    expect(after.nodes.slice(0, before.nodes.length)).toEqual(before.nodes);
    // Entry 4 sits at node index 4 and entry 5 at node index 7.
    expect(after.nodes[4]).toEqual(cll02Leaf(entry(4)));
    expect(after.nodes[7]).toEqual(cll02Leaf(entry(5)));
    expect(await verifyCheckpoint(second!.cose)).toBe(true);
    const metadata = await checkpointMetadata(second!.cose);
    expect(metadata?.size).toBe(after.size);
    expect(metadata?.previousSize).toBe(before.size);
    // The next pass reloads the stored checkpoint and checks it again.
    await expect(reopened.runOnce()).resolves.toBeUndefined();

    // Its proofs verify under cll-02, named or not, and not under -01.
    const tree = new node.MmrTree(after.nodes, { leafFormat: "cll-02" });
    const proof = await tree.inclusionProof(4n);
    const root = await tree.root();
    expect(
      await node.verifyInclusionValue(
        root,
        tree.size,
        4n,
        entry(5),
        proof,
        "cll-02",
      ),
    ).toBe(true);
    expect(
      await node.verifyInclusionValue(
        root,
        tree.size,
        4n,
        entry(5),
        proof,
        "mmr-profile-01",
      ),
    ).toBe(false);
  });

  it("keeps a -01 log in -01 whatever the configuration says", async () => {
    const store = new MemoryStore();
    await store.append({ value: entry(1), appendedAt: at(1) });
    await runner(store).runOnce();
    await store.append({ value: entry(2), appendedAt: at(2) });
    await runner(store, "cll-02").runOnce();
    const state = await store.loadCll();
    expect(state.nodes[1]).toEqual(leafValue(1n, new Uint8Array(), entry(2)));
  });

  it("refuses a log whose node 0 is the leaf of entry 1 in neither format", async () => {
    const store = new MemoryStore();
    await store.append({ value: entry(1), appendedAt: at(1) });
    await store.commitCll(0n, undefined, {
      size: 1n,
      nodes: [entry(99)],
      indexedSeq: 1n,
      witnesses: [],
    });
    const error = await runner(store)
      .runOnce()
      .then(
        () => undefined,
        (e: unknown) => e,
      );
    expect(error).toBeInstanceOf(CllError);
    expect((error as CllError).code).toBe("corrupt");
  });
});

describe("concurrent appends", () => {
  it.each(["mmr-profile-01", "cll-02"] as const)(
    "build the tree that sequential appends build (%s)",
    async (leafFormat) => {
      const values = [1, 2, 3, 4, 5].map((n) => new Uint8Array(32).fill(n));
      const serial = new node.MmrTree([], { leafFormat });
      for (const value of values) await serial.append(value);
      const concurrent = new node.MmrTree([], { leafFormat });
      await Promise.all(values.map((value) => concurrent.append(value)));
      expect(concurrent.nodes()).toEqual(serial.nodes());
    },
  );
});

describe("a verify call that names no leaf format", () => {
  // Malformed proofs: the missing format is reported before any of this is
  // looked at, and never as a failed proof.
  const root = new Uint8Array(1);
  const none = undefined as unknown as LeafFormat;
  const nil = null as unknown as LeafFormat;
  const digest = hex(new Uint8Array(32));
  const calls = (m: typeof node | typeof browser, format: LeafFormat) => [
    () => m.verifyInclusionValue(root, -1n, -1n, root, [root], format),
    () => m.verifyHexInclusion(root, -1n, -1n, "bad", [], format),
    () => m.verifyHexInclusion(root, 1n, 0n, digest, [], format),
    () => m.verifyRange(root, -1n, 1n, 0n, [], null as never, format),
  ];

  it.each([
    ["undefined", none],
    ["null", nil],
    ["empty", "" as unknown as LeafFormat],
  ])("rejects with its own error when it is %s", async (_, format) => {
    for (const call of [node, browser].flatMap((m) => calls(m, format))) {
      const error = await call().then(
        () => undefined,
        (e: unknown) => e,
      );
      expect(error).toBeInstanceOf(MissingLeafFormatError);
      expect(error).toBeInstanceOf(TypeError);
      expect((error as Error).message).toContain('"mmr-profile-01"');
      expect((error as Error).message).toContain('"cll-02"');
    }
  });
});

describe("a writer's leaf format", () => {
  it.each([null, ""])("is refused as before when it is %j", (format) => {
    expect(() => requireLeafFormat(format)).toThrow(
      'leaf format must be "mmr-profile-01" or "cll-02"',
    );
    expect(() => requireLeafFormat(format)).not.toThrow(MissingLeafFormatError);
  });
});
