import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import * as node from "../src/index.js";
import * as browser from "../src/browser.js";

// Byte-for-byte copy of checkpointed-local-log/mmr-profile-01-vectors/vectors.json.
// Every log is rebuilt with MmrTree.appendLeafValue over leafValue, and every
// recorded byte is compared, mirroring python/tests/checkpoint/test_mmr01_vectors.py.
type Leaf = {
  leaf: number;
  index: number;
  ts_leaf_data: string;
  entry_digest: string;
  leaf_value: string;
};
type Log = {
  name: string;
  leaves: Leaf[];
  nodes: string[];
  mmr_size: number;
  leaf_count: number;
  peaks: number[];
  accumulator: string[];
  commitment: string;
  root?: string;
  inclusion: {
    index: number;
    inclusion_path: string[];
    peak: string;
    peak_index: number;
    inclusion_proof_content: string;
  }[];
  consistency: {
    tree_size_1: number;
    tree_size_2: number;
    accumulator_1: string[];
    consistency_paths: string[][];
    right_peaks: string[];
  }[];
};
const v = JSON.parse(
  readFileSync(resolve("test/testdata/mmr-profile-01-vectors.json"), "utf8"),
) as {
  appendix_a: {
    index: number;
    ts_leaf_data: string;
    entry_digest: string;
    leaf_value: string;
  }[];
  logs: Log[];
};
const hex = (b: Uint8Array): string => Buffer.from(b).toString("hex");
const bytes = (h: string): Uint8Array => Uint8Array.from(Buffer.from(h, "hex"));

type Api = typeof node;
const build = async (m: Api, log: Log) => {
  const tree = new m.MmrTree();
  for (const leaf of log.leaves) {
    const index = tree.size;
    expect(index).toBe(BigInt(leaf.index));
    const value = m.leafValue(
      index,
      bytes(leaf.ts_leaf_data),
      bytes(leaf.entry_digest),
    );
    expect(hex(value)).toBe(leaf.leaf_value);
    await tree.appendLeafValue(value);
  }
  return tree;
};

describe.each([
  ["node", node],
  ["browser", browser as unknown as Api],
])("mmr profile -01 vectors (%s)", (_, m) => {
  it("Appendix A leaf values", () => {
    expect(v.appendix_a).toHaveLength(4);
    for (const c of v.appendix_a)
      expect(
        hex(
          m.leafValue(
            BigInt(c.index),
            bytes(c.ts_leaf_data),
            bytes(c.entry_digest),
          ),
        ),
      ).toBe(c.leaf_value);
  });

  // Leaf 20 of 21 is a peak by itself (node 38): its proof has no path, so only
  // computing the leaf value from the entry and the index refuses a wrong one.
  it("an empty path does not take a supplied leaf value", async () => {
    const log = v.logs.find((l) => l.name === "wg-mmr39")!;
    const tree = await build(m, log);
    const root = await tree.root();
    const proof = await m.inclusionProof(tree, 20n);
    expect(proof.witness).toEqual([]);
    // No path: the proof is the peaks to the left, bagged nearest first.
    const bag = [...proof.peaks_left].reverse().map(bytes);
    const entry = bytes(log.leaves[20]!.entry_digest);
    const verify = (index: bigint, value: Uint8Array) =>
      m.verifyInclusionValue(
        root,
        tree.size,
        index,
        value,
        bag,
        "mmr-profile-01",
      );
    expect(await verify(20n, entry)).toBe(true);
    expect(await verify(20n, bytes(log.leaves[20]!.leaf_value))).toBe(false);
    for (let index = 0n; index < 20n; index++)
      expect(await verify(index, entry)).toBe(false);
  });

  it.each(v.logs.map((log) => [log.name, log] as const))(
    "%s: nodes, peaks and accumulator",
    async (_name, log) => {
      const tree = await build(m, log);
      expect(tree.size).toBe(BigInt(log.mmr_size));
      expect(tree.nodes().map(hex)).toEqual(log.nodes);
      const acc = await tree.peakHashesAt(tree.size);
      expect(acc.map(hex)).toEqual(log.accumulator);
      expect(log.peaks.map((i) => log.nodes[i])).toEqual(log.accumulator);
      expect(hex(Buffer.concat(acc))).toBe(log.commitment);
      expect(log.mmr_size ? m.leafCount(BigInt(log.mmr_size)) : 0n).toBe(
        BigInt(log.leaf_count),
      );
      if (log.root !== undefined) {
        expect(acc).toHaveLength(1);
        expect(hex(acc[0]!)).toBe(log.root);
      }
    },
  );

  it.each(
    v.logs.filter((l) => l.inclusion.length).map((l) => [l.name, l] as const),
  )("%s: inclusion paths, CBOR and peaks", async (_name, log) => {
    const tree = await build(m, log);
    const nodes = tree.nodes();
    for (const want of log.inclusion) {
      const leaf = log.leaves.find((x) => x.index === want.index)!;
      const proof = await m.inclusionProof(
        tree,
        BigInt(leaf.leaf),
        BigInt(log.mmr_size),
      );
      expect(proof.witness).toEqual(want.inclusion_path);
      const path = want.inclusion_path.map(bytes);
      const ts = bytes(leaf.ts_leaf_data);
      const content = m.encodeInclusionProof(BigInt(want.index), path, ts);
      expect(hex(content)).toBe(want.inclusion_proof_content);
      expect(m.decodeInclusionProof(content)).toEqual({
        index: BigInt(want.index),
        path,
        tsLeafData: ts,
      });
      const peak = m.includedPeak(
        BigInt(want.index),
        bytes(leaf.leaf_value),
        path,
      );
      expect(hex(peak)).toBe(want.peak);
      expect(peak).toEqual(nodes[want.peak_index]);
    }
  });

  it.each(
    v.logs.filter((l) => l.consistency.length).map((l) => [l.name, l] as const),
  )("%s: consistency paths and right peaks", async (_name, log) => {
    const tree = await build(m, log);
    for (const want of log.consistency) {
      const proof = await m.consistencyProof(
        tree,
        BigInt(want.tree_size_1),
        BigInt(want.tree_size_2),
      );
      expect(proof.witness).toEqual(want.consistency_paths);
      const right = want.right_peaks;
      expect(
        proof.new_peaks.slice(proof.new_peaks.length - right.length),
      ).toEqual(right);
      // Each origin peak reaches a target peak along its consistency path.
      const old = await tree.peakHashesAt(BigInt(want.tree_size_1));
      expect(old.map(hex)).toEqual(want.accumulator_1);
      const peakIndices = peakIndicesOf(want.tree_size_1);
      expect(peakIndices.map((i) => log.nodes[i])).toEqual(want.accumulator_1);
      peakIndices.forEach((peakIndex, k) => {
        const reached = m.includedPeak(
          BigInt(peakIndex),
          bytes(want.accumulator_1[k]!),
          want.consistency_paths[k]!.map(bytes),
        );
        expect(log.accumulator).toContain(hex(reached));
      });
    }
  });
});

// Peak node indices (left to right) of an MMR with `size` nodes.
function peakIndicesOf(size: number): number[] {
  const out: number[] = [];
  let remaining = size,
    offset = 0;
  while (remaining > 0) {
    let h = 0;
    while (2 ** (h + 2) - 1 <= remaining) h += 1;
    offset += 2 ** (h + 1) - 1;
    out.push(offset - 1);
    remaining -= 2 ** (h + 1) - 1;
  }
  return out;
}

describe("mmr profile -01 helpers", () => {
  const digest = new Uint8Array(32);
  const empty = new Uint8Array();

  it("the leaf value commits position and ts-leaf-data", async () => {
    expect(node.leafValue(0n, empty, digest)).not.toEqual(
      node.leafValue(1n, empty, digest),
    );
    expect(node.leafValue(0n, empty, digest)).not.toEqual(
      node.leafValue(0n, Uint8Array.of(0), digest),
    );
    // The default append writes this leaf; the CLL -02 leaf (no position, no
    // ts-leaf-data digest) differs from it.
    const cll = new node.MmrTree();
    await cll.append(digest);
    expect(cll.nodes()[0]).toEqual(node.leafValue(0n, empty, digest));
    const cll02 = new node.MmrTree([], { leafFormat: "cll-02" });
    await cll02.append(digest);
    expect(node.leafValue(0n, empty, digest)).not.toEqual(cll02.nodes()[0]);
  });

  it("appendLeafValue refuses a value that is not 32 bytes", async () => {
    const tree = new node.MmrTree();
    await expect(tree.appendLeafValue(new Uint8Array(31))).rejects.toThrow(
      TypeError,
    );
    expect(tree.size).toBe(0n);
  });

  it.each([
    ["negative-index", () => node.leafValue(-1n, empty, digest)],
    [
      "number-index",
      () => node.leafValue(0 as unknown as bigint, empty, digest),
    ],
    ["index-2^64-1", () => node.leafValue((1n << 64n) - 1n, empty, digest)],
    ["short-digest", () => node.leafValue(0n, empty, new Uint8Array(31))],
    [
      "text-ts",
      () => node.leafValue(0n, "ts" as unknown as Uint8Array, digest),
    ],
    [
      "short-sibling",
      () => node.includedPeak(0n, digest, [new Uint8Array(31)]),
    ],
    [
      "path-too-long",
      () => node.includedPeak(0n, digest, Array(63).fill(digest)),
    ],
    [
      "encode-long-sibling",
      () => node.encodeInclusionProof(0n, [new Uint8Array(33)]),
    ],
    [
      "encode-text-ts",
      () => node.encodeInclusionProof(0n, [], "ts" as unknown as Uint8Array),
    ],
  ])("argument error: %s", (_name, bad) => {
    expect(bad).toThrow();
  });

  it.each([
    ["index-only-not-array-of-two", "8200"],
    ["path-not-an-array", "820000"],
    ["trailing-byte", "820080" + "00"],
    ["one-element", "81" + "00"],
    ["four-elements", "84" + "00" + "80" + "41aa" + "41bb"],
    ["negative-index", "82" + "20" + "80"],
    ["non-shortest-index", "82" + "1800" + "80"],
    ["truncated-sibling", "82" + "00" + "81" + "5820" + "00".repeat(31)],
    ["31-byte-sibling", "82" + "00" + "81" + "581f" + "00".repeat(31)],
    ["empty-ts-leaf-data-present", "83" + "00" + "80" + "40"],
    ["text-ts-leaf-data", "83" + "00" + "80" + "60"],
    ["map", "a0"],
    ["indefinite-array", "9f0080ff"],
    [
      "path-too-long",
      "82" + "00" + "98" + "3f" + ("5820" + "00".repeat(32)).repeat(63),
    ],
  ])("decode refuses %s", (_name, blob) => {
    expect(() => node.decodeInclusionProof(bytes(blob))).toThrow();
  });

  it("decode accepts ts-leaf-data", () => {
    const blob = bytes("83" + "07" + "80" + "49" + "010102030405060708");
    expect(node.decodeInclusionProof(blob)).toEqual({
      index: 7n,
      path: [],
      tsLeafData: bytes("010102030405060708"),
    });
    expect(
      hex(node.encodeInclusionProof(7n, [], bytes("010102030405060708"))),
    ).toBe(hex(blob));
  });

  it("encodes wide indices and long paths in shortest form", () => {
    const path = Array<Uint8Array>(24).fill(digest);
    for (const index of [23n, 24n, 255n, 256n, 65536n, 1n << 32n]) {
      const blob = node.encodeInclusionProof(index, index < 256n ? path : []);
      expect(node.decodeInclusionProof(blob).index).toBe(index);
    }
  });
});
