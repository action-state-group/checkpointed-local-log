// A failed platform hash rejects with HashFailureError; it never reads as an
// invalid proof or checkpoint. Invalid input still returns the negative.
import { createHash } from "node:crypto";
import vm from "node:vm";

import { afterEach, describe, expect, it, vi } from "vitest";
import {
  checkpointMetadataWith,
  checkpointOutcomeWith,
  verifyCheckpointWith,
  type CheckpointCrypto,
} from "../src/checkpoint-verify.js";
import { guardHash } from "../src/errors.js";
import {
  createCheckpointIdentity,
  HashFailureError,
  MmrTree,
  rangeProof,
  signCheckpoint,
  type SignedCheckpoint,
} from "../src/index.js";
import { verifyEd25519 } from "../src/ed25519.js";
import {
  rootFromPeaks,
  verifyConsistency,
  verifyHexInclusion,
  verifyInclusionValue,
  verifyRange,
  type MmrHash,
} from "../src/mmr.js";

const nodeHash: MmrHash = async (...parts) =>
  createHash("sha256").update(Buffer.concat(parts)).digest();
const nodeGuard = (...parts: Uint8Array[]) => guardHash(nodeHash)(...parts);
const platformError = new Error("digest unavailable");

/** A hash that works until its `failAt`th call, then fails in `mode`. */
function failingHash(failAt: number, mode: "throw" | "reject") {
  const state = { calls: 0 };
  // Not async, so "throw" is a synchronous throw and "reject" a rejection.
  const hash: MmrHash = (...parts) => {
    state.calls += 1;
    if (state.calls >= failAt) {
      if (mode === "throw") throw platformError;
      return Promise.reject(platformError);
    }
    return nodeHash(...parts);
  };
  return { hash, state };
}
const cryptoWith = (hash: MmrHash): CheckpointCrypto => ({
  hash,
  verifyEd25519: async (k, m, s) => verifyEd25519(k, m, s),
});

const leaf = (i: number): Uint8Array =>
  Buffer.from(i.toString(16).padStart(64, "0"), "hex");
const identity = createCheckpointIdentity(new Uint8Array(32).fill(7));

async function fixtures() {
  const tree = new MmrTree([], { leafFormat: "cll-02" });
  for (let i = 1; i <= 7; i += 1) await tree.append(leaf(i));
  const size = tree.size;
  const root = await tree.root();
  const body = [2, 3, 4, 5].map((i) => leaf(i));
  const proof = await rangeProof(tree, 1n, 4n, size);
  // A grown log (5 leaves, then 7) with a consistency proof, so verifying
  // hashes, and metadata then computes a root and a previous root.
  const previousSize = 8n;
  const proof2 = await tree.consistencyProof(previousSize);
  const checkpoint: SignedCheckpoint = await signCheckpoint({
    logId: "hash-failure-log",
    mmrSize: size,
    peaks: tree.peakHashes(),
    previousSize,
    previousPeaks: await tree.peakHashesAt(previousSize),
    consistencyProof: {
      sizeA: proof2.oldSize,
      sizeB: proof2.newSize,
      oldPeaks: proof2.oldPeaks,
      witness: proof2.witness,
      newPeaks: proof2.newPeaks,
    },
    timestamp: "2026-12-01T12:00:00Z",
    identity,
  });
  return { size, root, body, proof, cose: checkpoint.cose };
}

/** How many hash calls `run` makes with a working hash. */
async function countCalls(run: (hash: MmrHash) => Promise<unknown>) {
  const { hash, state } = failingHash(Infinity, "throw");
  await run(hash);
  return state.calls;
}

describe("a failed platform hash rejects", () => {
  for (const mode of ["throw", "reject"] as const) {
    it(`verifyRange, each hash call ${mode}ing`, async () => {
      const f = await fixtures();
      const run = (hash: MmrHash) =>
        verifyRange(hash, f.root, f.size, 1n, 4n, f.body, f.proof, "cll-02");
      const calls = await countCalls(run);
      expect(calls).toBeGreaterThan(0);
      for (let at = 1; at <= calls; at += 1) {
        const error = await run(failingHash(at, mode).hash).catch((e) => e);
        expect(error).toBeInstanceOf(HashFailureError);
        expect(error.name).toBe("HashFailureError");
        expect(error.cause).toBe(platformError);
      }
    });

    it(`verifyCheckpointWith, checkpointOutcomeWith and checkpointMetadataWith, each hash call ${mode}ing`, async () => {
      const f = await fixtures();
      const runs = {
        verify: (h: MmrHash) => verifyCheckpointWith(cryptoWith(h), f.cose),
        outcome: (h: MmrHash) => checkpointOutcomeWith(cryptoWith(h), f.cose),
        metadata: (h: MmrHash) => checkpointMetadataWith(cryptoWith(h), f.cose),
      };
      for (const [name, run] of Object.entries(runs)) {
        const calls = await countCalls(run);
        expect(calls, name).toBeGreaterThan(0);
        for (let at = 1; at <= calls; at += 1) {
          const error = await run(failingHash(at, mode).hash).catch((e) => e);
          expect(error, `${name} call ${at}`).toBeInstanceOf(HashFailureError);
          expect(error.cause).toBe(platformError);
        }
      }
    });
  }

  it("metadata fails in its own root hashes after the checkpoint verified", async () => {
    const f = await fixtures();
    const verifyCalls = await countCalls((h) =>
      verifyCheckpointWith(cryptoWith(h), f.cose),
    );
    const total = await countCalls((h) =>
      checkpointMetadataWith(cryptoWith(h), f.cose),
    );
    expect(total).toBeGreaterThan(verifyCalls);
    await expect(
      checkpointMetadataWith(
        cryptoWith(failingHash(verifyCalls + 1, "reject").hash),
        f.cose,
      ),
    ).rejects.toBeInstanceOf(HashFailureError);
  });
});

describe("the shared MMR verifiers reject too", () => {
  it("rootFromPeaks, verifyInclusionValue, verifyHexInclusion and verifyConsistency", async () => {
    const f = await fixtures();
    const tree = new MmrTree([], { leafFormat: "cll-02" });
    for (let i = 1; i <= 7; i += 1) await tree.append(leaf(i));
    const inclusion = await tree.inclusionProof(3n);
    const consistency = await tree.consistencyProof(8n);
    const oldRoot = await new MmrTree(tree.nodes().slice(0, 8)).root();
    const runs = {
      rootFromPeaks: (h: MmrHash) => rootFromPeaks(h, tree.peakHashes()),
      verifyInclusionValue: (h: MmrHash) =>
        verifyInclusionValue(
          h,
          f.root,
          f.size,
          3n,
          leaf(4),
          inclusion,
          "cll-02",
        ),
      verifyHexInclusion: (h: MmrHash) =>
        verifyHexInclusion(
          h,
          f.root,
          f.size,
          3n,
          Buffer.from(leaf(4)).toString("hex"),
          inclusion,
          "cll-02",
        ),
      verifyConsistency: (h: MmrHash) =>
        verifyConsistency(h, oldRoot, f.root, consistency),
    };
    for (const [name, run] of Object.entries(runs)) {
      const calls = await countCalls(run);
      expect(calls, name).toBeGreaterThan(0);
      for (let at = 1; at <= calls; at += 1) {
        const error = await run(failingHash(at, "reject").hash).catch((e) => e);
        expect(error, `${name} call ${at}`).toBeInstanceOf(HashFailureError);
        expect(error.cause).toBe(platformError);
      }
    }
    expect(await runs.verifyInclusionValue(nodeHash)).toBe(true);
    expect(await runs.verifyConsistency(nodeHash)).toBe(true);
    expect(
      await verifyInclusionValue(
        nodeHash,
        f.root,
        f.size,
        3n,
        leaf(5),
        inclusion,
        "cll-02",
      ),
    ).toBe(false);
  });
});

describe("malformed input is never a hash failure", () => {
  it("a plain array digest, a mutated array, a sparse consistency peak list", async () => {
    const f = await fixtures();
    const failing = failingHash(1, "reject").hash;
    const plain = f.body.map((d) => Array.from(d) as unknown as Uint8Array);
    expect(
      await verifyRange(
        failing,
        f.root,
        f.size,
        1n,
        4n,
        plain,
        f.proof,
        "cll-02",
      ),
    ).toBe(false);
    // The array changes during the first await: the part that is no longer
    // bytes is bad input (the baseline's negative), not a hash failure.
    const mutated = f.body.map((d) => Uint8Array.from(d));
    const pending = verifyRange(
      failingHash(Infinity, "throw").hash,
      f.root,
      f.size,
      1n,
      4n,
      mutated,
      f.proof,
      "cll-02",
    );
    mutated.pop();
    expect(await pending).toBe(false);
    const tree = new MmrTree([], { leafFormat: "cll-02" });
    for (let i = 1; i <= 7; i += 1) await tree.append(leaf(i));
    const consistency = await tree.consistencyProof(8n);
    const sparse: Uint8Array[] = [];
    sparse.length = consistency.oldPeaks.length;
    sparse[0] = consistency.oldPeaks[0]!;
    expect(
      await verifyConsistency(failing, f.root, f.root, {
        ...consistency,
        oldPeaks: sparse,
      }),
    ).toBe(false);
    // Peaks that stop being bytes mid-verification throw a TypeError, as
    // before, never a HashFailureError.
    const newPeaks = [...consistency.newPeaks];
    const oldRoot = await new MmrTree(tree.nodes().slice(0, 8)).root();
    const racing = verifyConsistency(nodeHash, oldRoot, f.root, {
      ...consistency,
      newPeaks,
    });
    delete newPeaks[0];
    const raced = await racing.catch((e: unknown) => e);
    expect(raced).toBeInstanceOf(TypeError);
    // A cross-realm Uint8Array is still bytes.
    const foreign = vm.runInNewContext("new Uint8Array(32)") as Uint8Array;
    expect(foreign instanceof Uint8Array).toBe(false);
    expect(await nodeGuard(foreign)).toBeInstanceOf(Uint8Array);
    // A forged tag or a Proxy is not bytes: bad input, not a hash failure.
    const forged = Object.assign(
      Array.from({ length: 32 }, () => 0),
      {
        [Symbol.toStringTag]: "Uint8Array",
      },
    );
    const proxy = new Proxy(new Uint8Array(32), {});
    for (const part of [forged, proxy])
      await expect(nodeGuard(part as unknown as Uint8Array)).rejects.toThrow(
        TypeError,
      );
  });
});

describe("invalid input still reads as a negative with a working hash", () => {
  it("verifyRange: a tampered body digest, a sparse array, a wrong root", async () => {
    const f = await fixtures();
    const tampered = f.body.map((d) => Uint8Array.from(d));
    tampered[0]![0]! ^= 1;
    expect(
      await verifyRange(
        nodeHash,
        f.root,
        f.size,
        1n,
        4n,
        tampered,
        f.proof,
        "cll-02",
      ),
    ).toBe(false);
    // `some` skips the hole, which must not reach the hash.
    const sparse: Uint8Array[] = [];
    sparse.length = 4;
    sparse[1] = f.body[1]!;
    expect(
      await verifyRange(
        nodeHash,
        f.root,
        f.size,
        1n,
        4n,
        sparse,
        f.proof,
        "cll-02",
      ),
    ).toBe(false);
    expect(
      await verifyRange(
        nodeHash,
        new Uint8Array(32),
        f.size,
        1n,
        4n,
        f.body,
        f.proof,
        "cll-02",
      ),
    ).toBe(false);
    expect(
      await verifyRange(
        nodeHash,
        f.root,
        f.size,
        1n,
        4n,
        f.body,
        f.proof,
        "cll-02",
      ),
    ).toBe(true);
  });

  it("verifyRange: a sparse array stays false when the hash would fail", async () => {
    const f = await fixtures();
    const sparse: Uint8Array[] = [];
    sparse.length = 4;
    expect(
      await verifyRange(
        failingHash(1, "reject").hash,
        f.root,
        f.size,
        1n,
        4n,
        sparse,
        f.proof,
        "cll-02",
      ),
    ).toBe(false);
  });

  it("checkpoint verifiers: a bad signature and a malformed statement", async () => {
    const f = await fixtures();
    const crypto = cryptoWith(nodeHash);
    const bad = Uint8Array.from(f.cose);
    bad[bad.length - 1]! ^= 1;
    expect(await verifyCheckpointWith(crypto, bad)).toBe(false);
    expect(await checkpointOutcomeWith(crypto, bad)).toBe("signature-invalid");
    expect(await checkpointMetadataWith(crypto, bad)).toBeUndefined();
    const junk = Uint8Array.of(1, 2, 3);
    expect(await verifyCheckpointWith(crypto, junk)).toBe(false);
    expect(await checkpointOutcomeWith(crypto, junk)).toBe("malformed");
    expect(await checkpointMetadataWith(crypto, junk)).toBeUndefined();
    expect(await verifyCheckpointWith(crypto, f.cose)).toBe(true);
    expect(await checkpointOutcomeWith(crypto, f.cose)).toBe("verified");
  });
});

describe("the browser build with a rejecting crypto.subtle.digest", () => {
  afterEach(() => {
    vi.unstubAllGlobals();
    vi.resetModules();
  });

  it("rejects each verifier and keeps invalid input negative", async () => {
    const f = await fixtures();
    vi.resetModules();
    const browser = await import("../src/browser.js");
    const tree = new browser.MmrTree();
    for (let i = 1; i <= 7; i += 1) await tree.append(leaf(i));
    const root = await tree.root();
    // Nothing the browser module hashes below may reach the real digest.
    vi.stubGlobal("crypto", {
      subtle: { digest: () => Promise.reject(platformError) },
    });
    const range = browser.verifyRange(
      root,
      f.size,
      1n,
      4n,
      f.body,
      f.proof,
      "cll-02",
    );
    await expect(range).rejects.toBeInstanceOf(browser.HashFailureError);
    await expect(range).rejects.toMatchObject({ cause: platformError });
    for (const run of [
      () => browser.verifyCheckpoint(f.cose),
      () => browser.checkpointOutcome(f.cose),
      () => browser.checkpointMetadata(f.cose),
    ]) {
      const error = await run().catch((e: unknown) => e);
      expect(error).toBeInstanceOf(browser.HashFailureError);
      expect((error as Error).cause).toBe(platformError);
    }
    const junk = Uint8Array.of(1, 2, 3);
    expect(await browser.verifyCheckpoint(junk)).toBe(false);
    expect(await browser.checkpointOutcome(junk)).toBe("malformed");
    expect(await browser.checkpointMetadata(junk)).toBeUndefined();
  });
});
