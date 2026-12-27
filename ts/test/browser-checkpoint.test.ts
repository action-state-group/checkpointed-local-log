// The browser entry's checkpoint verifier, run in Node: the conformance
// vectors and a differential check against the Node entry, with and without
// crypto.subtle, and the shared Ed25519 verifier against OpenSSL.
import { createPublicKey, verify as edVerify } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { ed25519 } from "@noble/curves/ed25519.js";
import { afterEach, describe, expect, it, vi } from "vitest";

import * as browser from "../src/browser.js";
import { verifyEd25519 } from "../src/ed25519.js";
import * as node from "../src/index.js";
import {
  ed25519Cases,
  expectedMetadata,
  mutations,
  smallOrderKeyStatement,
  type CheckpointVectors,
  type CoseVectors,
} from "./browser-checkpoint-cases.js";

const load = <T>(name: string): T =>
  JSON.parse(
    readFileSync(
      resolve(
        process.env.CLL_ROOT ?? "..",
        "checkpoint-conformance-vectors",
        name,
      ),
      "utf8",
    ),
  ) as T;
const vectors = expectedMetadata(
  load<CoseVectors>("cose-vectors.json"),
  load<CheckpointVectors>("vectors.json"),
);

const nodeEd25519 = (
  publicKey: Uint8Array,
  message: Uint8Array,
  signature: Uint8Array,
): boolean => {
  try {
    return edVerify(
      null,
      message,
      createPublicKey({
        key: Buffer.concat([
          Buffer.from("302a300506032b6570032100", "hex"),
          publicKey,
        ]),
        format: "der",
        type: "spki",
      }),
      signature,
    );
  } catch {
    return false;
  }
};

const realSubtle = globalThis.crypto.subtle;
// The browser entry hashes with WebCrypto where the page has it and with the
// plain SHA-256 where it does not.
const modes: Record<string, () => () => void> = {
  "WebCrypto SHA-256": () => () =>
    expect(globalThis.crypto.subtle).toBe(realSubtle),
  "no crypto.subtle": () => {
    vi.stubGlobal("crypto", {});
    return () => expect(globalThis.crypto.subtle).toBeUndefined();
  },
};

// The bit-flip sweeps are CPU-bound, not waiting on anything: a few hundred
// of each vector's mutations pass the structure checks and reach the pure-JS
// Ed25519 verifier (about 0.6 ms each), once through the Node entry and once
// through the browser entry, about 0.6 s per test with coverage on an idle
// machine. scripts/check.sh runs this suite beside `go test -race` and the
// Rust build, where 5 s (vitest's default, meant to catch a hang) was not
// enough (#172). 60 s keeps a 100x margin and still fails a hang.
const SWEEP_TIMEOUT_MS = 60_000;

// The Node entry's verdicts on a vector's mutations do not depend on the
// browser mode, so both modes share one sweep per vector.
const nodeSweeps = new Map<
  string,
  Promise<{ statements: Uint8Array[]; verdicts: boolean[] }>
>();
const nodeSweep = (vector: { name: string; cose: Uint8Array }) => {
  let sweep = nodeSweeps.get(vector.name);
  if (sweep === undefined) {
    const statements = mutations(vector.cose);
    sweep = Promise.all(
      statements.map((cose) => node.verifyCheckpoint(cose)),
    ).then((verdicts) => ({ statements, verdicts }));
    nodeSweeps.set(vector.name, sweep);
  }
  return sweep;
};

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("browser entry checkpoint verifier", () => {
  it("exports the Node entry's verify-only names", () => {
    expect(browser.CHECKPOINT_CONTENT_TYPE).toBe(node.CHECKPOINT_CONTENT_TYPE);
    expect(typeof browser.verifyCheckpoint).toBe("function");
    expect(typeof browser.checkpointMetadata).toBe("function");
    expect("signCheckpoint" in browser).toBe(false);
  });

  for (const [mode, setUp] of Object.entries(modes)) {
    describe(mode, () => {
      for (const vector of vectors) {
        it(`accepts ${vector.name} with the Node entry's metadata`, async () => {
          const expected = await node.checkpointMetadata(vector.cose);
          const check = setUp();
          const metadata = await browser.checkpointMetadata(vector.cose);
          expect(await browser.verifyCheckpoint(vector.cose)).toBe(true);
          check();
          expect(metadata).toEqual(expected);
          expect(metadata).toMatchObject(vector.metadata);
        });

        it(`still accepts the pre-02 per-checkpoint sub of ${vector.name}`, async () => {
          const check = setUp();
          expect(await browser.verifyEarlierFormCheckpoint(vector.pre02)).toBe(
            true,
          );
          check();
          expect(await node.verifyEarlierFormCheckpoint(vector.pre02)).toBe(
            true,
          );
        });

        it(
          `refuses a flip of the low or high bit of any byte of ${vector.name}, as Node does`,
          async () => {
            const { statements, verdicts } = await nodeSweep(vector);
            expect(verdicts.every((result) => !result)).toBe(true);
            setUp();
            const results = await Promise.all(
              statements.map((cose) => browser.checkpointMetadata(cose)),
            );
            expect(results.every((result) => result === undefined)).toBe(true);
          },
          SWEEP_TIMEOUT_MS,
        );
      }

      it("matches Node on a fresh statement with cadence", async () => {
        const tree = new node.MmrTree();
        for (let i = 0; i < 5; i += 1)
          await tree.append(Uint8Array.from({ length: 32 }, () => i));
        const signed = await node.signCheckpoint({
          logId: "browser-log",
          mmrSize: tree.size,
          peaks: tree.peakHashes(),
          previousSize: 0n,
          previousPeaks: [],
          timestamp: "2026-10-27T12:00:00.5Z",
          identity: node.createCheckpointIdentity(new Uint8Array(32).fill(9)),
          cadence: 3,
        });
        const expected = await node.checkpointMetadata(signed.cose);
        setUp();
        expect(await browser.checkpointMetadata(signed.cose)).toEqual(expected);
        expect(expected?.cadence).toBe(3);
      });

      it("refuses what is not a statement", async () => {
        setUp();
        for (const input of [
          new Uint8Array(),
          Uint8Array.of(0xd2),
          new Uint8Array(70_000).fill(0xd2),
        ]) {
          expect(await browser.verifyCheckpoint(input)).toBe(false);
          expect(await browser.checkpointMetadata(input)).toBeUndefined();
        }
      });
    });
  }
});

describe.each([
  ["Node", node],
  ["browser", browser],
])("the %s entry as an Array.prototype.map callback", (_name, entry) => {
  // The index arrives where the key list goes, so nothing is trusted.
  it("trusts nothing", async () => {
    const cases = vectors.map(({ cose }) => cose);
    const unary = <T>(verify: unknown) =>
      Promise.all(cases.map(verify as (cose: Uint8Array) => Promise<T>));
    expect(await unary<boolean>(entry.verifyCheckpoint)).toEqual(
      cases.map(() => false),
    );
    expect(await unary<unknown>(entry.checkpointMetadata)).toEqual(
      cases.map(() => undefined),
    );
    // Wrapped, each statement verifies under its own key.
    expect(
      await Promise.all(cases.map((cose) => entry.verifyCheckpoint(cose))),
    ).toEqual(cases.map(() => true));
  });
});

describe("checkpoint Ed25519", () => {
  const cases = ed25519Cases();

  it("decides every edge case, and never accepts what OpenSSL refuses", () => {
    for (const edge of cases) {
      const strict = verifyEd25519(
        edge.publicKey,
        edge.message,
        edge.signature,
      );
      expect({ name: edge.name, strict }).toEqual({
        name: edge.name,
        strict: edge.valid,
      });
      // OpenSSL may accept more (small-order keys, depending on the build);
      // it must not accept less.
      if (strict)
        expect({
          name: edge.name,
          openssl: nodeEd25519(edge.publicKey, edge.message, edge.signature),
        }).toEqual({ name: edge.name, openssl: true });
    }
  });

  it("refuses a statement signed for a small-order key in both entries", async () => {
    const forged = smallOrderKeyStatement();
    expect(await node.verifyCheckpoint(forged)).toBe(false);
    expect(await node.checkpointMetadata(forged)).toBeUndefined();
    expect(await browser.verifyCheckpoint(forged)).toBe(false);
    expect(await browser.checkpointMetadata(forged)).toBeUndefined();
  });

  it("does not use noble's cofactored verify, which accepts a mixed-order R", () => {
    const mixed = cases.find((edge) => edge.name === "mixed-order R")!;
    expect(
      ed25519.verify(mixed.signature, mixed.message, mixed.publicKey, {
        zip215: false,
      }),
    ).toBe(true);
    expect(nodeEd25519(mixed.publicKey, mixed.message, mixed.signature)).toBe(
      false,
    );
  });

  it("refuses inputs of the wrong length", () => {
    const [honest] = cases;
    expect(
      verifyEd25519(
        honest!.publicKey.subarray(1),
        honest!.message,
        honest!.signature,
      ),
    ).toBe(false);
    expect(
      verifyEd25519(
        honest!.publicKey,
        honest!.message,
        honest!.signature.subarray(1),
      ),
    ).toBe(false);
  });
});
