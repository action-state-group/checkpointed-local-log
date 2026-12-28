import { sign as edSign } from "node:crypto";

import { decode, encode, rfc8949EncodeOptions } from "cborg";
import { describe, expect, it } from "vitest";
import {
  CllError,
  createCheckpointIdentity,
  MmrTree,
  signCheckpoint,
  verifyCheckpoint,
  checkpointMetadata,
  type SignedCheckpoint,
} from "../src/index.js";

// CLL -02 checks 3, 4, 6 and 7 for a checkpoint whose log did not grow
// (prev_size == log_size): no consistency proof, commitment equal to
// prev_commitment, and complete sizes with matching peak counts.

const identity = createCheckpointIdentity(new Uint8Array(32).fill(7));
const canonical = (value: unknown): Uint8Array =>
  encode(value, rfc8949EncodeOptions);

/** Seven entries: MMR size 11, three peaks. */
async function sevenEntryTree(): Promise<MmrTree> {
  const tree = new MmrTree();
  for (let index = 1; index <= 7; index += 1)
    await tree.append(Buffer.from(index.toString(16).padStart(64, "0"), "hex"));
  expect(tree.size).toBe(11n);
  return tree;
}

async function heartbeat(tree: MmrTree): Promise<SignedCheckpoint> {
  return signCheckpoint({
    logId: "heartbeat-log",
    mmrSize: tree.size,
    peaks: tree.peakHashes(),
    previousSize: tree.size,
    previousPeaks: tree.peakHashes(),
    timestamp: "2026-12-01T12:00:00Z",
    identity,
  });
}

function resign(
  checkpoint: SignedCheckpoint,
  mutate: (claims: Map<string, unknown>) => void,
): Uint8Array {
  const items = decode(checkpoint.cose.subarray(1), {
    allowIndefinite: false,
    useMaps: true,
  }) as unknown[];
  const claims = decode(items[2] as Uint8Array, {
    allowIndefinite: false,
    useMaps: true,
  }) as Map<string, unknown>;
  mutate(claims);
  const payload = canonical(claims);
  const signature = edSign(
    null,
    canonical(["Signature1", items[0], new Uint8Array(), payload]),
    identity.privateKey,
  );
  return Buffer.concat([
    Uint8Array.of(0xd2),
    canonical([items[0], new Map(), payload, signature]),
  ]);
}

describe("heartbeat checkpoint (prev_size == log_size)", () => {
  it("is made without a proof and verifies", async () => {
    const tree = await sevenEntryTree();
    const checkpoint = await heartbeat(tree);
    expect(checkpoint.previousRoot).toBe(checkpoint.root);
    expect(await verifyCheckpoint(checkpoint.cose)).toBe(true);
    const claims = decode(
      (
        decode(checkpoint.cose.subarray(1), { useMaps: true }) as unknown[]
      )[2] as Uint8Array,
      { useMaps: true },
    ) as Map<string, unknown>;
    expect(claims.has("consistency_proof")).toBe(false);
    expect(claims.get("prev_commitment")).toEqual(claims.get("commitment"));
    const metadata = await checkpointMetadata(checkpoint.cose);
    expect(metadata?.previousSize).toBe(11n);
    expect(metadata?.previousRoot).toBe(metadata?.root);
  });

  it("refuses to make one with a proof, other peaks or bad sizes", async () => {
    const tree = await sevenEntryTree();
    const proof = await tree.consistencyProof(11n);
    const base = {
      logId: "heartbeat-log",
      mmrSize: 11n,
      peaks: tree.peakHashes(),
      previousSize: 11n,
      previousPeaks: tree.peakHashes(),
      timestamp: "2026-12-01T12:00:00Z",
      identity,
    };
    await expect(
      signCheckpoint({
        ...base,
        consistencyProof: {
          sizeA: proof.oldSize,
          sizeB: proof.newSize,
          oldPeaks: proof.oldPeaks,
          witness: proof.witness,
          newPeaks: proof.newPeaks,
        },
      }),
    ).rejects.toThrow(/must not carry consistency proof/);
    const otherPeaks = [...tree.peakHashes()];
    otherPeaks[2] = new Uint8Array(32).fill(1);
    await expect(
      signCheckpoint({ ...base, previousPeaks: otherPeaks }),
    ).rejects.toThrow(/must repeat its previous peaks/);
    await expect(
      signCheckpoint({ ...base, previousSize: 18n }),
    ).rejects.toThrow(CllError);
    await expect(
      signCheckpoint({
        ...base,
        mmrSize: 12n,
        previousSize: 12n,
      }),
    ).rejects.toThrow(/invalid checkpoint sizes/);
    await expect(
      signCheckpoint({
        ...base,
        peaks: tree.peakHashes().slice(0, 2),
        previousPeaks: tree.peakHashes().slice(0, 2),
      }),
    ).rejects.toThrow(/invalid checkpoint sizes/);
  });

  it("is refused when verified with a proof, other commitments or bad sizes", async () => {
    const tree = await sevenEntryTree();
    const checkpoint = await heartbeat(tree);
    expect(await verifyCheckpoint(resign(checkpoint, () => {}))).toBe(true);
    const proof = await tree.consistencyProof(11n);
    const other = [...tree.peakHashes()];
    other[2] = new Uint8Array(32).fill(1);
    const twoPeaks = canonical(tree.peakHashes().slice(0, 2));
    const cases: [string, (claims: Map<string, unknown>) => void][] = [
      [
        "carries a consistency proof",
        (claims) =>
          claims.set(
            "consistency_proof",
            new Map<string, unknown>([
              ["size_a", 11],
              ["size_b", 11],
              ["old_peaks", proof.oldPeaks],
              ["witness", proof.witness],
              ["new_peaks", proof.newPeaks],
            ]),
          ),
      ],
      [
        "carries a null proof",
        (claims) => claims.set("consistency_proof", null),
      ],
      [
        "changes commitment",
        (claims) => claims.set("commitment", canonical(other)),
      ],
      [
        "changes prev_commitment",
        (claims) => claims.set("prev_commitment", canonical(other)),
      ],
      [
        "uses an incomplete size",
        (claims) => {
          claims.set("log_size", 12);
          claims.set("prev_size", 12);
        },
      ],
      ["puts prev_size past log_size", (claims) => claims.set("prev_size", 18)],
      [
        "has the wrong peak count",
        (claims) => {
          claims.set("commitment", twoPeaks);
          claims.set("prev_commitment", twoPeaks);
        },
      ],
    ];
    for (const [name, mutate] of cases)
      expect(await verifyCheckpoint(resign(checkpoint, mutate)), name).toBe(
        false,
      );
  });

  it("applies checks 3 and 4 to a first checkpoint", async () => {
    const tree = await sevenEntryTree();
    const first = await signCheckpoint({
      logId: "heartbeat-log",
      mmrSize: 11n,
      peaks: tree.peakHashes(),
      previousSize: 0n,
      previousPeaks: [],
      timestamp: "2026-12-01T12:00:00Z",
      identity,
    });
    expect(await verifyCheckpoint(first.cose)).toBe(true);
    expect(
      await verifyCheckpoint(
        resign(first, (claims) => claims.set("log_size", 12)),
      ),
    ).toBe(false);
    expect(
      await verifyCheckpoint(
        resign(first, (claims) => claims.set("log_size", 7)),
      ),
    ).toBe(false);
    await expect(
      signCheckpoint({
        logId: "heartbeat-log",
        mmrSize: 12n,
        peaks: tree.peakHashes(),
        previousSize: 0n,
        previousPeaks: [],
        timestamp: "2026-12-01T12:00:00Z",
        identity,
      }),
    ).rejects.toThrow(/invalid checkpoint sizes/);
  });
});

// Draft -06: iss and sub are non-empty, and both are the log id.
it("signs no checkpoint for an empty log id", async () => {
  const tree = await sevenEntryTree();
  await expect(
    signCheckpoint({
      logId: "",
      mmrSize: tree.size,
      peaks: tree.peakHashes(),
      previousSize: tree.size,
      previousPeaks: tree.peakHashes(),
      timestamp: "2026-12-01T12:00:00Z",
      identity,
    }),
  ).rejects.toThrow(CllError);
});
