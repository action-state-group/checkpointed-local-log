import { createPrivateKey, sign } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { decode, encode, rfc8949EncodeOptions } from "cborg";
import { describe, expect, it } from "vitest";
import {
  checkpointMetadata,
  createCheckpointIdentity,
  signCheckpoint,
  verifyCheckpoint,
} from "../src/index.js";
import * as node from "../src/mmr-node.js";

// Draft -04 checkpoint claims: emitted, read, and read beside the -01 form
// (checkpointed-local-log#261). The log is cll-02-vectors' 21 entries.
const vectors = JSON.parse(
  readFileSync(resolve("test/testdata/cll-02-vectors.json"), "utf8"),
) as { entries: string[]; conventions: { log_identity: { sub: string } } };
const logId = vectors.conventions.log_identity.sub;
const seed = new Uint8Array(32).fill(7);
const identity = createCheckpointIdentity(seed);
const canonical = (value: unknown): Uint8Array =>
  encode(value, rfc8949EncodeOptions);

const tree = async () => {
  const t = new node.MmrTree();
  for (const entry of vectors.entries) await t.appendHexIdentity(entry);
  return t;
};

const checkpointAt = async (previousSize: number, size: number) => {
  const t = await tree();
  const proof =
    previousSize > 0 && previousSize < size
      ? await new node.MmrTree(t.nodes().slice(0, size)).consistencyProof(
          BigInt(previousSize),
        )
      : undefined;
  return signCheckpoint({
    logId,
    mmrSize: BigInt(size),
    peaks: await t.peakHashesAt(BigInt(size)),
    previousSize: BigInt(previousSize),
    previousPeaks: await t.peakHashesAt(BigInt(previousSize)),
    timestamp: "2026-10-13T01:00:00Z",
    identity,
    cadence: 3600,
    ...(proof
      ? {
          consistencyProof: {
            sizeA: proof.oldSize,
            sizeB: proof.newSize,
            oldPeaks: proof.oldPeaks,
            witness: proof.witness,
            newPeaks: proof.newPeaks,
          },
        }
      : {}),
  });
};

const pkcs8 = Buffer.concat([
  Buffer.from("302e020100300506032b657004220420", "hex"),
  seed,
]);

/** Re-sign `cose` with its claims changed by `edit`. */
const resign = (
  cose: Uint8Array,
  edit: (claims: Map<string, unknown>) => void,
): Uint8Array => {
  const [protectedBytes, , payload] = decode(cose.subarray(1), {
    useMaps: true,
  }) as [Uint8Array, unknown, Uint8Array];
  const claims = decode(payload, { useMaps: true }) as Map<string, unknown>;
  edit(claims);
  const changed = canonical(claims);
  const message = canonical([
    "Signature1",
    protectedBytes,
    new Uint8Array(),
    changed,
  ]);
  const signature = sign(
    null,
    message,
    createPrivateKey({ key: pkcs8, format: "der", type: "pkcs8" }),
  );
  return Buffer.concat([
    Uint8Array.of(0xd2),
    canonical([protectedBytes, new Map(), changed, signature]),
  ]);
};

/** The same checkpoint in the draft -01 claim form. */
const asDraft01 = (cose: Uint8Array): Uint8Array =>
  resign(cose, (claims) => {
    for (const name of ["commitment", "prev_commitment"]) {
      const bytes = claims.get(name) as Uint8Array;
      const peaks: Uint8Array[] = [];
      for (let i = 0; i < bytes.length; i += 32)
        peaks.push(bytes.subarray(i, i + 32));
      claims.set(name, bytes.length === 0 ? bytes : canonical(peaks));
    }
    const proof = claims.get("consistency_proof") as Uint8Array | undefined;
    if (proof === undefined) return;
    const [a, b, paths, right] = decode(proof) as [
      number,
      number,
      Uint8Array[][],
      Uint8Array[],
    ];
    const newBytes = claims.get("commitment") as Uint8Array;
    const newPeaks = decode(newBytes) as Uint8Array[];
    expect(right.length).toBeLessThanOrEqual(newPeaks.length);
    const oldPeaks = decode(claims.get("prev_commitment") as Uint8Array);
    claims.set(
      "consistency_proof",
      new Map<string, unknown>([
        ["size_a", a],
        ["size_b", b],
        ["old_peaks", oldPeaks],
        ["witness", paths],
        ["new_peaks", newPeaks],
      ]),
    );
  });

describe("draft -04 checkpoint claims", () => {
  it.each([
    [0, 4],
    [4, 11],
    [11, 11],
    [11, 39],
  ])("emits and reads %i -> %i", async (previousSize, size) => {
    const signed = await checkpointAt(previousSize, size);
    expect(await verifyCheckpoint(signed.cose)).toBe(true);
    const claims = decode(
      (decode(signed.cose.subarray(1)) as [unknown, unknown, Uint8Array])[2],
      { useMaps: true },
    ) as Map<string, unknown>;
    // The -04 form: a concatenation, and a byte string for the proof.
    expect((claims.get("commitment") as Uint8Array).length % 32).toBe(0);
    if (previousSize > 0 && previousSize < size)
      expect(claims.get("consistency_proof")).toBeInstanceOf(Uint8Array);
    const metadata = await checkpointMetadata(signed.cose);
    expect(metadata).toMatchObject({ cadence: 3600, size: BigInt(size) });
    expect(metadata!.peaks).toHaveLength(
      (claims.get("commitment") as Uint8Array).length / 32,
    );
  });

  it("still reads a -01 statement, and a log continues from -01 into -04", async () => {
    const first = asDraft01((await checkpointAt(0, 4)).cose);
    const grown = asDraft01((await checkpointAt(4, 11)).cose);
    const claims = decode(
      (decode(grown.subarray(1)) as [unknown, unknown, Uint8Array])[2],
      { useMaps: true },
    ) as Map<string, unknown>;
    expect(claims.get("consistency_proof")).toBeInstanceOf(Map);
    expect(await verifyCheckpoint(first)).toBe(true);
    expect(await verifyCheckpoint(grown)).toBe(true);
    // The next checkpoint, in -04, carries on from the -01 one's size.
    expect(await verifyCheckpoint((await checkpointAt(11, 39)).cose)).toBe(
      true,
    );
  });

  it("refuses a -04 statement whose commitment is not a whole number of nodes", async () => {
    const signed = await checkpointAt(0, 4);
    const bad = resign(signed.cose, (claims) => {
      const bytes = claims.get("commitment") as Uint8Array;
      claims.set("commitment", bytes.subarray(0, bytes.length - 1));
    });
    expect(await verifyCheckpoint(bad)).toBe(false);
    const wrongCount = resign(signed.cose, (claims) => {
      const bytes = claims.get("commitment") as Uint8Array;
      claims.set("commitment", Buffer.concat([bytes, bytes]));
    });
    expect(await verifyCheckpoint(wrongCount)).toBe(false);
  });

  it("refuses a -04 proof with wrong right-peaks, sizes, paths or form", async () => {
    const signed = await checkpointAt(4, 11);
    const edit = (change: (content: unknown[]) => void) =>
      resign(signed.cose, (claims) => {
        const content = decode(
          claims.get("consistency_proof") as Uint8Array,
        ) as unknown[];
        change(content);
        claims.set("consistency_proof", canonical(content));
      });
    expect(await verifyCheckpoint(signed.cose)).toBe(true);
    // Right peaks: one too few, and one that is not the new peak.
    expect(
      await verifyCheckpoint(
        edit((c) => (c[3] = (c[3] as Uint8Array[]).slice(1))),
      ),
    ).toBe(false);
    expect(
      await verifyCheckpoint(
        edit((c) => (c[3] = [new Uint8Array(32), new Uint8Array(32)])),
      ),
    ).toBe(false);
    // Sizes.
    expect(await verifyCheckpoint(edit((c) => (c[0] = 5)))).toBe(false);
    expect(await verifyCheckpoint(edit((c) => (c[1] = 12)))).toBe(false);
    // A path that does not prove consistency.
    expect(
      await verifyCheckpoint(
        edit((c) => ((c[2] as Uint8Array[][])[0]![0] = new Uint8Array(32))),
      ),
    ).toBe(false);
    // A proof that is not a byte string in the -04 form.
    expect(
      await verifyCheckpoint(
        resign(signed.cose, (claims) =>
          claims.set(
            "consistency_proof",
            decode(claims.get("consistency_proof") as Uint8Array),
          ),
        ),
      ),
    ).toBe(false);
    // A -04 commitment beside a -01 proof map.
    expect(
      await verifyCheckpoint(
        resign(asDraft01(signed.cose), (claims) =>
          claims.set(
            "commitment",
            Buffer.concat(
              decode(claims.get("commitment") as Uint8Array) as Uint8Array[],
            ),
          ),
        ),
      ),
    ).toBe(false);
  });
});
