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
  verifyEarlierFormCheckpoint,
  earlierFormCheckpointMetadata,
  checkpointOutcome,
  checkpointEntryHash,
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

const checkpointAt = async (
  previousSize: number,
  size: number,
  legacy = false,
) => {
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
    ...(legacy ? { legacy } : {}),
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
  alg?: number,
): Uint8Array => {
  const [signed, , payload] = decode(cose.subarray(1), {
    useMaps: true,
  }) as [Uint8Array, unknown, Uint8Array];
  let protectedBytes = signed;
  if (alg !== undefined) {
    const header = decode(signed, { useMaps: true }) as Map<number, unknown>;
    header.set(1, alg);
    protectedBytes = canonical(header);
  }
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
const asDraft01 = (cose: Uint8Array): Uint8Array => {
  const rewrite = (claims: Map<string, unknown>) => {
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
  };
  // The -01 form names EdDSA (-8), not -19.
  return resign(cose, rewrite, -8);
};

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
    // Not success on the default read, and named for what it is.
    expect(await verifyCheckpoint(first)).toBe(false);
    expect(await checkpointMetadata(first)).toBeUndefined();
    expect(await checkpointOutcome(first)).toBe("earlier-form");
    expect(await checkpointEntryHash(first)).toBeUndefined();
    expect(await verifyEarlierFormCheckpoint(first)).toBe(true);
    expect(await verifyEarlierFormCheckpoint(grown)).toBe(true);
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

  it("checks a stated leaf_count against the log size", async () => {
    const signed = await checkpointAt(0, 11);
    // 7 entries at size 11: the stated count must be that.
    expect(
      await verifyCheckpoint(
        resign(signed.cose, (c) => c.set("leaf_count", 7)),
      ),
    ).toBe(true);
    for (const wrong of [11, 6, 8, -1, 7.5, "7"])
      expect(
        await verifyCheckpoint(
          resign(signed.cose, (c) => c.set("leaf_count", wrong)),
        ),
      ).toBe(false);
    // A leaf_count for a log that is not that size is refused in -01 too.
    expect(
      await verifyCheckpoint(
        resign(asDraft01(signed.cose), (c) => c.set("leaf_count", 11)),
      ),
    ).toBe(false);
  });

  it("reads the empty log's zero-length commitment, and only at size 0", async () => {
    const base = (await checkpointAt(0, 4)).cose;
    const empty = resign(base, (c) => {
      c.set("log_size", 0);
      c.set("commitment", new Uint8Array());
    });
    expect(await verifyCheckpoint(empty)).toBe(true);
    expect((await checkpointMetadata(empty))!.size).toBe(0n);
    for (const bad of [
      resign(base, (c) => c.set("commitment", new Uint8Array())),
      resign(empty, (c) => c.set("commitment", new Uint8Array(32))),
    ])
      expect(await verifyCheckpoint(bad)).toBe(false);
  });

  it("picks the form by the peaks the size has when both forms read the same bytes", async () => {
    // A canonical array of 31 nodes is 1056 bytes: also 33 concatenated ones.
    const node32 = (n: number) => new Uint8Array(32).fill(n);
    const nodes = (count: number) =>
      Array.from({ length: count }, (_, i) => node32(i + 1));
    const array31 = canonical(nodes(31));
    expect(array31.length).toBe(33 * 32);
    const base = (await checkpointAt(0, 4)).cose;
    // Size 4294967263 has 31 peaks, 17179869149 has 33.
    const at = (size: number, commitment: Uint8Array) =>
      resign(base, (c) => {
        c.set("log_size", size);
        c.set("commitment", commitment);
        c.delete("leaf_count");
      });
    const concat = (count: number) =>
      Uint8Array.from(nodes(count).flatMap((n) => [...n]));
    // The array form at the 31-peak size, the concatenation at the 33-peak
    // size reading the very same bytes, and each form at the other's size.
    expect(await verifyEarlierFormCheckpoint(at(4294967263, array31))).toBe(
      true,
    );
    expect(await verifyCheckpoint(at(17179869149, array31))).toBe(true);
    expect(await verifyCheckpoint(at(17179869149, concat(33)))).toBe(true);
    expect(await verifyCheckpoint(at(4294967263, concat(33)))).toBe(false);
    expect(
      (await earlierFormCheckpointMetadata(at(4294967263, array31)))!.peaks
        .length,
    ).toBe(31);
    expect(
      (await checkpointMetadata(at(17179869149, array31)))!.peaks.length,
    ).toBe(33);
  });
});

// An array of `length` holes, as `new Array(length)` makes.
const sparse = (length: number): Uint8Array[] => {
  const holes: Uint8Array[] = [];
  holes.length = length;
  return holes;
};

describe("the legacy option writes the draft -01 claim form", () => {
  // The oracle is asDraft01, which rewrites a -04 statement's claims by hand.
  it.each([
    [0, 4],
    [3, 4], // the one old peak survives, so its witness path is empty
    [4, 11],
    [11, 11],
    [11, 39],
  ])(
    "%i -> %i is the -04 statement's claims in -01 form",
    async (previousSize, size) => {
      const legacy = await checkpointAt(previousSize, size, true);
      const claims = decode(
        (decode(legacy.cose.subarray(1)) as [unknown, unknown, Uint8Array])[2],
        { useMaps: true },
      ) as Map<string, unknown>;
      const commitment = claims.get("commitment") as Uint8Array;
      expect(Array.isArray(decode(commitment))).toBe(true);
      if (previousSize > 0 && previousSize < size)
        expect(claims.get("consistency_proof")).toBeInstanceOf(Map);
      expect(claims.has("leaf_count")).toBe(false);
      expect(await verifyEarlierFormCheckpoint(legacy.cose)).toBe(true);
      expect(Buffer.from(legacy.cose)).toEqual(
        Buffer.from(asDraft01((await checkpointAt(previousSize, size)).cose)),
      );
    },
  );

  it("leaves the default -04", async () => {
    const claims = decode(
      (
        decode((await checkpointAt(4, 11)).cose.subarray(1)) as [
          unknown,
          unknown,
          Uint8Array,
        ]
      )[2],
      { useMaps: true },
    ) as Map<string, unknown>;
    expect(claims.get("consistency_proof")).toBeInstanceOf(Uint8Array);
  });

  it("keeps the shape checks: no proof on a first or unchanged checkpoint, one on growth", async () => {
    const t = await tree();
    const base = {
      logId,
      timestamp: "2026-10-13T01:00:00Z",
      identity,
      legacy: true,
    };
    const peaks = await t.peakHashesAt(4n);
    const proof = {
      sizeA: 4n,
      sizeB: 11n,
      oldPeaks: [],
      witness: [],
      newPeaks: [],
    };
    await expect(
      signCheckpoint({
        ...base,
        mmrSize: 4n,
        peaks,
        previousSize: 0n,
        previousPeaks: [],
        consistencyProof: proof,
      }),
    ).rejects.toThrow();
    await expect(
      signCheckpoint({
        ...base,
        mmrSize: 4n,
        peaks,
        previousSize: 4n,
        previousPeaks: await t.peakHashesAt(4n),
        consistencyProof: proof,
      }),
    ).rejects.toThrow();
    await expect(
      signCheckpoint({
        ...base,
        mmrSize: 11n,
        peaks: await t.peakHashesAt(11n),
        previousSize: 4n,
        previousPeaks: peaks,
      }),
    ).rejects.toThrow();
    // A proof whose peak lists are not the checkpoint's own.
    const grownPeaks = await t.peakHashesAt(11n);
    const real = await new node.MmrTree(
      t.nodes().slice(0, 11),
    ).consistencyProof(4n);
    for (const bad of [
      { ...real, oldPeaks: [] },
      { ...real, newPeaks: real.newPeaks.slice(1) },
      // Sparse lists of the right length, with no peak in them.
      { ...real, oldPeaks: sparse(real.oldPeaks.length) },
      { ...real, newPeaks: sparse(real.newPeaks.length) },
    ])
      await expect(
        signCheckpoint({
          ...base,
          mmrSize: 11n,
          peaks: grownPeaks,
          previousSize: 4n,
          previousPeaks: peaks,
          consistencyProof: {
            sizeA: bad.oldSize,
            sizeB: bad.newSize,
            oldPeaks: bad.oldPeaks,
            witness: bad.witness,
            newPeaks: bad.newPeaks,
          },
        }),
      ).rejects.toThrow();
    // A heartbeat whose peaks differ from its previous peaks.
    await expect(
      signCheckpoint({
        ...base,
        mmrSize: 4n,
        peaks,
        previousSize: 4n,
        previousPeaks: [new Uint8Array(32)],
      }),
    ).rejects.toThrow();
  });
});
