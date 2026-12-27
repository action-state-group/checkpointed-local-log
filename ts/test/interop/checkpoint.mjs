import { createHash } from "node:crypto";
import { readFile, writeFile } from "node:fs/promises";
import {
  createCheckpointIdentity,
  MmrTree,
  signCheckpoint,
  verifyCheckpoint,
  verifyEarlierFormCheckpoint,
} from "../../dist/index.js";

// A write mode is a shape (first, heartbeat, grown) and a form: the -04 claims,
// or with `-legacy` the -01 claims (`legacy: true`, as Python's legacy=True).
const writes = {
  write: ["first", false],
  "write-heartbeat": ["heartbeat", false],
  "write-legacy": ["first", true],
  "write-heartbeat-legacy": ["heartbeat", true],
  "write-grown-legacy": ["grown", true],
};
const [mode, path] = process.argv.slice(2);
const verifies = ["verify", "verify-legacy"];
if ((!(mode in writes) && !verifies.includes(mode)) || path === undefined) {
  throw new Error(
    `usage: checkpoint.mjs <${Object.keys(writes).join("|")}|verify|verify-legacy> <checkpoint.cose>`,
  );
}

// The -02 leaf SHA-256(0x00 || entry), named explicitly rather than taken from
// the library's default leaf format (see the Go program's leafValue).
const leaf = (fill) =>
  createHash("sha256")
    .update(Buffer.concat([Uint8Array.of(0), Buffer.alloc(32, fill)]))
    .digest();

if (mode in writes) {
  const [shape, legacy] = writes[mode];
  const seed = Uint8Array.from({ length: 32 }, (_, index) => index);
  const identity = createCheckpointIdentity(seed);
  const tree = new MmrTree();
  await tree.appendLeafValue(leaf(0x11));
  const firstSize = tree.size;
  if (shape === "grown") {
    await tree.appendLeafValue(leaf(0x12));
    await tree.appendLeafValue(leaf(0x13));
  }
  const grown = shape === "grown";
  const checkpoint = await signCheckpoint({
    logId: "interop-log",
    mmrSize: tree.size,
    peaks: tree.peakHashes(),
    // A heartbeat (CLL -02 check 7) repeats its own size and peaks.
    previousSize: shape === "first" ? 0n : grown ? firstSize : tree.size,
    previousPeaks:
      shape === "first"
        ? []
        : grown
          ? await tree.peakHashesAt(firstSize)
          : tree.peakHashes(),
    timestamp: "2026-08-27T12:34:56Z",
    identity,
    ...(grown
      ? {
          consistencyProof: await (async () => {
            const proof = await tree.consistencyProof(firstSize);
            return {
              sizeA: proof.oldSize,
              sizeB: proof.newSize,
              oldPeaks: proof.oldPeaks,
              witness: proof.witness,
              newPeaks: proof.newPeaks,
            };
          })(),
        }
      : {}),
    ...(legacy ? { legacy } : {}),
  });
  await writeFile(path, checkpoint.cose, { mode: 0o600 });
} else if (mode === "verify-legacy") {
  // The default read must refuse the earlier form; the named one accepts it.
  const statement = await readFile(path);
  if (
    (await verifyCheckpoint(statement)) ||
    !(await verifyEarlierFormCheckpoint(statement))
  ) {
    throw new Error("TypeScript did not read the earlier-form checkpoint");
  }
} else if (!(await verifyCheckpoint(await readFile(path)))) {
  throw new Error("TypeScript rejected checkpoint");
}
