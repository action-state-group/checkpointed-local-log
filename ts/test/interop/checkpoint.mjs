import { readFile, writeFile } from "node:fs/promises";
import {
  createCheckpointIdentity,
  MmrTree,
  signCheckpoint,
  verifyCheckpoint,
} from "../../dist/index.js";

const [mode, path] = process.argv.slice(2);
if (
  (mode !== "write" && mode !== "write-heartbeat" && mode !== "verify") ||
  path === undefined
) {
  throw new Error(
    "usage: checkpoint.mjs <write|write-heartbeat|verify> <checkpoint.cose>",
  );
}

if (mode === "write" || mode === "write-heartbeat") {
  const seed = Uint8Array.from({ length: 32 }, (_, index) => index);
  const identity = createCheckpointIdentity(seed);
  const tree = new MmrTree();
  await tree.append(Uint8Array.from({ length: 32 }, () => 0x11));
  const checkpoint = await signCheckpoint({
    logId: "interop-log",
    mmrSize: tree.size,
    peaks: tree.peakHashes(),
    // A heartbeat (CLL -02 check 7) repeats its own size and peaks.
    previousSize: mode === "write" ? 0n : tree.size,
    previousPeaks: mode === "write" ? [] : tree.peakHashes(),
    timestamp: "2026-08-27T12:34:56Z",
    identity,
  });
  await writeFile(path, checkpoint.cose, { mode: 0o600 });
} else if (!(await verifyCheckpoint(await readFile(path)))) {
  throw new Error("TypeScript rejected checkpoint");
}
