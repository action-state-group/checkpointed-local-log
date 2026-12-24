// main.go in TypeScript: writer.mjs <jsonl|sqlite> <target> <log-id>, with the
// package's dist directory in CLL_TS_DIST.
import { randomBytes } from "node:crypto";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const [backend, target, logId] = process.argv.slice(2);
const load = (name) =>
  import(pathToFileURL(join(process.env.CLL_TS_DIST, name)).href);
const core = await load("index.js");
const { JsonlStore, SqliteStore } = await load(`${backend}.js`);
const store =
  backend === "jsonl"
    ? await JsonlStore.open(target)
    : SqliteStore.open(target, logId);
await store.append({
  value: new Uint8Array(randomBytes(32)),
  appendedAt: new Date(),
});
const runner = new core.CheckpointRunner(store, {
  logId,
  identity: core.createCheckpointIdentity(new Uint8Array(32).fill(7)),
  entryCadence: 1,
});
await runner.runOnce();
await store.close();
