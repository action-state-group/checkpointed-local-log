// main.go in TypeScript: writer.mjs <backend> <target> <log-id>, with the
// package's dist directory in CLL_TS_DIST.
import { randomBytes } from "node:crypto";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const [backend, target, logId] = process.argv.slice(2);
const load = (name) =>
  import(pathToFileURL(join(process.env.CLL_TS_DIST, name)).href);
const core = await load("index.js");
const stores = await load(`${backend}.js`);
const kind = {
  jsonl: "JsonlStore",
  sqlite: "SqliteStore",
  mysql: "MysqlStore",
  postgres: "PostgresStore",
}[backend];
const store =
  backend === "jsonl"
    ? await stores[kind].open(target)
    : await stores[kind].open(target, logId);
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
