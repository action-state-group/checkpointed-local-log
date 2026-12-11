// SPDX-License-Identifier: Apache-2.0
// Reads the packed package.json on stdin: every storage driver, and the types
// its store's declarations use, must be an optional peer dependency and nothing
// npm would install by default.
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

const manifest = JSON.parse(readFileSync(0, "utf8"));
for (const name of [
  "better-sqlite3",
  "fs-ext",
  "mysql2",
  "pg",
  "@types/better-sqlite3",
  "@types/pg",
]) {
  assert.equal(manifest.dependencies?.[name], undefined, name);
  assert.equal(manifest.optionalDependencies?.[name], undefined, name);
  assert.match(manifest.peerDependencies?.[name] ?? "", /^\^/, name);
  assert.equal(manifest.peerDependenciesMeta?.[name]?.optional, true, name);
}
