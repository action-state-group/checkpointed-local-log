// SPDX-License-Identifier: Apache-2.0
// A log in the mmr-profile-01 leaf format is marked so that a release that
// knows only the older leaf refuses it (docs/backend-contract.md): its journal
// moves to version 6, and its SQLite state names the format.
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Database from "better-sqlite3";
import { expect, it } from "vitest";

import {
  CheckpointRunner,
  createCheckpointIdentity,
  type CllBackend,
  type LeafFormat,
} from "../src/index.js";
import { JsonlStore } from "../src/jsonl.js";
import { SqliteStore } from "../src/sqlite.js";

const now = new Date("2026-12-24T00:00:00.000Z");
const newer = "mmr-profile-01";
const older = "cll-02";

async function entry(store: CllBackend, leafFormat: LeafFormat, seq: number) {
  await store.append({
    value: new Uint8Array(32).fill(seq),
    appendedAt: now,
  });
  await new CheckpointRunner(store, {
    logId: "log",
    identity: createCheckpointIdentity(new Uint8Array(32)),
    entryCadence: 1,
    clock: () => now,
    leafFormat,
  }).runOnce();
  await store.close();
}

const temporary = (name: string) =>
  join(mkdtempSync(join(tmpdir(), "cll-leaf-")), name);
const lines = (path: string) =>
  readFileSync(path, "utf8").trimEnd().split("\n");
const versions = (path: string) =>
  lines(path).map((line) => (JSON.parse(line) as { version: number }).version);

async function journal(...formats: LeafFormat[]) {
  const path = temporary("log.jsonl");
  for (const [index, format] of formats.entries())
    await entry(await JsonlStore.open(path), format, index + 1);
  return path;
}

it("moves a newer log's journal to version 6", async () => {
  expect(versions(await journal(newer, older))).toEqual([4, 4, 6, 6, 6]);
  expect(versions(await journal(older, newer))).toEqual([4, 4, 4, 4, 4]);
});

it("moves an unmarked newer journal at its next commit", async () => {
  const path = await journal(newer);
  writeFileSync(
    path,
    readFileSync(path, "utf8").replaceAll('{"version":6,', '{"version":4,'),
  );
  await entry(await JsonlStore.open(path), older, 2);
  expect(versions(path)).toEqual([4, 4, 4, 4, 6]);
});

it.each([
  ["a version 6 commit in an older log", older, 2, 6],
  ["version 6 before the first commit", newer, 1, 6],
  ["version 6 in the header", newer, 0, 6],
  ["version 4 after version 6", newer, 3, 4],
] as const)("refuses %s", async (_, format, index, version) => {
  const path = await journal(format, format);
  const changed = lines(path);
  changed[index] = changed[index]!.replace(
    /^\{"version":\d/,
    `{"version":${version}`,
  );
  const text = `${changed.join("\n")}\n`;
  writeFileSync(path, text);
  await expect(JsonlStore.open(path)).rejects.toMatchObject({
    code: "corrupt",
  });
  expect(readFileSync(path, "utf8")).toBe(text);
});

const encodings = ["UTF-8", "UTF-16le", "UTF-16be"];
it.each(encodings)("refuses a SQLite state that drops it, %s", async (name) => {
  const path = temporary("log.db");
  const application = new Database(path);
  application.pragma(`encoding = '${name}'`);
  application.exec("CREATE TABLE application(id INTEGER)");
  application.close();
  await entry(SqliteStore.open(path, "newer"), newer, 1);
  await entry(SqliteStore.open(path, "older"), older, 1);
  const db = new Database(path);
  expect(db.pragma("encoding", { simple: true })).toBe(name);
  const state = (id: string) => {
    const { s } = db
      .prepare("SELECT state AS s FROM cll_meta WHERE log_id=?")
      .get(id) as { s: string | Uint8Array };
    return typeof s === "string" ? s : Buffer.from(s).toString();
  };
  const leaf = ',"leaf":"mmr-profile-01"}';
  expect(state("newer").endsWith(leaf)).toBe(true);
  expect(state("older")).not.toContain("leaf");
  const update = db.prepare("UPDATE cll_meta SET state=? WHERE log_id=?");
  update.run(state("older"), "older");
  const unmarked = state("newer").replace(leaf, "}");
  for (const written of [unmarked, Buffer.from(unmarked)])
    expect(() => update.run(written, "newer")).toThrow(
      "mmr-profile-01 leaf format",
    );
  db.close();
});
