// SPDX-License-Identifier: Apache-2.0
// What the SQLite backend does with rows written outside the library, with bad
// arguments, and with a write lock held elsewhere.
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Database from "better-sqlite3";
import { afterEach, describe, expect, it } from "vitest";

import { SqliteStore } from "../src/sqlite.js";

const closers: (() => unknown)[] = [];
afterEach(async () => {
  for (const close of closers.splice(0).reverse()) await close();
});

function rawLog() {
  const path = join(mkdtempSync(join(tmpdir(), "cll-rows-")), "cll.sqlite");
  const seed = SqliteStore.open(path, "log");
  closers.push(() => seed.close());
  const db = new Database(path);
  closers.push(() => db.close());
  return { path, db };
}

function unvalidated(path: string): SqliteStore {
  const store = SqliteStore.open(path, "log", { validate: false });
  closers.push(() => store.close());
  return store;
}

const identity = new Uint8Array(32).fill(97);
const at = "2026-09-01T12:00:00.000Z";
const witnessRow =
  "INSERT INTO cll_witnesses(log_id,witness_id,checkpoint_size,attempts,witness) VALUES('log','w','1',?,?)";

describe("an entry value stored as TEXT", () => {
  for (const blobTwin of [false, true])
    it(`is corrupt${blobTwin ? ", with a BLOB row of the same bytes" : ""}`, async () => {
      const { path, db } = rawLog();
      db.prepare(
        "INSERT INTO cll_entries(log_id,seq,value,appended_at) VALUES('log',1,CAST(? AS TEXT),?)",
      ).run(identity, at);
      if (blobTwin)
        db.prepare(
          "INSERT INTO cll_entries(log_id,seq,value,appended_at) VALUES('log',2,?,?)",
        ).run(identity, at);
      const count = () =>
        db.prepare("SELECT COUNT(*) AS n FROM cll_entries").get();
      const before = count();

      expect(() => SqliteStore.open(path, "log")).toThrow(
        expect.objectContaining({ code: "corrupt" }),
      );
      const store = unvalidated(path);
      const corrupt = { code: "corrupt" };
      await expect(store.scanEntries(0n, 10)).rejects.toMatchObject(corrupt);
      await expect(store.getEntry(identity)).rejects.toMatchObject(corrupt);
      await expect(
        store.append({ value: identity, appendedAt: new Date(at) }),
      ).rejects.toMatchObject(corrupt);
      expect(count()).toEqual(before);
    });
});

it("reports witness attempts above 4294967295 as corrupt", async () => {
  const { path, db } = rawLog();
  db.prepare(witnessRow).run(
    4294967296,
    `{"witnessId":"w","checkpointSize":"1","checkpoint":"AQ==","attempts":4294967296,"nextAttemptAt":"${at}","permanent":false}`,
  );
  const store = unvalidated(path);
  await expect(store.getWitness("w", 1n)).rejects.toMatchObject({
    code: "corrupt",
  });
  await expect(store.pendingWitnesses(new Date(), 10)).rejects.toMatchObject({
    code: "corrupt",
  });
});

it("reports every witness field of the wrong type as corrupt", async () => {
  const { path, db } = rawLog();
  const valid = {
    witnessId: "w",
    checkpointSize: "1",
    checkpoint: "AQ==",
    attempts: 0,
    nextAttemptAt: at,
    receipt: "AQ==",
    entryHash: "00".repeat(32),
    entryHashScheme: "legacy",
    leafIndex: 0,
    treeSize: 1,
    permanent: false,
    lastError: "no",
  };
  db.prepare(witnessRow).run(0, JSON.stringify(valid));
  const store = unvalidated(path);
  await expect(store.getWitness("w", 1n)).resolves.toBeDefined();
  const update = db.prepare("UPDATE cll_witnesses SET witness=?");
  const required = [
    "witnessId",
    "checkpointSize",
    "checkpoint",
    "attempts",
    "nextAttemptAt",
    "permanent",
  ];
  for (const [name, value] of Object.entries(valid)) {
    const wrong = [null, true, 1, "x", [1], {}].filter(
      (other) =>
        typeof other !== typeof value ||
        // Same type, wrong encoding.
        ["checkpointSize", "checkpoint", "nextAttemptAt", "receipt"].includes(
          name,
        ),
    );
    if (required.includes(name)) wrong.push(undefined as never);
    for (const other of wrong) {
      update.run(JSON.stringify({ ...valid, [name]: other }));
      await expect(
        store.getWitness("w", 1n),
        `${name}: ${JSON.stringify(other)}`,
      ).rejects.toMatchObject({ code: "corrupt" });
    }
  }
});

it("checks pending witness arguments before it reads rows", async () => {
  const { path, db } = rawLog();
  db.prepare(witnessRow).run(0, "not json");
  const store = unvalidated(path);
  for (const call of [
    store.pendingWitnesses(new Date(), 0),
    store.pendingWitnesses(new Date(Number.NaN), 10),
    store.pendingWitnessesFor("w", new Date(), 0),
    store.pendingWitnessesFor("", new Date(), 10),
  ])
    await expect(call).rejects.toMatchObject({ code: "invalid" });
  await expect(store.pendingWitnesses(new Date(), 10)).rejects.toMatchObject({
    code: "corrupt",
  });
});

it("reports a write lock held elsewhere as contention", async () => {
  const { path, db } = rawLog();
  const store = unvalidated(path);
  // Fail at once instead of after the five-second busy wait.
  (store as unknown as { db: Database.Database }).db.pragma("busy_timeout = 0");
  db.exec("BEGIN IMMEDIATE");
  const contention = { code: "contention" };
  await expect(
    store.append({ value: identity, appendedAt: new Date(at) }),
  ).rejects.toMatchObject(contention);
  await expect(
    store.commitCll(0n, undefined, {
      size: 0n,
      nodes: [],
      indexedSeq: 0n,
      witnesses: [],
    }),
  ).rejects.toMatchObject(contention);
  await expect(
    store.commitWitness(0, {
      witnessId: "w",
      checkpointSize: 1n,
      checkpoint: Uint8Array.of(1),
      attempts: 1,
      nextAttemptAt: new Date(at),
      permanent: false,
    }),
  ).rejects.toMatchObject(contention);
  db.exec("ROLLBACK");
});
