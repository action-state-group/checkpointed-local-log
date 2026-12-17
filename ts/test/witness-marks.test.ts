// SPDX-License-Identifier: Apache-2.0
// Witness marks: the stored form, rows that predate marks, corrupt stored
// marks and the witness runner keeping marks across attempts.
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Database from "better-sqlite3";
import { describe, expect, it } from "vitest";

import {
  createCheckpointIdentity,
  HashFailureError,
  MemoryStore,
  MmrTree,
  signCheckpoint,
  WitnessDeliveryRunner,
  type WitnessClient,
  type WitnessState,
} from "../src/index.js";
import { JsonlStore } from "../src/jsonl.js";
import { witnessFromWire, witnessToWire } from "../src/serde.js";
import { SqliteStore } from "../src/sqlite.js";

const at = new Date("2026-09-01T12:00:00.000Z");
const witness = (extra: Partial<WitnessState> = {}): WitnessState => ({
  witnessId: "w",
  checkpointSize: 1n,
  checkpoint: Uint8Array.of(1),
  attempts: 0,
  nextAttemptAt: at,
  permanent: false,
  ...extra,
});
const empty = (witnesses: WitnessState[]) => ({
  size: 0n,
  nodes: [],
  indexedSeq: 0n,
  witnesses,
});
const tempDir = () => mkdtempSync(join(tmpdir(), "cll-marks-"));

describe("stored form", () => {
  it("writes members in order and omits what is empty", () => {
    const wire = witnessToWire(
      witness({
        lastError: "e",
        marks: {
          version: 1,
          names: ["a"],
          httpStatus: 503,
          tip: { size: 7n, root: "ab".repeat(32) },
          timedOutAt: at,
          reason: "r",
        },
      }),
    );
    expect(Object.keys(wire).at(-1)).toBe("marks");
    expect(Object.keys(wire.marks!)).toEqual([
      "version",
      "names",
      "httpStatus",
      "tip",
      "timedOutAt",
      "reason",
    ]);
    expect(wire.marks!.tip).toEqual({ size: "7", root: "ab".repeat(32) });
    expect(wire.marks!.timedOutAt).toBe("2026-09-01T12:00:00.000Z");
    expect(witnessToWire(witness({ marks: { version: 1 } })).marks).toEqual({
      version: 1,
    });
  });

  it("omits marks for a legacy row and reads none as version 0", () => {
    expect(witnessToWire(witness()).marks).toBeUndefined();
    expect("marks" in witnessToWire(witness({ marks: {} }))).toBe(false);
    const read = witnessFromWire(witnessToWire(witness()));
    expect(read.marks).toEqual({
      version: 0,
      names: [],
      httpStatus: 0,
      reason: "",
    });
  });

  it("refuses to write marks that are not valid", () => {
    expect(() =>
      witnessToWire(witness({ marks: { timedOutAt: new Date(Number.NaN) } })),
    ).toThrowError(expect.objectContaining({ code: "invalid" }));
  });

  it.each([
    ["not an object", "x"],
    ["version null", { version: null }],
    ["names not strings", { version: 1, names: [1] }],
    ["status a string", { version: 1, httpStatus: "200" }],
    ["tip size a number", { version: 1, tip: { size: 1, root: "ab" } }],
    ["bad time", { version: 1, timedOutAt: "yesterday" }],
    ["reason a number", { version: 1, reason: 1 }],
  ])("reads %s as corrupt", (_label, marks) => {
    expect(() =>
      witnessFromWire({
        ...witnessToWire(witness()),
        marks,
      } as never),
    ).toThrowError(expect.objectContaining({ code: "corrupt" }));
  });
});

describe("a journal that predates marks", () => {
  it("keeps its rows at version 0 through reopen, append and reopen", async () => {
    const path = join(tempDir(), "cll.jsonl");
    const first = await JsonlStore.open(path);
    await first.commitCll(0n, undefined, empty([witness()]));
    await first.close();
    // Strip the stamped marks: the journal is now as an older build wrote it.
    const legacy = readFileSync(path, "utf8")
      .trimEnd()
      .split("\n")
      .map((line) => {
        const event = JSON.parse(line) as {
          state?: { witnesses: Record<string, unknown>[] };
        };
        for (const row of event.state?.witnesses ?? []) delete row["marks"];
        return JSON.stringify(event);
      })
      .join("\n");
    writeFileSync(path, `${legacy}\n`);

    const second = await JsonlStore.open(path);
    expect((await second.getWitness("w", 1n))?.marks?.version).toBe(0);
    await second.append({ value: new Uint8Array(32), appendedAt: at });
    await second.close();
    const third = await JsonlStore.open(path);
    expect(await third.getWitness("w", 1n)).toMatchObject({
      marks: { version: 0, names: [], httpStatus: 0, reason: "" },
    });
    await third.close();
    expect(readFileSync(path, "utf8")).not.toContain('"marks"');
  });

  it("stamps the journal event of a witness commit", async () => {
    const path = join(tempDir(), "cll.jsonl");
    const store = await JsonlStore.open(path);
    await store.commitCll(0n, undefined, empty([witness()]));
    await store.commitWitness(
      0,
      witness({ attempts: 1, marks: { names: ["b", "a"] } }),
    );
    await store.close();
    const events = readFileSync(path, "utf8")
      .trimEnd()
      .split("\n")
      .map((line) => JSON.parse(line) as Record<string, any>);
    expect(events.at(-1)!["witness"].marks).toEqual({
      version: 1,
      names: ["a", "b"],
    });
    const reopened = await JsonlStore.open(path);
    expect((await reopened.getWitness("w", 1n))?.marks?.names).toEqual([
      "a",
      "b",
    ]);
    await reopened.close();
  });
});

describe("corrupt stored marks", () => {
  it.each([
    ["version 2", { version: 2 }],
    ["duplicate names", { version: 1, names: ["a", "a"] }],
    ["bad status", { version: 1, httpStatus: 99 }],
    ["short root", { version: 1, tip: { size: "1", root: "ab" } }],
    ["bad time", { version: 1, timedOutAt: "nope" }],
    ["long reason", { version: 1, reason: "x".repeat(257) }],
  ])("a journal with %s does not open", async (_label, marks) => {
    const path = join(tempDir(), "cll.jsonl");
    const store = await JsonlStore.open(path);
    await store.commitCll(0n, undefined, empty([witness()]));
    await store.close();
    const edited = readFileSync(path, "utf8")
      .trimEnd()
      .split("\n")
      .map((line) => {
        const event = JSON.parse(line) as {
          state?: { witnesses: Record<string, unknown>[] };
        };
        for (const row of event.state?.witnesses ?? []) row["marks"] = marks;
        return JSON.stringify(event);
      })
      .join("\n");
    writeFileSync(path, `${edited}\n`);
    await expect(JsonlStore.open(path)).rejects.toMatchObject({
      code: "corrupt",
    });
  });

  it("a SQLite row with bad marks is corrupt when read", async () => {
    const path = join(tempDir(), "cll.sqlite");
    const store = SqliteStore.open(path);
    await store.commitCll(0n, undefined, empty([witness()]));
    const db = new Database(path);
    const row = db.prepare("SELECT witness FROM cll_witnesses").get() as {
      witness: Uint8Array | string;
    };
    const wire = JSON.parse(String(row.witness)) as Record<string, unknown>;
    wire["marks"] = { version: 1, names: ["a", "a"] };
    db.prepare("UPDATE cll_witnesses SET witness=?").run(JSON.stringify(wire));
    db.close();
    await expect(store.getWitness("w", 1n)).rejects.toMatchObject({
      code: "corrupt",
    });
    await store.close();
  });
});

describe("witness runner", () => {
  it("keeps the marks across a failed attempt and a delivery", async () => {
    const store = new MemoryStore();
    const tree = new MmrTree();
    await tree.append(Buffer.from("11".repeat(32), "hex"));
    const signed = await signCheckpoint({
      logId: "marks",
      mmrSize: tree.size,
      peaks: tree.peakHashes(),
      previousSize: 0n,
      previousPeaks: [],
      timestamp: "2026-09-01T12:00:00Z",
      identity: createCheckpointIdentity(new Uint8Array(32)),
    });
    await store.commitCll(
      0n,
      undefined,
      empty([
        witness({
          checkpoint: signed.cose,
          nextAttemptAt: new Date(0),
          marks: { names: ["b", "a"], httpStatus: 504, reason: "slow" },
        }),
      ]),
    );
    const client: WitnessClient = {
      id: "w",
      submit: async () => ({ bytes: Uint8Array.of(1) }),
    };
    let failing = true;
    let clock = new Date("2026-09-01T12:30:00Z");
    const runner = new WitnessDeliveryRunner(store, new Map([["w", client]]), {
      verifiers: new Map([
        [
          "w",
          {
            verify: async () => {
              if (failing) throw new HashFailureError(new Error("no digest"));
              return true;
            },
          },
        ],
      ]),
      now: () => clock,
    });
    const marks = {
      version: 1,
      names: ["a", "b"],
      httpStatus: 504,
      reason: "slow",
    };
    expect(await runner.runOnce()).toBe(0);
    const held = (await store.getWitness("w", 1n))!;
    expect(held.attempts).toBe(1);
    expect(held.lastError).toContain("HashFailureError");
    expect(held.marks).toEqual(marks);
    failing = false;
    clock = new Date(held.nextAttemptAt.valueOf() + 1);
    expect(await runner.runOnce()).toBe(1);
    const done = (await store.getWitness("w", 1n))!;
    expect(done.receipt).toBeDefined();
    expect(done.marks).toEqual(marks);
    await store.close();
  });
});

describe("untyped callers", () => {
  it("refuses a name that is not a string as invalid, not coerced", async () => {
    const store = new MemoryStore();
    await store.commitCll(0n, undefined, empty([witness()]));
    await expect(
      store.commitWitness(
        0,
        witness({
          attempts: 1,
          marks: {
            version: 0,
            names: [1 as unknown as string],
            httpStatus: 0,
            reason: "",
          },
        }),
      ),
    ).rejects.toMatchObject({ code: "invalid" });
  });
});
