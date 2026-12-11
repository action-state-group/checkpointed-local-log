// SPDX-License-Identifier: Apache-2.0
// A JSONL journal whose witness JSON has a field of the wrong type is corrupt,
// in a state event and in a witness event.
import { mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, it } from "vitest";

import { JsonlStore } from "../src/jsonl.js";

const witness = {
  witnessId: "w",
  checkpointSize: 1n,
  checkpoint: Uint8Array.of(1),
  attempts: 0,
  nextAttemptAt: new Date("2026-09-01T12:00:00.000Z"),
  permanent: false,
};

it("reports a mistyped witness field in a journal as corrupt", async () => {
  const path = join(mkdtempSync(join(tmpdir(), "cll-journal-")), "cll.jsonl");
  const store = await JsonlStore.open(path);
  await store.commitCll(0n, undefined, {
    size: 1n,
    nodes: [new Uint8Array(32)],
    indexedSeq: 1n,
    witnesses: [witness],
  });
  await store.commitWitness(0, { ...witness, attempts: 1 });
  await store.close();
  const lines = readFileSync(path, "utf8").trimEnd().split("\n");
  const reopen = async (journal: readonly string[]) => {
    writeFileSync(path, `${journal.join("\n")}\n`);
    await (await JsonlStore.open(path)).close();
  };
  await reopen(lines);

  let changed = 0;
  for (const [index, line] of lines.entries()) {
    const event = JSON.parse(line) as {
      state?: { witnesses: Record<string, unknown>[] };
      witness?: Record<string, unknown>;
    };
    const target = event.witness ?? event.state?.witnesses[0];
    if (target === undefined) continue;
    changed += 1;
    for (const [name, value] of [
      ["witnessId", 1],
      ["checkpointSize", 1],
      ["checkpoint", [1]],
      ["attempts", "0"],
      ["nextAttemptAt", null],
      ["permanent", "false"],
      ["lastError", 7],
    ] as const) {
      const original = { ...target };
      target[name] = value;
      const journal = lines.with(index, JSON.stringify(event));
      for (const key of Object.keys(target)) delete target[key];
      Object.assign(target, original);
      await expect(
        reopen(journal),
        `${name} in line ${index}`,
      ).rejects.toMatchObject({ code: "corrupt" });
    }
  }
  // One state event and one witness event.
  expect(changed).toBe(2);
});
