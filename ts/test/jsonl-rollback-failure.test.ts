// SPDX-License-Identifier: Apache-2.0
// When a journal write and its rollback both fail, the file may hold a line
// the store's memory does not. The store closes, so that no later line is
// written after one it does not know of; a new open reads what the file holds.
import { mkdtempSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { expect, it, vi } from "vitest";

const disk = vi.hoisted(() => ({ fails: false }));
vi.mock("node:fs", async (importOriginal) => {
  const fs = await importOriginal<typeof import("node:fs")>();
  const failing =
    <Args extends unknown[]>(real: (...args: Args) => void) =>
    (...args: Args) => {
      if (disk.fails) throw new Error("input/output error");
      real(...args);
    };
  return {
    ...fs,
    fsyncSync: failing(fs.fsyncSync),
    ftruncateSync: failing(fs.ftruncateSync),
  };
});

const { JsonlStore } = await import("../src/jsonl.js");

it("closes the store when a write and its rollback both fail", async () => {
  const path = join(mkdtempSync(join(tmpdir(), "cll-journal-")), "cll.jsonl");
  const entry = (seq: number) => ({
    value: new Uint8Array(32).fill(seq),
    appendedAt: new Date("2026-12-24T00:00:00.000Z"),
  });
  disk.fails = true;
  await expect(JsonlStore.open(`${path}.new`)).rejects.toThrow("both failed");
  disk.fails = false;
  const store = await JsonlStore.open(path);
  disk.fails = true;
  await expect(store.append(entry(1))).rejects.toThrow("both failed");
  disk.fails = false;
  await expect(store.append(entry(2))).rejects.toMatchObject({
    code: "closed",
  });
  await store.close();

  const reopened = await JsonlStore.open(path);
  await expect(reopened.entryCount()).resolves.toBe(1n);
  await reopened.append(entry(2));
  await reopened.close();
});
