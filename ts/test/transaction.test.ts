import { mkdtempSync, existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import Database from "better-sqlite3";
import { afterEach, describe, expect, it } from "vitest";
import { SqliteStore } from "../src/sqlite.js";

const at = new Date("2026-09-01T12:00:00Z");
const entry = (n: number) => ({
  value: new Uint8Array(32).fill(n),
  appendedAt: at,
});
const code = (name: string) => ({ code: name });

const open: SqliteStore[] = [];
const databases: Database.Database[] = [];

afterEach(async () => {
  await Promise.all(open.splice(0).map((store) => store.close()));
  for (const db of databases.splice(0)) db.close();
});

function path(): string {
  return join(mkdtempSync(join(tmpdir(), "cll-transaction-")), "log.sqlite");
}

function handle(file: string, logId = "log"): SqliteStore {
  const store = SqliteStore.open(file, logId);
  open.push(store);
  return store;
}

function raw(file: string): Database.Database {
  const db = new Database(file);
  databases.push(db);
  return db;
}

function provisioned() {
  const file = path();
  const store = handle(file);
  const reader = raw(file);
  reader.exec("CREATE TABLE caller_rows (n INTEGER NOT NULL)");
  const counts = () =>
    ["caller_rows", "cll_entries"].map(
      (table) =>
        (
          reader.prepare(`SELECT COUNT(*) AS n FROM ${table}`).get() as {
            n: number;
          }
        ).n,
    );
  return { file, store, reader, counts };
}

describe("SQLite transaction", () => {
  it.each([false, true])(
    "commits or rolls back the caller's row with the log (fail %s)",
    async (fail) => {
      const { store, counts } = provisioned();
      const run = store.transaction(async (tx) => {
        tx.connection.prepare("INSERT INTO caller_rows VALUES(1)").run();
        const result = await tx.append(entry(1));
        expect([result.entry.seq, result.outcome]).toEqual([1n, "inserted"]);
        expect(counts()).toEqual([0, 0]);
        if (fail) throw new Error("caller");
        return "done";
      });
      if (fail) await expect(run).rejects.toThrow("caller");
      else await expect(run).resolves.toBe("done");
      expect(counts()).toEqual(fail ? [0, 0] : [1, 1]);
      await expect(store.entryCount()).resolves.toBe(fail ? 0n : 1n);
    },
  );

  it("sets synchronous=FULL", async () => {
    const { store } = provisioned();
    await store.transaction(async (tx) => {
      expect(tx.connection.pragma("synchronous", { simple: true })).toBe(2);
    });
  });

  it("cannot commit after a swallowed failure", async () => {
    const { store } = provisioned();
    await expect(
      store.transaction(async (tx) => {
        await tx.append(entry(1));
        await expect(
          tx.append({ value: new Uint8Array(1), appendedAt: at }),
        ).rejects.toMatchObject(code("invalid"));
      }),
    ).rejects.toMatchObject(code("invalid"));
    await expect(store.entryCount()).resolves.toBe(0n);
  });

  it("writes nothing once the database ended the transaction", async () => {
    const { store, counts } = provisioned();
    await expect(
      store.transaction(async (tx) => {
        tx.connection.exec("ROLLBACK");
        await tx.append(entry(1));
      }),
    ).rejects.toMatchObject(code("contention"));
    await expect(
      store.transaction(async (tx) => {
        await tx.append(entry(1));
        tx.connection.exec("ROLLBACK");
      }),
    ).rejects.toMatchObject(code("contention"));
    expect(counts()).toEqual([0, 0]);
  });

  it("drains the accepted operations before it commits", async () => {
    const { store } = provisioned();
    const pending: Promise<unknown>[] = [];
    await store.transaction(async (tx) => {
      pending.push(tx.append(entry(1)), tx.append(entry(2)));
    });
    await Promise.all(pending);
    await expect(store.entryCount()).resolves.toBe(2n);
  });

  it("rolls back when an unawaited operation fails", async () => {
    const { store } = provisioned();
    let failure!: Promise<unknown>;
    await expect(
      store.transaction(async (tx) => {
        await tx.append(entry(1));
        failure = expect(
          tx.append({ value: new Uint8Array(1), appendedAt: at }),
        ).rejects.toMatchObject(code("invalid"));
      }),
    ).rejects.toMatchObject(code("invalid"));
    await failure;
    await expect(store.entryCount()).resolves.toBe(0n);
  });

  it("refuses its own handle inside and queues it outside", async () => {
    const { store } = provisioned();
    let enter!: () => void;
    let leave!: () => void;
    const entered = new Promise<void>((resolve) => (enter = resolve));
    const left = new Promise<void>((resolve) => (leave = resolve));
    const run = store.transaction(async (tx) => {
      await tx.append(entry(1));
      for (const operation of [
        () => store.append(entry(2)),
        () => store.entryCount(),
        () => store.loadCll(),
        () => store.close(),
        () => store.transaction(async () => undefined),
      ])
        await expect(operation()).rejects.toMatchObject(code("invalid"));
      enter();
      await left;
    });
    await entered;
    const outside = store.append(entry(2));
    leave();
    await run;
    await expect(outside).resolves.toMatchObject({ entry: { seq: 2n } });
  });

  it("never deadlocks on another handle of the same database", async () => {
    const { file, store } = provisioned();
    const other = handle(file);
    const sibling = handle(file, "sibling");
    let enter!: () => void;
    let queue!: () => void;
    const entered = new Promise<void>((resolve) => (enter = resolve));
    const waiting = new Promise<void>((resolve) => (queue = resolve));
    const run = store.transaction(async (tx) => {
      await tx.append(entry(1));
      enter();
      await waiting;
      // `other` has a write queued behind this transaction.
      await expect(other.entryCount()).resolves.toBe(0n);
      for (const operation of [
        () => other.append(entry(3)),
        () => sibling.append(entry(3)),
        () => other.transaction(async () => undefined),
      ])
        await expect(operation()).rejects.toMatchObject(code("contention"));
    });
    await entered;
    const queued = other.append(entry(2));
    queue();
    await run;
    await expect(queued).resolves.toMatchObject({ entry: { seq: 2n } });
  });

  it("never makes an outside read wait behind a waiting write", async () => {
    const { file, store } = provisioned();
    const other = handle(file);
    let leave!: () => void;
    const left = new Promise<void>((resolve) => (leave = resolve));
    const run = store.transaction(async () => left);
    const waiting = other.append(entry(2));
    await expect(other.entryCount()).resolves.toBe(0n);
    leave();
    await run;
    await expect(waiting).resolves.toMatchObject({ entry: { seq: 1n } });
  });

  it("opens an existing log while a transaction is open", async () => {
    const { file, store } = provisioned();
    await store.transaction(async (tx) => {
      await tx.append(entry(1));
      await expect(handle(file).entryCount()).resolves.toBe(0n);
      const started = Date.now();
      expect(() => SqliteStore.open(file, "new-log")).toThrow(
        expect.objectContaining(code("contention")),
      );
      // At once: the busy wait would block this very transaction.
      expect(Date.now() - started).toBeLessThan(2_000);
    });
  }, 20_000);

  it("keeps the journal mode while a transaction is open", async () => {
    const { file, store, reader } = provisioned();
    await store.close();
    reader.pragma("journal_mode = DELETE");
    const writer = SqliteStore.open(file, "log", { validate: false });
    open.push(writer);
    await writer.transaction(async (tx) => {
      await tx.append(entry(1));
      await expect(handle(file).entryCount()).resolves.toBe(0n);
    });
  }, 20_000);

  it("never provisions under an open transaction", async () => {
    const { file, store, reader } = provisioned();
    reader.exec("DROP TABLE cll_witnesses");
    await store.transaction(async () => {
      const started = Date.now();
      // Validation reports the missing table; nothing waits to create it.
      expect(() => handle(file)).toThrow("no such table");
      expect(Date.now() - started).toBeLessThan(2_000);
    });
  }, 20_000);

  it("keeps the cause and retires a handle that cannot roll back", async () => {
    const { file, store } = provisioned();
    const other = handle(file);
    let rows!: IterableIterator<unknown>;
    await expect(
      store.transaction(async (tx) => {
        await tx.append(entry(1));
        await Promise.resolve();
        rows = tx.connection.prepare("SELECT 1").iterate();
        rows.next();
        throw new Error("caller");
      }),
    ).rejects.toThrow("caller");
    await expect(store.entryCount()).rejects.toMatchObject(code("closed"));
    await expect(
      other.transaction(async () => undefined),
    ).rejects.toMatchObject(code("contention"));
    rows.return!();
    await store.close();
    await expect(other.append(entry(2))).resolves.toMatchObject({
      entry: { seq: 1n },
    });
  }, 20_000);

  it.each(["store", "other"])(
    "never deadlocks on close() of %s while it is already closing",
    async (target) => {
      const { file, store } = provisioned();
      const other = handle(file);
      const subject = target === "store" ? store : other;
      let enter!: () => void;
      let closing!: () => void;
      const entered = new Promise<void>((resolve) => (enter = resolve));
      const waiting = new Promise<void>((resolve) => (closing = resolve));
      const run = store.transaction(async () => {
        enter();
        await waiting;
        if (subject === store)
          await expect(subject.close()).rejects.toMatchObject(code("invalid"));
        else await subject.close();
      });
      await entered;
      const blocked =
        subject === other
          ? expect(other.append(entry(2))).rejects.toMatchObject(code("closed"))
          : undefined;
      const outside = subject.close();
      closing();
      await Promise.all([run, outside, blocked]);
    },
  );

  it("closes after the operations already admitted", async () => {
    const { file, store } = provisioned();
    const other = handle(file);
    let leave!: () => void;
    const left = new Promise<void>((resolve) => (leave = resolve));
    const run = store.transaction(async () => left);
    const waiting = other.append(entry(2));
    const closed = other.close();
    await expect(other.entryCount()).rejects.toMatchObject(code("closed"));
    leave();
    await Promise.all([run, closed]);
    await expect(waiting).resolves.toMatchObject({ entry: { seq: 1n } });
  });

  it("accepts a path the driver trims", async () => {
    const file = path();
    const store = handle(`${file} `);
    await store.append(entry(1));
    await expect(handle(file).entryCount()).resolves.toBe(1n);
  });

  it("closes another handle with a queued write from inside", async () => {
    const { file, store } = provisioned();
    const other = handle(file);
    let closed!: Promise<unknown>;
    let enter!: () => void;
    let queue!: () => void;
    const entered = new Promise<void>((resolve) => (enter = resolve));
    const waiting = new Promise<void>((resolve) => (queue = resolve));
    const run = store.transaction(async () => {
      enter();
      await waiting;
      await other.close();
    });
    await entered;
    closed = expect(other.append(entry(2))).rejects.toMatchObject(
      code("closed"),
    );
    queue();
    await run;
    await closed;
  });

  it("reports a write lock held elsewhere as contention", async () => {
    const { file, store } = provisioned();
    const holder = raw(file);
    holder.exec("BEGIN IMMEDIATE");
    await expect(
      store.transaction(async () => undefined),
    ).rejects.toMatchObject(code("contention"));
    holder.exec("ROLLBACK");
    await store.transaction(async (tx) => {
      await tx.append(entry(1));
    });
    await expect(store.entryCount()).resolves.toBe(1n);
  }, 20_000);
});

describe("SQLite open without validation", () => {
  it("skips the old-row scan and rejects a bad row it reads", async () => {
    const { file, store, reader } = provisioned();
    for (const n of [1, 2, 3]) await store.append(entry(n));
    reader.exec("UPDATE cll_entries SET appended_at='bad' WHERE seq=2");
    expect(() => SqliteStore.open(file, "log")).toThrow(
      expect.objectContaining(code("corrupt")),
    );
    const unvalidated = SqliteStore.open(file, "log", { validate: false });
    open.push(unvalidated);
    await expect(unvalidated.append(entry(4))).resolves.toMatchObject({
      entry: { seq: 4n },
    });
    await expect(unvalidated.scanEntries(0n, 10)).rejects.toMatchObject(
      code("corrupt"),
    );
  });

  it.each([-1, 1.5])("refuses to extend the sequence %s", async (seq) => {
    const { file, reader } = provisioned();
    reader
      .prepare("INSERT INTO cll_entries VALUES('log',?,?,'bad')")
      .run(seq, new Uint8Array(32).fill(9));
    const unvalidated = SqliteStore.open(file, "log", { validate: false });
    open.push(unvalidated);
    await expect(unvalidated.append(entry(1))).rejects.toMatchObject(
      code("corrupt"),
    );
    await expect(
      unvalidated.transaction(async (tx) => tx.append(entry(1))),
    ).rejects.toMatchObject(code("corrupt"));
    expect(
      reader.prepare("SELECT COUNT(*) AS n FROM cll_entries").get(),
    ).toEqual({ n: 1 });
  });

  it("creates nothing", () => {
    const missing = path();
    expect(() =>
      SqliteStore.open(missing, "log", { validate: false }),
    ).toThrow();
    expect(existsSync(missing)).toBe(false);

    const empty = path();
    raw(empty).exec("CREATE TABLE caller_rows (n INTEGER)");
    expect(() => SqliteStore.open(empty, "log", { validate: false })).toThrow(
      expect.objectContaining(code("corrupt")),
    );
    expect(raw(empty).prepare("SELECT name FROM sqlite_master").all()).toEqual([
      { name: "caller_rows" },
    ]);

    const { file, reader } = provisioned();
    expect(() =>
      SqliteStore.open(file, "never-provisioned", { validate: false }),
    ).toThrow(expect.objectContaining(code("corrupt")));
    expect(reader.prepare("SELECT COUNT(*) AS n FROM cll_meta").get()).toEqual({
      n: 1,
    });
  });
});
