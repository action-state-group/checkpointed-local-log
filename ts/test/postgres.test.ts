import { PostgreSqlContainer } from "@testcontainers/postgresql";
import pg from "pg";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { CllBackend, CllState } from "../src/index.js";
import { PostgresStore } from "../src/postgres.js";
import { conformanceCases, TransactionSubject } from "../src/conformance.js";
import {
  backendContract,
  crossHandleContract,
  marksContract,
} from "./backend-contract.js";

describe("PostgreSQL backend", () => {
  let container: Awaited<ReturnType<PostgreSqlContainer["start"]>>;
  let admin: pg.Client;
  const open: CllBackend[] = [];

  beforeAll(async () => {
    container = await new PostgreSqlContainer("postgres:17").start();
    admin = new pg.Client(container.getConnectionUri());
    await admin.connect();
    await admin.query("CREATE TABLE caller_rows (log_id TEXT NOT NULL)");
  }, 120_000);

  afterAll(async () => {
    await Promise.all(open.map((backend) => backend.close()));
    await admin.end();
    await container.stop();
  });

  const url = () => container.getConnectionUri();
  const store = async (logId: string, options = url()) => {
    const opened = await PostgresStore.open(options, logId);
    open.push(opened);
    return opened;
  };
  const entry = (n: number) => ({
    value: new Uint8Array(32).fill(n),
    appendedAt: new Date("2026-09-01T12:00:00Z"),
  });
  const node = new Uint8Array(32).fill(0x30);
  const checkpointed: CllState = {
    size: 1n,
    nodes: [node],
    indexedSeq: 1n,
    checkpoint: new TextEncoder().encode("checkpoint-1"),
    checkpointSize: 1n,
    checkpointIndexedSeq: 1n,
    checkpointPeaks: [node],
    witnesses: [],
  };

  /** Waits until some backend waits for a lock `holder` has. */
  const waitBlocked = async (holder: number) => {
    await expect
      .poll(
        async () => {
          const { rows } = await admin.query(
            "SELECT EXISTS(SELECT 1 FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid))) AS waiting",
            [holder],
          );
          return (rows[0] as { waiting: boolean }).waiting;
        },
        { timeout: 10_000 },
      )
      .toBe(true);
  };
  const pid = async (client: pg.PoolClient) =>
    (await client.query("SELECT pg_backend_pid() AS pid")).rows[0]!
      .pid as number;

  it("runs the shared contract and sees other handles", async () => {
    await backendContract(await store("contract"));
    await crossHandleContract(await store("shared"), await store("shared"));
  }, 60_000);

  it("runs the witness marks contract", async () => {
    await marksContract(await store("marks"));
  }, 60_000);

  describe("conformance vectors", () => {
    const logs = new WeakMap<object, string>();
    let count = 0;
    const cases = conformanceCases({
      interfaces: ["entries", "checkpoint", "witness", "count", "close"],
      open: async () => {
        count += 1;
        const logId = `conformance-${count}`;
        const opened = await PostgresStore.open(url(), logId);
        logs.set(opened, logId);
        return opened;
      },
      reopen: async (current) => {
        const logId = logs.get(current as object)!;
        await (current as PostgresStore).close();
        const opened = await PostgresStore.open(url(), logId);
        logs.set(opened, logId);
        return opened;
      },
    });
    for (const item of cases)
      it.skipIf(item.skip !== undefined)(item.name, item.run, 60_000);
  });

  describe("transaction conformance vectors", () => {
    let count = 0;
    const cases = conformanceCases({
      interfaces: ["entries", "checkpoint", "transaction"],
      open: async () => {
        count += 1;
        const logId = `transaction-vectors-${count}`;
        return new TransactionSubject(
          await PostgresStore.open(url(), logId),
          await PostgresStore.open(url(), logId),
        );
      },
    }).filter((item) => item.name.startsWith("transaction/"));
    it("runs all four", () => {
      expect(cases.filter((item) => item.skip === undefined)).toHaveLength(4);
    });
    for (const item of cases) it(item.name, item.run, 60_000);
  });

  it("makes a waiting writer read the committed sequence", async () => {
    const first = await store("race");
    // The backend sets its own isolation level, whatever the session's is.
    const second = await store(
      "race",
      `${url()}?options=-c%20default_transaction_isolation%3Dserializable`,
    );
    let waiting: Promise<bigint> | undefined;
    await first.transaction(async (tx) => {
      expect((await tx.append(entry(1))).entry.seq).toBe(1n);
      waiting = second.append(entry(2)).then((result) => result.entry.seq);
      await waitBlocked(await pid(tx.connection));
    });
    expect(await waiting).toBe(2n);
  }, 60_000);

  it("makes commitWitness wait for the row lock too", async () => {
    const first = await store("witness-lock");
    const second = await store("witness-lock");
    let waiting: Promise<unknown> | undefined;
    await first.transaction(async (tx) => {
      waiting = second
        .commitWitness(0, {
          witnessId: "primary",
          checkpointSize: 1n,
          checkpoint: new Uint8Array([1]),
          attempts: 0,
          nextAttemptAt: new Date(),
          permanent: false,
        })
        .catch((error: unknown) => error);
      await waitBlocked(await pid(tx.connection));
    });
    expect(await waiting).toMatchObject({ code: "contention" });
  }, 60_000);

  it("bounds the lock wait at READ COMMITTED", async () => {
    const first = await store("bounded");
    const impatient = await store(
      "bounded",
      `${url()}?options=-c%20lock_timeout%3D200ms`,
    );
    await first.transaction(async (tx) => {
      for (const [setting, value] of [
        ["transaction_isolation", "read committed"],
        ["lock_timeout", "50s"],
      ]) {
        const { rows } = await tx.connection.query(`SHOW ${setting}`);
        expect(rows[0]).toEqual({ [setting!]: value });
      }
      await expect(impatient.append(entry(2))).rejects.toMatchObject({
        code: "contention",
      });
      await expect(impatient.transaction(async () => {})).rejects.toMatchObject(
        { code: "contention" },
      );
      await expect(first.append(entry(3))).rejects.toMatchObject({
        code: "invalid",
      });
      await tx.append(entry(1));
    });
    expect((await impatient.append(entry(2))).entry.seq).toBe(2n);
  }, 60_000);

  it.each([false, true])(
    "commits or rolls back the caller's row with the log (fail %s)",
    async (fail) => {
      const logId = `together-${fail}`;
      const writer = await store(logId);
      const reader = await store(logId);
      const counts = async () => {
        const { rows } = await admin.query(
          "SELECT COUNT(*)::int AS n FROM caller_rows WHERE log_id=$1",
          [logId],
        );
        return [
          (rows[0] as { n: number }).n,
          Number(await reader.entryCount()),
          Number((await reader.loadCll()).size),
        ];
      };
      const run = writer.transaction(async (tx) => {
        await tx.connection.query("INSERT INTO caller_rows VALUES($1)", [
          logId,
        ]);
        await tx.append(entry(1));
        await tx.commitCll(0n, undefined, checkpointed);
        expect(await counts()).toEqual([0, 0, 0]);
        if (fail) throw new Error("caller");
      });
      if (fail) await expect(run).rejects.toThrow("caller");
      else await run;
      expect(await counts()).toEqual(fail ? [0, 0, 0] : [1, 1, 1]);
    },
    60_000,
  );

  it.each(["SELECT 1/0", "ROLLBACK", "COMMIT"])(
    "cannot commit after %s",
    async (statement) => {
      const logId = `ended-${statement[0]}`;
      const writer = await store(logId);
      await expect(
        writer.transaction(async (tx) => {
          await tx.connection.query(statement).catch(() => {});
          await tx.append(entry(1));
        }),
      ).rejects.toMatchObject({ code: "contention" });
      expect(await writer.entryCount()).toBe(0n);
    },
    60_000,
  );

  it("keeps an application constraint error at commit", async () => {
    await admin.query(
      "CREATE TABLE deferred (n INTEGER, UNIQUE(n) DEFERRABLE INITIALLY DEFERRED)",
    );
    const writer = await store("deferred");
    await expect(
      writer.transaction(async (tx) => {
        await tx.connection.query("INSERT INTO deferred VALUES(1),(1)");
        await tx.append(entry(1));
      }),
    ).rejects.toMatchObject({ code: "23505" });
    expect(await writer.entryCount()).toBe(0n);
  }, 60_000);

  it("survives a dropped connection, idle or in a transaction", async () => {
    const writer = await store("dropped");
    const terminate = async () => {
      await admin.query(
        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE pid<>pg_backend_pid() AND datname=current_database()",
      );
      await new Promise((resolve) => setTimeout(resolve, 200));
    };
    await writer.append(entry(1));
    await terminate();
    expect(await writer.entryCount()).toBe(1n);
    await expect(
      writer.transaction(async (tx) => {
        await tx.append(entry(2));
        await terminate();
      }),
    ).rejects.toThrow();
    expect(await writer.entryCount()).toBe(1n);
    // The other tests' stores lost their idle connections too.
    expect((await writer.append(entry(2))).entry.seq).toBe(2n);
  }, 60_000);

  it("opens without validation and without writing", async () => {
    const writer = await store("unvalidated");
    for (const n of [1, 2, 3]) await writer.append(entry(n));
    await admin.query(
      "UPDATE cll_entries SET appended_at='bad' WHERE log_id='unvalidated' AND seq=2",
    );
    await expect(
      PostgresStore.open(url(), "unvalidated"),
    ).rejects.toMatchObject({ code: "corrupt" });
    const unvalidated = await PostgresStore.open(url(), "unvalidated", {
      validate: false,
    });
    open.push(unvalidated);
    expect((await unvalidated.append(entry(4))).entry.seq).toBe(4n);
    await expect(
      PostgresStore.open(url(), "never-provisioned", { validate: false }),
    ).rejects.toMatchObject({ code: "corrupt" });
  }, 60_000);

  it("reads an attempts value outside the contract as corrupt", async () => {
    const writer = await store("attempts");
    const witness = {
      witnessId: "primary",
      checkpointSize: 1n,
      checkpoint: checkpointed.checkpoint!,
      attempts: 4294967295,
      nextAttemptAt: new Date("2026-09-01T12:00:00Z"),
      permanent: false,
    };
    await writer.commitCll(0n, undefined, {
      ...checkpointed,
      witnesses: [witness],
    });
    expect((await writer.getWitness("primary", 1n))?.attempts).toBe(4294967295);
    await admin.query(
      "UPDATE cll_witnesses SET attempts=9007199254740993 WHERE log_id='attempts'",
    );
    await expect(writer.getWitness("primary", 1n)).rejects.toMatchObject({
      code: "corrupt",
    });
    // Also when the row's JSON agrees with the column.
    await admin.query(
      "UPDATE cll_witnesses SET attempts=4294967296,witness=convert_to(replace(convert_from(witness,'UTF8'),'4294967295','4294967296'),'UTF8') WHERE log_id='attempts'",
    );
    await expect(writer.getWitness("primary", 1n)).rejects.toMatchObject({
      code: "corrupt",
    });
    await expect(writer.pendingWitnesses(new Date(), 0)).rejects.toMatchObject({
      code: "invalid",
    });
  }, 60_000);

  it("provisions all tables or none", async () => {
    await admin.query("CREATE DATABASE schema_checks");
    const own = new URL(url());
    own.pathname = "/schema_checks";
    const database = new pg.Client(own.toString());
    await database.connect();
    const tables = async () =>
      (
        await database.query(
          "SELECT COUNT(*)::int AS n FROM pg_tables WHERE tablename LIKE 'cll\\_%'",
        )
      ).rows[0]!.n as number;
    const refused = (options?: { validate: boolean }) =>
      expect(
        PostgresStore.open(own.toString(), "log", options),
      ).rejects.toMatchObject({ code: "corrupt" });
    try {
      await refused({ validate: false });
      expect(await tables()).toBe(0);
      const first = await Promise.all(
        Array.from({ length: 8 }, () =>
          PostgresStore.open(own.toString(), "log"),
        ),
      );
      await Promise.all(first.map((opened) => opened.close()));
      expect(await tables()).toBe(4);
      await database.query("ALTER TABLE cll_nodes SET UNLOGGED");
      await refused();
      await refused({ validate: false });
      await database.query("ALTER TABLE cll_nodes SET LOGGED");
      await database.query("ALTER TABLE cll_witnesses RENAME TO set_aside");
      await refused();
      expect(await tables()).toBe(3);
      await database.query("ALTER TABLE set_aside RENAME TO cll_witnesses");
      await database.query("CREATE SCHEMA first");
      await database.query(
        "CREATE TABLE first.cll_meta (LIKE cll_meta INCLUDING ALL)",
      );
      await database.query(
        "INSERT INTO first.cll_meta SELECT * FROM public.cll_meta",
      );
      own.searchParams.set("options", "-c search_path=first,public");
      await expect(
        PostgresStore.open(own.toString(), "log", { validate: false }),
      ).rejects.toThrow("different schemas");
    } finally {
      await database.end();
    }
  }, 60_000);
});
