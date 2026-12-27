import { MySqlContainer } from "@testcontainers/mysql";
import mysql from "mysql2/promise";
import { afterAll, beforeAll, describe, expect, it, vi } from "vitest";
import {
  CheckpointRunner,
  CllError,
  createCheckpointIdentity,
} from "../src/index.js";
import type { CllBackend } from "../src/index.js";
import { MysqlStore } from "../src/mysql.js";
import { conformanceCases, TransactionSubject } from "../src/conformance.js";
import {
  backendContract,
  crossHandleContract,
  marksContract,
} from "./backend-contract.js";

describe("MySQL backend", () => {
  let container: Awaited<ReturnType<MySqlContainer["start"]>>;
  const open: CllBackend[] = [];

  beforeAll(async () => {
    container = await new MySqlContainer("mysql:8.4")
      .withDatabase("cll")
      .withUsername("cll")
      .withUserPassword("cll-password")
      .start();
  }, 120_000);

  afterAll(async () => {
    await Promise.all(open.map((backend) => backend.close()));
    await container.stop();
  });

  it("runs the complete shared contract", async () => {
    const backend = await MysqlStore.open(
      container.getConnectionUri(),
      "contract",
    );
    open.push(backend);
    await backendContract(backend);
  }, 60_000);

  it("runs the witness marks contract", async () => {
    const backend = await MysqlStore.open(
      container.getConnectionUri(),
      "marks",
    );
    open.push(backend);
    await marksContract(backend);
  }, 60_000);

  describe("conformance vectors", () => {
    const logs = new WeakMap<object, string>();
    let count = 0;
    for (const item of conformanceCases({
      interfaces: ["entries", "checkpoint", "witness", "count", "close"],
      open: async () => {
        count += 1;
        const logId = `conformance-${count}`;
        const store = await MysqlStore.open(
          container.getConnectionUri(),
          logId,
        );
        logs.set(store, logId);
        return store;
      },
      reopen: async (current) => {
        const logId = logs.get(current as object)!;
        await (current as MysqlStore).close();
        const store = await MysqlStore.open(
          container.getConnectionUri(),
          logId,
        );
        logs.set(store, logId);
        return store;
      },
    }))
      it.skipIf(item.skip !== undefined)(item.name, item.run, 60_000);
  });

  describe("transaction conformance vectors", () => {
    let count = 0;
    const cases = conformanceCases({
      interfaces: ["entries", "checkpoint", "transaction"],
      open: async () => {
        count += 1;
        const uri = container.getConnectionUri();
        const logId = `transaction-vectors-${count}`;
        return new TransactionSubject(
          await MysqlStore.open(uri, logId),
          await MysqlStore.open(uri, logId),
        );
      },
    }).filter((item) => item.name.startsWith("transaction/"));
    it("runs all four", () => {
      expect(cases.filter((item) => item.skip === undefined)).toHaveLength(4);
    });
    for (const item of cases) it(item.name, item.run, 60_000);
  });

  const entry = (n: number) => ({
    value: new Uint8Array(32).fill(n),
    appendedAt: new Date("2026-09-01T12:00:00Z"),
  });

  /** A store, an independent connection, and a table of the application's. */
  async function provisioned(logId: string) {
    const uri = container.getConnectionUri();
    const store = await MysqlStore.open(uri, logId);
    open.push(store);
    const connection = await mysql.createConnection(uri);
    await connection.query(
      "CREATE TABLE IF NOT EXISTS caller_rows (log_id VARCHAR(191) NOT NULL)",
    );
    const count = async (table: "caller_rows" | "cll_entries") => {
      const [rows] = await connection.execute(
        `SELECT COUNT(*) AS n FROM ${table} WHERE log_id=?`,
        [logId],
      );
      return Number((rows as { n: number }[])[0]!.n);
    };
    const counts = async () => [
      await count("caller_rows"),
      await count("cll_entries"),
    ];
    return { uri, store, connection, counts };
  }

  it.each([false, true])(
    "commits or rolls back the caller's row with the log (fail %s)",
    async (fail) => {
      const logId = `transaction-rows-${fail}`;
      const { store, connection, counts } = await provisioned(logId);
      try {
        const run = store.transaction(async (tx) => {
          await tx.connection.execute("INSERT INTO caller_rows VALUES(?)", [
            logId,
          ]);
          await tx.append(entry(1));
          expect(await counts()).toEqual([0, 0]);
          if (fail) throw new Error("caller");
        });
        if (fail) await expect(run).rejects.toThrow("caller");
        else await run;
        expect(await counts()).toEqual(fail ? [0, 0] : [1, 1]);
      } finally {
        await connection.end();
      }
    },
    60_000,
  );

  it("holds the log lock under READ COMMITTED", async () => {
    const { uri, store, connection } = await provisioned("transaction-lock");
    try {
      const root = await mysql.createConnection({
        host: container.getHost(),
        port: container.getPort(),
        user: "root",
        password: container.getRootPassword(),
      });
      // Sessions opened from here on wait one second for a row lock.
      let other: MysqlStore;
      try {
        await root.query("SET GLOBAL innodb_lock_wait_timeout=1");
        other = await MysqlStore.open(uri, "transaction-lock");
        open.push(other);
      } finally {
        await root
          .query("SET GLOBAL innodb_lock_wait_timeout=DEFAULT")
          .finally(() => root.end());
      }
      await store.transaction(async (tx) => {
        // A read before another connection commits does not pin a snapshot.
        const seen = async () => {
          const [rows] = await tx.connection.query(
            "SELECT log_id FROM caller_rows WHERE log_id='transaction-lock'",
          );
          return (rows as unknown[]).length;
        };
        expect(await seen()).toBe(0);
        await connection.query(
          "INSERT INTO caller_rows VALUES('transaction-lock')",
        );
        expect(await seen()).toBe(1);
        await expect(
          other.transaction(async () => undefined),
        ).rejects.toMatchObject({ code: "contention" });
        await tx.append(entry(1));
      });
      await expect(
        other.transaction((tx) => tx.append(entry(2))),
      ).resolves.toMatchObject({ entry: { seq: 2n } });
    } finally {
      await connection.end();
    }
  }, 60_000);

  it("writes nothing after a deadlock the caller swallowed", async () => {
    const { store, connection, counts } = await provisioned(
      "transaction-deadlock",
    );
    try {
      await connection.query(
        "CREATE TABLE IF NOT EXISTS deadlock_rows (id INT PRIMARY KEY, n INT)",
      );
      const ids = Array.from({ length: 100 }, (_, index) => [index + 1, 0]);
      await connection.query("INSERT IGNORE INTO deadlock_rows VALUES ?", [
        ids,
      ]);
      await expect(
        store.transaction(async (tx) => {
          await tx.connection.query("UPDATE deadlock_rows SET n=1 WHERE id=1");
          await connection.beginTransaction();
          // The heavier transaction survives, so the backend's is the victim.
          await connection.query("UPDATE deadlock_rows SET n=2 WHERE id>1");
          const blocked = connection.query(
            "UPDATE deadlock_rows SET n=2 WHERE id=1",
          );
          await expect(
            tx.connection.query("UPDATE deadlock_rows SET n=1 WHERE id=2"),
          ).rejects.toMatchObject({ errno: 1213 });
          await blocked;
          await connection.rollback();
          await tx.append(entry(1));
        }),
      ).rejects.toMatchObject({ code: "contention" });
      expect(await counts()).toEqual([0, 0]);
    } finally {
      await connection.end();
    }
  }, 60_000);

  it("runs a transaction under a server default of CHAIN", async () => {
    const root = await mysql.createConnection({
      host: container.getHost(),
      port: container.getPort(),
      user: "root",
      password: container.getRootPassword(),
    });
    try {
      await root.query("SET GLOBAL completion_type='CHAIN'");
      // One connection, so the transaction reuses the one open() committed on.
      const store = await MysqlStore.open(
        { uri: container.getConnectionUri(), connectionLimit: 1 },
        "transaction-chain",
      );
      open.push(store);
      await expect(
        store.transaction((tx) => tx.append(entry(1))),
      ).resolves.toMatchObject({ entry: { seq: 1n } });
      await expect(store.entryCount()).resolves.toBe(1n);
    } finally {
      await root.query("SET GLOBAL completion_type=DEFAULT");
      await root.end();
    }
  }, 60_000);

  it("refuses its own handle inside and queues it outside", async () => {
    const { store, connection } = await provisioned("transaction-handle");
    await connection.end();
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
        await expect(operation()).rejects.toMatchObject({ code: "invalid" });
      enter();
      await left;
    });
    await entered;
    const count = store.entryCount();
    const second = store.transaction(async (tx) => tx.append(entry(2)));
    leave();
    await run;
    await expect(count).resolves.toBe(1n);
    await expect(second).resolves.toMatchObject({ entry: { seq: 2n } });
  }, 60_000);

  it("opens without validation and creates nothing", async () => {
    const { uri, store, connection } = await provisioned(
      "transaction-unvalidated",
    );
    try {
      for (const n of [1, 2, 3]) await store.append(entry(n));
      await connection.execute(
        "UPDATE cll_entries SET appended_at='bad' WHERE log_id=? AND seq=2",
        ["transaction-unvalidated"],
      );
      await expect(
        MysqlStore.open(uri, "transaction-unvalidated"),
      ).rejects.toMatchObject({ code: "corrupt" });
      const unvalidated = await MysqlStore.open(
        uri,
        "transaction-unvalidated",
        { validate: false },
      );
      open.push(unvalidated);
      await expect(unvalidated.append(entry(4))).resolves.toMatchObject({
        entry: { seq: 4n },
      });
      await expect(unvalidated.scanEntries(0n, 10)).rejects.toMatchObject({
        code: "corrupt",
      });
      await expect(
        MysqlStore.open(uri, "never-provisioned", { validate: false }),
      ).rejects.toMatchObject({ code: "corrupt" });
      const [rows] = await connection.query(
        "SELECT COUNT(*) AS n FROM cll_meta WHERE log_id='never-provisioned'",
      );
      expect(rows).toEqual([{ n: 0 }]);

      const root = await mysql.createConnection(
        `mysql://root:${container.getRootPassword()}@${container.getHost()}:${container.getPort()}`,
      );
      await root.query("CREATE DATABASE bare");
      await root.end();
      const bare = new URL(uri);
      bare.pathname = "/bare";
      bare.username = "root";
      bare.password = container.getRootPassword();
      await expect(
        MysqlStore.open(bare.toString(), "log", { validate: false }),
      ).rejects.toMatchObject({ code: "corrupt" });
    } finally {
      await connection.end();
    }
  }, 60_000);

  /** A root connection to the server. */
  const asRoot = () =>
    mysql.createConnection(
      `mysql://root:${container.getRootPassword()}@${container.getHost()}:${container.getPort()}`,
    );

  const oneConnection = (): string => {
    const uri = new URL(container.getConnectionUri());
    uri.searchParams.set("connectionLimit", "1");
    return uri.toString();
  };

  const entryOf = (byte: number) => ({
    value: new Uint8Array(32).fill(byte),
    appendedAt: new Date("2026-09-01T12:00:00.000Z"),
  });

  it("works when the server's completion_type is CHAIN", async () => {
    const root = await asRoot();
    try {
      await root.query("SET GLOBAL completion_type='CHAIN'");
      const store = await MysqlStore.open(oneConnection(), "chained");
      open.push(store);
      await store.loadCll();
      await store.append(entryOf(1));
      await store.loadCll();
    } finally {
      await root.query("SET GLOBAL completion_type='NO_CHAIN'");
      await root.end();
    }
  }, 60_000);

  it("reports a row lock held elsewhere as contention", async () => {
    const root = await asRoot();
    try {
      await root.query("SET GLOBAL innodb_lock_wait_timeout=1");
      const store = await MysqlStore.open(oneConnection(), "locked");
      open.push(store);
      await root.query("BEGIN");
      await root.query(
        "SELECT state FROM cll.cll_meta WHERE log_id='locked' FOR UPDATE",
      );
      await expect(store.append(entryOf(1))).rejects.toMatchObject({
        code: "contention",
      });
      await expect(
        store.commitCll(0n, undefined, {
          size: 0n,
          nodes: [],
          indexedSeq: 0n,
          witnesses: [],
        }),
      ).rejects.toMatchObject({ code: "contention" });
      await root.query("ROLLBACK");
      await store.append(entryOf(1));
    } finally {
      await root.query("SET GLOBAL innodb_lock_wait_timeout=50");
      await root.end();
    }
  }, 60_000);

  it("drops a connection whose rollback fails and keeps the first error", async () => {
    const store = await MysqlStore.open(oneConnection(), "rollback-fails");
    open.push(store);
    const { pool } = store as unknown as { pool: mysql.Pool };
    const connection = await pool.getConnection();
    connection.release();
    const rollback = connection.rollback.bind(connection);
    let calls = 0;
    // The first rollback clears a chained transaction; the second is the
    // cleanup of the failed operation.
    const failing = vi
      .spyOn(connection, "rollback")
      .mockImplementation(async () => {
        calls += 1;
        if (calls > 1) throw new Error("rollback failed");
        await rollback();
      });
    const destroy = vi.spyOn(connection, "destroy");
    const release = vi.spyOn(connection, "release");
    const get = vi
      .spyOn(pool, "getConnection")
      .mockResolvedValueOnce(connection);
    await expect(
      store.commitCll(5n, undefined, {
        size: 0n,
        nodes: [],
        indexedSeq: 0n,
        witnesses: [],
      }),
    ).rejects.toMatchObject({
      code: "contention",
      message: "CLL state changed",
    });
    expect(calls).toBe(2);
    expect(destroy).toHaveBeenCalledOnce();
    expect(release).not.toHaveBeenCalled();
    for (const spy of [failing, destroy, release, get]) spy.mockRestore();
    await store.loadCll();
  }, 60_000);

  it("checks pending witness arguments before it reads rows", async () => {
    const store = await MysqlStore.open(oneConnection(), "arguments");
    open.push(store);
    const { pool } = store as unknown as { pool: mysql.Pool };
    await pool.query(
      "INSERT INTO cll_witnesses(log_id,witness_id,checkpoint_size,attempts,witness) VALUES('arguments','w','1',0,'not json')",
    );
    for (const call of [
      store.pendingWitnesses(new Date(), 0),
      store.pendingWitnessesFor("w", new Date(), 0),
    ])
      await expect(call).rejects.toMatchObject({ code: "invalid" });
    await expect(store.pendingWitnesses(new Date(), 10)).rejects.toMatchObject({
      code: "corrupt",
    });
  }, 60_000);

  /** A new, empty database, reached as root. */
  async function scratch(name: string) {
    const uri = new URL(container.getConnectionUri());
    uri.pathname = `/${name}`;
    uri.username = "root";
    uri.password = container.getRootPassword();
    const root = await mysql.createConnection(
      `mysql://root:${container.getRootPassword()}@${container.getHost()}:${container.getPort()}`,
    );
    await root.query(`CREATE DATABASE ${name}`);
    await root.query(`USE ${name}`);
    const rows = async (statement: string) =>
      (await root.query(statement))[0] as Record<string, unknown>[];
    return { uri: uri.toString(), root, rows };
  }

  async function refused(uri: string, message: string) {
    for (const options of [{}, { validate: false }])
      await expect(
        MysqlStore.open(uri, "default", options),
      ).rejects.toMatchObject({
        code: "corrupt",
        message: expect.stringContaining(message) as string,
      });
  }

  it.each([true, false])(
    "compares log and witness IDs with case (case-blind tables: %s)",
    async (caseBlind) => {
      const { uri, root } = await scratch(`ids_${caseBlind ? "old" : "new"}`);
      try {
        if (caseBlind) {
          // An earlier release's tables.
          await (await MysqlStore.open(uri, "demo")).close();
          for (const table of ["meta", "entries", "nodes", "witnesses"])
            await root.query(
              `ALTER TABLE cll_${table} CONVERT TO CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_ai_ci`,
            );
          for (const options of [{}, { validate: false }])
            await expect(
              MysqlStore.open(uri, "DEMO", options),
            ).rejects.toMatchObject({ code: "invalid" });
          for (const pool of [
            { uri, rowsAsArray: true },
            { uri, nestTables: true },
            { uri, typeCast: () => Buffer.alloc(0) },
          ])
            await expect(
              MysqlStore.open(pool, "DEMO", { validate: false }),
            ).rejects.toMatchObject({ code: "invalid" });
          // The other spelling is refused before its damaged log is read.
          await root.query(
            "INSERT INTO cll_entries(log_id,seq,value,appended_at) VALUES('demo',7,REPEAT('0',32),'bad')",
          );
          await expect(MysqlStore.open(uri, "DEMO")).rejects.toMatchObject({
            code: "invalid",
          });
          await root.query("DELETE FROM cll_entries");
        } else await (await MysqlStore.open(uri, "DEMO")).close();
        const store = await MysqlStore.open(uri, "demo");
        open.push(store);
        await root.query(
          "INSERT INTO cll_witnesses(log_id,witness_id,checkpoint_size,attempts,witness) VALUES('demo','primary','1',0,'{}')",
        );
        expect(await store.getWitness("PRIMARY", 1n)).toBeUndefined();
        expect(
          await store.pendingWitnessesFor("PRIMARY", new Date(), 10),
        ).toEqual([]);
        await expect(
          store.commitWitness(0, {
            witnessId: "PRIMARY",
            checkpointSize: 1n,
            checkpoint: Uint8Array.of(1),
            attempts: 1,
            nextAttemptAt: new Date(),
            permanent: false,
          }),
        ).rejects.toMatchObject({ code: "contention" });
      } finally {
        await root.end();
      }
    },
    60_000,
  );

  it("refuses a table that is not InnoDB, writing nothing", async () => {
    const { uri, root, rows } = await scratch("engine");
    try {
      await (await MysqlStore.open(uri, "default")).close();
      // The unvalidated path, also under pool options that reshape rows.
      for (const options of [
        uri,
        { uri, rowsAsArray: true },
        { uri, nestTables: true },
        { uri, typeCast: () => Buffer.alloc(0) },
      ])
        await (
          await MysqlStore.open(options, "default", { validate: false })
        ).close();
      await root.query("ALTER TABLE cll_nodes ENGINE=MyISAM");
      await refused(uri, "table cll_nodes has engine MyISAM");
      await expect(MysqlStore.open(uri, "another")).rejects.toMatchObject({
        code: "corrupt",
      });
      expect(await rows("SELECT COUNT(*) AS n FROM cll_meta")).toEqual([
        { n: 1 },
      ]);
      await root.query("DROP TABLE cll_nodes");
      await expect(
        MysqlStore.open(uri, "default", { validate: false }),
      ).rejects.toMatchObject({ code: "corrupt" });
      await root.query("CREATE VIEW cll_nodes AS SELECT 1 AS position");
      await refused(uri, "table cll_nodes has engine none");
    } finally {
      await root.end();
    }
  }, 60_000);

  it("creates and writes nothing beside only a MyISAM table", async () => {
    const { uri, root, rows } = await scratch("engine_mixed");
    try {
      await root.query(
        "CREATE TABLE cll_meta (log_id VARCHAR(191) PRIMARY KEY, state LONGBLOB NOT NULL) ENGINE=MyISAM",
      );
      await refused(uri, "table cll_meta has engine MyISAM");
      expect(await rows("SHOW TABLES")).toHaveLength(1);
      expect(await rows("SELECT COUNT(*) AS n FROM cll_meta")).toEqual([
        { n: 0 },
      ]);
    } finally {
      await root.end();
    }
  }, 60_000);

  it("writes no metadata if creation yields another engine", async () => {
    const { uri, root, rows } = await scratch("engine_created");
    const ddl = (MysqlStore as unknown as { schema: string[] }).schema;
    const nodes = ddl[2]!;
    try {
      ddl[2] = nodes.replace("InnoDB", "MyISAM");
      await expect(MysqlStore.open(uri, "default")).rejects.toMatchObject({
        code: "corrupt",
      });
      expect(await rows("SELECT COUNT(*) AS n FROM cll_meta")).toEqual([
        { n: 0 },
      ]);
    } finally {
      ddl[2] = nodes;
      await root.end();
    }
  }, 60_000);

  it.each([true, false])(
    "reports a failed metadata query as the driver error (validate %s)",
    async (validate) => {
      const pool = mysql.createPool(container.getConnectionUri());
      const failure = Object.assign(new Error("lost"), { errno: 2013 });
      const prototype = Object.getPrototypeOf(pool) as typeof pool;
      const real = prototype.execute;
      const statements: string[] = [];
      // Only the metadata query fails.
      const execute = vi
        .spyOn(prototype, "execute")
        .mockImplementation(function (this: typeof pool, ...args: unknown[]) {
          const [query] = args as [string | { sql: string }];
          const sql = typeof query === "string" ? query : query.sql;
          statements.push(sql);
          if (sql.includes("information_schema"))
            return Promise.reject(failure);
          return Reflect.apply(real, this, args) as ReturnType<typeof real>;
        });
      try {
        await expect(
          MysqlStore.open(container.getConnectionUri(), "default", {
            validate,
          }),
        ).rejects.toBe(failure);
        expect(statements).toHaveLength(1);
      } finally {
        execute.mockRestore();
        await pool.end();
      }
    },
    60_000,
  );

  it("allocates dense sequences across handles", async () => {
    const first = await MysqlStore.open(container.getConnectionUri(), "shared");
    const second = await MysqlStore.open(
      container.getConnectionUri(),
      "shared",
    );
    open.push(first, second);
    await crossHandleContract(first, second);
  }, 60_000);

  it("fails closed if the locked log metadata row disappears", async () => {
    const backend = await MysqlStore.open(
      container.getConnectionUri(),
      "missing-meta",
    );
    open.push(backend);
    const connection = await mysql.createConnection(
      container.getConnectionUri(),
    );
    try {
      await connection.execute("DELETE FROM cll_meta WHERE log_id=?", [
        "missing-meta",
      ]);
    } finally {
      await connection.end();
    }
    await expect(
      backend.append({ value: new Uint8Array(32), appendedAt: new Date(0) }),
    ).rejects.toMatchObject({ code: "corrupt" } satisfies Partial<CllError>);
  }, 60_000);

  it("commits different witnesses without serializing on cll_meta", async () => {
    const uri = container.getConnectionUri();
    const store = await MysqlStore.open(uri, "witness-parallel");
    open.push(store);
    const runner = new CheckpointRunner(store, {
      logId: "witness-parallel",
      identity: createCheckpointIdentity(new Uint8Array(32)),
      witnessIds: ["w1", "w2"],
      entryCadence: 1,
      clock: () => new Date("2026-09-05T00:00:00Z"),
    });
    await store.append({
      value: Uint8Array.from({ length: 32 }, () => 1),
      appendedAt: new Date("2026-09-05T00:00:00Z"),
    });
    const checkpoint = await runner.runOnce();
    expect(checkpoint).toBeDefined();
    const size = checkpoint!.mmrSize;
    const w1 = await store.getWitness("w1", size);
    const w2 = await store.getWitness("w2", size);
    expect(w1).toBeDefined();
    expect(w2).toBeDefined();

    // Hold the cll_meta row lock in an independent transaction. commitWitness
    // must not take that lock, so both commits (distinct witness_id) complete
    // while it is held; a meta FOR UPDATE inside commitWitness would block here.
    const blocker = await mysql.createConnection(uri);
    await blocker.beginTransaction();
    await blocker.execute(
      "SELECT state FROM cll_meta WHERE log_id=? FOR UPDATE",
      ["witness-parallel"],
    );
    try {
      await Promise.all([
        store.commitWitness(w1!.attempts, {
          ...w1!,
          attempts: w1!.attempts + 1,
          nextAttemptAt: new Date("2026-09-05T00:01:00Z"),
        }),
        store.commitWitness(w2!.attempts, {
          ...w2!,
          attempts: w2!.attempts + 1,
          nextAttemptAt: new Date("2026-09-05T00:01:00Z"),
        }),
      ]);
    } finally {
      await blocker.rollback();
      await blocker.end();
    }
    expect((await store.getWitness("w1", size))?.attempts).toBe(
      w1!.attempts + 1,
    );
    expect((await store.getWitness("w2", size))?.attempts).toBe(
      w2!.attempts + 1,
    );
  }, 60_000);

  it("drains an in-flight operation before pool teardown on close", async () => {
    // connectionLimit: 1 forces the second operation to queue for the single
    // pooled connection. close() must wait for both to settle rather than let
    // pool.end() reject the queued acquisition.
    const store = await MysqlStore.open(
      { uri: container.getConnectionUri(), connectionLimit: 1 },
      "close-drain",
    );
    await store.append({
      value: Uint8Array.from({ length: 32 }, () => 7),
      appendedAt: new Date("2026-09-05T00:00:00Z"),
    });
    // First op holds the only connection; second enqueues behind it.
    const first = store.getEntry(Uint8Array.from({ length: 32 }, () => 7));
    const second = store.scanEntries(0n, 10);
    const closing = store.close();
    const [firstResult, secondResult, closeResult] = await Promise.allSettled([
      first,
      second,
      closing,
    ]);
    expect(closeResult.status).toBe("fulfilled");
    // Both operations settle on their own terms (they were admitted before
    // close); neither is rejected by pool teardown mid-acquisition.
    expect(firstResult.status).toBe("fulfilled");
    expect(secondResult.status).toBe("fulfilled");
  }, 60_000);

  it("shares one drain across concurrent close calls", async () => {
    // Every close() caller must await the same drain-then-end sequence; a second
    // concurrent call must not resolve early while the pool is still closing.
    const store = await MysqlStore.open(
      { uri: container.getConnectionUri(), connectionLimit: 1 },
      "close-shared",
    );
    const first = store.close();
    const second = store.close();
    expect(second).toBe(first);
    await expect(Promise.all([first, second])).resolves.toBeDefined();
    // A later close() after completion is still idempotent and resolved.
    await expect(store.close()).resolves.toBeUndefined();
  }, 60_000);

  it("rejects an entry sequence gap when reopened", async () => {
    const backend = await MysqlStore.open(
      container.getConnectionUri(),
      "entry-gap",
    );
    open.push(backend);
    await backend.append({
      value: new Uint8Array(32),
      appendedAt: new Date(0),
    });
    await backend.append({
      value: new Uint8Array(32).fill(1),
      appendedAt: new Date(1),
    });
    await backend.close();
    const connection = await mysql.createConnection(
      container.getConnectionUri(),
    );
    try {
      await connection.execute(
        "DELETE FROM cll_entries WHERE log_id=? AND seq=1",
        ["entry-gap"],
      );
    } finally {
      await connection.end();
    }
    await expect(
      MysqlStore.open(container.getConnectionUri(), "entry-gap"),
    ).rejects.toMatchObject({ code: "corrupt" } satisfies Partial<CllError>);
  }, 60_000);
});
