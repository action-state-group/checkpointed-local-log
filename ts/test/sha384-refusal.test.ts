import { MySqlContainer } from "@testcontainers/mysql";
import { PostgreSqlContainer } from "@testcontainers/postgresql";
import Database from "better-sqlite3";
import mysql from "mysql2/promise";
import pg from "pg";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { CllError } from "../src/index.js";
import { JsonlStore } from "../src/jsonl.js";
import { MysqlStore } from "../src/mysql.js";
import { PostgresStore } from "../src/postgres.js";
import { SqliteStore } from "../src/sqlite.js";

// This library builds SHA-256 logs only. A SHA-384 log (CNSA 2.0), in any
// storage format, is `unsupported`, names the hash, and is left untouched.

const refused = async (run: () => unknown): Promise<void> => {
  const error = await Promise.resolve()
    .then(run)
    .then(
      () => undefined,
      (caught: unknown) => caught,
    );
  expect(error).toBeInstanceOf(CllError);
  expect((error as CllError).code).toBe("unsupported");
  expect((error as CllError).message).toContain("sha384");
};

const bytes48 = Buffer.alloc(48, 0xab);
const state = (checkpointed: boolean) =>
  JSON.stringify({
    size: checkpointed ? "1" : "0",
    indexedSeq: checkpointed ? "1" : "0",
    nodes: [],
    witnesses: [],
    ...(checkpointed
      ? {
          checkpoint: Buffer.from("statement").toString("base64"),
          checkpointSize: "1",
          checkpointIndexedSeq: "1",
          checkpointPeaks: [bytes48.toString("base64")],
        }
      : {}),
  });

describe("JSONL journal of a SHA-384 log", () => {
  const dir = mkdtempSync(join(tmpdir(), "cll-sha384-"));
  afterAll(() => rmSync(dir, { recursive: true, force: true }));
  const init = '{"version":5,"type":"cll.init","hash":"sha384"}\n';
  const entry = `{"version":5,"type":"entry.append","entry":{"seq":"1","value":"${bytes48.toString("base64")}","appendedAt":"2026-12-16T12:00:00Z"}}\n`;
  const commit = `{"version":5,"type":"cll.commit","expected_size":"0","state":{"size":"1","indexedSeq":"1","nodes":["${bytes48.toString("base64")}"],"witnesses":[]}}\n`;

  for (const [name, text] of [
    ["header only", init],
    ["after a checkpoint", init + entry + commit],
    ["with a torn tail", init + '{"version":5,"type":"entr'],
  ] as const) {
    it(`refuses it ${name} and leaves the bytes`, async () => {
      const path = join(dir, `${name.replaceAll(" ", "-")}.jsonl`);
      writeFileSync(path, text);
      await refused(() => JsonlStore.open(path));
      expect(readFileSync(path, "utf8")).toBe(text);
    });
  }

  it.each([
    ["a version 5 header without a hash", '{"version":5,"type":"cll.init"}\n'],
    [
      "a sha256 hash in version 5",
      '{"version":5,"type":"cll.init","hash":"sha256"}\n',
    ],
    [
      "a hash in version 4",
      '{"version":4,"type":"cll.init","hash":"sha384"}\n',
    ],
  ])("keeps %s corrupt", async (name, text) => {
    const path = join(dir, `${name.replaceAll(" ", "-")}.jsonl`);
    writeFileSync(path, text);
    await expect(JsonlStore.open(path)).rejects.toMatchObject({
      code: "corrupt",
    });
    expect(readFileSync(path, "utf8")).toBe(text);
  });
});

describe("SQLite database of a SHA-384 log", () => {
  const dir = mkdtempSync(join(tmpdir(), "cll-sha384-"));
  afterAll(() => rmSync(dir, { recursive: true, force: true }));
  const dump = (path: string): unknown => {
    const db = new Database(path, { readonly: true });
    try {
      const tables = db
        .prepare("SELECT name FROM sqlite_master WHERE type='table' ORDER BY 1")
        .all() as { name: string }[];
      return tables.map(({ name }) => [
        name,
        db.prepare(`SELECT * FROM ${name}`).all(),
      ]);
    } finally {
      db.close();
    }
  };

  for (const checkpointed of [false, true]) {
    for (const validate of [true, false]) {
      it(`refuses it ${checkpointed ? "after a checkpoint" : "empty"}, validate ${validate}, and changes nothing`, async () => {
        const path = join(dir, `${checkpointed}-${validate}.db`);
        const db = new Database(path);
        db.exec(`
          CREATE TABLE cll384_meta (log_id TEXT PRIMARY KEY, state BLOB NOT NULL);
          CREATE TABLE cll384_entries (log_id TEXT NOT NULL, seq INTEGER NOT NULL, value BLOB NOT NULL, appended_at TEXT NOT NULL, PRIMARY KEY(log_id, seq), UNIQUE(log_id, value));
          CREATE TABLE cll384_nodes (log_id TEXT NOT NULL, position INTEGER NOT NULL, node BLOB NOT NULL, PRIMARY KEY(log_id, position));
          CREATE TABLE cll384_witnesses (log_id TEXT NOT NULL, witness_id TEXT NOT NULL, checkpoint_size TEXT NOT NULL, attempts INTEGER NOT NULL, witness BLOB NOT NULL, PRIMARY KEY(log_id, witness_id, checkpoint_size));
        `);
        db.prepare("INSERT INTO cll384_meta VALUES(?,?)").run(
          "cnsa",
          Buffer.from(state(checkpointed)),
        );
        if (checkpointed) {
          db.prepare("INSERT INTO cll384_entries VALUES(?,?,?,?)").run(
            "cnsa",
            1,
            bytes48,
            "2026-12-16T12:00:00Z",
          );
          db.prepare("INSERT INTO cll384_nodes VALUES(?,?,?)").run(
            "cnsa",
            0,
            bytes48,
          );
        }
        db.close();
        const before = dump(path);
        await refused(() => SqliteStore.open(path, "cnsa", { validate }));
        expect(dump(path)).toEqual(before);
      });
    }
  }

  it("still opens a SHA-256 log in the same database", () => {
    const path = join(dir, "both.db");
    const db = new Database(path);
    db.exec(
      "CREATE TABLE cll384_meta (log_id TEXT PRIMARY KEY, state BLOB NOT NULL)",
    );
    db.close();
    const store = SqliteStore.open(path, "plain");
    void store.close();
  });
});

describe("MySQL and PostgreSQL databases of a SHA-384 log", () => {
  let my: Awaited<ReturnType<MySqlContainer["start"]>>;
  let pgContainer: Awaited<ReturnType<PostgreSqlContainer["start"]>>;

  beforeAll(async () => {
    my = await new MySqlContainer("mysql:8.4")
      .withDatabase("cll")
      .withUsername("cll")
      .withUserPassword("cll-password")
      .start();
    pgContainer = await new PostgreSqlContainer("postgres:17").start();
  }, 180_000);
  afterAll(async () => {
    await my.stop();
    await pgContainer.stop();
  });

  const ddl = (binary: string, blob: string, int: string, engine: string) => [
    `CREATE TABLE cll384_meta (log_id VARCHAR(191) PRIMARY KEY, state ${blob} NOT NULL) ${engine}`,
    `CREATE TABLE cll384_entries (log_id VARCHAR(191) NOT NULL, seq BIGINT NOT NULL, value ${binary}(48) NOT NULL, appended_at VARCHAR(32) NOT NULL, PRIMARY KEY(log_id, seq), UNIQUE(log_id, value)) ${engine}`,
    `CREATE TABLE cll384_nodes (log_id VARCHAR(191) NOT NULL, position BIGINT NOT NULL, node ${binary}(48) NOT NULL, PRIMARY KEY(log_id, position)) ${engine}`,
    `CREATE TABLE cll384_witnesses (log_id VARCHAR(191) NOT NULL, witness_id VARCHAR(191) NOT NULL, checkpoint_size VARCHAR(32) NOT NULL, attempts ${int} NOT NULL, witness ${blob} NOT NULL, PRIMARY KEY(log_id, witness_id, checkpoint_size)) ${engine}`,
  ];

  it.each([false, true])(
    "MySQL: refuses it (checkpointed %s) on open and validate:false and changes nothing",
    async (checkpointed) => {
      const uri = my.getConnectionUri();
      const logId = checkpointed ? "cnsa-cp" : "cnsa";
      const admin = await mysql.createConnection(uri);
      try {
        if (!checkpointed)
          for (const statement of ddl(
            "BINARY",
            "LONGBLOB",
            "INT UNSIGNED",
            "ENGINE=InnoDB",
          ))
            await admin.query(statement);
        await admin.query("INSERT INTO cll384_meta VALUES(?,?)", [
          logId,
          Buffer.from(state(checkpointed)),
        ]);
        if (checkpointed) {
          await admin.query("INSERT INTO cll384_entries VALUES(?,?,?,?)", [
            logId,
            1,
            bytes48,
            "2026-12-16T12:00:00Z",
          ]);
          await admin.query("INSERT INTO cll384_nodes VALUES(?,?,?)", [
            logId,
            0,
            bytes48,
          ]);
        }
        const dump = async (): Promise<unknown> => {
          const [tables] = await admin.query(
            "SELECT table_name AS n FROM information_schema.tables WHERE table_schema=DATABASE() ORDER BY 1",
          );
          const out: unknown[] = [];
          for (const { n } of tables as { n: string }[])
            out.push([n, (await admin.query(`SELECT * FROM \`${n}\``))[0]]);
          return out;
        };
        const before = await dump();
        await refused(() => MysqlStore.open(uri, logId));
        await refused(() => MysqlStore.open(uri, logId, { validate: false }));
        expect(await dump()).toEqual(before);
      } finally {
        await admin.end();
      }
    },
    60_000,
  );

  it.each([false, true])(
    "PostgreSQL: refuses it (checkpointed %s) on open and validate:false and changes nothing",
    async (checkpointed) => {
      const uri = pgContainer.getConnectionUri();
      const logId = checkpointed ? "cnsa-cp" : "cnsa";
      const admin = new pg.Client(uri);
      await admin.connect();
      try {
        if (!checkpointed)
          for (const statement of ddl("BYTEA", "BYTEA", "BIGINT", "").map(
            (text) => text.replace(/BYTEA\(48\)/g, "BYTEA"),
          ))
            await admin.query(statement);
        await admin.query("INSERT INTO cll384_meta VALUES($1,$2)", [
          logId,
          Buffer.from(state(checkpointed)),
        ]);
        if (checkpointed) {
          await admin.query("INSERT INTO cll384_entries VALUES($1,$2,$3,$4)", [
            logId,
            1,
            bytes48,
            "2026-12-16T12:00:00Z",
          ]);
          await admin.query("INSERT INTO cll384_nodes VALUES($1,$2,$3)", [
            logId,
            0,
            bytes48,
          ]);
        }
        const dump = async (): Promise<unknown> => {
          const { rows: tables } = await admin.query(
            "SELECT table_name AS n FROM information_schema.tables WHERE table_schema='public' ORDER BY 1",
          );
          const out: unknown[] = [];
          for (const { n } of tables as { n: string }[])
            out.push([n, (await admin.query(`SELECT * FROM "${n}"`)).rows]);
          return out;
        };
        const before = await dump();
        await refused(() => PostgresStore.open(uri, logId));
        await refused(() =>
          PostgresStore.open(uri, logId, { validate: false }),
        );
        expect(await dump()).toEqual(before);
        expect(JSON.stringify(before)).not.toContain('"cll_meta"');
      } finally {
        await admin.end();
      }
    },
    60_000,
  );
});
