import type { Pool, PoolConnection, PoolOptions } from "mysql2/promise";
import {
  addedWitnesses,
  applyCll,
  applyWitness,
  selectPendingWitnesses,
  checkPendingWitnessesFor,
  selectPendingWitnessesFor,
  validateWitness,
  validateWitnessKey,
  validateAppendInput,
  validateEntryScan,
  validateEntryValue,
  inNewerLeafFormat,
} from "./backend-state.js";
import { requireBackend } from "./optional-backend.js";
import { cllToWire, entryToWire, witnessToWire } from "./serde.js";
import {
  cllFromSqlRows,
  countFromMaximum,
  entryFromSqlRow,
  witnessFromSqlRow,
  type SqlNodeRow,
  type SqlWitnessRow,
  guardedCllToWire,
} from "./sql-state.js";
import {
  SqlTransaction,
  held,
  insideTransaction,
  runHeld,
  type Held,
} from "./transaction.js";
import {
  CllError,
  validateIdentifier,
  type AppendInput,
  type AppendResult,
  type CllBackend,
  type EntryCounter,
  type CllEntry,
  type CllState,
  type CllTransaction,
  type SqlOpenOptions,
  type TransactionStore,
  type WitnessState,
} from "./types.js";

const mysql = requireBackend<typeof import("mysql2/promise")>(
  "mysql",
  "mysql2/promise",
  "mysql2@3",
);

/** `SERVER_STATUS_IN_TRANS` in an OK packet. */
const inTransaction = 0x0001;
/** Duplicate key, lock wait timeout, deadlock. */
const contentionErrors: ReadonlySet<unknown> = new Set([1062, 1205, 1213]);
const tables = ["cll_meta", "cll_entries", "cll_nodes", "cll_witnesses"];

interface MysqlEntryRow {
  readonly seq: string | number;
  readonly value: Buffer;
  readonly appended_at: string;
}

/** MySQL 8 backend with one log-scoped metadata row lock per write. */
export class MysqlStore
  implements CllBackend, EntryCounter, TransactionStore<PoolConnection>
{
  /** A new log gets the mmr-profile-01 leaf when its runner names no format. */
  public readonly defaultsToMmr01 = true;
  private closed = false;
  /** Settles when no transaction of this handle is open. */
  private gate: Promise<unknown> = Promise.resolve();
  private closing: Promise<void> | undefined;

  // Close/in-flight contract: every backend operation registers its promise in
  // `inFlight` synchronously (before its first await, right after ensureOpen)
  // and removes it on settle. `close()` flips `closed` so no new operation is
  // admitted, then awaits the operations already registered before ending the
  // pool. This prevents mysql2 from rejecting a queued connection acquisition
  // when the pool is torn down under an operation that already passed
  // ensureOpen. It is not a serialization gate: registered operations still run
  // concurrently, so reads do not block one another.
  private readonly inFlight = new Set<Promise<unknown>>();

  private constructor(
    private readonly pool: Pool,
    private readonly logId: string,
  ) {}

  public static async open(
    options: PoolOptions | string,
    logId = "default",
    openOptions: SqlOpenOptions = {},
  ): Promise<MysqlStore> {
    validateIdentifier(logId);
    // mysql2 declares createPool with two non-union overloads (string and
    // PoolOptions); the branches narrow the union so a single overload matches.
    const pool =
      typeof options === "string"
        ? mysql.createPool(options)
        : mysql.createPool(options);
    try {
      const backend = new MysqlStore(pool, logId);
      await MysqlStore.refuseOtherHash(pool, logId);
      if (openOptions.validate === false) {
        await MysqlStore.checkSchema(pool, true);
        await backend.checkSpelling();
        await backend.requireLog();
      } else {
        await MysqlStore.provision(pool, logId);
        // Before the validation, which would read the other spelling's rows.
        await backend.checkSpelling();
        await backend.validateSnapshot();
      }
      return backend;
    } catch (error) {
      await pool.end();
      throw error;
    }
  }

  /**
   * A SHA-384 log lives in the cll384_* tables, which this library does not
   * read: refuse it before anything is created or written. An ID that also
   * has a cll_meta row is the SHA-256 log, handled as ever.
   */
  private static async refuseOtherHash(
    pool: Pool,
    logId: string,
  ): Promise<void> {
    const exists = async (table: string): Promise<boolean> => {
      const [rows] = await pool.execute({
        sql: "SELECT 1 FROM information_schema.tables WHERE table_schema=DATABASE() AND table_name=?",
        values: [table],
        rowsAsArray: true,
        nestTables: false,
      });
      return (rows as unknown[]).length > 0;
    };
    const has = async (table: string): Promise<boolean> => {
      const [rows] = await pool.execute({
        sql: `SELECT 1 FROM ${table} WHERE log_id=?`,
        values: [logId],
        rowsAsArray: true,
        nestTables: false,
      });
      return (rows as unknown[]).length > 0;
    };
    if (!(await exists("cll384_meta")) || !(await has("cll384_meta"))) return;
    if (await exists("cll_meta").then((e) => e && has("cll_meta"))) return;
    throw new CllError(
      "unsupported",
      `log ${logId} is a sha384 log; this library handles only sha256 logs`,
    );
  }

  /** The shared MySQL DDL (docs/backend-contract.md, "Relational schema"). */
  private static readonly schema: readonly string[] = [
    `
        CREATE TABLE IF NOT EXISTS cll_meta (
          log_id VARCHAR(191) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin PRIMARY KEY,
          state LONGBLOB NOT NULL
        ) ENGINE=InnoDB
      `,
    `
        CREATE TABLE IF NOT EXISTS cll_entries (
          log_id VARCHAR(191) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
          seq BIGINT UNSIGNED NOT NULL,
          value BINARY(32) NOT NULL,
          appended_at VARCHAR(32) NOT NULL,
          PRIMARY KEY(log_id, seq),
          UNIQUE KEY uq_cll_entry(log_id, value)
        ) ENGINE=InnoDB
      `,
    `
        CREATE TABLE IF NOT EXISTS cll_nodes (
          log_id VARCHAR(191) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
          position BIGINT UNSIGNED NOT NULL,
          node BINARY(32) NOT NULL,
          PRIMARY KEY(log_id, position)
        ) ENGINE=InnoDB
      `,
    `
        CREATE TABLE IF NOT EXISTS cll_witnesses (
          log_id VARCHAR(191) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
          witness_id VARCHAR(191) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL,
          checkpoint_size VARCHAR(32) NOT NULL,
          attempts INT UNSIGNED NOT NULL,
          witness LONGBLOB NOT NULL,
          PRIMARY KEY(log_id, witness_id, checkpoint_size)
        ) ENGINE=InnoDB
      `,
  ];

  /**
   * Refuses a `cll_*` table that is not on InnoDB, whose transactions and
   * `REPEATABLE READ` snapshots the backend relies on. `requireAll` also
   * refuses a missing table.
   */
  private static async checkSchema(
    pool: Pool,
    requireAll: boolean,
  ): Promise<void> {
    // Rows as plain arrays of strings, whatever row shape or conversion the
    // caller's pool options ask for.
    const [rows] = await pool.execute({
      sql: "SELECT table_name,engine FROM information_schema.tables WHERE table_schema=DATABASE() AND table_name IN (?,?,?,?)",
      values: tables,
      rowsAsArray: true,
      nestTables: false,
      typeCast: (_field, next) => next(),
    });
    const found = new Set<string>();
    for (const [name, engine] of rows as unknown as [string, string | null][]) {
      // `null` for a view.
      if (engine !== "InnoDB")
        throw new CllError(
          "corrupt",
          `table ${name} has engine ${engine ?? "none"}, not InnoDB`,
        );
      found.add(name.toLowerCase());
    }
    const missing = tables.find((table) => !found.has(table));
    if (requireAll && missing !== undefined)
      throw new CllError("corrupt", `missing table ${missing}`);
  }

  private async requireLog(): Promise<void> {
    const [rows] = await this.pool.execute(
      "SELECT 1 FROM cll_meta WHERE log_id=?",
      [this.logId],
    );
    if ((rows as unknown[]).length === 0)
      throw new CllError("corrupt", "missing CLL metadata");
  }

  // Tables made before their ID columns took utf8mb4_bin compare IDs without
  // case, so "DEMO" would read and write the log "demo".
  private async checkSpelling(): Promise<void> {
    // A plain string, whatever the caller's pool options ask for.
    const [rows] = await this.pool.execute({
      sql: "SELECT log_id FROM cll_meta WHERE log_id=?",
      values: [this.logId],
      rowsAsArray: true,
      nestTables: false,
      typeCast: (_field, next) => next(),
    });
    const stored = (rows as unknown as [string][])[0]?.[0];
    if (stored !== undefined && stored !== this.logId)
      throw new CllError(
        "invalid",
        `log ID "${this.logId}" matches the stored log "${stored}" only without case`,
      );
  }

  private static async provision(pool: Pool, logId: string): Promise<void> {
    // Refuse a table of another engine before creating the missing ones.
    await MysqlStore.checkSchema(pool, false);
    for (const statement of MysqlStore.schema) await pool.execute(statement);
    await MysqlStore.checkSchema(pool, true);
    const empty = cllToWire({
      size: 0n,
      nodes: [],
      indexedSeq: 0n,
      witnesses: [],
    });
    await pool.execute(
      "INSERT IGNORE INTO cll_meta(log_id,state) VALUES(?,?)",
      [logId, JSON.stringify(empty)],
    );
  }

  private ensureOpen(): void {
    if (this.closed) throw new CllError("closed", "backend is closed");
  }

  private async withConnection<T>(
    readOnly: boolean,
    operation: (connection: PoolConnection) => Promise<T>,
  ): Promise<T> {
    return classified(async () => {
      const connection = await this.pool.getConnection();
      let reusable = true;
      try {
        await endChaining(connection);
        if (readOnly)
          await connection.query(
            "SET TRANSACTION ISOLATION LEVEL REPEATABLE READ",
          );
        await connection.beginTransaction();
        const result = await operation(connection);
        await connection.commit();
        return result;
      } catch (error) {
        // A rollback that fails must not hide the cause; dropping the
        // connection makes the server roll back.
        await connection.rollback().catch(() => {
          reusable = false;
        });
        throw error;
      } finally {
        if (reusable) connection.release();
        else connection.destroy();
      }
    });
  }

  /**
   * Run an operation while tracking it for `close()`. `ensureOpen()` and the
   * synchronous registration happen before the operation's first await, so a
   * concurrent `close()` either rejects the operation up front (already closed)
   * or observes it in `inFlight` and waits for it. Removal on settle keeps the
   * set bounded.
   */
  private async track<T>(start: () => Promise<T>): Promise<T> {
    // No await precedes registration: `ensureOpen()` and `inFlight.add` run
    // synchronously when this async function is called, so a concurrent
    // `close()` cannot slip in before the operation is tracked. `async` here
    // only turns an ensureOpen() rejection into a rejected promise.
    this.admit();
    return this.register(this.gate.then(start));
  }

  private admit(): void {
    this.ensureOpen();
    // Waiting for a transaction from inside its own callback never ends.
    if (held().some((item) => item.store === this)) throw insideTransaction();
  }

  private register<T>(promise: Promise<T>): Promise<T> {
    this.inFlight.add(promise);
    const cleanup = (): void => {
      this.inFlight.delete(promise);
    };
    void promise.then(cleanup, cleanup);
    return promise;
  }

  private read<T>(operation: (query: Pool) => Promise<T>): Promise<T> {
    return this.track(() => classified(() => operation(this.pool)));
  }

  private readSnapshot<T>(
    operation: (connection: PoolConnection) => Promise<T>,
  ): Promise<T> {
    return this.track(() => this.withConnection(true, operation));
  }

  private write<T>(
    operation: (connection: PoolConnection) => Promise<T>,
  ): Promise<T> {
    return this.track(() =>
      this.withConnection(false, async (connection) => {
        await this.lockLog(connection);
        return operation(connection);
      }),
    );
  }

  private async lockLog(connection: PoolConnection): Promise<void> {
    const [metadata] = await connection.execute(
      "SELECT state FROM cll_meta WHERE log_id=? FOR UPDATE",
      [this.logId],
    );
    if ((metadata as unknown[]).length !== 1)
      throw new CllError("corrupt", "missing CLL metadata");
  }

  /** `READ COMMITTED`, with the log's `cll_meta` row locked before any read. */
  public async transaction<T>(
    run: (transaction: CllTransaction<PoolConnection>) => Promise<T>,
  ): Promise<T> {
    // A refused call must leave the open transaction's gate in place.
    this.admit();
    // Operations admitted earlier finish first, so none runs beside it.
    const earlier = Promise.allSettled(this.inFlight);
    const result = this.register(earlier.then(() => this.runTransaction(run)));
    this.gate = result.catch(() => undefined);
    return result;
  }

  private async runTransaction<T>(
    run: (transaction: CllTransaction<PoolConnection>) => Promise<T>,
  ): Promise<T> {
    const connection = await this.pool.getConnection();
    const item: Held = { store: this, database: "", done: false };
    let committed = false;
    try {
      await classified(async () => {
        await endChaining(connection);
        // Applies to the next transaction only.
        await connection.query(
          "SET TRANSACTION ISOLATION LEVEL READ COMMITTED",
        );
        await connection.beginTransaction();
        await this.lockLog(connection);
      });
      const transaction = new SqlTransaction(connection, {
        append: (input) =>
          classified(() => this.appendDirect(connection, input)),
        commitCll: (expectedSize, expectedCheckpoint, next) =>
          classified(() =>
            this.commitCllDirect(
              connection,
              expectedSize,
              expectedCheckpoint,
              next,
            ),
          ),
        active: () =>
          classified(async () => {
            // The status of the last packet is stale after an error one.
            const [status] = await connection.query("DO 0");
            const { serverStatus } = status as { serverStatus: number };
            return (serverStatus & inTransaction) !== 0;
          }),
      });
      let result: T;
      try {
        result = await runHeld(item, () => run(transaction));
      } finally {
        await transaction.settle();
      }
      await transaction.check();
      await classified(() => connection.commit());
      committed = true;
      return result;
    } finally {
      item.done = true;
      let reusable = true;
      // A rollback that fails must not hide the cause; dropping the
      // connection makes the server roll back.
      if (!committed)
        await connection.rollback().catch(() => {
          reusable = false;
        });
      if (reusable) connection.release();
      else connection.destroy();
    }
  }

  private async validateSnapshot(): Promise<void> {
    await this.withConnection(true, async (connection) => {
      const [rows] = await connection.execute(
        "SELECT seq,value,appended_at FROM cll_entries WHERE log_id=? ORDER BY seq",
        [this.logId],
      );
      (rows as MysqlEntryRow[]).forEach((row, index) => {
        const entry = entryFromSqlRow({
          seq: row.seq,
          value: row.value,
          appendedAt: row.appended_at,
        });
        if (entry.seq !== BigInt(index + 1))
          throw new CllError(
            "corrupt",
            "stored CLL entries are not dense and valid",
          );
      });
      await this.loadCllDirect(connection);
    });
  }

  private async loadCllDirect(query: Pool | PoolConnection): Promise<CllState> {
    const [metadataRows] = await query.execute(
      "SELECT state FROM cll_meta WHERE log_id=?",
      [this.logId],
    );
    const metadata = (metadataRows as Array<{ state: Buffer | string }>)[0];
    if (metadata === undefined)
      throw new CllError("corrupt", "missing CLL metadata");
    const [nodeRows] = await query.execute(
      "SELECT position,node FROM cll_nodes WHERE log_id=? ORDER BY position",
      [this.logId],
    );
    const [witnessRows] = await query.execute(
      "SELECT witness_id AS witnessId,checkpoint_size AS checkpointSize,attempts,witness FROM cll_witnesses WHERE log_id=? ORDER BY checkpoint_size,witness_id",
      [this.logId],
    );
    return cllFromSqlRows(
      metadata.state,
      (nodeRows as Array<{ position: string | number; node: Buffer }>).map(
        (row): SqlNodeRow => ({ position: row.position, node: row.node }),
      ),
      witnessRows as SqlWitnessRow[],
    );
  }

  private async witnessRows(
    query: Pool | PoolConnection,
    witnessId?: string,
  ): Promise<SqlWitnessRow[]> {
    const [rows] =
      witnessId === undefined
        ? await query.execute(
            "SELECT witness_id AS witnessId,checkpoint_size AS checkpointSize,attempts,witness FROM cll_witnesses WHERE log_id=? ORDER BY checkpoint_size,witness_id",
            [this.logId],
          )
        : await query.execute(
            "SELECT witness_id AS witnessId,checkpoint_size AS checkpointSize,attempts,witness FROM cll_witnesses WHERE log_id=? AND witness_id=? ORDER BY checkpoint_size,witness_id",
            [this.logId, witnessId],
          );
    // A column that compares without case also matches other spellings.
    return (rows as SqlWitnessRow[]).filter(
      (row) => witnessId === undefined || row.witnessId === witnessId,
    );
  }

  public append(input: AppendInput): Promise<AppendResult> {
    return this.write((connection) => this.appendDirect(connection, input));
  }

  private async appendDirect(
    connection: PoolConnection,
    input: AppendInput,
  ): Promise<AppendResult> {
    validateAppendInput(input);
    const [currentRows] = await connection.execute(
      "SELECT seq,value,appended_at FROM cll_entries WHERE log_id=? AND value=?",
      [this.logId, Buffer.from(input.value)],
    );
    const current = (currentRows as MysqlEntryRow[])[0];
    if (current !== undefined)
      return {
        entry: entryFromSqlRow({
          seq: current.seq,
          value: current.value,
          appendedAt: current.appended_at,
        }),
        outcome: "idempotent",
      };
    const [maximumRows] = await connection.execute(
      "SELECT MAX(seq) AS maximum FROM cll_entries WHERE log_id=?",
      [this.logId],
    );
    const maximum = (
      maximumRows as Array<{ maximum: string | number | null }>
    )[0]?.maximum;
    const seq = countFromMaximum(maximum ?? null) + 1n;
    if (seq > BigInt(Number.MAX_SAFE_INTEGER))
      throw new CllError("invalid", "entry sequence exceeds portable range");
    const entry: CllEntry = {
      seq,
      value: Uint8Array.from(input.value),
      appendedAt: new Date(Math.trunc(input.appendedAt.valueOf())),
    };
    const wire = entryToWire(entry);
    await connection.execute(
      "INSERT INTO cll_entries(log_id,seq,value,appended_at) VALUES(?,?,?,?)",
      [this.logId, String(seq), Buffer.from(entry.value), wire.appendedAt],
    );
    return { entry, outcome: "inserted" };
  }

  public getEntry(value: Uint8Array): Promise<CllEntry> {
    return this.read(async (query) => {
      validateEntryValue(value);
      const [rows] = await query.execute(
        "SELECT seq,value,appended_at FROM cll_entries WHERE log_id=? AND value=?",
        [this.logId, Buffer.from(value)],
      );
      const row = (rows as MysqlEntryRow[])[0];
      if (row === undefined) throw new CllError("not_found", "entry not found");
      return entryFromSqlRow({
        seq: row.seq,
        value: row.value,
        appendedAt: row.appended_at,
      });
    });
  }

  /** Sequences are dense, so the last one is the count. */
  public entryCount(): Promise<bigint> {
    return this.read(async (query) => {
      const [rows] = await query.execute(
        "SELECT MAX(seq) AS maximum FROM cll_entries WHERE log_id=?",
        [this.logId],
      );
      const row = (rows as { maximum: number | string | bigint | null }[])[0];
      return countFromMaximum(row?.maximum ?? null);
    });
  }

  public scanEntries(
    afterSeq: bigint,
    limit: number,
  ): Promise<readonly CllEntry[]> {
    return this.read(async (query) => {
      validateEntryScan(afterSeq, limit);
      const [rows] = await query.execute(
        "SELECT seq,value,appended_at FROM cll_entries WHERE log_id=? AND seq>? ORDER BY seq LIMIT ?",
        [this.logId, String(afterSeq), limit],
      );
      return (rows as MysqlEntryRow[]).map((row) =>
        entryFromSqlRow({
          seq: row.seq,
          value: row.value,
          appendedAt: row.appended_at,
        }),
      );
    });
  }

  public loadCll(): Promise<CllState> {
    return this.readSnapshot((connection) => this.loadCllDirect(connection));
  }

  public commitCll(
    expectedSize: bigint,
    expectedCheckpoint: Uint8Array | undefined,
    next: CllState,
  ): Promise<void> {
    return this.write((connection) =>
      this.commitCllDirect(connection, expectedSize, expectedCheckpoint, next),
    );
  }

  private async commitCllDirect(
    connection: PoolConnection,
    expectedSize: bigint,
    expectedCheckpoint: Uint8Array | undefined,
    next: CllState,
  ): Promise<void> {
    const current = await this.loadCllDirect(connection);
    const updated = applyCll(current, expectedSize, expectedCheckpoint, next);
    const [firstRows] = await connection.execute(
      "SELECT value FROM cll_entries WHERE log_id=? AND seq=1",
      [this.logId],
    );
    const first = (firstRows as Array<{ value: Buffer }>)[0];
    const header = { ...updated, nodes: [], witnesses: [] };
    const metadata = inNewerLeafFormat(updated.nodes, first?.value)
      ? guardedCllToWire(header)
      : cllToWire(header);
    await connection.execute("UPDATE cll_meta SET state=? WHERE log_id=?", [
      JSON.stringify(metadata),
      this.logId,
    ]);
    for (
      let position = current.nodes.length;
      position < updated.nodes.length;
      position += 1
    )
      await connection.execute(
        "INSERT INTO cll_nodes(log_id,position,node) VALUES(?,?,?)",
        [this.logId, String(position), Buffer.from(updated.nodes[position]!)],
      );
    for (const witness of addedWitnesses(current.witnesses, updated.witnesses))
      await connection.execute(
        "INSERT INTO cll_witnesses(log_id,witness_id,checkpoint_size,attempts,witness) VALUES(?,?,?,?,?)",
        [
          this.logId,
          witness.witnessId,
          String(witness.checkpointSize),
          witness.attempts,
          JSON.stringify(witnessToWire(witness)),
        ],
      );
  }

  public pendingWitnesses(
    now: Date,
    limit: number,
  ): Promise<readonly WitnessState[]> {
    return this.read(async (query) => {
      // The arguments are checked before the stored rows are read.
      selectPendingWitnesses([], now, limit);
      return selectPendingWitnesses(
        (await this.witnessRows(query)).map(witnessFromSqlRow),
        now,
        limit,
      );
    });
  }

  public pendingWitnessesFor(
    witnessId: string,
    now: Date,
    limit: number,
  ): Promise<readonly WitnessState[]> {
    return this.read(async (query) => {
      checkPendingWitnessesFor(witnessId, now, limit);
      return selectPendingWitnessesFor(
        (await this.witnessRows(query, witnessId)).map(witnessFromSqlRow),
        witnessId,
        now,
        limit,
      );
    });
  }

  public getWitness(
    witnessId: string,
    checkpointSize: bigint,
  ): Promise<WitnessState | undefined> {
    return this.read(async (query) => {
      validateWitnessKey(witnessId, checkpointSize);
      const [rows] = await query.execute(
        "SELECT witness_id AS witnessId,checkpoint_size AS checkpointSize,attempts,witness FROM cll_witnesses WHERE log_id=? AND witness_id=? AND checkpoint_size=?",
        [this.logId, witnessId, String(checkpointSize)],
      );
      const row = (rows as SqlWitnessRow[])[0];
      return row?.witnessId === witnessId ? witnessFromSqlRow(row) : undefined;
    });
  }

  public commitWitness(
    expectedAttempts: number,
    next: WitnessState,
  ): Promise<void> {
    // Witness commits touch only their own cll_witnesses row and rely on the
    // attempts CAS below, so they take their own transaction WITHOUT the
    // cll_meta FOR UPDATE lock that append/commitCll use. This keeps different
    // witnesses (distinct witness_id) from serializing on the shared meta row.
    return this.track(() =>
      this.withConnection(false, async (connection) => {
        validateWitness(next);
        const [rows] = await connection.execute(
          "SELECT witness_id AS witnessId,checkpoint_size AS checkpointSize,attempts,witness FROM cll_witnesses WHERE log_id=? AND witness_id=? AND checkpoint_size=?",
          [this.logId, next.witnessId, String(next.checkpointSize)],
        );
        const row = (rows as SqlWitnessRow[])[0];
        if (row?.witnessId !== next.witnessId)
          throw new CllError("contention", "witness state changed");
        const updated = applyWitness(
          witnessFromSqlRow(row),
          expectedAttempts,
          next,
        );
        const [result] = await connection.execute(
          "UPDATE cll_witnesses SET attempts=?,witness=? WHERE log_id=? AND witness_id=? AND checkpoint_size=? AND attempts=?",
          [
            updated.attempts,
            JSON.stringify(witnessToWire(updated)),
            this.logId,
            updated.witnessId,
            String(updated.checkpointSize),
            expectedAttempts,
          ],
        );
        if ((result as { affectedRows: number }).affectedRows !== 1)
          throw new CllError("contention", "witness CAS failed");
      }),
    );
  }

  public close(): Promise<void> {
    if (held().some((item) => item.store === this))
      return Promise.reject(insideTransaction());
    // Idempotent and safe under concurrent calls: the first call admits no new
    // operations and starts a single drain-then-end sequence; every caller
    // awaits that same promise, so no caller returns before the pool is
    // actually closed.
    if (this.closing === undefined) {
      // Admit no new operations, then drain the ones already registered (they
      // may still be awaiting a pooled connection) before ending the pool, so
      // mysql2 does not reject their queued acquisition during teardown.
      this.closed = true;
      this.closing = (async (): Promise<void> => {
        // allSettled snapshots the iterable synchronously, so operations that
        // remove themselves on settle cannot escape this drain.
        await Promise.allSettled(this.inFlight);
        await this.pool.end();
      })();
    }
    return this.closing;
  }
}

/**
 * Leaves `connection` outside a transaction and keeps it there after a COMMIT:
 * a server default of `completion_type=CHAIN` would open the next one, in
 * which `SET TRANSACTION` is refused.
 */
async function endChaining(connection: PoolConnection): Promise<void> {
  await connection.query("SET SESSION completion_type='NO_CHAIN'");
  await connection.rollback();
}

/** Reports MySQL lock conflicts as `contention`. */
async function classified<T>(operation: () => Promise<T>): Promise<T> {
  try {
    return await operation();
  } catch (error) {
    if (contentionErrors.has((error as { errno?: unknown }).errno))
      throw new CllError("contention", "MySQL contention", { cause: error });
    throw error;
  }
}
