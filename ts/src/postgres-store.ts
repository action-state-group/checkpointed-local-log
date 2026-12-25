import type { Pool, PoolClient, PoolConfig } from "pg";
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

const pg = requireBackend<typeof import("pg")>("postgres", "pg", "pg@8");

/** Serialization failure, deadlock, lock timeout. */
const contentionErrors: ReadonlySet<unknown> = new Set([
  "40001",
  "40P01",
  "55P03",
]);
/** A missing table or column. */
const shapeErrors: ReadonlySet<unknown> = new Set(["42P01", "42703"]);
const readCommitted = "BEGIN ISOLATION LEVEL READ COMMITTED";
const snapshot = "BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY";
/** Bounds one transaction's lock waits, unless the session already does. */
const lockTimeout =
  "SELECT set_config('lock_timeout','50s',true) WHERE current_setting('lock_timeout')='0'";
/** The advisory lock every language's `init` holds over the table checks. */
const schemaLock = 1668050015;

/** The shared PostgreSQL DDL (docs/backend-contract.md, "Relational schema"). */
const schema: readonly string[] = [
  `CREATE TABLE IF NOT EXISTS cll_meta (
  log_id VARCHAR(191) PRIMARY KEY,
  state BYTEA NOT NULL
)`,
  `CREATE TABLE IF NOT EXISTS cll_entries (
  log_id VARCHAR(191) NOT NULL,
  seq BIGINT NOT NULL,
  value BYTEA NOT NULL,
  appended_at VARCHAR(32) NOT NULL,
  PRIMARY KEY(log_id, seq),
  UNIQUE(log_id, value)
)`,
  `CREATE TABLE IF NOT EXISTS cll_nodes (
  log_id VARCHAR(191) NOT NULL,
  position BIGINT NOT NULL,
  node BYTEA NOT NULL,
  PRIMARY KEY(log_id, position)
)`,
  `CREATE TABLE IF NOT EXISTS cll_witnesses (
  log_id VARCHAR(191) NOT NULL,
  witness_id VARCHAR(191) NOT NULL,
  checkpoint_size VARCHAR(32) NOT NULL,
  attempts BIGINT NOT NULL,
  witness BYTEA NOT NULL,
  PRIMARY KEY(log_id, witness_id, checkpoint_size)
)`,
];

interface PostgresEntryRow {
  readonly seq: string;
  readonly value: Buffer;
  readonly appended_at: string;
}

const entryFromRow = (row: PostgresEntryRow): CllEntry =>
  entryFromSqlRow({
    seq: row.seq,
    value: row.value,
    appendedAt: row.appended_at,
  });

/**
 * How many `cll_*` tables the search path resolves. A view has no row to lock
 * and PostgreSQL empties an unlogged table after a crash, so either is
 * `corrupt`, as are tables in different schemas, where two search paths would
 * lock different rows.
 */
async function checkSchema(query: Pool | PoolClient): Promise<number> {
  const { rows } = await query.query(
    "SELECT t.name,c.relkind::text AS kind,c.relpersistence::text AS persistence,c.relnamespace::text AS namespace" +
      " FROM (VALUES ('cll_meta'),('cll_entries'),('cll_nodes'),('cll_witnesses')) AS t(name)" +
      " JOIN pg_catalog.pg_class c ON c.oid=to_regclass(t.name)",
  );
  const found = rows as {
    name: string;
    kind: string;
    persistence: string;
    namespace: string;
  }[];
  if (new Set(found.map((row) => row.namespace)).size > 1)
    throw new CllError("corrupt", "the CLL tables are in different schemas");
  for (const row of found)
    if (row.kind !== "r" || row.persistence !== "p")
      throw new CllError(
        "corrupt",
        `${row.name} is not an ordinary logged table`,
      );
  return rows.length;
}

/**
 * PostgreSQL backend with one log-scoped metadata row lock per write, taken at
 * `READ COMMITTED` before the write reads.
 */
export class PostgresStore
  implements CllBackend, EntryCounter, TransactionStore<PoolClient>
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
  // pool. This prevents pg from rejecting a queued connection acquisition
  // when the pool is torn down under an operation that already passed
  // ensureOpen. It is not a serialization gate: registered operations still run
  // concurrently, so reads do not block one another.
  private readonly inFlight = new Set<Promise<unknown>>();

  private constructor(
    private readonly pool: Pool,
    private readonly logId: string,
  ) {}

  /**
   * Opens a log from a `postgresql://` URL or pool options. By default it
   * creates the tables and the log's metadata first, then validates the stored
   * state; `{ validate: false }` writes nothing and checks only the tables and
   * the metadata row.
   */
  public static async open(
    options: PoolConfig | string,
    logId = "default",
    openOptions: SqlOpenOptions = {},
  ): Promise<PostgresStore> {
    validateIdentifier(logId);
    const pool = new pg.Pool(
      typeof options === "string" ? { connectionString: options } : options,
    );
    // The pool drops an idle client whose connection broke; without a listener
    // the event ends the process.
    pool.on("error", () => {});
    try {
      const backend = new PostgresStore(pool, logId);
      await backend.refuseOtherHash();
      if (openOptions.validate === false) await backend.requireLog();
      else {
        await backend.provision();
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
  private async refuseOtherHash(
    queryable: Pool | PoolClient = this.pool,
  ): Promise<void> {
    const has = async (table: string): Promise<boolean> => {
      const found = await queryable.query(
        "SELECT to_regclass($1)::text AS name",
        [table],
      );
      if ((found.rows[0] as { name: string | null }).name === null)
        return false;
      const { rows } = await queryable.query(
        `SELECT 1 FROM ${table} WHERE log_id=$1`,
        [this.logId],
      );
      return rows.length > 0;
    };
    if ((await has("cll384_meta")) && !(await has("cll_meta")))
      throw new CllError(
        "unsupported",
        `log ${this.logId} is a sha384 log; this library handles only sha256 logs`,
      );
  }

  private async requireLog(): Promise<void> {
    if ((await checkSchema(this.pool)) !== schema.length)
      throw new CllError("corrupt", "missing CLL tables");
    const { rows } = await this.pool.query(
      "SELECT 1 FROM cll_meta WHERE log_id=$1",
      [this.logId],
    );
    if (rows.length === 0)
      throw new CllError("corrupt", "missing CLL metadata");
  }

  /**
   * Creates all four tables or none: PostgreSQL DDL is transactional, so a
   * database holding only some of them is damaged.
   */
  private async provision(): Promise<void> {
    await this.withClient(readCommitted, async (client) => {
      await client.query(lockTimeout);
      await client.query("SELECT pg_advisory_xact_lock($1)", [schemaLock]);
      // Checked again under the lock every language's init takes, so two
      // initializers cannot give one ID both hashes.
      await this.refuseOtherHash(client);
      const found = await checkSchema(client);
      if (found === 0)
        for (const statement of schema) await client.query(statement);
      else if (found !== schema.length)
        throw new CllError("corrupt", `only ${found} of the CLL tables exist`);
      const empty = cllToWire({
        size: 0n,
        nodes: [],
        indexedSeq: 0n,
        witnesses: [],
      });
      await client.query(
        "INSERT INTO cll_meta(log_id,state) VALUES($1,$2) ON CONFLICT DO NOTHING",
        [this.logId, Buffer.from(JSON.stringify(empty))],
      );
    });
  }

  private ensureOpen(): void {
    if (this.closed) throw new CllError("closed", "backend is closed");
  }

  /**
   * A pooled client. A connection lost while it is checked out is reported by
   * the next query; without a listener its `error` event ends the process.
   */
  private async client(): Promise<{
    client: PoolClient;
    release: (destroy: boolean) => void;
  }> {
    const client = await this.pool.connect();
    const ignore = (): void => {};
    client.on("error", ignore);
    return {
      client,
      release: (destroy) => {
        client.removeListener("error", ignore);
        client.release(destroy);
      },
    };
  }

  private async withClient<T>(
    begin: string,
    operation: (client: PoolClient) => Promise<T>,
  ): Promise<T> {
    const { client, release } = await this.client();
    let destroy = false;
    try {
      return await classified(async () => {
        await client.query(begin);
        const result = await operation(client);
        await client.query("COMMIT");
        return result;
      });
    } catch (error) {
      // A rollback that fails must not hide the cause; dropping the
      // connection makes the server roll back.
      await client.query("ROLLBACK").catch(() => {
        destroy = true;
      });
      throw error;
    } finally {
      release(destroy);
    }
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
    operation: (client: PoolClient) => Promise<T>,
  ): Promise<T> {
    return this.track(() => this.withClient(snapshot, operation));
  }

  /**
   * A `READ COMMITTED` transaction that locks the log's row before `operation`
   * reads. `validate`, which checks the arguments alone, runs first.
   */
  private write<T>(
    validate: () => void,
    operation: (client: PoolClient) => Promise<T>,
  ): Promise<T> {
    return this.track(async () => {
      validate();
      return this.withClient(readCommitted, async (client) => {
        await this.lockLog(client);
        return operation(client);
      });
    });
  }

  private async lockLog(client: PoolClient): Promise<void> {
    await client.query(lockTimeout);
    const { rows } = await client.query(
      "SELECT 1 FROM cll_meta WHERE log_id=$1 FOR UPDATE",
      [this.logId],
    );
    if (rows.length !== 1)
      throw new CllError("corrupt", "missing CLL metadata");
  }

  /** `READ COMMITTED`, with the log's `cll_meta` row locked before any read. */
  public async transaction<T>(
    run: (transaction: CllTransaction<PoolClient>) => Promise<T>,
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
    run: (transaction: CllTransaction<PoolClient>) => Promise<T>,
  ): Promise<T> {
    const { client, release } = await this.client();
    const item: Held = { store: this, database: "", done: false };
    let committed = false;
    try {
      await classified(async () => {
        await client.query(readCommitted);
        await this.lockLog(client);
      });
      const transaction = new SqlTransaction(client, {
        append: (input) =>
          classified(async () => {
            validateAppendInput(input);
            return this.appendDirect(client, input);
          }),
        commitCll: (expectedSize, expectedCheckpoint, next) =>
          classified(() =>
            this.commitCllDirect(
              client,
              expectedSize,
              expectedCheckpoint,
              next,
            ),
          ),
        // PostgreSQL answers COMMIT in a failed transaction by rolling back
        // without an error. A savepoint fails in one, and outside one.
        // Releasing it leaves an application savepoint of that name in place.
        active: () =>
          classified(async () => {
            try {
              await client.query(
                "SAVEPOINT cll_probe; RELEASE SAVEPOINT cll_probe",
              );
              return true;
            } catch (error) {
              const { code } = error as { code?: unknown };
              if (code === "25P01" || code === "25P02") return false;
              throw error;
            }
          }),
      });
      let result: T;
      try {
        result = await runHeld(item, () => run(transaction));
      } finally {
        await transaction.settle();
      }
      await transaction.check();
      await classified(async () => {
        await client.query("COMMIT");
      });
      committed = true;
      return result;
    } finally {
      item.done = true;
      let destroy = false;
      if (!committed)
        await client.query("ROLLBACK").catch(() => {
          destroy = true;
        });
      release(destroy);
    }
  }

  private async validateSnapshot(): Promise<void> {
    await this.withClient(snapshot, async (connection) => {
      const { rows } = await connection.query(
        "SELECT seq::text AS seq,value,appended_at FROM cll_entries WHERE log_id=$1 ORDER BY seq",
        [this.logId],
      );
      (rows as PostgresEntryRow[]).forEach((row, index) => {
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

  private async loadCllDirect(query: Pool | PoolClient): Promise<CllState> {
    const { rows: metadataRows } = await query.query(
      "SELECT state FROM cll_meta WHERE log_id=$1",
      [this.logId],
    );
    const metadata = (metadataRows as Array<{ state: Buffer }>)[0];
    if (metadata === undefined)
      throw new CllError("corrupt", "missing CLL metadata");
    const { rows: nodeRows } = await query.query(
      "SELECT position::text AS position,node FROM cll_nodes WHERE log_id=$1 ORDER BY position",
      [this.logId],
    );
    return cllFromSqlRows(
      metadata.state,
      nodeRows as SqlNodeRow[],
      await this.witnessRows(query),
    );
  }

  private async witnessRows(
    query: Pool | PoolClient,
    witnessId?: string,
    checkpointSize?: bigint,
  ): Promise<SqlWitnessRow[]> {
    const filters = ["log_id=$1"];
    const values = [this.logId];
    if (witnessId !== undefined) {
      values.push(witnessId);
      filters.push("witness_id=$2");
    }
    if (checkpointSize !== undefined) {
      values.push(String(checkpointSize));
      filters.push("checkpoint_size=$3");
    }
    const { rows } = await query.query(
      `SELECT witness_id AS "witnessId",checkpoint_size AS "checkpointSize",attempts::text AS attempts,witness FROM cll_witnesses WHERE ${filters.join(" AND ")} ORDER BY checkpoint_size,witness_id`,
      values,
    );
    // The column is a BIGINT, wider than the contract's attempts.
    return (rows as Array<SqlWitnessRow & { attempts: string }>).map((row) => {
      const attempts = Number(row.attempts);
      if (attempts < 0 || attempts > 0xffffffff)
        throw new CllError(
          "corrupt",
          "stored witness attempts is out of range",
        );
      return { ...row, attempts };
    });
  }

  public append(input: AppendInput): Promise<AppendResult> {
    return this.write(
      () => validateAppendInput(input),
      (connection) => this.appendDirect(connection, input),
    );
  }

  /** Appends validated input under the log's row lock. */
  private async appendDirect(
    connection: PoolClient,
    input: AppendInput,
  ): Promise<AppendResult> {
    const { rows: currentRows } = await connection.query(
      "SELECT seq::text AS seq,value,appended_at FROM cll_entries WHERE log_id=$1 AND value=$2",
      [this.logId, Buffer.from(input.value)],
    );
    const current = (currentRows as PostgresEntryRow[])[0];
    if (current !== undefined)
      return { entry: entryFromRow(current), outcome: "idempotent" };
    const seq = (await this.lastSeq(connection)) + 1n;
    if (seq > BigInt(Number.MAX_SAFE_INTEGER))
      throw new CllError("invalid", "entry sequence exceeds portable range");
    const entry: CllEntry = {
      seq,
      value: Uint8Array.from(input.value),
      appendedAt: new Date(Math.trunc(input.appendedAt.valueOf())),
    };
    const wire = entryToWire(entry);
    await connection.query(
      "INSERT INTO cll_entries(log_id,seq,value,appended_at) VALUES($1,$2,$3,$4)",
      [this.logId, String(seq), Buffer.from(entry.value), wire.appendedAt],
    );
    return { entry, outcome: "inserted" };
  }

  private async lastSeq(query: Pool | PoolClient): Promise<bigint> {
    const { rows } = await query.query(
      "SELECT MAX(seq)::text AS maximum FROM cll_entries WHERE log_id=$1",
      [this.logId],
    );
    return countFromMaximum(
      (rows as Array<{ maximum: string | null }>)[0]?.maximum ?? null,
    );
  }

  public getEntry(value: Uint8Array): Promise<CllEntry> {
    return this.read(async (query) => {
      validateEntryValue(value);
      const { rows } = await query.query(
        "SELECT seq::text AS seq,value,appended_at FROM cll_entries WHERE log_id=$1 AND value=$2",
        [this.logId, Buffer.from(value)],
      );
      const row = (rows as PostgresEntryRow[])[0];
      if (row === undefined) throw new CllError("not_found", "entry not found");
      return entryFromRow(row);
    });
  }

  /** Sequences are dense, so the last one is the count. */
  public entryCount(): Promise<bigint> {
    return this.read((query) => this.lastSeq(query));
  }

  public scanEntries(
    afterSeq: bigint,
    limit: number,
  ): Promise<readonly CllEntry[]> {
    return this.read(async (query) => {
      validateEntryScan(afterSeq, limit);
      const { rows } = await query.query(
        "SELECT seq::text AS seq,value,appended_at FROM cll_entries WHERE log_id=$1 AND seq>$2 ORDER BY seq LIMIT $3",
        [this.logId, String(afterSeq), limit],
      );
      return (rows as PostgresEntryRow[]).map(entryFromRow);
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
    return this.write(
      () => {},
      (connection) =>
        this.commitCllDirect(
          connection,
          expectedSize,
          expectedCheckpoint,
          next,
        ),
    );
  }

  private async commitCllDirect(
    connection: PoolClient,
    expectedSize: bigint,
    expectedCheckpoint: Uint8Array | undefined,
    next: CllState,
  ): Promise<void> {
    const current = await this.loadCllDirect(connection);
    const updated = applyCll(current, expectedSize, expectedCheckpoint, next);
    const { rows: firstRows } = await connection.query(
      "SELECT value FROM cll_entries WHERE log_id=$1 AND seq=1",
      [this.logId],
    );
    const first = (firstRows as Array<{ value: Buffer }>)[0];
    const header = { ...updated, nodes: [], witnesses: [] };
    const metadata = inNewerLeafFormat(updated.nodes, first?.value)
      ? guardedCllToWire(header)
      : cllToWire(header);
    await connection.query("UPDATE cll_meta SET state=$1 WHERE log_id=$2", [
      Buffer.from(JSON.stringify(metadata)),
      this.logId,
    ]);
    for (
      let position = current.nodes.length;
      position < updated.nodes.length;
      position += 1
    )
      await connection.query(
        "INSERT INTO cll_nodes(log_id,position,node) VALUES($1,$2,$3)",
        [this.logId, String(position), Buffer.from(updated.nodes[position]!)],
      );
    for (const witness of addedWitnesses(current.witnesses, updated.witnesses))
      await connection.query(
        "INSERT INTO cll_witnesses(log_id,witness_id,checkpoint_size,attempts,witness) VALUES($1,$2,$3,$4,$5)",
        [
          this.logId,
          witness.witnessId,
          String(witness.checkpointSize),
          witness.attempts,
          Buffer.from(JSON.stringify(witnessToWire(witness))),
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
      const [row] = await this.witnessRows(query, witnessId, checkpointSize);
      return row === undefined ? undefined : witnessFromSqlRow(row);
    });
  }

  public commitWitness(
    expectedAttempts: number,
    next: WitnessState,
  ): Promise<void> {
    return this.write(
      () => validateWitness(next),
      async (connection) => {
        const [row] = await this.witnessRows(
          connection,
          next.witnessId,
          next.checkpointSize,
        );
        if (row === undefined)
          throw new CllError("contention", "witness state changed");
        const updated = applyWitness(
          witnessFromSqlRow(row),
          expectedAttempts,
          next,
        );
        const { rowCount } = await connection.query(
          "UPDATE cll_witnesses SET attempts=$1,witness=$2 WHERE log_id=$3 AND witness_id=$4 AND checkpoint_size=$5 AND attempts=$6",
          [
            updated.attempts,
            Buffer.from(JSON.stringify(witnessToWire(updated))),
            this.logId,
            updated.witnessId,
            String(updated.checkpointSize),
            expectedAttempts,
          ],
        );
        if (rowCount !== 1)
          throw new CllError("contention", "witness CAS failed");
      },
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
      // pg does not reject their queued acquisition during teardown.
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

/** Reports PostgreSQL lock conflicts and a missing table. */
async function classified<T>(operation: () => Promise<T>): Promise<T> {
  try {
    return await operation();
  } catch (error) {
    const { code, table } = error as { code?: unknown; table?: unknown };
    // A duplicate key only of the log's own tables: an application's deferred
    // constraint can fail at COMMIT.
    if (
      contentionErrors.has(code) ||
      (code === "23505" && String(table).startsWith("cll_"))
    )
      throw new CllError("contention", "PostgreSQL contention", {
        cause: error,
      });
    if (shapeErrors.has(code))
      throw new CllError("corrupt", "missing or incompatible CLL table", {
        cause: error,
      });
    throw error;
  }
}
