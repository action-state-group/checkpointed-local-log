import { realpathSync } from "node:fs";
import type Database from "better-sqlite3";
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

// Guards the logs in the mmr-profile-01 leaf format, which their stored state
// names. A release that knows only the older leaf rewrites the state without
// the name; refusing that keeps it from signing a checkpoint over leaves of
// both formats. The first such log's commit creates it. The hex is the bytes of
// "leaf":"mmr-profile-01", which hold in any database encoding.
const LEAF_TRIGGER = `CREATE TRIGGER IF NOT EXISTS cll_meta_leaf BEFORE UPDATE OF state ON cll_meta
WHEN instr(CAST(OLD.state AS BLOB),x'226c656166223a226d6d722d70726f66696c652d303122')>0 AND instr(CAST(NEW.state AS BLOB),x'226c656166223a226d6d722d70726f66696c652d303122')=0
BEGIN SELECT RAISE(ABORT,'log is in the mmr-profile-01 leaf format: this checkpointed-local-log release cannot write it'); END`;

const Driver = requireBackend<typeof Database>(
  "sqlite",
  "better-sqlite3",
  "better-sqlite3@13",
);

/** What this process's handles on one database file share. */
interface SharedLock {
  /** Settles when the open transaction ends; set while one is open. */
  transaction: Promise<void> | undefined;
  references: number;
}

interface SqliteEntryRow {
  readonly seq: number;
  readonly value: Buffer;
  readonly appended_at: string;
}

/** SQLite backend with WAL durability and log-scoped transactions. */
export class SqliteStore
  implements CllBackend, EntryCounter, TransactionStore<Database.Database>
{
  /** A new log gets the mmr-profile-01 leaf when its runner names no format. */
  public readonly defaultsToMmr01 = true;
  private static memories = 0;
  private static readonly locks = new Map<string, SharedLock>();
  /** Settles when this handle's open transaction ends. */
  private own: Promise<void> | undefined;
  private readonly inFlight = new Set<Promise<unknown>>();
  private closed = false;
  private closing: Promise<void> | undefined;
  /** A transaction that could not be rolled back still uses the connection. */
  private broken = false;

  private constructor(
    private readonly db: Database.Database,
    private readonly logId: string,
    private readonly lockKey: string,
    private readonly sharedLock: SharedLock,
  ) {}

  public static open(
    path: string,
    logId = "default",
    options: SqlOpenOptions = {},
  ): SqliteStore {
    validateIdentifier(logId);
    const validate = options.validate !== false;
    const db = new Driver(path, { fileMustExist: !validate });
    try {
      db.pragma("foreign_keys = ON");
      db.pragma("busy_timeout = 5000");
      // A returned commit survives power loss; WAL defaults to NORMAL here.
      db.pragma("synchronous = FULL");
      // The driver trims the file name, so the lock key does too.
      const file = path.trim();
      SqliteStore.refuseOtherHash(db, logId);
      if (!validate) SqliteStore.requireLog(db, logId);
      else if (!SqliteStore.writeLocked(db, file)) {
        db.pragma("journal_mode = WAL");
        SqliteStore.provision(db, logId);
      }
      // Provisioning would block the very transaction that holds the lock.
      else if (!SqliteStore.hasLog(db, logId))
        throw new CllError(
          "contention",
          "a transaction in this process holds the database's write lock",
        );
      return SqliteStore.attach(db, file, logId, validate);
    } catch (error) {
      db.close();
      throw error;
    }
  }

  private static writeLocked(db: Database.Database, path: string): boolean {
    if (db.memory) return false;
    const lock = SqliteStore.locks.get(realpathSync(path));
    return lock?.transaction !== undefined;
  }

  /**
   * A SHA-384 log lives in the cll384_* tables, which this library does not
   * read: refuse it before anything is created or written. An ID that also
   * has a cll_meta row is the SHA-256 log, handled as ever.
   */
  private static refuseOtherHash(db: Database.Database, logId: string): void {
    const exists = (table: string): boolean =>
      db
        .prepare("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?")
        .get(table) !== undefined;
    if (!exists("cll384_meta")) return;
    const has = (table: string): boolean =>
      db.prepare(`SELECT 1 FROM ${table} WHERE log_id=?`).get(logId) !==
      undefined;
    if (has("cll384_meta") && !(exists("cll_meta") && has("cll_meta")))
      throw new CllError(
        "unsupported",
        `log ${logId} is a sha384 log; this library handles only sha256 logs`,
      );
  }

  private static requireLog(db: Database.Database, logId: string): void {
    if (!SqliteStore.hasLog(db, logId))
      throw new CllError("corrupt", "missing CLL metadata");
  }

  private static hasLog(db: Database.Database, logId: string): boolean {
    let found: unknown;
    try {
      found = db
        .prepare("SELECT 1 AS present FROM cll_meta WHERE log_id=?")
        .get(logId);
    } catch (error) {
      if (!(error as Error).message.startsWith("no such table")) throw error;
    }
    return found !== undefined;
  }

  private static provision(db: Database.Database, logId: string): void {
    classified(() => {
      db.exec(`
      CREATE TABLE IF NOT EXISTS cll_meta (
        log_id TEXT PRIMARY KEY,
        state BLOB NOT NULL
      );
      CREATE TABLE IF NOT EXISTS cll_entries (
        log_id TEXT NOT NULL,
        seq INTEGER NOT NULL,
        value BLOB NOT NULL,
        appended_at TEXT NOT NULL,
        PRIMARY KEY(log_id, seq),
        UNIQUE(log_id, value)
      );
      CREATE TABLE IF NOT EXISTS cll_nodes (
        log_id TEXT NOT NULL,
        position INTEGER NOT NULL,
        node BLOB NOT NULL,
        PRIMARY KEY(log_id, position)
      );
      CREATE TABLE IF NOT EXISTS cll_witnesses (
        log_id TEXT NOT NULL,
        witness_id TEXT NOT NULL,
        checkpoint_size TEXT NOT NULL,
        attempts INTEGER NOT NULL,
        witness BLOB NOT NULL,
        PRIMARY KEY(log_id, witness_id, checkpoint_size)
      );
    `);
      const empty = cllToWire({
        size: 0n,
        nodes: [],
        indexedSeq: 0n,
        witnesses: [],
      });
      db.prepare(
        "INSERT OR IGNORE INTO cll_meta(log_id,state) VALUES(?,?)",
      ).run(logId, JSON.stringify(empty));
    });
  }

  private static attach(
    db: Database.Database,
    path: string,
    logId: string,
    validate: boolean,
  ): SqliteStore {
    // An in-memory database is private to its connection.
    const lockKey = db.memory
      ? `\0${SqliteStore.memories++}`
      : realpathSync(path);
    let sharedLock = SqliteStore.locks.get(lockKey);
    if (sharedLock === undefined) {
      sharedLock = { transaction: undefined, references: 0 };
      SqliteStore.locks.set(lockKey, sharedLock);
    }
    sharedLock.references += 1;
    const backend = new SqliteStore(db, logId, lockKey, sharedLock);
    try {
      if (validate)
        backend.runTransaction("BEGIN", () => {
          backend.validateEntries();
          backend.loadCllDirect();
        });
      return backend;
    } catch (error) {
      sharedLock.references -= 1;
      if (sharedLock.references === 0) SqliteStore.locks.delete(lockKey);
      throw error;
    }
  }

  private ensureOpen(): void {
    if (this.closed || this.broken)
      throw new CllError("closed", "backend is closed");
  }

  private runTransaction<T>(
    begin: "BEGIN" | "BEGIN IMMEDIATE",
    operation: () => T,
  ): T {
    this.db.exec(begin);
    try {
      const result = operation();
      this.db.exec("COMMIT");
      return result;
    } catch (error) {
      if (this.db.inTransaction) this.db.exec("ROLLBACK");
      throw error;
    }
  }

  /**
   * Runs `operation` once no transaction is in its way: for a read, one on
   * this handle; for a write, any on this database in this process. Nothing
   * else waits, because every other operation is synchronous.
   */
  private async exclusive<T>(
    write: boolean,
    operation: () => T | Promise<T>,
  ): Promise<T> {
    this.ensureOpen();
    if (this.closing !== undefined)
      throw new CllError("closed", "backend is closed");
    // Waiting for a transaction from inside its own callback never ends.
    const inside = held();
    if (inside.some((item) => item.store === this)) throw insideTransaction();
    if (write && inside.some((item) => item.database === this.lockKey))
      throw new CllError(
        "contention",
        "the enclosing transaction holds the database's write lock",
      );
    const run = async (): Promise<T> => {
      const blocker = (): Promise<void> | undefined =>
        write ? this.sharedLock.transaction : this.own;
      // Yield first, so a call never runs before its caller continues. No
      // await may follow the last look at the blocker.
      await undefined;
      while (blocker() !== undefined) await blocker();
      this.ensureOpen();
      return operation();
    };
    const result = run();
    this.inFlight.add(result);
    const cleanup = (): void => {
      this.inFlight.delete(result);
    };
    void result.then(cleanup, cleanup);
    return result;
  }

  private read<T>(operation: () => T): Promise<T> {
    return this.exclusive(false, () =>
      classified(() => this.runTransaction("BEGIN", operation)),
    );
  }

  private write<T>(operation: () => T): Promise<T> {
    return this.exclusive(true, () =>
      classified(() =>
        this.runTransaction("BEGIN IMMEDIATE", () => {
          SqliteStore.requireLog(this.db, this.logId);
          return operation();
        }),
      ),
    );
  }

  /** `BEGIN IMMEDIATE`, so the write lock is held before any read. */
  public transaction<T>(
    run: (transaction: CllTransaction<Database.Database>) => Promise<T>,
  ): Promise<T> {
    return this.exclusive(true, async () => {
      let release!: () => void;
      const ended = new Promise<void>((resolve) => {
        release = resolve;
      });
      this.own = this.sharedLock.transaction = ended;
      try {
        return await this.runOpenTransaction(run);
      } finally {
        this.own = this.sharedLock.transaction = undefined;
        release();
      }
    });
  }

  private async runOpenTransaction<T>(
    run: (transaction: CllTransaction<Database.Database>) => Promise<T>,
  ): Promise<T> {
    const transaction = new SqlTransaction(this.db, {
      append: async (input) => classified(() => this.appendDirect(input)),
      commitCll: async (expectedSize, expectedCheckpoint, next) =>
        classified(() =>
          this.commitCllDirect(expectedSize, expectedCheckpoint, next),
        ),
      active: async () => this.db.inTransaction,
    });
    const item: Held = { store: this, database: this.lockKey, done: false };
    classified(() => this.db.exec("BEGIN IMMEDIATE"));
    try {
      classified(() => SqliteStore.requireLog(this.db, this.logId));
      let result: T;
      try {
        result = await runHeld(item, () => run(transaction));
      } finally {
        await transaction.settle();
      }
      await transaction.check();
      classified(() => this.db.exec("COMMIT"));
      return result;
    } finally {
      item.done = true;
      this.rollback();
    }
  }

  /** Never throws, so the failure that ended the transaction survives. */
  private rollback(): void {
    if (!this.db.inTransaction) return;
    try {
      this.db.exec("ROLLBACK");
    } catch {
      // The driver refuses while an iterator of the caller's is open.
      this.broken = true;
    }
  }

  private validateEntries(): void {
    const rows = this.db
      .prepare(
        "SELECT seq,value,appended_at FROM cll_entries WHERE log_id=? ORDER BY seq",
      )
      .all(this.logId) as SqliteEntryRow[];
    rows.forEach((row, index) => {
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
  }

  private loadCllDirect(): CllState {
    const metadata = this.db
      .prepare("SELECT state FROM cll_meta WHERE log_id=?")
      .get(this.logId) as { state: Buffer | string } | undefined;
    if (metadata === undefined)
      throw new CllError("corrupt", "missing CLL metadata");
    const nodes = this.db
      .prepare(
        "SELECT position,node FROM cll_nodes WHERE log_id=? ORDER BY position",
      )
      .all(this.logId) as Array<{ position: number; node: Buffer }>;
    const witnesses = this.db
      .prepare(
        "SELECT witness_id AS witnessId,checkpoint_size AS checkpointSize,attempts,witness FROM cll_witnesses WHERE log_id=? ORDER BY checkpoint_size,witness_id",
      )
      .all(this.logId) as SqlWitnessRow[];
    return cllFromSqlRows(
      metadata.state,
      nodes.map(
        (row): SqlNodeRow => ({
          position: row.position,
          node: row.node,
        }),
      ),
      witnesses,
    );
  }

  private witnessRows(witnessId?: string): SqlWitnessRow[] {
    const rows =
      witnessId === undefined
        ? this.db
            .prepare(
              "SELECT witness_id AS witnessId,checkpoint_size AS checkpointSize,attempts,witness FROM cll_witnesses WHERE log_id=? ORDER BY checkpoint_size,witness_id",
            )
            .all(this.logId)
        : this.db
            .prepare(
              "SELECT witness_id AS witnessId,checkpoint_size AS checkpointSize,attempts,witness FROM cll_witnesses WHERE log_id=? AND witness_id=? ORDER BY checkpoint_size,witness_id",
            )
            .all(this.logId, witnessId);
    return rows as SqlWitnessRow[];
  }

  /**
   * Reports a row holding `value`'s bytes as TEXT. A lookup by BLOB does not
   * match it, so an append would store the identity a second time. The unique
   * index serves the query.
   */
  private refuseTextValue(value: Uint8Array): void {
    const found = this.db
      .prepare(
        "SELECT 1 FROM cll_entries WHERE log_id=? AND value=CAST(? AS TEXT)",
      )
      .get(this.logId, value);
    if (found !== undefined)
      throw new CllError("corrupt", "stored entry value is not binary");
  }

  public append(input: AppendInput): Promise<AppendResult> {
    return this.write(() => this.appendDirect(input));
  }

  private appendDirect(input: AppendInput): AppendResult {
    validateAppendInput(input);
    this.refuseTextValue(input.value);
    const current = this.db
      .prepare(
        "SELECT seq,value,appended_at FROM cll_entries WHERE log_id=? AND value=?",
      )
      .get(this.logId, input.value) as SqliteEntryRow | undefined;
    if (current !== undefined)
      return {
        entry: entryFromSqlRow({
          seq: current.seq,
          value: current.value,
          appendedAt: current.appended_at,
        }),
        outcome: "idempotent",
      };
    const row = this.db
      .prepare("SELECT MAX(seq) AS maximum FROM cll_entries WHERE log_id=?")
      .get(this.logId) as { maximum: number | null };
    const seq = countFromMaximum(row.maximum) + 1n;
    if (seq > BigInt(Number.MAX_SAFE_INTEGER))
      throw new CllError("invalid", "entry sequence exceeds portable range");
    const entry: CllEntry = {
      seq,
      value: Uint8Array.from(input.value),
      appendedAt: new Date(Math.trunc(input.appendedAt.valueOf())),
    };
    const wire = entryToWire(entry);
    this.db
      .prepare(
        "INSERT INTO cll_entries(log_id,seq,value,appended_at) VALUES(?,?,?,?)",
      )
      .run(this.logId, Number(seq), entry.value, wire.appendedAt);
    return { entry, outcome: "inserted" };
  }

  public getEntry(value: Uint8Array): Promise<CllEntry> {
    return this.read(() => {
      validateEntryValue(value);
      this.refuseTextValue(value);
      const row = this.db
        .prepare(
          "SELECT seq,value,appended_at FROM cll_entries WHERE log_id=? AND value=?",
        )
        .get(this.logId, value) as SqliteEntryRow | undefined;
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
    return this.read(() => {
      const row = this.db
        .prepare("SELECT MAX(seq) AS maximum FROM cll_entries WHERE log_id=?")
        .get(this.logId) as { maximum: number | bigint | null };
      return countFromMaximum(row.maximum);
    });
  }

  public scanEntries(
    afterSeq: bigint,
    limit: number,
  ): Promise<readonly CllEntry[]> {
    return this.read(() => {
      validateEntryScan(afterSeq, limit);
      const rows = this.db
        .prepare(
          "SELECT seq,value,appended_at FROM cll_entries WHERE log_id=? AND seq>? ORDER BY seq LIMIT ?",
        )
        .all(this.logId, Number(afterSeq), limit) as SqliteEntryRow[];
      return rows.map((row) =>
        entryFromSqlRow({
          seq: row.seq,
          value: row.value,
          appendedAt: row.appended_at,
        }),
      );
    });
  }

  public loadCll(): Promise<CllState> {
    return this.read(() => this.loadCllDirect());
  }

  public commitCll(
    expectedSize: bigint,
    expectedCheckpoint: Uint8Array | undefined,
    next: CllState,
  ): Promise<void> {
    return this.write(() =>
      this.commitCllDirect(expectedSize, expectedCheckpoint, next),
    );
  }

  private commitCllDirect(
    expectedSize: bigint,
    expectedCheckpoint: Uint8Array | undefined,
    next: CllState,
  ): void {
    const current = this.loadCllDirect();
    const updated = applyCll(current, expectedSize, expectedCheckpoint, next);
    const first = this.db
      .prepare("SELECT value FROM cll_entries WHERE log_id=? AND seq=1")
      .get(this.logId) as { value: Uint8Array } | undefined;
    const newer = inNewerLeafFormat(updated.nodes, first?.value);
    if (newer) this.db.exec(LEAF_TRIGGER);
    const metadata = {
      ...cllToWire({ ...updated, nodes: [], witnesses: [] }),
      ...(newer ? { leaf: "mmr-profile-01" } : {}),
    };
    const state = JSON.stringify(metadata);
    // A marked state is stored as bytes, which LEAF_TRIGGER compares; text
    // would be in the database's encoding. An older log's stays text.
    this.db
      .prepare("UPDATE cll_meta SET state=? WHERE log_id=?")
      .run(newer ? Buffer.from(state) : state, this.logId);
    const nodeInsert = this.db.prepare(
      "INSERT INTO cll_nodes(log_id,position,node) VALUES(?,?,?)",
    );
    for (
      let position = current.nodes.length;
      position < updated.nodes.length;
      position += 1
    )
      nodeInsert.run(this.logId, position, updated.nodes[position]!);
    const witnessInsert = this.db.prepare(
      "INSERT INTO cll_witnesses(log_id,witness_id,checkpoint_size,attempts,witness) VALUES(?,?,?,?,?)",
    );
    for (const witness of addedWitnesses(current.witnesses, updated.witnesses))
      witnessInsert.run(
        this.logId,
        witness.witnessId,
        String(witness.checkpointSize),
        witness.attempts,
        JSON.stringify(witnessToWire(witness)),
      );
  }

  public pendingWitnesses(
    now: Date,
    limit: number,
  ): Promise<readonly WitnessState[]> {
    return this.read(() => {
      // The arguments are checked before the stored rows are read.
      selectPendingWitnesses([], now, limit);
      return selectPendingWitnesses(
        this.witnessRows().map(witnessFromSqlRow),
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
    return this.read(() => {
      checkPendingWitnessesFor(witnessId, now, limit);
      return selectPendingWitnessesFor(
        this.witnessRows(witnessId).map(witnessFromSqlRow),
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
    return this.read(() => {
      validateWitnessKey(witnessId, checkpointSize);
      const row = this.db
        .prepare(
          "SELECT witness_id AS witnessId,checkpoint_size AS checkpointSize,attempts,witness FROM cll_witnesses WHERE log_id=? AND witness_id=? AND checkpoint_size=?",
        )
        .get(this.logId, witnessId, String(checkpointSize)) as
        | SqlWitnessRow
        | undefined;
      return row === undefined ? undefined : witnessFromSqlRow(row);
    });
  }

  public commitWitness(
    expectedAttempts: number,
    next: WitnessState,
  ): Promise<void> {
    return this.write(() => {
      validateWitness(next);
      const row = this.db
        .prepare(
          "SELECT witness_id AS witnessId,checkpoint_size AS checkpointSize,attempts,witness FROM cll_witnesses WHERE log_id=? AND witness_id=? AND checkpoint_size=?",
        )
        .get(this.logId, next.witnessId, String(next.checkpointSize)) as
        | SqlWitnessRow
        | undefined;
      if (row === undefined)
        throw new CllError("contention", "witness state changed");
      const updated = applyWitness(
        witnessFromSqlRow(row),
        expectedAttempts,
        next,
      );
      const result = this.db
        .prepare(
          "UPDATE cll_witnesses SET attempts=?,witness=? WHERE log_id=? AND witness_id=? AND checkpoint_size=? AND attempts=?",
        )
        .run(
          updated.attempts,
          JSON.stringify(witnessToWire(updated)),
          this.logId,
          updated.witnessId,
          String(updated.checkpointSize),
          expectedAttempts,
        );
      if (result.changes !== 1)
        throw new CllError("contention", "witness CAS failed");
    });
  }

  /** Waits for the operations already admitted. */
  public close(): Promise<void> {
    if (this.closed) return Promise.resolve();
    const inside = held();
    if (inside.some((item) => item.store === this))
      return Promise.reject(insideTransaction());
    // Inside another handle's transaction, an operation waiting here may wait
    // for that transaction, so close at once: the operation fails `closed`.
    if (inside.some((item) => item.database === this.lockKey))
      return Promise.resolve().then(() => this.release());
    this.closing ??= Promise.allSettled(this.inFlight).then(() =>
      this.release(),
    );
    return this.closing;
  }

  private release(): void {
    if (this.closed) return;
    try {
      this.db.close();
    } catch (error) {
      this.closing = undefined;
      throw error;
    }
    this.closed = true;
    this.sharedLock.references -= 1;
    if (this.sharedLock.references === 0)
      SqliteStore.locks.delete(this.lockKey);
  }
}

/** Reports a busy or locked database as `contention`. */
function classified<T>(operation: () => T): T {
  try {
    return operation();
  } catch (error) {
    const code = (error as { code?: unknown }).code;
    if (typeof code === "string" && /^SQLITE_(BUSY|LOCKED)/u.test(code))
      throw new CllError("contention", "SQLite database is busy", {
        cause: error,
      });
    throw error;
  }
}
