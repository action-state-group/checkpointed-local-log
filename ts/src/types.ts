import type { KeyObject } from "node:crypto";

export const limits = Object.freeze({
  entryBytes: 32,
  witnesses: 32,
  checkpointPayload: 64 << 10,
  journalEvent: 4 << 20,
  receipt: 2 << 20,
  identifier: 191,
  reason: 4096,
  marksNames: 8,
  marksReason: 256,
  /** The marks layout this library writes; a row with 0 predates marks. */
  marksVersion: 1,
  /** Hex characters of a witness tip root: this library builds SHA-256 logs. */
  tipRootHex: 64,
  scanDefault: 100,
  scanMax: 1000,
});

export type AppendOutcome = "inserted" | "idempotent";

/** One dense, 1-based CLL entry with an opaque 32-byte value. */
export interface CllEntry {
  readonly seq: bigint;
  readonly value: Uint8Array;
  readonly appendedAt: Date;
}

export interface AppendInput {
  readonly value: Uint8Array;
  readonly appendedAt: Date;
}

export interface AppendResult {
  readonly entry: CllEntry;
  readonly outcome: AppendOutcome;
}

/** Structural signer contract accepted by checkpoint creation. */
export interface CheckpointSigningIdentity {
  readonly privateKey: KeyObject;
  readonly publicKey: Uint8Array;
}

/**
 * An ML-DSA-65 checkpoint signer, the algorithm draft -06 recommends
 * (`createMlDsa65CheckpointIdentity`). Its `kid` is the public key's SHA-256
 * COSE Key Thumbprint, so a verifier needs `publicKey` as a trusted key.
 */
export interface MlDsa65SigningIdentity {
  readonly secretKey: Uint8Array;
  readonly publicKey: Uint8Array;
}

/** A witness's tip: a tree size (0 allowed) and its root as lowercase hex. */
export interface WitnessTip {
  readonly size: bigint;
  readonly root: string;
}

/**
 * The structured delivery outcome of one witness row, beside `lastError`.
 * Every member may be left out on write; a row read back always carries
 * `version`, `names`, `httpStatus` and `reason`. `version` is stamped by the
 * store (0 reads a row that predates marks); `names` are portable identifiers
 * without duplicates (at most 8), stored sorted; `httpStatus` is 0 or
 * 100..599; `reason` is at most 256 UTF-8 bytes.
 */
export interface WitnessMarks {
  readonly version?: number;
  readonly names?: readonly string[];
  readonly httpStatus?: number;
  readonly tip?: WitnessTip;
  /** When the delivery timed out. */
  readonly timedOutAt?: Date;
  readonly reason?: string;
}

export interface WitnessState {
  readonly witnessId: string;
  readonly checkpointSize: bigint;
  readonly checkpoint: Uint8Array;
  readonly attempts: number;
  readonly nextAttemptAt: Date;
  readonly receipt?: Uint8Array;
  readonly entryHash?: string;
  readonly entryHashScheme?: "legacy";
  readonly leafIndex?: number;
  readonly treeSize?: number;
  readonly permanent: boolean;
  readonly lastError?: string;
  readonly marks?: WitnessMarks;
}

export interface CllState {
  readonly size: bigint;
  readonly nodes: readonly Uint8Array[];
  readonly indexedSeq: bigint;
  readonly firstPendingAt?: Date;
  readonly checkpoint?: Uint8Array;
  readonly checkpointSize?: bigint;
  readonly checkpointIndexedSeq?: bigint;
  readonly checkpointPeaks?: readonly Uint8Array[];
  readonly witnesses: readonly WitnessState[];
}

// The interfaces below implement the CLL backend contract in
// docs/backend-contract.md, which defines their operations, error codes and
// storage formats for every language.

export interface EntrySource {
  scanEntries(afterSeq: bigint, limit: number): Promise<readonly CllEntry[]>;
}

/**
 * Reports the number of entries in the log. Sequences are dense and 1-based,
 * so the count is also the last sequence.
 */
export interface EntryCounter {
  entryCount(): Promise<bigint>;
}

export interface EntryStore extends EntrySource {
  append(input: AppendInput): Promise<AppendResult>;
  getEntry(value: Uint8Array): Promise<CllEntry>;
}

export interface CheckpointStateStore {
  loadCll(): Promise<CllState>;
  commitCll(
    expectedSize: bigint,
    expectedCheckpoint: Uint8Array | undefined,
    next: CllState,
  ): Promise<void>;
}

export interface WitnessStateStore {
  pendingWitnesses(now: Date, limit: number): Promise<readonly WitnessState[]>;
  /**
   * `pendingWitnesses` restricted to one witness, so a witness with a long
   * backlog cannot fill the page of the others.
   */
  pendingWitnessesFor(
    witnessId: string,
    now: Date,
    limit: number,
  ): Promise<readonly WitnessState[]>;
  /** Resolves `undefined` for an absent key: the contract's `not_found`. */
  getWitness(
    witnessId: string,
    checkpointSize: bigint,
  ): Promise<WitnessState | undefined>;
  commitWitness(expectedAttempts: number, next: WitnessState): Promise<void>;
}

export interface CheckpointStore
  extends EntrySource,
    CheckpointStateStore,
    WitnessStateStore {}

/**
 * Complete generic persistence contract implemented by every backend. This is
 * the contract's `Backend`; TypeScript prefixes package-level type names with
 * `Cll`, as in `CllEntry` and `CllState`.
 */
export interface CllBackend
  extends EntryStore,
    CheckpointStateStore,
    WitnessStateStore {
  close(): Promise<void>;
}

/**
 * One database transaction that holds the log's write lock: the transaction
 * capability of docs/backend-contract.md. A backend begins it, commits it when
 * the callback resolves and rolls it back when the callback rejects. After a
 * failed operation it can only roll back.
 *
 * `connection` is for the application's own writes to the same database. Use
 * it only inside the callback and never while an operation of the transaction
 * is pending; do not change its settings; run only statements a rollback
 * undoes (no `COMMIT`, `ROLLBACK` or implicit commit); and let a failed
 * statement reject the callback. With `better-sqlite3`, close every statement
 * iterator before the callback ends: a handle that cannot roll back is
 * `closed` from then on.
 */
export interface CllTransaction<Connection> {
  readonly connection: Connection;
  append(input: AppendInput): Promise<AppendResult>;
  commitCll(
    expectedSize: bigint,
    expectedCheckpoint: Uint8Array | undefined,
    next: CllState,
  ): Promise<void>;
}

/**
 * A backend with the transaction capability. While a transaction is open, an
 * operation on the same handle is `invalid` from inside the callback and
 * waits for the transaction from anywhere else. Contention is never retried:
 * rerun the whole transaction.
 */
export interface TransactionStore<Connection> {
  transaction<T>(
    run: (transaction: CllTransaction<Connection>) => Promise<T>,
  ): Promise<T>;
}

/** Options of the SQL backends' `open`. */
export interface SqlOpenOptions {
  /**
   * False opens an existing log without validating its complete state, and
   * creates nothing: only the log's metadata must exist (`corrupt`
   * otherwise; a missing database is the driver's own error), and each
   * operation still rejects a malformed row it reads.
   * Defaults to true, which also provisions a missing log.
   */
  readonly validate?: boolean;
}

export type CllErrorCode =
  | "not_found"
  | "invalid"
  | "corrupt"
  | "closed"
  | "contention"
  | "rejected"
  /** The store does not offer this operation, such as a bare-identity append. */
  | "unsupported";

export class CllError extends Error {
  /** A refusing witness's unsigned word on why, when it gave one. */
  public unsignedWitnessReason?: string;

  public constructor(
    public readonly code: CllErrorCode,
    message: string,
    options?: ErrorOptions,
  ) {
    super(message, options);
    this.name = "CllError";
  }
}

export function validateIdentifier(value: string): void {
  const length = new TextEncoder().encode(value).length;
  if (
    length < 1 ||
    length > limits.identifier ||
    !/^[A-Za-z0-9._:/-]+$/u.test(value)
  )
    throw new CllError(
      "invalid",
      "identifier must be 1..191 UTF-8 bytes in the portable subset",
    );
}
