/**
 * The transaction capability of docs/backend-contract.md, shared by the SQL
 * backends: the operation rules of one transaction, and the marker of the
 * code that runs inside a transaction callback.
 */
import { AsyncLocalStorage } from "node:async_hooks";
import {
  CllError,
  type AppendInput,
  type AppendResult,
  type CllState,
  type CllTransaction,
} from "./types.js";

/** What a backend supplies to run one transaction. */
export interface TransactionDriver {
  append(input: AppendInput): Promise<AppendResult>;
  commitCll(
    expectedSize: bigint,
    expectedCheckpoint: Uint8Array | undefined,
    next: CllState,
  ): Promise<void>;
  /** False once the database has ended the transaction itself. */
  active(): Promise<boolean>;
}

export class SqlTransaction<Connection> implements CllTransaction<Connection> {
  private accepting = true;
  private failed = false;
  private tail: Promise<unknown> = Promise.resolve();

  public constructor(
    public readonly connection: Connection,
    private readonly driver: TransactionDriver,
  ) {}

  public append(input: AppendInput): Promise<AppendResult> {
    return this.operation(() => this.driver.append(input));
  }

  public commitCll(
    expectedSize: bigint,
    expectedCheckpoint: Uint8Array | undefined,
    next: CllState,
  ): Promise<void> {
    return this.operation(() =>
      this.driver.commitCll(expectedSize, expectedCheckpoint, next),
    );
  }

  /** Refuses new operations and waits for the accepted ones. */
  public async settle(): Promise<void> {
    this.accepting = false;
    await this.tail;
  }

  /** Throws unless the transaction can still commit. */
  public async check(): Promise<void> {
    if (this.failed)
      throw new CllError(
        "invalid",
        "an operation failed; the transaction can only roll back",
      );
    // A database may end a transaction on its own (a deadlock victim, for
    // one). Writing on would then commit each statement by itself.
    if (!(await this.driver.active())) {
      this.failed = true;
      throw new CllError(
        "contention",
        "the database already ended the transaction",
      );
    }
  }

  /** Runs operations one at a time; any failure dooms the transaction. */
  private operation<T>(run: () => Promise<T>): Promise<T> {
    if (!this.accepting)
      return Promise.reject(
        new CllError("invalid", "the transaction has ended"),
      );
    const result = this.tail.then(async () => {
      try {
        await this.check();
        return await run();
      } catch (error) {
        this.failed = true;
        throw error;
      }
    });
    this.tail = result.catch(() => undefined);
    return result;
  }
}

/** One transaction callback that the current code runs inside. */
export interface Held {
  readonly store: object;
  readonly database: string;
  done: boolean;
}

const context = new AsyncLocalStorage<readonly Held[]>();

/** The open transactions whose callback the caller runs inside. */
export function held(): readonly Held[] {
  return (context.getStore() ?? []).filter((item) => !item.done);
}

export function runHeld<T>(item: Held, run: () => Promise<T>): Promise<T> {
  return context.run([...held(), item], run);
}

export const insideTransaction = (): CllError =>
  new CllError(
    "invalid",
    "this handle is inside transaction(); use the transaction or another handle",
  );
