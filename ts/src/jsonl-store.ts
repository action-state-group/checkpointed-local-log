import {
  closeSync,
  fstatSync,
  fsyncSync,
  ftruncateSync,
  openSync,
  readFileSync,
  writeSync,
} from "node:fs";
import {
  addedWitnesses,
  BackendState,
  inNewerLeafFormat,
} from "./backend-state.js";
import { requireBackend } from "./optional-backend.js";
import {
  cllFromWire,
  cllToWire,
  entryFromWire,
  entryToWire,
  witnessFromWire,
  witnessToWire,
  type WireCllState,
  type WireEntry,
  type WireWitness,
} from "./serde.js";
import {
  CllError,
  limits,
  type AppendInput,
  type CllBackend,
  type EntryCounter,
  type CllState,
  type WitnessState,
} from "./types.js";

const { flockSync } = requireBackend<typeof import("fs-ext")>(
  "jsonl",
  "fs-ext",
  "fs-ext@2",
);

// The version of a journal's lines from the first cll.commit of a log in the
// mmr-profile-01 leaf format on. A release that knows only the older leaf
// refuses the journal before changing it.
type LineVersion = 4 | 6;

type JournalEvent =
  | { version: 4; type: "cll.init" }
  | { version: LineVersion; type: "entry.append"; entry: WireEntry }
  | {
      version: LineVersion;
      type: "cll.commit";
      expected_size: string;
      expected_checkpoint?: string;
      state: WireCllState;
    }
  | {
      version: LineVersion;
      type: "witness.commit";
      expected_attempts: number;
      witness: WireWitness;
    };

/** Single-writer append-only JSONL backend with fsync per complete event. */
export class JsonlStore implements CllBackend, EntryCounter {
  /** A new log gets the mmr-profile-01 leaf when its runner names no format. */
  public readonly defaultsToMmr01 = true;

  private readonly state = new BackendState();
  private queue: Promise<void> = Promise.resolve();
  private closed = false;
  // The version of the journal's next line.
  private version: LineVersion = 4;

  private constructor(private readonly fd: number) {}

  public static async open(path: string): Promise<JsonlStore> {
    const fd = openSync(path, "a+");
    try {
      flockSync(fd, "exnb");
    } catch (error) {
      closeSync(fd);
      throw new CllError("contention", "JSONL backend already has a writer", {
        cause: error,
      });
    }
    const backend = new JsonlStore(fd);
    try {
      const bytes = readFileSync(path);
      let validEnd = 0;
      let initialized = false;
      for (let start = 0; start < bytes.length; ) {
        const end = bytes.indexOf(0x0a, start);
        if (end < 0) break;
        try {
          if (end - start > limits.journalEvent)
            throw new CllError("corrupt", "JSONL event exceeds size limit");
          const raw = JSON.parse(
            bytes.subarray(start, end).toString("utf8"),
          ) as {
            version?: unknown;
            v?: unknown;
            type?: unknown;
            hash?: unknown;
          };
          // A version 5 journal names its log hash. This library builds only
          // SHA-256 logs (version 4): refuse it, leaving the file as it is.
          if (
            raw.version === 5 &&
            typeof raw.hash === "string" &&
            raw.hash !== "sha256"
          )
            throw new CllError(
              "unsupported",
              `this journal is a ${raw.hash} log; this library handles only sha256 logs`,
            );
          if (!initialized && raw.version === 4 && "hash" in raw)
            throw new CllError(
              "corrupt",
              "a version 4 journal records no log hash",
            );
          const moves =
            initialized &&
            backend.version === 4 &&
            raw.version === 6 &&
            raw.type === "cll.commit";
          if (raw.version !== backend.version && !moves)
            throw new CllError(
              "corrupt",
              raw.version === 3 || raw.v === 3
                ? "legacy JSONL schema version 3 is unsupported"
                : "unsupported JSONL schema version",
            );
          backend.applyEvent(raw as JournalEvent);
          if (moves) {
            if (backend.commitVersion() !== 6)
              throw new CllError(
                "corrupt",
                "version 6 is for a log in the mmr-profile-01 leaf format",
              );
            backend.version = 6;
          }
          initialized = true;
        } catch (error) {
          // A complete line that breaks a transition rule is corruption,
          // whatever code the live mutation would have reported.
          if (
            error instanceof CllError &&
            (error.code === "corrupt" || error.code === "unsupported")
          )
            throw error;
          throw new CllError(
            "corrupt",
            `corrupt complete JSONL line at byte ${start}`,
            { cause: error },
          );
        }
        validEnd = end + 1;
        start = end + 1;
      }
      if (validEnd !== bytes.length) ftruncateSync(fd, validEnd);
      if (!initialized)
        await backend.appendEvent({ version: 4, type: "cll.init" });
      return backend;
    } catch (error) {
      // A failed rollback has closed it already.
      if (!backend.closed) {
        flockSync(fd, "un");
        closeSync(fd);
      }
      throw error;
    }
  }

  private ensureOpen(): void {
    if (this.closed) throw new CllError("closed", "backend is closed");
  }

  // The version of the cll.commit that leaves the log in its present state.
  private commitVersion(nodes = this.state.cll().nodes): LineVersion {
    if (this.version === 6) return 6;
    const [first] = this.state.scanEntries(0n, 1);
    return inNewerLeafFormat(nodes, first?.value) ? 6 : 4;
  }

  private applyEvent(event: JournalEvent): void {
    if (event.type === "cll.init") {
      if (this.state.entries().length !== 0 || this.state.cll().size !== 0n)
        throw new CllError("corrupt", "duplicate CLL initialization");
      return;
    }
    if (event.type === "entry.append") {
      const entry = entryFromWire(event.entry);
      const result = this.state.append(entry);
      if (result.outcome !== "inserted" || result.entry.seq !== entry.seq)
        throw new CllError("corrupt", "invalid entry append event");
      return;
    }
    if (event.type === "cll.commit") {
      const current = this.state.cll();
      const delta = cllFromWire(event.state);
      this.state.commitCll(
        BigInt(event.expected_size),
        event.expected_checkpoint === undefined
          ? undefined
          : Buffer.from(event.expected_checkpoint, "base64"),
        {
          ...delta,
          nodes: [...current.nodes, ...delta.nodes],
        },
        true,
      );
      return;
    }
    this.state.replayWitness(
      event.expected_attempts,
      witnessFromWire(event.witness),
    );
  }

  private async appendEvent(event: JournalEvent): Promise<void> {
    const bytes = Buffer.from(`${JSON.stringify(event)}\n`);
    if (bytes.length > limits.journalEvent)
      throw new CllError("invalid", "JSONL event exceeds size limit");
    const start = fstatSync(this.fd).size;
    try {
      let written = 0;
      while (written < bytes.length) {
        const count = writeSync(
          this.fd,
          bytes,
          written,
          bytes.length - written,
          null,
        );
        if (count === 0) throw new Error("JSONL write made no progress");
        written += count;
      }
      fsyncSync(this.fd);
    } catch (error) {
      try {
        ftruncateSync(this.fd, start);
        fsyncSync(this.fd);
      } catch (rollbackError) {
        // The file may hold a line that memory does not: only a new open can
        // tell.
        this.closed = true;
        closeSync(this.fd);
        throw new AggregateError(
          [error, rollbackError],
          "JSONL write and rollback both failed",
        );
      }
      throw error;
    }
  }

  private async mutate<T>(
    operation: () => T,
    event: (result: T) => JournalEvent | undefined,
  ): Promise<T> {
    const prior = this.queue;
    let release!: () => void;
    this.queue = new Promise<void>((resolve) => {
      release = resolve;
    });
    await prior;
    try {
      this.ensureOpen();
      return await this.state.persistMutation(operation, async (result) => {
        const nextEvent = event(result);
        if (nextEvent === undefined) return;
        await this.appendEvent(nextEvent);
        if (nextEvent.type !== "cll.init") this.version = nextEvent.version;
      });
    } finally {
      release();
    }
  }

  public append(input: AppendInput) {
    return this.mutate(
      () => this.state.append(input),
      (result) =>
        result.outcome === "inserted"
          ? {
              version: this.version,
              type: "entry.append",
              entry: entryToWire(result.entry),
            }
          : undefined,
    );
  }

  public async getEntry(value: Uint8Array) {
    this.ensureOpen();
    return this.state.getEntry(value);
  }

  public async entryCount(): Promise<bigint> {
    this.ensureOpen();
    return this.state.entryCount();
  }

  public async scanEntries(afterSeq: bigint, limit: number) {
    this.ensureOpen();
    return this.state.scanEntries(afterSeq, limit);
  }

  public async loadCll() {
    this.ensureOpen();
    return this.state.cll();
  }

  public commitCll(
    expectedSize: bigint,
    expectedCheckpoint: Uint8Array | undefined,
    next: CllState,
  ) {
    let before!: CllState;
    return this.mutate(
      () => {
        before = this.state.cll();
        this.state.commitCll(expectedSize, expectedCheckpoint, next);
      },
      () => {
        const current = this.state.cll();
        return {
          version: this.commitVersion(current.nodes),
          type: "cll.commit",
          expected_size: String(expectedSize),
          ...(expectedCheckpoint === undefined
            ? {}
            : {
                expected_checkpoint:
                  Buffer.from(expectedCheckpoint).toString("base64"),
              }),
          state: cllToWire({
            ...current,
            nodes: current.nodes.slice(before.nodes.length),
            witnesses: addedWitnesses(before.witnesses, current.witnesses),
          }),
        };
      },
    );
  }

  public async pendingWitnesses(now: Date, limit: number) {
    this.ensureOpen();
    return this.state.pendingWitnesses(now, limit);
  }

  public async pendingWitnessesFor(
    witnessId: string,
    now: Date,
    limit: number,
  ) {
    this.ensureOpen();
    return this.state.pendingWitnessesFor(witnessId, now, limit);
  }

  public async getWitness(witnessId: string, checkpointSize: bigint) {
    this.ensureOpen();
    return this.state.getWitness(witnessId, checkpointSize);
  }

  public commitWitness(expectedAttempts: number, next: WitnessState) {
    return this.mutate(
      () => this.state.commitWitness(expectedAttempts, next),
      // The stored row, stamped, not the caller's value.
      () => ({
        version: this.version,
        type: "witness.commit",
        expected_attempts: expectedAttempts,
        witness: witnessToWire(
          this.state.getWitness(next.witnessId, next.checkpointSize)!,
        ),
      }),
    );
  }

  public async close(): Promise<void> {
    if (this.closed) return;
    await this.queue;
    this.closed = true;
    flockSync(this.fd, "un");
    closeSync(this.fd);
  }
}
