import {
  CllError,
  limits,
  type WitnessStateStore,
  type WitnessState,
} from "./types.js";
import { coveringKey, isMlDsaStatement } from "./checkpoint-verify.js";
import type { TrustedKey } from "./signature.js";
import {
  copyTrustedKeys,
  requireCoveringKey,
  UntrustedCheckpointError,
  storedCheckpointMetadata,
} from "./trusted.js";
import { HashFailureError } from "./errors.js";
import { WakeSignal } from "./run-loop.js";

export interface WitnessClient {
  readonly id: string;
  submit(checkpoint: Uint8Array, signal?: AbortSignal): Promise<WitnessReceipt>;
}
export interface WitnessReceipt {
  readonly bytes: Uint8Array;
  readonly entryHash?: string;
  readonly entryHashScheme?: "legacy";
  readonly leafIndex?: number;
  readonly treeSize?: number;
  /**
   * What the witness said, in an unsigned response header, about why the
   * Receipt asserts no continuity. Nothing counts by it and no store keeps it.
   */
  readonly unsignedWitnessReason?: string;
}
export interface ReceiptVerification {
  /** May be synchronous or async (ReceiptVerifier is async); the runner awaits it. */
  verify(
    checkpoint: Uint8Array,
    receipt: WitnessReceipt,
  ): boolean | Promise<boolean>;
}
// The runner's own mark name: the stored Receipt asserts no continuity, so it
// counts as zero (capsule-anchor#211).
const NOT_COUNTABLE = "not-countable";

/**
 * `names` as a row with this Receipt carries them: a caller's `not-countable`
 * is dropped, and the runner's own is added when `verifier` can read the
 * Receipt's continuity and it asserts none. A verifier that cannot read it
 * adds nothing, so the mark's absence says nothing.
 */
async function countableNames(
  names: readonly string[],
  verifier: ReceiptVerification & { continuity?: unknown },
  checkpoint: Uint8Array,
  receipt: WitnessReceipt,
): Promise<readonly string[]> {
  const kept = names.filter((name) => name !== NOT_COUNTABLE);
  if (typeof verifier.continuity !== "function") return kept;
  const continuity: unknown = await verifier.continuity(checkpoint, receipt);
  if (continuity === undefined)
    throw new CllError(
      "rejected",
      "witness receipt failed offline verification",
    );
  if (continuity !== "not_asserted") return kept;
  // A full list gives up its last name: a row cannot hold one more.
  return [...kept.slice(0, limits.marksNames - 1), NOT_COUNTABLE];
}

export interface WitnessDeliveryRunnerOptions {
  readonly verifiers: ReadonlyMap<string, ReceiptVerification>;
  readonly now?: () => Date;
  readonly pollIntervalMs?: number;
  readonly baseBackoffMs?: number;
  readonly maxBackoffMs?: number;
  readonly jitter?: boolean;
  /**
   * Verify each stored checkpoint under these keys, so an ML-DSA checkpoint
   * can be delivered. Give the client and the receipt verifier the same keys.
   */
  readonly trustedKeys?: readonly TrustedKey[];
}
/**
 * An optional witness request header: the ML-DSA public key of the checkpoint
 * being submitted, in unpadded base64url. An ML-DSA `kid` is a thumbprint, so
 * a witness holding no key for the log needs it to check the statement. It is
 * defined by the working draft -05 (not yet posted), section "The Checkpoint-Key Header Field"; any witness
 * may read it.
 */
export const CHECKPOINT_KEY_HEADER = "Checkpoint-Key";

export class HttpWitnessClient implements WitnessClient {
  private readonly baseUrl: URL;
  private readonly trustedKeys: readonly TrustedKey[] | undefined;
  public constructor(
    public readonly id: string,
    baseUrl: URL,
    private readonly timeoutMs = 30_000,
    private readonly maxResponseBytes = limits.receipt,
    /**
     * Verify each checkpoint under these keys before sending it, so an ML-DSA
     * checkpoint can be sent; its key then goes in `Checkpoint-Key`.
     */
    trustedKeys?: readonly TrustedKey[],
  ) {
    if (
      (baseUrl.protocol !== "http:" && baseUrl.protocol !== "https:") ||
      baseUrl.username !== "" ||
      baseUrl.password !== "" ||
      baseUrl.search !== "" ||
      baseUrl.hash !== ""
    )
      throw new TypeError(
        "witness base URL must be an HTTP(S) origin without credentials, query, or fragment",
      );
    if (
      !Number.isSafeInteger(this.timeoutMs) ||
      this.timeoutMs < 1 ||
      !Number.isSafeInteger(this.maxResponseBytes) ||
      this.maxResponseBytes < 1 ||
      this.maxResponseBytes > limits.receipt
    )
      throw new TypeError(
        "witness timeout and response limit must be positive",
      );
    this.baseUrl = new URL(baseUrl);
    this.trustedKeys = copyTrustedKeys(trustedKeys);
  }
  public async submit(
    statement: Uint8Array,
    signal?: AbortSignal,
  ): Promise<WitnessReceipt> {
    // The verifier reads no larger statement, so none is copied or sent.
    if (statement.length > limits.checkpointPayload)
      throw new CllError("rejected", "checkpoint failed verification");
    // The bytes checked are the bytes sent.
    const checkpoint = Uint8Array.from(statement);
    const headers: Record<string, string> = {
      accept: "application/json",
      "content-type": "application/cll-checkpoint+cbor",
    };
    // Without keys an ML-DSA checkpoint is refused, since the witness needs its
    // key; any other bytes within the size limit are sent as they are.
    await requireCoveringKey(checkpoint, this.trustedKeys);
    if (this.trustedKeys === undefined) {
      // Still ML-DSA here means malformed.
      if (isMlDsaStatement(checkpoint))
        throw new CllError("rejected", "checkpoint failed verification");
    } else {
      if (!(await storedCheckpointMetadata(checkpoint, this.trustedKeys)))
        throw new CllError("rejected", "checkpoint failed verification");
      const key = coveringKey(checkpoint, this.trustedKeys);
      if (key && key.publicKey.length !== 32)
        headers[CHECKPOINT_KEY_HEADER] = Buffer.from(key.publicKey).toString(
          "base64url",
        );
    }
    const timeout = AbortSignal.timeout(this.timeoutMs);
    const combined =
      signal === undefined ? timeout : AbortSignal.any([signal, timeout]);
    const response = await fetch(new URL("/checkpoints", this.baseUrl), {
      method: "POST",
      headers,
      body: checkpoint,
      signal: combined,
      redirect: "manual",
    });
    const chunks: Uint8Array[] = [];
    let length = 0;
    if (response.body !== null) {
      const reader = response.body.getReader();
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        length += value.length;
        if (length > this.maxResponseBytes) {
          await reader.cancel();
          throw new CllError("rejected", "witness response too large");
        }
        chunks.push(value);
      }
    }
    const bytes = Buffer.concat(chunks, length);
    if (!response.ok)
      throw new CllError(
        response.status === 408 ||
        response.status === 429 ||
        response.status >= 500
          ? "contention"
          : "rejected",
        `witness rejected checkpoint: HTTP ${response.status}`,
      );
    let wire: unknown;
    try {
      wire = JSON.parse(
        new TextDecoder("utf-8", { fatal: true }).decode(bytes),
      );
    } catch (error) {
      throw new CllError("rejected", "invalid witness JSON response", {
        cause: error,
      });
    }
    if (wire === null || typeof wire !== "object" || Array.isArray(wire))
      throw new CllError("rejected", "invalid witness response");
    const receipt = wire as Record<string, unknown>;
    if (receipt.entry_hash_scheme !== "legacy")
      throw new CllError("rejected", "unsupported witness entry_hash_scheme");
    if (
      typeof receipt.entry_hash !== "string" ||
      !/^[0-9a-f]{64}$/u.test(receipt.entry_hash)
    )
      throw new CllError("rejected", "invalid witness entry_hash");
    if (
      !Number.isSafeInteger(receipt.tree_size) ||
      (receipt.tree_size as number) < 1 ||
      !Number.isSafeInteger(receipt.leaf_index) ||
      (receipt.leaf_index as number) < 0 ||
      (receipt.leaf_index as number) >= (receipt.tree_size as number)
    )
      throw new CllError("rejected", "invalid witness tree position");
    if (
      typeof receipt.receipt_b64 !== "string" ||
      !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/u.test(
        receipt.receipt_b64,
      )
    )
      throw new CllError("rejected", "invalid witness receipt_b64");
    const decoded = Buffer.from(receipt.receipt_b64, "base64");
    if (decoded.length === 0)
      throw new CllError("rejected", "empty witness receipt");
    return {
      bytes: decoded,
      entryHash: receipt.entry_hash,
      entryHashScheme: "legacy",
      leafIndex: receipt.leaf_index as number,
      treeSize: receipt.tree_size as number,
    };
  }
}
const truncate = (value: string): string => {
  const bytes = Buffer.from(value);
  return bytes.length <= limits.reason
    ? value
    : bytes
        .subarray(0, limits.reason)
        .toString("utf8")
        .replace(/\uFFFD$/u, "");
};
export class WitnessDeliveryRunner {
  private readonly verifiers: ReadonlyMap<string, ReceiptVerification>;
  private readonly trustedKeys: readonly TrustedKey[] | undefined;
  private readonly now: () => Date;
  private readonly pollIntervalMs: number;
  private readonly baseBackoffMs: number;
  private readonly maxBackoffMs: number;
  private readonly jitter: boolean;
  private readonly wake = new WakeSignal();
  private running = false;
  // The (issuer, log id) of the queue: that of the first checkpoint that
  // verified. A queue holds one log, and a checkpoint of another stays
  // retryable and is not sent.
  private log: readonly [string, string] | undefined;

  public constructor(
    private readonly store: WitnessStateStore,
    private readonly clients: ReadonlyMap<string, WitnessClient>,
    options: WitnessDeliveryRunnerOptions,
  ) {
    this.verifiers = options.verifiers;
    this.trustedKeys = copyTrustedKeys(options.trustedKeys);
    this.now = options.now ?? (() => new Date());
    this.pollIntervalMs = options.pollIntervalMs ?? 60_000;
    this.baseBackoffMs = options.baseBackoffMs ?? 1_000;
    this.maxBackoffMs = options.maxBackoffMs ?? 3_600_000;
    this.jitter = options.jitter ?? false;
    if (
      !Number.isSafeInteger(this.pollIntervalMs) ||
      this.pollIntervalMs < 1 ||
      !Number.isSafeInteger(this.baseBackoffMs) ||
      this.baseBackoffMs < 1 ||
      !Number.isSafeInteger(this.maxBackoffMs) ||
      this.maxBackoffMs < this.baseBackoffMs
    )
      throw new TypeError(
        "witness polling and backoff configuration is invalid",
      );
  }

  /** Wake a running witness-delivery loop without blocking the caller. */
  public notify(): void {
    this.wake.notify();
  }

  /** Run the host-controlled polling lifecycle until its signal is aborted. */
  public async run(signal: AbortSignal): Promise<void> {
    if (this.running)
      throw new CllError("invalid", "witness runner is already running");
    if (signal.aborted) return;
    this.running = true;
    try {
      while (!signal.aborted) {
        try {
          await this.runOnce(limits.witnesses, signal);
        } catch (error) {
          if (!(error instanceof CllError) || error.code !== "contention")
            throw error;
        }
        await this.wake.wait(signal, this.pollIntervalMs);
      }
    } finally {
      this.running = false;
    }
  }

  public async runOnce(
    limit = limits.witnesses,
    signal?: AbortSignal,
  ): Promise<number> {
    const now = this.now();
    const groups = new Map<string, WitnessState[]>();
    // One page per witness, so rows held for one cannot fill another's.
    for (const witnessId of this.clients.keys()) {
      const items = await this.store.pendingWitnessesFor(witnessId, now, limit);
      if (items.length > 0) groups.set(witnessId, [...items]);
    }
    // A row for a witness with no client is read too, to record the failure.
    for (const item of await this.store.pendingWitnesses(now, limit)) {
      if (this.clients.has(item.witnessId)) continue;
      const group = groups.get(item.witnessId);
      if (group === undefined) groups.set(item.witnessId, [item]);
      else group.push(item);
    }
    const outcomes = await Promise.allSettled(
      [...groups.values()].map(async (items) => {
        let completed = 0;
        for (const item of items) {
          if (signal?.aborted) break;
          completed += await this.deliver(item, signal);
        }
        return completed;
      }),
    );
    let completed = 0;
    for (const outcome of outcomes) {
      if (outcome.status === "rejected") throw outcome.reason;
      completed += outcome.value;
    }
    return completed;
  }

  private async deliver(
    item: WitnessState,
    signal?: AbortSignal,
  ): Promise<number> {
    const client = this.clients.get(item.witnessId);
    let next: WitnessState;
    let completed = 0;
    try {
      if (client === undefined)
        throw new CllError("invalid", "witness client is not configured");
      const verifier = this.verifiers.get(item.witnessId);
      if (verifier === undefined)
        throw new CllError("invalid", "receipt verifier is not configured");
      await requireCoveringKey(item.checkpoint, this.trustedKeys);
      const metadata = await storedCheckpointMetadata(
        item.checkpoint,
        this.trustedKeys,
      );
      if (metadata === undefined)
        throw new CllError(
          "corrupt",
          "stored checkpoint failed offline verification",
        );
      // A row under another size could name itself as its predecessor.
      if (metadata.size !== item.checkpointSize)
        throw new CllError(
          "corrupt",
          "stored checkpoint is not the size its row names",
        );
      this.log ??= [metadata.issuer, metadata.logId];
      if (this.log[0] !== metadata.issuer || this.log[1] !== metadata.logId)
        throw new CllError(
          "invalid",
          "stored checkpoint is of another log than this runner's queue",
        );
      // Chain order: held, unchanged, while this witness's row for the
      // predecessor has no receipt. With no such row the witness decides.
      if (metadata.previousSize > 0n && metadata.previousSize < metadata.size) {
        const predecessor = await this.store.getWitness(
          item.witnessId,
          metadata.previousSize,
        );
        if (predecessor !== undefined && predecessor.receipt === undefined)
          return 0;
      }
      const receipt = await client.submit(item.checkpoint, signal);
      let verified = false;
      let names: readonly string[] = [];
      try {
        verified = await verifier.verify(item.checkpoint, receipt);
        if (verified)
          names = await countableNames(
            item.marks?.names ?? [],
            verifier,
            item.checkpoint,
            receipt,
          );
      } catch (error) {
        // A verifier missing the checkpoint's key says so, and one whose
        // platform hash failed could not judge the receipt: retry the row.
        if (
          error instanceof UntrustedCheckpointError ||
          error instanceof HashFailureError
        )
          throw error;
        throw new CllError("rejected", "witness receipt verifier failed", {
          cause: error,
        });
      }
      if (!verified)
        throw new CllError(
          "rejected",
          "witness receipt failed offline verification",
        );
      const { lastError: _lastError, ...withoutLastError } = item;
      next = {
        ...withoutLastError,
        ...(item.marks === undefined && names.length === 0
          ? {}
          : { marks: { ...item.marks, names } }),
        attempts: item.attempts + 1,
        receipt: receipt.bytes,
        ...(receipt.entryHash === undefined
          ? {}
          : { entryHash: receipt.entryHash }),
        // The scheme is an unsigned hint: one the store does not know is dropped.
        ...(receipt.entryHashScheme !== "legacy"
          ? {}
          : { entryHashScheme: receipt.entryHashScheme }),
        ...(receipt.leafIndex === undefined
          ? {}
          : { leafIndex: receipt.leafIndex }),
        ...(receipt.treeSize === undefined
          ? {}
          : { treeSize: receipt.treeSize }),
        nextAttemptAt: this.now(),
      };
      completed = 1;
    } catch (error) {
      if (signal?.aborted) return 0;
      const permanent =
        error instanceof CllError &&
        (error.code === "rejected" || error.code === "corrupt");
      next = {
        ...item,
        attempts: item.attempts + 1,
        permanent,
        lastError: truncate(String(error)),
        nextAttemptAt: new Date(
          this.now().valueOf() + this.backoff(item.attempts),
        ),
      };
    }
    await this.store.commitWitness(item.attempts, next);
    return completed;
  }

  private backoff(attempts: number): number {
    let delay = this.baseBackoffMs;
    for (
      let count = 0;
      count < attempts && delay < this.maxBackoffMs;
      count += 1
    )
      delay = Math.min(delay * 2, this.maxBackoffMs);
    return this.jitter ? Math.floor(Math.random() * delay) : delay;
  }
}
