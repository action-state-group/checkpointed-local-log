// SPDX-License-Identifier: Apache-2.0
// Register signed checkpoints with a SCITT Transparency Service through
// SCRAPI's POST /entries (draft-ietf-scitt-scrapi), as Go's SCRAPIClient does.
import { createHash } from "node:crypto";
import { coveringKey, entryStatement } from "./checkpoint-verify.js";
import { verifyReceiptInclusion } from "./receipt.js";
import type { TrustedKey } from "./signature.js";
import {
  copyTrustedKeys,
  requireCoveringKey,
  storedCheckpointMetadata,
} from "./trusted.js";
import { CllError, limits } from "./types.js";
import {
  CHECKPOINT_KEY_HEADER,
  type WitnessClient,
  type WitnessReceipt,
} from "./witness.js";

const CONTENT_TYPE = "application/cose";

export interface ScrapiClientOptions {
  /** One registration, its polls included, takes at most this long. */
  readonly timeoutMs?: number;
  readonly maxResponseBytes?: number;
  /** How many Location responses one registration follows. */
  readonly maxPolls?: number;
  readonly pollIntervalMs?: number;
  /** As for `HttpWitnessClient`. */
  readonly trustedKeys?: readonly TrustedKey[];
}

/**
 * Registers checkpoints with the Transparency Service at `baseUrl`. It sends
 * the statement with its unprotected header emptied to `<baseUrl>/entries`. A
 * 200 or 201 carries the Receipt. A 202, 302 or 303 names a `Location` within
 * the service's origin to read next; 202 and 302 are re-read after the poll
 * interval, as is a 204 to a read of the Location.
 *
 * The returned Receipt has no entry hash scheme. Its form is checked, not the
 * service's signature: verify it with the service's key before relying on it.
 */
export class ScrapiClient implements WitnessClient {
  private readonly baseUrl: URL;
  private readonly entries: URL;
  private readonly timeoutMs: number;
  private readonly maxResponseBytes: number;
  private readonly maxPolls: number;
  private readonly pollIntervalMs: number;
  private readonly trustedKeys: readonly TrustedKey[] | undefined;

  public constructor(
    public readonly id: string,
    baseUrl: URL,
    options: ScrapiClientOptions = {},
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
    this.timeoutMs = options.timeoutMs ?? 30_000;
    this.maxResponseBytes = options.maxResponseBytes ?? limits.receipt;
    this.maxPolls = options.maxPolls ?? 10;
    this.pollIntervalMs = options.pollIntervalMs ?? 1_000;
    if (
      !Number.isSafeInteger(this.timeoutMs) ||
      this.timeoutMs < 1 ||
      !Number.isSafeInteger(this.maxResponseBytes) ||
      this.maxResponseBytes < 1 ||
      this.maxResponseBytes > limits.receipt ||
      !Number.isSafeInteger(this.maxPolls) ||
      this.maxPolls < 0 ||
      !Number.isSafeInteger(this.pollIntervalMs) ||
      this.pollIntervalMs < 0
    )
      throw new TypeError(
        "witness timeout, limits and poll budget are invalid",
      );
    this.baseUrl = new URL(baseUrl);
    this.entries = new URL(`${this.baseUrl.href.replace(/\/+$/u, "")}/entries`);
    this.trustedKeys = copyTrustedKeys(options.trustedKeys);
  }

  public async submit(
    statement: Uint8Array,
    signal?: AbortSignal,
  ): Promise<WitnessReceipt> {
    if (statement.length > limits.checkpointPayload)
      throw new CllError("rejected", "checkpoint failed verification");
    const checkpoint = Uint8Array.from(statement);
    await requireCoveringKey(checkpoint, this.trustedKeys);
    const entry = entryStatement(checkpoint);
    if (
      entry === undefined ||
      !(await storedCheckpointMetadata(checkpoint, this.trustedKeys))
    )
      throw new CllError("rejected", "checkpoint failed verification");
    const headers: Record<string, string> = {
      "content-type": CONTENT_TYPE,
    };
    const key = this.trustedKeys && coveringKey(checkpoint, this.trustedKeys);
    if (key && key.publicKey.length !== 32)
      headers[CHECKPOINT_KEY_HEADER] = Buffer.from(key.publicKey).toString(
        "base64url",
      );
    const timeout = AbortSignal.timeout(this.timeoutMs);
    const combined =
      signal === undefined ? timeout : AbortSignal.any([signal, timeout]);

    let url = this.entries;
    let answer = await this.send(url, combined, headers, entry);
    // A 204 means "still running" only on a read of the Location.
    for (
      let polls = 0;
      [202, 302, 303].includes(answer.status) ||
      (answer.status === 204 && polls > 0);
      polls++
    ) {
      if (polls >= this.maxPolls)
        throw new CllError(
          "contention",
          `SCRAPI registration did not complete after ${polls} polls`,
        );
      if (answer.status !== 204) url = this.resolve(url, answer.location);
      if (answer.status !== 303) await delay(this.pollIntervalMs, combined);
      answer = await this.send(url, combined);
    }
    const reason =
      answer.reason === null
        ? {}
        : { unsignedWitnessReason: answer.reason.slice(0, 256) };
    if (answer.status !== 200 && answer.status !== 201)
      throw Object.assign(
        new CllError(
          answer.status === 408 || answer.status === 429 || answer.status >= 500
            ? "contention"
            : "rejected",
          `SCRAPI service returned HTTP ${answer.status}`,
        ),
        reason,
      );
    const position = receiptPosition(entry, answer.body);
    return {
      bytes: answer.body,
      entryHash: createHash("sha256").update(entry).digest("hex"),
      leafIndex: position.leafIndex,
      treeSize: position.treeSize,
      ...reason,
    };
  }

  private async send(
    url: URL,
    signal: AbortSignal,
    headers: Record<string, string> = {},
    body?: Uint8Array,
  ): Promise<{
    status: number;
    location: string | null;
    reason: string | null;
    body: Uint8Array;
  }> {
    const response = await fetch(url, {
      method: body === undefined ? "GET" : "POST",
      headers: { accept: CONTENT_TYPE, ...headers },
      ...(body === undefined ? {} : { body }),
      signal,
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
    return {
      status: response.status,
      location: response.headers.get("location"),
      reason: response.headers.get("cll-continuity-reason"),
      body: Uint8Array.from(Buffer.concat(chunks, length)),
    };
  }

  /** A Location read against its request, within the service's origin. */
  private resolve(from: URL, location: string | null): URL {
    if (location === null || location === "")
      throw new CllError("rejected", "SCRAPI response has no Location");
    const next = URL.parse(location, from.href);
    if (
      next === null ||
      next.origin !== this.baseUrl.origin ||
      next.username !== "" ||
      next.password !== ""
    )
      throw new CllError(
        "rejected",
        "SCRAPI Location leaves the witness origin",
      );
    next.hash = "";
    return next;
  }
}

/**
 * The first inclusion proof's position in a Receipt whose form holds. The
 * service's signature needs its key, which the client does not have.
 */
function receiptPosition(
  entry: Uint8Array,
  receipt: Uint8Array,
): { leafIndex: number; treeSize: number } {
  let checked: ReturnType<typeof verifyReceiptInclusion>;
  try {
    checked = verifyReceiptInclusion(new Uint8Array(), entry, receipt, {
      algs: [-7n, -8n, -19n],
      verify: () => true,
    });
  } catch (error) {
    throw new CllError("rejected", "invalid SCRAPI receipt", { cause: error });
  }
  if (
    checked === undefined ||
    checked.proof.size > BigInt(Number.MAX_SAFE_INTEGER)
  )
    throw new CllError("rejected", "invalid SCRAPI receipt");
  return {
    leafIndex: Number(checked.proof.index),
    treeSize: Number(checked.proof.size),
  };
}

const delay = (ms: number, signal: AbortSignal): Promise<void> =>
  new Promise((resolve, reject) => {
    signal.throwIfAborted();
    const abort = (): void => {
      clearTimeout(timer);
      reject(signal.reason as Error);
    };
    const timer = setTimeout(() => {
      signal.removeEventListener("abort", abort);
      resolve();
    }, ms);
    signal.addEventListener("abort", abort, { once: true });
  });
