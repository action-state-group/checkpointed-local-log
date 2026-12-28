// "Counting Receipts" of draft-mih-scitt-checkpointed-local-log-04.
import { createHash } from "node:crypto";
import { CborMap } from "./cbor-strict.js";
import { entryStatement } from "./checkpoint-verify.js";
import { HashFailureError } from "./errors.js";
import { verifyReceiptInclusion } from "./receipt.js";
import {
  checkProfile,
  keyAlgs,
  type SignatureProfile,
  verifySignature,
} from "./signature.js";
import { limits } from "./types.js";
import {
  MAX_CHECKPOINT_BYTES,
  verifyWire02Checkpoint,
  type Wire02Checkpoint,
  CLAIMS_OUT_OF_ORDER,
} from "./wire02.js";

/**
 * The protected header label of `cll-continuity`: a private-use stand-in for
 * the draft's TBD1, to be replaced when IANA assigns a label.
 */
export const CLL_CONTINUITY_LABEL = -65538n;

/**
 * What a verified Receipt says about the witness's continuity check of a
 * checkpoint, as Go's `witness.Continuity`. A fact for the caller, not a
 * verdict: a Receipt with no assertion still verifies. `not_asserted`: no
 * usable `cll-continuity` (absent, malformed, for another checkpoint, or a
 * status that does not apply). `first_checkpoint`: status 0, the first
 * checkpoint the service holds for the log. `checked`: status 1, the service
 * checked that the checkpoint continues the state it held. The assertion
 * means this only from a Transparency Service known to apply a Consistency
 * Registration Policy.
 */
export type ReceiptContinuity = "not_asserted" | "first_checkpoint" | "checked";

/**
 * What the `cll-continuity` in a verified Receipt's protected headers asserts
 * about the checkpoint with this signed digest and `prev_size`, or why it
 * asserts nothing.
 */
export function readContinuity(
  headers: CborMap,
  digest: Uint8Array,
  previousSize: bigint,
): { readonly continuity: ReceiptContinuity; readonly reason?: string } {
  const none = (reason: string) => ({
    continuity: "not_asserted" as const,
    reason,
  });
  const value = headers.get(CLL_CONTINUITY_LABEL);
  if (!Array.isArray(value) || value.length !== 2)
    return none("cll-continuity is absent or malformed");
  const [status, named] = value as readonly unknown[];
  if (
    typeof status !== "bigint" ||
    !(named instanceof Uint8Array) ||
    named.length !== 32
  )
    return none("cll-continuity is absent or malformed");
  if (
    (status !== 0n && status !== 1n) ||
    (status === 0n && previousSize !== 0n)
  )
    return none("cll-continuity status does not apply");
  if (!Buffer.from(named).equals(Buffer.from(digest)))
    return none("cll-continuity names another checkpoint");
  return { continuity: status === 1n ? "checked" : "first_checkpoint" };
}

/** The verifier's policy, in seconds. No value has a default. */
export interface ContinuityPolicy {
  readonly allowance: number;
  readonly maxCadence: number;
  /** The cadence of a checkpoint with no `cadence` claim. */
  readonly defaultCadence: number;
}

/**
 * A Transparency Service the verifier counts Receipts from, and the raw
 * public key it configured for it: Ed25519 (Receipts under COSE -8 or -19),
 * ML-DSA-65 (-49) or ML-DSA-87 (-50), told apart by length. Entries with one `serviceId` are
 * one service. Configure only services known to apply a Consistency
 * Registration Policy.
 */
export interface ContinuityService {
  readonly serviceId: string;
  readonly publicKey: Uint8Array;
}

export interface ContinuityReceipt {
  readonly serviceId: string;
  readonly receipt: Uint8Array;
}

export interface ContinuityResult {
  /** The services counted, each once. */
  readonly counted: ReadonlySet<string>;
  /** The Receipts not counted, and why. */
  readonly refused: readonly {
    readonly serviceId: string;
    readonly reason: string;
  }[];
}

const seconds = (value: number, name: string): bigint => {
  if (!Number.isSafeInteger(value) || value < 0)
    throw new TypeError(`${name} must be a non-negative integer`);
  return BigInt(value);
};

/**
 * Count `receipts` for `checkpoint`, a signed statement in the current wire
 * form, as of `now` (integer seconds). `producerKey` is the raw Ed25519 or
 * ML-DSA key the verifier trusts for the log. A checkpoint that fails the checkpoint checks
 * counts nothing. A service's log entry for a checkpoint is taken to be the
 * SHA-256 of its signed COSE_Sign1 with the unprotected header emptied. Throws for a bad policy or a
 * service key of another length.
 */
export async function countReceipts(
  checkpoint: Uint8Array,
  receipts: readonly ContinuityReceipt[],
  options: {
    readonly services: readonly ContinuityService[];
    readonly policy: ContinuityPolicy;
    readonly producerKey: Uint8Array;
    readonly now: number;
    /**
     * How the checkpoint is checked (`verifyWire02Checkpoint`). It does not
     * change the Receipts: a service's entry and digest are SHA-256.
     */
    readonly profile?: SignatureProfile;
  },
): Promise<ContinuityResult> {
  const { services, policy, producerKey } = options;
  // Only an absent profile is the default: a null is refused, as Python does.
  const profile = options.profile === undefined ? "default" : options.profile;
  checkProfile(profile);
  const allowance = seconds(policy.allowance, "allowance");
  const maxCadence = seconds(policy.maxCadence, "maxCadence");
  const defaultCadence = seconds(policy.defaultCadence, "defaultCadence");
  if (!Number.isSafeInteger(options.now))
    throw new TypeError("now must be an integer");
  const now = BigInt(options.now);
  for (const service of services)
    if (keyAlgs(service.publicKey) === undefined)
      throw new TypeError(
        "service key must be an Ed25519 or ML-DSA public key",
      );

  // A copy: the log entry hashed below must be the bytes verified. An
  // oversized input is refused by the verifier, so it is not copied.
  const statement =
    checkpoint.length <= MAX_CHECKPOINT_BYTES
      ? new Uint8Array(checkpoint)
      : checkpoint;
  const counted = new Set<string>();
  const refused: { serviceId: string; reason: string }[] = [];
  let decoded: Wire02Checkpoint;
  let cadence: bigint;
  try {
    decoded = await verifyWire02Checkpoint(statement, producerKey, { profile });
    const claim = decoded.claims.has("cadence")
      ? decoded.claims.get("cadence")
      : defaultCadence;
    if (typeof claim !== "bigint" || claim < 0n)
      throw new SyntaxError("cadence claim is not an unsigned integer");
    cadence = claim < maxCadence ? claim : maxCadence;
  } catch (error) {
    const { message } = error as Error;
    const reason = message.endsWith(CLAIMS_OUT_OF_ORDER)
      ? `not counted: ${CLAIMS_OUT_OF_ORDER}`
      : `checkpoint: ${message}`;
    return {
      counted,
      refused: receipts.map(({ serviceId }) => ({ serviceId, reason })),
    };
  }
  // The log entry is the statement with its unprotected header emptied: that
  // header is not signed and may grow after registration.
  const entry = createHash("sha256")
    .update(entryStatement(statement)!)
    .digest();

  const refusal = (
    receipt: Uint8Array,
    key: Uint8Array,
  ): string | undefined => {
    let headers: CborMap | undefined;
    try {
      if (receipt.length > 0 && receipt.length <= limits.receipt)
        headers = verifyReceiptInclusion(key, entry, receipt, {
          algs: keyAlgs(key)!,
          verify: verifySignature,
        })?.headers;
    } catch (error) {
      // A failed platform hash cannot say the receipt is invalid.
      if (error instanceof HashFailureError) throw error;
      headers = undefined;
    }
    if (headers === undefined) return "receipt does not verify";
    const { reason } = readContinuity(
      headers,
      decoded.digest,
      decoded.previousSize,
    );
    if (reason !== undefined) return reason;
    const cwt = headers.get(15n);
    const iat = cwt instanceof CborMap ? cwt.get(6n) : undefined;
    if (typeof iat !== "bigint") return "iat is absent or not an integer";
    if (iat < now - cadence - allowance) return "iat is stale";
    if (iat > now + allowance) return "iat is in the future";
    return undefined;
  };

  for (const { serviceId, receipt } of receipts) {
    let reason: string | undefined = "service not configured";
    for (const service of services) {
      if (service.serviceId !== serviceId) continue;
      reason = refusal(receipt, service.publicKey);
      if (reason === undefined) break;
    }
    if (reason === undefined) counted.add(serviceId);
    else refused.push({ serviceId, reason });
  }
  return { counted, refused };
}
