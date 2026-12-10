// SPDX-License-Identifier: Apache-2.0
// The trusted-key configuration the witness client, runner and receipt
// verifier share.
import { coveringKey, mlDsaShape } from "./checkpoint-verify.js";
import type { TrustedKey } from "./signature.js";
import { CllError } from "./types.js";

/**
 * No trusted key covers a checkpoint's signature: an ML-DSA statement without
 * one, or a key not listed for its log. Configuration fixes that, so a witness
 * row that fails this way stays retryable.
 */
export class UntrustedCheckpointError extends CllError {
  public constructor() {
    super("invalid", "no trusted key covers the checkpoint's signature");
    this.name = "UntrustedCheckpointError";
  }
}

/** One copy of the keys, so a caller cannot change what is trusted. */
export const copyTrustedKeys = (
  keys: readonly TrustedKey[] | undefined,
): readonly TrustedKey[] | undefined =>
  keys?.map(({ logId, publicKey }) => ({
    logId,
    publicKey: Uint8Array.from(publicKey),
  }));

/**
 * Throw when the statement reads as a checkpoint but no key covers it. With no
 * keys, an ML-DSA statement is refused: for good when no key could cover it.
 * Anything else is left to verification to refuse.
 */
export function requireCoveringKey(
  checkpoint: Uint8Array,
  trustedKeys: readonly TrustedKey[] | undefined,
): void {
  if (trustedKeys === undefined) {
    const coverable = mlDsaShape(checkpoint);
    if (coverable === false)
      throw new CllError(
        "rejected",
        "ML-DSA checkpoint has a wrong kid or signature length",
      );
    if (coverable) throw new UntrustedCheckpointError();
  } else if (coveringKey(checkpoint, trustedKeys) === null) {
    throw new UntrustedCheckpointError();
  }
}
