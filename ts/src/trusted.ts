// SPDX-License-Identifier: Apache-2.0
// The trusted-key configuration the witness client, runner and receipt
// verifier share.
import { checkpointOutcome } from "./checkpoint.js";
import { copyTrustedKeys, type TrustedKey } from "./signature.js";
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

export { copyTrustedKeys };

/**
 * Throw when the statement reads as a checkpoint but no key covers it. A
 * malformed statement, which no key would make verify, is left to verification
 * to refuse.
 */
export async function requireCoveringKey(
  checkpoint: Uint8Array,
  trustedKeys: readonly TrustedKey[] | undefined,
): Promise<void> {
  if ((await checkpointOutcome(checkpoint, trustedKeys)) === "no-covering-key")
    throw new UntrustedCheckpointError();
}
