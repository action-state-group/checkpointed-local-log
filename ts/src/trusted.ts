// SPDX-License-Identifier: Apache-2.0
// The trusted-key configuration the witness client, runner and receipt
// verifier share.
import { isLaterFormStatement } from "./checkpoint-verify.js";
import {
  checkpointOutcome,
  checkpointMetadata,
  earlierFormCheckpointMetadata,
  type CheckpointMetadata,
  entryHashOfMetadata,
} from "./checkpoint.js";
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
  if (
    !isLaterFormStatement(checkpoint) &&
    (await checkpointOutcome(checkpoint, trustedKeys)) === "no-covering-key"
  )
    throw new UntrustedCheckpointError();
}

/**
 * The metadata of a stored checkpoint in either claims form: a log, its
 * witness queue and its receipts hold history written before draft -06.
 */
export const storedCheckpointMetadata = async (
  cose: Uint8Array,
  trustedKeys?: readonly TrustedKey[],
): Promise<CheckpointMetadata | undefined> =>
  (await checkpointMetadata(cose, trustedKeys)) ??
  (await earlierFormCheckpointMetadata(cose, trustedKeys));

/** `checkpointEntryHash` of stored history, in either claims form. */
export const storedCheckpointEntryHash = async (
  cose: Uint8Array,
  trustedKeys?: readonly TrustedKey[],
): Promise<Uint8Array | undefined> => {
  const metadata = await storedCheckpointMetadata(cose, trustedKeys);
  return metadata && entryHashOfMetadata(metadata);
};
