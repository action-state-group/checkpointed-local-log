// SPDX-License-Identifier: Apache-2.0
// The errors the verifiers throw.
import type { MmrHash } from "./mmr.js";

/**
 * The platform's SHA-256 failed (a rejected `crypto.subtle.digest`, a throwing
 * Node hash), so a verifier could not decide whether its input is valid. That
 * is not a negative: a verifier rejects with this error instead of returning
 * `false`, `"malformed"` or `undefined`, which would tell the caller the input
 * is bad. `cause` is the platform error. Recognize it with `instanceof` or
 * `err.name === "HashFailureError"`, never the message.
 */
export class HashFailureError extends Error {
  public constructor(cause: unknown) {
    super("the platform hash failed", { cause });
    this.name = "HashFailureError";
  }
}

/**
 * What a verify call that names no leaf format rejects with. It is a caller
 * error, never a `false`. Recognize it with `instanceof` or
 * `err.name === "MissingLeafFormatError"`.
 */
export class MissingLeafFormatError extends TypeError {
  public constructor() {
    super(
      'no leaf format named: pass the one the log was written with, "mmr-profile-01" or "cll-02"',
    );
    this.name = "MissingLeafFormatError";
  }
}

// The native `%TypedArray%.prototype[Symbol.toStringTag]` getter reads the
// array's internal slot: it names a real Uint8Array (a Buffer, or another
// realm's) and nothing else, where `instanceof` misses another realm's array
// and a forged `Symbol.toStringTag` or a Proxy would pass a tag comparison.
const typedArrayTag = Object.getOwnPropertyDescriptor(
  Object.getPrototypeOf(Uint8Array.prototype),
  Symbol.toStringTag,
)!.get!;

const guarded = new WeakSet<MmrHash>();

/**
 * `hash` with a rejection or a synchronous throw turned into a
 * `HashFailureError`. Only the hash function itself failing is wrapped, so a
 * bug elsewhere in a verifier never reads as a platform failure. A hash
 * already guarded is returned as is.
 */
export function guardHash(hash: MmrHash): MmrHash {
  if (guarded.has(hash)) return hash;
  const guard: MmrHash = async (...parts) => {
    // A part that is not bytes is a caller's bad input, not a platform
    // failure: it throws as a TypeError, which a verifier that catches reads
    // as a negative.
    for (const part of parts)
      if (typedArrayTag.call(part) !== "Uint8Array")
        throw new TypeError("hash input must be bytes");
    try {
      return await hash(...parts);
    } catch (error) {
      throw error instanceof HashFailureError
        ? error
        : new HashFailureError(error);
    }
  };
  guarded.add(guard);
  return guard;
}
