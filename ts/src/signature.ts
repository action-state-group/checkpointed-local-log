// SPDX-License-Identifier: Apache-2.0
// The raw public keys the draft-form checkpoint verifier and Counting Receipts
// take, their key identifiers and signatures. A key's length gives its
// algorithm: 32 bytes Ed25519, 1952 ML-DSA-65, 2592 ML-DSA-87. Used by the
// Node and browser entries, so it reaches no Node built-in.
import { sha384 } from "@noble/hashes/sha2.js";
import { ml_dsa65, ml_dsa87 } from "@noble/post-quantum/ml-dsa.js";
import { encode, rfc8949EncodeOptions } from "cborg";
import { verifyEd25519 } from "./ed25519.js";
import { sha256 } from "./sha256.js";

/**
 * A public key trusted to sign the checkpoints of one log. Its length gives
 * its algorithm: 32 bytes Ed25519, 1952 ML-DSA-65, 2592 ML-DSA-87; a key of
 * any other length covers no statement.
 */
/**
 * A key trusted for one log, `(iss, sub)`: `logId` is the `iss`, and `sub` is
 * given only when it differs from it, so a key given with the issuer only never
 * counts for the issuer's other logs.
 */
export interface TrustedKey {
  readonly logId: string;
  readonly sub?: string;
  readonly publicKey: Uint8Array;
}

/** One copy of the keys, so a caller cannot change what is trusted. */
export const copyTrustedKeys = (
  keys: readonly TrustedKey[] | undefined,
): readonly TrustedKey[] | undefined =>
  keys?.map(({ logId, sub, publicKey }) => ({
    logId,
    ...(sub === undefined ? {} : { sub }),
    publicKey: Uint8Array.from(publicKey),
  }));

/** The COSE algorithms `publicKey` signs with; `undefined` for any other length. */
export function keyAlgs(publicKey: Uint8Array): readonly bigint[] | undefined {
  switch (publicKey.length) {
    case 32:
      return [-19n, -8n];
    case 1952:
      return [-49n];
    case 2592:
      return [-50n];
    default:
      return undefined;
  }
}

/**
 * How a current-form checkpoint is checked. `"cnsa2"` is CNSA 2.0: ML-DSA-87
 * only, a SHA-384 `kid`, and a log hashed with SHA-384.
 */
export type SignatureProfile = "default" | "cnsa2";

/** Throws for any other value, which a caller without types can pass. */
export function checkProfile(profile: SignatureProfile): void {
  if (profile !== "default" && profile !== "cnsa2")
    throw new TypeError("profile must be default or cnsa2");
}

/**
 * The `kid` of `publicKey` signing under `alg`: the raw Ed25519 key, or the
 * SHA-256 COSE Key Thumbprint (RFC 9679) of an ML-DSA key, SHA-384 under
 * `"cnsa2"`.
 */
export function keyId(
  publicKey: Uint8Array,
  alg: bigint,
  profile: SignatureProfile = "default",
): Uint8Array {
  if (publicKey.length === 32) return publicKey;
  const hash = profile === "cnsa2" ? sha384 : sha256;
  return hash(
    encode(
      new Map<number, number | bigint | Uint8Array>([
        [1, 7],
        [3, alg],
        [-1, publicKey],
      ]),
      rfc8949EncodeOptions,
    ),
  );
}

/** Ed25519 strictly, ML-DSA with the empty context. */
export function verifySignature(
  publicKey: Uint8Array,
  alg: bigint,
  message: Uint8Array,
  signature: Uint8Array,
): boolean {
  if (!keyAlgs(publicKey)?.includes(alg)) return false;
  if (publicKey.length === 32)
    return verifyEd25519(publicKey, message, signature);
  const scheme = alg === -49n ? ml_dsa65 : ml_dsa87;
  if (signature.length !== (alg === -49n ? 3309 : 4627)) return false;
  try {
    return scheme.verify(signature, message, publicKey);
  } catch {
    return false;
  }
}
