// SPDX-License-Identifier: Apache-2.0
// The shape of go/witness/testdata/mldsa_continuity.json, shared by the Node
// and headless-browser tests.
export type MldsaDocument = {
  now: number;
  policy: { allowance: number; max_cadence: number; default_cadence: number };
  producers: Record<string, string>;
  services: Record<string, string>;
  checkpoints: Record<string, { cose_hex: string; digest: string }>;
  refused_checkpoints: { why: string; producer: string; cose_hex: string }[];
  encoding_producer: string;
  encodings: { why: string; cose_hex: string; accepted: boolean }[];
  receipts: {
    why: string;
    producer: string;
    service: string;
    receipt_hex: string;
    counted: boolean;
  }[];
};

export const mldsaDocument = (value: unknown): MldsaDocument =>
  value as MldsaDocument;

export const unhex = (text: string): Uint8Array =>
  Uint8Array.from(text.match(/../gu) ?? [], (byte) =>
    Number.parseInt(byte, 16),
  );

export const flip = (data: Uint8Array): Uint8Array => {
  const out = data.slice();
  out[out.length - 1]! ^= 1;
  return out;
};
