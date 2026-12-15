// The cases of checkpoint-conformance-vectors/outcome-vectors.json, shared by
// the Node and browser tests.
import type { CheckpointOutcome } from "../src/checkpoint-verify.js";
import type { TrustedKey } from "../src/signature.js";
import { unhex } from "./mldsa-cases.js";

interface OutcomeVectors {
  readonly keys: Record<
    string,
    { log_id: string; alg: number; public_key_hex: string }
  >;
  readonly statements: Record<string, string>;
  readonly order_only_fields: Record<
    string,
    {
      log_id: string;
      key_id: string;
      log_size: number;
      prev_size: number;
      issued_at: string;
      root: string;
      prev_root: string;
      cadence: number | null;
    }
  >;
  readonly cases: readonly {
    name: string;
    statement: string;
    keys: string[] | null;
    expected: string;
    rust_0_2_0_order?: boolean;
  }[];
}

export function outcomeCases(document: unknown) {
  const vectors = document as OutcomeVectors;
  return vectors.cases.map(
    ({ name, statement, keys, expected, rust_0_2_0_order }) => ({
      name,
      statement,
      cose: unhex(vectors.statements[statement]!),
      keys: keys?.map((key): TrustedKey => {
        const { log_id, public_key_hex } = vectors.keys[key]!;
        return { logId: log_id, publicKey: unhex(public_key_hex) };
      }),
      expected: expected as CheckpointOutcome,
      rust020Order: rust_0_2_0_order ?? false,
      orderOnly:
        expected === "claims-not-deterministic"
          ? vectors.order_only_fields[statement]
          : undefined,
      alg: statement.startsWith("ed25519 ")
        ? -19
        : statement.startsWith("ml-dsa")
          ? -49
          : -8,
    }),
  );
}
