// One well-signed checkpoint in other encodings: every reader refuses each
// form that breaks the rule and takes each control.
import { describe, expect, it } from "vitest";

import vectors from "../../checkpoint-conformance-vectors/encoding-vectors.json" with { type: "json" };
import {
  checkpointOutcome,
  verifyCheckpoint,
  verifyWire02Checkpoint,
} from "../src/index.js";
import { unhex } from "./mldsa-cases.js";

describe("encoding vectors", () => {
  const key = unhex(vectors.public_key_hex);
  for (const { name, expected, statement_hex } of vectors.cases) {
    it(`${name}: ${expected}`, async () => {
      const statement = unhex(statement_hex);
      const verified = expected === "verified";
      expect(await checkpointOutcome(statement)).toBe(expected);
      expect(await verifyCheckpoint(statement)).toBe(verified);
      const wire = verifyWire02Checkpoint(statement, key);
      if (verified) await wire;
      else await expect(wire).rejects.toThrow();
    });
  }
});
