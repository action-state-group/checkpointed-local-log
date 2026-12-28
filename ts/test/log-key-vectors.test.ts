// The log id and issuer of a checkpoint, by its CWT iss and sub.
import { describe, expect, it } from "vitest";

import vectors from "../../checkpoint-conformance-vectors/log-key-vectors.json" with { type: "json" };
import { checkpointMetadata, verifyCheckpoint } from "../src/index.js";
import { unhex } from "./mldsa-cases.js";

describe("log key vectors", () => {
  it.each(vectors.cases)("$name", async ({ iss, cose_hex, expected }) => {
    const statement = unhex(cose_hex);
    // The trusted key is the issuer's, whichever log of it the checkpoint names.
    const keys = [{ logId: iss, publicKey: unhex(vectors.public_key_hex) }];
    for (const trusted of [undefined, keys]) {
      expect(await verifyCheckpoint(statement, trusted)).toBe(true);
      const metadata = await checkpointMetadata(statement, trusted);
      expect([metadata?.issuer, metadata?.logId]).toEqual([
        expected.issuer,
        expected.log_id,
      ]);
    }
  });

  it("tells each pair apart", () => {
    const logs = new Map(
      vectors.cases.map(({ name, expected }) => [
        name,
        JSON.stringify([expected.issuer, expected.log_id]),
      ]),
    );
    for (const [first, second] of vectors.different_logs)
      expect(logs.get(first!)).not.toBe(logs.get(second!));
  });
});
