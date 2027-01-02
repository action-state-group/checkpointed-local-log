import { describe, expect, it } from "vitest";
import { checkpointOutcome, verifyCheckpoint } from "../src/index.js";
import { requireCoveringKey } from "../src/trusted.js";
import vectors from "../../checkpoint-conformance-vectors/later-form-vectors.json" with { type: "json" };

describe("later-form vectors", () => {
  it.each(vectors.cases)("$name", async (c) => {
    const cose = Buffer.from(c.cose_hex, "hex");
    const keys = c.keys?.map((k) => ({
      logId: k.log_id,
      publicKey: Buffer.from(k.public_key_hex, "hex"),
    }));
    expect(await checkpointOutcome(cose, keys)).toBe(c.expected);
    // The label never makes a statement verify.
    expect(await verifyCheckpoint(cose, keys)).toBe(false);
  });

  it.each(vectors.cases.filter((c) => c.expected === "later-form"))(
    "$name waits for no key",
    async (c) => {
      // As before this outcome had a name, nothing asks to try again later.
      await requireCoveringKey(Buffer.from(c.cose_hex, "hex"), []);
    },
  );
});
