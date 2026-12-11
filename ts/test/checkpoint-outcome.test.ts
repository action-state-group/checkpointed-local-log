// checkpointOutcome says why a statement does or does not verify.
import { describe, expect, it } from "vitest";

import vectors from "../../checkpoint-conformance-vectors/outcome-vectors.json" with { type: "json" };
import { checkpointOutcome, verifyCheckpoint } from "../src/index.js";
import { outcomeCases } from "./outcome-cases.js";

describe("checkpointOutcome", () => {
  for (const { name, cose, keys, expected, alg } of outcomeCases(vectors)) {
    it(`${name}: ${expected}`, async () => {
      expect(await checkpointOutcome(cose, keys)).toBe(expected);
      // The outcome only names the reason: it is "verified" exactly when the
      // verifier accepts. The one exception is -19 with no key list, which
      // verifyCheckpoint refuses and this function checks under its own kid.
      if (!(alg === -19 && keys === undefined))
        expect(await verifyCheckpoint(cose, keys)).toBe(
          expected === "verified",
        );
    });
  }

  it("reads the key list as it stands at the call", async () => {
    const covered = outcomeCases(vectors).find(
      ({ name }) => name === "eddsa valid, covering key",
    )!;
    const keys: NonNullable<typeof covered.keys> = [];
    const verified = verifyCheckpoint(covered.cose, keys);
    const outcome = checkpointOutcome(covered.cose, keys);
    keys.push(...covered.keys!);
    expect(await verified).toBe(false);
    expect(await outcome).toBe("no-covering-key");
  });

  it("reads input that is not a statement as malformed", async () => {
    expect(await checkpointOutcome(new Uint8Array())).toBe("malformed");
    expect(await checkpointOutcome(new Uint8Array(), [])).toBe("malformed");
    expect(
      await checkpointOutcome(undefined as unknown as Uint8Array, []),
    ).toBe("malformed");
  });
});
