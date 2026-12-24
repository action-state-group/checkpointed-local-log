import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { verifyWire02Checkpoint } from "../src/index.js";

// The Ed25519 cases of cll-03-signature-vectors/ through the -03 checkpoint
// verifier: each valid case verifies, and the two refusals suggested by
// Justin Dobson (checkpointed-local-log #304), whose signatures are valid,
// are refused for the check they isolate.
type Case = {
  id: string;
  profile: string;
  alg: number;
  key: { pub: string };
  cose_hex: string;
  expect: string;
};
const vectors = JSON.parse(
  readFileSync(resolve("../cll-03-signature-vectors/vectors.json"), "utf8"),
) as { cases: Case[] };

const refusals: Record<string, RegExp> = {
  // TypeScript reports an absent CWT_Claims as "not a map".
  "claims-missing": /CWT claims/,
  "payload-not-deterministic": /shortest form/,
};

const hex = (s: string) => Uint8Array.from(Buffer.from(s, "hex"));
const ed25519 = vectors.cases.filter(
  (c) =>
    c.profile === "default" &&
    (c.alg === -19 || c.alg === -8) &&
    (c.expect === "valid" || c.expect in refusals),
);

describe("cll-03 checkpoint refusals", () => {
  it("has the four valid Ed25519 cases and both refusals", () => {
    expect(ed25519.filter((c) => c.expect === "valid")).toHaveLength(4);
    for (const code of Object.keys(refusals))
      expect(ed25519.filter((c) => c.expect === code)).toHaveLength(1);
  });

  for (const c of ed25519) {
    it(c.id, async () => {
      const verified = verifyWire02Checkpoint(hex(c.cose_hex), hex(c.key.pub));
      if (c.expect === "valid") await expect(verified).resolves.toBeDefined();
      else await expect(verified).rejects.toThrow(refusals[c.expect]);
    });
  }
});
