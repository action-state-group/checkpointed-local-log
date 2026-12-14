// SPDX-License-Identifier: Apache-2.0
import { describe, expect, it } from "vitest";
import * as browser from "../src/browser.js";
import { verifyEd25519 as strict } from "../src/ed25519.js";
import * as node from "../src/index.js";

const hex = (text: string): Uint8Array =>
  Uint8Array.from(Buffer.from(text, "hex"));

// RFC 8032 section 7.1, test 1.
const publicKey = hex(
  "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
);
const signature = hex(
  "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
);
const identity = hex(
  "0100000000000000000000000000000000000000000000000000000000000000",
);

describe.each([
  ["node", node],
  ["browser", browser],
])("the %s entry exports the strict verifyEd25519", (_name, entry) => {
  it("is the strict verifier", () => {
    expect(entry.verifyEd25519).toBe(strict);
  });
  it("verifies a valid signature and refuses a flipped one", () => {
    expect(entry.verifyEd25519(publicKey, new Uint8Array(), signature)).toBe(
      true,
    );
    const flipped = Uint8Array.from(signature);
    flipped[63]! ^= 1;
    expect(entry.verifyEd25519(publicKey, new Uint8Array(), flipped)).toBe(
      false,
    );
  });
  it("refuses a small-order public key", () => {
    expect(
      entry.verifyEd25519(identity, new Uint8Array(), new Uint8Array(64)),
    ).toBe(false);
  });
});
