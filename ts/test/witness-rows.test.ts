// SPDX-License-Identifier: Apache-2.0
// The shared witnessRows vectors: an optional witness member null is corrupt
// (an optional value is absent, never null; docs/backend-contract.md), and
// the same row with the member absent or present decodes.
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

import { witnessFromWire } from "../src/serde.js";

interface RowCase {
  readonly name: string;
  readonly row: unknown;
  readonly expect: "ok" | "corrupt";
}

const { witnessRows } = JSON.parse(
  readFileSync(
    new URL("../src/conformance/vectors.json", import.meta.url),
    "utf8",
  ),
) as { witnessRows: readonly RowCase[] };

describe("stored witness rows from the shared vectors", () => {
  it("covers every optional member in all three states", () => {
    expect(witnessRows).toHaveLength(21);
  });

  it.each(witnessRows.map((c) => [c.name, c] as const))("%s", (_name, c) => {
    const read = () => witnessFromWire(c.row as never);
    if (c.expect === "corrupt") {
      expect(read).toThrowError(expect.objectContaining({ code: "corrupt" }));
    } else {
      expect(read).not.toThrow();
    }
  });
});
