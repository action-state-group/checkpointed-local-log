import { describe, expect, it } from "vitest";

import { cllFromSqlRows, guardedCllToWire } from "../src/sql-state.js";

const empty = { size: 0n, indexedSeq: 0n, nodes: [], witnesses: [] };

describe("a MySQL or PostgreSQL state in the newer leaf format", () => {
  it("has no size member, which every earlier release requires", () => {
    const stored = JSON.stringify(guardedCllToWire(empty));
    expect(stored).toBe(
      '{"leafSize":"0","indexedSeq":"0","nodes":[],"witnesses":[],"leaf":"mmr-profile-01"}',
    );
    expect(cllFromSqlRows(stored, [], []).size).toBe(0n);
  });

  it("is corrupt when its size is ambiguous", () => {
    for (const stored of [
      '{"leafSize":"0","size":"0","indexedSeq":"0","leaf":"mmr-profile-01"}',
      '{"leafSize":"0","indexedSeq":"0"}',
      '{"leafSize":null,"size":"0","indexedSeq":"0"}',
      '{"leafSize":0,"indexedSeq":"0","leaf":"mmr-profile-01"}',
      '{"leafSize":"00","indexedSeq":"0","leaf":"mmr-profile-01"}',
    ])
      expect(() => cllFromSqlRows(stored, [], [])).toThrow("ambiguous");
  });
});
