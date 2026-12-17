import { expect } from "vitest";
import {
  CheckpointRunner,
  CllError,
  createCheckpointIdentity,
  type CllBackend,
  type WitnessMarks,
  type WitnessState,
} from "../src/index.js";

const at = new Date("2026-09-01T12:00:00Z");
const value = (byte: number) => Uint8Array.from({ length: 32 }, () => byte);

/** Complete behavior contract executed unchanged against every backend. */
export async function backendContract(backend: CllBackend): Promise<void> {
  const [first, second] = await Promise.all([
    backend.append({ value: value(1), appendedAt: at }),
    backend.append({ value: value(2), appendedAt: at }),
  ]);
  expect(new Set([first.entry.seq, second.entry.seq])).toEqual(
    new Set([1n, 2n]),
  );

  const duplicate = await backend.append({
    value: value(1),
    appendedAt: new Date(at.valueOf() + 10_000),
  });
  expect(duplicate.outcome).toBe("idempotent");
  expect(duplicate.entry.seq).toBe(first.entry.seq);
  expect(duplicate.entry.appendedAt).toEqual(at);

  const scanned = await backend.scanEntries(0n, 2);
  expect(scanned.map((entry) => entry.seq)).toEqual([1n, 2n]);
  scanned[0]!.value[0] = 99;
  expect((await backend.getEntry(value(1))).value[0]).toBe(1);

  await expect(
    backend.append({ value: Uint8Array.of(1), appendedAt: at }),
  ).rejects.toMatchObject({ code: "invalid" } satisfies Partial<CllError>);
  await expect(backend.scanEntries(-1n, 1)).rejects.toMatchObject({
    code: "invalid",
  } satisfies Partial<CllError>);
  await expect(
    backend.scanEntries(BigInt(Number.MAX_SAFE_INTEGER) + 1n, 1),
  ).rejects.toMatchObject({ code: "invalid" } satisfies Partial<CllError>);
  await expect(backend.scanEntries(0n, 1.5)).rejects.toMatchObject({
    code: "invalid",
  } satisfies Partial<CllError>);
  await expect(backend.getEntry(value(9))).rejects.toMatchObject({
    code: "not_found",
  } satisfies Partial<CllError>);
  await expect(backend.getWitness("", 0n)).rejects.toMatchObject({
    code: "invalid",
  } satisfies Partial<CllError>);
  await expect(backend.getWitness("absent", 1n)).resolves.toBeUndefined();

  const runner = new CheckpointRunner(backend, {
    logId: "contract",
    identity: createCheckpointIdentity(new Uint8Array(32)),
    entryCadence: 1,
    clock: () => at,
  });
  await expect(runner.runOnce()).resolves.toBeDefined();
  const checkpointed = await backend.loadCll();
  expect(checkpointed.indexedSeq).toBe(2n);
  expect(checkpointed.checkpointSize).toBe(checkpointed.size);
  const { checkpointPeaks: _checkpointPeaks, ...partialCheckpoint } =
    checkpointed;
  await expect(
    backend.commitCll(
      checkpointed.size,
      checkpointed.checkpoint,
      partialCheckpoint,
    ),
  ).rejects.toMatchObject({ code: "invalid" } satisfies Partial<CllError>);
  await expect(
    backend.commitCll(checkpointed.size, checkpointed.checkpoint, {
      ...checkpointed,
      checkpointSize: checkpointed.checkpointSize! - 1n,
    }),
  ).rejects.toMatchObject({ code: "contention" } satisfies Partial<CllError>);

  const witness: WitnessState = {
    witnessId: "witness",
    checkpointSize: checkpointed.size,
    checkpoint: checkpointed.checkpoint!,
    attempts: 0,
    nextAttemptAt: at,
    permanent: false,
  };
  await backend.commitCll(checkpointed.size, checkpointed.checkpoint, {
    ...checkpointed,
    witnesses: [...checkpointed.witnesses, witness],
  });
  expect(await backend.pendingWitnesses(at, 1)).toHaveLength(1);
  const stale = await backend.loadCll();
  await backend.commitWitness(0, {
    ...witness,
    attempts: 1,
    permanent: true,
    lastError: "rejected",
  });
  expect(
    (await backend.getWitness("witness", checkpointed.size))?.attempts,
  ).toBe(1);
  const secondWitness: WitnessState = {
    ...witness,
    witnessId: "second-witness",
  };
  await backend.commitCll(stale.size, stale.checkpoint, {
    ...stale,
    witnesses: [...stale.witnesses, secondWitness],
  });
  expect(
    (await backend.getWitness("witness", checkpointed.size))?.attempts,
  ).toBe(1);
  expect(
    await backend.getWitness("second-witness", checkpointed.size),
  ).toBeDefined();
  await expect(backend.commitWitness(0, witness)).rejects.toMatchObject({
    code: "contention",
  } satisfies Partial<CllError>);
  // Validation precedes the stored-row lookup, and a row cannot be rebound.
  await expect(
    backend.commitWitness(0, {
      ...witness,
      witnessId: "missing",
      lastError: "x".repeat(4097),
    }),
  ).rejects.toMatchObject({ code: "invalid" } satisfies Partial<CllError>);
  await expect(
    backend.commitWitness(0, {
      ...secondWitness,
      attempts: 1,
      checkpoint: Uint8Array.of(1),
    }),
  ).rejects.toMatchObject({ code: "contention" } satisfies Partial<CllError>);
  await expect(
    backend.commitWitness(0, { ...secondWitness, entryHash: "ab".repeat(32) }),
  ).rejects.toMatchObject({ code: "invalid" } satisfies Partial<CllError>);
  const current = await backend.loadCll();
  await expect(
    backend.commitCll(current.size, current.checkpoint, {
      ...current,
      witnesses: [secondWitness, secondWitness],
    }),
  ).rejects.toMatchObject({ code: "invalid" } satisfies Partial<CllError>);
  await expect(
    backend.commitCll(current.size, current.checkpoint, {
      ...current,
      nodes: [...current.nodes, value(5)],
      size: current.size + 1n,
    }),
  ).rejects.toMatchObject({ code: "invalid" } satisfies Partial<CllError>);
  // Pending order is numeric checkpoint size, then witness ID.
  const due = (witnessId: string): WitnessState => ({
    ...witness,
    witnessId,
  });
  await backend.commitCll(current.size, current.checkpoint, {
    ...current,
    witnesses: [due("zeta"), due("alpha")],
  });
  expect(
    (await backend.pendingWitnesses(at, 32)).map((row) => row.witnessId),
  ).toEqual(["alpha", "second-witness", "zeta"]);
  await backend.close();
  await backend.close();
  await expect(backend.scanEntries(0n, 1)).rejects.toMatchObject({
    code: "closed",
  } satisfies Partial<CllError>);
  await expect(
    backend.append({ value: value(8), appendedAt: at }),
  ).rejects.toMatchObject({ code: "closed" } satisfies Partial<CllError>);
  await backend.close();
}

export async function crossHandleContract(
  first: CllBackend,
  second: CllBackend,
): Promise<void> {
  const results = await Promise.all([
    first.append({ value: value(3), appendedAt: at }),
    second.append({ value: value(4), appendedAt: at }),
  ]);
  expect(new Set(results.map((item) => item.entry.seq))).toEqual(
    new Set([1n, 2n]),
  );
  expect(await first.scanEntries(0n, 10)).toHaveLength(2);
  expect(await second.scanEntries(0n, 10)).toHaveLength(2);
}

const row = (
  witnessId: string,
  extra: Partial<WitnessState> = {},
): WitnessState => ({
  witnessId,
  checkpointSize: 1n,
  checkpoint: Uint8Array.of(1),
  attempts: 0,
  nextAttemptAt: at,
  permanent: false,
  ...extra,
});

/** Witness marks behave the same on every backend; it needs a fresh log. */
export async function marksContract(backend: CllBackend): Promise<void> {
  const names = ["zeta", "alpha"];
  const tip = { size: 0n, root: "ab".repeat(32) };
  const timedOutAt = new Date("2026-09-01T11:00:00.000Z");
  const full = row("full", {
    marks: { names, httpStatus: 504, tip, timedOutAt, reason: "slow" },
  });
  await backend.commitCll(0n, undefined, {
    size: 0n,
    nodes: [],
    indexedSeq: 0n,
    witnesses: [row("bare"), full, row("v1", { marks: { version: 1 } })],
  });
  // The caller's own values do not reach stored state.
  names.push("late");
  (tip as { root: string }).root = "cd".repeat(32);
  timedOutAt.setTime(0);

  // A row with no marks is stamped; every field round-trips; names sort.
  expect((await backend.getWitness("bare", 1n))?.marks).toEqual({
    version: 1,
    names: [],
    httpStatus: 0,
    reason: "",
  });
  expect((await backend.getWitness("v1", 1n))?.marks?.version).toBe(1);
  const stored = (await backend.getWitness("full", 1n))!;
  expect(stored.marks).toEqual({
    version: 1,
    names: ["alpha", "zeta"],
    httpStatus: 504,
    tip: { size: 0n, root: "ab".repeat(32) },
    timedOutAt: new Date("2026-09-01T11:00:00.000Z"),
    reason: "slow",
  });

  // A returned row is a copy, from getWitness and from pendingWitnesses.
  const names2 = stored.marks!.names as string[];
  names2.push("x");
  (stored.marks!.tip as { root: string }).root = "00";
  stored.marks!.timedOutAt!.setTime(0);
  const pending = (await backend.pendingWitnesses(at, 10)).find(
    (item) => item.witnessId === "full",
  )!;
  (pending.marks!.names as string[]).push("y");
  const again = (await backend.getWitness("full", 1n))!;
  expect(again.marks).toEqual({
    version: 1,
    names: ["alpha", "zeta"],
    httpStatus: 504,
    tip: { size: 0n, root: "ab".repeat(32) },
    timedOutAt: new Date("2026-09-01T11:00:00.000Z"),
    reason: "slow",
  });

  // Changing the marks leaves lastError alone.
  await backend.commitWitness(
    0,
    row("full", {
      attempts: 1,
      lastError: "boom",
      marks: { names: ["b", "a"], httpStatus: 200 },
    }),
  );
  await backend.commitWitness(
    1,
    row("full", {
      attempts: 1,
      lastError: "boom",
      marks: { version: 1, names: ["c"], reason: "later" },
    }),
  );
  const changed = (await backend.getWitness("full", 1n))!;
  expect(changed.lastError).toBe("boom");
  expect(changed.marks).toEqual({
    version: 1,
    names: ["c"],
    httpStatus: 0,
    reason: "later",
  });

  // Invalid marks are refused and change nothing.
  const root = "ab".repeat(32);
  const cases: Record<string, WitnessMarks> = {
    "duplicate names": { names: ["a", "a"] },
    "nine names": { names: Array.from({ length: 9 }, (_, i) => `n${i}`) },
    "bad identifier": { names: ["has space"] },
    "status 99": { httpStatus: 99 },
    "status 600": { httpStatus: 600 },
    "short root": { tip: { size: 1n, root: "ab" } },
    "uppercase root": { tip: { size: 1n, root: "AB".repeat(32) } },
    "non-hex root": { tip: { size: 1n, root: "zz".repeat(32) } },
    "sha384 root": { tip: { size: 1n, root: "ab".repeat(48) } },
    "tip size past portable": {
      tip: { size: BigInt(Number.MAX_SAFE_INTEGER) + 1n, root },
    },
    "bad time": { timedOutAt: new Date(Number.NaN) },
    "long reason": { reason: "x".repeat(257) },
    "long multibyte reason": { reason: "é".repeat(129) },
    "version 2": { version: 2 },
  };
  for (const [label, marks] of Object.entries(cases)) {
    await expect(
      backend.commitWitness(1, row("full", { attempts: 2, marks })),
      label,
    ).rejects.toMatchObject({ code: "invalid" } satisfies Partial<CllError>);
    await expect(
      backend.commitCll(0n, undefined, {
        size: 0n,
        nodes: [],
        indexedSeq: 0n,
        witnesses: [row(`new-${label.replaceAll(" ", "-")}`, { marks })],
      }),
      label,
    ).rejects.toMatchObject({ code: "invalid" } satisfies Partial<CllError>);
  }
  expect(await backend.getWitness("full", 1n)).toEqual(changed);
  // A 256-byte reason and a 8-name list are the limits, and are accepted.
  await backend.commitWitness(
    1,
    row("full", {
      attempts: 2,
      marks: {
        names: Array.from({ length: 8 }, (_, i) => `n${i}`),
        reason: "x".repeat(256),
        tip: { size: BigInt(Number.MAX_SAFE_INTEGER), root },
        httpStatus: 599,
      },
    }),
  );
}
