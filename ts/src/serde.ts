import {
  CllError,
  type CllEntry,
  type CllState,
  type WitnessState,
} from "./types.js";

export interface WireEntry {
  readonly seq: string;
  readonly value: string;
  readonly appendedAt: string;
}

export type WireWitness = Omit<
  WitnessState,
  "checkpointSize" | "checkpoint" | "nextAttemptAt" | "receipt"
> & {
  checkpointSize: string;
  checkpoint: string;
  nextAttemptAt: string;
  receipt?: string;
};

export type WireCllState = {
  size: string;
  nodes: string[];
  indexedSeq: string;
  firstPendingAt?: string;
  checkpoint?: string;
  checkpointSize?: string;
  checkpointIndexedSeq?: string;
  checkpointPeaks?: string[];
  witnesses: WireWitness[];
};

export const entryToWire = (entry: CllEntry): WireEntry => ({
  seq: String(entry.seq),
  value: Buffer.from(entry.value).toString("base64"),
  appendedAt: entry.appendedAt.toISOString(),
});

export const entryFromWire = (entry: WireEntry): CllEntry => {
  const value = Buffer.from(entry.value, "base64");
  const appendedAt = new Date(entry.appendedAt);
  if (
    value.length !== 32 ||
    !Number.isFinite(appendedAt.valueOf()) ||
    !/^(?:0|[1-9][0-9]*)$/u.test(entry.seq)
  )
    throw new CllError("corrupt", "stored CLL entry is invalid");
  return { seq: BigInt(entry.seq), value, appendedAt };
};

export const witnessToWire = (value: WitnessState): WireWitness => {
  const { receipt } = value;
  // A plain object of the persisted fields only, so what is checked is what
  // gets written: nothing of the caller's, a `toJSON` included, is copied.
  // `satisfies` makes a field added to the wire form a type error here.
  const named = {
    witnessId: value.witnessId,
    checkpointSize: String(value.checkpointSize),
    checkpoint: Buffer.from(value.checkpoint).toString("base64"),
    attempts: value.attempts,
    nextAttemptAt: value.nextAttemptAt.toISOString(),
    receipt:
      receipt === undefined
        ? undefined
        : Buffer.from(receipt).toString("base64"),
    entryHash: value.entryHash,
    entryHashScheme: value.entryHashScheme,
    leafIndex: value.leafIndex,
    treeSize: value.treeSize,
    permanent: value.permanent,
    lastError: value.lastError,
  } satisfies Record<keyof WireWitness, unknown>;
  const fields: Record<string, unknown> = Object.fromEntries(
    Object.entries(named).filter(([, field]) => field !== undefined),
  );
  checkWitnessWire(fields, "invalid");
  return fields as unknown as WireWitness;
};

const isString = (value: unknown): boolean => typeof value === "string";
const isNumber = (value: unknown): boolean => typeof value === "number";
const isBase64 = (value: unknown): boolean =>
  typeof value === "string" &&
  Buffer.from(value, "base64").toString("base64") === value;
const isTime = (value: unknown): boolean => {
  if (typeof value !== "string") return false;
  const time = new Date(value);
  return Number.isFinite(time.valueOf()) && time.toISOString() === value;
};

type FieldChecks = Readonly<Record<string, (value: unknown) => boolean>>;

/** Each field of the witness JSON in its portable encoding. */
const witnessFields: FieldChecks = {
  witnessId: isString,
  checkpointSize: (value) =>
    typeof value === "string" && /^(?:0|[1-9][0-9]*)$/u.test(value),
  checkpoint: isBase64,
  attempts: isNumber,
  nextAttemptAt: isTime,
  permanent: (value) => typeof value === "boolean",
};
const optionalWitnessFields: FieldChecks = {
  receipt: isBase64,
  entryHash: isString,
  entryHashScheme: isString,
  leafIndex: isNumber,
  treeSize: isNumber,
  lastError: isString,
};

/**
 * Checks each field of the JSON form. A reader runs it before any conversion,
 * which would turn a null time into 1970 or a number into a counter; a writer
 * runs it so that it stores nothing a reader refuses. Unknown fields are
 * accepted.
 */
function checkWitnessWire(value: unknown, code: "invalid" | "corrupt"): void {
  const wire = (value ?? {}) as Record<string, unknown>;
  const invalid = (name: string): never => {
    throw new CllError(code, `witness ${name} is invalid`);
  };
  for (const [name, valid] of Object.entries(witnessFields))
    if (!valid(wire[name])) invalid(name);
  for (const [name, valid] of Object.entries(optionalWitnessFields))
    if (wire[name] !== undefined && !valid(wire[name])) invalid(name);
}

export const witnessFromWire = (value: WireWitness): WitnessState => {
  checkWitnessWire(value, "corrupt");
  const { checkpointSize, checkpoint, nextAttemptAt, receipt, ...rest } = value;
  return {
    ...rest,
    checkpointSize: BigInt(checkpointSize),
    checkpoint: Buffer.from(checkpoint, "base64"),
    nextAttemptAt: new Date(nextAttemptAt),
    ...(receipt === undefined
      ? {}
      : { receipt: Buffer.from(receipt, "base64") }),
  };
};

export const cllToWire = (cll: CllState): WireCllState => ({
  size: String(cll.size),
  indexedSeq: String(cll.indexedSeq),
  nodes: cll.nodes.map((node) => Buffer.from(node).toString("base64")),
  ...(cll.firstPendingAt === undefined
    ? {}
    : { firstPendingAt: cll.firstPendingAt.toISOString() }),
  ...(cll.checkpoint === undefined
    ? {}
    : { checkpoint: Buffer.from(cll.checkpoint).toString("base64") }),
  ...(cll.checkpointSize === undefined
    ? {}
    : { checkpointSize: String(cll.checkpointSize) }),
  ...(cll.checkpointIndexedSeq === undefined
    ? {}
    : { checkpointIndexedSeq: String(cll.checkpointIndexedSeq) }),
  ...(cll.checkpointPeaks === undefined
    ? {}
    : {
        checkpointPeaks: cll.checkpointPeaks.map((item) =>
          Buffer.from(item).toString("base64"),
        ),
      }),
  witnesses: cll.witnesses.map(witnessToWire),
});

export const cllFromWire = (wire: WireCllState): CllState => ({
  size: BigInt(wire.size),
  indexedSeq: BigInt(wire.indexedSeq),
  nodes: wire.nodes.map((node) => Buffer.from(node, "base64")),
  ...(wire.firstPendingAt === undefined
    ? {}
    : { firstPendingAt: new Date(wire.firstPendingAt) }),
  ...(wire.checkpoint === undefined
    ? {}
    : { checkpoint: Buffer.from(wire.checkpoint, "base64") }),
  ...(wire.checkpointSize === undefined
    ? {}
    : { checkpointSize: BigInt(wire.checkpointSize) }),
  ...(wire.checkpointIndexedSeq === undefined
    ? {}
    : { checkpointIndexedSeq: BigInt(wire.checkpointIndexedSeq) }),
  ...(wire.checkpointPeaks === undefined
    ? {}
    : {
        checkpointPeaks: wire.checkpointPeaks.map((item) =>
          Buffer.from(item, "base64"),
        ),
      }),
  witnesses: wire.witnesses.map(witnessFromWire),
});
