import { validateWitness } from "./backend-state.js";
import {
  cllFromWire,
  entryFromWire,
  witnessFromWire,
  type WireCllState,
  type WireWitness,
} from "./serde.js";
import {
  CllError,
  type CllEntry,
  type CllState,
  type WitnessState,
} from "./types.js";

export interface SqlEntryRow {
  readonly seq: string | number | bigint;
  readonly value: Uint8Array;
  readonly appendedAt: string;
}

export interface SqlNodeRow {
  readonly position: string | number | bigint;
  readonly node: Uint8Array;
}

export interface SqlWitnessRow {
  readonly witnessId: string;
  readonly checkpointSize: string;
  readonly attempts: number;
  readonly witness: Uint8Array | string;
}

const text = (value: Uint8Array | string): string =>
  typeof value === "string" ? value : Buffer.from(value).toString("utf8");

const corrupt = (message: string, cause?: unknown): CllError =>
  new CllError("corrupt", message, cause === undefined ? undefined : { cause });

/** Decode and validate one relational entry row. */
export function entryFromSqlRow(row: SqlEntryRow): CllEntry {
  try {
    // SQLite stores TEXT in a BLOB column, and its bytes would read the same.
    if (!(row.value instanceof Uint8Array))
      throw new Error("entry value is not binary");
    const entry = entryFromWire({
      seq: String(row.seq),
      value: Buffer.from(row.value).toString("base64"),
      appendedAt: row.appendedAt,
    });
    if (entry.seq < 1n || entry.seq > BigInt(Number.MAX_SAFE_INTEGER))
      throw new Error("entry sequence is outside the portable range");
    return entry;
  } catch (error) {
    if (error instanceof CllError && error.code === "corrupt") throw error;
    throw corrupt("stored CLL entry is invalid", error);
  }
}

/** The entry count from `MAX(seq)`, which is null for an empty log. */
export function countFromMaximum(
  maximum: number | string | bigint | null,
): bigint {
  if (maximum === null) return 0n;
  let count: bigint;
  try {
    count = BigInt(maximum);
  } catch (error) {
    // SQLite stores a fraction or text in an INTEGER column.
    throw corrupt("stored entry sequence is not an integer", error);
  }
  if (count < 1n || count > BigInt(Number.MAX_SAFE_INTEGER))
    throw corrupt("stored entry sequence is outside the portable range");
  return count;
}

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

/** Each field of the witness JSON in its portable encoding. */
const witnessFields: Readonly<Record<string, (value: unknown) => boolean>> = {
  witnessId: isString,
  checkpointSize: (value) =>
    typeof value === "string" && /^(?:0|[1-9][0-9]*)$/u.test(value),
  checkpoint: isBase64,
  attempts: isNumber,
  nextAttemptAt: isTime,
  permanent: (value) => typeof value === "boolean",
};
const optionalWitnessFields: typeof witnessFields = {
  receipt: isBase64,
  entryHash: isString,
  entryHashScheme: isString,
  leafIndex: isNumber,
  treeSize: isNumber,
  lastError: isString,
};

/**
 * Parses the witness JSON and checks each field before any conversion, which
 * would turn a null time into 1970 or a number into a counter. Unknown fields
 * are accepted.
 */
function parseWitnessWire(json: string): WireWitness {
  const wire = JSON.parse(json) as Record<string, unknown>;
  for (const [name, valid] of Object.entries(witnessFields))
    if (!valid(wire[name])) throw new Error(`witness ${name} is invalid`);
  for (const [name, valid] of Object.entries(optionalWitnessFields))
    if (wire[name] !== undefined && !valid(wire[name]))
      throw new Error(`witness ${name} is invalid`);
  return wire as unknown as WireWitness;
}

function witnessWireFromSqlRow(row: SqlWitnessRow): WireWitness {
  try {
    const wire = parseWitnessWire(text(row.witness));
    const witness = witnessFromWire(wire);
    // The contract's witness rules, so a field of the wrong type is corrupt.
    validateWitness(witness, "corrupt");
    if (
      witness.witnessId !== row.witnessId ||
      String(witness.checkpointSize) !== row.checkpointSize ||
      witness.attempts !== row.attempts
    )
      throw new Error("witness index disagrees with payload");
    return wire;
  } catch (error) {
    throw corrupt("stored CLL witness is invalid", error);
  }
}

/** Decode and validate one indexed relational witness row. */
export function witnessFromSqlRow(row: SqlWitnessRow): WitnessState {
  return witnessFromWire(witnessWireFromSqlRow(row));
}

/** Reconstruct complete CLL state from a consistent relational snapshot. */
export function cllFromSqlRows(
  metadata: Uint8Array | string,
  nodes: readonly SqlNodeRow[],
  witnesses: readonly SqlWitnessRow[],
): CllState {
  try {
    nodes.forEach((row, index) => {
      if (BigInt(row.position) !== BigInt(index) || row.node.length !== 32)
        throw new Error("MMR node positions are not dense and valid");
    });
    const wire = JSON.parse(text(metadata)) as WireCllState;
    const cll = cllFromWire({
      ...wire,
      nodes: [],
      witnesses: witnesses.map(witnessWireFromSqlRow),
    });
    if (cll.size !== BigInt(nodes.length))
      throw new Error("stored CLL node count does not match size");
    return { ...cll, nodes: nodes.map((row) => Uint8Array.from(row.node)) };
  } catch (error) {
    if (error instanceof CllError && error.code === "corrupt") throw error;
    throw corrupt("stored relational CLL state is corrupt", error);
  }
}
