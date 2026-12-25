import { validateWitness } from "./backend-state.js";
import {
  cllFromWire,
  cllToWire,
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

function witnessWireFromSqlRow(row: SqlWitnessRow): WireWitness {
  try {
    const wire = JSON.parse(text(row.witness)) as WireWitness;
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
/** A MySQL or PostgreSQL log in the newer leaf format stores `leafSize`. */
type StoredCllState = WireCllState & { leafSize?: string; leaf?: string };

function withSize(stored: StoredCllState): WireCllState {
  const { leafSize, leaf, ...wire } = stored;
  if (!("leafSize" in stored)) return wire;
  if (
    "size" in stored ||
    leaf !== "mmr-profile-01" ||
    typeof leafSize !== "string" ||
    !/^(0|[1-9][0-9]*)$/.test(leafSize)
  )
    throw new CllError("corrupt", "stored CLL size is ambiguous");
  return { ...wire, size: leafSize };
}

/**
 * The stored state of a MySQL or PostgreSQL log in the mmr-profile-01 leaf
 * format. Its size is the member `leafSize`, not `size`, which every earlier
 * release requires: such a release cannot load the state, so it writes no leaf
 * and no checkpoint.
 */
export function guardedCllToWire(state: CllState): object {
  const { size, ...wire } = cllToWire(state);
  return { leafSize: size, ...wire, leaf: "mmr-profile-01" };
}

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
    const wire = withSize(JSON.parse(text(metadata)) as StoredCllState);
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
