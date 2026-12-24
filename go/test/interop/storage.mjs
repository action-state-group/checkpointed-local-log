import { createHash } from "node:crypto";
import { access, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { pathToFileURL } from "node:url";

const [mode, backendName, target, logId, argument, secondArgument] =
  process.argv.slice(2);
if (
  mode === undefined ||
  backendName === undefined ||
  target === undefined ||
  logId === undefined
)
  throw new Error(
    "usage: storage.mjs <run|advance|verify|summary|hold|expect-contention|expect-unsupported> <jsonl|sqlite|mysql|postgres> <target> <log-id> [argument]",
  );

const dist = process.env.CLL_TS_DIST;
if (dist === undefined) throw new Error("CLL_TS_DIST is required");

const core = await import(pathToFileURL(join(dist, "index.js")).href);

const backendModule = await import(
  pathToFileURL(join(dist, `${backendName}.js`)).href
);
const baseTime = new Date("2026-09-03T12:00:00.123Z");
const witnessId = "interop-witness";

const openBackend = async () => {
  switch (backendName) {
    case "jsonl":
      return backendModule.JsonlStore.open(target);
    case "sqlite":
      return backendModule.SqliteStore.open(target, logId);
    case "mysql":
      return backendModule.MysqlStore.open(target, logId);
    case "postgres":
      return backendModule.PostgresStore.open(target, logId);
    default:
      throw new Error(`unsupported backend ${backendName}`);
  }
};

if (mode === "expect-contention") {
  try {
    const store = await openBackend();
    await store.close();
    throw new Error("second writer unexpectedly opened");
  } catch (error) {
    if (error?.code !== "contention") throw error;
  }
} else if (mode === "expect-unsupported") {
  // A SHA-384 log, which only Go builds: open refuses it, naming the hash,
  // and does not change it.
  let accepted = false;
  try {
    const store = await openBackend();
    accepted = true;
    await store.close();
  } catch (error) {
    if (
      error?.code !== "unsupported" ||
      !String(error.message).includes("sha384")
    )
      throw error;
  }
  if (accepted) throw new Error("open unexpectedly accepted a sha384 log");
} else {
  const store = await openBackend();
  let failure;
  try {
    switch (mode) {
      case "advance":
        await advance(store);
        break;
      case "run":
        if (argument === undefined)
          throw new Error('run requires a leaf format or "default"');
        await runRunner(store, argument);
        break;
      case "verify": {
        const expected = Number(argument);
        if (!Number.isSafeInteger(expected) || expected < 0)
          throw new Error("verify requires expected entry count");
        await verify(store, expected);
        break;
      }
      case "summary":
        await summary(store);
        break;
      case "hold":
        if (argument === undefined || secondArgument === undefined)
          throw new Error("hold requires ready and stop paths");
        await hold(argument, secondArgument);
        break;
      default:
        throw new Error(`unsupported mode ${mode}`);
    }
  } catch (error) {
    failure = error;
  }
  try {
    await store.close();
  } catch (error) {
    failure =
      failure === undefined
        ? error
        : new AggregateError([failure, error], "operation and close failed");
  }
  if (failure !== undefined) throw failure;
}

// Appends one entry and has this language's checkpoint runner index and
// checkpoint it, verifying what another language's runner wrote before.
// `format` applies only to a log with no leaf yet; "default" names none.
async function runRunner(store, format) {
  const sequence = (await store.scanEntries(0n, 1000)).length + 1;
  await store.append({
    value: identityFor(sequence),
    appendedAt: timeFor(sequence),
  });
  const runner = new core.CheckpointRunner(store, {
    logId,
    identity: core.createCheckpointIdentity(new Uint8Array(32).fill(7)),
    entryCadence: 1,
    clock: () => timeFor(sequence),
    ...(format === "default" ? {} : { leafFormat: format }),
  });
  if ((await runner.runOnce()) === undefined)
    throw new Error("the runner wrote nothing");
}

async function advance(store) {
  const entries = await store.scanEntries(0n, 1000);
  await verify(store, entries.length);
  const sequence = entries.length + 1;
  if (sequence > 255) throw new Error("interop sequence exceeds fixture range");

  const identity = identityFor(sequence);
  const result = await store.append({
    value: identity,
    appendedAt: timeFor(sequence),
  });
  if (result.outcome !== "inserted" || result.entry.seq !== BigInt(sequence))
    throw new Error("unexpected append result");

  const state = await store.loadCll();
  const tree = new core.MmrTree(state.nodes);
  await tree.appendLeafValue(cll02Leaf(identity));
  const checkpoint = checkpointFor(sequence);
  const previousSize = state.checkpointSize;
  const next = {
    ...state,
    size: tree.size,
    nodes: tree.nodes(),
    indexedSeq: BigInt(sequence),
    checkpoint,
    checkpointSize: tree.size,
    checkpointIndexedSeq: BigInt(sequence),
    checkpointPeaks: tree.peakHashes(),
    witnesses: [
      ...state.witnesses,
      {
        witnessId,
        checkpointSize: tree.size,
        checkpoint,
        attempts: 0,
        nextAttemptAt: timeFor(sequence),
        permanent: false,
        marks: marksFor(sequence, false),
      },
    ],
  };
  await store.commitCll(state.size, state.checkpoint, next);
  if (previousSize !== undefined)
    await completeWitness(store, previousSize, sequence - 1, sequence);
  await verify(store, sequence);
}

async function completeWitness(
  store,
  checkpointSize,
  checkpointSequence,
  currentSequence,
) {
  const current = await store.getWitness(witnessId, checkpointSize);
  if (current === undefined) throw new Error("previous witness is missing");
  const digest = createHash("sha256").update(current.checkpoint).digest("hex");
  await store.commitWitness(current.attempts, {
    ...current,
    attempts: current.attempts + 1,
    nextAttemptAt: timeFor(currentSequence),
    receipt: receiptFor(checkpointSequence),
    entryHash: digest,
    entryHashScheme: "legacy",
    leafIndex: checkpointSequence - 1,
    treeSize: currentSequence,
    permanent: false,
  });
}

// The -02 leaf, SHA-256(0x00 || entry), which every language's storage driver
// computes: this check compares backends, not leaf formats.
function cll02Leaf(entry) {
  return new Uint8Array(
    createHash("sha256").update(Uint8Array.of(0)).update(entry).digest(),
  );
}

async function verify(store, expected) {
  const entries = await store.scanEntries(0n, 1000);
  if (entries.length !== expected)
    throw new Error(`got ${entries.length} entries, want ${expected}`);

  const tree = new core.MmrTree();
  const sizes = [];
  for (const [index, entry] of entries.entries()) {
    const sequence = index + 1;
    if (
      entry.seq !== BigInt(sequence) ||
      !same(entry.value, identityFor(sequence)) ||
      entry.appendedAt.toISOString() !== timeFor(sequence).toISOString()
    )
      throw new Error(`entry ${sequence} disagrees with portable fixture`);
    await tree.appendLeafValue(cll02Leaf(entry.value));
    sizes.push(tree.size);
  }

  const state = await store.loadCll();
  if (
    state.size !== tree.size ||
    state.indexedSeq !== BigInt(expected) ||
    !sameList(state.nodes, tree.nodes()) ||
    state.witnesses.length !== expected ||
    state.firstPendingAt !== undefined
  )
    throw new Error("CLL state disagrees with portable fixture");
  if (expected === 0) {
    if (state.checkpoint !== undefined)
      throw new Error("empty fixture has a checkpoint");
    return;
  }
  if (
    state.checkpoint === undefined ||
    state.checkpointSize !== tree.size ||
    state.checkpointIndexedSeq !== BigInt(expected) ||
    !same(state.checkpoint, checkpointFor(expected)) ||
    !sameList(state.checkpointPeaks, tree.peakHashes())
  )
    throw new Error("latest checkpoint disagrees with portable fixture");

  for (const [index, size] of sizes.entries()) {
    const sequence = index + 1;
    const item = await store.getWitness(witnessId, size);
    if (item === undefined || !same(item.checkpoint, checkpointFor(sequence)))
      throw new Error(`witness ${sequence} checkpoint mismatch`);
    if (!sameMarks(item.marks, marksFor(sequence, true)))
      throw new Error(`witness ${sequence} marks mismatch`);
    if (sequence === expected) {
      if (item.attempts !== 0 || item.receipt !== undefined)
        throw new Error("latest witness is not pending");
    } else {
      verifyReceipt(item, sequence);
    }
  }
  const pending = await store.pendingWitnesses(
    new Date(baseTime.valueOf() + 24 * 60 * 60 * 1000),
    32,
  );
  if (pending.length !== 1 || pending[0].checkpointSize !== sizes.at(-1))
    throw new Error("pending witness projection mismatch");
}

function verifyReceipt(item, sequence) {
  const digest = createHash("sha256")
    .update(checkpointFor(sequence))
    .digest("hex");
  if (
    item.attempts !== 1 ||
    item.receipt === undefined ||
    !same(item.receipt, receiptFor(sequence)) ||
    item.entryHash !== digest ||
    item.entryHashScheme !== "legacy" ||
    item.leafIndex !== sequence - 1 ||
    item.treeSize !== sequence + 1
  )
    throw new Error(`witness ${sequence} receipt mismatch`);
}

function identityFor(sequence) {
  return Uint8Array.from({ length: 32 }, () => sequence);
}

function checkpointFor(sequence) {
  return Uint8Array.of(0xc0, sequence);
}

function receiptFor(sequence) {
  return Uint8Array.of(0xd0, sequence);
}

// The fixture marks of the witness row for `sequence`, as a caller writes
// them (version 0, names unsorted) and as a store keeps them. Every
// language's driver writes and checks the same values.
function marksFor(sequence, stored) {
  return {
    version: stored ? 1 : 0,
    names: stored ? ["alpha-mark", "zeta-mark"] : ["zeta-mark", "alpha-mark"],
    httpStatus: 400 + sequence,
    tip: {
      size: BigInt(sequence),
      root: sequence.toString(16).padStart(2, "0").repeat(32),
    },
    timedOutAt: timeFor(sequence),
    reason: `interop marks ${sequence}`,
  };
}

// The stored form of marks: version always, other members when set.
function marksWire(marks) {
  return {
    version: marks.version,
    ...(marks.names.length === 0 ? {} : { names: marks.names }),
    ...(marks.httpStatus === 0 ? {} : { httpStatus: marks.httpStatus }),
    ...(marks.tip === undefined
      ? {}
      : { tip: { size: String(marks.tip.size), root: marks.tip.root } }),
    ...(marks.timedOutAt === undefined
      ? {}
      : { timedOutAt: marks.timedOutAt.toISOString() }),
    ...(marks.reason === "" ? {} : { reason: marks.reason }),
  };
}

function sameMarks(left, right) {
  const text = (marks) =>
    JSON.stringify(marks, (_key, value) =>
      typeof value === "bigint" ? value.toString() : value,
    );
  return text(left) === text(right);
}

function timeFor(sequence) {
  return new Date(baseTime.valueOf() + sequence * 1000);
}

function same(left, right) {
  return Buffer.from(left).equals(Buffer.from(right));
}

function sameList(left, right) {
  return (
    left !== undefined &&
    right !== undefined &&
    left.length === right.length &&
    left.every((value, index) => same(value, right[index]))
  );
}

async function hold(readyPath, stopPath) {
  await writeFile(readyPath, "ready\n", { mode: 0o600 });
  const deadline = Date.now() + 60_000;
  while (Date.now() < deadline) {
    try {
      await access(stopPath);
      return;
    } catch (error) {
      if (error?.code !== "ENOENT") throw error;
    }
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  throw new Error("timed out waiting for stop file");
}

// Prints the log as every language reads it: entries, CLL state with witness
// rows in key order, and the root bagged from the checkpoint peaks. The
// interlock compares these byte for byte after canonical JSON encoding.
async function summary(store) {
  const b64 = (bytes) => Buffer.from(bytes).toString("base64");
  const entries = (await store.scanEntries(0n, 1000)).map((entry) => ({
    seq: String(entry.seq),
    value: b64(entry.value),
    appendedAt: entry.appendedAt.toISOString(),
  }));
  const state = await store.loadCll();
  const witnesses = [...state.witnesses]
    .sort((a, b) =>
      a.checkpointSize !== b.checkpointSize
        ? a.checkpointSize < b.checkpointSize
          ? -1
          : 1
        : Buffer.compare(Buffer.from(a.witnessId), Buffer.from(b.witnessId)),
    )
    .map((row) => {
      const {
        checkpointSize,
        checkpoint,
        nextAttemptAt,
        receipt,
        marks,
        ...rest
      } = row;
      return {
        ...rest,
        marks: marksWire(marks),
        checkpointSize: String(checkpointSize),
        checkpoint: b64(checkpoint),
        nextAttemptAt: nextAttemptAt.toISOString(),
        ...(receipt === undefined ? {} : { receipt: b64(receipt) }),
      };
    });
  const wire = {
    size: String(state.size),
    indexedSeq: String(state.indexedSeq),
    nodes: state.nodes.map(b64),
    ...(state.firstPendingAt === undefined
      ? {}
      : { firstPendingAt: state.firstPendingAt.toISOString() }),
    ...(state.checkpoint === undefined
      ? {}
      : {
          checkpoint: b64(state.checkpoint),
          checkpointSize: String(state.checkpointSize),
          checkpointIndexedSeq: String(state.checkpointIndexedSeq),
          checkpointPeaks: state.checkpointPeaks.map(b64),
        }),
    witnesses,
  };
  let root = "";
  if (state.checkpointPeaks !== undefined && state.checkpointPeaks.length) {
    let bagged = Buffer.from(state.checkpointPeaks.at(-1));
    for (let i = state.checkpointPeaks.length - 2; i >= 0; i -= 1)
      bagged = createHash("sha256")
        .update(bagged)
        .update(state.checkpointPeaks[i])
        .digest();
    root = bagged.toString("hex");
  }
  process.stdout.write(`${JSON.stringify({ entries, state: wire, root })}\n`);
}
