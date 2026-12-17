import type {
  CllEntry,
  CllState,
  WitnessMarks,
  WitnessState,
} from "./types.js";

export const cloneEntry = (value: CllEntry): CllEntry => ({
  ...value,
  value: Uint8Array.from(value.value),
  appendedAt: new Date(value.appendedAt),
});

export const cloneMarks = (value: WitnessMarks): WitnessMarks => ({
  ...value,
  ...(value.names === undefined ? {} : { names: [...value.names] }),
  ...(value.tip === undefined ? {} : { tip: { ...value.tip } }),
  ...(value.timedOutAt === undefined
    ? {}
    : { timedOutAt: new Date(value.timedOutAt) }),
});

export const cloneWitness = (value: WitnessState): WitnessState => ({
  ...value,
  checkpoint: Uint8Array.from(value.checkpoint),
  nextAttemptAt: new Date(value.nextAttemptAt),
  ...(value.receipt === undefined
    ? {}
    : { receipt: Uint8Array.from(value.receipt) }),
  ...(value.marks === undefined ? {} : { marks: cloneMarks(value.marks) }),
});

export const cloneCll = (value: CllState): CllState => ({
  ...value,
  nodes: value.nodes.map((item) => Uint8Array.from(item)),
  ...(value.firstPendingAt === undefined
    ? {}
    : { firstPendingAt: new Date(value.firstPendingAt) }),
  ...(value.checkpoint === undefined
    ? {}
    : { checkpoint: Uint8Array.from(value.checkpoint) }),
  ...(value.checkpointPeaks === undefined
    ? {}
    : {
        checkpointPeaks: value.checkpointPeaks.map((item) =>
          Uint8Array.from(item),
        ),
      }),
  witnesses: value.witnesses.map(cloneWitness),
});
