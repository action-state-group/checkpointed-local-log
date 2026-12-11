// SPDX-License-Identifier: Apache-2.0
// ML-DSA checkpoints under trusted keys: verification, witness delivery and
// the optional Checkpoint-Key header, over the first and grown statements the
// Go library signed: testdata/checkpoint_key.json, a copy of
// go/witness/testdata/checkpoint_key.json that a Go test keeps current.
import {
  createHash,
  createPrivateKey,
  createPublicKey,
  sign,
} from "node:crypto";
import { readFileSync } from "node:fs";
import { createServer, type IncomingMessage, type Server } from "node:http";
import { type AddressInfo } from "node:net";
import { resolve } from "node:path";
import { decode, encode, rfc8949EncodeOptions } from "cborg";
import { afterEach, describe, expect, it } from "vitest";

import * as browser from "../src/browser.js";
import {
  checkpointEntryHash,
  checkpointMetadata,
  checkpointOutcome,
  HttpWitnessClient,
  ReceiptVerifier,
  verifyCheckpoint,
  WitnessDeliveryRunner,
  type TrustedKey,
  type WitnessState,
  type WitnessStateStore,
} from "../src/index.js";
import { coveringKey } from "../src/checkpoint-verify.js";
import { unhex, flip } from "./mldsa-cases.js";

interface Log {
  alg: number;
  log_id: string;
  public_key_hex: string;
  statements_hex: string[];
}
const logs = (
  JSON.parse(
    readFileSync(resolve("test/testdata/checkpoint_key.json"), "utf8"),
  ) as { logs: Log[] }
).logs;
const mldsa = logs.filter((log) => log.alg !== -8);
const key = (log: Log, logId = log.log_id): TrustedKey => ({
  logId,
  publicKey: unhex(log.public_key_hex),
});
const statements = (log: Log): Uint8Array[] => log.statements_hex.map(unhex);

/** A throwaway Ed25519 key from a one-byte seed. */
function ed25519(seed: number) {
  const secret = createPrivateKey({
    key: Buffer.concat([
      Buffer.from("302e020100300506032b657004220420", "hex"),
      Buffer.alloc(32, seed),
    ]),
    format: "der",
    type: "pkcs8",
  });
  const publicKey = Uint8Array.from(
    createPublicKey(secret)
      .export({ format: "der", type: "spki" })
      .subarray(-32),
  );
  return { secret, publicKey };
}
const authority = ed25519(7);

/** The receipt of a one-leaf log whose leaf is `entry`, under `authority`. */
function receiptFor(entry: Uint8Array): Uint8Array {
  const header = encode(
    new Map<number, number>([
      [1, -8],
      [395, 1],
    ]),
    rfc8949EncodeOptions,
  );
  const root = Uint8Array.from(
    createHash("sha256")
      .update(Uint8Array.from([0]))
      .update(entry)
      .digest(),
  );
  const toSign = encode(
    ["Signature1", header, new Uint8Array(), root],
    rfc8949EncodeOptions,
  );
  const body = encode(
    [
      header,
      new Map([[396, new Map([[-1, [encode([1, 0, []])]]])]]),
      null,
      Uint8Array.from(sign(null, toSign, authority.secret)),
    ],
    rfc8949EncodeOptions,
  );
  return Uint8Array.from([0xd2, ...body]);
}

const servers: Server[] = [];
afterEach(() => {
  for (const server of servers.splice(0)) server.close();
});

/** A witness answering each checkpoint with its own entry hash. */
async function witness(keys: readonly TrustedKey[]): Promise<{
  url: URL;
  seen: (string | undefined)[];
}> {
  const seen: (string | undefined)[] = [];
  const body = (request: IncomingMessage): Promise<Buffer> =>
    new Promise((done) => {
      const chunks: Buffer[] = [];
      request.on("data", (chunk: Buffer) => chunks.push(chunk));
      request.on("end", () => done(Buffer.concat(chunks)));
    });
  const server = createServer((request, response) => {
    void body(request).then(async (cose) => {
      seen.push(request.headers["checkpoint-key"] as string | undefined);
      const hash = await checkpointEntryHash(cose, keys);
      response.end(
        JSON.stringify({
          receipt_b64: Buffer.from(receiptFor(hash!)).toString("base64"),
          entry_hash: Buffer.from(hash!).toString("hex"),
          entry_hash_scheme: "legacy",
          leaf_index: 0,
          tree_size: 1,
        }),
      );
    });
  });
  servers.push(server);
  await new Promise<void>((done) => server.listen(0, "127.0.0.1", done));
  const { port } = server.address() as AddressInfo;
  return { url: new URL(`http://127.0.0.1:${port}`), seen };
}

/** The witness rows of one log, as the delivery runner reads them. */
function rows(statementsOf: Uint8Array[]): {
  store: WitnessStateStore;
  rows: WitnessState[];
} {
  const held: WitnessState[] = statementsOf.map((checkpoint, index) => ({
    witnessId: "w-a",
    // The MMR sizes after one and two entries.
    checkpointSize: BigInt(2 * index + 1),
    checkpoint,
    attempts: 0,
    nextAttemptAt: new Date(0),
    permanent: false,
  }));
  return {
    rows: held,
    store: {
      pendingWitnesses: async () =>
        held.filter((row) => row.receipt === undefined && !row.permanent),
      pendingWitnessesFor: async () =>
        held.filter((row) => row.receipt === undefined && !row.permanent),
      getWitness: async (_witness: string, size: bigint) =>
        held.find((row) => row.checkpointSize === size),
      commitWitness: async (_expected: number, next: WitnessState) => {
        held[held.findIndex((r) => r.checkpointSize === next.checkpointSize)] =
          next;
      },
    } as unknown as WitnessStateStore,
  };
}

const run = (
  store: WitnessStateStore,
  client: HttpWitnessClient,
  trustedKeys?: readonly TrustedKey[],
): Promise<number> =>
  new WitnessDeliveryRunner(store, new Map([["w-a", client]]), {
    verifiers: new Map([
      ["w-a", new ReceiptVerifier(authority.publicKey, trustedKeys)],
    ]),
    now: () => new Date(1),
    ...(trustedKeys === undefined ? {} : { trustedKeys }),
  }).runOnce();

describe("trusted checkpoint keys", () => {
  it("verify the first and grown statement and nothing else", async () => {
    expect(logs).toHaveLength(3);
    for (const log of logs) {
      const others = logs
        .filter((other) => other.alg !== log.alg)
        .map((other) => key(other, log.log_id));
      for (const statement of statements(log)) {
        expect(await verifyCheckpoint(statement, [key(log)])).toBe(true);
        // No fallback to the statement's own kid, Ed25519 included.
        for (const keys of [[], [key(log, "another-log")], others])
          expect(await verifyCheckpoint(statement, keys)).toBe(false);
        expect(await verifyCheckpoint(flip(statement), [key(log)])).toBe(false);
        // Without keys only Ed25519 verifies, as before, in both entries.
        expect(await verifyCheckpoint(statement)).toBe(log.alg === -8);
        expect(await browser.verifyCheckpoint(statement)).toBe(log.alg === -8);
        // The browser entry answers as the Node entry does.
        for (const keys of [
          undefined,
          [key(log)],
          [],
          [key(log, "another-log")],
          others,
        ])
          for (const input of [statement, flip(statement)]) {
            expect(await browser.verifyCheckpoint(input, keys)).toBe(
              await verifyCheckpoint(input, keys),
            );
            expect(await browser.checkpointMetadata(input, keys)).toEqual(
              await checkpointMetadata(input, keys),
            );
            expect(await browser.checkpointOutcome(input, keys)).toBe(
              await checkpointOutcome(input, keys),
            );
          }
      }
    }
  });

  it("accept a validly signed header in any order, and refuse an unknown crit", async () => {
    const log = logs.find((each) => each.alg === -8)!;
    const { secret: signer, publicKey } = ed25519(9);
    const trusted = [{ logId: log.log_id, publicKey }];
    const original = statements(log)[0]!;
    // The payload of the fixture statement, under a header of this test's own.
    const payload = (
      decode(original.subarray(1), { useMaps: true }) as Uint8Array[]
    )[2]!;
    const signed = (header: Uint8Array): Uint8Array => {
      const toSign = encode(
        ["Signature1", header, new Uint8Array(), payload],
        rfc8949EncodeOptions,
      );
      const body = encode(
        [
          header,
          new Map(),
          payload,
          Uint8Array.from(sign(null, toSign, signer)),
        ],
        rfc8949EncodeOptions,
      );
      return Uint8Array.from([0xd2, ...body]);
    };
    const entries: [number, unknown][] = [
      [1, -8],
      [3, "application/cll-checkpoint+cbor"],
      [4, publicKey],
      [
        15,
        new Map([
          [1, log.log_id],
          [2, log.log_id],
        ]),
      ],
    ];
    const ordered = (list: [number, unknown][]): Uint8Array =>
      encode(new Map(list), { mapSorter: () => 0 });
    expect(await verifyCheckpoint(signed(ordered(entries)), trusted)).toBe(
      true,
    );
    const reordered = [entries[1]!, entries[0]!, entries[2]!, entries[3]!];
    const critical: [number, unknown][] = [
      entries[0]!,
      [2, [99]],
      ...entries.slice(1),
      [99, 1],
    ];
    expect(await verifyCheckpoint(signed(ordered(reordered)), trusted)).toBe(
      true,
    );
    expect(await verifyCheckpoint(signed(ordered(critical)), trusted)).toBe(
      false,
    );
  });

  it("are copied, so the caller cannot change what is trusted", async () => {
    const log = mldsa[0]!;
    const trusted = key(log);
    const { url, seen } = await witness([key(log)]);
    const client = new HttpWitnessClient("w-a", url, 30_000, undefined, [
      trusted,
    ]);
    trusted.publicKey[0]! ^= 1;
    const statement = statements(log)[0]!;
    const sent = client.submit(statement);
    statement[statement.length - 1]! ^= 1;
    await sent;
    expect(seen).toEqual([
      Buffer.from(unhex(log.public_key_hex)).toString("base64url"),
    ]);
  });
});

describe("witness delivery with trusted keys", () => {
  it.each(logs)(
    "delivers both checkpoints and sends Checkpoint-Key for ML-DSA only ($log_id)",
    async (log) => {
      const keys = [key(log)];
      const { url, seen } = await witness(keys);
      const client = new HttpWitnessClient("w-a", url, 30_000, undefined, keys);
      const state = rows(statements(log));
      expect(await run(state.store, client, keys)).toBe(2);
      expect(state.rows.every((row) => row.receipt !== undefined)).toBe(true);
      const expected =
        log.alg === -8
          ? undefined
          : Buffer.from(unhex(log.public_key_hex)).toString("base64url");
      expect(seen).toEqual([expected, expected]);
    },
  );

  it("keeps a row without a covering key retryable and sends nothing", async () => {
    for (const log of mldsa) {
      const keys = [key(log)];
      const elsewhere = [key(log, "another-log")];
      const { url, seen } = await witness(keys);
      for (const trusted of [undefined, elsewhere]) {
        const client = new HttpWitnessClient(
          "w-a",
          url,
          30_000,
          undefined,
          trusted,
        );
        const state = rows(statements(log).slice(0, 1));
        expect(await run(state.store, client, trusted)).toBe(0);
        expect(state.rows[0]).toMatchObject({ attempts: 1, permanent: false });
        // The runner holds the keys, the client does not: still retryable.
        const half = rows(statements(log).slice(0, 1));
        expect(await run(half.store, client, keys)).toBe(0);
        expect(half.rows[0]).toMatchObject({ attempts: 1, permanent: false });
      }
      expect(seen).toEqual([]);
      const bad = rows([flip(statements(log)[0]!)]);
      expect(
        await run(
          bad.store,
          new HttpWitnessClient("w-a", url, 30_000, undefined, keys),
          keys,
        ),
      ).toBe(0);
      expect(bad.rows[0]).toMatchObject({ permanent: true });
    }
  });

  it("marks an ML-DSA row the decoder cannot read permanent and sends nothing", async () => {
    const log = mldsa[0]!;
    const parts = decode(statements(log)[0]!.subarray(1), {
      useMaps: true,
    }) as Uint8Array[];
    const headers = decode(parts[0]!, { useMaps: true }) as Map<
      number,
      unknown
    >;
    const statement = (
      header: Uint8Array,
      payload: Uint8Array,
      signature: unknown,
    ) =>
      Uint8Array.from([
        0xd2,
        ...encode(
          [header, new Map(), payload, signature],
          rfc8949EncodeOptions,
        ),
      ]);
    const withKid = (length: number) =>
      encode(
        new Map(headers).set(4, new Uint8Array(length)),
        rfc8949EncodeOptions,
      );
    const bad = [
      statement(parts[0]!, parts[2]!, parts[3]!.subarray(1)),
      statement(parts[0]!, parts[2]!, null),
      statement(parts[0]!, Uint8Array.of(0xff), parts[3]),
      statement(withKid(0), parts[2]!, parts[3]),
      // A CNSA 2.0 kid, which no trusted key here covers.
      statement(withKid(48), parts[2]!, parts[3]),
      // The envelope's array head in two bytes.
      Uint8Array.of(0xd2, 0x98, 0x04, ...statements(log)[0]!.subarray(2)),
    ];
    const { url, seen } = await witness([key(log)]);
    for (const cose of bad) {
      for (const keys of [undefined, [key(log)]]) {
        const state = rows([cose]);
        const client = new HttpWitnessClient(
          "w-a",
          url,
          30_000,
          undefined,
          keys,
        );
        expect(await run(state.store, client, keys)).toBe(0);
        expect(state.rows[0]).toMatchObject({ permanent: true });
      }
      // The client alone, with no keys, refuses it too.
      await expect(
        new HttpWitnessClient("w-a", url).submit(cose),
      ).rejects.toThrow("checkpoint failed verification");
    }
    expect(seen).toEqual([]);
  });

  it("marks a row stored under another size permanent and sends nothing", async () => {
    const log = mldsa[0]!;
    const keys = [key(log)];
    const { url, seen } = await witness(keys);
    // The grown checkpoint (size 3, previous size 1) stored as size 1 or 2,
    // either of which the backends accept.
    for (const size of [1n, 2n]) {
      const state = rows([statements(log)[1]!]);
      state.rows[0] = { ...state.rows[0]!, checkpointSize: size };
      const client = new HttpWitnessClient("w-a", url, 30_000, undefined, keys);
      expect(await run(state.store, client, keys)).toBe(0);
      expect(state.rows[0]).toMatchObject({ permanent: true });
    }
    expect(seen).toEqual([]);
  });

  it("names the covering key without checking a signature", () => {
    const log = mldsa[0]!;
    const statement = statements(log)[0]!;
    expect(coveringKey(statement, [key(log)])?.logId).toBe(log.log_id);
    expect(coveringKey(statement, [key(log, "another-log")])).toBeNull();
    expect(coveringKey(new Uint8Array([1]), [key(log)])).toBeUndefined();
  });
});
