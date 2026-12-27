// checkpointOutcome says why a statement does or does not verify.
import { decode, encode, rfc8949EncodeOptions } from "cborg";
import { describe, expect, it, vi } from "vitest";

import vectors from "../../checkpoint-conformance-vectors/outcome-vectors.json" with { type: "json" };
import {
  checkpointEntryHash,
  checkpointMetadata,
  checkpointOutcome,
  checkpointOutcomeDetail,
  HttpWitnessClient,
  limits,
  ReceiptVerifier,
  verifyCheckpoint,
  verifyEarlierFormCheckpoint,
  UntrustedCheckpointError,
} from "../src/index.js";
import { requireCoveringKey } from "../src/trusted.js";
import { unhex } from "./mldsa-cases.js";
import { outcomeCases } from "./outcome-cases.js";

describe("checkpointOutcome", () => {
  for (const {
    name,
    cose,
    keys,
    expected,
    rust020Order,
    orderOnly,
  } of outcomeCases(vectors)) {
    it(`${name}: ${expected}`, async () => {
      expect(await checkpointOutcome(cose, keys)).toBe(expected);
      // The named read takes exactly the earlier form.
      expect(await verifyEarlierFormCheckpoint(cose, keys)).toBe(
        expected === "earlier-form",
      );
      const detail = await checkpointOutcomeDetail(cose, keys);
      expect(detail).toMatchObject({ outcome: expected, rust020Order });
      // An order-only statement returns its claims as signed; no other
      // outcome returns any.
      expect(
        detail.claims && {
          logId: detail.claims.logId,
          keyId: detail.claims.keyId,
          size: Number(detail.claims.size),
          previousSize: Number(detail.claims.previousSize),
          timestamp: detail.claims.timestamp,
          root: detail.claims.root,
          previousRoot: detail.claims.previousRoot,
          cadence: detail.claims.cadence ?? null,
        },
      ).toEqual(
        orderOnly && {
          logId: orderOnly.log_id,
          keyId: orderOnly.key_id,
          size: orderOnly.log_size,
          previousSize: orderOnly.prev_size,
          timestamp: orderOnly.issued_at,
          root: orderOnly.root,
          previousRoot: orderOnly.prev_root,
          cadence: orderOnly.cadence,
        },
      );
      // The outcome only names the reason: it is "verified" exactly when the
      // verifier accepts.
      expect(await verifyCheckpoint(cose, keys)).toBe(expected === "verified");
    });
  }

  it("reports an unreadable or oversized statement as malformed, as checkpointOutcome does", async () => {
    const detached = new Uint8Array(8);
    structuredClone(detached.buffer, { transfer: [detached.buffer] });
    for (const cose of [
      detached,
      new Uint8Array(limits.checkpointPayload + 1),
    ]) {
      expect(await checkpointOutcome(cose)).toBe("malformed");
      expect(await checkpointOutcomeDetail(cose)).toEqual({
        outcome: "malformed",
        rust020Order: false,
      });
    }
  });

  // Key order alone, with a signature that holds under a covering key, is named
  // by the shared code; nothing else is, and verifyCheckpoint still refuses it.
  it("names claims out of key order only under a covering key", async () => {
    const cases = outcomeCases(vectors);
    const cose = (name: string) =>
      cases.find((c) => c.statement === name)!.cose;
    const own = cose("ed25519 claims out of order");
    const key = vectors.keys["ed25519"]!;
    const covering = [
      { logId: key.log_id, publicKey: unhex(key.public_key_hex) },
    ];
    expect(await checkpointOutcome(own)).toBe("claims-not-deterministic");
    expect(await checkpointOutcome(own, covering)).toBe(
      "claims-not-deterministic",
    );
    expect(await verifyCheckpoint(own)).toBe(false);
    expect(await verifyCheckpoint(own, covering)).toBe(false);
    for (const [name, keys] of [
      ["ed25519 claims out of order", []],
      ["ed25519 claims out of order", [{ ...covering[0]!, logId: "other" }]],
      ["ed25519 claims out of order with a flipped signature", undefined],
      ["ed25519 claims out of order with a flipped signature", covering],
      ["ed25519 claims out of order with a repeated claim", covering],
      ["ed25519 grown claims out of order with a broken proof", covering],
    ] as const)
      expect(await checkpointOutcome(cose(name), keys), name).toBe("malformed");
    // A tag in an unknown claim is opaque, so the order is what fails.
    expect(
      await checkpointOutcome(
        cose("ed25519 claims out of order with an unknown tagged value"),
        covering,
      ),
    ).toBe("claims-not-deterministic");
    expect(
      await checkpointOutcome(cose("ed25519 unknown tagged value"), covering),
    ).toBe("verified");
  });

  // Delivery retries a statement only when a key could still make it verify.
  it("asks for a covering key only for a statement that is otherwise sound", async () => {
    for (const { name, cose, keys, expected } of outcomeCases(vectors)) {
      const waits = await requireCoveringKey(cose, keys).then(
        () => false,
        (error: unknown) => error instanceof UntrustedCheckpointError,
      );
      expect(waits, name).toBe(expected === "no-covering-key");
    }
  });

  it("never sends an ML-DSA statement without keys, sound or not", async () => {
    const sent = vi.spyOn(globalThis, "fetch");
    const client = new HttpWitnessClient("w", new URL("https://w.example"));
    for (const name of ["valid", "grown, broken proof"]) {
      const { cose } = outcomeCases(vectors).find(
        (c) => c.statement === `ml-dsa-65 ${name}`,
      )!;
      await expect(client.submit(cose), name).rejects.toThrow(
        /key|verification/,
      );
    }
    expect(sent).not.toHaveBeenCalled();
    sent.mockRestore();
  });

  it("never sends an ML-DSA statement whatever its unprotected header holds", async () => {
    const sent = vi.spyOn(globalThis, "fetch");
    const client = new HttpWitnessClient("w", new URL("https://w.example"));
    const { cose } = outcomeCases(vectors).find(
      (c) => c.statement === "ml-dsa-65 valid",
    )!;
    // The statement's unprotected header is the empty map `a0` right after its
    // protected header: replace it with one that is malformed or holds a tag.
    const body = cose.subarray(1);
    const info = body[1]! & 31;
    const head = info < 24 ? 1 : 1 + (1 << (info - 24));
    const length =
      info < 24 ? info : info === 24 ? body[2]! : (body[2]! << 8) | body[3]!;
    const start = 1 + head + length;
    expect(body[start]).toBe(0xa0);
    for (const header of [
      "a1186300", // a valid one
      "a118631800", // an integer not in its shortest form
      "a1410000", // a byte string key
      "a2186300186300", // a repeated key
      "b8010000", // a map head not in its shortest form
      "a11863d903e800", // a tag
    ]) {
      const bytes = Buffer.from(header, "hex");
      const edited = new Uint8Array([
        0xd2,
        ...body.subarray(0, start),
        ...bytes,
        ...body.subarray(start + 1),
      ]);
      await expect(client.submit(edited), header).rejects.toThrow(
        /key|verification/,
      );
    }
    expect(sent).not.toHaveBeenCalled();
    sent.mockRestore();
  });

  it("never sends an ML-DSA statement whose signature has a wrong length", async () => {
    const sent = vi.spyOn(globalThis, "fetch");
    const client = new HttpWitnessClient("w", new URL("https://w.example"));
    const { cose } = outcomeCases(vectors).find(
      (c) => c.statement === "ml-dsa-65 valid",
    )!;
    const items = decode(cose.subarray(1), { useMaps: true }) as Uint8Array[];
    items[3] = items[3]!.subarray(1);
    const short = Uint8Array.from([0xd2, ...encode(items)]);
    // Permanent: no key would make it verify.
    await expect(client.submit(short)).rejects.toMatchObject({
      code: "rejected",
    });
    await expect(client.submit(cose)).rejects.toThrow(UntrustedCheckpointError);
    expect(sent).not.toHaveBeenCalled();
    sent.mockRestore();
  });

  // Extra headers are now read past, so such a statement reads as ML-DSA.
  it("treats an ML-DSA statement with an unknown header as ML-DSA", async () => {
    const sent = vi.spyOn(globalThis, "fetch");
    const client = new HttpWitnessClient("w", new URL("https://w.example"));
    const extended = (name: string): Uint8Array => {
      const { cose } = outcomeCases(vectors).find(
        (c) => c.statement === `ml-dsa-65 ${name}`,
      )!;
      const items = decode(cose.subarray(1), { useMaps: true }) as Uint8Array[];
      const header = decode(items[0]!, { useMaps: true }) as Map<
        number,
        unknown
      >;
      header.set(99, 1);
      items[0] = encode(header, rfc8949EncodeOptions);
      return Uint8Array.from([0xd2, ...encode(items)]);
    };
    await expect(client.submit(extended("valid"))).rejects.toThrow(
      UntrustedCheckpointError,
    );
    await expect(
      client.submit(extended("grown, broken proof")),
    ).rejects.toMatchObject({ code: "rejected" });
    expect(sent).not.toHaveBeenCalled();
    sent.mockRestore();
  });

  it("refuses a statement over the size limit before copying it", async () => {
    const huge = new Uint8Array(limits.checkpointPayload + 1);
    const copy = vi.spyOn(Uint8Array, "from");
    const sent = vi.spyOn(globalThis, "fetch");
    const client = new HttpWitnessClient("w", new URL("https://w.example"));
    await expect(client.submit(huge)).rejects.toMatchObject({
      code: "rejected",
    });
    expect(await verifyCheckpoint(huge)).toBe(false);
    expect(await checkpointOutcome(huge)).toBe("malformed");
    expect(await checkpointMetadata(huge)).toBeUndefined();
    expect(await checkpointEntryHash(huge)).toBeUndefined();
    const receipts = new ReceiptVerifier(new Uint8Array(32));
    expect(
      await receipts.verify(huge, {
        bytes: Uint8Array.of(1),
        entryHash: "",
        entryHashScheme: "legacy",
        leafIndex: 0,
        treeSize: 1,
      }),
    ).toBe(false);
    expect(copy.mock.calls.some(([source]) => source === huge)).toBe(false);
    expect(sent).not.toHaveBeenCalled();
    copy.mockRestore();
    sent.mockRestore();
  });

  it("hashes issued_at as signed", async () => {
    const cases = outcomeCases(vectors);
    for (const [statement, want] of Object.entries(vectors.entry_hashes)) {
      const { cose } = cases.find((c) => c.statement === statement)!;
      const hash = await checkpointEntryHash(cose);
      expect(Buffer.from(hash!).toString("hex"), statement).toBe(want);
    }
  });

  it("returns the cadence, or says it is invalid", async () => {
    const cases = outcomeCases(vectors);
    for (const [statement, want] of Object.entries(vectors.cadence)) {
      const { cose } = cases.find((c) => c.statement === statement)!;
      const metadata = (await checkpointMetadata(cose))!;
      expect([metadata.cadence, metadata.cadenceInvalid], statement).toEqual([
        (want as { value?: number }).value,
        (want as { invalid?: true }).invalid,
      ]);
    }
  });

  it("returns the signed fields of a -19 checkpoint with no key list", async () => {
    for (const [statement, fields] of Object.entries(vectors.signed_fields)) {
      const { cose } = outcomeCases(vectors).find(
        (c) => c.statement === statement,
      )!;
      expect(await checkpointMetadata(cose)).toMatchObject({
        logId: fields.log_id,
        keyId: fields.key_id,
        size: BigInt(fields.log_size),
        previousSize: BigInt(fields.prev_size),
        timestamp: fields.issued_at,
      });
    }
  });

  it("reads the key list as it stands at the call", async () => {
    const covered = outcomeCases(vectors).find(
      ({ name }) => name === "eddsa valid, covering key",
    )!;
    const keys: NonNullable<typeof covered.keys> = [];
    const verified = verifyCheckpoint(covered.cose, keys);
    const outcome = checkpointOutcome(covered.cose, keys);
    keys.push(...covered.keys!);
    expect(await verified).toBe(false);
    expect(await outcome).toBe("no-covering-key");
  });

  it("never reads a value that is not a list as no list", async () => {
    const own = outcomeCases(vectors).find(
      ({ name }) => name === "eddsa valid, no key list",
    )!;
    expect(await checkpointOutcome(own.cose)).toBe("verified");
    for (const value of [null, 0, "keys", {}] as unknown as []) {
      expect(await verifyCheckpoint(own.cose, value)).toBe(false);
      expect(await checkpointOutcome(own.cose, value)).not.toBe("verified");
    }
  });

  it("reads each key's bytes as they stand at the call", async () => {
    const covered = outcomeCases(vectors).find(
      ({ name }) => name === "eddsa valid, covering key",
    )!;
    const { logId, publicKey } = covered.keys![0]!;
    const filledLater = new Uint8Array(publicKey.length);
    const keys = [{ logId, publicKey: filledLater }];
    const verified = verifyCheckpoint(covered.cose, keys);
    const outcome = checkpointOutcome(covered.cose, keys);
    filledLater.set(publicKey);
    expect(await verified).toBe(false);
    expect(await outcome).toBe("no-covering-key");
  });

  it("reads input that is not a statement as malformed", async () => {
    expect(await checkpointOutcome(new Uint8Array())).toBe("malformed");
    expect(await checkpointOutcome(new Uint8Array(), [])).toBe("malformed");
    expect(
      await checkpointOutcome(undefined as unknown as Uint8Array, []),
    ).toBe("malformed");
  });
});
