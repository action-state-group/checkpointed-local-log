// SPDX-License-Identifier: Apache-2.0
// Checks a project that installed only this package. Run by bare.sh.
import assert from "node:assert/strict";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";

const stores = {
  jsonl: "fs-ext@2",
  sqlite: "better-sqlite3@13",
  mysql: "mysql2@3",
  postgres: "pg@8",
};

const checks = {
  install() {
    const { packages } = JSON.parse(readFileSync("package-lock.json", "utf8"));
    const installed = Object.keys(packages);
    assert(installed.includes("node_modules/@action-state-group/cll"));
    for (const path of installed) {
      assert.doesNotMatch(
        path,
        /node_modules\/(better-sqlite3|fs-ext|mysql2|pg)$/,
      );
      assert(
        !packages[path].hasInstallScript,
        `${path} runs an install script`,
      );
    }
    console.log("installed no storage driver and ran no install script");
  },

  "browser-entry"() {
    assert.match(
      import.meta.resolve("@action-state-group/cll"),
      /\/dist\/browser\.js$/,
    );
  },

  async verify() {
    const { checkpointMetadata } = await import("@action-state-group/cll");
    const { cases } = JSON.parse(readFileSync("cose-vectors.json", "utf8"));
    assert(cases.length > 0);
    for (const vector of cases)
      assert.notEqual(
        await checkpointMetadata(Buffer.from(vector.cose_hex, "hex")),
        undefined,
        vector.name,
      );
    console.log(`verified ${cases.length} checkpoints`);
    // The strict Ed25519 check, by name from the package entry: RFC 8032
    // section 7.1 test 1 verifies, and a small-order key never does.
    const { verifyEd25519 } = await import("@action-state-group/cll");
    const hex = (text) => Uint8Array.from(Buffer.from(text, "hex"));
    assert.equal(
      verifyEd25519(
        hex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"),
        new Uint8Array(),
        hex(
          "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        ),
      ),
      true,
    );
    assert.equal(
      verifyEd25519(
        hex("0100000000000000000000000000000000000000000000000000000000000000"),
        new Uint8Array(),
        new Uint8Array(64),
      ),
      false,
    );
    console.log("verifyEd25519 is exported and strict");
  },

  async entries() {
    const { conformanceCases } = await import(
      "@action-state-group/cll/conformance"
    );
    assert(conformanceCases({ open: () => ({}) }).length > 0);
    for (const [entry, install] of Object.entries(stores)) {
      const message = `@action-state-group/cll/${entry} needs a package that is not installed: run npm install ${install}`;
      await assert.rejects(import(`@action-state-group/cll/${entry}`), {
        message,
      });
      console.log(message);
    }
  },

  // A driver that is installed but cannot load reports its own failure, not
  // "not installed".
  async "broken-driver"() {
    mkdirSync("node_modules/pg");
    writeFileSync("node_modules/pg/package.json", '{"name":"pg"}');
    writeFileSync(
      "node_modules/pg/index.js",
      'require("a-dependency-of-pg-that-is-missing");',
    );
    await assert.rejects(
      import("@action-state-group/cll/postgres"),
      /^Error: Cannot find module 'a-dependency-of-pg-that-is-missing'/,
    );
    console.log("a broken driver reports its own error");
  },
};

await checks[process.argv[2]]();
