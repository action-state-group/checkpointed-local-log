// SPDX-License-Identifier: Apache-2.0
// Checks one store in a project that installed what it needs. Run by
// check-package.sh: `node backend.mjs <store>` opens it, and
// `node backend.mjs <store> types` prints a file to type-check.
import assert from "node:assert/strict";

const [name, mode] = process.argv.slice(2);
const entry = `@action-state-group/cll/${name}`;
const classes = {
  jsonl: "JsonlStore",
  sqlite: "SqliteStore",
  mysql: "MysqlStore",
  postgres: "PostgresStore",
};

if (mode === "types") {
  console.log(`import { ${classes[name]} } from "${entry}";
import type { CllBackend } from "@action-state-group/cll";

export const open = async (): Promise<CllBackend> =>
  ${classes[name]}.open(${name === "jsonl" ? '"./log"' : '"./log", "log"'});`);
} else {
  const Store = (await import(entry))[classes[name]];
  if (name === "jsonl" || name === "sqlite") {
    const store = await Store.open("./log", "log");
    await store.append({ value: new Uint8Array(32), appendedAt: new Date() });
    await store.close();
    console.log(`${name}: opened and appended`);
  } else {
    // No server listens on port 1: reaching the connection error shows the
    // driver loaded. The repository's tests cover the stores against servers.
    await assert.rejects(
      Store.open(
        `${name === "mysql" ? "mysql" : "postgresql"}://u:p@127.0.0.1:1/cll`,
        "log",
      ),
      (error) => {
        for (let cause = error; cause; cause = cause.cause)
          if (`${cause.code} ${cause.message}`.includes("ECONNREFUSED"))
            return true;
        return false;
      },
    );
    console.log(`${name}: the driver tried to connect`);
  }
}
