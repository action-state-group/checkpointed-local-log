// SPDX-License-Identifier: Apache-2.0
// The storage drivers are optional peer dependencies: a project installs only
// the driver of the store it imports, so installing this package builds no
// native code.
import { createRequire } from "node:module";

// A synchronous require, so a missing driver can be reported at import time
// without top-level await, which a bundler cannot compile to CommonJS. In such
// a bundle import.meta.url is empty and __filename is the file to resolve from.
const load = createRequire(
  typeof __filename === "string" ? __filename : import.meta.url,
);

/**
 * Returns the module `specifier`, which belongs to the driver installed by
 * `npm install <install>`. A driver that is not installed is reported in one
 * line naming that command; any other failure to load it is thrown unchanged.
 */
export function requireBackend<T>(
  entry: "jsonl" | "sqlite" | "mysql" | "postgres",
  specifier: string,
  install: string,
): T {
  try {
    return load(specifier) as T;
  } catch (error) {
    if (
      !(error instanceof Error) ||
      (error as NodeJS.ErrnoException).code !== "MODULE_NOT_FOUND" ||
      !error.message.startsWith(`Cannot find module '${specifier}'`)
    )
      throw error;
    throw new Error(
      `@action-state-group/cll/${entry} needs a package that is not installed: run npm install ${install}`,
      { cause: error },
    );
  }
}
