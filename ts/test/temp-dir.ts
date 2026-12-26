// SPDX-License-Identifier: Apache-2.0
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { onTestFinished } from "vitest";

/**
 * A new folder in the system temp folder, removed when the current test ends,
 * whether it passes or fails. Only a test may call it.
 */
export function tempDir(prefix: string): string {
  // Registered first: outside a test this throws before any folder exists.
  let dir: string | undefined;
  onTestFinished(() => {
    if (dir) rmSync(dir, { recursive: true, force: true });
  });
  dir = mkdtempSync(join(tmpdir(), prefix));
  return dir;
}
