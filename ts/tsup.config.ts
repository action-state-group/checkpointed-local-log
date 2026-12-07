import { defineConfig } from "tsup";
export default defineConfig({
  entry: [
    "src/index.ts",
    "src/browser.ts",
    "src/jsonl.ts",
    "src/sqlite.ts",
    "src/mysql.ts",
    "src/postgres.ts",
    "src/conformance.ts",
  ],
  format: ["esm"],
  dts: false,
  sourcemap: true,
  clean: true,
  target: "node24",
});
