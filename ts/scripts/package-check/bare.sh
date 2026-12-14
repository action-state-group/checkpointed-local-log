#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Runs inside the container check-package.sh starts. Argument: the typescript
# package to type-check with. Node's types must come with the package.
set -euo pipefail
for tool in cc gcc g++ make python3; do
  if command -v "$tool" >/dev/null; then
    echo "this container has $tool, so it cannot show that nothing is built" >&2
    exit 1
  fi
done
npm init -y >/dev/null
npm install --no-audit --no-fund --loglevel=error ./cll.tgz
node bare.mjs install
node bare.mjs verify
node --conditions=browser bare.mjs browser-entry
node --conditions=browser bare.mjs verify
node bare.mjs entries
node bare.mjs broken-driver

npm install --no-audit --no-fund --loglevel=error "$@"
tsc() { npx tsc --noEmit --strict --skipLibCheck false --module nodenext --target es2024 "$@"; }
cat >node-entry.mts <<'EOF'
import { MemoryStore, checkpointMetadata, verifyEd25519, type CllBackend } from "@action-state-group/cll";
import { conformanceCases } from "@action-state-group/cll/conformance";

const backend: CllBackend = new MemoryStore();
export const metadata = checkpointMetadata(new Uint8Array());
export const strict: boolean = verifyEd25519(new Uint8Array(), new Uint8Array(), new Uint8Array());
export const cases = conformanceCases({ open: () => backend });
EOF
cat >browser-entry.mts <<'EOF'
import { checkpointMetadata, verifyEd25519, verifyWire02Checkpoint } from "@action-state-group/cll";

export const metadata = checkpointMetadata(new Uint8Array());
export const verify = verifyWire02Checkpoint;
export const strict: boolean = verifyEd25519(new Uint8Array(), new Uint8Array(), new Uint8Array());
EOF
tsc --types node node-entry.mts
tsc --customConditions browser --lib es2024,dom --listFiles browser-entry.mts >browser-files.txt ||
  { cat browser-files.txt; exit 1; }
grep -q '/cll/dist/browser\.d\.ts$' browser-files.txt
if grep -q '/cll/dist/index\.d\.ts$' browser-files.txt; then
  echo "the browser condition type-checked the Node entry" >&2
  exit 1
fi
echo "type check passed"
