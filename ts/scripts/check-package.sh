#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Checks the packed package as a consumer gets it, after `npm run build`:
#   1. in a node:<major>-slim container, which has no compiler, it installs
#      without building anything or any storage driver, `.` verifies the
#      checkpoint vectors, and each store entry point fails in one line naming
#      what to install;
#   2. on this machine, which needs a compiler, each store works and
#      type-checks once the packages the README names are installed.
# Needs Docker.
set -euo pipefail
ts=$(cd "$(dirname "$0")/.." && pwd)
checks=$ts/scripts/package-check
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

dev_version() { node -p "require('$ts/package.json').devDependencies['$1']"; }
typescript="typescript@$(dev_version typescript)"
node_types="@types/node@$(dev_version @types/node)"
major=$(node -p 'process.versions.node.split(".")[0]')

(cd "$ts" && npm pack --loglevel=error --pack-destination "$work" >/dev/null)
mv "$work"/*.tgz "$work/cll.tgz"
tar -xOzf "$work/cll.tgz" package/package.json | node "$checks/manifest.mjs"

echo "== no compiler, no storage driver (node:$major-slim)"
mkdir "$work/bare"
cp "$work/cll.tgz" "$checks"/bare.sh "$checks"/bare.mjs "$work/bare/"
cp "$ts/../checkpoint-conformance-vectors/cose-vectors.json" "$work/bare/"
# The files go in on stdin, so no host directory has to be shared with Docker.
COPYFILE_DISABLE=1 tar --no-xattrs -C "$work/bare" -cf - . |
  docker run --rm -i "node:$major-slim" bash -c \
    'mkdir /work && cd /work && tar -xf - && bash bare.sh "$@"' bare "$typescript" "$node_types"

# Each store, in its own project, with only what ts/README.md says to install.
backend() {
  local name=$1
  shift
  echo "== $name with $*"
  mkdir "$work/$name"
  (
    cd "$work/$name"
    cp "$checks/backend.mjs" .
    npm init -y >/dev/null
    npm install --no-audit --no-fund --loglevel=error ../cll.tgz "$@" "$typescript" "$node_types"
    node backend.mjs "$name"
    node backend.mjs "$name" types >types.mts
    npx tsc --noEmit --strict --skipLibCheck false --module nodenext --target es2024 --types node types.mts
  )
}
backend jsonl fs-ext@2
backend sqlite better-sqlite3@13 @types/better-sqlite3@7
backend mysql mysql2@3
backend postgres pg@8 @types/pg@8

echo "== sqlite bundled to CommonJS"
(
  cd "$work/sqlite"
  echo 'import { SqliteStore } from "@action-state-group/cll/sqlite"; SqliteStore.open("./bundled.sqlite", "log");' >bundle-entry.mjs
  # esbuild warns that import.meta is empty in CommonJS; optional-backend.ts
  # uses __filename there.
  "$ts/node_modules/.bin/esbuild" bundle-entry.mjs --bundle --platform=node --format=cjs \
    --log-level=error --outfile=bundle.cjs
  node bundle.cjs
)
echo "package check passed"
