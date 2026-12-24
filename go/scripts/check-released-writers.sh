#!/usr/bin/env bash
# Releases from before a log in the mmr-profile-01 leaf format was marked must
# refuse such a log. Those that know only the older leaf would append it, sign a
# checkpoint over both and report success (checkpointed-local-log#401); Go and
# TypeScript 0.12.0 know both. This fetches the releases, pinned, and has each
# write to such a log.
#
# usage: check-released-writers.sh <jsonl|sqlite>
# Needs go, cargo, node with npm, and a python3 (CLL_PYTHON) with venv and pip.
set -euo pipefail

backend=${1:-}
case "$backend" in
  jsonl) reason="unsupported JSONL schema version" ;;
  sqlite) reason="log is in the mmr-profile-01 leaf format" ;;
  *)
    echo "usage: check-released-writers.sh <jsonl|sqlite>" >&2
    exit 2
    ;;
esac
go_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
source_dir="$go_dir/test/interop/released"
work_dir=$(mktemp -d)
trap 'chmod -R u+w "$work_dir" && rm -rf -- "$work_dir"' EXIT
module=github.com/action-state-group/checkpointed-local-log/go

for version in v0.11.0 v0.12.0; do
  mkdir "$work_dir/go-$version"
  cp "$source_dir/main.go" "$work_dir/go-$version/"
  (
    cd "$work_dir/go-$version"
    export GOWORK=off GOFLAGS=-mod=mod
    go mod init released
    go get "$module@$version"
    go mod tidy
    go build -o writer .
  ) >"$work_dir/build.log" 2>&1 || { cat "$work_dir/build.log" >&2; exit 1; }
done

"${CLL_PYTHON:-python3}" -m venv "$work_dir/py"
"$work_dir/py/bin/python" -m pip install --quiet --disable-pip-version-check checkpointed-local-log==0.18.0 cryptography

mkdir -p "$work_dir/rs/src"
cp "$source_dir/writer.rs" "$work_dir/rs/src/main.rs"
cat >"$work_dir/rs/Cargo.toml" <<'TOML'
[package]
name = "writer"
version = "0.0.0"
edition = "2021"
[dependencies]
checkpointed-local-log = { version = "=0.13.0", features = ["sqlite"] }
ed25519-dalek = "2"
[workspace]
TOML
CARGO_TARGET_DIR="$work_dir/rs/target" cargo build --quiet --manifest-path "$work_dir/rs/Cargo.toml"

for version in 0.11.0 0.12.0; do
  mkdir "$work_dir/ts-$version"
  (
    cd "$work_dir/ts-$version"
    npm init --yes
    npm install "@action-state-group/cll@$version" better-sqlite3 fs-ext
  ) >"$work_dir/build.log" 2>&1 || { cat "$work_dir/build.log" >&2; exit 1; }
done

released() {
  local writer=$1
  shift
  case "$writer" in
    go-*) "$work_dir/$writer/writer" "$@" ;;
    py-0.18.0) "$work_dir/py/bin/python" "$source_dir/writer.py" "$@" ;;
    rs-0.13.0) "$work_dir/rs/target/debug/writer" "$@" ;;
    ts-*) CLL_TS_DIST="$work_dir/$writer/node_modules/@action-state-group/cll/dist" node "$source_dir/writer.mjs" "$@" ;;
  esac
}

driver() { go -C "$go_dir" run ./test/interop/storage "$@"; }

# What a checkpoint commits to; entries a refused writer left pending are not.
signed() {
  driver summary "$backend" "$1" log | python3 -c 'import json, sys; print(json.dumps(json.load(sys.stdin)["state"], sort_keys=True))'
}

for writer in go-v0.11.0 go-v0.12.0 py-0.18.0 rs-0.13.0 ts-0.11.0 ts-0.12.0; do
  # The writer works: it continues a log in the older format.
  older="$work_dir/older-$writer.$backend"
  driver run "$backend" "$older" log cll-02
  released "$writer" "$backend" "$older" log

  newer="$work_dir/newer-$writer.$backend"
  driver run "$backend" "$newer" log mmr-profile-01
  before=$(signed "$newer")
  [[ "$backend" == jsonl ]] && cp "$newer" "$newer.before"
  if output=$(released "$writer" "$backend" "$newer" log 2>&1); then
    echo "$backend: $writer wrote to a log in the mmr-profile-01 leaf format" >&2
    exit 1
  fi
  if [[ "$output" != *"$reason"* ]]; then
    echo "$backend: $writer failed for another reason: $output" >&2
    exit 1
  fi
  [[ "$backend" == jsonl ]] && cmp "$newer.before" "$newer"
  if [[ "$(signed "$newer")" != "$before" ]]; then
    echo "$backend: $writer changed the state it refused" >&2
    exit 1
  fi
  echo "$backend: $writer refused the log and left its state as it was"
done
