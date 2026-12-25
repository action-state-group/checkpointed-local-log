#!/usr/bin/env bash
# Releases from before a log in the mmr-profile-01 leaf format was marked must
# refuse such a log. Those that know only the older leaf would append it, sign a
# checkpoint over both and report success (checkpointed-local-log#401); Go and
# TypeScript 0.12.0 know both. A MySQL or PostgreSQL log in that format must
# also be refused by Go and TypeScript 0.14.0, Python 0.20.0 and Rust 0.15.0,
# which know the leaf but not the form its state is stored in. This fetches the
# releases, pinned, and has each write to such a log.
#
# usage: check-released-writers.sh <jsonl|sqlite|mysql|postgres>
# Needs go, cargo, node with npm, and a python3 (CLL_PYTHON) with venv and pip.
# mysql and postgres need the server URLs check-storage-interop.sh needs.
set -euo pipefail

backend=${1:-}
case "$backend" in
  jsonl) reason="unsupported JSONL schema version" ;;
  sqlite) reason="log is in the mmr-profile-01 leaf format" ;;
  mysql) : "${CLL_MYSQL_DSN:?}" "${CLL_MYSQL_URL:?}" ;;
  postgres) : "${CLL_POSTGRES_URL:?}" ;;
  *)
    echo "usage: check-released-writers.sh <jsonl|sqlite|mysql|postgres>" >&2
    exit 2
    ;;
esac
go_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
source_dir="$go_dir/test/interop/released"
work_dir=$(mktemp -d)
trap 'chmod -R u+w "$work_dir" && rm -rf -- "$work_dir"' EXIT
module=github.com/action-state-group/checkpointed-local-log/go
go_versions=(v0.11.0 v0.12.0)
py_versions=(0.18.0)
rs_versions=(0.13.0)
ts_versions=(0.11.0 0.12.0)
# The last releases before the form. A JSONL or SQLite log is theirs to write.
if [[ "$backend" == mysql || "$backend" == postgres ]]; then
  go_versions+=(v0.14.0)
  py_versions+=(0.20.0)
  rs_versions+=(0.15.0)
  ts_versions+=(0.14.0)
fi

for version in "${go_versions[@]}"; do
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

for version in "${py_versions[@]}"; do
  "${CLL_PYTHON:-python3}" -m venv "$work_dir/py-$version"
  "$work_dir/py-$version/bin/python" -m pip install --quiet --disable-pip-version-check "checkpointed-local-log[mysql,postgres]==$version" cryptography
done

for version in "${rs_versions[@]}"; do
  mkdir -p "$work_dir/rs-$version/src"
  cp "$source_dir/writer.rs" "$work_dir/rs-$version/src/main.rs"
  cat >"$work_dir/rs-$version/Cargo.toml" <<TOML
[package]
name = "writer"
version = "0.0.0"
edition = "2021"
[dependencies]
checkpointed-local-log = { version = "=$version", features = ["sqlite", "mysql", "postgres"] }
ed25519-dalek = "2"
[workspace]
TOML
  CARGO_TARGET_DIR="$work_dir/rs-$version/target" cargo build --quiet --manifest-path "$work_dir/rs-$version/Cargo.toml"
done

for version in "${ts_versions[@]}"; do
  mkdir "$work_dir/ts-$version"
  (
    cd "$work_dir/ts-$version"
    npm init --yes
    npm install "@action-state-group/cll@$version" better-sqlite3 fs-ext mysql2 pg
  ) >"$work_dir/build.log" 2>&1 || { cat "$work_dir/build.log" >&2; exit 1; }
done

released() {
  local writer=$1
  shift
  case "$writer" in
    go-*) "$work_dir/$writer/writer" "$@" ;;
    py-*) "$work_dir/$writer/bin/python" "$source_dir/writer.py" "$@" ;;
    rs-*) "$work_dir/$writer/target/debug/writer" "$@" ;;
    ts-*) CLL_TS_DIST="$work_dir/$writer/node_modules/@action-state-group/cll/dist" node "$source_dir/writer.mjs" "$@" ;;
  esac
}

driver() { go -C "$go_dir" run ./test/interop/storage "$@"; }

# A log of its own for each case: a path, or a log ID on the shared server.
run_id=$$-$RANDOM
log_of() {
  case "$backend" in
    jsonl | sqlite) echo log ;;
    *) echo "released-$run_id-$1" ;;
  esac
}
# target <go|other> <name>: Go takes a MySQL DSN, the others a mysql:// URL.
target() {
  case "$backend" in
    jsonl | sqlite) echo "$work_dir/$2.$backend" ;;
    mysql) if [[ "$1" == go* ]]; then echo "$CLL_MYSQL_DSN"; else echo "$CLL_MYSQL_URL"; fi ;;
    postgres) echo "$CLL_POSTGRES_URL" ;;
  esac
}

# Why each release refuses a MySQL or PostgreSQL log: it has no "size" to load.
refusal() {
  [[ -z "${reason:-}" ]] || { echo "$reason"; return; }
  case "$1" in
    go-*) echo "stored CLL size is invalid" ;;
    py-*) echo "missing field size" ;;
    rs-*) echo 'missing field `size`' ;;
    ts-*) echo "Cannot convert undefined to a BigInt" ;;
  esac
}

# What a checkpoint commits to; entries a refused writer left pending are not.
signed() {
  driver summary "$backend" "$(target go "$1")" "$(log_of "$1")" |
    python3 -c 'import json, sys; print(json.dumps(json.load(sys.stdin)["state"], sort_keys=True))'
}

count() {
  driver summary "$backend" "$(target go "$1")" "$(log_of "$1")" |
    python3 -c 'import json, sys; print(len(json.load(sys.stdin)["entries"]))'
}

writers=("${go_versions[@]/#/go-}" "${py_versions[@]/#/py-}" "${rs_versions[@]/#/rs-}" "${ts_versions[@]/#/ts-}")
for writer in "${writers[@]}"; do
  # The writer works: it continues a log in the older format.
  older=older-$writer
  driver run "$backend" "$(target go "$older")" "$(log_of "$older")" cll-02
  released "$writer" "$backend" "$(target "$writer" "$older")" "$(log_of "$older")"

  newer=newer-$writer
  driver run "$backend" "$(target go "$newer")" "$(log_of "$newer")" mmr-profile-01
  before=$(signed "$newer")
  [[ "$backend" == jsonl ]] && cp "$(target go "$newer")" "$work_dir/before"
  if output=$(released "$writer" "$backend" "$(target "$writer" "$newer")" "$(log_of "$newer")" 2>&1); then
    echo "$backend: $writer wrote to a log in the mmr-profile-01 leaf format" >&2
    exit 1
  fi
  if [[ "$output" != *"$(refusal "$writer")"* ]]; then
    echo "$backend: $writer failed for another reason: $output" >&2
    exit 1
  fi
  [[ "$backend" == jsonl ]] && cmp "$work_dir/before" "$(target go "$newer")"
  if [[ "$(signed "$newer")" != "$before" ]]; then
    echo "$backend: $writer changed the state it refused" >&2
    exit 1
  fi
  echo "$backend: $writer refused the log and left its state as it was"

  # A Go release can still append without reading the state. The entry stays
  # pending: no leaf of the older format, and a current release indexes it.
  if [[ "$writer" == go-* && ("$backend" == mysql || "$backend" == postgres) ]]; then
    entries=$(count "$newer")
    if output=$(released "$writer" "$backend" "$(target go "$newer")" "$(log_of "$newer")" raw 2>&1); then
      echo "$backend: $writer ran its runner over a log it cannot read" >&2
      exit 1
    fi
    if [[ "$output" != *"$(refusal "$writer")"* || $(count "$newer") != $((entries + 1)) ]]; then
      echo "$backend: $writer did not append and then refuse: $output" >&2
      exit 1
    fi
    if [[ "$(signed "$newer")" != "$before" ]]; then
      echo "$backend: $writer raw append changed the state" >&2
      exit 1
    fi
    driver run "$backend" "$(target go "$newer")" "$(log_of "$newer")" default
    echo "$backend: $writer appended a raw entry that a current release indexed"
  fi
done
