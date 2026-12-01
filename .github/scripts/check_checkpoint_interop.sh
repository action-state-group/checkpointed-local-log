#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
set -euo pipefail
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd)
cd "$root"
interop_dir=$(mktemp -d)
trap 'rm -rf "$interop_dir"' EXIT
node ts/test/interop/checkpoint.mjs write "$interop_dir/ts.cose"
go -C go run ./test/interop/checkpoint verify "$interop_dir/ts.cose"
go -C go run ./test/interop/checkpoint write "$interop_dir/go.cose"
node ts/test/interop/checkpoint.mjs verify "$interop_dir/go.cose"
python ts/test/interop/verify_checkpoint.py "$interop_dir/ts.cose"
python ts/test/interop/verify_checkpoint.py "$interop_dir/go.cose"
cmp "$interop_dir/ts.cose" "$interop_dir/go.cose"
# A checkpoint whose log did not grow (CLL -02 check 7): no proof, equal commitments.
node ts/test/interop/checkpoint.mjs write-heartbeat "$interop_dir/ts-heartbeat.cose"
go -C go run ./test/interop/checkpoint verify "$interop_dir/ts-heartbeat.cose"
go -C go run ./test/interop/checkpoint write-heartbeat "$interop_dir/go-heartbeat.cose"
node ts/test/interop/checkpoint.mjs verify "$interop_dir/go-heartbeat.cose"
python ts/test/interop/verify_checkpoint.py "$interop_dir/ts-heartbeat.cose"
python ts/test/interop/verify_checkpoint.py "$interop_dir/go-heartbeat.cose"
cmp "$interop_dir/ts-heartbeat.cose" "$interop_dir/go-heartbeat.cose"
# The Rust crate writes both and checks the Go and TypeScript ones.
rust_interop() { cargo run --quiet --manifest-path rust/Cargo.toml -p checkpointed-local-log --example interop_checkpoint -- "$@"; }
rust_interop write "$interop_dir/rust.cose"
rust_interop write-heartbeat "$interop_dir/rust-heartbeat.cose"
for statement in rust.cose rust-heartbeat.cose; do
  go -C go run ./test/interop/checkpoint verify "$interop_dir/$statement"
  node ts/test/interop/checkpoint.mjs verify "$interop_dir/$statement"
  python ts/test/interop/verify_checkpoint.py "$interop_dir/$statement"
done
for statement in ts.cose go.cose ts-heartbeat.cose go-heartbeat.cose; do
  rust_interop verify "$interop_dir/$statement"
done
cmp "$interop_dir/rust.cose" "$interop_dir/go.cose"
cmp "$interop_dir/rust-heartbeat.cose" "$interop_dir/go-heartbeat.cose"
