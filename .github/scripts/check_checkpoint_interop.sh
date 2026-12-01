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
