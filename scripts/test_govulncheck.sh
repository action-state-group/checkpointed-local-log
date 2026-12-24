#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# test_govulncheck.sh -- govulncheck.sh's toolchain guard on fixture modules.
# Nothing is downloaded and the vulnerability database is not read.
set -euo pipefail
script=$(cd "$(dirname "$0")" && pwd)/govulncheck.sh
export GOTOOLCHAIN=local GOVULNCHECK_GUARD_ONLY=1
dir=$(mktemp -d)
trap 'rm -rf -- "$dir"' EXIT
cd "$dir"
running=$(go env GOVERSION)

check() { # NAME WANT_STATUS TOOLCHAIN_LINE
  printf 'module fixture\n\ngo 1.21\n\n%s\n' "$3" > go.mod
  status=0
  bash "$script" > /dev/null 2>&1 || status=1
  if [ "$status" != "$2" ]; then
    echo "test_govulncheck.sh: $1: exit $status, want $2" >&2
    exit 1
  fi
  echo "ok: $1"
}

check "no toolchain line is refused" 1 ""
check "another toolchain than the running one is refused" 1 "toolchain go1.99.0"
check "the running toolchain passes" 0 "toolchain $running"
