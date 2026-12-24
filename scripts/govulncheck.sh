#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# govulncheck.sh -- scan the Go module in the current directory for reachable
# vulnerabilities, once for each platform, since a vulnerable symbol can be
# reachable on one platform and not another. Fails when a scan finds one or
# cannot run, the vulnerability database being unreachable included.
#
# The toolchain that is scanned is the one go.mod names on its toolchain line:
# without that line, or under another Go, the scan would say nothing about what
# is built, so it refuses. GOVULNCHECK_GUARD_ONLY=1 stops after that check.
set -euo pipefail

want=$(sed -n 's/^toolchain //p' go.mod)
have=$(go env GOVERSION)
echo "go.mod names ${want:-no toolchain}; running $have"
if [ -z "$want" ] || [ "$want" != "$have" ]; then
  echo "govulncheck.sh: go.mod needs a toolchain line, and it must be the Go that runs" >&2
  exit 1
fi
[ "${GOVULNCHECK_GUARD_ONLY:-}" != 1 ] || exit 0

bin=$(mktemp -d)
trap 'rm -rf -- "$bin"' EXIT
# Built for this machine, then run once per target. Its version is fixed here and
# verified against the Go checksum database when it is downloaded.
GOBIN="$bin" go install golang.org/x/vuln/cmd/govulncheck@v1.11.0
for target in linux/amd64 linux/arm64 darwin/arm64; do
  echo "== $target"
  GOOS=${target%/*} GOARCH=${target#*/} CGO_ENABLED=0 "$bin/govulncheck" ./...
done
