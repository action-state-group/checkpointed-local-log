#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Local check before a push.
#
#   scripts/check.sh          light: the checks for the trees changed since
#                             ASG_CHECK_BASE (default: the merge base with
#                             origin/main), uncommitted and untracked files
#                             included. A changed tree runs its whole lint
#                             and unit suite. A change to checkpoint code also
#                             runs same-revision interoperability, which needs
#                             all four toolchains. Everything else runs on the
#                             pull request; .asg-local-check names the jobs.
#   scripts/check.sh --full   everything: Go, TypeScript (Node.js 22 and 24),
#                             Python 3.12 and 3.9, Rust, the storage interlock,
#                             same-revision interoperability, the research
#                             vectors, crate packaging and the spec build.
#
# Needs Go, npm, Rust (stable, rustfmt, clippy), Python 3.12 (and 3.9 for
# --full) found by `uv python find` or as python3.12/python3.9, and a running
# Docker daemon; the light run needs only what the changed trees use (all four
# toolchains for a checkpoint change). Starting
# a container also needs perl, for the run's lock. With
# DOCKER_HOST unset, the current docker context's endpoint is used, and for a
# Colima socket testcontainers is pointed at /var/run/docker.sock inside it.
# The Python, Rust and interlock MySQL and PostgreSQL tests get mysql:8.4 and
# postgres:17 containers from this script; the Go and TypeScript database tests
# start their own through testcontainers. --full fetches Node.js 22 and 24 with
# `npx -p node@<version>` and also needs kramdown-rfc 1.7.43 and xml2rfc 3.34.1,
# the versions that built the committed spec/ files and that spec.yml pins
# (another xml2rfc changes the generator line). DCO, leak lint and the
# neutrality scan need CI's secrets or PR range and are not run (the neutrality
# scanner's self-test and its dependency allowlist check, which need no secret,
# are).
#
# Independent groups run in parallel, each with its output in its own log:
# Go (and, with --full, the spec build); TypeScript on Node.js 22 then 24;
# Python then Rust and crate packaging (they share the Python 3.12
# virtualenv, python/build and rust/target). The cross-language steps that use
# their builds (interoperability, research vectors, storage interlock) then run
# in sequence. A group's log is printed when the group ends; a line per step
# reports progress meanwhile.
#
# Every step runs even after one fails, and a step whose database container
# does not start still runs and counts as failed (with CI set, its MySQL tests
# fail without a server). The summary lists each step's result and the script exits
# 1 when any failed, or when a group ended without reporting its steps. Ctrl-C
# or a TERM stops every group. Containers it starts are named
# $CLL_CHECK_CONTAINER_PREFIX-<step>-<pid> (default prefix cll-check), have a
# memory limit and are removed on exit. Those of a run that was killed are
# removed by the next run, or by scripts/check-reap.sh, which says what it
# removes and what it only lists.
set -uo pipefail
# Job control gives each background group its own process group, so stopping
# a group stops every command it started.
set -m

full=false
case "${1:-}" in
  "") ;;
  --full) full=true ;;
  *) echo "usage: scripts/check.sh [--full]" >&2; exit 2 ;;
esac

root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
cd "$root" || exit 2
# CI sets these; with CI set the MySQL tests fail instead of skipping when
# their server is missing.
export CI=true GITHUB_WORKSPACE="$root"
prefix=${CLL_CHECK_CONTAINER_PREFIX:-cll-check}
work=$(mktemp -d)
# shellcheck source=scripts/check-reap.sh
. "$root/scripts/check-reap.sh"
# Set by setup_run (run_lock_take); empty means no container can be started.
run_token=""
group_pids=()
# kill_group <pgid>: stops every process in a process group. A process the
# group forks while the first signal is sent can miss it, so the group is
# signalled again until it is empty, and killed after about 5 seconds.
kill_group() {
  local i
  for ((i = 0; i < 50; i++)); do
    kill -TERM -- "-$1" 2>/dev/null || return 0
    sleep 0.1
  done
  kill -KILL -- "-$1" 2>/dev/null
  return 0
}
stop_groups() {
  local pid
  # bash 3.2 treats an empty array as unset under set -u.
  ((${#group_pids[@]})) || return 0
  for pid in "${group_pids[@]}"; do kill_group "$pid"; done
  for pid in "${group_pids[@]}"; do wait "$pid" 2>/dev/null; done
  group_pids=()
}
# remove_containers [name]: removes this run's containers, or the one so named,
# with their anonymous volumes. They are found by the run's label, so a
# container this run did not create is never removed, whatever its name.
remove_containers() {
  local ids filters=(--filter "label=cll-check.run=$run_token")
  [[ -z ${1:-} ]] || filters+=(--filter "name=^$1\$")
  ids=$(dk ps -aq "${filters[@]}") || return 1
  # shellcheck disable=SC2086 # one container id per word
  [[ -z $ids ]] || dk rm -f -v $ids >/dev/null 2>&1
}
# The lock file is removed only when no container of this run is left;
# otherwise it stays for the reaper.
release_run() {
  [[ -n $run_token ]] || return 0
  if [[ -e $work/containers-started ]] && ! remove_containers; then
    echo "check.sh: could not remove this run's containers; its lock file is kept, so the next run removes them on a Colima daemon and only lists them elsewhere" >&2
    return 0
  fi
  rm -f "$run_lock"
}
cleanup() {
  stop_groups
  release_run
  rm -rf "$work"
}
trap cleanup EXIT
trap 'echo "interrupted" >&2; exit 130' INT TERM

# step <name> <command...>: runs the command and appends its result to
# $results_file. Progress goes to fd 3, the terminal, since a group's own
# output goes to its log.
exec 3>&1
results_file=$work/main.results
: > "$results_file"
failed=0
step() {
  local name=$1; shift
  local start=$SECONDS line
  echo
  echo "=== $name"
  if "$@"; then
    line="ok    $((SECONDS - start))s  $name"
  else
    line="FAIL  $((SECONDS - start))s  $name"
    failed=1
  fi
  echo "$line" >> "$results_file"
  echo "  $line" >&3
}

# group <name> <function>: runs the function in the background with its output
# in $work/<name>.log and its results in $work/<name>.results; the subshell
# exits 1 when any of its steps failed.
group() {
  local name=$1 fn=$2
  : > "$work/$name.results"
  (
    results_file=$work/$name.results failed=0
    trap - EXIT INT TERM
    "$fn" > "$work/$name.log" 2>&1 < /dev/null
    exit "$failed"
  ) &
  group_pids+=("$!")
  group_names+=("$name")
}
group_names=()
# wait_groups: waits for every running group, prints its log and results, and
# fails a group that exited non-zero without reporting a failed step.
wait_groups() {
  local i pid name status
  ((${#group_pids[@]})) || return 0
  for i in "${!group_pids[@]}"; do
    pid=${group_pids[$i]} name=${group_names[$i]}
    wait "$pid"; status=$?
    # A group whose shell died can leave commands running in its process
    # group; stop them before later steps use the same build directories.
    kill_group "$pid"
    echo
    echo "##### group $name (exit $status)"
    cat "$work/$name.log"
    cat "$work/$name.results" >> "$work/main.results"
    if ((status != 0)); then
      failed=1
      grep -q '^FAIL' "$work/$name.results" ||
        echo "FAIL  -     group $name exited $status without a failed step" >> "$work/main.results"
    fi
  done
  group_pids=() group_names=()
}

find_python() {
  local version=$1 found
  if command -v uv >/dev/null && found=$(uv python find "$version" 2>/dev/null); then
    echo "$found"
  elif command -v "python$version" >/dev/null; then
    command -v "python$version"
  else
    echo "no Python $version found (uv python install $version)" >&2
    return 1
  fi
}

# A Python virtual environment under .venv-check-<version><suffix> (git-ignored).
venv() {
  local version=$1 dir="$root/.venv-check-$1${2:-}" python
  if [[ ! -x "$dir/bin/python" ]]; then
    python=$(find_python "$version") || return 1
    "$python" -m venv "$dir" || return 1
  fi
  echo "$dir/bin"
}

# run_db <name> <docker run options, image and server arguments...>: starts a
# container carrying the run's labels, which the reaper needs.
run_db() {
  local name=$1; shift
  [[ -n $run_token ]] || { echo "this run has no lock (see above); cannot start $name" >&2; return 1; }
  : > "$work/containers-started"
  dk run -d --name "$name" "${run_labels[@]}" "$@" >/dev/null
}

# Starts a mysql:8.4 container like CI's service (database cll, the given root
# password) and exports CLL_MYSQL_URL and CLL_MYSQL_DSN for it. The server is
# tuned down and capped in memory, as capsule-evidence's is.
start_mysql() {
  local name="$prefix-$1-$$" password=$2 port i
  run_db "$name" -e MYSQL_ROOT_PASSWORD="$password" -e MYSQL_DATABASE=cll \
    -e MALLOC_ARENA_MAX=2 -e MALLOC_MMAP_THRESHOLD_=131072 -e MALLOC_TRIM_THRESHOLD_=131072 \
    -p 127.0.0.1::3306 --memory=600m mysql:8.4 \
    --performance-schema=OFF --innodb-buffer-pool-size=32M --innodb-log-buffer-size=4M || return 1
  port=$(dk port "$name" 3306/tcp | head -n 1 | sed 's/.*://') || return 1
  for ((i = 0; i < 90; i++)); do
    if dk exec "$name" mysql -h 127.0.0.1 -uroot -p"$password" -e 'SELECT 1' cll >/dev/null 2>&1; then
      export CLL_MYSQL_URL="mysql://root:$password@127.0.0.1:$port/cll"
      export CLL_MYSQL_DSN="root:$password@tcp(127.0.0.1:$port)/cll"
      return 0
    fi
    sleep 2
  done
  echo "MySQL container $name did not become ready" >&2
  return 1
}
stop_mysql() {
  [[ -z $run_token ]] || remove_containers "$prefix-$1-$$"
  unset CLL_MYSQL_URL CLL_MYSQL_DSN
}

# The same for a postgres:17 container, exporting CLL_POSTGRES_URL.
start_postgres() {
  local name="$prefix-postgres-$1-$$" password=$2 port i
  run_db "$name" -e POSTGRES_PASSWORD="$password" -e POSTGRES_DB=cll \
    -p 127.0.0.1::5432 --memory=300m postgres:17 -c shared_buffers=16MB || return 1
  port=$(dk port "$name" 5432/tcp | head -n 1 | sed 's/.*://') || return 1
  for ((i = 0; i < 90; i++)); do
    # Over TCP: the server that initializes the database listens on a socket only.
    if dk exec "$name" psql -h 127.0.0.1 -U postgres -d cll -c 'SELECT 1' >/dev/null 2>&1; then
      export CLL_POSTGRES_URL="postgresql://postgres:$password@127.0.0.1:$port/cll"
      return 0
    fi
    sleep 2
  done
  echo "PostgreSQL container $name did not become ready" >&2
  return 1
}
stop_postgres() {
  [[ -z $run_token ]] || remove_containers "$prefix-postgres-$1-$$"
  unset CLL_POSTGRES_URL
}

# --- Go CI (ci-go.yml) -------------------------------------------------------
go_quality() (
  cd go &&
    test -z "$(gofmt -l .)" &&
    go mod tidy &&
    git diff --exit-code -- go.mod go.sum &&
    go vet ./... &&
    go run ./test/runnervectors -check
)
go_unit() (cd go && go test ./...)
go_race() (cd go && go test -race ./...)

# --- TypeScript CI (ci-ts.yml) -----------------------------------------------
# CI runs `npm ci` in every job; here once per Node.js version, before that
# version's other TypeScript steps, so native modules match the runtime.
node_dir() { npx -y -p "node@$1" -- sh -c 'dirname "$(command -v node)"'; }
node22_dir="" node24_dir=""
resolve_node() {
  node22_dir=$(node_dir 22) && node24_dir=$(node_dir 24) &&
    export PATH="$node24_dir:$PATH" &&
    PATH="$node22_dir:$PATH" node -v && node -v
}
# on_node <22|24> <function>: runs the function with that Node.js first on PATH.
on_node() {
  local dir
  if [[ $1 == 22 ]]; then dir=$node22_dir; else dir=$node24_dir; fi
  [[ -n $dir ]] || { echo "Node.js $1 was not resolved" >&2; return 1; }
  shift
  PATH="$dir:$PATH" "$@"
}
ts_install() (cd ts && npm ci)
ts_quality() (cd ts && CLL_ROOT=.. npm run format:check && npm run lint && npm run typecheck)
ts_unit_and_build() (
  cd ts && export CLL_ROOT=.. &&
    npm run build &&
    npx vitest run --coverage --exclude test/mysql.test.ts
)
# CI adds --with-deps, which installs Linux system packages.
ts_browser() (cd ts && export CLL_ROOT=.. && npx playwright install chromium && npm run test:browser)
ts_mysql() (cd ts && CLL_ROOT=.. npx vitest run test/mysql.test.ts)
ts_package_smoke() (cd ts && npm run build && bash scripts/check-package.sh)

# Replaces the installed agent-action-capsule with its main, as python.yml does,
# and logs which commit that was. Forced: main and the release can carry the
# same version number.
install_aac_main() {
  local repo=https://github.com/action-state-group/agent-action-capsule sha spec
  sha=$(git ls-remote "$repo" refs/heads/main | cut -f1)
  [[ ${#sha} == 40 ]] || { echo "cannot resolve main of $repo" >&2; return 1; }
  echo "agent-action-capsule: $repo@$sha"
  spec="agent-action-capsule[envelope] @ git+$repo@$sha#subdirectory=python"
  python -m pip install -q "$spec" &&
    python -m pip install -q --force-reinstall --no-deps "$spec"
}

# --- Python CI (python.yml), one matrix version ------------------------------
python_test() {
  local version=$1 bin
  # A source install builds into python/build (git-ignored), and the tests
  # scan the python/ tree, so a copy left by an earlier run fails them. CI
  # always starts from a fresh checkout.
  rm -rf python/build
  # Its own environment: later steps keep the published agent-action-capsule.
  bin=$(venv "$version" -aac-main) || return 1
  local mysql=0
  start_mysql "python$version" python || mysql=1
  start_postgres "python$version" python || mysql=1
  (
    export PATH="$bin:$PATH"
    cd python &&
      python -m pip install -q --upgrade pip &&
      python -m pip install -q -e ".[dev,mysql,postgres]" &&
      install_aac_main &&
      python -m ruff check . &&
      # Four workers, except for the database suites: they share one server, and
      # some compare the whole database before and after, so they run alone.
      PYTEST_ADDOPTS='-n 4 --ignore=tests/log --ignore=tests/postgres' python -m pytest -q &&
      python -m pytest -q -n 0 tests/log tests/postgres &&
      python -c "import sys, cll, cll.log; loaded = [m for m in ('sqlite3', 'pymysql', 'psycopg') if m in sys.modules]; assert not loaded, loaded" &&
      python -m pytest -q ../.github/test_leak_lint.py &&
      python -m pytest -q ../.github/test_gate_workflows.py &&
      python -m pytest -q ../.github/test_release.py &&
      PYTEST_ADDOPTS='-n 4' python -m pytest -q ../.github/test_check_script.py &&
      python -m pytest -q ../.github/scripts/test_check_callers.py &&
      python -m pip install -q build &&
      bash ../.github/scripts/check_python_package.sh
  )
  local status=$?
  rm -rf python/build
  stop_mysql "python$version"
  stop_postgres "python$version"
  return $((status | mysql))
}

# The 3.12 environment every later step uses for `python`.
py312() { venv 3.12; }

# --- Rust CI (rust.yml) ------------------------------------------------------
rust_test() {
  local bin
  bin=$(py312) || return 1
  local mysql=0
  start_mysql rust rust || mysql=1
  start_postgres rust rust || mysql=1
  (
    export PATH="$bin:$PATH"
    python -m pip install -q -e "./python[dev]" &&
      cd rust &&
      cargo fmt --all -- --check &&
      cargo clippy --all-targets --all-features -- -D warnings &&
      cargo test --all-features &&
      (unset CLL_MYSQL_URL; cargo test) &&
      RUSTDOCFLAGS="-D warnings" cargo doc --no-deps
  )
  local status=$?
  stop_mysql rust
  stop_postgres rust
  return $((status | mysql))
}
rust_cross_language_vectors() (
  bin=$(py312) || exit 1
  export PATH="$bin:$PATH"
  python -m pip install -q -e "./python[dev]" &&
    python3 mmr-conformance-vectors/reference_verifier.py &&
    python3 commitment-conformance-vectors/reference_verifier.py &&
    python3 checkpoint-conformance-vectors/reference_verifier.py &&
    cd rust &&
    cargo run --quiet -p checkpointed-local-log --example trait_signed_checkpoint |
    python3 ../checkpoint-conformance-vectors/verify_trait_signed_cose.py
)

# --- Crate packaging (crates-package.yml) ------------------------------------
crates_package() (
  bin=$(py312) || exit 1
  export PATH="$bin:$PATH"
  bash .github/scripts/test_crate_availability.sh &&
    python3 .github/scripts/check_crate_metadata.py rust/checkpointed-local-log/Cargo.toml &&
    cd rust || exit 1
  crate=checkpointed-local-log
  cargo package --list --allow-dirty -p "$crate" > "$work/$crate.list" || exit 1
  echo "== $crate"; cat "$work/$crate.list"
  # The one vector file a crate may ship: the pinned copy the conformance
  # runner embeds with include_str!.
  if grep -v '^src/log/conformance/vectors\.json$' "$work/$crate.list" |
    grep -E '^(tests|examples|scripts|target)/|vectors|\.(pem|key|env)$'; then
    echo "$crate packages a file it must not ship" >&2; exit 1
  fi
  cargo publish --dry-run --allow-dirty -p checkpointed-local-log
)

# --- Same-revision interoperability (interop.yml) ----------------------------
interop() (
  bin=$(py312) || exit 1
  export PATH="$bin:$PATH"
  (cd ts && npm run build) &&
    python -m pip install -q -e "./python[dev]" &&
    bash .github/scripts/check_checkpoint_interop.sh
)

# --- External MMR profile research vectors (research-vectors.yml) ------------
research_vectors() (
  bin=$(py312) || exit 1
  export PATH="$bin:$PATH"
  python -m pip install -q -e "./python[dev]" &&
    python mmr-profile-vectors/generate.py --check &&
    python cll-02-vectors/generate.py --check &&
    python mmr-profile-01-vectors/generate.py --check &&
    python receipt-continuity-vectors/generate.py --check &&
    python mmr-sha384-vectors/generate.py --check &&
    go run cll-03-signature-vectors/generate.go -check &&
    (cd go && go run ./test/cnsa2vectors -check) &&
    (cd python && python -m pytest -q tests/checkpoint/test_cnsa2_go_log.py) &&
    python backend-conformance-vectors/generate.py --check &&
    python checkpoint-conformance-vectors/generate_ed25519.py --check &&
    python checkpoint-conformance-vectors/generate_receipts.py --check &&
    python checkpoint-conformance-vectors/generate_outcome.py --check &&
    python checkpoint-conformance-vectors/generate_later_form.py --check &&
    python checkpoint-conformance-vectors/generate_encoding.py --check &&
    (cd python && python -m pytest tests/checkpoint/test_mmr_profile_vectors.py)
)

# --- Storage interlock (storage-interlock.yml), one backend ------------------
storage_interlock() {
  local backend=$1 bin mysql=0
  bin=$(py312) || return 1
  if [[ $backend == mysql ]]; then
    start_mysql interlock interop || mysql=1
  elif [[ $backend == postgres ]]; then
    start_postgres interlock interop || mysql=1
  fi
  (
    export PATH="$bin:$PATH"
    (cd ts && npm run build) &&
      (cd rust && cargo build -p checkpointed-local-log --features sqlite,mysql,postgres --example storage_interop) &&
      (cd go && case "$backend" in
        mysql) go test -count=1 -run 'TestContractAndCrossHandle' ./store/mysql ;;
        postgres) go test -count=1 -run 'TestContractAndCrossHandle' ./store/postgres ;;
        *) go test -count=1 -run 'TestConformanceVectors' "./store/$backend" ;;
      esac) &&
      (cd ts && case "$backend" in
        jsonl) npx vitest run test/conformance.test.ts -t "conformance vectors: JSONL" ;;
        sqlite) npx vitest run test/conformance.test.ts -t "conformance vectors: SQLite" ;;
        mysql) npx vitest run test/mysql.test.ts -t "conformance vectors" ;;
        postgres) npx vitest run test/postgres.test.ts -t "conformance vectors" ;;
      esac) &&
      python -m pip install -q -e "./python[dev,mysql,postgres]" &&
      (cd python && case "$backend" in
        postgres) python -m pytest -q tests/postgres ;;
        *) python -m pytest -q tests/log/test_conformance.py -k "$backend" ;;
      esac) &&
      (cd rust && case "$backend" in
        postgres) cargo test -p checkpointed-local-log --features postgres --lib log::postgres ;;
        *) cargo test -p checkpointed-local-log --features sqlite,mysql --test log_conformance -- --exact "${backend}_with_reopen" ;;
      esac) &&
      bash go/scripts/check-storage-interop.sh "$backend" &&
      bash go/scripts/check-released-writers.sh "$backend"
  )
  local status=$?
  [[ $backend != mysql ]] || stop_mysql interlock
  [[ $backend != postgres ]] || stop_postgres interlock
  return $((status | mysql))
}

neutrality_self_test() (bin=$(py312) && "$bin/python" .github/neutrality_scan.py --self-test)

# The dependency allowlist check (neutrality.yml's "Dependency allowlist"
# step), against the allowlist at the merge base with origin/main, as a pull
# request's check compares with its base branch. A missing origin/main or
# merge base (a shallow clone) fails the step: `git fetch origin main`, or
# `git fetch --unshallow`. Only when the merge base has no allowlist yet
# (before the allowlist first merged) is this checkout's checked alone.
neutrality_deps() (
  bin=$(py312) || exit 1
  allowlist=.github/neutrality-dependencies.json
  mb=$(git merge-base HEAD origin/main) && [[ -n $mb ]] || {
    echo "no merge base with origin/main; fetch it (git fetch origin main, or git fetch --unshallow)"
    exit 1
  }
  base=()
  if git cat-file -e "$mb:$allowlist" 2>/dev/null; then
    git show "$mb:$allowlist" > "$work/base-allowlist.json" || exit 1
    base=(--base-allowlist "$work/base-allowlist.json")
  else
    echo "no allowlist at the merge base with origin/main; checking this checkout's alone"
  fi
  "$bin/python" .github/neutrality_scan.py --deps . ${base[@]+"${base[@]}"}
)

# --- Spec (spec.yml), --full only --------------------------------------------
spec_build() (
  # A fresh CI checkout's spec/.refcache is under kramdown-rfc's one-hour
  # cache TTL, so CI builds from the committed references. Build from a copy
  # with the cache offline, so an older clone neither refetches them nor
  # rewrites the tracked cache files.
  cp -R spec "$work/spec-src" && cd "$work/spec-src" || exit 1
  draft=$(grep '^DRAFT[[:space:]]*=' Makefile | sed 's/^DRAFT[[:space:]]*=[[:space:]]*//')
  out="$work/spec"
  mkdir -p "$out" &&
    KRAMDOWN_OFFLINE=1 kramdown-rfc "$draft.md" > "$out/.draft.v2.xml" &&
    xml2rfc --v2v3 "$out/.draft.v2.xml" -o "$out/$draft.xml" &&
    xml2rfc --text --v3 "$out/$draft.xml" -o "$out/$draft.txt" || exit 1
  # The same normalization as spec.yml: build-date-derived text is stripped.
  strip_xml() {
    grep -v 'generated by.*kramdown-rfc' |
      sed 's/<date year="[^"]*" month="[^"]*" day="[^"]*"\/>/<date\/>/g'
  }
  strip_txt() {
    sed \
      -e 's/^Expires: [0-9][0-9]* [A-Za-z][A-Za-z]* [0-9][0-9][0-9][0-9]/Expires: DATE_NORM/' \
      -e 's/expire on [0-9][0-9]* [A-Za-z][A-Za-z]* [0-9][0-9][0-9][0-9]/expire on DATE_NORM/' \
      -e 's/Expires [0-9][0-9]* [A-Za-z][A-Za-z]* [0-9][0-9][0-9][0-9]  *\[Page/Expires DATE_NORM [Page/' \
      -e 's/^\(Intended status:.*[A-Za-z]\)  *[0-9][0-9]* [A-Za-z][A-Za-z]* [0-9][0-9][0-9][0-9] *$/\1 DATE_NORM/' \
      -e '/^ *[0-9][0-9]* [A-Za-z][A-Za-z]* [0-9][0-9][0-9][0-9] *$/s/.*/DATE_NORM/' \
      -e '/DATE_NORM/s/  */ /g'
  }
  diff <(strip_xml < "$draft.xml") <(strip_xml < "$out/$draft.xml") ||
    { echo "STALE: $draft.xml is out of date; run 'make' and commit" >&2; exit 1; }
  diff <(strip_txt < "$draft.txt") <(strip_txt < "$out/$draft.txt") ||
    { echo "STALE: $draft.txt is out of date; run 'make' and commit" >&2; exit 1; }
  grep -q 'version="3"' "$out/$draft.xml"
)

# A direct run (outside the gate) has no DOCKER_HOST; the Go and TypeScript
# testcontainers do not read the docker context themselves.
use_docker_context() {
  if [[ -z ${DOCKER_HOST:-} ]]; then
    local host
    host=$(docker context inspect -f '{{.Endpoints.docker.Host}}' 2>/dev/null)
    [[ -z $host ]] || export DOCKER_HOST="$host"
  fi
  if [[ ${DOCKER_HOST:-} == *colima* && -z ${TESTCONTAINERS_DOCKER_SOCKET_OVERRIDE:-} ]]; then
    export TESTCONTAINERS_DOCKER_SOCKET_OVERRIDE=/var/run/docker.sock
  fi
  echo "docker host: ${DOCKER_HOST:-unset (docker default)}"
}

# Takes this run's lock, which every group inherits, and removes the containers
# of dead runs before this one starts any. Without Docker, or when the lock
# cannot be taken, the run goes on without starting containers: steps that need
# none still pass.
setup_run() {
  if ! docker_resolve; then
    echo "check.sh: cannot resolve the Docker endpoint; no database container can start" >&2
    return 0
  fi
  run_lock_take || echo "check.sh: cannot lock this run; no database container can start" >&2
  reap_containers || echo "check.sh: could not remove old containers" >&2
}

summarize() {
  echo
  echo "=== summary ($([[ $full == true ]] && echo full || echo light), ${SECONDS}s)"
  cat "$work/main.results"
  exit "$failed"
}

# --- Light selection ---------------------------------------------------------
sel_go=false sel_ts=false sel_python=false sel_rust=false sel_vectors=false sel_tooling=false sel_interop=false
# Sets the sel_* flags from every path that differs from ASG_CHECK_BASE
# (asg-local-check sets it to this branch's last commit that passed), or from the
# merge base with origin/main when it is unset or empty. A rename counts at both
# ends (--no-renames). Any git failure ends the run: an unread diff must not pass
# as an empty one.
select_changed() {
  local mb path
  if [[ -n ${ASG_CHECK_BASE:-} ]]; then
    mb=$(git rev-parse --verify -q "$ASG_CHECK_BASE^{commit}") &&
      git merge-base --is-ancestor "$mb" HEAD || {
      echo "ASG_CHECK_BASE=$ASG_CHECK_BASE is not a commit HEAD descends from" >&2
      exit 1
    }
  else
    mb=$(git merge-base HEAD origin/main) && [[ -n $mb ]] || {
      echo "no merge base with origin/main; fetch it (git fetch origin main, or git fetch --unshallow)" >&2
      exit 1
    }
  fi
  git diff -z --name-only --no-renames "$mb" -- > "$work/changed" &&
    git ls-files -z --others --exclude-standard >> "$work/changed" || {
    echo "cannot list the changed files" >&2
    exit 1
  }
  echo "changed since $mb:"
  while IFS= read -r -d '' path; do
    echo "  $path"
    case $path in
      go/*) sel_go=true ;;
      ts/test/testdata/runner-vectors.json) sel_go=true sel_ts=true ;;
      python/tests/checkpoint/data/mldsa_continuity.json) sel_go=true sel_python=true ;;
      rust/checkpointed-local-log/tests/data/mldsa_continuity.json) sel_go=true sel_rust=true ;;
      ts/test/testdata/mldsa_continuity.json) sel_go=true sel_ts=true ;;
      ts/*) sel_ts=true ;;
      # The Rust cross-language tests import the Python reference.
      python/*) sel_python=true sel_rust=true ;;
      rust/*) sel_rust=true ;;
      *-vectors/*) sel_go=true sel_ts=true sel_python=true sel_rust=true sel_vectors=true ;;
      .github/scripts/use-node-headers.sh | .github/scripts/check-native-addons.sh) sel_ts=true ;;
      .github/* | scripts/*) sel_tooling=true ;;
    esac
    # What one library writes or signs in a checkpoint, the others must read
    # byte for byte; no tree's own suite shows that.
    case $path in
      go/checkpoint/* | go/mmr/* | go/internal/ed25519strict/* | go/test/interop/checkpoint/* | \
        python/checkpoint/* | python/cbor.py | python/ed25519.py | \
        rust/checkpointed-local-log/src/checkpoint.rs | rust/checkpointed-local-log/src/mmr.rs | \
        rust/checkpointed-local-log/src/wire02.rs | rust/checkpointed-local-log/src/scrapi.rs | \
        rust/checkpointed-local-log/examples/interop_checkpoint.rs | \
        ts/src/checkpoint*.ts | ts/src/signature.ts | ts/src/ed25519.ts | ts/src/mmr*.ts | \
        ts/src/wire02.ts | ts/src/cbor-strict.ts | ts/src/canonical-json.ts | ts/src/sha256.ts | \
        ts/test/interop/* | \
        .github/scripts/check_checkpoint_interop.sh) sel_interop=true ;;
    esac
  done < "$work/changed"
}

# The repository's own tooling tests (python.yml runs them too).
tooling_tests() (
  bin=$(py312) || exit 1
  export PATH="$bin:$PATH"
  rm -rf python/build
  python -m pip install -q -e "./python[dev]" &&
    cd python &&
    python -m pytest -q ../.github/test_leak_lint.py ../.github/test_gate_workflows.py \
      ../.github/test_release.py ../.github/test_check_script.py ../.github/scripts/test_check_callers.py
)

light_go_group() {
  step "go: quality" go_quality
  step "go: unit tests" go_unit
  step "go: race tests" go_race
}
light_ts_group() {
  step "ts: npm ci" ts_install
  step "ts: quality" ts_quality
  step "ts: unit and build" ts_unit_and_build
  step "ts: browser" ts_browser
  step "ts: mysql" ts_mysql
  step "ts: package smoke" ts_package_smoke
}
light_python_rust_group() {
  if $sel_python; then step "python 3.12: test" python_test 3.12; fi
  if $sel_rust; then
    step "rust: test" rust_test
    step "rust: cross-language vectors" rust_cross_language_vectors
  fi
}
resolve_node24() {
  local dir
  dir=$(node_dir 24) && export PATH="$dir:$PATH" && node -v
}
light_run() {
  if $sel_ts || $sel_interop; then step "node.js 24" resolve_node24; fi
  if $sel_go; then group go light_go_group; fi
  if $sel_ts; then group ts light_ts_group; fi
  if $sel_python || $sel_rust; then group python-rust light_python_rust_group; fi
  wait_groups
  if $sel_interop; then
    # The TypeScript group installs ts/node_modules when it runs.
    $sel_ts || step "ts: npm ci" ts_install
    step "same-revision interoperability" interop
  fi
  if $sel_vectors; then step "research vectors" research_vectors; fi
  # The Python suite already ran these.
  if $sel_tooling && ! $sel_python; then step "tooling tests" tooling_tests; fi
  step "neutrality scanner self-test" neutrality_self_test
  step "neutrality dependency allowlist" neutrality_deps
}

go_group() {
  step "go: quality" go_quality
  step "go: unit tests" go_unit
  step "go: race tests" go_race
  if $full; then step "spec build" spec_build; fi
}
# 22 first: the later steps use ts/node_modules and ts/dist from the 24 pass.
ts_group() {
  local v
  for v in 22 24; do
    step "ts node $v: npm ci" on_node "$v" ts_install
    step "ts node $v: quality" on_node "$v" ts_quality
    step "ts node $v: unit and build" on_node "$v" ts_unit_and_build
    [[ $v != 24 ]] || step "ts node $v: browser" on_node "$v" ts_browser
    step "ts node $v: mysql" on_node "$v" ts_mysql
    step "ts node $v: package smoke" on_node "$v" ts_package_smoke
  done
}
python_rust_group() {
  step "python 3.12: test" python_test 3.12
  if $full; then step "python 3.9: test" python_test 3.9; fi
  step "rust: test" rust_test
  step "rust: cross-language vectors" rust_cross_language_vectors
  step "crate packaging" crates_package
}

# Resolved here, before the groups start, so every later step (the groups and
# the cross-language steps) runs on Node.js 24 from PATH.
use_docker_context
setup_run
if ! $full; then
  select_changed
  light_run
  summarize
fi
step "node.js 22 and 24" resolve_node
group go go_group
group ts ts_group
group python-rust python_rust_group
wait_groups
step "same-revision interoperability" interop
step "research vectors" research_vectors
step "storage interlock: jsonl" storage_interlock jsonl
step "storage interlock: sqlite" storage_interlock sqlite
step "storage interlock: mysql" storage_interlock mysql
step "storage interlock: postgres" storage_interlock postgres
step "neutrality scanner self-test" neutrality_self_test
step "neutrality dependency allowlist" neutrality_deps

summarize
