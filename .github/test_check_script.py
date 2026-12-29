# SPDX-License-Identifier: Apache-2.0
"""Tests for scripts/check.sh's orchestration: parallel groups, failure
propagation, the summary and the exit status, cleanup on an interrupt, and the
removal of a killed run's containers (scripts/check-reap.sh).

Each test copies the scripts into a temporary tree and runs them against fake
tools on PATH (go, npm, cargo, python, docker and the rest), which log every
call and exit 0 unless a test asks one call to fail, sleep or kill its group.
The fake docker also keeps the containers it was asked to start. The real
suites are not run. One test runs the light selection against a real
temporary git repository.
"""

from __future__ import annotations

import fcntl
import json
import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "check.sh"
REAP = ROOT / "scripts" / "check-reap.sh"
# Not the default, so that nothing here can match a real run's containers.
PREFIX = "cll-reaptest"
BASH = shutil.which("bash")

# One script behind every fake tool name. FAKE_FAIL, FAKE_SLEEP,
# FAKE_KILLGROUP and FAKE_KILLLEADER are extended regular expressions matched against
# "<tool> <args...>".
FAKE = r"""#!/usr/bin/env bash
name=$(basename "$0")
# The endpoint check.sh pins each docker call to is not part of the call.
if [[ $name == docker && ( $1 == --host || $1 == --context ) ]]; then shift 2; fi
call="$name $*"
echo "$$ $call" >> "$FAKE_LOG"
if [[ -n ${FAKE_KILLGROUP:-} && $call =~ $FAKE_KILLGROUP ]]; then
  kill -KILL 0
fi
if [[ -n ${FAKE_KILLLEADER:-} && $call =~ $FAKE_KILLLEADER ]]; then
  # Kill only the process group's leader (the group's shell), then outlive it.
  # Logged first: once the leader dies, check.sh may stop this command.
  echo "$$ sleeping" >> "$FAKE_LOG"
  kill -KILL "$(ps -o pgid= -p $$ | tr -d ' ')"
  sleep 300
fi
if [[ -n ${FAKE_SLEEP:-} && $call =~ $FAKE_SLEEP ]]; then
  echo "$$ sleeping" >> "$FAKE_LOG"
  sleep 300
fi
if [[ -n ${FAKE_FAIL:-} && $call =~ $FAKE_FAIL ]]; then
  exit 1
fi
if [[ $name == docker ]]; then
  exec "$FAKE_PYTHON" "$FAKE_BIN/fake_docker.py" "$@"
fi
if [[ $name == colima ]]; then
  echo "${FAKE_COLIMA_ID:-daemon-1}"
  exit 0
fi
if [[ $name == xml2rfc ]]; then
  while (($#)); do [[ $1 != -o ]] || echo 'version="3"' > "$2"; shift; done
  exit 0
fi
case "$name $1 $2" in
  "npx "*) echo "$FAKE_BIN" ;;
  "uv python "*) echo "$FAKE_BIN/python" ;;
  "python -m venv"|"python3 -m venv"|"python3.12 -m venv")
    mkdir -p "$3/bin" && ln -sf "$FAKE_BIN/fake" "$3/bin/python" ;;
  "node -v "*) echo "v24.0.0" ;;
  # What the dependency check compares with, on one log line.
  "python .github/neutrality_scan.py --deps")
    [[ $call != *--base-allowlist* ]] || echo "$$ base allowlist: $(cat "${@: -1}")" >> "$FAKE_LOG" ;;
  "git ls-remote "*) printf '%040d\trefs/heads/main\n' 1 ;;
  "git merge-base "*) echo "0000000000000000000000000000000000000001" ;;
  "git diff -z") [[ -z ${FAKE_CHANGED:-} ]] || printf '%s\0' $FAKE_CHANGED ;;
esac
exit 0
"""

# The docker behind the fake: containers live in $HOME/containers.json.
# FAKE_RUN_CONFLICT is a regular expression; a `run` of a matching name finds
# that name taken by someone else's container.
FAKE_DOCKER = r'''
import fcntl, json, os, re, sys

args = sys.argv[1:]
home = os.environ["HOME"]
if args[:2] == ["context", "inspect"]:
    host = os.environ.get("DOCKER_HOST") or f"unix://{home}/.colima/default/docker.sock"
    print(f"default\n{host}" if "println" in args[3] else host)
    sys.exit(0)
if args[0] == "info":
    print("daemon-1")
    sys.exit(0)
if args[0] == "port":
    print("127.0.0.1:55555")
    sys.exit(0)
if args[0] not in ("run", "ps", "rm"):
    sys.exit(0)

state = open(f"{home}/containers.json", "a+")
fcntl.flock(state, fcntl.LOCK_EX)
state.seek(0)
containers = json.loads(state.read() or "[]")


def save():
    state.seek(0)
    state.truncate()
    state.write(json.dumps(containers))


def add(name, labels):
    n = len(containers) + 1
    while any(c["id"] == f"id{n}" for c in containers):
        n += 1
    containers.append({"id": f"id{n}", "name": name, "labels": labels})


if args[0] == "run":
    name, labels = "", {}
    for flag, value in zip(args, args[1:]):
        if flag == "--name":
            name = value
        if flag == "--label":
            key, _, val = value.partition("=")
            labels[key] = val
    conflict = os.environ.get("FAKE_RUN_CONFLICT")
    if conflict and re.search(conflict, name):
        add(name, {})
        save()
        sys.exit(125)
    add(name, labels)
    save()
elif args[0] == "ps":
    filters = [args[i + 1] for i, a in enumerate(args) if a == "--filter"]
    found = containers
    for f in filters:
        kind, _, value = f.partition("=")
        if kind == "name":
            found = [c for c in found if re.search(value, c["name"])]
        else:
            key, _, val = value.partition("=")
            found = [c for c in found if c["labels"].get(key) == val]
    def field(expr, c):
        plain = {".ID": c["id"], ".Names": c["name"], ".CreatedAt": "today"}
        if expr in plain:
            return plain[expr]
        label = re.fullmatch(r'json \(\.Label "([^"]+)"\)', expr)
        if not label:
            sys.exit(f"fake docker: unknown format field {expr}")
        return json.dumps(c["labels"].get(label[1], ""))

    for c in found:
        if "-aq" in args:
            print(c["id"])
        else:
            template = args[args.index("--format") + 1]
            print(re.sub(r"\{\{(.*?)\}\}", lambda m: field(m[1], c), template))
else:
    gone = [a for a in args[1:] if not a.startswith("-")]
    containers = [c for c in containers if c["id"] not in gone and c["name"] not in gone]
    save()
'''

TOOLS = [
    "go", "gofmt", "git", "npx", "npm", "node", "uv", "python", "python3",
    "cargo", "docker", "colima", "kramdown-rfc", "xml2rfc",
]

STUB_SCRIPTS = [
    ".github/scripts/check_python_package.sh",
    ".github/scripts/test_crate_availability.sh",
    ".github/scripts/check_checkpoint_interop.sh",
    "go/scripts/check-storage-interop.sh",
    "go/scripts/check-released-writers.sh",
    "ts/scripts/check-package.sh",
]

ALL_STEPS = [
    "node.js 22 and 24",
    "go: quality", "go: unit tests", "go: race tests",
    "ts node 22: npm ci", "ts node 22: quality", "ts node 22: unit and build",
    "ts node 22: mysql", "ts node 22: package smoke",
    "ts node 24: npm ci", "ts node 24: quality", "ts node 24: unit and build",
    "ts node 24: browser", "ts node 24: mysql", "ts node 24: package smoke",
    "python 3.12: test", "python 3.9: test", "spec build",
    "rust: test", "rust: cross-language vectors",
    "crate packaging", "same-revision interoperability", "research vectors",
    "storage interlock: jsonl", "storage interlock: sqlite",
    "storage interlock: mysql", "storage interlock: postgres",
    "neutrality scanner self-test", "neutrality dependency allowlist",
]

pytestmark = pytest.mark.skipif(BASH is None, reason="needs bash")


@pytest.fixture
def tree(tmp_path: Path) -> dict:
    root = tmp_path / "repo"
    (root / "scripts").mkdir(parents=True)
    shutil.copy(SCRIPT, root / "scripts" / "check.sh")
    shutil.copy(REAP, root / "scripts" / "check-reap.sh")
    for d in ("go", "ts", "python", "rust", "spec"):
        (root / d).mkdir()
    for rel in STUB_SCRIPTS:
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("exit 0\n")
    # What --full's spec build reads and diffs against.
    (root / "spec" / "Makefile").write_text("DRAFT = draft\n")
    (root / "spec" / "draft.md").write_text("")
    for name in ("draft.xml", "draft.txt"):
        (root / "spec" / name).write_text('version="3"\n')
    fake_bin = tmp_path / "bin"
    fake_bin.mkdir()
    fake = fake_bin / "fake"
    fake.write_text(FAKE)
    fake.chmod(0o755)
    for tool in TOOLS:
        (fake_bin / tool).symlink_to(fake)
    (fake_bin / "fake_docker.py").write_text(FAKE_DOCKER)
    home = tmp_path.resolve()
    (home / ".colima" / "default").mkdir(parents=True)
    log = tmp_path / "calls.log"
    log.touch()
    env = {
        "PATH": f"{fake_bin}:{os.environ['PATH']}",
        "HOME": str(home),
        "CLL_CHECK_CONTAINER_PREFIX": PREFIX,
        "FAKE_PYTHON": sys.executable,
        "FAKE_BIN": str(fake_bin),
        "FAKE_LOG": str(log),
        "TMPDIR": str(tmp_path),
    }
    return {"root": root, "env": env, "log": log, "home": home}


def containers(tree: dict) -> list[dict]:
    state = tree["home"] / "containers.json"
    return json.loads(state.read_text() or "[]") if state.exists() else []


def locks(tree: dict) -> list[Path]:
    return list((tree["home"] / ".cache" / "cll-check" / "locks").glob("*"))


def docker_calls(calls: list[str], verb: str) -> list[str]:
    """The logged `docker <verb> ...` calls, without the logger's PID."""
    commands = [line.split(None, 1)[1] for line in calls]
    return [c for c in commands if c.startswith(f"docker {verb} ")]


def run(tree: dict, *args: str, **fake: str) -> subprocess.CompletedProcess:
    """Runs check.sh, --full unless args says otherwise."""
    env = {**tree["env"], **fake}
    return subprocess.run(
        [BASH, str(tree["root"] / "scripts" / "check.sh"), *(args or ("--full",))],
        env=env, capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL,
    )


def summary(out: str) -> dict[str, str]:
    """Maps each step in the final summary to ok or FAIL."""
    lines = out.split("=== summary", 1)[1].splitlines()[1:]
    result = {}
    for line in lines:
        status, _, name = line.split(None, 2)
        result[name] = status
    return result


def assert_containers_removed(tree: dict) -> None:
    """Every container the run started was removed with its anonymous volumes
    (mysql:8.4 declares /var/lib/mysql a volume; `docker rm -f` alone leaves it
    behind and fills Docker's disk run after run), and so was its lock file."""
    calls = tree["log"].read_text().splitlines()
    assert docker_calls(calls, "run"), calls
    # A removal without -v orphans the volume for good: a later `rm -v` of
    # the same name finds no container.
    removals = docker_calls(calls, "rm")
    assert all(r.startswith("docker rm -f -v ") for r in removals), removals
    assert containers(tree) == []
    assert locks(tree) == []


def test_only_the_python_test_environment_gets_aac_main(tree):
    proc = run(tree)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    sha = "0" * 39 + "1"
    assert f"agent-action-capsule@{sha}" in proc.stdout
    calls = tree["log"].read_text()
    assert f"agent-action-capsule@{sha}#subdirectory=python" in calls
    assert (tree["root"] / ".venv-check-3.12-aac-main").is_dir()
    assert (tree["root"] / ".venv-check-3.12").is_dir()


def test_unresolved_aac_main_fails_the_python_test(tree):
    proc = run(tree, FAKE_FAIL="^git ls-remote")
    assert proc.returncode != 0
    assert summary(proc.stdout)["python 3.12: test"] == "FAIL"


def test_every_step_runs_and_passes(tree):
    proc = run(tree)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert summary(proc.stdout) == {name: "ok" for name in ALL_STEPS}
    calls = tree["log"].read_text().splitlines()
    assert_containers_removed(tree)
    # Every database container is capped in memory.
    runs = docker_calls(calls, "run")
    assert {r.split("--memory=")[1].split()[0] for r in runs if " mysql:8.4" in r} == {"600m"}
    assert {r.split("--memory=")[1].split()[0] for r in runs if " postgres:17" in r} == {"300m"}
    assert all(" --memory=" in r for r in runs), runs
    # The dependency check compares with the allowlist at the merge base.
    base = "0000000000000000000000000000000000000001:.github/neutrality-dependencies.json"
    assert any(c.split(None, 1)[1] == f"git show {base}" for c in calls), calls
    deps = [c.split(None, 1)[1] for c in calls if "neutrality_scan.py --deps" in c]
    assert len(deps) == 1, deps
    assert " --deps . --base-allowlist " in deps[0] and deps[0].endswith("/base-allowlist.json"), deps


@pytest.mark.parametrize(
    ("fail", "failed_steps"),
    [
        # One failure in each parallel group, and one after them.
        ("^go test -race", {"go: race tests"}),
        ("^npm run lint", {"ts node 22: quality", "ts node 24: quality"}),
        ("^cargo clippy", {"rust: test"}),
        ("neutrality_scan.py --self-test", {"neutrality scanner self-test"}),
        ("neutrality_scan.py --deps", {"neutrality dependency allowlist"}),
        # No merge base with origin/main (a shallow clone): the base list
        # cannot be read, so the step fails rather than skip it.
        ("^git merge-base", {"neutrality dependency allowlist"}),
    ],
)
def test_a_failed_step_fails_the_run_and_the_rest_still_run(tree, fail, failed_steps):
    proc = run(tree, FAKE_FAIL=fail)
    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert summary(proc.stdout) == {
        name: "FAIL" if name in failed_steps else "ok" for name in ALL_STEPS
    }


def test_a_group_killed_without_a_failed_step_fails_the_run(tree):
    # The fake kills its own process group: the whole Go group dies mid-step
    # and reports no failed step.
    proc = run(tree, FAKE_KILLGROUP="^go test -race")
    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert "group go exited 137 without a failed step" in proc.stdout
    steps = summary(proc.stdout)
    assert "go: race tests" not in steps
    assert steps["crate packaging"] == "ok"


def test_a_group_whose_shell_dies_has_its_commands_stopped(tree):
    # The Go group's shell is killed while its race test still runs; the run
    # must stop that test instead of waiting for it or leaving it behind.
    start = time.monotonic()
    proc = run(tree, FAKE_KILLLEADER="^go test -race")
    assert time.monotonic() - start < 60, "check.sh waited for an orphaned command"
    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert "group go exited 137 without a failed step" in proc.stdout
    sleepers = [
        int(line.split()[0]) for line in tree["log"].read_text().splitlines()
        if line.endswith(" sleeping")
    ]
    assert sleepers
    for pid in sleepers:
        with pytest.raises(ProcessLookupError):
            os.kill(pid, 0)


def test_interrupt_stops_every_group_and_removes_containers(tree):
    env = {**tree["env"], "FAKE_SLEEP": "^go test -race|^cargo test"}
    proc = subprocess.Popen(
        [BASH, str(tree["root"] / "scripts" / "check.sh"), "--full"],
        env=env, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
        stdin=subprocess.DEVNULL,
    )
    log = tree["log"]
    deadline = time.monotonic() + 60
    while log.read_text().count(" sleeping") < 2:
        assert time.monotonic() < deadline, log.read_text()
        assert proc.poll() is None, proc.stdout.read()
        time.sleep(0.1)
    proc.send_signal(signal.SIGINT)
    out, _ = proc.communicate(timeout=30)
    assert proc.returncode == 130, out

    calls = log.read_text().splitlines()
    sleepers = [int(line.split()[0]) for line in calls if line.endswith(" sleeping")]
    for pid in sleepers:
        with pytest.raises(ProcessLookupError):
            os.kill(pid, 0)
    assert_containers_removed(tree)


# --- A killed run's containers ------------------------------------------------


def wait_until(condition, what: str) -> None:
    deadline = time.monotonic() + 60
    while not condition():
        assert time.monotonic() < deadline, what
        time.sleep(0.05)


def is_free(lock: Path) -> bool:
    with open(lock) as f:
        try:
            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            return False
    return True


@pytest.fixture
def killed_run(tree):
    """A run SIGKILLed while its Python tests use their two databases. Its
    group, in a process group of its own, lives on until end() kills it."""
    env = {**tree["env"], "FAKE_CHANGED": "python/a.py", "FAKE_SLEEP": "^python -m pytest -q$"}
    proc = subprocess.Popen(
        [BASH, str(tree["root"] / "scripts" / "check.sh")],
        env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        stdin=subprocess.DEVNULL, start_new_session=True,
    )
    groups = set()

    def end() -> None:
        for group in groups:
            try:
                os.killpg(group, signal.SIGKILL)
            except ProcessLookupError:
                pass
        groups.clear()
        wait_until(lambda: all(is_free(lock) for lock in locks(tree)), "the lock stayed held")

    try:
        wait_until(lambda: " sleeping" in tree["log"].read_text(), "the run never got to its tests")
        sleeper = next(
            int(line.split()[0]) for line in tree["log"].read_text().splitlines()
            if line.endswith(" sleeping")
        )
        groups.add(os.getpgid(sleeper))
        proc.kill()
        assert proc.wait(timeout=30) == -signal.SIGKILL
        names = sorted(c["name"] for c in containers(tree))
        assert len(names) == 2, names
        assert all(n.startswith(f"{PREFIX}-") for n in names), names
        yield {"names": names, "end": end}
    finally:
        if proc.poll() is None:
            # The setup failed before the group was known: TERM lets the
            # script stop its own groups.
            proc.terminate()
            proc.wait(timeout=30)
        end()


def tooling_run(tree: dict, **fake: str) -> subprocess.CompletedProcess:
    """A light run that starts no container."""
    return light(tree, FAKE_CHANGED="scripts/check.sh", **fake)


def reap(tree: dict, **fake: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [BASH, str(tree["root"] / "scripts" / "check-reap.sh")],
        env={**tree["env"], **fake}, capture_output=True, text=True, timeout=60,
        stdin=subprocess.DEVNULL,
    )


def test_a_killed_runs_containers_are_kept_while_it_lives_and_then_removed(tree, killed_run):
    # The script is dead, but its group still runs the tests.
    proc = tooling_run(tree)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    for name in killed_run["names"]:
        assert f"check-reap: kept {name}: its run is still going" in proc.stdout
    assert sorted(c["name"] for c in containers(tree)) == killed_run["names"]

    killed_run["end"]()
    before = len(tree["log"].read_text().splitlines())
    proc = light(tree, FAKE_CHANGED="python/a.py")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    for name in killed_run["names"]:
        assert f"check-reap: removed {name}: its run's lock was free" in proc.stdout
    commands = [line.split(None, 1)[1] for line in tree["log"].read_text().splitlines()[before:]]
    docker = [c.split()[1] for c in commands if c.startswith(("docker run ", "docker rm "))]
    assert docker[:3] == ["rm", "rm", "run"], docker
    assert_containers_removed(tree)


def test_an_unverified_daemon_has_its_containers_only_listed(tree, killed_run):
    killed_run["end"]()
    proc = reap(tree, FAKE_COLIMA_ID="another-daemon")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert proc.stdout.count("is not a local Colima socket") == 2, proc.stdout
    assert len(containers(tree)) == 2
    assert len(locks(tree)) == 1


def test_a_failed_removal_keeps_the_lock_for_the_next_run(tree, killed_run):
    killed_run["end"]()
    proc = tooling_run(tree, FAKE_FAIL="^docker rm ")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert proc.stdout.count("removing it failed") == 2, proc.stdout
    assert len(containers(tree)) == 2
    assert len(locks(tree)) == 1
    proc = reap(tree)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert containers(tree) == []
    assert locks(tree) == []


def test_only_labelled_containers_with_the_literal_prefix_are_removed(tree, killed_run):
    killed_run["end"]()
    left = containers(tree)
    # The name filter is a regular expression, in which this prefix's "."
    # matches the "X".
    prefix = "cll-reap.test"
    other = {"id": "other", "name": "cll-reapXtest-rust-1", "labels": left[0]["labels"]}
    mine = {"id": "mine", "name": f"{prefix}-rust-1", "labels": left[0]["labels"]}
    unlabelled = {"id": "old", "name": f"{prefix}-rust-2", "labels": {}}
    (tree["home"] / "containers.json").write_text(json.dumps([other, mine, unlabelled]))
    proc = reap(tree, CLL_CHECK_CONTAINER_PREFIX=prefix)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert f"removed {prefix}-rust-1:" in proc.stdout
    assert f"kept {prefix}-rust-2: no labels (listed only)" in proc.stdout
    assert [c["id"] for c in containers(tree)] == ["other", "old"]


def test_a_container_that_already_has_the_name_is_not_removed(tree):
    proc = light(tree, FAKE_CHANGED="python/a.py", FAKE_RUN_CONFLICT="-python3.12-")
    assert proc.returncode == 1, proc.stdout + proc.stderr
    left = [c["name"] for c in containers(tree)]
    assert len(left) == 2 and all("-python3.12-" in n for n in left), left
    assert all(c["labels"] == {} for c in containers(tree))


@pytest.mark.parametrize(
    "fail",
    [
        # No docker CLI or no usable context; a stopped daemon.
        "^docker ",
        "^docker (ps|info|run|rm) ",
    ],
)
def test_a_run_that_needs_no_container_passes_without_docker(tree, fail):
    proc = tooling_run(tree, FAKE_FAIL=fail)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert summary(proc.stdout) == {name: "ok" for name in ["tooling tests"] + LIGHT}
    assert locks(tree) == []


def test_a_run_that_cannot_take_its_lock_starts_no_container(tree):
    # A file where the lock directory belongs, which not even root can use.
    (tree["home"] / ".cache").write_text("")
    proc = tooling_run(tree)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "cannot lock this run" in proc.stderr
    proc = light(tree, FAKE_CHANGED="python/a.py")
    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert summary(proc.stdout)["python 3.12: test"] == "FAIL"
    assert docker_calls(tree["log"].read_text().splitlines(), "run") == []


def test_without_a_docker_endpoint_no_container_is_started(tree):
    proc = light(tree, FAKE_CHANGED="python/a.py", FAKE_FAIL="^docker context ")
    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert summary(proc.stdout)["python 3.12: test"] == "FAIL"
    assert docker_calls(tree["log"].read_text().splitlines(), "run") == []


# --- Light run (no arguments) -------------------------------------------------

LIGHT = ["neutrality scanner self-test", "neutrality dependency allowlist"]
GO = ["go: quality", "go: unit tests", "go: race tests"]
TS = ["node.js 24", "ts: npm ci", "ts: quality", "ts: unit and build", "ts: browser", "ts: mysql", "ts: package smoke"]
PYTHON = ["python 3.12: test"]
RUST = ["rust: test", "rust: cross-language vectors"]
INTEROP = ["same-revision interoperability"]
# For a tree other than ts/, what interop needs of TypeScript first.
NODE = ["node.js 24", "ts: npm ci"]


def light(tree: dict, **fake: str) -> subprocess.CompletedProcess:
    env = {**tree["env"], **fake}
    return subprocess.run(
        [BASH, str(tree["root"] / "scripts" / "check.sh")],
        env=env, capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL,
    )


@pytest.mark.parametrize(
    ("changed", "steps"),
    [
        ("", []),
        ("README.md docs/x.md spec/a.md", []),
        ("go/store/cadence.go", GO),
        ("go/mmr/tree.go", GO + NODE + INTEROP),
        ("go/checkpoint/checkpoint.go", GO + NODE + INTEROP),
        ("python/checkpoint/cose_wire.py", PYTHON + RUST + NODE + INTEROP),
        ("rust/checkpointed-local-log/src/checkpoint.rs", RUST + NODE + INTEROP),
        ("ts/src/checkpoint.ts", TS + INTEROP),
        # The CBOR readers the checkpoint code decodes with.
        ("python/cbor.py", PYTHON + RUST + NODE + INTEROP),
        ("rust/checkpointed-local-log/src/scrapi.rs", RUST + NODE + INTEROP),
        (".github/scripts/check_checkpoint_interop.sh", ["tooling tests"] + NODE + INTEROP),
        ("ts/src/index.ts", TS),
        ("ts/test/testdata/runner-vectors.json", GO + TS),
        ("python/cll/log.py", PYTHON + RUST),
        ("rust/checkpointed-local-log/src/lib.rs", RUST),
        ("cll-02-vectors/vectors.json", GO + TS + PYTHON + RUST + ["research vectors"]),
        ("scripts/check.sh", ["tooling tests"]),
        (".github/release.py python/pyproject.toml", PYTHON + RUST),
    ],
)
def test_light_runs_the_changed_trees(tree, changed, steps):
    proc = light(tree, FAKE_CHANGED=changed)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert summary(proc.stdout) == {name: "ok" for name in steps + LIGHT}


def test_light_failure_fails_the_run_and_the_rest_still_run(tree):
    proc = light(tree, FAKE_CHANGED="go/a.go python/a.py", FAKE_FAIL="^go test -race")
    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert summary(proc.stdout) == {
        name: "FAIL" if name == "go: race tests" else "ok" for name in GO + PYTHON + RUST + LIGHT
    }


@pytest.mark.parametrize("fail", ["^git merge-base", "^git diff -z", "^git ls-files"])
def test_light_refuses_an_unread_diff(tree, fail):
    proc = light(tree, FAKE_FAIL=fail)
    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert "=== summary" not in proc.stdout


def real_git(tree: dict):
    """Puts real git in the tree and returns a function that runs it there."""
    root = tree["root"]
    # Real git, except the ls-remote that resolves agent-action-capsule's main
    # over the network.
    fake_git = Path(tree["env"]["FAKE_BIN"]) / "git"
    fake_git.unlink()
    fake_git.write_text(
        "#!/usr/bin/env bash\n"
        "[[ $1 != ls-remote ]] || { printf '%040d\\trefs/heads/main\\n' 1; exit 0; }\n"
        f'exec "{shutil.which("git")}" "$@"\n'
    )
    fake_git.chmod(0o755)
    tree["env"].update(GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1")

    def git(*args: str) -> str:
        return subprocess.run(
            ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args],
            cwd=root, env=tree["env"], check=True, capture_output=True, text=True,
        ).stdout.strip()

    return git


def test_light_reads_moves_deletions_and_untracked_files_from_git(tree):
    root, git = tree["root"], real_git(tree)
    (root / "go" / "moved.txt").write_text("x\n" * 20)
    (root / "rust" / "gone.rs").write_text("y\n")
    (root / "rust" / "kept.rs").write_text("k\n")
    git("init", "-q")
    git("add", "-A")
    git("commit", "-qm", "base")
    git("update-ref", "refs/remotes/origin/main", "HEAD")
    git("mv", "go/moved.txt", "ts/moved.txt")
    git("rm", "-q", "rust/gone.rs")
    git("commit", "-qm", "change")
    (root / "python" / "new file.py").write_text("z\n")
    proc = light(tree)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert summary(proc.stdout) == {name: "ok" for name in GO + TS + PYTHON + RUST + LIGHT}


@pytest.fixture
def two_commits(tree):
    """A branch of two commits over origin/main: a TypeScript change, then a Rust one."""
    git = real_git(tree)

    def commit(path: str) -> str:
        file = tree["root"] / path
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(path)
        git("add", "-A")
        git("commit", "-qm", path)
        return git("rev-parse", "HEAD")

    git("init", "-q")
    main = commit("README.md")
    git("update-ref", "refs/remotes/origin/main", main)
    return git, commit, commit("ts/a.ts"), commit("rust/a.rs")


def test_light_with_a_base_runs_only_what_changed_since_it(tree, two_commits):
    _, _, first, _ = two_commits
    for base, steps in ((None, TS + RUST), ("", TS + RUST), (first, RUST)):
        proc = light(tree, **({} if base is None else {"ASG_CHECK_BASE": base}))
        assert proc.returncode == 0, proc.stdout + proc.stderr
        assert summary(proc.stdout) == {name: "ok" for name in steps + LIGHT}


def test_light_refuses_a_base_head_does_not_descend_from(tree, two_commits):
    git, commit, first, _ = two_commits
    git("checkout", "-q", "-b", "side", first)
    side = commit("side.txt")
    git("checkout", "-q", "-")
    for base in (side, "0" * 40, "no-such-ref"):
        proc = light(tree, ASG_CHECK_BASE=base)
        assert proc.returncode == 1, proc.stdout + proc.stderr
        assert "is not a commit HEAD descends from" in proc.stderr
        assert "=== summary" not in proc.stdout


def test_the_allowlist_check_keeps_the_merge_base_when_a_base_is_set(tree):
    git, allowlist = real_git(tree), tree["root"] / ".github" / "neutrality-dependencies.json"
    git("init", "-q")
    for content in ("main's", "the branch's"):
        allowlist.write_text(content)
        git("add", "-A")
        git("commit", "-qm", content)
        if content == "main's":
            git("update-ref", "refs/remotes/origin/main", "HEAD")
    proc = light(tree, ASG_CHECK_BASE="HEAD")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "base allowlist: main's\n" in tree["log"].read_text()


def test_full_ignores_the_base(tree):
    # A run that read the base would stop at git's failure.
    proc = run(tree, ASG_CHECK_BASE="no-such-ref", FAKE_FAIL="^git rev-parse --verify")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "storage interlock: postgres" in summary(proc.stdout)


@pytest.mark.parametrize("host", ["", "unix:///mine.sock"])
def test_docker_host_comes_from_the_context_when_unset(tree, host):
    expected = host or f"unix://{tree['home']}/.colima/default/docker.sock"
    proc = light(tree, **({"DOCKER_HOST": host} if host else {}))
    assert f"docker host: {expected}\n" in proc.stdout, proc.stdout + proc.stderr


@pytest.mark.skipif(not Path("/bin/bash").exists(), reason="needs /bin/bash")
def test_light_with_no_group_runs_on_the_system_bash_and_cleans_up(tree):
    # macOS /bin/bash is 3.2, where an empty array is unset under set -u.
    proc = subprocess.run(
        ["/bin/bash", str(tree["root"] / "scripts" / "check.sh")],
        env=tree["env"], capture_output=True, text=True, timeout=120, stdin=subprocess.DEVNULL,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "unbound variable" not in proc.stderr
    assert not list(Path(tree["env"]["TMPDIR"]).glob("tmp.*"))
