# SPDX-License-Identifier: Apache-2.0
"""Tests for scripts/check.sh's orchestration: parallel groups, failure
propagation, the summary and the exit status, and cleanup on an interrupt.

Each test copies the script into a temporary tree and runs it against fake
tools on PATH (go, npm, cargo, python, docker and the rest), which log every
call and exit 0 unless a test asks one call to fail, sleep or kill its group.
The real suites are not run. One test runs the light selection against a real
temporary git repository.
"""

from __future__ import annotations

import os
import shutil
import signal
import subprocess
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "check.sh"
BASH = shutil.which("bash")

# One script behind every fake tool name. FAKE_FAIL, FAKE_SLEEP,
# FAKE_KILLGROUP and FAKE_KILLLEADER are extended regular expressions matched against
# "<tool> <args...>".
FAKE = r"""#!/usr/bin/env bash
name=$(basename "$0")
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
if [[ $name == xml2rfc ]]; then
  while (($#)); do [[ $1 != -o ]] || echo 'version="3"' > "$2"; shift; done
  exit 0
fi
case "$name $1 $2" in
  "npx "*) echo "$FAKE_BIN" ;;
  "docker port "*) echo "127.0.0.1:55555" ;;
  "uv python "*) echo "$FAKE_BIN/python" ;;
  "python -m venv"|"python3 -m venv"|"python3.12 -m venv")
    mkdir -p "$3/bin" && ln -sf "$FAKE_BIN/fake" "$3/bin/python" ;;
  "node -v "*) echo "v24.0.0" ;;
  "git ls-remote "*) printf '%040d\trefs/heads/main\n' 1 ;;
  "git merge-base "*) echo "0000000000000000000000000000000000000001" ;;
  "git diff -z") [[ -z ${FAKE_CHANGED:-} ]] || printf '%s\0' $FAKE_CHANGED ;;
  "docker context inspect") echo "unix:///fake/.colima/default/docker.sock" ;;
esac
exit 0
"""

TOOLS = [
    "go", "gofmt", "git", "npx", "npm", "node", "uv", "python", "python3",
    "cargo", "docker", "kramdown-rfc", "xml2rfc",
]

STUB_SCRIPTS = [
    ".github/scripts/check_python_package.sh",
    ".github/scripts/test_crate_availability.sh",
    ".github/scripts/check_checkpoint_interop.sh",
    "go/scripts/check-storage-interop.sh",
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
    log = tmp_path / "calls.log"
    log.touch()
    env = {
        "PATH": f"{fake_bin}:{os.environ['PATH']}",
        "HOME": str(tmp_path),
        "FAKE_BIN": str(fake_bin),
        "FAKE_LOG": str(log),
        "TMPDIR": str(tmp_path),
    }
    return {"root": root, "env": env, "log": log}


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


def assert_containers_removed(calls: list[str]) -> None:
    """Every container the run started was removed with its anonymous volumes
    (mysql:8.4 declares /var/lib/mysql a volume; `docker rm -f` alone leaves it
    behind and fills Docker's disk run after run)."""
    started = {
        line.split("--name ", 1)[1].split()[0]
        for line in calls if line.split(None, 1)[1].startswith("docker run ")
    }
    assert started, calls
    removals = [line.split(None, 1)[1] for line in calls if " docker rm " in f" {line} "]
    # A removal without -v orphans the volume for good: a later `rm -v` of
    # the same name finds no container.
    assert all(r.startswith("docker rm -f -v ") for r in removals), removals
    assert started <= {r.split()[-1] for r in removals}, calls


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
    assert_containers_removed(calls)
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
    assert_containers_removed(calls)


# --- Light run (no arguments) -------------------------------------------------

LIGHT = ["neutrality scanner self-test", "neutrality dependency allowlist"]
GO = ["go: quality", "go: unit tests", "go: race tests"]
TS = ["node.js 24", "ts: npm ci", "ts: quality", "ts: unit and build", "ts: browser", "ts: mysql", "ts: package smoke"]
PYTHON = ["python 3.12: test"]
RUST = ["rust: test", "rust: cross-language vectors"]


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
        ("go/mmr/tree.go", GO),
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


def test_light_reads_moves_deletions_and_untracked_files_from_git(tree):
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
    git_env = {**tree["env"], "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1"}

    def git(*args: str) -> None:
        subprocess.run(
            ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args],
            cwd=root, env=git_env, check=True, capture_output=True,
        )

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
    proc = light(tree, **{k: git_env[k] for k in ("GIT_CONFIG_GLOBAL", "GIT_CONFIG_NOSYSTEM")})
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert summary(proc.stdout) == {name: "ok" for name in GO + TS + PYTHON + RUST + LIGHT}


@pytest.mark.parametrize(
    ("host", "expected"),
    [("", "unix:///fake/.colima/default/docker.sock"), ("unix:///mine.sock", "unix:///mine.sock")],
)
def test_docker_host_comes_from_the_context_when_unset(tree, host, expected):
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
