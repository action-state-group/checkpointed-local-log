#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build the callers that follow this repository's main against this checkout.

    check_callers.py --work DIR [--unit NAME ...]

Each unit is one caller at its main, built or resolved (never tested) against
the library in this checkout:

    loop/ledger-check, loop/02-book, loop/05-deal
        evidence-network/loop's Rust step drivers, prepared by loop's own
        steps/rust_main_deps.py, then `cargo check`
    actionstate/go, actionstate/ts
        agent-action-capsule at the commit actionstate holds in
        .github/aac-ref, built by its own scripts/cll_source.py, then
        `go vet` or `tsc`
    capsule-evidence/python
        capsule-evidence's python/ and python-store/ packages, resolved by pip
        together with python/ (`pip install --dry-run`)

A unit broken on purpose is one line in .github/callers-broken.txt, "<unit>
<URL of its fixing pull request or issue>": it is reported and does not fail.

Exit 0: every unit builds or is listed. 1: an unlisted unit does not build.
2: a unit could not be tried (checkout, download or preparation failed), or the
list is malformed.
"""
from __future__ import annotations

import argparse
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
LIST = ROOT / ".github" / "callers-broken.txt"
CRATE = "checkpointed-local-log"
# unit -> (loop driver, {crate: (row of loop's versions.lock, directory in that
# repository)}, crates that must resolve to the checkout). As each
# steps/<name>.setup.sh of loop gives them to its build_rust_driver.
_LIBRARY = {CRATE: (None, "rust/checkpointed-local-log")}
_BOOK = dict(_LIBRARY, **{
    "capsule-evidence-store": ("capsule-evidence-store", "rust/capsule-emit-store"),
    "agent-action-capsule": ("aac-rust", "rust/agent-action-capsule"),
    "evidence-request": ("evidence-request", "rust/evidence-request"),
})
LOOP_UNITS = {
    "loop/ledger-check": ("ledger-check.d", _LIBRARY, (CRATE,)),
    "loop/02-book": ("02-book.d", _BOOK, ("capsule-evidence-store", CRATE)),
    "loop/05-deal": ("05-deal.d", _BOOK, ("capsule-evidence-store", CRATE)),
}
UNITS = (*LOOP_UNITS, "actionstate/go", "actionstate/ts", "capsule-evidence/python")
_fetched = set()
# A compiler's own report of a source error. A build that fails without one (a
# full disk, an unwritable cache) says nothing about the caller.
RUSTC = r"^error(\[E\d+\])?: .*\n\s*--> \S+\.rs:\d+:\d+"
GO = r"^(vet: )?\S+\.go:\d+:\d+: "
TSC = r"^\S+\.[cm]?tsx?\(\d+,\d+\): error TS\d+: "
# pip's line naming the requirement that conflicts, in "The conflict is caused by".
PIP = r"^ +(?!The user requested )\S+ \S+ depends on checkpointed[-_]local[-_]log\b"


class SetupError(Exception):
    """A unit could not be tried; says nothing about whether it builds."""


class Broken(Exception):
    """A unit does not build against this checkout."""


def parse_list(text):
    """{unit: URL} from callers-broken.txt."""
    listed = {}
    for number, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = line.split()
        if len(parts) != 2 or parts[0] not in UNITS or not re.fullmatch(r"https://github\.com/[\w.-]+/[\w.-]+/(pull|issues)/\d+", parts[1]):
            raise SetupError(f"callers-broken.txt:{number}: want '<unit> <pull request or issue URL>', got {line!r}")
        if parts[0] in listed:
            raise SetupError(f"callers-broken.txt:{number}: {parts[0]} is listed twice")
        listed[parts[0]] = parts[1]
    return listed


def evaluate(results, listed):
    """(exit code, report lines) for {unit: (status, detail)}, where status is
    "ok", "broken" or "setup"."""
    lines, unlisted, setup = [], False, False
    for unit, (status, detail) in results.items():
        url = listed.get(unit)
        if status == "setup":
            setup = True
            lines.append(f"::error::{unit}: could not be tried: {detail}")
        elif status == "broken" and url:
            lines.append(f"::notice::{unit}: does not build, listed as broken on purpose: {url}")
        elif status == "broken":
            unlisted = True
            lines.append(f"::error::{unit}: no longer builds against this checkout. Fix it, or add '{unit} <URL of the caller's fixing PR>' to .github/callers-broken.txt")
        elif url:
            lines.append(f"::warning::{unit}: builds again; remove its line from .github/callers-broken.txt ({url})")
        else:
            lines.append(f"{unit}: builds")
    return (2 if setup else 1 if unlisted else 0), lines


def run(argv, cwd=None, env=None, diagnostic=None):
    """The output of argv. A failure is Broken only when `diagnostic`, a
    compiler's source error or pip's conflict line, is in the output; otherwise SetupError."""
    print("+", " ".join(map(str, argv)), flush=True)
    done = subprocess.run([str(a) for a in argv], cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    if done.returncode:
        print(done.stdout[-6000:], flush=True)
        # Killed by a signal, or not run at all: says nothing about the source.
        compiled = diagnostic and 0 < done.returncode < 126 and re.search(diagnostic, done.stdout, re.M)
        error = Broken if compiled else SetupError
        raise error(f"`{' '.join(map(str, argv[:4]))} ...` exited {done.returncode}")
    return done.stdout


def checkout(work, repo, ref):
    """A shallow checkout of github.com/<repo> at ref, fetched once per run, so
    a reused work directory never builds an earlier run's main."""
    dest = work / f"{repo.replace('/', '-')}-{ref}"
    if dest not in _fetched:
        shutil.rmtree(dest, ignore_errors=True)
        run(["git", "init", "-q", dest])
        run(["git", "-C", dest, "fetch", "-q", "--depth", "1", f"https://github.com/{repo}.git", ref])
        run(["git", "-C", dest, "checkout", "-q", "--detach", "FETCH_HEAD"])
        print(f"{repo} {ref}: {run(['git', '-C', dest, 'rev-parse', 'HEAD']).strip()}", flush=True)
        _fetched.add(dest)
    return dest


def last_line(output, what):
    lines = output.strip().splitlines()
    if not lines:
        raise SetupError(f"{what} printed nothing")
    return lines[-1]


def lock_row(text, name):
    """(repository, ref) of a row of loop's versions.lock."""
    for line in text.splitlines():
        parts = line.split()
        if len(parts) == 3 and parts[0] == name:
            return parts[1], parts[2]
    raise SetupError(f"loop's versions.lock has no row {name!r}")


def build_loop(unit, work):
    driver, crates, require = LOOP_UNITS[unit]
    loop = checkout(work, "evidence-network/loop", "main")
    lock = (loop / "versions.lock").read_text()
    args = []
    for crate, (row, sub) in crates.items():
        source = ROOT if row is None else checkout(work, *lock_row(lock, row))
        args += ["--crate", f"{crate}={source / sub}"]
    prepared = work / f"driver-{driver}"
    script = [sys.executable, "-B", loop / "steps" / "rust_main_deps.py"]
    run([*script, "prepare", "--driver", loop / "steps" / driver, "--work", prepared, *args])
    manifest = prepared / "Cargo.toml"
    run(["cargo", "fetch", "--manifest-path", manifest])
    required = [a for crate in require for a in ("--require", crate)]
    run([*script, "check", "--work", prepared, *args, *required])
    run(["cargo", "check", "--all-targets", "--manifest-path", manifest],
        env=dict(os.environ, CARGO_TARGET_DIR=str(work / "cargo-target")), diagnostic=RUSTC)


def aac_at_actionstate(work):
    actionstate = checkout(work, "action-state-group/actionstate", "main")
    pin = actionstate / ".github" / "aac-ref"
    refs = [ln.strip() for ln in pin.read_text().splitlines() if ln.strip() and not ln.startswith("#")] if pin.exists() else []
    if len(refs) != 1 or not re.fullmatch(r"[0-9a-f]{40}", refs[0]):
        raise SetupError("actionstate's .github/aac-ref does not hold one commit")
    return checkout(work, "action-state-group/agent-action-capsule", refs[0])


def build_go(unit, work):
    aac = aac_at_actionstate(work)
    out = run([sys.executable, "-B", aac / "scripts" / "cll_source.py", "go", ROOT, work / "go-mod"])
    flag = last_line(out, "cll_source.py go")
    if not flag.startswith("-modfile="):
        raise SetupError(f"cll_source.py go printed no -modfile flag: {flag!r}")
    env = dict(os.environ, GOWORK="off", GOFLAGS="")
    run(["go", "mod", "download", flag], cwd=aac / "go", env=env)
    run(["go", "vet", flag, "./..."], cwd=aac / "go", env=env, diagnostic=GO)


def build_ts(unit, work):
    aac = aac_at_actionstate(work)
    script = [sys.executable, "-B", aac / "scripts" / "cll_source.py"]
    shutil.rmtree(work / "ts-pack", ignore_errors=True)
    tarball = last_line(run([*script, "ts-pack", ROOT, work / "ts-pack"]), "cll_source.py ts-pack")
    run(["npm", "ci", "--no-audit", "--no-fund"], cwd=aac / "ts")
    run([*script, "ts-install", tarball])
    run(["npx", "--no-install", "tsc", "--noEmit", "-p", "."], cwd=aac / "ts", diagnostic=TSC)


def resolve_python(unit, work):
    """capsule-evidence's two packages install beside this checkout's Python
    package: a dependency resolution only, which catches a version bound the
    checkout's version is outside, not a change of behaviour."""
    caller = checkout(work, "action-state-group/capsule-evidence", "main")
    venv = work / "pip-venv"
    shutil.rmtree(venv, ignore_errors=True)
    run([sys.executable, "-m", "venv", venv])
    run([venv / "bin" / "python", "-m", "pip", "install", "--dry-run", "--ignore-installed",
         ROOT / "python", caller / "python", caller / "python-store"], diagnostic=PIP)


BUILDERS = {**{unit: build_loop for unit in LOOP_UNITS}, "actionstate/go": build_go, "actionstate/ts": build_ts,
            "capsule-evidence/python": resolve_python}


def attempt(unit, work):
    try:
        BUILDERS[unit](unit, work)
    except Broken as err:
        return "broken", str(err)
    except (SetupError, OSError) as err:
        return "setup", str(err)
    return "ok", ""


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--work", required=True, type=Path, help="scratch directory for checkouts and builds")
    parser.add_argument("--unit", action="append", choices=UNITS, help="build only this unit (repeat)")
    options = parser.parse_args(argv)
    try:
        listed = parse_list(LIST.read_text())
    except (SetupError, OSError) as err:
        print(f"::error::{err}")
        return 2
    options.work.mkdir(parents=True, exist_ok=True)
    work = options.work.resolve()
    results = {unit: attempt(unit, work) for unit in options.unit or UNITS}
    code, lines = evaluate(results, listed)
    print("\n".join(lines))
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary:
        with open(summary, "a") as out:
            out.write("### Callers built against this checkout\n\n" + "".join(f"- {line.split('::', 2)[-1]}\n" for line in lines))
    return code


if __name__ == "__main__":
    sys.exit(main())
