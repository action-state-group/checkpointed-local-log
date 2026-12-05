#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Tests for the two secret-backed gate workflows, leak-lint.yml and neutrality.yml (issue #187).

They run on pull_request, so a fork or Dependabot pull request gets no secret: the "Require the
term list" step must fail closed with one sentence, and a pull request event must carry both SHAs
before any checkout. These tests run that step's own shell script, read from the workflow file, in
each case. They also pin the shape the workflow comments promise: the trigger, the check (job)
names branch protection requires, the base-SHA scanner checkout and the inert ./pr head checkout.
Plain text parsing keeps the test free of a YAML dependency.
"""
from __future__ import annotations

import os
import re
import subprocess
import textwrap
from pathlib import Path

import pytest

WORKFLOWS = Path(__file__).with_name("workflows")

#: workflow file -> (job id = required check name, secret name)
GATES = {
    "leak-lint.yml": ("leak-lint", "LEAK_LINT_TERMS"),
    "neutrality.yml": ("neutrality", "NEUTRALITY_TERMS"),
}


#: workflow file -> its scanner under .github/
SCANNERS = {"leak-lint.yml": "leak_lint.py", "neutrality.yml": "neutrality_scan.py"}


def _text(name: str) -> str:
    return (WORKFLOWS / name).read_text(encoding="utf-8")


def _require_script(name: str) -> str:
    """The `run: |` block of the "Require the term list" step, dedented."""
    lines = _text(name).splitlines()
    start = next(i for i, line in enumerate(lines) if line.strip() == "- name: Require the term list")
    run = next(i for i in range(start + 1, len(lines)) if lines[i].strip() == "run: |")
    indent = len(lines[run]) - len(lines[run].lstrip())
    body = []
    for line in lines[run + 1:]:
        if line.strip() and len(line) - len(line.lstrip()) <= indent:
            break
        body.append(line)
    return textwrap.dedent("\n".join(body))


def _run_require(name: str, *, terms: str, event: str, base: str = "", head: str = ""):
    _, secret = GATES[name]
    env = {"PATH": os.environ["PATH"], secret: terms, "EVENT": event, "BASE_SHA": base, "HEAD_SHA": head}
    return subprocess.run(["bash", "-e", "-c", _require_script(name)], env=env,
                          capture_output=True, text=True, check=False)


@pytest.mark.parametrize("name", GATES)
def test_missing_secret_on_a_pull_request_fails_with_one_sentence(name):
    job, secret = GATES[name]
    result = _run_require(name, terms="", event="pull_request", base="a" * 40, head="b" * 40)
    assert result.returncode == 1
    errors = [line for line in result.stdout.splitlines() if line.startswith("::error::")]
    assert errors == [(
        f"::error::{job} cannot run without the term list: {secret} is not available to pull "
        "requests from forks or Dependabot, so re-create the change on a branch of this repository "
        f"(on a branch of this repository, set the {secret} repository secret)."
    )]


@pytest.mark.parametrize("event", ["push", "workflow_dispatch"])
@pytest.mark.parametrize("name", GATES)
def test_missing_secret_on_push_or_manual_run_says_to_set_the_secret(name, event):
    job, secret = GATES[name]
    result = _run_require(name, terms="", event=event)
    assert result.returncode == 1
    assert result.stdout.strip() == (
        f"::error::{job} cannot run without the term list: set the {secret} repository secret."
    )


@pytest.mark.parametrize(("base", "head"), [("", "b" * 40), ("a" * 40, ""), ("", "")])
@pytest.mark.parametrize("name", GATES)
def test_pull_request_without_both_shas_fails(name, base, head):
    job, _ = GATES[name]
    result = _run_require(name, terms='{"x": ["y"]}', event="pull_request", base=base, head=head)
    assert result.returncode == 1
    assert result.stdout.strip() == f"::error::{job}: the pull request event carries no base or head SHA."


@pytest.mark.parametrize(
    ("event", "base", "head"),
    [("pull_request", "a" * 40, "b" * 40), ("push", "", ""), ("workflow_dispatch", "", "")],
)
@pytest.mark.parametrize("name", GATES)
def test_secret_and_shas_present_passes(name, event, base, head):
    result = _run_require(name, terms='{"x": ["y"]}', event=event, base=base, head=head)
    assert result.returncode == 0, result.stdout
    assert result.stdout == ""


@pytest.mark.parametrize("name", GATES)
def test_workflow_shape(name):
    job, secret = GATES[name]
    text = _text(name)
    code = "\n".join(line for line in text.splitlines() if not line.lstrip().startswith("#"))
    on = re.search(r"^on:\n((?:  .*\n)+)", code, re.MULTILINE).group(1)
    # pull_request_target ends in startup_failure on this public repository (#187).
    assert re.findall(r"^  (\w+):", on, re.MULTILINE) == ["pull_request", "push", "workflow_dispatch"]
    assert "pull_request_target" not in code
    # The job id is the check name branch protection requires.
    assert re.findall(r"^  ([\w-]+):\n    runs-on:", code, re.MULTILINE) == [job]
    assert re.search(r"^permissions:\n  contents: read\n\n", code, re.MULTILINE)
    # The Require step runs before any checkout.
    assert code.index("- name: Require the term list") < code.index("actions/checkout@")
    # Trusted scanner from the base SHA (never the merge commit); PR head as inert data in ./pr.
    assert "ref: ${{ github.event.pull_request.base.sha || github.sha }}" in code
    assert "ref: ${{ github.event.pull_request.head.sha }}\n          path: pr\n" in code
    assert code.count("actions/checkout@") == code.count("persist-credentials: false") == 2
    assert "allow-unsafe-pr-checkout" not in code
    assert "SCAN_ROOT: ${{ github.event_name == 'pull_request' && 'pr' || '.' }}" in code
    assert f"{secret}: ${{{{ secrets.{secret} }}}}" in code
    # Nothing from ./pr runs: the only scanner invocation is the base copy.
    runs = re.findall(r"run: (.+)", code)
    assert all("pr/" not in r for r in runs), runs
    steps = _steps(code)
    # The PR head checkout runs on every pull request (and only there), so SCAN_ROOT=pr exists.
    head = [s for s in steps if "path: pr\n" in s]
    assert len(head) == 1
    assert "\n        if: github.event_name == 'pull_request'\n" in head[0]
    # The last step scans SCAN_ROOT with the base copy of the scanner, unconditionally.
    scan = steps[-1]
    assert f"{secret}: ${{{{ secrets.{secret} }}}}" in scan and "SCAN_ROOT:" in scan
    assert not re.search(r"^\s*if:", scan, re.MULTILINE) and "continue-on-error" not in code
    assert scan.rstrip().endswith(f'run: python .github/{SCANNERS[name]} "$SCAN_ROOT"'), scan


def _steps(code: str) -> list[str]:
    """The job's steps, each as its own text block."""
    return code.split("\n    steps:\n", 1)[1].split("\n      - ")[1:]
