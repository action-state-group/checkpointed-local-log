# SPDX-License-Identifier: Apache-2.0
"""The package version and the repository README's Python quickstart."""
from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

import pytest

import cll

PYTHON_DIR = Path(__file__).resolve().parents[1]
README = PYTHON_DIR.parent / "README.md"


def _quickstart() -> tuple[str, str]:
    """The README's Python quickstart block and the output block after it."""
    text = README.read_text(encoding="utf-8")
    section = text.split("## Quickstart (Python)", 1)[1].split("\n## ", 1)[0]
    match = re.search(r"```python\n(.*?)```\s*```text\n(.*?)```", section, re.DOTALL)
    assert match is not None, "README quickstart needs a python block followed by a text block"
    return match.group(1), match.group(2)


def test_version_matches_pyproject():
    pyproject = (PYTHON_DIR / "pyproject.toml").read_text(encoding="utf-8")
    declared = re.search(r'^version = "([^"]+)"$', pyproject, re.MULTILINE)
    assert declared is not None
    assert cll.__version__ == declared.group(1)


PINS = 'trusted_key, expected_log = signer.key_id, "demo-log"'


def _run(code: str, cwd: Path) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-c", code], cwd=cwd, capture_output=True, text=True, timeout=120
    )


@pytest.mark.skipif(sys.platform == "win32", reason="the JSONL backend uses POSIX flock")
def test_readme_quickstart_runs_and_prints_its_output(tmp_path):
    code, expected = _quickstart()
    result = _run(code, tmp_path)
    assert result.returncode == 0, result.stderr
    assert result.stdout == expected


@pytest.mark.skipif(sys.platform == "win32", reason="the JSONL backend uses POSIX flock")
@pytest.mark.parametrize(
    "pins",
    [
        'trusted_key, expected_log = "00" * 32, "demo-log"',
        'trusted_key, expected_log = signer.key_id, "another-log"',
    ],
    ids=["wrong-key", "wrong-log"],
)
def test_readme_quickstart_rejects_a_checkpoint_it_does_not_pin(tmp_path, pins):
    code, _ = _quickstart()
    assert code.count(PINS) == 1, "README quickstart must pin its key and log in one line"
    result = _run(code.replace(PINS, pins), tmp_path)
    assert result.returncode != 0
    assert "checkpoint is from another key or log" in result.stderr
    assert "record included" not in result.stdout


def test_version_is_unknown_when_the_distribution_is_not_installed(monkeypatch):
    import importlib
    import importlib.metadata

    def missing(name):
        raise importlib.metadata.PackageNotFoundError(name)

    monkeypatch.setattr(importlib.metadata, "version", missing)
    try:
        assert importlib.reload(cll).__version__ == "0+unknown"
    finally:
        monkeypatch.undo()
        importlib.reload(cll)
