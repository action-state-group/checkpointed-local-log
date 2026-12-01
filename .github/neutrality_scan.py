#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause
"""Neutrality gate — fail the build if reserved vocabulary appears in this repo.

This repository is a neutral public surface (the Internet-Draft + its Class-1
reference implementation). A small set of concepts is reserved and must not
appear here. The reserved list is deliberately NOT stored in this repository — a
public gate that enumerated the terms would itself disclose them. Instead the
list is supplied at run time via the ``NEUTRALITY_TERMS`` repository secret, and
this script is pure matching logic parameterized by that secret.

Fail-closed: if the secret is absent/empty the gate errors (exit 2) rather than
passing silently — a missing list must never read as "clean".

Secret schema (JSON):
    {"substring": [...], "word": [...], "allow_phrases": [...]}
  - substring   : matched case-insensitively anywhere
  - word        : matched case-insensitively at word boundaries (low-collision
                  short names that must not false-positive inside other words)
  - allow_phrases: already-public sentences that legitimately carry a token; a
                  match is exempt ONLY when it falls inside the span of such a
                  phrase on the same line — not every occurrence of the token on
                  the line (two-occurrence fix: track spans, not just presence).

Output redaction: matched terms are NOT printed unless ``NEUTRALITY_REVEAL`` is
set to a truthy value. Without it, a failing run prints one constant verdict:
no term, path, line or count. This repository and its Actions logs are public,
so the workflow leaves it unset (or "false") on every run; set it only when
running locally with the term list.

Usage: python .github/neutrality_scan.py [ROOT=.]
       python .github/neutrality_scan.py --self-test
Exit 0 = clean; 1 = reserved vocabulary found (file:line only when revealing);
2 = misconfig.
"""
from __future__ import annotations

import contextlib
import io
import json
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

SCAN_SUFFIXES = (
    ".html", ".py", ".go", ".md", ".rst", ".txt", ".xml", ".toml", ".cfg",
    ".yml", ".yaml", ".json",
)


def _load_config() -> tuple[re.Pattern[str], tuple[str, ...]]:
    raw = os.environ.get("NEUTRALITY_TERMS", "").strip()
    if not raw:
        print(
            "error: NEUTRALITY_TERMS secret is empty or unset. The neutrality "
            "gate is fail-closed — configure the repository secret. (On fork PRs "
            "secrets are withheld by design; run this gate on same-repo PRs.)",
            file=sys.stderr,
        )
        raise SystemExit(2)
    try:
        cfg = json.loads(raw)
        if isinstance(cfg, str):
            # Some secret-setting paths double-encode the JSON (the secret's
            # raw value is a JSON string literal containing the real object).
            # One extra decode recovers the intended dict; anything else past
            # that is a genuine config error, not a shape we paper over.
            cfg = json.loads(cfg)
    except json.JSONDecodeError as exc:
        print(f"error: NEUTRALITY_TERMS is not valid JSON: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc
    if not isinstance(cfg, dict):
        print(
            f"error: NEUTRALITY_TERMS must decode to a JSON object, got {type(cfg).__name__}.",
            file=sys.stderr,
        )
        raise SystemExit(2)
    substring = tuple(cfg.get("substring", ()))
    word = tuple(cfg.get("word", ()))
    allow = tuple(p.lower() for p in cfg.get("allow_phrases", ()))
    if not substring and not word:
        print("error: NEUTRALITY_TERMS carries no terms.", file=sys.stderr)
        raise SystemExit(2)
    parts = [re.escape(t) for t in substring]
    parts += [r"\b" + re.escape(t) + r"\b" for t in word]
    return re.compile("|".join(parts), re.IGNORECASE), allow


def _line_offenders(line: str, pattern: re.Pattern[str], allow: tuple[str, ...]) -> list[str]:
    """Return reserved-vocabulary hits in *line* that are NOT inside an allow-phrase span.

    Each allow-phrase match creates a character span [start, end) over the
    lowercased line.  A vocabulary hit is exempt only when its entire span falls
    inside one of those allow-phrase spans.  Two occurrences of the same term on
    one line are therefore handled correctly: one inside a phrase → exempt, one
    outside → flagged.
    """
    line_lower = line.lower()

    # Collect all allow-phrase spans (case-insensitive, over lowercased line).
    allow_spans: list[tuple[int, int]] = []
    for phrase in allow:
        start = 0
        while True:
            pos = line_lower.find(phrase, start)
            if pos < 0:
                break
            allow_spans.append((pos, pos + len(phrase)))
            start = pos + 1  # allow overlapping phrase matches

    hits: list[str] = []
    for m in pattern.finditer(line):
        ms, me = m.start(), m.end()
        # Exempt only if this hit's span is fully contained within an allow span.
        if any(s <= ms and me <= e for s, e in allow_spans):
            continue
        hits.append(m.group(0))
    return hits


def _git_tracked_files(root: Path) -> list[Path] | None:
    r = subprocess.run(
        ["git", "ls-files"],
        cwd=root, capture_output=True, text=True
    )
    if r.returncode != 0:
        return None
    return [root / f for f in r.stdout.splitlines() if f]


def _reveal_matches() -> bool:
    """Whether matched terms may be printed verbatim.

    Redaction is the DEFAULT and the caller must opt in. The reserved list is
    withheld from this repository so that it is not public; echoing a matched
    term into a build log republishes it. Actions' log masking does not help: it
    masks the whole ``NEUTRALITY_TERMS`` JSON, not the individual terms this
    script parses out and re-emits. ``path:line`` is withheld as well, because on
    a run reachable from a fork it describes content the submitter wrote, so one
    candidate per line would turn the public log into a per-term oracle.
    """
    return os.environ.get("NEUTRALITY_REVEAL", "").strip().lower() in (
        "1", "true", "yes", "on",
    )


def scan(
    root: Path,
    pattern: re.Pattern[str],
    allow: tuple[str, ...],
    reveal: bool | None = None,
) -> list[str]:
    if reveal is None:
        reveal = _reveal_matches()
    tracked = _git_tracked_files(root)
    candidates: list[Path] = tracked if tracked is not None else sorted(root.rglob("*"))
    offenders: list[str] = []
    for path in candidates:
        path = Path(path)
        if not path.is_file() or path.suffix.lower() not in SCAN_SUFFIXES:
            continue
        if ".git/" in str(path):
            continue
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        for i, line in enumerate(text.splitlines(), 1):
            hits = _line_offenders(line, pattern, allow)
            if not hits:
                continue
            rel = path.relative_to(root)
            if reveal:
                offenders.extend(f"{rel}:{i}: {tok!r}" for tok in hits)
            else:
                n = len(hits)
                offenders.append(
                    f"{rel}:{i}: {n} reserved term{'' if n == 1 else 's'} (redacted)"
                )
    return offenders


def _run_self_tests() -> None:
    """Anton two-occurrence test: span-based allow-phrase exemption.

    One occurrence of the term inside the allow-phrase span → exempt.
    One occurrence outside → flagged.  Both on the same line.
    """
    errors: list[str] = []
    pattern = re.compile(r"reserved", re.IGNORECASE)
    allow: tuple[str, ...] = ("use of reserved keyword",)

    # Occurrence entirely outside any allow-phrase → must be flagged.
    line1 = "reserved word found here"
    hits1 = _line_offenders(line1, pattern, allow)
    if hits1 != ["reserved"]:
        errors.append(
            f"two-occurrence test 1 failed: expected ['reserved'], got {hits1!r}"
        )

    # Occurrence inside the allow-phrase → must be exempt.
    line2 = "see use of reserved keyword in docs"
    hits2 = _line_offenders(line2, pattern, allow)
    if hits2 != []:
        errors.append(
            f"two-occurrence test 2 failed: expected [], got {hits2!r}"
        )

    # Two occurrences on the same line: one inside the phrase (exempt), one outside (flagged).
    line3 = "reserved is bad but use of reserved keyword is documented"
    hits3 = _line_offenders(line3, pattern, allow)
    if len(hits3) != 1 or hits3[0].lower() != "reserved":
        errors.append(
            f"two-occurrence test 3 failed: expected exactly one 'reserved', got {hits3!r}"
        )

    # Redaction: the matched term must never appear in redacted output, and must
    # appear only when the caller opts in. The stand-in term must not collide
    # with the wording of the redaction label itself.
    secret_term = "zzsecretterm"
    pattern3 = re.compile(re.escape(secret_term), re.IGNORECASE)
    with tempfile.TemporaryDirectory() as td:
        troot = Path(td)
        (troot / "doc.md").write_text(
            f"{secret_term} here\nclean line\n{secret_term} and {secret_term}\n",
            encoding="utf-8",
        )
        redacted = scan(troot, pattern3, (), reveal=False)
        if any(secret_term in o.lower() for o in redacted) or redacted != [
            "doc.md:1: 1 reserved term (redacted)",
            "doc.md:3: 2 reserved terms (redacted)",
        ]:
            errors.append(f"redaction test failed: got {redacted!r}")
        revealed = scan(troot, pattern3, (), reveal=True)
        if revealed != [f"doc.md:1: '{secret_term}'",
                        f"doc.md:3: '{secret_term}'",
                        f"doc.md:3: '{secret_term}'"]:
            errors.append(f"reveal test failed: got {revealed!r}")

        # With NEUTRALITY_REVEAL unset or "false" (what the workflow sets), the
        # default path redacts, and whole-run output (stdout and stderr) is constant: a second tree
        # that differs in file name, line number and hit count prints the same.
        saved = {k: os.environ.get(k) for k in ("NEUTRALITY_REVEAL", "NEUTRALITY_TERMS")}
        try:
            os.environ["NEUTRALITY_TERMS"] = json.dumps({"substring": [secret_term]})
            other = Path(td) / "second"
            other.mkdir()
            (other / "wholly-different-name.md").write_text(
                f"clean\n{secret_term}\n", encoding="utf-8"
            )
            outs = []
            for value in (None, "false", ""):
                for tree in (troot, other):
                    if value is None:
                        os.environ.pop("NEUTRALITY_REVEAL", None)
                    else:
                        os.environ["NEUTRALITY_REVEAL"] = value
                    buf = io.StringIO()
                    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
                        rc = main([str(tree)])
                    if rc != 1:
                        errors.append(f"untrusted-output test: expected exit 1, got {rc}")
                    outs.append(buf.getvalue())
            if len(set(outs)) != 1:
                errors.append(f"untrusted-output test failed: output varies with input: {outs!r}")
            elif secret_term in outs[0] or "doc.md" in outs[0] or "withheld" not in outs[0]:
                errors.append(f"untrusted-output test failed: unexpected verdict {outs[0]!r}")
        finally:
            for k, v in saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

    for value, expected in (("", False), ("0", False), ("false", False), ("no", False),
                            ("1", True), ("true", True), ("YES", True)):
        prior = os.environ.get("NEUTRALITY_REVEAL")
        try:
            if value:
                os.environ["NEUTRALITY_REVEAL"] = value
            else:
                os.environ.pop("NEUTRALITY_REVEAL", None)
            if _reveal_matches() is not expected:
                errors.append(
                    f"reveal-env test failed: NEUTRALITY_REVEAL={value!r} should be {expected}"
                )
        finally:
            if prior is None:
                os.environ.pop("NEUTRALITY_REVEAL", None)
            else:
                os.environ["NEUTRALITY_REVEAL"] = prior

    if errors:
        print("NEUTRALITY SELF-TEST FAILURES:")
        for e in errors:
            print(f"  {e}")
        raise SystemExit(1)

    print("neutrality self-test: OK (span-based allow-phrase exemption; redacted by default)")


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv

    if argv and argv[0] == "--self-test":
        _run_self_tests()
        return 0

    root = Path(argv[0]) if argv else Path(".")
    pattern, allow = _load_config()
    offenders = scan(root, pattern, allow)
    if offenders:
        if not _reveal_matches():
            # Verdict only: path, line and count are an oracle on a public log.
            print(
                "neutrality: content check failed. Details are withheld; run "
                "this scan locally with NEUTRALITY_REVEAL=1 and the term list."
            )
            return 1
        # "location(s)": a redacted entry would collapse a line's hits into one.
        print(f"NEUTRALITY VIOLATION: reserved vocabulary present ({len(offenders)} hit(s)):")
        for o in offenders:
            print(f"  {o}")
        print("\nThis public repo must carry none of the reserved vocabulary. "
              "Remove the flagged content.")
        return 1
    print("OK: no reserved vocabulary found.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
