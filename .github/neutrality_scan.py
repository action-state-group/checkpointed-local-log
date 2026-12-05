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
       python .github/neutrality_scan.py --deps [ROOT=.] [--base-allowlist PATH]
       python .github/neutrality_scan.py --self-test

``--deps`` is the dependency allowlist check (see the section of that name
below and ``.github/neutrality-dependencies.json``). It reads no secret and
needs Python 3.11 or later.
Exit 0 = clean; 1 = reserved vocabulary found (file:line only when revealing);
2 = misconfig, or (without NEUTRALITY_REVEAL) any unexpected error during the
scan, reported as one constant line that names no path.
"""
from __future__ import annotations

import ast
import contextlib
import io
import json
import os
import re
import stat
import subprocess
import sys
import tempfile
from pathlib import Path

SCAN_SUFFIXES = (
    ".html", ".py", ".go", ".md", ".rst", ".txt", ".xml", ".toml", ".cfg",
    ".yml", ".yaml", ".json",
)


SCAN_ERROR = (
    "error: the neutrality scan stopped on an unexpected error. Details are "
    "withheld; run this scan locally with NEUTRALITY_REVEAL=1 and the term list."
)


MISSING_TERMS = (
    "error: NEUTRALITY_TERMS is empty or unset, so the neutrality gate cannot run "
    "without the term list. It is fail-closed: configure the repository secret; a "
    "pull request from a fork or Dependabot gets no secrets, so re-create the "
    "change on a branch of this repository."
)


def _load_config() -> tuple[re.Pattern[str], tuple[str, ...]]:
    raw = os.environ.get("NEUTRALITY_TERMS", "").strip()
    if not raw:
        print(
            MISSING_TERMS,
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
    """Every tracked path, exactly. ``-z`` separates names with NUL and never
    quotes them: without it, a name holding a non-ASCII character, a newline
    or a quote comes back quoted, names no file, and would be skipped. Ported
    from the scitt-cose neutrality scanner."""
    r = subprocess.run(["git", "ls-files", "-z"], check=False, cwd=root, capture_output=True)
    if r.returncode != 0:
        return None
    return [root / os.fsdecode(f) for f in r.stdout.split(b"\0") if f]


def _read_regular_file(root: Path, path: Path, strict: bool = False) -> str | None:
    """The text of *path* when it is safe to read, else ``None``.

    Safe means: no component from *root* down to *path* is a symbolic link, the
    resolved path is inside the resolved *root*, and it is a regular file. The
    file is opened without following a link at its last component, and checked
    again after opening, so a link swapped in after the checks is not followed
    either. Every candidate path comes from the pull request, so no filesystem
    call on it may run outside this function's error handling. Ported from the
    scitt-cose neutrality scanner. With *strict*, text that is not UTF-8 raises
    UnicodeDecodeError instead of being replaced.
    """
    try:
        rel = path.relative_to(root)
    except ValueError:
        return None
    current = root
    try:
        for part in rel.parts:
            current = current / part
            if current.is_symlink():
                return None
        if not path.resolve().is_relative_to(root.resolve()):
            return None
        if not stat.S_ISREG(path.lstat().st_mode):
            return None
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except OSError:
        return None
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            return None
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            return fh.read().decode("utf-8", errors="strict" if strict else "replace")
    except OSError:
        return None
    finally:
        if fd >= 0:
            os.close(fd)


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
        if path.suffix.lower() not in SCAN_SUFFIXES or ".git/" in str(path):
            continue
        text = _read_regular_file(root, path)
        if text is None:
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


# --- Dependency allowlist ----------------------------------------------------
#
# ``--deps ROOT`` checks that the dependency manifests under ROOT name no
# action-state-group repository outside ``.github/neutrality-dependencies.json``
# (see that file for its two parts and the limitation of the check). It reads
# no secret and prints the dependencies it refuses.
#
# In a pull request check ROOT is the pull request's checkout, read as data,
# and ``--base-allowlist`` names the base branch's allowlist, which is trusted.
# The head allowlist (ROOT's own) is data too. The check fails when:
#   1. a dependency's repository is not in the base list (so a pull request
#      cannot allow its own new dependency);
#   2. a dependency's repository is not in the head list (so an allowlist
#      change that drops a repository still used fails before it merges);
#   3. a mapping the base allowlist has for a name the manifests use is
#      removed or re-pointed by the head allowlist.
# Ownership in 1 and 2 is the union of the base and head maps, so removing a
# mapping never turns a name still in use into a third-party one.
#
# Every manifest is untrusted input: it is read strictly as UTF-8 through the
# link-refusing reader, a declaration of the wrong shape stops the check
# (exit 2), and text from it is printed only after control characters are
# escaped.

ORG = "action-state-group"
ALLOWLIST_PATH = Path(".github") / "neutrality-dependencies.json"
REGISTRIES = ("pypi", "crates", "npm", "go")
_REPO_NAME = re.compile(r"^[A-Za-z0-9._-]+$")
# A URL or shorthand that names a repository of the organisation: GitHub
# https, ssh and scp forms, npm's `github:org/repo` and bare `org/repo`, and a
# Go module path. The repository is the next path segment, less any `.git`.
# Every occurrence counts, wherever it is in the string (host, path or
# fragment), so a source cannot hide one repository behind another; a host
# other than GitHub that uses the organisation's name is refused too, which
# errs on the side of failing.
_ORG_REPO = re.compile(
    r"(?:^|[/:@#=])" + re.escape(ORG) + r"/([A-Za-z0-9._-]+?)(?:\.git)?(?=[/#?@:]|$)",
    re.IGNORECASE,
)
# The organisation's name followed by a separator the pattern above does not
# read as a path (for example a %-encoded slash): a source that names an
# owner of that name but no readable repository. A name that only ends a
# repository (`example/action-state-group.git`) is not matched.
_ORG_WORD = re.compile(r"(?<![A-Za-z0-9._-])" + re.escape(ORG) + r"(?=[^A-Za-z0-9._-])", re.IGNORECASE)
_PEP508_NAME = re.compile(r"^\s*([A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)")
_PEP508_URL = re.compile(r"@\s*([^\s;]+)")
# go.mod tokens: an interpreted string, a raw string, or a bare word.
# Parentheses are tokens of their own, as in Go's lexer (`require(`).
_GO_TOKEN = re.compile(r'"(?:\\.|[^"\\])*"|`[^`]*`|[()]|[^\s"`()]+')


class DepsConfigError(Exception):
    """An allowlist or manifest the check cannot read: exit 2."""


def _shown(text: str) -> str:
    """*text* from a manifest, safe to print: control characters (a newline
    that would start a forged workflow command, an escape sequence) are
    escaped."""
    return "".join(c if c.isprintable() else repr(c)[1:-1] for c in text)


def _normalise(registry: str, name: str) -> str:
    if registry == "pypi":
        return re.sub(r"[-_.]+", "-", name).lower()
    if registry == "go":
        return name
    return name.lower()


def _load_toml(text: str, what: str) -> dict:
    try:
        import tomllib
    except ImportError as exc:  # Python 3.10 and older
        raise DepsConfigError("the dependency check needs Python 3.11 or later (tomllib)") from exc
    try:
        return tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise DepsConfigError(f"{what} is not valid TOML: {exc}") from exc


def _read_input(root: Path, path: Path, what: str) -> str:
    """A regular file inside *root*, reached through no link, as strict UTF-8."""
    try:
        text = _read_regular_file(root, path, strict=True)
    except UnicodeDecodeError as exc:
        raise DepsConfigError(f"{what} is not valid UTF-8") from exc
    if text is None:
        raise DepsConfigError(f"{what} is missing, a link or not a regular file")
    return text


def _no_duplicate_keys(pairs: list) -> dict:
    keys = [k for k, _ in pairs]
    dup = sorted({k for k in keys if keys.count(k) > 1})
    if dup:
        raise DepsConfigError(f"duplicate key {_shown(dup[0])}")
    return dict(pairs)


def load_allowlist(path: Path, root: Path | None = None) -> tuple[dict[str, dict[str, str]], frozenset[str]]:
    """The allowlist at *path*: ``({registry: {name: repo}}, allowed repos)``.

    With *root* (a checkout read as data), *path* must be a regular file
    inside it reached through no link. A missing file, invalid JSON, a
    duplicate key or a wrong shape raises DepsConfigError: a missing list
    must never read as "nothing is an action-state-group dependency"."""
    what = f"the allowlist {_shown(str(path))}"
    if root is not None:
        text = _read_input(root, path, what)
    else:
        try:
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            raise DepsConfigError(f"cannot read {what}: {exc}") from exc
    try:
        data = json.loads(text, object_pairs_hook=_no_duplicate_keys)
    except json.JSONDecodeError as exc:
        raise DepsConfigError(f"{what} is not valid JSON: {exc}") from exc
    except DepsConfigError as exc:
        raise DepsConfigError(f"{what}: {exc}") from exc
    if not isinstance(data, dict):
        raise DepsConfigError(f"{what} must be a JSON object")
    unknown = set(data) - {"_comment", "allowed_repositories", "packages"}
    if unknown:
        raise DepsConfigError(f"{what} has unknown keys: {sorted(unknown)}")
    comment = data.get("_comment", [])
    if not isinstance(comment, (str, list)) or (
        isinstance(comment, list) and not all(isinstance(c, str) for c in comment)
    ):
        raise DepsConfigError(f"{what}: `_comment` must be text or a list of text")
    if "allowed_repositories" not in data:
        raise DepsConfigError(f"{what} needs `allowed_repositories`")
    allowed = data["allowed_repositories"]
    if not isinstance(allowed, list) or not all(
        isinstance(r, str) and _REPO_NAME.match(r) for r in allowed
    ):
        raise DepsConfigError(f"{what}: `allowed_repositories` must be a list of repository names")
    packages = data.get("packages", {})
    if not isinstance(packages, dict):
        raise DepsConfigError(f"{what}: `packages` must be an object")
    mapping: dict[str, dict[str, str]] = {}
    for registry, names in packages.items():
        if registry not in REGISTRIES:
            raise DepsConfigError(
                f"{what}: unknown registry `packages.{registry}` (one of {', '.join(REGISTRIES)})"
            )
        if not isinstance(names, dict):
            raise DepsConfigError(f"{what}: `packages.{registry}` must be an object")
        table: dict[str, str] = {}
        for name, repo in names.items():
            if not isinstance(repo, str) or not _REPO_NAME.match(repo):
                raise DepsConfigError(
                    f"{what}: `packages.{registry}` {name!r} must map to a repository name"
                )
            key = _normalise(registry, name)
            if key in table and table[key] != repo.lower():
                raise DepsConfigError(f"{what}: `packages.{registry}` maps {name!r} twice")
            table[key] = repo.lower()
        mapping[registry] = table
    return mapping, frozenset(r.lower() for r in allowed)


class Dep:
    """One declared dependency: the names it goes by and the sources it names."""

    def __init__(self, manifest: str, registry: str, label: str,
                 names: set[str], urls: set[str]) -> None:
        self.manifest = manifest
        self.registry = registry
        self.label = label
        self.names = {_normalise(registry, n) for n in names if n}
        self.urls = {u for u in urls if u}


_GO_STRING = re.compile(
    r'"(?:[^"\\\n]|\\(?:[abfnrtv\\"]|x[0-9A-Fa-f]{2}|[0-3][0-7]{2}|u[0-9A-Fa-f]{4}|U[0-9A-Fa-f]{8}))*"'
)


def _go_path(rel: str, token: str) -> str:
    """The text of a go.mod token: a bare word, or the content of a quoted
    one. An interpreted string must use only Go's escapes, since a path the
    check cannot decode could hide a dependency."""
    if token.startswith('"'):
        if not _GO_STRING.fullmatch(token):
            raise DepsConfigError(f"{rel}: cannot read the module path {_shown(token)}")
        # Every escape Go allows in a string means the same in Python.
        return ast.literal_eval(token)
    if token.startswith("`"):
        return token[1:-1]
    return token


def _go_strip_comment(line: str) -> str:
    """*line* up to a `//` that is outside a quoted string."""
    quote = None
    i = 0
    while i < len(line):
        c = line[i]
        if quote:
            if c == "\\" and quote == '"':
                i += 1
            elif c == quote:
                quote = None
        elif c in '"`':
            quote = c
        elif line.startswith("//", i):
            return line[:i]
        i += 1
    return line


def _go_deps(rel: str, text: str) -> list[Dep]:
    """Every module path on a `require` or `replace` line. Go's grammar is not
    checked (the go command does that): each word on such a line other than
    `=>` is taken as a possible module path, so a malformed line can never
    hide one. Versions and local directories name no repository."""
    deps: list[Dep] = []
    block = None
    for raw in text.splitlines():
        tokens = _GO_TOKEN.findall(_go_strip_comment(raw))
        if not tokens:
            continue
        if block:
            if tokens == [")"]:
                block = None
                continue
            directive, rest = block, tokens
        else:
            directive, rest = tokens[0], tokens[1:]
            if directive not in ("require", "replace"):
                continue  # `module`, `go`, `toolchain`, `exclude`, `retract`: not dependencies
            if rest == ["("]:
                block = directive
                continue
        for tok in rest:
            if tok in ("=>", "(", ")"):
                continue
            path = _go_path(rel, tok)
            if path.startswith((".", "/")):
                continue  # a local directory (`=> ./lib`), not a module path
            deps.append(Dep(rel, "go", path, {path}, {path}))
    return deps


def _cargo_dep(rel: str, key: str, spec: object) -> Dep:
    names, urls = {key}, set()
    if isinstance(spec, dict):
        package, git = spec.get("package"), spec.get("git")
        if package is not None and not isinstance(package, str):
            raise DepsConfigError(f"{rel}: `package` of {_shown(key)} is not a string")
        if git is not None and not isinstance(git, str):
            raise DepsConfigError(f"{rel}: `git` of {_shown(key)} is not a string")
        names.add(package or "")
        urls.add(git or "")
    elif not isinstance(spec, str):
        raise DepsConfigError(f"{rel}: the dependency {_shown(key)} is neither a version nor a table")
    return Dep(rel, "crates", key, names, urls)


def _table(rel: str, value: object, what: str) -> dict:
    if value is None:
        return {}
    if not isinstance(value, dict):
        raise DepsConfigError(f"{rel}: {what} is not a table")
    return value


def _cargo_deps(rel: str, data: dict) -> list[Dep]:
    # Cargo also accepts the older underscore spellings of the two tables.
    sections = ("dependencies", "dev-dependencies", "dev_dependencies",
                "build-dependencies", "build_dependencies")
    tables: list[tuple[str, object]] = [(s, data.get(s)) for s in sections]
    for cfg, target in _table(rel, data.get("target"), "[target]").items():
        target = _table(rel, target, f"[target.{_shown(cfg)}]")
        tables += [(f"target.{_shown(cfg)}.{s}", target.get(s)) for s in sections]
    tables.append(("workspace.dependencies", _table(rel, data.get("workspace"), "[workspace]").get("dependencies")))
    # [patch.<source>] replaces a source's crates; [replace] is its older form.
    tables += [(f"patch.{_shown(src)}", t) for src, t in _table(rel, data.get("patch"), "[patch]").items()]
    tables.append(("replace", data.get("replace")))
    deps: list[Dep] = []
    for what, table in tables:
        for key, spec in _table(rel, table, f"[{what}]").items():
            deps.append(_cargo_dep(rel, key.split(":", 1)[0], spec))
    return deps


def _pep508(rel: str, spec: object) -> Dep:
    if not isinstance(spec, str):
        raise DepsConfigError(f"{rel}: a dependency entry is not a string")
    m = _PEP508_NAME.match(spec)
    if not m:
        raise DepsConfigError(f"{rel}: cannot read the dependency {_shown(spec)}")
    url = _PEP508_URL.search(spec[m.end():])
    return Dep(rel, "pypi", m.group(1), {m.group(1)}, {url.group(1)} if url else set())


def _list(rel: str, value: object, what: str) -> list:
    if value is None:
        return []
    if not isinstance(value, list):
        raise DepsConfigError(f"{rel}: {what} is not a list")
    return value


def _source_table_dep(rel: str, name: str, src: object) -> Dep:
    """A per-package source table (uv, Poetry): a version string, or a table
    whose `git` or `url` may name a repository."""
    urls: set[str] = set()
    for s in src if isinstance(src, list) else [src]:
        if isinstance(s, dict):
            for k in ("git", "url"):
                v = s.get(k)
                if v is not None and not isinstance(v, str):
                    raise DepsConfigError(f"{rel}: `{k}` of {_shown(name)} is not a string")
                urls.add(v or "")
        elif not isinstance(s, str):
            raise DepsConfigError(f"{rel}: the dependency {_shown(name)} has an unreadable source")
    return Dep(rel, "pypi", name, {name}, urls)


def _pyproject_deps(rel: str, data: dict) -> list[Dep]:
    project = _table(rel, data.get("project"), "[project]")
    specs = list(_list(rel, project.get("dependencies"), "`project.dependencies`"))
    for extra, group in _table(rel, project.get("optional-dependencies"),
                               "[project.optional-dependencies]").items():
        specs += _list(rel, group, f"the extra {_shown(extra)}")
    specs += _list(rel, _table(rel, data.get("build-system"), "[build-system]").get("requires"),
                   "`build-system.requires`")
    for name, group in _table(rel, data.get("dependency-groups"), "[dependency-groups]").items():
        for s in _list(rel, group, f"the group {_shown(name)}"):
            if isinstance(s, dict):
                # {include-group = "..."} names another group, not a package.
                if set(s) != {"include-group"} or not isinstance(s["include-group"], str):
                    raise DepsConfigError(f"{rel}: the group {_shown(name)} has an entry that is "
                                          "neither a requirement nor an include-group")
            else:
                specs.append(s)
    deps = [_pep508(rel, s) for s in specs]
    tool = _table(rel, data.get("tool"), "[tool]")
    # uv's per-package sources ({git = ...}, {url = ...}).
    uv = _table(rel, tool.get("uv"), "[tool.uv]")
    for name, src in _table(rel, uv.get("sources"), "[tool.uv.sources]").items():
        deps.append(_source_table_dep(rel, name, src))
    # Poetry declares dependencies in its own tables.
    poetry = _table(rel, tool.get("poetry"), "[tool.poetry]")
    tables = [("tool.poetry.dependencies", poetry.get("dependencies")),
              ("tool.poetry.dev-dependencies", poetry.get("dev-dependencies"))]
    for group, body in _table(rel, poetry.get("group"), "[tool.poetry.group]").items():
        body = _table(rel, body, f"[tool.poetry.group.{_shown(group)}]")
        tables.append((f"tool.poetry.group.{_shown(group)}.dependencies", body.get("dependencies")))
    for what, table in tables:
        for name, src in _table(rel, table, f"[{what}]").items():
            if name.lower() != "python":
                deps.append(_source_table_dep(rel, name, src))
    return deps


def _npm_name(selector: str) -> str:
    """The package name in `name`, `name@range`, `@scope/name` or
    `@scope/name@range`: it ends at the first `@` after its first character."""
    at = selector.find("@", 1)
    return selector if at < 0 else selector[:at]


def _npm_dep(rel: str, key: str, spec: object) -> Dep:
    names, urls = {_npm_name(key)}, set()
    if isinstance(spec, str):
        if spec.startswith("npm:"):
            names.add(_npm_name(spec[4:]))
        elif not spec.startswith(("file:", "link:", "workspace:", "portal:")):
            urls.add(spec)
    elif spec is not None:
        raise DepsConfigError(f"{rel}: the dependency {_shown(key)} is not a string")
    return Dep(rel, "npm", key, names, urls)


def _npm_overrides(rel: str, table: object, what: str) -> list[Dep]:
    deps: list[Dep] = []
    for key, spec in _table(rel, table, what).items():
        if key == ".":
            continue
        if isinstance(spec, dict):
            deps.append(_npm_dep(rel, key, spec.get(".")))
            deps += _npm_overrides(rel, spec, what)
        else:
            deps.append(_npm_dep(rel, key, spec))
    return deps


def _package_json_deps(rel: str, data: dict) -> list[Dep]:
    deps: list[Dep] = []
    for section in ("dependencies", "devDependencies", "peerDependencies", "optionalDependencies"):
        deps += [_npm_dep(rel, k, v) for k, v in _table(rel, data.get(section), f"`{section}`").items()]
    for section in ("overrides", "resolutions"):
        deps += _npm_overrides(rel, data.get(section), f"`{section}`")
    deps += _npm_overrides(rel, _table(rel, data.get("pnpm"), "`pnpm`").get("overrides"), "`pnpm.overrides`")
    return deps


MANIFESTS = ("go.mod", "Cargo.toml", "pyproject.toml", "package.json")


def manifest_dependencies(root: Path) -> list[Dep]:
    """Every dependency declared in a tracked manifest under *root*. Package
    metadata (a manifest's own name, version, repository or URLs) is not a
    dependency and is not read."""
    tracked = _git_tracked_files(root)
    if tracked is None:
        raise DepsConfigError(f"{_shown(str(root))} is not a git checkout; the dependency check reads tracked files")
    deps: list[Dep] = []
    for path in sorted(tracked):
        if path.name not in MANIFESTS:
            continue
        rel = _shown(path.relative_to(root).as_posix())
        text = _read_input(root, path, rel)
        if path.name == "go.mod":
            deps += _go_deps(rel, text)
        elif path.name == "package.json":
            try:
                data = json.loads(text)
            except json.JSONDecodeError as exc:
                raise DepsConfigError(f"{rel} is not valid JSON: {exc}") from exc
            if not isinstance(data, dict):
                raise DepsConfigError(f"{rel} is not a JSON object")
            deps += _package_json_deps(rel, data)
        else:
            data = _load_toml(text, rel)
            deps += (_cargo_deps if path.name == "Cargo.toml" else _pyproject_deps)(rel, data)
    return deps


def _repos_of(dep: Dep, maps: list[dict[str, dict[str, str]]]) -> set[str | None]:
    """The organisation's repositories *dep* names (lower case); None for one
    that names the organisation without saying which repository. Empty:
    third-party."""
    repos: set[str | None] = set()
    for name in dep.names:
        mapped = {m[dep.registry][name] for m in maps if name in m.get(dep.registry, {})}
        repos |= mapped
        # Each name is judged alone: an unmapped name in the organisation's
        # npm scope is unknown even when another name of the same dependency
        # is mapped.
        if not mapped and dep.registry == "npm" and name.startswith(f"@{ORG}/"):
            repos.add(None)
    for url in dep.urls:
        found = {m.group(1).lower() for m in _ORG_REPO.finditer(url)}
        repos |= found
        if not found and _ORG_WORD.search(url):
            repos.add(None)
    return repos


def check_dependencies(root: Path, base_allowlist: Path | None = None) -> list[str]:
    """Violations of the allowlist by the manifests under *root*, as lines.

    Raises DepsConfigError when an allowlist or manifest cannot be read."""
    head_map, head_allowed = load_allowlist(root / ALLOWLIST_PATH, root)
    if base_allowlist is None:
        base_map, base_allowed = head_map, head_allowed
    else:
        base_map, base_allowed = load_allowlist(base_allowlist)
    problems: list[str] = []
    for dep in manifest_dependencies(root):
        repos = _repos_of(dep, [base_map, head_map])
        where = f"{dep.manifest}: {_shown(dep.label)}"
        if None in repos:
            problems.append(f"{where}: names {ORG} but no repository the allowlist maps")
        for repo in sorted(r for r in repos if r is not None):
            if repo not in base_allowed:
                problems.append(f"{where}: {ORG}/{_shown(repo)} is not in the base branch's allowlist")
            if repo not in head_allowed:
                problems.append(f"{where}: {ORG}/{_shown(repo)} is not in this checkout's allowlist")
        for name in sorted(dep.names):
            was = base_map.get(dep.registry, {}).get(name)
            now = head_map.get(dep.registry, {}).get(name)
            if was is not None and now != was:
                change = "removes" if now is None else f"re-points to {now}"
                problems.append(
                    f"{where}: the allowlist {change} the mapping of {dep.registry} {_shown(name)!r} "
                    f"(base: {was}), which this manifest still uses"
                )
    return sorted(set(problems))


def _deps_main(argv: list[str]) -> int:
    root, base = Path("."), None
    args = list(argv)
    while args:
        arg = args.pop(0)
        if arg == "--base-allowlist" and args:
            base = Path(args.pop(0))
        elif not arg.startswith("-"):
            root = Path(arg)
        else:
            print(f"error: unknown argument {_shown(arg)!r}", file=sys.stderr)
            return 2
    try:
        problems = check_dependencies(root, base)
    except DepsConfigError as exc:
        print(f"error: dependency allowlist check: {exc}", file=sys.stderr)
        return 2
    except Exception as exc:  # a manifest shape no reader expected: never a pass
        print(f"error: dependency allowlist check stopped: {type(exc).__name__}", file=sys.stderr)
        return 2
    if problems:
        print(f"DEPENDENCY ALLOWLIST: {len(problems)} problem(s):")
        for p in problems:
            print(f"  {p}")
        print(f"\nA dependency on another {ORG} repository is added in its own pull "
              f"request to {ALLOWLIST_PATH.as_posix()} first; see AGENTS.md.")
        return 1
    print("OK: every action-state-group dependency is in the allowlist.")
    return 0


def _run_deps_self_tests(errors: list[str]) -> None:
    """The dependency allowlist check, on synthetic checkouts (and once on
    this repository's own manifests). Needs git, which the check needs too."""
    if subprocess.run(["git", "--version"], check=False, capture_output=True).returncode != 0:
        errors.append("deps test failed: git is not available")
        return

    def allowlist(allowed: list[str], pypi: dict[str, str] | None = None,
                  crates: dict[str, str] | None = None, npm: dict[str, str] | None = None) -> str:
        return json.dumps({"allowed_repositories": allowed, "packages": {
            "pypi": pypi or {}, "crates": crates or {}, "npm": npm or {}}}, indent=2) + "\n"

    std = allowlist(
        ["scitt-cose", "agent-action-capsule"],
        pypi={"scitt-cose": "scitt-cose", "agent-action-capsule": "agent-action-capsule",
              "capsule-emit": "capsule-emit"},
        crates={"scitt-cose-receipt": "scitt-cose", "evidencebook": "evidencebook"},
        npm={"@action-state-group/capsule-emit": "capsule-emit",
             "@action-state-group/agent-action-capsule": "agent-action-capsule"},
    )

    with tempfile.TemporaryDirectory() as td:
        count = 0

        def tree(files: dict[str, str], allow: str | None = std,
                 links: dict[str, str] | None = None) -> Path:
            nonlocal count
            count += 1
            root = Path(td) / f"t{count}"
            root.mkdir()
            if allow is not None:
                files = {ALLOWLIST_PATH.as_posix(): allow, **files}
            for rel, text in files.items():
                (root / rel).parent.mkdir(parents=True, exist_ok=True)
                (root / rel).write_text(text, encoding="utf-8")
            for rel, target in (links or {}).items():
                (root / rel).parent.mkdir(parents=True, exist_ok=True)
                os.symlink(target, root / rel)
            subprocess.run(["git", "-C", str(root), "init", "-q"], check=True)
            subprocess.run(["git", "-C", str(root), "add", "-A"], check=True)
            return root

        def base_file(text: str) -> Path:
            nonlocal count
            count += 1
            p = Path(td) / f"base{count}.json"
            p.write_text(text, encoding="utf-8")
            return p

        def expect(name: str, root: Path, fails: bool, base: Path | None = None,
                   needle: str = "") -> None:
            try:
                problems = check_dependencies(root, base)
            except DepsConfigError as exc:
                errors.append(f"deps test {name}: unexpected config error: {exc}")
                return
            if fails and not problems:
                errors.append(f"deps test {name}: expected a failure, got none")
            elif not fails and problems:
                errors.append(f"deps test {name}: expected a pass, got {problems!r}")
            elif fails and needle and not any(needle in p for p in problems):
                errors.append(f"deps test {name}: no problem mentions {needle!r}: {problems!r}")

        def expect_config_error(name: str, root: Path, base: Path | None = None) -> None:
            try:
                problems = check_dependencies(root, base)
            except DepsConfigError:
                pass
            else:
                errors.append(f"deps test {name}: expected a config error, got {problems!r}")
            buf = io.StringIO()
            args = [str(root)] + (["--base-allowlist", str(base)] if base else [])
            with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
                rc = _deps_main(args)
            if rc != 2:
                errors.append(f"deps test {name}: expected exit 2, got {rc}")

        # This repository's own manifests pass, and its allowlist maps the
        # registry names they use today to their repositories (a bare name
        # without a mapping would pass as third-party, so a missing mapping
        # shows only here).
        repo_root = Path(__file__).resolve().parent.parent
        real_allowlist = repo_root / ALLOWLIST_PATH
        if real_allowlist.is_file() and _git_tracked_files(repo_root):
            try:
                own = check_dependencies(repo_root)
                if own:
                    errors.append(f"deps test own-manifests: this repository fails: {own!r}")
                head_map, _ = load_allowlist(real_allowlist)
                today = tree({"python/pyproject.toml": "[project]\nname = \"p\"\ndependencies = "
                              "[\"scitt-cose>=0.5.0\", \"agent-action-capsule>=0.16.0\"]\n"},
                             allow=real_allowlist.read_text(encoding="utf-8"))
                found = set().union(*(_repos_of(d, [head_map]) for d in manifest_dependencies(today)))
                if found != {"agent-action-capsule", "scitt-cose"}:
                    errors.append(f"deps test own-allowlist: found repositories {sorted(map(str, found))}")
            except DepsConfigError as exc:
                errors.append(f"deps test own-manifests: {exc}")
        else:
            errors.append("deps test own-manifests: the allowlist or git checkout is missing")

        # An unlisted action-state-group dependency fails in each manifest kind.
        expect("go.mod", tree({"go/go.mod": "module example.com/x\n\nrequire (\n"
                               "\tgithub.com/action-state-group/evidencebook v0.1.0 // indirect\n)\n"}),
               True, needle="action-state-group/evidencebook")
        expect("go.mod replace", tree({"go.mod": "module example.com/x\nrequire example.com/y v1.0.0\n"
                                       "replace example.com/y => github.com/action-state-group/capsule-cli v1.2.0\n"}),
               True, needle="capsule-cli")
        expect("Cargo.toml git", tree({"rust/member/Cargo.toml": "[package]\nname = \"m\"\n[dependencies]\n"
                                       "x = { git = \"https://github.com/action-state-group/capsule-emit.git\" }\n"}),
               True, needle="capsule-emit")
        expect("pyproject url", tree({"python/pyproject.toml": "[project]\nname = \"p\"\ndependencies = "
                                      "[\"foo @ git+https://github.com/action-state-group/capsule-engine@main\"]\n"}),
               True, needle="capsule-engine")
        expect("package.json scope", tree({"ts/package.json": json.dumps(
            {"name": "t", "devDependencies": {"@action-state-group/capsule-emit": "0.3.1"}})}),
               True, needle="capsule-emit")
        expect("package.json github", tree({"package.json": json.dumps(
            {"dependencies": {"x": "github:action-state-group/capsule-viewer#main"}})}),
               True, needle="capsule-viewer")
        expect("go.mod tabs", tree({"go.mod": "module example.com/x\n\nrequire\tgithub.com/action-state-group/capsule-cli\tv1.0.0\n"}),
               True, needle="capsule-cli")
        expect("go.mod quoted", tree({"go.mod": "module example.com/x\nrequire (\n"
                                      "\t\"github.com/action-state-group/\\x63\\u0061psule-\\143li\" v1.0.0 // x\n"
                                      "\t\"example.com/\\x61\" v1.0.0\n)\n"}),
               True, needle="capsule-cli")
        # go.mod lines are not grammar-checked: every word on a require or
        # replace line is a possible path, so neither a comment glued to a
        # version nor a malformed line hides one, and neither stops the check.
        expect("go.mod glued comment", tree({"go.mod": "module x\nrequire github.com/stretchr/testify v1.12.1// indirect\n"
                                             "require github.com/action-state-group/scitt-cose/go v0.1.0//x\n"}), False)
        expect("go.mod malformed lines", tree({"go.mod": "module x\nrequire github.com/a/b v1.0.0 extra\n"
                                               "replace example.com/lib => github.com/action-state-group/capsule-cli\n"}),
               True, needle="capsule-cli")
        expect("go.mod raw string and open block", tree({"go.mod": "module x\nrequire (\n"
                                                         "\t`github.com/action-state-group/capsule-cli` v1.0.0\n"}),
               True, needle="capsule-cli")
        expect("go.mod comment after a quoted path", tree({"go.mod": "module x\n"
                                                           "require \"github.com/action-state-group/capsule-cli\" v1 // c\n"}),
               True, needle="capsule-cli")
        expect("go.mod slashes inside a string", tree({"go.mod": "module x\n"
                                                       "require \"example.com//a\" github.com/action-state-group/capsule-cli\n"}),
               True, needle="capsule-cli")
        expect("go.mod require( block", tree({"go.mod": "module x\nrequire(\n"
                                              "\tgithub.com/action-state-group/capsule-cli v1.0.0\n)\n"}),
               True, needle="capsule-cli")
        expect("go.mod local replacement", tree({"go.mod": "module x\nrequire example.com/lib v1.0.0\n"
                                                 "replace example.com/lib => ./action-state-group/local-lib\n"}), False)
        expect("Cargo underscores", tree({"Cargo.toml": "[dev_dependencies]\nevidencebook = \"0.1\"\n"
                                          "[target.'cfg(unix)'.build_dependencies]\nserde = \"1\"\n"}),
               True, needle="evidencebook")
        expect("Cargo target underscores", tree({"Cargo.toml": "[target.'cfg(unix)'.build_dependencies]\n"
                                                 "evidencebook = \"0.1\"\n"}),
               True, needle="evidencebook")
        expect("poetry", tree({"pyproject.toml": "[tool.poetry.dependencies]\npython = \"^3.9\"\n"
                                                 "capsule-emit = \"^0.1\"\n"}),
               True, needle="capsule-emit")
        expect("poetry group git", tree({"pyproject.toml": "[tool.poetry.group.dev.dependencies]\n"
                                         "x = { git = \"https://github.com/action-state-group/capsule-cli.git\" }\n"}),
               True, needle="capsule-cli")
        # Every repository a source names counts, wherever it appears, and
        # the organisation's name matches in any case.
        expect("second repository in a URL", tree({"package.json": json.dumps({"dependencies": {
            "x": "https://github.com/action-state-group/scitt-cose/archive/v1.tar.gz#action-state-group/capsule-cli"}})}),
               True, needle="capsule-cli")
        # A third-party repository that only carries the organisation's name
        # is not the organisation's.
        expect("name in a third-party repository", tree({"package.json": json.dumps({"dependencies": {
            "x": "git+https://github.com/example/action-state-group.git"}})}), False)
        expect("case", tree({"package.json": json.dumps({"dependencies": {
            "x": "github:Action-State-Group/Scitt-Cose"}})}), False)
        # An alias whose own name is allowed still fails on an unmapped target.
        expect("alias masks target", tree({"package.json": json.dumps({"dependencies": {
            "@action-state-group/agent-action-capsule": "npm:@action-state-group/unknown@1.0.0"}})}),
               True, needle="no repository")
        # An override selector with a version names its package.
        expect("override selector", tree({"package.json": json.dumps({"overrides": {
            "@action-state-group/agent-action-capsule@^0.17": "0.17.1"}})}), False)
        # Text from a manifest is printed with control characters escaped, so
        # it cannot start a line of its own (a forged workflow command).
        forged = tree({"package.json": json.dumps({"dependencies": {
            "x\n::error::forged": "github:action-state-group/capsule-cli"}})})
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
            rc = _deps_main([str(forged)])
        if rc != 1 or any(line.startswith("::") for line in buf.getvalue().splitlines()):
            errors.append(f"deps test escaping: exit {rc}, output {buf.getvalue()!r}")
        # Renamed aliases are judged by the package they name.
        expect("Cargo rename", tree({"Cargo.toml": "[dependencies]\n"
                                     "serde_extra = { package = \"evidencebook\", version = \"0.1\" }\n"}),
               True, needle="evidencebook")
        expect("npm alias", tree({"package.json": json.dumps(
            {"dependencies": {"lodash": "npm:@action-state-group/capsule-emit@0.3.1"}})}),
               True, needle="capsule-emit")
        # Overrides and source replacements are dependencies too.
        expect("npm overrides", tree({"package.json": json.dumps(
            {"overrides": {"foo": {"bar": "git+https://github.com/action-state-group/capsule-emit.git"}}})}),
               True, needle="capsule-emit")
        expect("Cargo patch", tree({"Cargo.toml": "[patch.crates-io]\n"
                                    "serde = { git = \"https://github.com/action-state-group/capsule-emit\" }\n"}),
               True, needle="capsule-emit")
        expect("Cargo replace", tree({"Cargo.toml": "[replace]\n\"foo:0.1.0\" = "
                                      "{ git = \"https://github.com/action-state-group/capsule-emit\" }\n"}),
               True, needle="capsule-emit")
        expect("uv sources", tree({"pyproject.toml": "[project]\nname = \"p\"\ndependencies = [\"foo\"]\n"
                                   "[tool.uv.sources]\nfoo = { git = \"https://github.com/action-state-group/capsule-emit\" }\n"}),
               True, needle="capsule-emit")
        # A known bare name whose repository is not allowed fails.
        expect("bare pypi name", tree({"pyproject.toml": "[project]\nname = \"p\"\n"
                                       "dependencies = [\"Capsule_Emit>=0.1\"]\n"}),
               True, needle="capsule-emit")
        expect("bare crates name", tree({"Cargo.toml": "[dev-dependencies]\nevidencebook = \"0.0.26\"\n"}),
               True, needle="evidencebook")
        # An unmapped name in the organisation's npm scope names no repository.
        expect("unmapped scope", tree({"package.json": json.dumps(
            {"dependencies": {"@action-state-group/unknown": "1.0.0"}})}),
               True, needle="no repository")
        # Third-party bare names pass, including names that are ours in
        # another registry; so does metadata that names the organisation.
        expect("third-party", tree({
            "pyproject.toml": "[project]\nname = \"checkpointed-local-log\"\n"
                              "dependencies = [\"pycose>=1\", \"evidencebook\", \"scitt-cose>=0.5\"]\n"
                              "[project.urls]\nSource = \"https://github.com/action-state-group/x\"\n",
            "Cargo.toml": "[package]\nname = \"c\"\nrepository = \"https://github.com/action-state-group/x\"\n"
                          "[dependencies]\nserde = \"1\"\ncll = \"0.1\"\n"
                          "[target.'cfg(unix)'.dependencies]\nlibc = \"0.2\"\n",
            "go.mod": "module github.com/action-state-group/x/go\n\nrequire github.com/stretchr/testify v1.12.1\n",
            "package.json": json.dumps({"name": "@action-state-group/cll", "repository": {
                "url": "git+https://github.com/action-state-group/x.git"}, "dependencies": {"cborg": "6.1.2"}}),
        }), False)

        used = {"pyproject.toml": "[project]\nname = \"p\"\ndependencies = [\"scitt-cose>=0.5\"]\n"}
        # One allowlist change that removes both a used name's mapping and its
        # permission, the manifest unchanged: the union map still knows the
        # name, and the head list refuses it.
        removed_both = allowlist(["agent-action-capsule"],
                                 pypi={"agent-action-capsule": "agent-action-capsule"})
        expect("remove mapping and permission", tree(used, allow=removed_both), True,
               base=base_file(std), needle="this checkout's allowlist")
        # The same change merged after another pull request that started
        # using the name (the push to main compares with the commit before).
        expect("two pull requests", tree(used, allow=removed_both), True,
               base=base_file(std), needle="still uses")
        # Removing only the mapping of a used name fails, though its
        # repository stays allowed.
        removed_map = allowlist(["scitt-cose", "agent-action-capsule"],
                                pypi={"agent-action-capsule": "agent-action-capsule"})
        expect("remove mapping only", tree(used, allow=removed_map), True,
               base=base_file(std), needle="removes the mapping")
        # Re-pointing a used name between two allowed repositories fails.
        repointed = std.replace('"scitt-cose": "scitt-cose"', '"scitt-cose": "agent-action-capsule"')
        if repointed == std:
            errors.append("deps test setup: the re-point did not apply")
        expect("re-point", tree(used, allow=repointed), True,
               base=base_file(std), needle="re-points")
        # A pull request that allows a repository and depends on it fails on
        # the base list.
        grown = allowlist(["scitt-cose", "agent-action-capsule", "capsule-emit"],
                          pypi={"capsule-emit": "capsule-emit"})
        expect("allow and depend together", tree(
            {"pyproject.toml": "[project]\nname = \"p\"\ndependencies = [\"capsule-emit\"]\n"},
            allow=grown), True, base=base_file(std), needle="base branch's allowlist")
        # ... and passes once that list is the base.
        expect("allowed in base", tree(
            {"pyproject.toml": "[project]\nname = \"p\"\ndependencies = [\"capsule-emit\"]\n"},
            allow=grown), False, base=base_file(grown))

        # A missing, invalid or misshapen allowlist, a linked allowlist or
        # manifest, and an unreadable manifest stop the check (exit 2).
        expect_config_error("missing allowlist", tree(used, allow=None))
        expect_config_error("invalid allowlist", tree(used, allow='{"allowed_repositories": ['))
        expect_config_error("allowed not a list", tree(used, allow='{"allowed_repositories": "scitt-cose"}'))
        expect_config_error("allowlist not an object", tree(used, allow='["scitt-cose"]'))
        expect_config_error("allowlist without allowed_repositories", tree(used, allow='{"packages": {}}'))
        expect_config_error("allowlist unknown key", tree(used, allow='{"allowed_repositories": [], "allowed": []}'))
        expect_config_error("allowlist comment not text", tree(used, allow='{"_comment": 1, "allowed_repositories": []}'))
        expect_config_error("unknown registry", tree(used, allow=json.dumps(
            {"allowed_repositories": [], "packages": {"maven": {}}})))
        # A duplicate key would otherwise keep only its last value, so a
        # second "packages" or a second name could hide the first.
        expect_config_error("allowlist duplicate key", tree(used, allow=
            '{"allowed_repositories": ["scitt-cose"], "allowed_repositories": []}'))
        expect_config_error("allowlist duplicate name", tree(used, allow=
            '{"allowed_repositories": [], "packages": {"pypi": {"x": "scitt-cose", "x": "capsule-cli"}}}'))
        expect_config_error("missing base allowlist", tree(used), base=Path(td) / "no-such-base.json")
        outside = Path(td) / "outside.json"
        outside.write_text(std, encoding="utf-8")
        expect_config_error("linked allowlist", tree(used, allow=None,
                                                     links={ALLOWLIST_PATH.as_posix(): str(outside)}))
        outside_json = Path(td) / "outside-package.json"
        outside_json.write_text(json.dumps({"dependencies": {}}), encoding="utf-8")
        expect_config_error("linked manifest", tree({}, links={"ts/package.json": str(outside_json)}))
        expect_config_error("invalid package.json", tree({"package.json": "{"}))
        expect_config_error("invalid Cargo.toml", tree({"Cargo.toml": "[dependencies\n"}))
        expect_config_error("go.mod bad escape", tree({"go.mod": "module x\nrequire \"github.com/a/\\q\" v1.0.0\n"}))
        expect_config_error("dependency group entry", tree({"pyproject.toml": "[dependency-groups]\ndev = [{include-group = 1}]\n"}))
        expect_config_error("dependencies not an object", tree({"package.json": json.dumps({"dependencies": []})}))
        expect_config_error("Cargo value", tree({"Cargo.toml": "[dependencies]\nserde = 1\n"}))
        expect_config_error("pyproject list", tree({"pyproject.toml": "[project]\ndependencies = \"x\"\n"}))
        bad_utf8 = tree({})
        (bad_utf8 / "package.json").write_bytes(b'{"dependencies": {"\xff": "1"}}')
        subprocess.run(["git", "-C", str(bad_utf8), "add", "-A"], check=True)
        expect_config_error("invalid UTF-8", bad_utf8)

        # Exit codes: 0 on a pass, 1 with the refused dependency named.
        for name, files, rc_want in (("exit 0", used, 0),
                                     ("exit 1", {"Cargo.toml": "[dependencies]\nevidencebook = \"0.1\"\n"}, 1)):
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
                rc = _deps_main([str(tree(files))])
            if rc != rc_want or (rc_want == 1 and "evidencebook" not in buf.getvalue()):
                errors.append(f"deps test {name}: exit {rc}, output {buf.getvalue()!r}")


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

    # Links are never followed: a link to a file outside the root, a linked
    # directory, and a real directory reached through a linked parent are all
    # skipped, and the outside file's text never reaches the output. Checked
    # both on a plain tree and as tracked files in a git checkout (the path a
    # CI run takes).
    if hasattr(os, "symlink"):
        with tempfile.TemporaryDirectory() as td:
            base = Path(td)
            outside = base / "outside"
            outside.mkdir()
            (outside / "secret.md").write_text(f"{secret_term}\n", encoding="utf-8")
            (outside / "sub").mkdir()
            (outside / "sub" / "deep.md").write_text(f"{secret_term}\n", encoding="utf-8")
            troot = base / "root"
            troot.mkdir()
            (troot / "clean.md").write_text("clean\n", encoding="utf-8")
            os.symlink(outside / "secret.md", troot / "link.md")
            os.symlink(outside, troot / "linked-dir")
            for rel in ("link.md", "linked-dir/secret.md", "linked-dir/sub/deep.md"):
                if _read_regular_file(troot, troot / rel) is not None:
                    errors.append(f"symlink test failed: {rel} was read through a link")
            found = scan(troot, pattern3, (), reveal=True)
            if found:
                errors.append(f"symlink test failed: the plain-tree scan read through a link: {found!r}")
            if subprocess.run(["git", "--version"], check=False, capture_output=True).returncode == 0:
                git = ["git", "-C", str(troot)]
                subprocess.run(git + ["init", "-q"], check=True)
                subprocess.run(git + ["add", "-A"], check=True)
                tracked = subprocess.run(git + ["ls-files"], check=False, capture_output=True, text=True).stdout
                if "link.md" not in tracked:
                    errors.append("symlink test setup failed: the link is not a tracked file")
                found = scan(troot, pattern3, (), reveal=True)
                if found:
                    errors.append(f"symlink test failed: the git-tracked scan read through a link: {found!r}")
            (troot / "inner").mkdir()
            (troot / "inner" / "real.md").write_text("inside\n", encoding="utf-8")
            os.symlink(troot / "inner", troot / "inner-link")
            if _read_regular_file(troot, troot / "inner-link" / "real.md") is not None:
                errors.append("symlink test failed: a path through a linked directory inside the root was read")
            if _read_regular_file(troot, troot / "inner" / "real.md") != "inside\n":
                errors.append("symlink test failed: the same file by its real path was not read")
            if _read_regular_file(troot, troot / "clean.md") != "clean\n":
                errors.append("symlink test failed: a regular file inside the root was not read")

    # An unexpected exception during a redacted scan exits 2 with one constant
    # line, whatever path its message carries; a revealing (local) run still
    # raises, so a maintainer sees the traceback.
    with tempfile.TemporaryDirectory() as td:
        trees = []
        for name in ("first-tree-name", "second-tree-name"):
            tree = Path(td) / name
            tree.mkdir()
            (tree / f"{name}-file.md").write_text("clean\n", encoding="utf-8")
            trees.append(tree)

        def _raising_reader(root: Path, path: Path) -> str | None:
            raise RuntimeError(f"cannot read {path}")

        # scan() looks the reader up in this module's globals at call time.
        real_reader = globals()["_read_regular_file"]
        saved = {k: os.environ.get(k) for k in ("NEUTRALITY_REVEAL", "NEUTRALITY_TERMS")}
        globals()["_read_regular_file"] = _raising_reader
        try:
            os.environ["NEUTRALITY_TERMS"] = json.dumps({"substring": [secret_term]})
            os.environ["NEUTRALITY_REVEAL"] = "false"
            outs = []
            for tree in trees:
                out, err = io.StringIO(), io.StringIO()
                try:
                    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                        rc = main([str(tree)])
                except RuntimeError:
                    errors.append("scan-error test failed: a redacted run let the exception escape")
                    break
                if rc != 2:
                    errors.append(f"scan-error test: expected exit 2, got {rc}")
                outs.append((out.getvalue(), err.getvalue()))
            if len(outs) != 2 or outs[0] != outs[1] or outs[0] != ("", SCAN_ERROR + "\n"):
                errors.append(f"scan-error test failed: output is not the constant line: {outs!r}")
            os.environ["NEUTRALITY_REVEAL"] = "1"
            try:
                with contextlib.redirect_stdout(io.StringIO()):
                    main([str(trees[0])])
                errors.append("scan-error test failed: a revealing run swallowed the exception")
            except RuntimeError:
                pass
        finally:
            globals()["_read_regular_file"] = real_reader
            for k, v in saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

    # Every tracked name is scanned, however unusual: a non-ASCII character, a
    # space, a newline or a quote in a name must not hide the file from the
    # gate. Each name is the only file in its own checkout, so the gate's
    # verdict there depends on that file alone; it must match the verdict for
    # a plainly named file. git quotes all but the space without -z.
    if subprocess.run(["git", "--version"], check=False, capture_output=True).returncode == 0:
        saved = {k: os.environ.get(k) for k in ("NEUTRALITY_REVEAL", "NEUTRALITY_TERMS")}
        try:
            os.environ["NEUTRALITY_TERMS"] = json.dumps({"substring": [secret_term]})
            os.environ["NEUTRALITY_REVEAL"] = "false"
            verdicts: dict[str, tuple[int, str]] = {}
            with tempfile.TemporaryDirectory() as td:
                for i, name in enumerate(("plain.md", "café.md", "with space.md",
                                          "a\nb.md", 'q"x.md')):
                    troot = Path(td) / f"t{i}"
                    troot.mkdir()
                    try:
                        (troot / name).write_text(f"{secret_term}\n", encoding="utf-8")
                    except OSError:
                        continue  # the filesystem cannot hold this name
                    git = ["git", "-c", "user.name=t", "-c", "user.email=t@t", "-C", str(troot)]
                    subprocess.run(git + ["init", "-q"], check=True)
                    subprocess.run(git + ["add", "-A"], check=True)
                    subprocess.run(git + ["commit", "-q", "-m", "t"], check=True)
                    found = scan(troot, pattern3, (), reveal=True)
                    if found != [f"{name}:1: '{secret_term}'"]:
                        errors.append(f"tracked-name test failed: {name!r} was not scanned: {found!r}")
                    buf = io.StringIO()
                    with contextlib.redirect_stdout(buf), contextlib.redirect_stderr(buf):
                        rc = main([str(troot)])
                    verdicts[name] = (rc, buf.getvalue())
            expected = verdicts.get("plain.md")
            if expected is None or expected[0] != 1:
                errors.append(f"tracked-name test failed: the plain name did not fail the gate: {expected!r}")
            for name, verdict in verdicts.items():
                if verdict != expected:
                    errors.append(f"tracked-name test failed: the gate verdict for {name!r} is {verdict!r}")
        finally:
            for k, v in saved.items():
                if v is None:
                    os.environ.pop(k, None)
                else:
                    os.environ[k] = v

    # An unset secret (a fork or Dependabot pull request) fails closed with exit 2
    # and the one sentence that says what to do.
    prior = os.environ.pop("NEUTRALITY_TERMS", None)
    try:
        buf = io.StringIO()
        with contextlib.redirect_stderr(buf):
            try:
                _load_config()
                code = 0
            except SystemExit as exc:
                code = exc.code
        out = buf.getvalue()
        if code != 2 or "cannot run without the term list" not in out \
                or "branch of this repository" not in out or "pull_request_target" in out:
            errors.append(f"missing-secret test failed: exit {code!r}, stderr {out!r}")
    finally:
        if prior is not None:
            os.environ["NEUTRALITY_TERMS"] = prior

    _run_deps_self_tests(errors)

    if errors:
        print("NEUTRALITY SELF-TEST FAILURES:")
        for e in errors:
            print(f"  {e}")
        raise SystemExit(1)

    print("neutrality self-test: OK (span-based allow-phrase exemption; no links followed; "
          "constant error exit; every tracked name scanned; redacted by default; "
          "missing secret fails closed; dependency allowlist)")


def main(argv: list[str] | None = None) -> int:
    argv = sys.argv[1:] if argv is None else argv

    if argv and argv[0] == "--self-test":
        _run_self_tests()
        return 0

    if argv and argv[0] == "--deps":
        return _deps_main(argv[1:])

    root = Path(argv[0]) if argv else Path(".")
    pattern, allow = _load_config()
    reveal = _reveal_matches()
    try:
        offenders = scan(root, pattern, allow, reveal=reveal)
    except Exception:
        if reveal:
            raise
        # A traceback or exception message can carry a path the pull request
        # chose; the redacted mode's output must not vary with the input.
        print(SCAN_ERROR, file=sys.stderr)
        return 2
    if offenders:
        if not reveal:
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
