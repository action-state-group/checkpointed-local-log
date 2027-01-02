<!-- SPDX-License-Identifier: Apache-2.0 -->
# AGENTS.md

How a coding agent builds, tests and changes this repository: the
Checkpointed Local Log Internet-Draft (`spec/`), its Python, Rust, Go and
TypeScript implementations, and the conformance vectors they share.
[CONTRIBUTING.md](CONTRIBUTING.md) is the contributor guide (ground rules,
the DCO sign-off, commit style, pull request rules, and each language's
commands); read it first. This file adds what an agent needs on top of it.

## Layout

| Directory | Package | Needs |
|---|---|---|
| `python/` | PyPI `checkpointed-local-log`, import `cll` | Python 3.9 or later |
| `rust/checkpointed-local-log/` | crate `checkpointed-local-log`, library `cll` | Rust stable (rustfmt, clippy), Python with `./python[dev]` installed |
| `go/` | `github.com/action-state-group/checkpointed-local-log/go` | the Go version `go/go.mod` names |
| `ts/` | npm `@action-state-group/cll` | Node.js 22.18+, 24.11+ or 26+ (to build), Docker |
| `spec/` | the Internet-Draft source | kramdown-rfc 1.7.43, xml2rfc 3.34.1 |
| `zk/` | the zero-knowledge proof over a log interval; three unpublished crates | Rust stable, the RISC Zero toolchain (`rzup`) at the versions `zk/README.md` names, Docker |

The MySQL and PostgreSQL backend tests need a database. Go and TypeScript
start `mysql:8.4` and `postgres:17` containers themselves through
testcontainers, so they need a running Docker daemon (outside CI, Go skips
those tests without one; TypeScript fails). Python and Rust read a server
address from `CLL_MYSQL_URL` and `CLL_POSTGRES_URL` and skip those tests when
it is unset (with `CI` set, they fail).

## Build and test

The Python commands here and in CONTRIBUTING.md expect `python` to be a
virtualenv's interpreter. Make one at the repository root (any Python 3.9 or
later works for `python/`; CI and `scripts/check.sh` use 3.12) and activate
it in each shell:

```sh
python3.12 -m venv .venv
. .venv/bin/activate
```

Run each tree's commands from CONTRIBUTING.md (Developing) in its
directory. In `python/`, also run the release helper's tests:

```sh
python -m pytest -q ../.github/test_release.py
```

Cross-language checks, from the repository root (each needs the trees it
compares built first; `scripts/check.sh` does that):

- `bash .github/scripts/check_checkpoint_interop.sh`: checkpoints made by
  each implementation verify in the others.
- `bash go/scripts/check-storage-interop.sh <jsonl|sqlite|mysql|postgres>`: a
  log written by one implementation's backend reads back in the others. `mysql`
  also needs a server, `CLL_MYSQL_DSN` (Go) and `CLL_MYSQL_URL` (the others)
  pointing at it; `postgres` needs a server and `CLL_POSTGRES_URL`. Both need
  `python -m pip install -e "./python[dev,mysql,postgres]"`.

## Before you push

`scripts/check.sh` is the light check: it runs lint, vet, format and the unit
suites of the trees the branch changes (against the merge base with
`origin/main`, or since the commit `ASG_CHECK_BASE` names, when it is set to one
the branch descends from), the checkpoint interoperability script when a
library's checkpoint code changes, plus the neutrality checks. It needs only the tools those trees
use (all four toolchains for a checkpoint code change), and a running Docker daemon for their database tests (the current docker
context is used when `DOCKER_HOST` is unset).

`scripts/check.sh --full` runs everything locally, including the storage
interlock, same-revision interoperability, the research vectors, crate
packaging, TypeScript on Node.js 22, Python 3.9 and the spec build (its header
lists what it needs). Pull requests run all of these in CI, in the workflows
whose paths the change touches; `.asg-local-check` names them. Run it before a
push only when the change affects one of those checks and its path filter would
skip the job; agents run it as the comment in `.asg-local-check` says.

## Vectors and the spec

The conformance vector directories (`backend-conformance-vectors/`,
`checkpoint-conformance-vectors/`, `commitment-conformance-vectors/`,
`mmr-conformance-vectors/`, `runner-conformance-vectors/`, `cll-02-vectors/`,
`mmr-profile-vectors/`, `cll-03-signature-vectors/`, `mmr-profile-01-vectors/`,
`mmr-sha384-vectors/`, `cnsa2-log-vectors/`,
`receipt-continuity-vectors/`) are the contract the implementations test against, each for the features it
supports.
Change one only with every implementation agreeing, and regenerate and
verify it in every language in the same change. Each directory's README says
how it is made; the generated ones are checked, from the repository root
after `python -m pip install "./python[dev]"`, with:

```sh
python mmr-profile-vectors/generate.py --check
python cll-02-vectors/generate.py --check
python backend-conformance-vectors/generate.py --check
python checkpoint-conformance-vectors/generate_ed25519.py --check
python checkpoint-conformance-vectors/generate_receipts.py --check
python checkpoint-conformance-vectors/generate_outcome.py --check
python checkpoint-conformance-vectors/generate_later_form.py --check
python checkpoint-conformance-vectors/generate_encoding.py --check
python mmr-profile-01-vectors/generate.py --check
python mmr-sha384-vectors/generate.py --check
python receipt-continuity-vectors/generate.py --check
go run cll-03-signature-vectors/generate.go -check  # Go 1.27 or later
(cd go && go run ./test/cnsa2vectors -check)         # Go 1.27 or later
```

`spec/` holds each draft revision as kramdown-rfc source (`.md`) with the
`.xml` and `.txt` built from it; commit all three together. The `spec`
workflow rebuilds the gating draft (`DRAFT` in `spec/Makefile`) and fails when
the committed files still differ after build-date and generator differences are
normalized.

## Callers that follow main

Some callers build against this repository's main, so a breaking change can
stop them building. The `Callers` workflow (`callers.yml`,
`.github/scripts/check_callers.py`) tries each at its own main against the
pull request: it builds `evidence-network/loop`'s Rust step drivers and the
agent-action-capsule that `actionstate` holds, in Go and TypeScript, and has
pip resolve `capsule-evidence`'s two Python packages together with `python/`,
which catches a version bound the new version is outside (a release bump
included). It runs no caller's tests, so a change in behaviour that still
builds and resolves is not caught, and no other Python caller is. To merge a
break made on purpose, first open the caller's fixing pull request, then add
one line naming the unit and that URL to `.github/callers-broken.txt`; remove
the line once the check says the unit builds again. Locally:
`python3 .github/scripts/check_callers.py --work <dir>` (needs cargo, Go,
Node.js and network access).

## Checks that run only in CI

These need the pull request's commit range or a repository secret, so
`scripts/check.sh` runs only the parts named below.

- **DCO** (`dco.yml`): every commit carries a `Signed-off-by:` line
  (`git commit -s`) and no AI co-author trailer. See CONTRIBUTING.md.
- **Neutrality** (`neutrality.yml`, `.github/neutrality_scan.py`): fails when
  reserved vocabulary from a private term list appears in a tracked file, and
  when a manifest depends on an action-state-group repository that
  `.github/neutrality-dependencies.json` does not list.

  **A new dependency on another action-state-group repository takes two
  pull requests.** First merge one that adds the repository to the
  allowlist, then add the dependency: the check reads the allowlist from the
  base branch, so a pull request cannot allow its own new dependency.

  The dependency check needs no secret, and `scripts/check.sh` runs it
  against the allowlist at the merge base with `origin/main`, as CI compares
  with the base branch. `python3 .github/neutrality_scan.py --deps .`
  (Python 3.11 or later) checks the manifests against this checkout's
  allowlist alone, so it can pass a change that CI refuses. The scanner's own
  tests run in `scripts/check.sh` too (`--self-test`).
- **Leak lint** (`leak-lint.yml`, `.github/leak_lint.py`): fails when
  internal workflow text reaches the repository, such as an internal
  tracking id or a term from a private list. Its unit tests run in
  `python.yml` and `scripts/check.sh`.

`.github/test_gate_workflows.py` pins the shape of both term-list workflows
(their trigger, the base-commit scanner checkout, the inert `./pr` checkout,
and the term scan as the last step) and runs their fail-closed first step;
it runs in `python.yml` and `scripts/check.sh`.

The term-list checks print one fixed verdict and never the matched text.

## Rules

- A pull request that changes `spec/` or any `*-vectors/` directory, or that
  is used to cut a release tag (including one opened by **Release ·
  Prepare**), needs at least one review before merge, in addition to every
  other CI, review and approval gate; it grants no release or tag authority.
- New behavior needs tests in the same change, including error paths.
- One top-level directory per language. In `rust/`, `Cargo.toml` is the
  workspace, each crate is `rust/<crate-name>/` (here
  `rust/checkpointed-local-log/`), and all crates share `rust/Cargo.lock`.
  Add a Rust crate as another workspace member, never at `rust/` itself or
  outside it; its `.github/releases.json` entry names
  `rust/<crate-name>/Cargo.toml` and `rust/Cargo.lock`. The one exception
  is `zk/`: its own workspace with its own lockfiles (`zk/Cargo.lock`,
  `zk/methods/guest/Cargo.lock`), because the zkVM guest needs a workspace
  of its own and the RISC Zero dependency tree stays out of
  `rust/Cargo.lock`. Its crates are not published.
- Changelogs are edited directly; there are no changelog fragments. The
  root `CHANGELOG.md` records every package (new entries under
  `## Unreleased`), and the Rust crate also keeps
  `rust/checkpointed-local-log/CHANGELOG.md`.

## Releases

Follow [RELEASING.md](RELEASING.md): run **Release · Prepare**, merge its
pull request, and the **Release · Tag** workflow tags and publishes. Never
create a release tag by hand, except `go/v*`, which an admin pushes. Do not
rename `publish-python.yml`, `publish-ts.yml` or `publish-rust.yml`: the
registries' trusted publishers name them, so publishing breaks until the
registry is updated first. `.github/release.py` is an identical copy shared
with the other action-state-group repositories; change it in all of them
together.
