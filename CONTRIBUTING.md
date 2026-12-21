<!-- SPDX-License-Identifier: Apache-2.0 -->
# Contributing to checkpointed-local-log

This repository holds the Checkpointed Local Log Internet-Draft (`spec/`), its
Python, Rust, Go and TypeScript implementations, and the conformance vectors
they share. Issues and pull requests are welcome.

## Ground rules

1. **A content-agnostic substrate.** `cll.log`, `cll.checkpoint` and the Go,
   TypeScript and Rust implementations store fixed-width digests (32 bytes, or 48 for an MMR_SHA384 log in Go and Rust) and never
   interpret record bodies. Keep them that way: code that understands one
   record format belongs in the package that defines it. The Python ledger
   layer (`cll.ledger`) is the exception today; it verifies Agent Action
   Capsules.
2. **The vectors are the contract.** The `*-vectors/` directories are shared
   by every implementation. Change them only when all implementations agree,
   and regenerate and verify them in every language in the same change.
3. **Tests with every change.** New behavior needs tests in the same pull
   request, including error paths. A change to a verification path needs a
   negative test: an input that must be rejected, and is.
4. **Standards honesty.** The draft is an individual Internet-Draft, not a
   Working Group document and not an RFC. Do not describe it otherwise, and
   use "proves" only for what a check proves: inclusion, consistency, or a
   signature.

## Developer Certificate of Origin

Every commit must be signed off under the
[Developer Certificate of Origin 1.1](https://developercertificate.org/),
certifying that you have the right to submit it under the repository's
licenses:

```sh
git commit -s -m "fix(python): describe the change"
```

Commit messages use [Conventional Commits](https://www.conventionalcommits.org/).
There is no CLA. The `dco` check rejects an unsigned commit, and a commit
with an AI co-author trailer (`Co-authored-by:` naming a tool or bot).

## Developing

Run each language's commands from its directory:

```sh
# python/  (Python 3.9 compatible)
python -m pip install -e ".[dev,mysql,postgres]"
python -m ruff check .
python -m pytest -q

# rust/
cargo fmt --all -- --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-features

# go/
go vet ./...
go test ./...
go test -race ./...

# ts/
npm ci
CLL_ROOT=.. npm run check
npm run build
```

Prerequisites the commands above assume:

- **Python:** the `mysql` extra installs the MySQL driver the tests import.
  The MySQL tests themselves run only when `CLL_MYSQL_URL` names a MySQL 8
  server (`mysql://user:password@host:port/database`); without it they are
  skipped (with `CI` set, they fail). Some Python and Rust MySQL tests create and drop their own
  databases, so the user needs those privileges.
- **PostgreSQL:** the Python `postgres` extra installs its driver. The Python
  and Rust PostgreSQL tests run only when `CLL_POSTGRES_URL` names a server
  (`postgresql://user:password@host:port/database`, with a user that can create
  databases) and are skipped without it (with `CI` set, they fail). The Go and TypeScript ones start a
  PostgreSQL 17 container.
- **Rust:** `--all-features` includes an interoperability test that runs
  `python3 checkpoint-conformance-vectors/reference_verifier.py`, so `python3`
  on your `PATH` needs the Python package installed as above.
- **TypeScript:** `npm run check` starts MySQL 8 and PostgreSQL 17 containers
  for its database tests, so it needs a running Docker daemon.

`scripts/check.sh` checks the trees your branch changes, and
`scripts/check.sh --full` runs everything; its header lists what it needs. Pull
requests run the full set in the workflows whose paths the change touches.

## Pull requests

- One concern per pull request.
- A pull request that changes `spec/` or any `*-vectors/` directory, or that
  prepares a release, needs at least one review before it merges.
- New source files start with an `SPDX-License-Identifier` line matching the
  directory's license (see the README's License section).
- Releases follow [RELEASING.md](RELEASING.md). Python, TypeScript and Rust
  tags are created by the release workflow, never by hand; a Go release is a
  `go/v*` tag that an admin pushes.

## Security

Do not open a public issue for a suspected vulnerability. See
[SECURITY.md](SECURITY.md).

## License

Contributions are licensed as the files they change are: Apache-2.0 for
implementation code, and the Revised BSD License, under BCP 78, for the
specification text in `spec/`.
