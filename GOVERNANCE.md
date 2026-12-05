<!-- SPDX-License-Identifier: Apache-2.0 -->
# Governance

This repository carries **`draft-mih-scitt-checkpointed-local-log`**, an
individual IETF Internet-Draft, together with its implementations and
conformance vectors. The draft is not a Working Group document and not an
RFC. This file states how the repository is run.

## Roles

- **Contributors**: anyone who opens an issue or a pull request. Contributions
  are made under the Developer Certificate of Origin; there is no CLA.
- **Maintainers**: review and merge changes, run releases, and look after the
  repository. Contributors from any organization can become maintainers
  through sustained, good-quality contribution and review; existing
  maintainers extend the invitation.
- **Authors**: the authors named in the Internet-Draft. Authorship is an IETF
  matter under BCP 78 and BCP 79, and this file neither confers nor removes
  it.

## How changes are made

Changes are made by pull request, in public.

- A maintainer merges a pull request once its required CI checks pass and
  every review and approval it needs is complete, including the reviews
  below. A release branch also runs the nightly workflows listed in
  RELEASING.md.
- A change to `spec/` or to any `*-vectors/` directory needs at least one
  review before it merges. A vector change needs every implementation to
  agree, and lands with each of them passing it.
- A Python, TypeScript or Rust release is a reviewed version-bump pull
  request, which also needs at least one review; a Go release is a `go/v*`
  tag that an admin pushes. See [RELEASING.md](RELEASING.md).
- Where maintainers disagree, the discussion is resolved in the issue or pull
  request, and the reasoning is recorded there.

## The Internet-Draft

Repository merges do not submit anything to the IETF. Each new revision is
submitted to the Datatracker by its authors. The draft's standing, including
any Working Group adoption, is decided through the IETF process, not by this
repository.

## Code of Conduct

Everyone taking part follows the [Code of Conduct](CODE_OF_CONDUCT.md).

## Licensing

Implementation code is Apache-2.0. The specification text in `spec/` is under
the Revised BSD License and governed by BCP 78 and the IETF Trust's Legal
Provisions. See the README's License section for file-specific notices.
