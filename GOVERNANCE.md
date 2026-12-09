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
  repository. Co-maintainers from other organizations are explicitly
  welcome and earn merge rights through sustained, high-quality
  contribution and review; existing maintainers extend the invitation.
  Maintainership is not tied to employer.
- **Technical Steering Committee (planned)**: as independent maintainers
  join, a lightweight Technical Steering Committee will take over
  cross-repository and cross-cutting decisions, in the standard
  Linux-Foundation-style model.
- **Authors**: the authors named in the Internet-Draft, who submit its
  revisions. This file neither confers nor removes authorship.

## Where it stands today

The repository is **stewarded by Action State Group**, which also operates
the hosted services, including the public witness, for now. This is the
current state: a single steward, structured to become neutral, not yet a
multi-party foundation. We state this plainly rather than imply a neutrality
the structure does not yet have.

## How changes are made

Changes are made by pull request and public discussion, with **lazy
consensus** among maintainers; significant changes get an issue first.
Maintainers aim for consensus; where it cannot be reached, a majority of
maintainers decides, and the reasoning is recorded in the issue or pull
request.

- A maintainer merges a pull request once its required CI checks pass and
  every review and approval it needs is complete, including the reviews
  below. Before a release pull request merges, the extra workflows listed in
  RELEASING.md are run on its branch.
- A change to `spec/` or to any `*-vectors/` directory needs at least one
  review before it merges. A vector change needs every implementation to
  agree, and lands with each of them passing it.
- A Python, TypeScript or Rust release is a reviewed version-bump pull
  request, which also needs at least one review; a Go release is a `go/v*`
  tag that an admin pushes. See [RELEASING.md](RELEASING.md).

## The Internet-Draft

Repository merges do not submit anything to the IETF. Each new revision is
submitted to the Datatracker by its authors. The draft's standing, including
any Working Group adoption, is decided through the IETF process, not by this
repository.

## The path to a neutral foundation

Donate by design: the code and the test vectors in this repository are
intended to move to a neutral foundation as the ecosystem matures. The hosted
services, including the public witness, are one operator's instance, run
by Action State Group. They are not part of that transfer, they come with no
service-level agreement, and anyone may run their own. As independent
maintainers join, decisions move to a multi-organization Technical Steering
Committee, and the home will be chosen with the community, not announced
unilaterally.

## Code of Conduct

Everyone taking part follows the [Code of Conduct](CODE_OF_CONDUCT.md).

## Licensing

Implementation code is Apache-2.0. The specification text in `spec/` is under
the Revised BSD License and governed by BCP 78 and the IETF Trust's Legal
Provisions. See the README's License section for file-specific notices.
