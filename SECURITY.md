<!-- SPDX-License-Identifier: Apache-2.0 -->
# Security policy

## Reporting a vulnerability

Report suspected vulnerabilities **privately**, through GitHub's private
vulnerability reporting: on this repository, open **Security → Report a
vulnerability**. Please do not open a public issue for a suspected
vulnerability. If that form is not available, open an issue that asks for a
private contact and leave out every detail of the problem.

## Scope

- The `cll` Python package, the `checkpointed-local-log` Rust crate, the Go
  module and the `@action-state-group/cll` npm package.
- The conformance vectors: a vector that should fail verification but passes,
  or the reverse, is in scope.

The highest-priority class is a verification bypass: an inclusion,
consistency or range proof, a checkpoint signature, or a witness receipt that
verifies when it should not. Parser resource exhaustion and storage
corruption that a verifier accepts are also in scope.

## Specification issues

Ambiguities or errors in the Internet-Draft are not vulnerabilities. Raise
them as public issues, or on the IETF SCITT mailing list.

## Supported versions

The latest released version of each package receives security fixes.
