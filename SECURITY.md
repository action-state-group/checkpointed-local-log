<!-- SPDX-License-Identifier: Apache-2.0 -->
# Security policy

## Reporting a vulnerability

Report suspected vulnerabilities **privately**, preferably through GitHub:

1. **GitHub:** use *Security → Report a vulnerability* on this repository
   ([the private reporting form](https://github.com/action-state-group/checkpointed-local-log/security/advisories/new)).
2. **Email:** security@actionstate.ai, with `[checkpointed-local-log security]`
   in the subject.

Put no detail of a suspected vulnerability in a public issue, pull request
or discussion. A maintainer acknowledges each report as soon as they can.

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
