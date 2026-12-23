#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Run a published agent-action-capsule over its Bundle vectors with this
checkout's ``cll``, and compare every verdict with a released ``cll``'s.

    check_aac_bundles.py <agent-action-capsule>/vectors/bundle --write FILE
    check_aac_bundles.py <agent-action-capsule>/vectors/bundle --compare FILE

Published agent-action-capsule releases require checkpointed-local-log with no
upper bound and call its verifiers without naming a leaf format, so a new
release of this library must keep their answers. ``--write`` records the strict
verdict of every Bundle in the vectors with the ``cll`` installed, and
``--compare`` requires the same verdict for each with the one installed now.
Many vectors are negative cases, so both accepts and refusals are compared.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

# The Bundles in the vectors of the commit the workflow checks out: a walk that
# finds fewer must not pass.
TOTAL = 393


def bundles(value):
    if isinstance(value, dict):
        if value.get("bundle_kind") == "evidence-bundle/v2":
            yield value
            return
        value = list(value.values())
    if isinstance(value, list):
        for item in value:
            yield from bundles(item)


def verdicts(root: Path) -> dict:
    """``<vector file>#<n>`` to the verdict of the Bundle there."""
    from agent_action_capsule.bundle import verify_bundle

    found = {}
    for path in sorted(root.rglob("*.json")):
        for n, item in enumerate(bundles(json.loads(path.read_text(encoding="utf-8")))):
            try:
                verdict = "verifies" if verify_bundle(item, strict=True).ok else "refused"
            except Exception as error:  # a vector the verifier refuses by raising
                verdict = f"raises {type(error).__name__}"
            found[f"{path.relative_to(root).as_posix()}#{n}"] = verdict
    return found


def main(argv: list) -> int:
    if len(argv) != 3 or argv[1] not in ("--write", "--compare"):
        print(__doc__, file=sys.stderr)
        return 2
    root, mode, record = Path(argv[0]), argv[1], Path(argv[2])
    import cll
    from agent_action_capsule import __file__ as capsule_file

    print(f"agent_action_capsule: {capsule_file}\ncll: {cll.__file__}")
    found = verdicts(root)
    accepted = sum(v == "verifies" for v in found.values())
    print(f"{accepted} of {len(found)} Bundles verify")
    if len(found) != TOTAL or not accepted:
        print(f"expected {TOTAL} Bundles, some of which verify", file=sys.stderr)
        return 1
    if mode == "--write":
        record.write_text(json.dumps(found, indent=1, sort_keys=True), encoding="utf-8")
        return 0
    before = json.loads(record.read_text(encoding="utf-8"))
    changed = sorted(k for k in before.keys() | found.keys() if before.get(k) != found.get(k))
    for key in changed:
        print(f"{key}: {before.get(key)} -> {found.get(key)}", file=sys.stderr)
    return 1 if changed else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
