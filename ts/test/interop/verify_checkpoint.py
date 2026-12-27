"""Verify a Go or TypeScript CLL checkpoint with the Python reference."""

import pathlib
import sys

from cll.checkpoint.cose_wire import (
    EARLIER_FORM,
    verify_checkpoint_cose_offline,
    verify_earlier_form_checkpoint_cose,
)


legacy = sys.argv[1:2] == ["--legacy"]
args = sys.argv[2:] if legacy else sys.argv[1:]
if len(args) != 1:
    raise SystemExit("usage: verify_checkpoint.py [--legacy] <checkpoint.cose>")

statement = pathlib.Path(args[0]).read_bytes()
result = verify_checkpoint_cose_offline(statement)
if legacy:
    # The default read must refuse the earlier form; the named one accepts it.
    if result.ok or result.reason != EARLIER_FORM:
        raise SystemExit(f"Python did not name the earlier form: {result.errors}")
    result = verify_earlier_form_checkpoint_cose(statement)
if not result.ok:
    raise SystemExit(f"Python rejected checkpoint: {result.errors}")
