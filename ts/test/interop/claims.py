# SPDX-License-Identifier: Apache-2.0
"""Write the signed claims (the COSE_Sign1 payload) of a checkpoint to a file.

The Python writer orders the protected header's map differently from the Go,
Rust and TypeScript ones, so the interop check compares the four writers'
claims byte for byte and the three others' whole statements.

Usage: claims.py <checkpoint.cose> <claims.cbor>
"""

import pathlib
import sys

import cbor2

if len(sys.argv) != 3:
    raise SystemExit("usage: claims.py <checkpoint.cose> <claims.cbor>")
payload = cbor2.loads(pathlib.Path(sys.argv[1]).read_bytes()).value[2]
pathlib.Path(sys.argv[2]).write_bytes(payload)
