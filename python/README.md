# Python Checkpointed Local Log

```sh
pip install checkpointed-local-log
```

The installed package is `cll`, including `checkpoint`, `ledger`, `log`,
`revocation` and `signing`; the command is `cll`. The
[repository README](https://github.com/action-state-group/checkpointed-local-log#quickstart-python)
has a quickstart that appends records, signs a checkpoint, and verifies an
inclusion proof. The draft is
[draft-mih-scitt-checkpointed-local-log](https://datatracker.ietf.org/doc/draft-mih-scitt-checkpointed-local-log/),
an individual Internet-Draft.

To develop, install from a clone with `pip install -e "./python[dev,mysql]"`
from the repository root, and run the tests in `python/` with
`uv run --extra dev --extra mysql pytest`. The MySQL tests run only when
`CLL_MYSQL_URL` names a server; see
[CONTRIBUTING.md](https://github.com/action-state-group/checkpointed-local-log/blob/main/CONTRIBUTING.md).

## Decoding untrusted CBOR

`cll.cbor.loads` decodes one CBOR data item like `cbor2.loads`, but refuses a
map whose keys are distinct in CBOR and equal in Python, such as `1` and
`true` or `0` and `false`, at any depth. `cbor2.loads` would keep only the
later entry. `verify_checkpoint_cose_offline` decodes every map it is handed
this way.

This departs from draft-mih-scitt-checkpointed-local-log-01, Section 3, in one
respect. Claims the verifier does not understand are refused when two of
their keys are such a pair, when a key holds a string-reference or
value-sharing tag (25, 28, 29, 256), or when a map inside one of them has such
keys, although the draft says verifiers MUST ignore claims they do not
understand. Go also refuses that statement, and more broadly: it refuses any
claim it does not define, which departs from the same sentence
([#99](https://github.com/action-state-group/checkpointed-local-log/issues/99)).

## CLL storage backends

`cll.log` implements the [CLL backend contract](https://github.com/action-state-group/checkpointed-local-log/blob/main/docs/backend-contract.md)
shared with Go, TypeScript and Rust: the `EntrySource`, `EntryStore`,
`CheckpointStateStore`, `WitnessStateStore`, `CheckpointStore` and `Backend`
protocols, their values and error classes, and four backends.

| Module | Backend | Lifecycle |
|---|---|---|
| `cll.log.memory` | `MemoryStore`, in process | constructor |
| `cll.log.jsonl` | JSONL v4 journal, single writer (POSIX `flock`) | `init(path)`, `open(path)` |
| `cll.log.sqlite` | shared SQLite schema, stdlib `sqlite3` | `init(path, log_id)`, `open(path, log_id)`; Python-only extensions `open_read_only(path, log_id)` and `append_in_transaction(connection, log_id, input)` ([contract notes](https://github.com/action-state-group/checkpointed-local-log/blob/main/docs/backend-contract.md#python-sqlite-extension-non-normative)) |
| `cll.log.mysql` | shared MySQL 8 schema, PyMySQL | `init(url, log_id)`, `open(url, log_id)` |

```python
from datetime import datetime, timezone
from cll.log import AppendInput, jsonl

jsonl.init("cll.jsonl")
store = jsonl.open("cll.jsonl")
result = store.append(AppendInput(bytes(32), datetime.now(timezone.utc)))
store.close()
```

The JSONL, SQLite and MySQL formats interoperate with Go and TypeScript: a log
any of them writes opens, continues and verifies in the others. The MySQL
backend needs the `mysql` extra (`pip install "checkpointed-local-log[mysql]"`); its target is a
`mysql://user:password@host:port/database` URL. Importing `cll` or `cll.log`
loads no database driver.

`cll.log.conformance` runs the shared conformance vectors against any backend,
including your own; see its module docstring. `cll.log.ledger` puts the
Python-specific `LedgerStore` behind `EntryStore` (without bare-identity
append) and any `LogSource` behind `EntrySource`.

The MySQL tests read `CLL_MYSQL_URL` and skip when it is unset, except under
CI, where they fail.

The authoritative specification and shared vectors live at the repository root.
See the [repository README](https://github.com/action-state-group/checkpointed-local-log#readme) for API and trust boundaries.
