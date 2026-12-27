# SPDX-License-Identifier: Apache-2.0
"""Shared relational logic for the SQLite and MySQL backends.

docs/backend-contract.md ("Relational schema") fixes the tables, the JSON
each column holds and the access pattern; this module holds what the two
dialects share. It imports no database driver: each backend passes a cursor
whose ``execute`` takes ``?`` placeholders (MySQL's adapter rewrites them).
"""
from __future__ import annotations

import json
from contextlib import contextmanager
from typing import Any, Callable, Iterator

from . import (
    ENTRY_BYTES,
    IDEMPOTENT,
    INSERTED,
    MAX_PORTABLE_INTEGER,
    AppendInput,
    AppendResult,
    CllState,
    ContentionError,
    CorruptError,
    Entry,
    InvalidError,
    NotFoundError,
    UnsupportedError,
    WitnessState,
)
from .engine import (
    NEWER_LEAF_FORMAT,
    apply_cll,
    apply_witness,
    binary,
    check_append,
    check_expected_attempts,
    check_pending,
    check_pending_for,
    check_scan,
    check_value,
    check_witness_key,
    pending,
    validate_state,
    validate_witness,
    witness_key,
    in_newer_leaf_format,
)
from .wire import (
    dumps,
    encode_bytes,
    format_time,
    parse_time,
    state_from_wire,
    state_to_wire,
    witness_from_wire,
    witness_to_wire,
)

class DatabaseIdentity(tuple):
    """What a SQL module's ``database_identity`` returns. It compares and
    hashes as a tuple; ``repr`` and ``str`` hide the path or server it holds,
    so it does not reach a log or an error message by accident."""

    __slots__ = ()

    def __new__(cls, *parts: str | bytes) -> "DatabaseIdentity":
        # A caller's connection may return text as bytes: ASCII, as queried.
        return super().__new__(cls, (p.decode() if isinstance(p, bytes) else p for p in parts))

    def __repr__(self) -> str:
        return "DatabaseIdentity(...)"


def refuse_sha384_log(cursor: Any, log_id: str, table_exists: Callable[[str], bool], placeholder: str = "?") -> None:
    """Refuse a log that lives in the ``cll384_*`` tables (an MMR_SHA384 log),
    which this library cannot handle: ``unsupported``, naming the hash. Reads
    only, and only when ``cll384_meta`` exists, so a SHA-256 database gains
    nothing. A log ID present in ``cll_meta`` is the SHA-256 log, as before."""
    if not table_exists("cll384_meta"):
        return
    if table_exists("cll_meta"):
        cursor.execute(f"SELECT 1 FROM cll_meta WHERE log_id={placeholder}", (log_id,))
        if cursor.fetchone() is not None:
            return
    cursor.execute(f"SELECT 1 FROM cll384_meta WHERE log_id={placeholder}", (log_id,))
    if cursor.fetchone() is not None:
        raise UnsupportedError(f"log hash 'sha384': log {log_id!r} is an MMR_SHA384 log, which this library cannot handle")


def metadata(state: CllState, leaf: str | None = None, hide_size: bool = False) -> bytes:
    """``cll_meta.state``: the state JSON with empty nodes and witnesses, and
    last the leaf format of a marked log. ``hide_size`` stores the size as
    ``leafSize``: every earlier release requires ``size``, so it cannot load
    the state and writes no leaf and no checkpoint."""
    wire = state_to_wire(CllState(
        size=state.size,
        indexed_seq=state.indexed_seq,
        first_pending_at=state.first_pending_at,
        checkpoint=state.checkpoint,
    ))
    if hide_size:
        wire = {("leafSize" if key == "size" else key): value for key, value in wire.items()}
    if leaf is not None:
        wire["leaf"] = leaf
    return dumps(wire)


def _json(raw: Any, what: str) -> Any:
    try:
        if isinstance(raw, (bytes, bytearray, memoryview)):
            raw = bytes(raw).decode("utf-8")
        return json.loads(raw)
    except (UnicodeDecodeError, ValueError, TypeError) as exc:
        raise CorruptError(f"decode {what}") from exc


def entry_from_row(seq: Any, value: Any, appended_at: Any) -> Entry:
    if not isinstance(seq, int) or not 0 < seq <= MAX_PORTABLE_INTEGER:
        raise CorruptError("stored entry is invalid")
    value = binary(value)
    if value is None or len(value) != ENTRY_BYTES:
        raise CorruptError("stored entry is invalid")
    return Entry(seq, value, parse_time(appended_at))


def witness_from_row(witness_id: Any, checkpoint_size: Any, attempts: Any, encoded: Any) -> WitnessState:
    """A witness row whose JSON must agree with its indexed columns."""
    wire = _json(encoded, "witness row")
    if (
        not isinstance(wire, dict)
        or wire.get("witnessId") != witness_id
        or wire.get("checkpointSize") != checkpoint_size
        or wire.get("attempts") != attempts
    ):
        raise CorruptError("witness index disagrees with JSON")
    return validate_witness(witness_from_wire(wire), CorruptError)


def validate_entries(cursor: Any, log_id: str, width_function: str, width: str | None = None) -> None:
    """Dense entries from 1 with valid widths and times. ``width`` replaces the
    expression measuring ``value``, for a database where ``width_function``
    alone would accept a value of the wrong type."""
    cursor.execute(
        f"SELECT seq,{width or f'{width_function}(value)'},appended_at FROM cll_entries WHERE log_id=? ORDER BY seq",
        (log_id,),
    )
    expected = 1
    for seq, width, appended_at in cursor.fetchall():
        if seq != expected or seq > MAX_PORTABLE_INTEGER or width != ENTRY_BYTES:
            raise CorruptError("stored entries are not dense and valid")
        parse_time(appended_at)
        expected += 1


def load_witnesses(cursor: Any, log_id: str, witness_id: str | None = None) -> tuple:
    """All witness rows of the log, or only ``witness_id``'s (primary-key range)."""
    if witness_id is None:
        cursor.execute(
            "SELECT witness_id,checkpoint_size,attempts,witness FROM cll_witnesses WHERE log_id=? "
            "ORDER BY checkpoint_size,witness_id",
            (log_id,),
        )
    else:
        cursor.execute(
            "SELECT witness_id,checkpoint_size,attempts,witness FROM cll_witnesses WHERE log_id=? AND witness_id=? "
            "ORDER BY checkpoint_size,witness_id",
            (log_id, witness_id),
        )
    # A MySQL column that compares without case also matches other spellings.
    rows = tuple(witness_from_row(*row) for row in cursor.fetchall() if witness_id is None or row[0] == witness_id)
    keys = {witness_key(row.witness_id, row.checkpoint_size) for row in rows}
    if len(keys) != len(rows):
        raise CorruptError("duplicate witness key")
    return rows


def load_state(cursor: Any, log_id: str, for_update: bool = False) -> CllState:
    cursor.execute("SELECT state FROM cll_meta WHERE log_id=?" + (" FOR UPDATE" if for_update else ""), (log_id,))
    row = cursor.fetchone()
    if row is None:
        raise CorruptError("missing CLL metadata")
    wire = _json(row[0], "CLL metadata")
    if not isinstance(wire, dict):
        raise CorruptError("CLL metadata is not an object")
    cursor.execute("SELECT position,node FROM cll_nodes WHERE log_id=? ORDER BY position", (log_id,))
    nodes = []
    for position, node in cursor.fetchall():
        if position != len(nodes):
            raise CorruptError("stored node positions are not dense")
        # bytes(5) would be five zero bytes: require a real 32-byte buffer.
        node = binary(node)
        if node is None or len(node) != ENTRY_BYTES:
            raise CorruptError("stored node is not 32 bytes")
        nodes.append(encode_bytes(node))
    wire = dict(wire)
    if "leafSize" in wire:
        if "size" in wire or wire.get("leaf") != NEWER_LEAF_FORMAT or wire["leafSize"] is None:
            raise CorruptError("stored CLL size is ambiguous")
        wire["size"] = wire.pop("leafSize")
    wire["nodes"] = nodes
    wire["witnesses"] = []
    state = state_from_wire(wire)
    state = CllState(
        size=state.size,
        nodes=state.nodes,
        indexed_seq=state.indexed_seq,
        first_pending_at=state.first_pending_at,
        checkpoint=state.checkpoint,
        witnesses=load_witnesses(cursor, log_id),
    )
    return validate_state(state, CorruptError)


# A backend's own check of an identity's stored rows, run before the lookup.
BeforeLookup = Callable[[Any, str, bytes], None]
GuardLeaf = Callable[[Any], None]


def append(cursor: Any, log_id: str, input: AppendInput, lock: bool = False,
           before_lookup: BeforeLookup | None = None) -> AppendResult:
    """Append under the caller's write transaction. ``lock`` first takes the
    log's ``cll_meta`` row lock (MySQL), after validating ``input``."""
    value, appended_at = check_append(input)
    if lock:
        cursor.execute("SELECT state FROM cll_meta WHERE log_id=? FOR UPDATE", (log_id,))
        if cursor.fetchone() is None:
            raise CorruptError("missing CLL metadata")
    found = _find_entry(cursor, log_id, value, before_lookup)
    if found is not None:
        return AppendResult(found, IDEMPOTENT)
    seq = entry_count(cursor, log_id) + 1
    if seq > MAX_PORTABLE_INTEGER:
        raise InvalidError("entry sequence exceeds the portable range")
    cursor.execute(
        "INSERT INTO cll_entries(log_id,seq,value,appended_at) VALUES(?,?,?,?)",
        (log_id, seq, value, format_time(appended_at)),
    )
    return AppendResult(Entry(seq, value, appended_at), INSERTED)


def _find_entry(cursor: Any, log_id: str, value: bytes, before_lookup: BeforeLookup | None) -> Entry | None:
    if before_lookup is not None:
        before_lookup(cursor, log_id, value)
    cursor.execute("SELECT seq,value,appended_at FROM cll_entries WHERE log_id=? AND value=?", (log_id, value))
    row = cursor.fetchone()
    return None if row is None else entry_from_row(*row)


def get_entry(cursor: Any, log_id: str, value: bytes, before_lookup: BeforeLookup | None = None) -> Entry:
    found = _find_entry(cursor, log_id, check_value(value), before_lookup)
    if found is None:
        raise NotFoundError("entry not found")
    return found


def entry_count(cursor: Any, log_id: str) -> int:
    """Sequences are dense, so the last one is the count, and the primary key
    answers it without a scan."""
    cursor.execute("SELECT MAX(seq) FROM cll_entries WHERE log_id=?", (log_id,))
    maximum = cursor.fetchone()[0]
    if maximum is None:
        return 0
    if not isinstance(maximum, int) or not 0 < maximum <= MAX_PORTABLE_INTEGER:
        raise CorruptError("stored entry sequence is outside the portable range")
    return maximum


def scan_entries(cursor: Any, log_id: str, after_seq: int, limit: int) -> list:
    check_scan(after_seq, limit)
    cursor.execute(
        "SELECT seq,value,appended_at FROM cll_entries WHERE log_id=? AND seq>? ORDER BY seq LIMIT ?",
        (log_id, after_seq, limit),
    )
    return [entry_from_row(*row) for row in cursor.fetchall()]


def commit_cll(cursor: Any, log_id: str, expected_size: int, expected_checkpoint: bytes | None, next: CllState,
               for_update: bool, guard_leaf: GuardLeaf | None = None) -> None:
    """Compare-and-set under the caller's write transaction. Inserts only new
    nodes and new witness rows. A log in the newer leaf format is marked so
    that earlier releases cannot write it: by ``guard_leaf``, which makes the
    database refuse them, called before the state is stored, or else by
    hiding the size from them."""
    current = load_state(cursor, log_id, for_update)
    updated = apply_cll(current, expected_size, expected_checkpoint, next)
    leaf = None
    if updated.nodes:
        cursor.execute("SELECT value FROM cll_entries WHERE log_id=? AND seq=1", (log_id,))
        row = cursor.fetchone()
        if row is not None and in_newer_leaf_format(updated.nodes, binary(row[0])):
            if guard_leaf is not None:
                guard_leaf(cursor)
            leaf = NEWER_LEAF_FORMAT
    state = metadata(updated, leaf, hide_size=leaf is not None and guard_leaf is None)
    cursor.execute("UPDATE cll_meta SET state=? WHERE log_id=?", (state, log_id))
    for position in range(len(current.nodes), len(updated.nodes)):
        cursor.execute(
            "INSERT INTO cll_nodes(log_id,position,node) VALUES(?,?,?)", (log_id, position, updated.nodes[position])
        )
    for row in updated.witnesses[len(current.witnesses):]:
        cursor.execute(
            "INSERT INTO cll_witnesses(log_id,witness_id,checkpoint_size,attempts,witness) VALUES(?,?,?,?,?)",
            (log_id, row.witness_id, str(row.checkpoint_size), row.attempts, dumps(witness_to_wire(row))),
        )


def pending_witnesses(cursor: Any, log_id: str, now: Any, limit: int) -> list:
    now = check_pending(now, limit)
    return pending(load_witnesses(cursor, log_id), now, limit)


def pending_witnesses_for(cursor: Any, log_id: str, witness_id: str, now: Any, limit: int) -> list:
    now = check_pending_for(witness_id, now, limit)
    return pending(load_witnesses(cursor, log_id, witness_id), now, limit, witness_id)


def get_witness(cursor: Any, log_id: str, witness_id: str, checkpoint_size: int) -> WitnessState | None:
    check_witness_key(witness_id, checkpoint_size)
    cursor.execute(
        "SELECT witness_id,checkpoint_size,attempts,witness FROM cll_witnesses "
        "WHERE log_id=? AND witness_id=? AND checkpoint_size=?",
        (log_id, witness_id, str(checkpoint_size)),
    )
    row = cursor.fetchone()
    return None if row is None or row[0] != witness_id else witness_from_row(*row)


def commit_witness(cursor: Any, log_id: str, expected_attempts: int, next: WitnessState) -> None:
    """Witness compare-and-set: the ``attempts`` predicate on the UPDATE is the
    lock, so it needs no ``cll_meta`` row lock."""
    next = validate_witness(next)
    check_expected_attempts(expected_attempts)
    current = get_witness(cursor, log_id, next.witness_id, next.checkpoint_size)
    if current is None:
        raise ContentionError("witness state changed")
    _, updated = apply_witness([current], expected_attempts, next)
    cursor.execute(
        "UPDATE cll_witnesses SET attempts=?,witness=? "
        "WHERE log_id=? AND witness_id=? AND checkpoint_size=? AND attempts=?",
        (updated.attempts, dumps(witness_to_wire(updated)), log_id, updated.witness_id,
         str(updated.checkpoint_size), expected_attempts),
    )
    if cursor.rowcount != 1:
        raise ContentionError("witness compare-and-set failed")


class Transaction:
    """The contract's transaction capability: one database transaction that
    holds the log's write lock. A backend's ``transaction()`` begins and ends
    it. ``connection`` is the DB-API connection it runs on, for the caller's
    own writes to the same database; never commit or roll it back.

    After a failed operation the transaction can only roll back."""

    def __init__(self, connection: Any, log_id: str, cursor: Callable[[], Any], active: Callable[[], bool],
                 for_update: bool, before_lookup: BeforeLookup | None = None,
                 guard_leaf: GuardLeaf | None = None) -> None:
        self.connection = connection
        self._before_lookup = before_lookup
        self._guard_leaf = guard_leaf
        self._log_id = log_id
        self._cursor = cursor
        self._active = active
        self._for_update = for_update
        self._failed = False
        self._ended = False

    def append(self, input: AppendInput) -> AppendResult:
        with self._operation() as cursor:
            return append(cursor, self._log_id, input, before_lookup=self._before_lookup)

    def commit_cll(self, expected_size: int, expected_checkpoint: bytes | None, next: CllState) -> None:
        with self._operation() as cursor:
            commit_cll(cursor, self._log_id, expected_size, expected_checkpoint, next, self._for_update,
                       self._guard_leaf)

    def check(self) -> None:
        """Raise unless the transaction can still commit."""
        if self._ended:
            raise InvalidError("the transaction has ended")
        if self._failed:
            raise InvalidError("an operation failed; the transaction can only roll back")
        # A database may end a transaction on its own (a deadlock victim, for
        # one). Writing on would then commit each statement by itself.
        if not self._active():
            self._failed = True
            raise ContentionError("the database already ended the transaction")

    def end(self) -> None:
        self._ended = True

    @contextmanager
    def _operation(self) -> Iterator[Any]:
        try:
            self.check()
            with self._cursor() as cursor:
                yield cursor
        except BaseException:
            self._failed = True
            raise
