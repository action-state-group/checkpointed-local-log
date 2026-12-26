# SPDX-License-Identifier: Apache-2.0
"""The default leaf is the MMR profile -01 leaf; a log written with the
earlier ``cll-02`` leaf is still read in it."""
from __future__ import annotations

import dataclasses
import hashlib
import warnings
from dataclasses import dataclass, replace
from datetime import datetime, timezone

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from cll.checkpoint import core
from cll.checkpoint.bundle import Bundle, BundleError, bundle, verify_bundle_log_integrity
from cll.checkpoint.cose_wire import verify_checkpoint_cose_offline
from cll.checkpoint.emit import CheckpointRecord
from cll.checkpoint.index import MmrLedger, verify_range
from cll.checkpoint.runner import CheckpointRunner, Ed25519CheckpointSigner
from cll.checkpoint.store import MemoryNodeStore
from cll.log import AppendInput, CorruptError, InvalidError
from cll.log.memory import MemoryStore

T0 = datetime(2026, 12, 9, 12, 0, tzinfo=timezone.utc)

# draft-ietf-scitt-receipts-mmr-profile-01, Appendix A (mmr-profile-01-vectors/
# vectors.json "appendix_a"[0]): entry "content-1" at index 0, empty ts-leaf-data.
KAT_ENTRY = bytes.fromhex("1ef0ae7bbe4ce6c99ab744fe8c27582178d69c660538ef6a4b201cf5a944e17a")
KAT_LEAF0 = bytes.fromhex("60221d6ea9c3744053e7d4d82925dfef8c95e2dc23b89a19000b83a020a34823")


def _entry(n: int) -> bytes:
    return KAT_ENTRY if n == 0 else hashlib.sha256(f"entry-{n}".encode()).digest()


def _signer() -> Ed25519CheckpointSigner:
    return Ed25519CheckpointSigner(Ed25519PrivateKey.from_private_bytes(bytes([7]) * 32))


def _store(count: int, start: int = 0, store: MemoryStore | None = None) -> MemoryStore:
    store = store if store is not None else MemoryStore()
    for n in range(start, start + count):
        store.append(AppendInput(_entry(n), T0))
    return store


def _cll02_nodes(entries: list[bytes]) -> list[bytes]:
    """The nodes the code before this change wrote: sha256(0x00 || entry) leaves."""
    nodes = MemoryNodeStore()
    for entry in entries:
        core.add_leaf(nodes, hashlib.sha256(b"\x00" + entry).digest())
    return [nodes.node(p) for p in range(nodes.size())]


# -- the leaf --------------------------------------------------------------------


def test_default_leaf_is_the_profile_01_known_answer():
    assert core.DEFAULT_LEAF_FORMAT == core.LEAF_FORMAT_MMR01 == "mmr-profile-01"
    assert core.leaf_for(core.DEFAULT_LEAF_FORMAT, 0, KAT_ENTRY) == KAT_LEAF0


def test_cll02_leaf_is_the_earlier_leaf_hash():
    assert core.leaf_for(core.LEAF_FORMAT_CLL02, 7, KAT_ENTRY) == hashlib.sha256(b"\x00" + KAT_ENTRY).digest()


def test_unknown_leaf_format_is_refused():
    with pytest.raises(core.InvalidArgumentError):
        core.leaf_for("mmr-profile-02", 0, KAT_ENTRY)
    with pytest.raises(core.InvalidArgumentError):
        MmrLedger(_Ledger(), leaf_format="cll-01")
    with pytest.raises(InvalidError):
        CheckpointRunner(MemoryStore(), _signer(), "log", leaf_format="cll-01")


def test_detect_leaf_format_reads_leaf_0():
    assert core.detect_leaf_format(KAT_LEAF0, KAT_ENTRY) == core.LEAF_FORMAT_MMR01
    assert core.detect_leaf_format(core.leaf_hash(KAT_ENTRY), KAT_ENTRY) == core.LEAF_FORMAT_CLL02
    with pytest.raises(core.IntegrityError):
        core.detect_leaf_format(bytes(32), KAT_ENTRY)


# -- verifiers -------------------------------------------------------------------


def _tree(leaf_format: str, n: int = 11) -> tuple[MemoryNodeStore, list[bytes], bytes]:
    nodes = MemoryNodeStore()
    entries = [_entry(i) for i in range(n)]
    for entry in entries:
        core.add_leaf(nodes, core.leaf_for(leaf_format, nodes.size(), entry))
    root = core.root_from_peaks([nodes.node(p) for p in core.peaks(nodes.size())])
    return nodes, entries, root


@pytest.mark.parametrize("leaf_format", core.LEAF_FORMATS)
def test_inclusion_verifies_only_under_the_log_leaf_format(leaf_format):
    other = next(f for f in core.LEAF_FORMATS if f != leaf_format)
    nodes, entries, root = _tree(leaf_format)
    size = nodes.size()
    for i, entry in enumerate(entries):
        proof = core.inclusion_proof(nodes, i, size)
        assert core.verify_inclusion(root, size, i, entry, proof, leaf_format=leaf_format)
        assert not core.verify_inclusion(root, size, i, entry, proof, leaf_format=other)
    assert core.verify_inclusion(
        root, size, 0, entries[0], core.inclusion_proof(nodes, 0, size)
    ) == (leaf_format == core.LEAF_FORMAT_CLL02)
    assert not core.verify_inclusion(root, size, 0, entries[0], core.inclusion_proof(nodes, 0, size), leaf_format="x")


@pytest.mark.parametrize("leaf_format", core.LEAF_FORMATS)
def test_range_verifies_only_under_the_log_leaf_format(leaf_format):
    other = next(f for f in core.LEAF_FORMATS if f != leaf_format)
    nodes, entries, root = _tree(leaf_format)
    size = nodes.size()
    proof = core.range_proof(nodes, 2, 8, size)
    assert core.verify_range(root, size, 2, 8, entries[2:9], proof, leaf_format=leaf_format)
    assert not core.verify_range(root, size, 2, 8, entries[2:9], proof, leaf_format=other)
    assert core.verify_range(root, size, 2, 8, entries[2:9], proof) == (leaf_format == core.LEAF_FORMAT_CLL02)


# -- MmrLedger -------------------------------------------------------------------


@dataclass
class _Record:
    seq: int
    capsule_id: str


class _Ledger:
    def __init__(self) -> None:
        self.records: list[_Record] = []

    def append(self, capsule: dict, *, consequential: bool = True) -> _Record:
        record = _Record(len(self.records) + 1, capsule["id"])
        self.records.append(record)
        return record

    def scan(self, query=None):
        return iter(self.records)

    def fetch(self, capsule_id):
        return None

    def verify(self, capsule_id):
        return None

    def find_gaps(self):
        return []


@pytest.mark.parametrize("leaf_format", [None, *core.LEAF_FORMATS])
def test_mmr_ledger_appends_in_its_leaf_format(leaf_format):
    kwargs = {} if leaf_format is None else {"leaf_format": leaf_format}
    index = MmrLedger(_Ledger(), **kwargs)
    expected = leaf_format or core.DEFAULT_LEAF_FORMAT
    assert index.leaf_format == expected
    for n in range(5):
        index.append({"id": _entry(n).hex()})
    assert index.peak_hashes_at(1) == [core.leaf_for(expected, 0, KAT_ENTRY)]
    if expected == core.LEAF_FORMAT_MMR01:
        assert index.peak_hashes_at(1) == [KAT_LEAF0]
    proof = index.range_proof(1, 5)
    digests = [_entry(n) for n in range(5)]
    root = index.root_at(proof.size)
    assert verify_range(root, 1, 5, digests, proof, leaf_format=expected)
    assert not verify_range(
        root, 1, 5, digests, proof, leaf_format=next(f for f in core.LEAF_FORMATS if f != expected)
    )


# -- the checkpoint runner -------------------------------------------------------


def test_runner_default_append_writes_the_profile_01_leaf():
    store = _store(3)
    assert CheckpointRunner(store, _signer(), "log", cadence_entries=3).run_once(T0)
    state = store.load_cll()
    assert state.indexed_seq == 3
    assert state.nodes[0] == KAT_LEAF0
    nodes, _, _ = _tree(core.LEAF_FORMAT_MMR01, 3)
    assert list(state.nodes) == [nodes.node(p) for p in range(nodes.size())]


def test_a_pre_01_log_opens_keeps_its_leaf_and_verifies():
    # A log indexed and checkpointed by a runner that wrote cll-02 leaves.
    store = _store(3)
    assert CheckpointRunner(store, _signer(), "log", cadence_entries=3, leaf_format=core.LEAF_FORMAT_CLL02).run_once(T0)
    before = store.load_cll()
    assert list(before.nodes) == _cll02_nodes([_entry(n) for n in range(3)])

    # Today's runner, with no leaf-format setting, opens it and keeps going.
    _store(4, start=3, store=store)
    runner = CheckpointRunner(store, _signer(), "log", cadence_entries=4)
    assert runner.run_once(T0)
    after = store.load_cll()
    assert after.indexed_seq == 7
    assert list(after.nodes[: len(before.nodes)]) == list(before.nodes)  # nothing rewritten
    assert list(after.nodes) == _cll02_nodes([_entry(n) for n in range(7)])
    verified = verify_checkpoint_cose_offline(after.checkpoint.bytes)
    assert verified.ok, verified.errors
    assert verified.decoded.mmr_size == after.size
    assert not runner.run_once(T0)  # reloads, re-verifies the stored checkpoint, nothing due


def test_the_new_log_setting_does_not_override_an_indexed_log():
    store = _store(2)
    assert CheckpointRunner(store, _signer(), "log", cadence_entries=2).run_once(T0)
    _store(2, start=2, store=store)
    assert CheckpointRunner(store, _signer(), "log", cadence_entries=2, leaf_format=core.LEAF_FORMAT_CLL02).run_once(T0)
    nodes, _, _ = _tree(core.LEAF_FORMAT_MMR01, 4)
    assert list(store.load_cll().nodes) == [nodes.node(p) for p in range(nodes.size())]


def test_a_log_whose_leaf_0_is_neither_format_is_corrupt():
    store = _store(2)
    CheckpointRunner(store, _signer(), "log", cadence_entries=5).run_once(T0)  # indexes, not due
    state = store.load_cll()
    assert state.indexed_seq == 2 and state.checkpoint is None

    class Forged(MemoryStore):
        def load_cll(self):
            return replace(store.load_cll(), nodes=(bytes(32), *store.load_cll().nodes[1:]))

        def scan_entries(self, after_seq, limit):
            return store.scan_entries(after_seq, limit)

    with pytest.raises(CorruptError, match="leaf 0"):
        CheckpointRunner(Forged(), _signer(), "log").run_once(T0)


def test_a_missing_entry_1_is_corrupt():
    store = _store(1)
    CheckpointRunner(store, _signer(), "log", cadence_entries=5).run_once(T0)
    assert store.load_cll().indexed_seq == 1

    class NoEntries(MemoryStore):
        def load_cll(self):
            return store.load_cll()

        def scan_entries(self, after_seq, limit):
            return []

    with pytest.raises(CorruptError, match="entry 1"):
        CheckpointRunner(NoEntries(), _signer(), "log").run_once(T0)


# -- bundles ---------------------------------------------------------------------


class _JsonSigner(Ed25519CheckpointSigner):
    def sign(self, digest_hex: str) -> str:
        return self._private_key.sign(digest_hex.encode("ascii")).hex()


def _entries_with_checkpoint(leaf_format: str, n: int = 5) -> tuple[list[dict], _JsonSigner]:
    signer = _JsonSigner(Ed25519PrivateKey.from_private_bytes(bytes([9]) * 32))
    nodes, entries, root = _tree(leaf_format, n)
    cp = CheckpointRecord(
        v=1,
        kind="mmr_checkpoint",
        log_id="log",
        mmr_size=nodes.size(),
        root=root.hex(),
        prev_size=0,
        prev_root="",
        key_id=signer.key_id,
        timestamp="2026-12-09T12:00:00Z",
        signature="",
    )
    cp = dataclasses.replace(cp, signature=signer.sign(cp.digest()))
    log = [{"kind": "capsule", "capsule_id": e.hex()} for e in entries]
    log.append({"kind": "checkpoint_stamp", "checkpoint": cp.to_dict()})
    return log, signer


@pytest.mark.parametrize("leaf_format", core.LEAF_FORMATS)
def test_bundle_finds_and_records_the_log_leaf_format(leaf_format):
    log, _ = _entries_with_checkpoint(leaf_format)
    b = bundle(log, _entry(3).hex(), non_leaf_kinds=frozenset({"checkpoint_stamp"}))
    assert b.leaf_format == leaf_format
    assert b.to_dict()["leaf_format"] == leaf_format
    ok, errors = verify_bundle_log_integrity(Bundle.from_dict(b.to_dict()))
    assert ok, errors
    other = next(f for f in core.LEAF_FORMATS if f != leaf_format)
    ok, errors = verify_bundle_log_integrity(replace(b, leaf_format=other))
    assert not ok and any("inclusion" in e for e in errors)


def test_a_bundle_without_the_field_is_a_cll02_bundle():
    log, _ = _entries_with_checkpoint(core.LEAF_FORMAT_CLL02)
    d = bundle(log, _entry(1).hex(), non_leaf_kinds=frozenset({"checkpoint_stamp"})).to_dict()
    del d["leaf_format"]
    b = Bundle.from_dict(d)
    assert b.leaf_format is None and "leaf_format" not in b.to_dict()
    ok, errors = verify_bundle_log_integrity(b)
    assert ok, errors


def test_a_bundle_with_a_null_leaf_format_is_refused():
    log, _ = _entries_with_checkpoint(core.LEAF_FORMAT_CLL02)
    d = bundle(log, _entry(1).hex(), non_leaf_kinds=frozenset({"checkpoint_stamp"})).to_dict()
    d["leaf_format"] = None
    with pytest.raises(ValueError, match="leaf_format"):
        Bundle.from_dict(d)


def test_a_sha384_log_has_no_cll02_leaf():
    entry = bytes(48)
    with pytest.raises(core.InvalidArgumentError, match="no 'cll-02' leaf"):
        core.leaf_for(core.LEAF_FORMAT_CLL02, 0, entry, "sha384")
    assert core.leaf_for(core.LEAF_FORMAT_MMR01, 0, entry, "sha384") == core.positional_leaf_hash(0, b"", entry, "sha384")
    with pytest.raises(InvalidError):
        CheckpointRunner(MemoryStore(), _signer(), "log", profile="cnsa2", leaf_format=core.LEAF_FORMAT_CLL02)


def test_bundle_with_an_explicit_leaf_format_and_a_foreign_root():
    log, _ = _entries_with_checkpoint(core.LEAF_FORMAT_MMR01)
    explicit = bundle(log, _entry(2).hex(), non_leaf_kinds=frozenset({"checkpoint_stamp"}), leaf_format="cll-02")
    assert explicit.leaf_format == "cll-02"
    assert not verify_bundle_log_integrity(explicit)[0]
    log[-1]["checkpoint"]["root"] = "00" * 32
    with pytest.raises(BundleError, match="no leaf format"):
        bundle(log, _entry(2).hex(), non_leaf_kinds=frozenset({"checkpoint_stamp"}))


def test_a_bundle_with_an_unknown_leaf_format_fails():
    log, _ = _entries_with_checkpoint(core.LEAF_FORMAT_MMR01)
    b = bundle(log, _entry(2).hex(), non_leaf_kinds=frozenset({"checkpoint_stamp"}))
    ok, errors = verify_bundle_log_integrity(replace(b, leaf_format="mmr-profile-02"))
    assert not ok and any("unknown leaf_format" in e for e in errors)


def test_a_store_that_declares_nothing_gets_the_cll02_leaf():
    class Wrapper:
        def __init__(self, store):
            self._store = store

        def __getattr__(self, name):
            if name == "defaults_to_mmr01":
                raise AttributeError(name)
            return getattr(self._store, name)

    store = _store(3)
    assert CheckpointRunner(Wrapper(store), _signer(), "log", cadence_entries=3).run_once(T0)
    state = store.load_cll()
    assert list(state.nodes) == _cll02_nodes([_entry(n) for n in range(3)])


def test_the_guarded_stores_declare_the_newer_default():
    from cll.log.jsonl import JsonlStore
    from cll.log.sqlite import SqliteStore

    for store in (MemoryStore, JsonlStore, SqliteStore):
        assert store.defaults_to_mmr01 is True


@pytest.mark.parametrize("module, name", [("mysql", "MysqlStore"), ("postgres", "PostgresStore")])
def test_the_database_stores_declare_the_newer_default(module, name):
    assert getattr(pytest.importorskip(f"cll.log.{module}"), name).defaults_to_mmr01 is True


def test_guarded_metadata_hides_the_size_from_earlier_releases():
    from cll.log import CllState, sql

    state = CllState(size=3, indexed_seq=2)
    assert sql.metadata(state, "mmr-profile-01", hide_size=True) == (
        b'{"leafSize":"3","indexedSeq":"2","nodes":[],"witnesses":[],"leaf":"mmr-profile-01"}')


@pytest.mark.parametrize("stored", [
    '{"leafSize":"0","size":"0","indexedSeq":"0","leaf":"mmr-profile-01"}',
    '{"leafSize":"0","indexedSeq":"0"}',
    '{"leafSize":null,"size":"0","indexedSeq":"0"}',
    '{"leafSize":0,"indexedSeq":"0","leaf":"mmr-profile-01"}',
])
def test_an_ambiguous_stored_size_is_corrupt(stored):
    from cll.log import CorruptError, sql

    class Cursor:
        def execute(self, *_):
            pass

        def fetchone(self):
            return (stored,)

        def fetchall(self):
            return []

    with pytest.raises(CorruptError):
        sql.load_state(Cursor(), "log")


@pytest.mark.parametrize("leaf_format", core.LEAF_FORMATS)
def test_a_verify_call_naming_no_leaf_format_warns_and_keeps_its_verdict(leaf_format):
    nodes, entries, root = _tree(leaf_format)
    size = nodes.size()
    inclusion = core.inclusion_proof(nodes, 2, size)
    span = core.range_proof(nodes, 1, 3, size)
    calls = (
        ("verify_inclusion", lambda **kw: core.verify_inclusion(root, size, 2, entries[2], inclusion, **kw)),
        ("verify_range", lambda **kw: core.verify_range(root, size, 1, 3, entries[1:4], span, **kw)),
    )
    for name, call in calls:
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            expected = call(leaf_format=core.LEAF_FORMAT_CLL02)
        assert expected is (leaf_format == core.LEAF_FORMAT_CLL02)
        with pytest.warns(DeprecationWarning) as seen:
            assert call() is expected
        assert len(seen) == 1
        message = str(seen[0].message)
        assert message.startswith(name)
        assert core.LEAF_FORMAT_CLL02 in message and core.LEAF_FORMAT_MMR01 in message
        assert "requires the argument" in message
        assert seen[0].filename == __file__


def test_the_index_range_verifier_warns_once_at_its_caller():
    index = MmrLedger(_Ledger(), leaf_format=core.LEAF_FORMAT_CLL02)
    for n in range(5):
        index.append({"id": _entry(n).hex()})
    proof = index.range_proof(2, 5)
    root, digests = index.root_at(proof.size), [_entry(n) for n in range(1, 5)]
    with pytest.warns(DeprecationWarning) as seen:
        assert verify_range(root, 2, 5, digests, proof) is True
    assert len(seen) == 1 and seen[0].filename == __file__


def test_the_warning_for_a_sha384_log_recommends_its_only_format():
    with pytest.warns(DeprecationWarning) as seen:
        core.warn_unnamed_leaf_format("verify_inclusion", "sha384")
    message = str(seen[0].message)
    assert f"checked {core.LEAF_FORMAT_MMR01!r}" in message
    assert f"({core.LEAF_FORMAT_CLL02!r} is refused)" in message
