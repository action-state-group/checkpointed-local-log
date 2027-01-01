# SPDX-License-Identifier: Apache-2.0
"""``cll.checkpoint.witness`` -- witness delivery over a CLL backend.

A port of Go's ``witness`` package (``go/witness``): ``WitnessDeliveryRunner``
delivers the witness rows a ``CheckpointRunner`` queues, ``HttpWitnessClient``
posts a checkpoint statement to a witness's ``/checkpoints`` route, and
``ReceiptVerifier`` checks the returned receipt offline under a pinned
authority key.

A client raises ``cll.log.ContentionError`` for a failure worth retrying (a
timeout, a network error, HTTP 408, 429 or 5xx) and ``cll.log.RejectedError``
for a permanent one. The runner also retries ``OSError``, which is how
``urllib`` reports network failures, and treats any other exception, and
every verifier failure, as permanent. The exceptions are failures to check at
all, which are retried: no configured key or backend covers a statement, or the
platform SHA-256 fails (``HashFailureError``). A retryable failure ends that
witness's pass; a later row for it waits for the next pass.

A SHA-256 failure, even a single one, reaches the runner as
``HashFailureError`` (``cll.checkpoint.errors``) from the checkpoint verifier,
the key identifiers and the receipt entry hash. Only the hashes inside
scitt-cose's receipt verifier and statement parser read as a negative there:
when one of those checks fails, SHA-256 is probed, so only a failure that
persists is retried, and ``__cause__`` is the probe's error.
"""
from __future__ import annotations

import base64
import binascii
import http.client
import json
import random
import re
import threading
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import datetime, timedelta, timezone
from typing import Mapping, Protocol

from ..log import (
    MAX_MARK_NAMES,
    MAX_PORTABLE_INTEGER,
    MAX_REASON_BYTES,
    MAX_WITNESS_RESPONSE_BYTES,
    MAX_WITNESSES,
    ContentionError,
    InvalidError,
    RejectedError,
    WitnessReceipt,
    WitnessState,
    validate_identifier,
)
from ..log.wire import normalize_time
from .errors import HashFailureError, sha256
from .cose_wire import CLL_CHECKPOINT_CONTENT_TYPE, checkpoint_key_header, _verify_either_form
from .sigprofile import check_profile

__all__ = [
    "ENTRY_HASH_SCHEME_CHECKPOINT_DIGEST",
    "HashFailureError",
    "HttpWitnessClient",
    "ReceiptVerifier",
    "Submitter",
    "Verifier",
    "WitnessDeliveryRunner",
]

#: The witness protocol's label for a checkpoint digest registered as raw
#: bytes with the transparency log.
ENTRY_HASH_SCHEME_CHECKPOINT_DIGEST = "legacy"

_ENTRY_HASH = re.compile(r"[0-9a-f]{64}")


class Submitter(Protocol):
    """Sends a signed checkpoint statement to one witness."""

    def submit(self, checkpoint: bytes) -> WitnessReceipt: ...


class Verifier(Protocol):
    """Checks a receipt without trusting the witness that returned it;
    raises on failure."""

    def verify(self, checkpoint: bytes, receipt: WitnessReceipt) -> None: ...


class _UntrustedError(RejectedError):
    """The statement may be sound but could not be checked: no configured key
    covers it, or the crypto backend lacks its algorithm. Configuration fixes
    that, so delivery retries it rather than making it permanent."""


#: Failures to check at all, not failed checks: delivery retries them.
_UNCHECKED = (_UntrustedError, HashFailureError)


def _verified_checkpoint(checkpoint: bytes, keys=None, profile: str = "default"):
    """The decoded checkpoint of a statement that verifies, under ``keys``
    (:class:`~cll.checkpoint.sigprofile.TrustedKey` values) when given, else
    under its own Ed25519 ``kid``, and the signature ``profile``. Raises
    ``RejectedError`` if it does not."""
    verified = _verify_either_form(checkpoint, trusted_keys=keys, profile=profile)
    if not verified.ok or verified.decoded is None:
        # scitt-cose, inside the verifier, reads a failing hash as a negative.
        sha256(b"")
        error = _UntrustedError if verified.unverifiable else RejectedError
        raise error(f"signed checkpoint failed verification: {verified.errors}")
    return verified.decoded


def _checkpoint_entry_hash(checkpoint: bytes, keys=None, profile: str = "default") -> str:
    """The witness log's entry hash for a verified checkpoint statement:
    SHA-256 of the checkpoint digest's bytes, under every profile. Raises
    ``RejectedError`` if the statement does not verify.

    The digest is over the record's signing body, ``json.dumps`` with sorted
    keys, no spaces and ASCII only (``\\uxxxx`` for every other character):
    the Go and TypeScript libraries write the same bytes."""
    record = _verified_checkpoint(checkpoint, keys, profile).to_checkpoint_record()
    # The body is built outside sha256: only the hash may become a HashFailureError.
    body = record.signing_body().encode()
    return sha256(sha256(body)).hex()


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class HttpWitnessClient:
    """Posts checkpoints to ``base_url + "/checkpoints"``. Redirects are not
    followed, the response is bounded by ``max_response_bytes``, and every
    receipt field the runner stores is validated. ``checkpoint_keys`` (default
    ``None``: the checkpoint's own Ed25519 ``kid``) are the
    :class:`~cll.checkpoint.sigprofile.TrustedKey` values it is submitted under,
    so an ML-DSA checkpoint can be sent. For one, the matching public key also
    goes in the optional ``Checkpoint-Key`` request header, which a witness
    holding no key for the log needs to check the statement. ``profile``
    (default ``"default"``; ``"cnsa2"`` for CNSA 2.0, anything else
    ``ValueError`` at construction) is the signature profile the checkpoint
    must verify under."""

    def __init__(
        self,
        base_url: str,
        *,
        timeout: float = 30.0,
        max_response_bytes: int = MAX_WITNESS_RESPONSE_BYTES,
        checkpoint_keys=None,
        profile: str = "default",
    ) -> None:
        self._profile = check_profile(profile)
        self._checkpoint_keys = None if checkpoint_keys is None else tuple(checkpoint_keys)
        parsed = urllib.parse.urlsplit(base_url)
        if (
            parsed.scheme not in ("http", "https")
            or not parsed.netloc
            or parsed.username is not None
            or parsed.password is not None
            or parsed.query
            or parsed.fragment
        ):
            raise InvalidError("base URL must be an HTTP(S) origin or path")
        if not timeout > 0 or not 1 <= max_response_bytes <= MAX_WITNESS_RESPONSE_BYTES:
            raise InvalidError("witness timeout and response limit must be positive")
        self._endpoint = base_url.rstrip("/") + "/checkpoints"
        self._timeout = timeout
        self._max_bytes = max_response_bytes
        self._opener = urllib.request.build_opener(_NoRedirect)

    def submit(self, checkpoint: bytes) -> WitnessReceipt:
        _checkpoint_entry_hash(checkpoint, self._checkpoint_keys, self._profile)
        key_header = checkpoint_key_header(checkpoint, self._checkpoint_keys, self._profile)
        request = urllib.request.Request(
            self._endpoint,
            data=checkpoint,
            method="POST",
            headers={
                "Content-Type": CLL_CHECKPOINT_CONTENT_TYPE,
                "Accept": "application/json",
                **key_header,
            },
        )
        try:
            try:
                with self._opener.open(request, timeout=self._timeout) as response:
                    status, raw = response.status, self._read(response)
            except urllib.error.HTTPError as exc:
                status, raw = exc.code, self._read(exc)
        except (OSError, http.client.HTTPException) as exc:
            # A refused or reset connection, a timeout, or a response cut off
            # mid-body: worth retrying.
            raise ContentionError(f"witness request failed: {exc}") from exc
        if len(raw) > self._max_bytes:
            raise RejectedError(f"witness response exceeds {self._max_bytes} bytes")
        if not 200 <= status < 300:
            message = f"witness returned HTTP {status}: {raw.decode('utf-8', 'replace').strip()}"
            if status in (408, 429) or status >= 500:
                raise ContentionError(message)
            raise RejectedError(message)
        return _parse_receipt(raw)

    def _read(self, response) -> bytes:
        """Read at most one byte past the limit. A bounded read returns short,
        without raising, when the connection closes before the declared
        Content-Length, so that is reported as a cut-off response."""
        raw = response.read(self._max_bytes + 1)
        remaining = getattr(response, "length", None)
        if remaining is None:  # an HTTPError wraps the response in fp
            remaining = getattr(getattr(response, "fp", None), "length", None)
        if len(raw) <= self._max_bytes and remaining:
            raise http.client.IncompleteRead(raw, remaining)
        return raw


def _parse_receipt(raw: bytes) -> WitnessReceipt:
    try:
        wire = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise RejectedError("invalid witness JSON response") from exc
    if not isinstance(wire, dict):
        raise RejectedError("invalid witness response")
    scheme = wire.get("entry_hash_scheme")
    if scheme != ENTRY_HASH_SCHEME_CHECKPOINT_DIGEST:
        raise RejectedError(f"unsupported entry hash scheme {scheme!r}")
    entry_hash = wire.get("entry_hash")
    if not isinstance(entry_hash, str) or _ENTRY_HASH.fullmatch(entry_hash) is None:
        raise RejectedError("invalid entry hash")
    leaf_index, tree_size = wire.get("leaf_index"), wire.get("tree_size")
    if (
        not all(isinstance(value, int) and not isinstance(value, bool) for value in (leaf_index, tree_size))
        or not 0 <= leaf_index < tree_size <= MAX_PORTABLE_INTEGER
    ):
        raise RejectedError("invalid transparency position")
    encoded = wire.get("receipt_b64")
    try:
        receipt = base64.b64decode(encoded, validate=True) if isinstance(encoded, str) else b""
    except binascii.Error:
        receipt = b""
    if not receipt:
        raise RejectedError("invalid receipt base64")
    return WitnessReceipt(receipt, entry_hash, scheme, leaf_index, tree_size)


class ReceiptVerifier:
    """Verifies RFC 9162 COSE receipts under a pinned Ed25519 authority key
    (the raw 32-byte public key), as agent-action-capsule's
    ``VerifyCOSEReceipt`` does: ``_check_receipt_rules`` (the receipt
    encoding rule, ``vds``'s type and ``crit``), then
    ``scitt_cose.verify_receipt``, which refuses a small-order or non-canonical
    Ed25519 key or signature from scitt-cose 0.7.0.

    ``checkpoint_keys`` (default ``None``) are the
    :class:`~cll.checkpoint.sigprofile.TrustedKey` values the checkpoint the
    receipt covers must verify under, and ``profile`` the signature profile,
    as for ``HttpWitnessClient``. The receipt itself is an RFC 9162 (SHA-256)
    receipt under every profile.

    A pass is about the receipt, in either form; it is not the checkpoint's
    verdict."""

    def __init__(self, public_key: bytes, *, checkpoint_keys=None, profile: str = "default") -> None:
        self._profile = check_profile(profile)
        self._checkpoint_keys = None if checkpoint_keys is None else tuple(checkpoint_keys)
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

        if not isinstance(public_key, (bytes, bytearray)) or len(public_key) != 32:
            raise InvalidError("pinned Ed25519 authority key is required")
        key = Ed25519PublicKey.from_public_bytes(bytes(public_key))
        self._pem = key.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)

    def verify(self, checkpoint: bytes, receipt: WitnessReceipt) -> None:
        from ..ed25519 import verify_receipt

        if not 1 <= len(receipt.bytes) <= MAX_WITNESS_RESPONSE_BYTES:
            raise RejectedError("receipt size is invalid")
        _check_receipt_rules(receipt.bytes)
        entry_hash = self._bound_entry(checkpoint, receipt)
        result = verify_receipt(receipt.bytes, leaf_entry_hex=entry_hash, log_public_key_pem=self._pem)
        if not result.ok:
            # scitt-cose never raises, so a failing hash reads as a negative.
            sha256(b"")
            raise RejectedError(f"receipt failed verification: {result.errors}")
        # The runner stores the response's position, so it must be the one the
        # signed proof carries.
        if result.tree_size != receipt.tree_size or result.leaf_index != receipt.leaf_index:
            raise RejectedError("receipt position mismatch")

    def continuity(self, checkpoint: bytes, receipt: WitnessReceipt) -> str:
        """Verify ``receipt`` as :meth:`verify` does and return what its
        ``cll-continuity`` asserts about ``checkpoint``: ``"not_asserted"``,
        ``"first_checkpoint"`` or ``"checked"``. Raises ``RejectedError`` when
        the Receipt does not verify. Freshness (``iat``) is not judged;
        ``count_receipts`` counts Receipts. The assertion means this only from
        a service known to apply a Consistency Registration Policy."""
        import cbor2

        from ..cbor import receipt_item
        from .continuity import CLL_CONTINUITY_LABEL
        from .scrapi import entry_statement
        from .wire02 import _sig_structure

        checkpoint = bytes(checkpoint)
        self.verify(checkpoint, receipt)
        headers = receipt_item(receipt_item(bytes(receipt.bytes), top_tag=True).value[0])
        value = headers.get(CLL_CONTINUITY_LABEL)
        if not (isinstance(value, (list, tuple)) and len(value) == 2 and type(value[0]) is int
                and isinstance(value[1], bytes) and len(value[1]) == 32):
            return "not_asserted"
        status, named = value
        parts = cbor2.loads(entry_statement(checkpoint)).value
        if named != sha256(_sig_structure(parts[0], parts[2])):
            return "not_asserted"
        if status == 1:
            return "checked"
        record = _verified_checkpoint(checkpoint, self._checkpoint_keys, self._profile).to_checkpoint_record()
        return "first_checkpoint" if status == 0 and record.prev_size == 0 else "not_asserted"

    def _bound_entry(self, checkpoint: bytes, receipt: WitnessReceipt) -> str:
        """The logged entry of ``checkpoint`` that ``receipt.entry_hash`` names.
        A service logs either the checkpoint digest (scheme ``"legacy"``) or
        SHA-256 of the statement with its unprotected header emptied (``POST
        /entries``, which names no scheme). The scheme is unsigned, so it is
        only a hint: when it is absent or unknown both forms are tried, and the
        Receipt's signature over its inclusion proof decides."""
        from .scrapi import entry_statement

        digest = _checkpoint_entry_hash(checkpoint, self._checkpoint_keys, self._profile)
        if receipt.entry_hash == digest:
            return digest
        if receipt.entry_hash_scheme != ENTRY_HASH_SCHEME_CHECKPOINT_DIGEST:
            emptied = sha256(entry_statement(checkpoint)).hex()
            if receipt.entry_hash == emptied:
                return emptied
        raise RejectedError("entry hash does not bind signed checkpoint")


#: Protected labels the receipt check processes (alg, crit, CWT_Claims, vds),
#: as Go's ``understoodLabels``.
_UNDERSTOOD_LABELS = (1, 2, 15, 395)


def _check_receipt_rules(receipt: bytes) -> None:
    """Refuse, as agent-action-capsule's ``VerifyCOSEReceipt`` does and before
    scitt-cose reads the receipt, one whose COSE_Sign1, protected header or
    any inclusion-proof blob breaks the receipt encoding rule
    (:func:`cll.cbor.receipt_item`), whose protected ``vds`` is not an
    integer, or whose protected ``crit`` breaks RFC 9052 section 3.1.
    scitt-cose decodes a proof blob leniently, admits tags, floats and other
    simple values elsewhere, reads ``vds: true`` as 1 and ``crit: [true]`` as
    the ``alg`` label 1. The rest of the shape is left to scitt-cose."""
    import cbor2

    from ..cbor import ReceiptEncodingError, receipt_item

    try:
        outer = receipt_item(receipt, top_tag=True)
        parts = outer.value if isinstance(outer, cbor2.CBORTag) else None
        # cbor2 decodes inside a tag to tuples and frozen maps.
        if not isinstance(parts, (list, tuple)) or len(parts) != 4:
            return
        if isinstance(parts[0], bytes) and parts[0]:
            headers = receipt_item(parts[0])
            # type(), not ==: scitt-cose compares vds by value, and true == 1.
            if isinstance(headers, Mapping) and 395 in headers and type(headers[395]) is not int:
                raise RejectedError("receipt vds is not an integer")
            _check_crit(headers)
        vdp = parts[1].get(396) if isinstance(parts[1], Mapping) else None
        proofs = vdp.get(-1) if isinstance(vdp, Mapping) else None
        for blob in proofs if isinstance(proofs, (list, tuple)) else []:
            if isinstance(blob, bytes):
                receipt_item(blob)
    except ReceiptEncodingError as exc:
        raise RejectedError(f"receipt breaks the receipt encoding rule: {exc}") from None


def _check_crit(headers: object) -> None:
    """RFC 9052 section 3.1: a protected ``crit`` (2) is a non-empty array of
    labels present in the protected header and understood here."""
    if not isinstance(headers, Mapping) or 2 not in headers:
        return
    labels = headers[2]
    if not isinstance(labels, (list, tuple)) or not labels:
        raise RejectedError("receipt crit must be a non-empty array")
    for label in labels:
        # type(), not isinstance: true would equal the alg label 1.
        if type(label) not in (int, str):
            raise RejectedError("receipt crit lists a label that is not an integer or text")
        if label not in headers:
            raise RejectedError("receipt crit lists a header absent from the protected header")
        if type(label) is not int or label not in _UNDERSTOOD_LABELS:
            raise RejectedError("receipt crit marks a header this verifier does not understand")


def _bounded_text(value: str) -> str:
    """Error text that stays valid UTF-8 and within ``MAX_REASON_BYTES``
    once stored."""
    encoded = value.encode("utf-8", "replace")[:MAX_REASON_BYTES]
    return encoded.decode("utf-8", "ignore")


#: The runner's own mark name: the stored Receipt asserts no continuity, so it
#: counts as zero (capsule-anchor#211).
_NOT_COUNTABLE = "not-countable"


def _countable_names(names, verifier, checkpoint: bytes, receipt: WitnessReceipt) -> tuple:
    """``names`` as a row with this Receipt carries them: a caller's
    ``not-countable`` is dropped, and the runner's own is added when
    ``verifier`` can read the Receipt's continuity and it asserts none. A
    verifier that cannot read it adds nothing, so the mark's absence says
    nothing."""
    kept = tuple(name for name in names if name != _NOT_COUNTABLE)
    read = getattr(verifier, "continuity", None)
    if not callable(read):
        return kept
    if read(checkpoint, receipt) != "not_asserted":
        return kept
    # A full list gives up its last name: a row cannot hold one more.
    return (*kept[: MAX_MARK_NAMES - 1], _NOT_COUNTABLE)


class WitnessDeliveryRunner:
    """Delivers pending witness rows from a ``cll.log.WitnessStateStore``.

    ``clients`` and ``verifiers`` map each witness ID to its ``Submitter``
    and ``Verifier``. Each pass handles witnesses concurrently and one
    witness's rows in order. A failed delivery is retried after
    ``base_backoff`` doubled per earlier attempt, capped at ``max_backoff``,
    and drawn uniformly below that when ``jitter`` is set. A row of a witness
    whose predecessor row (its ``prev_size``) has no receipt, permanent or not,
    is held, so a permanent row stops all later checkpoints for that witness.
    A queue holds one log: the runner takes the ``(issuer, log id)`` of the
    first checkpoint that verifies, and a checkpoint of another log stays
    retryable and is not sent.
    ``checkpoint_keys`` (default ``None``) verifies each stored checkpoint under
    those :class:`~cll.checkpoint.sigprofile.TrustedKey` values, and ``profile``
    (default ``"default"``; ``"cnsa2"`` for CNSA 2.0, anything else
    ``ValueError`` at construction) under that signature profile.
    """

    def __init__(
        self,
        store,
        clients: Mapping[str, Submitter],
        verifiers: Mapping[str, Verifier],
        *,
        poll_interval: timedelta = timedelta(minutes=1),
        base_backoff: timedelta = timedelta(seconds=1),
        max_backoff: timedelta = timedelta(hours=1),
        jitter: bool = True,
        checkpoint_keys=None,
        profile: str = "default",
    ) -> None:
        self._profile = check_profile(profile)
        self._checkpoint_keys = None if checkpoint_keys is None else tuple(checkpoint_keys)
        if (
            store is None
            or not isinstance(poll_interval, timedelta)
            or poll_interval <= timedelta(0)
            or not isinstance(base_backoff, timedelta)
            or base_backoff <= timedelta(0)
            or not isinstance(max_backoff, timedelta)
            or max_backoff < base_backoff
            or not 1 <= len(clients) <= MAX_WITNESSES
            or set(clients) != set(verifiers)
        ):
            raise InvalidError("invalid witness delivery configuration")
        for witness_id in clients:
            if not validate_identifier(witness_id) or clients[witness_id] is None or verifiers[witness_id] is None:
                raise InvalidError(f"invalid witness dependency for {witness_id!r}")
        self._store = store
        self._clients = dict(clients)
        self._verifiers = dict(verifiers)
        self._poll_interval = poll_interval.total_seconds()
        self._base_backoff = base_backoff
        self._max_backoff = max_backoff
        self._jitter = jitter
        self._lock = threading.Lock()
        self._wake = threading.Event()
        # The (issuer, log id) of the queue: that of the first checkpoint that
        # verified. A queue holds one log.
        self._log: tuple | None = None
        self._log_lock = threading.Lock()

    def _same_log(self, decoded) -> bool:
        log = (decoded.issuer, decoded.log_id)
        with self._log_lock:
            if self._log is None:
                self._log = log
            return self._log == log

    def notify(self) -> None:
        """Wake a running ``run`` loop without blocking the caller."""
        self._wake.set()

    def run(self, stop: threading.Event) -> None:
        """Deliver until ``stop`` is set. Contention is retried on the next
        wakeup."""
        while not stop.is_set():
            try:
                self.run_once()
            except ContentionError:
                pass
            self._wake.wait(self._poll_interval)
            self._wake.clear()

    def run_once(self, now: datetime | None = None, limit: int = MAX_WITNESSES) -> int:
        """Deliver the rows due at ``now``, at most ``limit`` per witness.
        Returns the number that received a verified receipt."""
        with self._lock:
            now = normalize_time(datetime.now(timezone.utc) if now is None else now)
            groups: dict = {}
            for witness_id in self._clients:
                items = list(self._store.pending_witnesses_for(witness_id, now, limit))
                if items:
                    groups[witness_id] = items
            if not groups:
                return 0
            with ThreadPoolExecutor(max_workers=len(groups)) as pool:
                futures = [pool.submit(self._deliver_all, now, items) for items in groups.values()]
                outcomes = [future.exception() or future.result() for future in futures]
            for outcome in outcomes:
                if isinstance(outcome, BaseException):
                    raise outcome
            return sum(outcomes)

    def _deliver_all(self, now: datetime, items: list) -> int:
        completed = 0
        for item in items:
            success, stop = self._deliver(now, item)
            completed += success
            if stop:
                break
        return completed

    def _deliver(self, now: datetime, item: WitnessState) -> tuple:
        """Returns ``(received_receipt, stop_this_witness_pass)``: the pass
        stops after a retryable failure and while the row's predecessor on this
        witness has no receipt."""
        client = self._clients.get(item.witness_id)
        verifier = self._verifiers.get(item.witness_id)
        if client is None or verifier is None:
            raise InvalidError(f"no configured client and verifier for witness {item.witness_id!r}")
        try:
            decoded = _verified_checkpoint(item.checkpoint, self._checkpoint_keys, self._profile)
        except _UNCHECKED as exc:
            # No configured key covers it, or SHA-256 failed: correcting that and
            # restarting delivers it.
            self._fail(now, item, False, f"stored checkpoint cannot be verified here: {exc}")
            return False, True
        except RejectedError:
            self._fail(now, item, True, "stored checkpoint failed verification")
            return False, False
        if not self._same_log(decoded):
            # Retryable: the row is left for the host to move, and nothing is
            # lost if the runner took the wrong log as its own.
            self._fail(now, item, False, "stored checkpoint is of another log than this runner's queue")
            return False, False
        prev_size = decoded.prev_size
        if prev_size > 0:
            predecessor = self._store.get_witness(item.witness_id, prev_size)
            if predecessor is not None and predecessor.receipt is None:
                return False, True
        try:
            receipt = client.submit(item.checkpoint)
        except Exception as exc:  # noqa: BLE001 -- every failure is recorded on the row
            # A client without the keys for this checkpoint is configuration too.
            retryable = isinstance(exc, (ContentionError, OSError, *_UNCHECKED))
            self._fail(now, item, not retryable, str(exc))
            return False, retryable
        try:
            verifier.verify(item.checkpoint, receipt)
            names = _countable_names(item.marks.names, verifier, item.checkpoint, receipt)
        except Exception as exc:  # noqa: BLE001 -- a verifier failure is permanent
            unchecked = isinstance(exc, _UNCHECKED)  # unless it could not be checked
            self._fail(now, item, not unchecked, str(exc))
            return False, unchecked
        # The scheme is an unsigned hint: one the store does not know is dropped.
        if receipt.entry_hash_scheme not in (None, ENTRY_HASH_SCHEME_CHECKPOINT_DIGEST):
            receipt = replace(receipt, entry_hash_scheme=None)
        next_row = replace(
            item,
            attempts=item.attempts + 1,
            next_attempt_at=now,
            receipt=receipt,
            permanent=False,
            last_error=None,
            marks=replace(item.marks, names=names),
        )
        self._store.commit_witness(item.attempts, next_row)
        return True, False

    def _fail(self, now: datetime, item: WitnessState, permanent: bool, reason: str) -> None:
        next_row = replace(
            item,
            attempts=item.attempts + 1,
            permanent=permanent,
            last_error=_bounded_text(reason),
            next_attempt_at=normalize_time(now + self._backoff(item.attempts)),
        )
        self._store.commit_witness(item.attempts, next_row)

    def _backoff(self, attempts: int) -> timedelta:
        delay = self._base_backoff
        for _ in range(attempts):
            if delay >= self._max_backoff:
                break
            delay = min(delay * 2, self._max_backoff)
        if self._jitter:
            delay = delay * random.random()
        return delay
