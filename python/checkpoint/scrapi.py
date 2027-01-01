"""Register signed checkpoints with a SCITT Transparency Service through
SCRAPI's ``POST /entries`` (draft-ietf-scitt-scrapi), as Go's ``SCRAPIClient``
does."""

from __future__ import annotations

import http.client
import socket
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Mapping

from ..log import MAX_PORTABLE_INTEGER, MAX_WITNESS_RESPONSE_BYTES, ContentionError, InvalidError, RejectedError, WitnessReceipt
from .cose_wire import _read, checkpoint_key_header
from .errors import sha256
from .sigprofile import check_profile
from .witness import _check_receipt_rules, _NoRedirect, _verified_checkpoint

__all__ = ["ScrapiClient", "entry_statement"]

_CONTENT_TYPE = "application/cose"
_MAX_PROOFS = 16
_MAX_PATH = 64
_RECEIPT_ALGS = (-7, -8, -19)


def entry_statement(statement: bytes) -> bytes:
    """``statement`` with its unprotected header emptied: the entry a
    Transparency Service registers. That header is not signed, so neither the
    service's leaf nor the Receipt may depend on it, and it is never decoded."""
    try:
        return _read(statement)
    except ValueError as exc:
        raise RejectedError(f"signed checkpoint is not a tagged COSE_Sign1: {exc}") from None


def _path_length(size: int, index: int) -> int:
    """The RFC 9162 inclusion path length of leaf ``index`` in ``size`` leaves."""
    length = 0
    while size > 1:
        split = 1 << ((size - 1).bit_length() - 1)
        if index < split:
            size = split
        else:
            index -= split
            size -= split
        length += 1
    return length


def _receipt_position(receipt: bytes) -> tuple[int, int]:
    """Check the form of a Receipt and return its first inclusion proof's
    ``(leaf_index, tree_size)``. The service's signature is not checked: that
    needs the relying party's witness key."""
    import cbor2

    from ..cbor import receipt_item

    if not receipt:
        raise RejectedError("SCRAPI response has no receipt")
    _check_receipt_rules(receipt)
    try:
        outer = receipt_item(receipt, top_tag=True)
        parts = outer.value if isinstance(outer, cbor2.CBORTag) and outer.tag == 18 else None
        if not isinstance(parts, (list, tuple)) or len(parts) != 4 or not isinstance(parts[0], bytes):
            raise RejectedError("receipt is not a COSE_Sign1 message")
        if parts[2] is not None or not isinstance(parts[3], bytes):
            raise RejectedError("receipt needs a detached payload and a byte string signature")
        headers = receipt_item(parts[0]) if parts[0] else {}
        if not isinstance(headers, Mapping) or type(headers.get(395)) is not int or headers[395] != 1:
            raise RejectedError("receipt protected header requires RFC9162 VDS")
        if type(headers.get(1)) is not int or headers[1] not in _RECEIPT_ALGS:
            raise RejectedError("receipt alg is not accepted")
        vdp = parts[1].get(396) if isinstance(parts[1], Mapping) else None
        blobs = vdp.get(-1) if isinstance(vdp, Mapping) else None
        if not isinstance(blobs, (list, tuple)) or not 1 <= len(blobs) <= _MAX_PROOFS:
            raise RejectedError("receipt needs between 1 and 16 inclusion proofs")
        positions = []
        for blob in blobs:
            proof = receipt_item(blob) if isinstance(blob, bytes) else None
            if not isinstance(proof, (list, tuple)) or len(proof) != 3:
                raise RejectedError("inclusion proof must be [tree_size, leaf_index, [path]]")
            size, index, path = proof
            if (
                type(size) is not int
                or type(index) is not int
                or not 0 <= index < size <= MAX_PORTABLE_INTEGER
                or not isinstance(path, (list, tuple))
                or len(path) > _MAX_PATH
                or any(not isinstance(node, bytes) or len(node) != 32 for node in path)
                or len(path) != _path_length(size, index)
            ):
                raise RejectedError("inclusion proof does not fit its tree")
            positions.append((index, size))
    except (ValueError, cbor2.CBORError) as exc:
        raise RejectedError(f"invalid SCRAPI receipt: {exc}") from None
    return positions[0]


def _tracked(connection: type, sockets: list, deadline: float) -> type:
    """``connection`` adding each socket it opens to ``sockets``, and sending
    nothing over one that opened after ``deadline``, when the caller has
    already given up and shut the others down."""

    class Tracked(connection):
        def connect(self) -> None:
            super().connect()
            sockets.append(self.sock)
            if time.monotonic() >= deadline:
                self.close()
                raise socket.timeout("connected after the deadline")

    return Tracked


class _Http(urllib.request.HTTPHandler):
    def __init__(self, sockets: list, deadline: float) -> None:
        super().__init__()
        self._connection = _tracked(http.client.HTTPConnection, sockets, deadline)

    def http_open(self, request):
        return self.do_open(self._connection, request)


class _Https(urllib.request.HTTPSHandler):
    def __init__(self, sockets: list, deadline: float) -> None:
        super().__init__()
        self._connection = _tracked(http.client.HTTPSConnection, sockets, deadline)

    def https_open(self, request):
        return self.do_open(self._connection, request)


def _shut_down(sockets: list) -> None:
    for sock in sockets:
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass


class ScrapiClient:
    """Registers checkpoints with the Transparency Service at ``base_url``.

    It sends the statement with its unprotected header emptied
    (:func:`entry_statement`) to ``base_url + "/entries"``. A 200 or 201
    carries the Receipt. A 202, 302 or 303 names a ``Location`` within the
    service's origin to read next; 202 and 302 are re-read after
    ``poll_interval`` seconds, as is a 204 to a read of the Location. One
    registration, polls included, takes at most about ``timeout`` seconds.

    The returned Receipt has no entry hash scheme. Its form is checked, not
    the service's signature: verify it with the service's key before relying
    on it. ``checkpoint_keys`` and ``profile`` are as for
    ``HttpWitnessClient``."""

    def __init__(
        self,
        base_url: str,
        *,
        timeout: float = 30.0,
        max_response_bytes: int = MAX_WITNESS_RESPONSE_BYTES,
        max_polls: int = 10,
        poll_interval: float = 1.0,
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
        if not max_polls >= 0 or not poll_interval >= 0:
            raise InvalidError("poll budget must not be negative")
        self._origin = (parsed.scheme, parsed.netloc)
        self._entries = base_url.rstrip("/") + "/entries"
        self._timeout = timeout
        self._max_bytes = max_response_bytes
        self._max_polls = max_polls
        self._poll_interval = poll_interval

    def submit(self, checkpoint: bytes) -> WitnessReceipt:
        _verified_checkpoint(checkpoint, self._checkpoint_keys, self._profile)
        entry = entry_statement(checkpoint)
        headers = {
            "Content-Type": _CONTENT_TYPE,
            **checkpoint_key_header(checkpoint, self._checkpoint_keys, self._profile),
        }
        deadline = time.monotonic() + self._timeout
        url = self._entries
        status, location, reason, raw = self._send(url, entry, headers, deadline)
        polls = 0
        # A 204 means "still running" only on a read of the Location.
        while status in (202, 302, 303) or (status == 204 and polls > 0):
            if polls >= self._max_polls:
                raise ContentionError(f"SCRAPI registration did not complete after {polls} polls (HTTP {status})")
            polls += 1
            if status != 204:
                url = self._resolve(url, location)
            if status != 303:
                time.sleep(min(self._poll_interval, max(0.0, deadline - time.monotonic())))
            status, location, reason, raw = self._send(url, None, {}, deadline)
        if status not in (200, 201):
            message = f"SCRAPI service returned HTTP {status}: {raw[:512].decode('utf-8', 'replace').strip()}"
            if status in (408, 429) or status >= 500:
                busy = ContentionError(message)
                busy.unsigned_witness_reason = reason
                raise busy
            refused = RejectedError(message)
            refused.unsigned_witness_reason = reason
            raise refused
        leaf_index, tree_size = _receipt_position(raw)
        return WitnessReceipt(raw, sha256(entry).hex(), None, leaf_index, tree_size, unsigned_witness_reason=reason)

    def _send(self, url: str, body: bytes | None, headers: dict, deadline: float) -> tuple[int, str, str | None, bytes]:
        """One request and its bounded response, given up at ``deadline``, when
        its connection is shut down: a service that trickles its answer holds
        nothing open."""
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise ContentionError("SCRAPI registration timed out")
        request = urllib.request.Request(
            url, data=body, method="GET" if body is None else "POST", headers={"Accept": _CONTENT_TYPE, **headers}
        )
        sockets: list = []
        outcome: list = []

        def exchange() -> None:
            try:
                # Building the opener reads the system's proxy and certificate
                # settings, on the request's own budget.
                opener = urllib.request.build_opener(_NoRedirect, _Http(sockets, deadline), _Https(sockets, deadline))
                left = deadline - time.monotonic()
                if left <= 0:
                    return
                try:
                    response = opener.open(request, timeout=left)
                except urllib.error.HTTPError as exc:
                    response = exc
                with response:
                    location = response.headers.get("Location", "")
                    reason = response.headers.get("CLL-Continuity-Reason")
                    outcome.append((response.code, location, reason and reason[:256], response.read(self._max_bytes + 1)))
            except BaseException as exc:  # raised on the caller's thread below
                outcome.append(exc)

        # A socket timeout bounds one read and no name lookup, so the caller
        # waits for the request on another thread, up to the deadline.
        worker = threading.Thread(target=exchange, daemon=True)
        worker.start()
        worker.join(max(0.0, deadline - time.monotonic()))
        # A shut-down socket reads as an end of the answer, not as an error.
        if worker.is_alive() or time.monotonic() >= deadline:
            _shut_down(sockets)
            raise ContentionError("SCRAPI registration timed out")
        answer = outcome[0]
        if isinstance(answer, (OSError, ValueError, http.client.HTTPException)):
            raise ContentionError(f"SCRAPI request failed: {answer}") from answer
        if isinstance(answer, BaseException):
            raise answer
        if len(answer[3]) > self._max_bytes:
            raise RejectedError(f"witness response exceeds {self._max_bytes} bytes")
        return answer

    def _resolve(self, current: str, location: str) -> str:
        """A ``Location`` read against the request that returned it, refused if
        it leaves the service's origin or carries credentials."""
        if not location:
            raise RejectedError("SCRAPI response has no Location")
        parsed = urllib.parse.urlsplit(urllib.parse.urljoin(current, location))
        if (parsed.scheme, parsed.netloc) != self._origin:
            raise RejectedError("SCRAPI Location leaves the witness origin")
        return urllib.parse.urlunsplit(parsed._replace(fragment=""))
