# SPDX-License-Identifier: Apache-2.0
"""``ScrapiClient`` registers a checkpoint over SCRAPI's ``POST /entries``."""

from __future__ import annotations

import hashlib
import http.client
import threading
import time
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import cbor2
import pytest

from cll.checkpoint.scrapi import ScrapiClient, entry_statement
from cll.log import ContentionError, RejectedError
from tests.checkpoint.test_mldsa_checkpoint_verification import Ed25519Signer, MlDsaSigner, _cose


def _receipt(size=3, index=2, path=1, *, alg=-7, vds=1, payload=None) -> bytes:
    proof = cbor2.dumps([size, index, [b"\x11" * 32] * path], canonical=True)
    protected = cbor2.dumps({1: alg, 395: vds}, canonical=True)
    return cbor2.dumps(cbor2.CBORTag(18, [protected, {396: {-1: [proof]}}, payload, b"sig"]), canonical=True)


@pytest.fixture
def service():
    """Answers each request with the next of ``service.replies``
    ``(status, location, body)`` and records what it was asked."""

    class Handler(BaseHTTPRequestHandler):
        def _answer(self):
            body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
            self.server.seen.append((self.command, self.path, self.headers, body))
            status, location, reply = self.server.replies.pop(0)
            self.send_response(status)
            if location:
                self.send_header("Location", location)
            self.send_header("Content-Length", str(len(reply)))
            self.end_headers()
            self.wfile.write(reply)

        do_POST = do_GET = _answer

        def log_message(self, *args):
            pass

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    httpd.seen, httpd.replies = [], []
    httpd.url = f"http://127.0.0.1:{httpd.server_port}/ts"
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield httpd
    httpd.shutdown()
    httpd.server_close()


def test_registers_the_statement_with_an_empty_unprotected_header(service):
    statement = _cose(Ed25519Signer())
    outer = cbor2.loads(statement)
    parts = list(outer.value)
    parts[1] = {1000: b"unsigned"}
    marked = cbor2.dumps(cbor2.CBORTag(18, parts), canonical=True)
    service.replies = [(201, None, _receipt())]

    receipt = ScrapiClient(service.url).submit(marked)

    command, path, headers, body = service.seen[0]
    assert (command, path, headers["Content-Type"]) == ("POST", "/ts/entries", "application/cose")
    assert body == entry_statement(marked) == statement
    assert "Checkpoint-Key" not in headers
    assert (receipt.leaf_index, receipt.tree_size, receipt.entry_hash_scheme) == (2, 3, None)
    assert receipt.entry_hash == hashlib.sha256(statement).hexdigest()


def test_reads_the_location_until_the_receipt_is_there(service):
    signer = MlDsaSigner(-49)
    service.replies = [(202, "/ts/entries/op", b""), (204, None, b""), (303, "/ts/entries/1", b""), (200, None, _receipt())]

    client = ScrapiClient(service.url, poll_interval=0, checkpoint_keys=[signer.trusted()])
    assert client.submit(_cose(signer)).tree_size == 3

    assert [(c, p) for c, p, _, _ in service.seen] == [
        ("POST", "/ts/entries"),
        ("GET", "/ts/entries/op"),
        ("GET", "/ts/entries/op"),
        ("GET", "/ts/entries/1"),
    ]
    assert "Checkpoint-Key" in service.seen[0][2]


@pytest.mark.parametrize(
    "replies, error",
    [
        ([(202, "http://elsewhere.invalid/op", b"")], RejectedError),
        ([(202, None, b"")], RejectedError),
        ([(204, None, b"")], RejectedError),
        ([(400, None, b"no")], RejectedError),
        ([(429, None, b"")], ContentionError),
        ([(503, None, b"")], ContentionError),
        ([(201, None, b"")], RejectedError),
        ([(201, None, _receipt(alg=-49))], RejectedError),
        ([(201, None, _receipt(vds=2))], RejectedError),
        ([(201, None, _receipt(payload=b"attached"))], RejectedError),
        ([(201, None, _receipt(path=2))], RejectedError),
        ([(201, None, _receipt(index=3))], RejectedError),
    ],
)
def test_refuses_an_answer_that_is_not_a_receipt(service, replies, error):
    service.replies = list(replies)
    with pytest.raises(error):
        ScrapiClient(service.url, poll_interval=0).submit(_cose(Ed25519Signer()))


def test_gives_up_after_the_poll_budget(service):
    service.replies = [(202, "/ts/op", b"")] * 3
    with pytest.raises(ContentionError, match="after 2 polls"):
        ScrapiClient(service.url, poll_interval=0, max_polls=2).submit(_cose(Ed25519Signer()))


def test_sends_nothing_for_a_checkpoint_that_does_not_verify(service):
    statement = bytearray(_cose(Ed25519Signer()))
    statement[-1] ^= 1
    with pytest.raises(RejectedError):
        ScrapiClient(service.url).submit(bytes(statement))
    assert service.seen == []


def test_entry_statement_never_decodes_the_unprotected_header():
    statement = _cose(Ed25519Signer())
    parts = list(cbor2.loads(statement).value)
    # Tag 0 over text that is no date: a decoder that acted on it would fail.
    parts[1] = {1000: cbor2.CBORTag(0, "opaque")}
    marked = cbor2.dumps(cbor2.CBORTag(18, parts), canonical=True)
    assert entry_statement(marked) == statement


@pytest.mark.parametrize("slow", ["body", "headers"])
def test_a_trickling_answer_ends_at_the_timeout_and_is_let_go(slow):
    stop, let_go = threading.Event(), threading.Event()

    class Handler(BaseHTTPRequestHandler):
        def do_POST(self):
            self.rfile.read(int(self.headers["Content-Length"]))
            start = b"HTTP/1.1 201 Created\r\nContent-Length: 1000\r\n\r\n" if slow == "body" else b"HTTP/1.1 201 "
            try:
                self.wfile.write(start)
                while not stop.wait(0.05):
                    self.wfile.write(b"x")
            except OSError:
                let_go.set()

        def log_message(self, *args):
            pass

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    try:
        started = time.monotonic()
        client = ScrapiClient(f"http://127.0.0.1:{httpd.server_port}", timeout=0.5)
        with pytest.raises(ContentionError, match="timed out"):
            client.submit(_cose(Ed25519Signer()))
        assert time.monotonic() - started < 5
        # The client shut its end, so the service's writes fail.
        assert let_go.wait(5)
    finally:
        stop.set()
        httpd.shutdown()
        httpd.server_close()


def test_nothing_is_sent_over_a_connection_opened_after_the_deadline(service, monkeypatch):
    connect = http.client.HTTPConnection.connect

    def slow_connect(self):
        time.sleep(0.3)
        connect(self)

    monkeypatch.setattr(http.client.HTTPConnection, "connect", slow_connect)
    statement = _cose(Ed25519Signer())
    started = time.monotonic()
    with pytest.raises(ContentionError, match="timed out"):
        ScrapiClient(service.url, timeout=0.1).submit(statement)
    assert time.monotonic() - started < 0.28
    time.sleep(0.4)
    assert service.seen == []


def test_a_slow_opener_takes_from_the_same_budget(service, monkeypatch):
    build = urllib.request.build_opener

    def slow_build(*handlers):
        time.sleep(0.3)
        return build(*handlers)

    monkeypatch.setattr(urllib.request, "build_opener", slow_build)
    statement = _cose(Ed25519Signer())
    client = ScrapiClient(service.url, timeout=0.1)
    started = time.monotonic()
    with pytest.raises(ContentionError, match="timed out"):
        client.submit(statement)
    assert time.monotonic() - started < 0.28
    time.sleep(0.4)
    assert service.seen == []
