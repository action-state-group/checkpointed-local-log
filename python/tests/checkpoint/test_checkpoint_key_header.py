# SPDX-License-Identifier: Apache-2.0
"""``Checkpoint-Key``: both witness submitters send an ML-DSA statement's public
key in the optional request header, so a witness holding no key for the log can
check the statement."""
from __future__ import annotations

import base64
import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import cbor2
import pytest

from cll.checkpoint.cose_wire import checkpoint_key_header
from cll.checkpoint.emit import register_checkpoint
from cll.checkpoint.sigprofile import TrustedKey
from cll.checkpoint.witness import HttpWitnessClient
from tests.checkpoint.test_mldsa_checkpoint_verification import LOG, Ed25519Signer, MlDsaSigner, _cose

REPLY = json.dumps(
    {
        "entry_hash": "00" * 32,
        "entry_hash_scheme": "legacy",
        "receipt_b64": base64.b64encode(b"receipt").decode(),
        "leaf_index": 0,
        "tree_size": 1,
    }
).encode()


@pytest.fixture(params=[-49, -50], ids=["ml-dsa-65", "ml-dsa-87"])
def signer(request) -> MlDsaSigner:
    return MlDsaSigner(request.param)


@pytest.fixture
def server():
    """A witness that records each request's headers; ``server.redirect`` set
    to a URL answers 302 to it instead."""

    class Handler(BaseHTTPRequestHandler):
        def _answer(self):
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            self.server.seen.append(self.headers)
            if self.server.redirect:
                self.send_response(302)
                self.send_header("Location", self.server.redirect)
                self.send_header("Content-Length", "0")
                self.end_headers()
                return
            self.send_response(200)
            self.send_header("Content-Length", str(len(REPLY)))
            self.end_headers()
            self.wfile.write(REPLY)

        do_POST = do_GET = _answer

        def log_message(self, *args):
            pass

    servers = []

    def start():
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        httpd.seen, httpd.redirect = [], None
        httpd.url = f"http://127.0.0.1:{httpd.server_port}"
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        servers.append(httpd)
        return httpd

    yield start
    for httpd in servers:
        httpd.shutdown()
        httpd.server_close()


def _encoded(signer) -> str:
    return base64.urlsafe_b64encode(signer.public_key).rstrip(b"=").decode()


def _submit_both(httpd, statement, keys):
    """The Checkpoint-Key values each submitter sent, ``register_checkpoint``
    first."""
    register_checkpoint(statement, httpd.url, checkpoint_keys=keys)
    HttpWitnessClient(httpd.url, checkpoint_keys=keys).submit(statement)
    return [headers.get_all("Checkpoint-Key") for headers in httpd.seen]


def test_both_submitters_send_the_ml_dsa_key_that_signed_the_statement(server, signer):
    # An Ed25519 key whose bytes equal the ML-DSA kid is listed first: the key
    # is picked by algorithm as well as by identifier.
    decoy = TrustedKey(LOG, -8, bytes.fromhex(signer.key_id))
    keys = [decoy, MlDsaSigner(signer.alg).trusted(), signer.trusted()]
    assert _submit_both(server(), _cose(signer), keys) == [[_encoded(signer)]] * 2


def test_an_ed25519_statement_is_submitted_without_the_header(server):
    signer = Ed25519Signer()
    httpd = server()
    statement = _cose(signer)
    assert _submit_both(httpd, statement, [signer.trusted()]) == [None, None]
    register_checkpoint(statement, httpd.url)
    HttpWitnessClient(httpd.url).submit(statement)
    assert [headers.get_all("Checkpoint-Key") for headers in httpd.seen] == [None] * 4


def test_register_checkpoint_sends_no_header_without_a_matching_key(server, signer):
    httpd = server()
    statement = _cose(signer)
    for keys in (None, [], [signer.trusted("log-b")], [MlDsaSigner(signer.alg).trusted()]):
        register_checkpoint(statement, httpd.url, checkpoint_keys=keys)
    assert [headers.get_all("Checkpoint-Key") for headers in httpd.seen] == [None] * 4


def test_register_checkpoint_takes_a_one_shot_iterable_of_keys(server, signer):
    httpd = server()
    register_checkpoint(_cose(signer), httpd.url, checkpoint_keys=(k for k in [signer.trusted()]))
    assert httpd.seen[0].get("Checkpoint-Key") == _encoded(signer)


def test_register_checkpoint_does_not_forward_the_header_across_a_redirect(server, signer):
    target, front = server(), server()
    front.redirect = target.url + "/elsewhere"
    register_checkpoint(_cose(signer), front.url, checkpoint_keys=[signer.trusted()])
    assert front.seen[0].get("Checkpoint-Key") == _encoded(signer)
    assert target.seen and target.seen[0].get("Checkpoint-Key") is None


def test_an_unreadable_statement_has_no_header(signer):
    assert checkpoint_key_header(b"not a statement", [signer.trusted()]) == {}


FIXTURES = json.loads((Path(__file__).parent / "data" / "checkpoint_key.json").read_text())["logs"]


@pytest.mark.parametrize("log", FIXTURES, ids=[log["log_id"] for log in FIXTURES])
def test_the_go_signed_first_and_grown_statements_are_sent_with_the_same_header(server, log):
    public = bytes.fromhex(log["public_key_hex"])
    keys = [TrustedKey(log["log_id"], log["alg"], public)]
    expected = None if log["alg"] == -8 else [base64.urlsafe_b64encode(public).rstrip(b"=").decode()]
    httpd = server()
    for statement in log["statements_hex"]:
        register_checkpoint(bytes.fromhex(statement), httpd.url, checkpoint_keys=keys)
        HttpWitnessClient(httpd.url, checkpoint_keys=keys).submit(bytes.fromhex(statement))
    assert [headers.get_all("Checkpoint-Key") for headers in httpd.seen] == [expected] * 4


def test_a_byte_string_issuer_selects_no_key():
    log = next(log for log in FIXTURES if log["alg"] == -49)
    outer = cbor2.loads(bytes.fromhex(log["statements_hex"][0]))
    parts = list(outer.value)
    header = dict(cbor2.loads(parts[0]))
    claims = dict(header[15])
    claims[1] = log["log_id"].encode()
    header[15] = claims
    parts[0] = cbor2.dumps(header, canonical=True)
    statement = cbor2.dumps(cbor2.CBORTag(18, parts))
    keys = [TrustedKey(log["log_id"], log["alg"], bytes.fromhex(log["public_key_hex"]))]
    # The trusted verifier refuses it, so no key is sent for it.
    assert checkpoint_key_header(statement, keys) == {}
