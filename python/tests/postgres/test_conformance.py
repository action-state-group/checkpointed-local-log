# SPDX-License-Identifier: Apache-2.0
"""The shared backend conformance vectors against PostgreSQL."""
from __future__ import annotations

import pytest

from cll.log import conformance
from cll.log.memory import MemoryStore
from tests.postgres.conftest import postgres_url, unique_log_id

WITH_COUNT = (*conformance.BACKEND_INTERFACES, "count")
_NAMES = [case.name for case in conformance.cases(MemoryStore)]


def _cases(url: str):
    from cll.log import postgres

    logs = {}

    def open_log():
        log_id = unique_log_id("conformance")
        postgres.init(url, log_id)
        store = postgres.open(url, log_id)
        logs[id(store)] = log_id
        return store

    def reopen(current):
        log_id = logs.pop(id(current))
        current.close()
        store = postgres.open(url, log_id)
        logs[id(store)] = log_id
        return store

    def transactional():
        log_id = unique_log_id("transaction")
        postgres.init(url, log_id)
        return conformance.TransactionSubject(postgres.open(url, log_id), postgres.open(url, log_id))

    cases = {case.name: case for case in conformance.cases(open_log, reopen, interfaces=WITH_COUNT)}
    for case in conformance.cases(transactional, interfaces=("entries", "checkpoint", "transaction")):
        if case.name.startswith("transaction/"):
            cases[case.name] = case
    return cases


@pytest.mark.parametrize("name", _NAMES, ids=[f"postgres/{name}" for name in _NAMES])
def test_conformance_vector(name):
    case = _cases(postgres_url())[name]
    if case.skip:
        pytest.skip(case.skip)
    case.run()


def test_the_transaction_cases_are_not_skipped():
    cases = _cases(postgres_url())
    assert [name for name, case in cases.items() if name.startswith("transaction/") and not case.skip] == [
        f"transaction/{name}" for name in ("commit", "rollback", "failure-dooms", "ended")
    ]
