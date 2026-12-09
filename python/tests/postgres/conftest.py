# SPDX-License-Identifier: Apache-2.0
"""A PostgreSQL server for these tests, named by ``CLL_POSTGRES_URL``."""
from __future__ import annotations

import os
import uuid

import pytest


def postgres_url() -> str:
    """The server URL. Unset skips the test locally and fails it in CI, so a
    missing service never passes silently; without psycopg it is skipped."""
    url = os.environ.get("CLL_POSTGRES_URL")
    if not url:
        if os.environ.get("CI"):
            pytest.fail("CLL_POSTGRES_URL is required in CI for the PostgreSQL tests")
        pytest.skip("CLL_POSTGRES_URL is not set")
    pytest.importorskip("psycopg")
    return url


def unique_log_id(prefix: str = "log") -> str:
    return f"{prefix}-{uuid.uuid4().hex}"
