# SPDX-License-Identifier: Apache-2.0
"""A PostgreSQL server for these tests, named by ``CLL_POSTGRES_URL``."""
from __future__ import annotations

import os
import uuid

import pytest


def postgres_url() -> str:
    """The server URL; the test is skipped without one or without psycopg."""
    url = os.environ.get("CLL_POSTGRES_URL")
    if not url:
        pytest.skip("CLL_POSTGRES_URL is not set")
    pytest.importorskip("psycopg")
    return url


def unique_log_id(prefix: str = "log") -> str:
    return f"{prefix}-{uuid.uuid4().hex}"
