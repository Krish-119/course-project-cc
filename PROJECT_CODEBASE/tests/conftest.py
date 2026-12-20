"""Shared pytest configuration and independent test fixtures.

All tests are derived strictly from docs/05-16 (FR, NFR, BR, ADR, FT specs).
Tests register @pytest.mark.req("...") for full requirements traceability.
"""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Any

import httpx
import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
PLATFORM_ROOT = REPO_ROOT / "platform"
for _p in (str(REPO_ROOT), str(PLATFORM_ROOT)):
    if _p not in sys.path:
        sys.path.insert(0, _p)


def pytest_configure(config: pytest.Config) -> None:
    config.addinivalue_line(
        "markers",
        "req(ids): cite originating requirement/rule/gate IDs (e.g. FR-12, BR-16, FT-01)",
    )
    config.addinivalue_line("markers", "live_db: requires live PostgreSQL (app_db/ops_db)")
    config.addinivalue_line("markers", "live_api: requires live operations-api on port 8000")
    config.addinivalue_line("markers", "live_workload: requires live workload stack on ports 8001-8003")
    config.addinivalue_line("markers", "live_console: requires live operations-console UI")


@pytest.fixture(scope="session")
def repo_root() -> Path:
    return REPO_ROOT


@pytest.fixture(scope="session")
def api_base_url() -> str:
    return os.getenv("AIOPS_API_URL", "http://127.0.0.1:8000").rstrip("/")


@pytest.fixture(scope="session")
def gateway_base_url() -> str:
    return os.getenv("AIOPS_GATEWAY_URL", "http://127.0.0.1:18001").rstrip("/")


@pytest.fixture(scope="session")
def console_base_url() -> str:
    return os.getenv("AIOPS_CONSOLE_URL", "http://127.0.0.1:5173").rstrip("/")


@pytest.fixture(scope="session")
def app_db_dsn() -> str:
    return os.getenv(
        "AIOPS_APP_DB_DSN",
        "postgresql://app_writer:dev_app_writer_change_me@127.0.0.1:5432/app_db",
    )


@pytest.fixture(scope="session")
def ops_db_dsn() -> str:
    return os.getenv(
        "AIOPS_OPS_DB_DSN",
        "postgresql://ops_api:dev_ops_api_change_me@127.0.0.1:5433/ops_db",
    )


def is_http_reachable(url: str, timeout: float = 1.5) -> bool:
    try:
        resp = httpx.get(url, timeout=timeout)
        return resp.status_code < 500
    except Exception:
        return False


def assert_standard_error_envelope(body: Any) -> None:
    """Assert docs/11 §11.1 standard error envelope: {error: {code, message, request_id, retryable}}."""
    assert isinstance(body, dict), f"Expected JSON object error body, got {type(body)}"
    assert "error" in body, f"Missing top-level 'error' key in {body}"
    err = body["error"]
    assert isinstance(err, dict), f"Expected 'error' object, got {type(err)}"
    for key in ("code", "message", "request_id", "retryable"):
        assert key in err, f"Missing required error.{key} in {err}"
    assert isinstance(err["code"], str) and err["code"], "error.code must be non-empty str"
    assert isinstance(err["message"], str) and err["message"], "error.message must be non-empty str"
    assert isinstance(err["request_id"], str) and err["request_id"], "error.request_id must be non-empty str"
    assert isinstance(err["retryable"], bool), "error.retryable must be bool"
