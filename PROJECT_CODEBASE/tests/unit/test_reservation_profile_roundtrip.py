"""BR-13 / FR-16. Direct numeric pool config, HTTP read-back, and optional container round-trip tests."""

from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
import types
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient
import pytest

from executor.adapters import build_strategic_merge_patch

REPO_ROOT = Path(__file__).resolve().parents[2]
WORKLOAD_ROOT = REPO_ROOT / "workload"
RESERVATION_MAIN = WORKLOAD_ROOT / "reservation" / "app" / "main.py"


def _stub_module(monkeypatch: pytest.MonkeyPatch, name: str, *, is_pkg: bool = False, **attrs: Any) -> types.ModuleType:
    mod = types.ModuleType(name)
    if is_pkg:
        mod.__path__ = []  # type: ignore[attr-defined]
    for k, v in attrs.items():
        setattr(mod, k, v)
    monkeypatch.setitem(sys.modules, name, mod)
    return mod


def _ensure_container_only_stubs(monkeypatch: pytest.MonkeyPatch) -> None:
    if importlib.util.find_spec("psycopg") is None and "psycopg" not in sys.modules:
        pa = _stub_module(monkeypatch, "psycopg.adapt", AdaptersMap=type("AdaptersMap", (), {"__init__": lambda *a, **k: None}))
        ptj = _stub_module(monkeypatch, "psycopg.types.json", Jsonb=type("Jsonb", (), {}))
        ptc = _stub_module(monkeypatch, "psycopg.types.composite", CompositeInfo=type("CompositeInfo", (), {}))
        ptr = _stub_module(monkeypatch, "psycopg.types.range", RangeInfo=type("RangeInfo", (), {}))
        pt = _stub_module(monkeypatch, "psycopg.types", is_pkg=True, json=ptj, composite=ptc, range=ptr)
        _stub_module(
            monkeypatch,
            "psycopg",
            is_pkg=True,
            __version__="3.2.0",
            paramstyle="pyformat",
            Error=Exception,
            connect=None,
            adapters=type("Adapters", (), {})(),
            adapt=pa,
            types=pt,
        )

    if importlib.util.find_spec("opentelemetry.sdk") is None and "opentelemetry.sdk" not in sys.modules:
        noop = type("_Noop", (), {"__init__": lambda *a, **k: None})
        _stub_module(monkeypatch, "opentelemetry._logs", set_logger_provider=lambda *_a, **_k: None)
        _stub_module(monkeypatch, "opentelemetry.exporter", is_pkg=True)
        _stub_module(monkeypatch, "opentelemetry.exporter.otlp", is_pkg=True)
        _stub_module(monkeypatch, "opentelemetry.exporter.otlp.proto", is_pkg=True)
        _stub_module(monkeypatch, "opentelemetry.exporter.otlp.proto.http", is_pkg=True)
        _stub_module(monkeypatch, "opentelemetry.exporter.otlp.proto.http._log_exporter", OTLPLogExporter=noop)
        _stub_module(monkeypatch, "opentelemetry.exporter.otlp.proto.http.trace_exporter", OTLPSpanExporter=noop)
        _stub_module(monkeypatch, "opentelemetry.instrumentation", is_pkg=True)
        _stub_module(
            monkeypatch,
            "opentelemetry.instrumentation.fastapi",
            FastAPIInstrumentor=type("FastAPIInstrumentor", (), {"instrument_app": staticmethod(lambda *_a, **_k: None)}),
        )
        _stub_module(monkeypatch, "opentelemetry.sdk", is_pkg=True)
        _stub_module(monkeypatch, "opentelemetry.sdk._logs", LoggerProvider=noop, LoggingHandler=noop)
        _stub_module(monkeypatch, "opentelemetry.sdk._logs.export", BatchLogRecordProcessor=noop)
        _stub_module(
            monkeypatch,
            "opentelemetry.sdk.resources",
            Resource=type("Resource", (), {"create": staticmethod(lambda d=None: d or {})}),
        )
        from opentelemetry.trace import NoOpTracer

        _stub_module(
            monkeypatch,
            "opentelemetry.sdk.trace",
            TracerProvider=type(
                "TracerProvider",
                (),
                {
                    "__init__": lambda *a, **k: None,
                    "add_span_processor": lambda *a, **k: None,
                    "get_tracer": lambda *a, **k: NoOpTracer(),
                },
            ),
        )
        _stub_module(monkeypatch, "opentelemetry.sdk.trace.export", BatchSpanProcessor=noop)


def _load_reservation_module(monkeypatch: pytest.MonkeyPatch, env: dict[str, str | None], name: str) -> Any:
    _ensure_container_only_stubs(monkeypatch)
    if str(WORKLOAD_ROOT) not in sys.path:
        sys.path.insert(0, str(WORKLOAD_ROOT))
    for key in (
        "DB_POOL_SIZE",
        "DB_MAX_OVERFLOW",
        "DB_POOL_TIMEOUT_S",
        "POOL_PROFILE_CONFIGMAP",
        "POOL_PROFILE_ID",
    ):
        monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("OTEL_ENABLED", "false")
    for key, val in env.items():
        if val is None:
            monkeypatch.delenv(key, raising=False)
        else:
            monkeypatch.setenv(key, val)

    spec = importlib.util.spec_from_file_location(name, RESERVATION_MAIN)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.mark.req("R4, BR-13, FR-16")
@pytest.mark.parametrize(
    ("case_id", "env", "expected_size", "expected_overflow", "expected_timeout"),
    [
        (
            "baseline_15_5_2",
            {
                "POOL_PROFILE_CONFIGMAP": "reservation-pool-config",
                "POOL_PROFILE_ID": "prof-default-15-5",
                "DB_POOL_SIZE": "15",
                "DB_MAX_OVERFLOW": "5",
                "DB_POOL_TIMEOUT_S": "2.0",
            },
            15,
            5,
            2.0,
        ),
        (
            "fault_2_0_2",
            {
                "POOL_PROFILE_CONFIGMAP": "reservation-pool-config",
                "POOL_PROFILE_ID": "prof-fault-2-0",
                "DB_POOL_SIZE": "2",
                "DB_MAX_OVERFLOW": "0",
                "DB_POOL_TIMEOUT_S": "2.0",
            },
            2,
            0,
            2.0,
        ),
        (
            "good_10_5_5",
            {
                "POOL_PROFILE_CONFIGMAP": "reservation-pool-good",
                "POOL_PROFILE_ID": "reservation-pool-good-v1",
                "DB_POOL_SIZE": "10",
                "DB_MAX_OVERFLOW": "5",
                "DB_POOL_TIMEOUT_S": "5.0",
            },
            10,
            5,
            5.0,
        ),
        (
            "custom_12_4_3_5_not_hardcoded_from_label",
            {
                "POOL_PROFILE_CONFIGMAP": "reservation-pool-good",
                "POOL_PROFILE_ID": "reservation-pool-good-v1",
                "DB_POOL_SIZE": "12",
                "DB_MAX_OVERFLOW": "4",
                "DB_POOL_TIMEOUT_S": "3.5",
            },
            12,
            4,
            3.5,
        ),
    ],
)
def test_reservation_reads_numeric_env_and_exposes_pool_config_endpoints(
    monkeypatch: pytest.MonkeyPatch,
    case_id: str,
    env: dict[str, str | None],
    expected_size: int,
    expected_overflow: int,
    expected_timeout: float,
) -> None:
    mod = _load_reservation_module(monkeypatch, env, f"reservation_main_{case_id}")
    try:
        client = TestClient(mod.app)
        resp = client.get("/internal/pool-config")
        assert resp.status_code == 200
        body = resp.json()
        assert body["service"] == "reservation-service"
        assert body["profile_id"] == env.get("POOL_PROFILE_ID")
        assert body["profile_configmap"] == env.get("POOL_PROFILE_CONFIGMAP")
        assert body["pool_size"] == expected_size
        assert body["max_overflow"] == expected_overflow
        assert body["pool_timeout_s"] == pytest.approx(expected_timeout)
        assert body["checked_out"] == 0
        assert isinstance(body["overflow"], int)

        class _FakeCursor:
            def __enter__(self) -> _FakeCursor:
                return self

            def __exit__(self, *_args: Any) -> bool:
                return False

            def execute(self, _sql: str) -> None:
                return None

            def fetchone(self) -> tuple[int]:
                return (1,)

        class _FakeConn:
            def __enter__(self) -> _FakeConn:
                return self

            def __exit__(self, *_args: Any) -> bool:
                return False

            def cursor(self) -> _FakeCursor:
                return _FakeCursor()

        monkeypatch.setattr(mod.psycopg, "connect", lambda **_kwargs: _FakeConn(), raising=False)
        ready_resp = client.get("/health/ready")
        assert ready_resp.status_code == 200
        ready_body = ready_resp.json()
        assert ready_body["status"] == "ready"
        assert ready_body["service"] == "reservation-service"
        assert ready_body["pool"] == body
    finally:
        mod.engine.dispose()


@pytest.mark.req("R4, BR-13, FR-16")
@pytest.mark.parametrize(
    ("case_id", "env", "expected_msg"),
    [
        (
            "mismatched_id_for_good_cm",
            {
                "POOL_PROFILE_CONFIGMAP": "reservation-pool-good",
                "POOL_PROFILE_ID": "unapproved",
            },
            "RESERVATION_POOL_PROFILE_MISMATCH",
        ),
        (
            "missing_id_for_good_cm",
            {
                "POOL_PROFILE_CONFIGMAP": "reservation-pool-good",
                "POOL_PROFILE_ID": None,
            },
            "RESERVATION_POOL_PROFILE_MISMATCH",
        ),
        (
            "good_id_without_cm",
            {
                "POOL_PROFILE_CONFIGMAP": None,
                "POOL_PROFILE_ID": "reservation-pool-good-v1",
            },
            "UNKNOWN_RESERVATION_POOL_PROFILE",
        ),
        (
            "good_id_with_fault_cm",
            {
                "POOL_PROFILE_CONFIGMAP": "reservation-pool-fault",
                "POOL_PROFILE_ID": "reservation-pool-good-v1",
            },
            "UNKNOWN_RESERVATION_POOL_PROFILE",
        ),
        (
            "invalid_zero_pool_size",
            {"DB_POOL_SIZE": "0"},
            "INVALID_DB_POOL_SIZE",
        ),
        (
            "invalid_negative_overflow",
            {"DB_MAX_OVERFLOW": "-1"},
            "INVALID_DB_MAX_OVERFLOW",
        ),
        (
            "invalid_zero_timeout",
            {"DB_POOL_TIMEOUT_S": "0"},
            "INVALID_DB_POOL_TIMEOUT_S",
        ),
        (
            "invalid_non_numeric_pool_size",
            {"DB_POOL_SIZE": "abc"},
            "INVALID_DB_POOL_SIZE",
        ),
    ],
)
def test_reservation_rejects_mismatched_profiles_and_invalid_pool_bounds(
    monkeypatch: pytest.MonkeyPatch,
    case_id: str,
    env: dict[str, str | None],
    expected_msg: str,
) -> None:
    with pytest.raises(ValueError, match=expected_msg):
        _load_reservation_module(monkeypatch, env, f"reservation_main_err_{case_id}")


def test_reservation_profile_roundtrip():
    image = os.environ.get("RESERVATION_TEST_IMAGE")
    if not image:
        pytest.skip("Set RESERVATION_TEST_IMAGE to a locally built reservation image")
    baseline = dict(
        DB_POOL_SIZE="15",
        DB_MAX_OVERFLOW="5",
        DB_POOL_TIMEOUT_S="2.0",
        POOL_PROFILE_CONFIGMAP="reservation-pool-config",
        POOL_PROFILE_ID="prof-default-15-5",
    )

    def run(env):
        args = [
            "docker",
            "run",
            "--pull=never",
            "--rm",
            "--network=none",
            "--read-only",
            "--mount",
            f"type=bind,source={REPO_ROOT / 'workload/reservation/app/main.py'},target=/app/service/app/main.py,readonly",
        ]
        for k, v in env.items():
            args += ["-e", f"{k}={v}"]
        code = (
            "from fastapi.testclient import TestClient; "
            "from service.app.main import app; "
            "p = TestClient(app).get('/internal/pool-config').json(); "
            "print('READBACK', p['pool_size'], p['max_overflow'], p['pool_timeout_s'])"
        )
        return subprocess.run(
            [*args, "--entrypoint", "python", image, "-B", "-c", code],
            capture_output=True,
            text=True,
            timeout=40,
        )

    def patch(kind, name, pid):
        change = build_strategic_merge_patch(
            action_type=kind,
            container_name="reservation-service",
            expected_resource_version="1",
            proposed_change_json={"pool_profile_configmap": name, "pool_profile_id": pid},
        )
        return {i["name"]: i["value"] for i in change["spec"]["template"]["spec"]["containers"][0]["env"]}

    restore = patch("RESTORE_POOL_PROFILE", "reservation-pool-good", "reservation-pool-good-v1") | {
        "DB_POOL_SIZE": "10",
        "DB_MAX_OVERFLOW": "5",
        "DB_POOL_TIMEOUT_S": "5.0",
    }
    rollback = patch("COMPENSATING_REVERT", "reservation-pool-config", "prof-default-15-5") | {
        "DB_POOL_SIZE": "15",
        "DB_MAX_OVERFLOW": "5",
        "DB_POOL_TIMEOUT_S": "2.0",
    }
    for stage, env, expected in [
        ("baseline", baseline, "15 5 2.0"),
        ("restore", baseline | restore, "10 5 5.0"),
        ("rollback", baseline | restore | rollback, "15 5 2.0"),
    ]:
        result = run(env)
        assert result.returncode == 0 and "READBACK " + expected in result.stdout, result.stderr[-600:]
        print(stage, result.stdout.strip())
    denied = run(baseline | restore | {"POOL_PROFILE_ID": "unapproved"})
    assert denied.returncode != 0 and "RESERVATION_POOL_PROFILE_MISMATCH" in denied.stderr
    print("mismatched profile denied")
