"""Shared OpenTelemetry, structured JSON logging, and Prometheus helpers for workload services."""

from __future__ import annotations

import json
import logging
import os
import socket
import sys
import time
import uuid
from datetime import datetime, timezone
from typing import Any

from fastapi import FastAPI, Request, Response
from opentelemetry import propagate, trace
from opentelemetry._logs import set_logger_provider
from opentelemetry.exporter.otlp.proto.http._log_exporter import OTLPLogExporter
from opentelemetry.exporter.otlp.proto.http.trace_exporter import OTLPSpanExporter
from opentelemetry.instrumentation.fastapi import FastAPIInstrumentor
from opentelemetry.sdk._logs import LoggerProvider, LoggingHandler
from opentelemetry.sdk._logs.export import BatchLogRecordProcessor
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import TracerProvider
from opentelemetry.sdk.trace.export import BatchSpanProcessor
from opentelemetry.trace.propagation.tracecontext import TraceContextTextMapPropagator
from prometheus_client import CONTENT_TYPE_LATEST, Counter, Gauge, Histogram, generate_latest

# Prometheus RED + DB pool metrics (docs/06_CONTEXT_BUILDER.md §6.2 A — strictly low-cardinality labels)
HTTP_REQUESTS_TOTAL = Counter(
    "http_requests_total",
    "Total HTTP requests handled by service",
    ["service", "route", "status_class"],
)
HTTP_REQUEST_DURATION_SECONDS = Histogram(
    "http_request_duration_seconds",
    "HTTP request latency in seconds",
    ["service", "route"],
    buckets=(0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 5.0, 10.0),
)
DB_POOL_CHECKED_OUT = Gauge(
    "db_pool_checked_out_connections",
    "Current checked-out SQLAlchemy DB pool connections",
    ["service"],
)
DB_POOL_SIZE_CONFIGURED = Gauge(
    "db_pool_size_configured",
    "Configured max SQLAlchemy DB pool capacity (pool_size + max_overflow)",
    ["service"],
)
DB_POOL_ACQUIRE_DURATION_SECONDS = Histogram(
    "db_pool_acquire_duration_seconds",
    "Duration spent waiting to acquire a connection from the SQLAlchemy pool",
    ["service"],
    buckets=(0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 5.0),
)

_OTEL_LOGGER: logging.Logger | None = None
_SERVICE_NAME = "unknown-service"
_NAMESPACE = "app-workload"
_POD_NAME = socket.gethostname()


def init_telemetry(app: FastAPI, service_name: str) -> trace.Tracer:
    """Configure OTel tracing/logging, W3C propagation, and Prometheus HTTP instrumentation."""
    global _OTEL_LOGGER, _SERVICE_NAME, _NAMESPACE, _POD_NAME
    _SERVICE_NAME = service_name
    _NAMESPACE = os.getenv("SERVICE_NAMESPACE", "app-workload")
    _POD_NAME = os.getenv("POD_NAME", socket.gethostname())
    otlp_base = os.getenv("OTEL_EXPORTER_OTLP_ENDPOINT", "http://otel-collector:4318").rstrip("/")
    otel_enabled = os.getenv("OTEL_ENABLED", "true").lower() == "true"

    resource = Resource.create(
        {
            "service.name": service_name,
            "service.namespace": _NAMESPACE,
            "k8s.pod.name": _POD_NAME,
            "service.version": os.getenv("SERVICE_VERSION", "0.1.0"),
        }
    )

    propagate.set_global_textmap(TraceContextTextMapPropagator())
    tracer_provider = TracerProvider(resource=resource)
    if otel_enabled:
        span_exporter = OTLPSpanExporter(endpoint=f"{otlp_base}/v1/traces", timeout=3)
        tracer_provider.add_span_processor(
            BatchSpanProcessor(span_exporter, schedule_delay_millis=500, max_export_batch_size=256)
        )
    trace.set_tracer_provider(tracer_provider)
    FastAPIInstrumentor.instrument_app(app, excluded_urls="/metrics,/health/live,/health/ready")

    # OTel OTLP log exporter so structured logs reach Loki reliably in both Compose and KIND
    otel_logger = logging.getLogger(f"aiops.otel.{service_name}")
    otel_logger.setLevel(logging.INFO)
    otel_logger.propagate = False
    if otel_enabled and not otel_logger.handlers:
        logger_provider = LoggerProvider(resource=resource)
        log_exporter = OTLPLogExporter(endpoint=f"{otlp_base}/v1/logs", timeout=3)
        logger_provider.add_log_record_processor(
            BatchLogRecordProcessor(log_exporter, schedule_delay_millis=500, max_export_batch_size=256)
        )
        set_logger_provider(logger_provider)
        otel_logger.addHandler(LoggingHandler(level=logging.INFO, logger_provider=logger_provider))
    _OTEL_LOGGER = otel_logger

    @app.middleware("http")
    async def metrics_and_request_id_middleware(request: Request, call_next: Any) -> Response:
        req_id = request.headers.get("x-request-id") or f"req_{uuid.uuid4().hex[:12]}"
        request.state.request_id = req_id
        t0 = time.perf_counter()
        status_code = 500
        try:
            response = await call_next(request)
            status_code = response.status_code
            response.headers["X-Request-ID"] = req_id
            return response
        finally:
            elapsed = time.perf_counter() - t0
            route_obj = request.scope.get("route")
            route_tpl = getattr(route_obj, "path", request.url.path)
            if route_tpl not in ("/metrics", "/health/live", "/health/ready"):
                status_class = f"{status_code // 100}xx"
                HTTP_REQUESTS_TOTAL.labels(
                    service=service_name, route=route_tpl, status_class=status_class
                ).inc()
                HTTP_REQUEST_DURATION_SECONDS.labels(
                    service=service_name, route=route_tpl
                ).observe(elapsed)

    @app.get("/metrics", include_in_schema=False)
    def prometheus_metrics() -> Response:
        return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)

    return trace.get_tracer(service_name)


def current_trace_ids() -> tuple[str, str]:
    """Return active W3C (trace_id, span_id) hex strings or empty strings if unsampled."""
    span = trace.get_current_span()
    ctx = span.get_span_context() if span else None
    if ctx and ctx.is_valid:
        return f"{ctx.trace_id:032x}", f"{ctx.span_id:016x}"
    return "", ""


def log_event(
    *,
    level: str,
    operation: str,
    outcome: str,
    error_category: str,
    request_id: str,
    message: str,
) -> None:
    """Emit structured JSON log to stdout and OTel OTLP log pipeline (docs/06 §6.2 B)."""
    trace_id, span_id = current_trace_ids()
    record = {
        "ts_utc": datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
        "service": _SERVICE_NAME,
        "namespace": _NAMESPACE,
        "pod": _POD_NAME,
        "level": level.upper(),
        "operation": operation,
        "error_category": error_category,
        "outcome": outcome,
        "trace_id": trace_id,
        "span_id": span_id,
        "request_id": request_id,
        "message": message,
    }
    serialized = json.dumps(record, separators=(",", ":"))
    sys.stdout.write(serialized + "\n")
    sys.stdout.flush()

    if _OTEL_LOGGER is not None:
        lvl = getattr(logging, level.upper(), logging.INFO)
        _OTEL_LOGGER.log(
            lvl,
            serialized,
            extra={
                "service": _SERVICE_NAME,
                "namespace": _NAMESPACE,
                "pod": _POD_NAME,
                "operation": operation,
                "error_category": error_category,
                "outcome": outcome,
                "request_id": request_id,
                "trace_id_hex": trace_id,
                "span_id_hex": span_id,
            },
        )
