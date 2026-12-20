"""Structured JSON log deduplication, taxonomy mapping, and anti-leakage sanitization."""

from __future__ import annotations

import hashlib
import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from .models import parse_utc

# Canonical allowlisted error categories matching docs/05 and docs/06
CANONICAL_ERROR_CATEGORIES: dict[str, str] = {
    "POOL_ACQUIRE_TIMEOUT": "POOL_TIMEOUT",
    "POOL_TIMEOUT": "POOL_TIMEOUT",
    "QUEUEPOOL_TIMEOUT": "POOL_TIMEOUT",
    "DB_LOCK_WAIT": "DB_LOCK_WAIT",
    "DB_LOCK_WAIT_TIMEOUT": "DB_LOCK_WAIT",
    "LOCK_NOT_AVAILABLE": "DB_LOCK_WAIT",
    "DEADLOCK_DETECTED": "DB_LOCK_WAIT",
    "APP_HANDLER_ERR": "APP_HANDLER_ERR",
    "UNHANDLED_EXCEPTION": "APP_HANDLER_ERR",
    "INTERNAL_SERVER_ERROR": "APP_HANDLER_ERR",
    "DOWNSTREAM_TIMEOUT": "DOWNSTREAM_TIMEOUT",
    "UPSTREAM_TIMEOUT": "DOWNSTREAM_TIMEOUT",
    "DEPENDENCY_UNAVAILABLE": "DOWNSTREAM_TIMEOUT",
    "CONFLICT_EXPECTED": "CONFLICT_EXPECTED",
}

_LEAKAGE_PATTERN = re.compile(r"\b(F[1-4]|C[1-5]|fault_id|scenario_id|ground_truth)\b", re.IGNORECASE)
_SECRET_PATTERN = re.compile(
    r"(Authorization|Cookie|password|secret|token)\s*[:=]\s*\S+",
    re.IGNORECASE,
)


@dataclass(frozen=True)
class LogRecord:
    ts_utc: str
    service: str
    level: str
    error_category: str
    trace_id: str | None
    span_id: str | None
    message: str
    operation: str | None = None
    outcome: str | None = None


@dataclass
class DedupLogGroup:
    group_id: str
    service: str
    error_category: str
    trace_id: str | None
    raw_count: int
    first_ts_utc: str
    sample_message: str


@dataclass
class ComponentLogSummary:
    component_uid: str
    raw_log_count: int
    dedup_group_count: int
    category_counts: dict[str, int] = field(default_factory=dict)
    category_rates: dict[str, float] = field(default_factory=dict)
    dedup_groups: list[DedupLogGroup] = field(default_factory=list)


def sanitize_log_message(message: str) -> str:
    """Redact credentials and strip any forbidden benchmark leakage tokens."""
    redacted = _SECRET_PATTERN.sub(r"\1=[REDACTED]", message)
    redacted = _LEAKAGE_PATTERN.sub("[REDACTED_META]", redacted)
    return redacted[:300]


def normalize_error_category(raw_category: str | None, message: str = "") -> str:
    """Map structured error_category (or fallback keyword) into allowlisted taxonomy."""
    if raw_category:
        key = raw_category.strip().upper()
        if key in CANONICAL_ERROR_CATEGORIES:
            return CANONICAL_ERROR_CATEGORIES[key]
    msg_l = message.lower()
    if "queuepool" in msg_l or "pool" in msg_l and "timeout" in msg_l:
        return "POOL_TIMEOUT"
    if "lock" in msg_l and ("timeout" in msg_l or "wait" in msg_l or "not available" in msg_l):
        return "DB_LOCK_WAIT"
    if "timeout" in msg_l or "504" in msg_l or "502" in msg_l:
        return "DOWNSTREAM_TIMEOUT"
    if "exception" in msg_l or "traceback" in msg_l or "500" in msg_l:
        return "APP_HANDLER_ERR"
    return "UNCATEGORIZED"


def deduplicate_logs(
    records: list[LogRecord],
    analysis_cutoff_utc: datetime,
    request_counts_by_service: dict[str, float] | None = None,
    laplace_eps: float = 1e-4,
) -> dict[str, ComponentLogSummary]:
    """
    Enforce anti-future cutoff and collapse logs sharing `(trace_id, service, error_category)`
    into a single `group_id` so retries/stack-traces never inflate anomaly rates (docs/06 §6.2B).
    """
    req_counts = request_counts_by_service or {}
    raw_per_svc: dict[str, int] = defaultdict(int)
    grouped: dict[tuple[str, str, str], list[LogRecord]] = defaultdict(list)

    for rec in records:
        try:
            rec_dt = parse_utc(rec.ts_utc)
        except Exception:
            continue
        if rec_dt > analysis_cutoff_utc:
            continue  # Strict anti-future cutoff (boundary == cutoff is inclusive)
        if rec.level.upper() not in ("ERROR", "WARN", "WARNING", "CRITICAL"):
            continue
        cat = normalize_error_category(rec.error_category, rec.message)
        if cat == "CONFLICT_EXPECTED":
            continue  # Expected 409 seat conflicts are not operational errors
        raw_per_svc[rec.service] += 1
        # Deduplicate strictly on (trace_id, service, error_category); fallback to ts bucket if no trace_id
        trace_key = rec.trace_id if rec.trace_id else f"notrace:{rec.ts_utc[:19]}"
        grouped[(rec.service, cat, trace_key)].append(rec)

    groups_by_svc: dict[str, list[DedupLogGroup]] = defaultdict(list)
    cat_counts_by_svc: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))

    for (svc, cat, trace_key), items in sorted(grouped.items()):
        items_sorted = sorted(items, key=lambda r: r.ts_utc)
        gid_hash = hashlib.sha256(f"{svc}|{cat}|{trace_key}".encode("utf-8")).hexdigest()[:12]
        group = DedupLogGroup(
            group_id=f"evg_{gid_hash}",
            service=svc,
            error_category=cat,
            trace_id=items_sorted[0].trace_id,
            raw_count=len(items_sorted),
            first_ts_utc=items_sorted[0].ts_utc,
            sample_message=sanitize_log_message(items_sorted[0].message),
        )
        groups_by_svc[svc].append(group)
        cat_counts_by_svc[svc][cat] += 1

    summaries: dict[str, ComponentLogSummary] = {}
    all_services = sorted(set(raw_per_svc.keys()) | set(groups_by_svc.keys()))
    for svc in all_services:
        denom = max(float(req_counts.get(svc, 0.0)), 1.0)
        counts = dict(cat_counts_by_svc[svc])
        rates = {
            cat: round((cnt + laplace_eps) / denom, 6)
            for cat, cnt in counts.items()
        }
        summaries[svc] = ComponentLogSummary(
            component_uid=svc,
            raw_log_count=raw_per_svc[svc],
            dedup_group_count=len(groups_by_svc[svc]),
            category_counts=counts,
            category_rates=rates,
            dedup_groups=groups_by_svc[svc],
        )
    return summaries


def parse_loki_query_response(payload: dict[str, Any]) -> list[LogRecord]:
    """Parse Loki `/loki/api/v1/query_range` JSON payload into LogRecords."""
    import json

    records: list[LogRecord] = []
    results = payload.get("data", {}).get("result", [])
    for stream in results:
        labels = stream.get("stream", {})
        default_svc = (
            labels.get("service")
            or labels.get("service_name")
            or labels.get("k8s_container_name")
            or labels.get("app")
            or "unknown-service"
        )
        default_lvl = str(
            labels.get("level")
            or labels.get("severity_text")
            or labels.get("detected_level")
            or "INFO"
        ).upper()
        for ts_ns_str, line in stream.get("values", []):
            try:
                parsed = json.loads(line) if isinstance(line, str) and line.lstrip().startswith("{") else {}
            except json.JSONDecodeError:
                parsed = {}
            ts_utc = parsed.get("ts_utc")
            if not ts_utc:
                ts_sec = int(ts_ns_str) / 1_000_000_000.0
                from datetime import datetime, timezone

                ts_utc = datetime.fromtimestamp(ts_sec, tz=timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
            records.append(
                LogRecord(
                    ts_utc=str(ts_utc),
                    service=str(parsed.get("service") or default_svc),
                    level=str(parsed.get("level") or default_lvl).upper(),
                    error_category=str(parsed.get("error_category") or labels.get("error_category") or ""),
                    trace_id=parsed.get("trace_id") or labels.get("trace_id_hex") or labels.get("trace_id") or None,
                    span_id=parsed.get("span_id") or labels.get("span_id_hex") or labels.get("span_id") or None,
                    message=str(parsed.get("message") or line),
                    operation=parsed.get("operation") or labels.get("operation"),
                    outcome=parsed.get("outcome") or labels.get("outcome"),
                )
            )
    return records
