"""Functional readiness & progress tracker for all 7 AIOps deployables (FND-04)."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import socket
import sys
import uuid
from typing import Any


class FunctionalHeartbeat:
    """Tracks real processing progress so stalled processes report NOT_READY even if PID alive."""

    def __init__(self, component_name: str, stall_threshold_seconds: float = 90.0) -> None:
        self.component_name = component_name
        self.instance_id = f"{component_name}-{socket.gethostname()}-{os.getpid()}-{uuid.uuid4().hex[:6]}"
        self.build_id = os.getenv("AIOPS_BUILD_ID", "dev-0.2.0")
        self.started_at_utc = datetime.now(timezone.utc)
        self.last_progress_at_utc = self.started_at_utc
        self.last_loop_tick_utc = self.started_at_utc
        self.stall_threshold_seconds = stall_threshold_seconds
        self.current_job_id: str | None = None
        self.current_phase: str = "IDLE"
        self.oldest_queue_age_s: float = 0.0
        self.dependency_health: dict[str, str] = {}
        self.last_successful_k8s_read_utc: datetime | None = None
        self.last_successful_db_tx_utc: datetime | None = None
        self.last_successful_artifact_io_utc: datetime | None = None
        self._explicit_not_ready_reason: str | None = None

    def mark_progress(
        self,
        phase: str,
        *,
        job_id: str | None = None,
        db_ok: bool = False,
        k8s_ok: bool = False,
        artifact_ok: bool = False,
    ) -> None:
        now = datetime.now(timezone.utc)
        self.last_progress_at_utc = now
        self.current_phase = phase
        self.current_job_id = job_id
        if db_ok:
            self.last_successful_db_tx_utc = now
            self.dependency_health["ops_db"] = "AVAILABLE"
        if k8s_ok:
            self.last_successful_k8s_read_utc = now
            self.dependency_health["kubernetes_api"] = "AVAILABLE"
        if artifact_ok:
            self.last_successful_artifact_io_utc = now
            self.dependency_health["object_store"] = "AVAILABLE"
        self.write_probe_file(now)

    def write_probe_file(self, now: datetime | None = None) -> None:
        """Persist functional progress probe file for Kubernetes FND-03 / C06 probes."""
        tick = now or datetime.now(timezone.utc)
        self.last_loop_tick_utc = tick
        probe_path = os.getenv("AIOPS_HEARTBEAT_FILE", "/tmp/aiops-heartbeat.json")
        if not probe_path:
            return
        try:
            p = Path(probe_path)
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(json.dumps(self.snapshot(tick)), encoding="utf-8")
        except OSError:
            pass

    def set_dependency_state(self, name: str, status: str) -> None:
        self.dependency_health[name] = status

    def set_not_ready(self, reason: str | None) -> None:
        self._explicit_not_ready_reason = reason

    def readiness_state(self, now: datetime | None = None) -> str:
        if self._explicit_not_ready_reason:
            return "NOT_READY_FOR_WRITES" if "executor" in self.component_name or "broker" in self.component_name else "NOT_READY"
        cur = now or datetime.now(timezone.utc)
        lag = (cur - self.last_progress_at_utc).total_seconds()
        if lag > self.stall_threshold_seconds:
            return "STALLED_DEGRADED"
        if any(v in ("UNAVAILABLE", "STALE") for v in self.dependency_health.values()):
            return "DEGRADED"
        return "READY"

    def snapshot(self, now: datetime | None = None) -> dict[str, Any]:
        cur = now or datetime.now(timezone.utc)
        return {
            "component_name": self.component_name,
            "instance_id": self.instance_id,
            "build_id": self.build_id,
            "started_at_utc": self.started_at_utc.isoformat(),
            "last_progress_at_utc": self.last_progress_at_utc.isoformat(),
            "last_loop_tick_utc": self.last_loop_tick_utc.isoformat(),
            "stall_seconds": round((cur - self.last_progress_at_utc).total_seconds(), 2),
            "current_job_id": self.current_job_id,
            "current_phase": self.current_phase,
            "oldest_queue_age_s": self.oldest_queue_age_s,
            "dependency_health": dict(self.dependency_health),
            "readiness_state": self.readiness_state(cur),
            "not_ready_reason": self._explicit_not_ready_reason,
        }

    async def persist(self, conn: Any) -> None:
        snap = self.snapshot()
        await conn.execute(
            """
            INSERT INTO service_heartbeats (
                service_name, status, details_json, last_heartbeat_utc,
                instance_id, build_id, started_at_utc, current_job_id,
                current_phase, oldest_queue_age_s, dependency_health_json,
                last_successful_k8s_read_utc, last_successful_db_tx_utc,
                last_successful_artifact_io_utc, readiness_state
            )
            VALUES ($1, $2, $3::jsonb, NOW(), $4, $5, $6, $7, $8, $9, $10::jsonb, $11, $12, $13, $14)
            ON CONFLICT (service_name) DO UPDATE SET
                status = EXCLUDED.status,
                details_json = EXCLUDED.details_json,
                last_heartbeat_utc = NOW(),
                instance_id = EXCLUDED.instance_id,
                current_job_id = EXCLUDED.current_job_id,
                current_phase = EXCLUDED.current_phase,
                oldest_queue_age_s = EXCLUDED.oldest_queue_age_s,
                dependency_health_json = EXCLUDED.dependency_health_json,
                last_successful_k8s_read_utc = EXCLUDED.last_successful_k8s_read_utc,
                last_successful_db_tx_utc = EXCLUDED.last_successful_db_tx_utc,
                last_successful_artifact_io_utc = EXCLUDED.last_successful_artifact_io_utc,
                readiness_state = EXCLUDED.readiness_state
            """,
            self.component_name,
            "HEALTHY" if snap["readiness_state"] == "READY" else "DEGRADED",
            json.dumps(snap),
            self.instance_id,
            self.build_id,
            self.started_at_utc,
            self.current_job_id,
            self.current_phase,
            self.oldest_queue_age_s,
            json.dumps(self.dependency_health),
            self.last_successful_k8s_read_utc,
            self.last_successful_db_tx_utc,
            self.last_successful_artifact_io_utc,
            snap["readiness_state"],
        )


def check_probe_file(path: str | None = None, max_age_s: float = 90.0, mode: str = "liveness") -> int:
    """FND-03 / C06 Kubernetes probe check: separates liveness loop tick from dependency readiness."""
    p = Path(path or os.getenv("AIOPS_HEARTBEAT_FILE", "/tmp/aiops-heartbeat.json"))
    if not p.exists():
        return 1
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
        last = datetime.fromisoformat(str(data["last_progress_at_utc"]))
        tick = datetime.fromisoformat(str(data.get("last_loop_tick_utc") or data["last_progress_at_utc"]))
        now = datetime.now(timezone.utc)
        age = (now - last).total_seconds()
        tick_age = (now - tick).total_seconds()
        if mode == "liveness":
            return 0 if tick_age <= max_age_s else 1
        if age > max_age_s or data.get("readiness_state") == "STALLED_DEGRADED":
            return 1
        deps = data.get("dependency_health") or {}
        if deps.get("ops_db") == "UNAVAILABLE":
            return 1
        if data.get("readiness_state") == "NOT_READY":
            return 1
        return 0
    except Exception:
        return 1


if __name__ == "__main__":
    import argparse

    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--file", default=None)
    ap.add_argument("--max-age", type=float, default=90.0)
    ap.add_argument("--mode", choices=("liveness", "readiness"), default="liveness")
    args = ap.parse_args()
    sys.exit(check_probe_file(args.file, args.max_age, args.mode) if args.check else 0)
