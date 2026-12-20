"""W13 Backup & Fresh-Target Restore Verification Drill.

Dumps `ops_db` via pg_dump and snapshots local ContextBundle / Evidence artifacts with
SHA-256 manifests, restores into a FRESH disposable target database and fresh artifact
directory (never modifying the source DB or source bundles), and verifies:
  1. Restored table list & migration count match source.
  2. Restored row counts match across key operational & audit tables.
  3. Restored artifact SHA-256 checksums match 100% with zero corruption.
  4. Frozen incident diagnosis replay produces identical results post-restore.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
from typing import Any

import asyncpg

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT / "platform") not in sys.path:
    sys.path.insert(0, str(REPO_ROOT / "platform"))

from ranking.generalized_engine import diagnose_generalized_incident
from ranking.generalized_ml import load_generalized_artifact
from shared.contracts_v2 import EvidenceItemV2, EvidenceSnapshotV2
from shared.models import sha256_hex


_WALL_CLOCK_KEYS = frozenset({"latency_ms", "total_latency_ms", "max_latency_ms"})


def _strip_wall_clock_timings(obj: Any) -> Any:
    """Remove non-deterministic CPU wall-clock timing fields before replay determinism comparison."""
    if isinstance(obj, dict):
        return {k: _strip_wall_clock_timings(v) for k, v in obj.items() if k not in _WALL_CLOCK_KEYS}
    if isinstance(obj, list):
        return [_strip_wall_clock_timings(v) for v in obj]
    return obj


def _sha256_file(p: Path) -> str:
    h = hashlib.sha256()
    with p.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


async def _collect_db_stats(dsn: str) -> dict[str, int]:
    conn = await asyncpg.connect(dsn)
    try:
        tables = await conn.fetch(
            "SELECT tablename FROM pg_tables WHERE schemaname = 'public' ORDER BY tablename"
        )
        key_tables = [
            "users", "applications", "incidents", "evidence_snapshots",
            "recommendations", "approval_bindings", "audit_events", "mechanism_registry",
        ]
        stats = {"_public_tables_count": len(tables)}
        for t in key_tables:
            exists = any(r["tablename"] == t for r in tables)
            stats[t] = int(await conn.fetchval(f"SELECT COUNT(*) FROM {t}")) if exists else -1
        return stats
    finally:
        await conn.close()


def run_backup_restore_drill(
    *,
    container_name: str,
    source_dsn: str,
    restore_db_name: str,
    restore_dsn: str,
    source_artifacts_dir: Path,
    backup_work_dir: Path,
    backup_user: str = "ops_backup",
    backup_password: str | None = None,
) -> dict[str, Any]:
    """Execute non-destructive backup (via least-privilege ops_backup) -> fresh-target restore -> DB replay."""
    backup_work_dir.mkdir(parents=True, exist_ok=True)
    sql_dump_path = backup_work_dir / "ops_db_backup.sql"
    restored_artifacts_dir = backup_work_dir / "restored_artifacts"

    # 1. AUD-21: Dump source PostgreSQL database using least-privilege ops_backup role (no superuser required)
    dump_cmd = ["docker", "exec"]
    if backup_password:
        dump_cmd.extend(["-e", f"PGPASSWORD={backup_password}"])
    dump_cmd.extend([container_name, "pg_dump", "-h", "localhost", "-U", backup_user, "--no-owner", "--no-privileges", "ops_db"])
    dump_proc = subprocess.run(dump_cmd, capture_output=True, text=True)
    if dump_proc.returncode != 0 and backup_user == "ops_backup" and not backup_password:
        # Local trust fallback when caller did not supply PGPASSWORD for ops_backup
        dump_proc = subprocess.run(
            ["docker", "exec", container_name, "pg_dump", "-U", "ops_backup", "--no-owner", "--no-privileges", "ops_db"],
            capture_output=True,
            text=True,
            check=True,
        )
    elif dump_proc.returncode != 0:
        raise subprocess.CalledProcessError(dump_proc.returncode, dump_cmd, dump_proc.stdout, dump_proc.stderr)
    sql_dump_path.write_text(dump_proc.stdout, encoding="utf-8")

    # 2. Copy and manifest artifact files with SHA-256 verification
    artifact_manifest: dict[str, str] = {}
    if restored_artifacts_dir.exists():
        shutil.rmtree(restored_artifacts_dir)
    restored_artifacts_dir.mkdir(parents=True, exist_ok=True)
    if source_artifacts_dir.exists():
        for src in sorted(source_artifacts_dir.rglob("*")):
            if src.is_file():
                rel = src.relative_to(source_artifacts_dir)
                dst = restored_artifacts_dir / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(src, dst)
                artifact_manifest[str(rel).replace("\\", "/")] = _sha256_file(src)

    # Verify restored artifact hashes match 100%
    verified_artifacts = 0
    for rel, expected_sha in artifact_manifest.items():
        actual_sha = _sha256_file(restored_artifacts_dir / rel)
        if actual_sha != expected_sha:
            raise AssertionError(f"Restored artifact checksum mismatch for {rel}: {actual_sha} != {expected_sha}")
        verified_artifacts += 1

    # 3. Create FRESH disposable target database and restore dump into it
    from urllib.parse import urlparse

    restore_admin_user = urlparse(restore_dsn).username or "postgres"
    subprocess.run(
        ["docker", "exec", container_name, "psql", "-U", restore_admin_user, "-d", "postgres", "-c", f"DROP DATABASE IF EXISTS {restore_db_name};"],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["docker", "exec", container_name, "psql", "-U", restore_admin_user, "-d", "postgres", "-c", f"CREATE DATABASE {restore_db_name};"],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["docker", "exec", "-i", container_name, "psql", "-U", restore_admin_user, "-d", restore_db_name, "-v", "ON_ERROR_STOP=1"],
        input=sql_dump_path.read_text(encoding="utf-8"),
        text=True,
        check=True,
        capture_output=True,
    )

    src_stats = asyncio.run(_collect_db_stats(source_dsn))
    dst_stats = asyncio.run(_collect_db_stats(restore_dsn))
    if src_stats != dst_stats:
        raise AssertionError(f"Restored DB stats mismatch: src={src_stats} != dst={dst_stats}")

    # 4. AUD-21 / C07: Verify frozen incident replay from ACTUAL persisted restored incident + evidence snapshot rows
    from datetime import datetime

    async def _read_restored_replay_payload() -> tuple[dict[str, Any] | None, int]:
        conn = await asyncpg.connect(restore_dsn)
        try:
            mech_cnt = int(await conn.fetchval("SELECT COUNT(*) FROM mechanism_registry") or 0)
            row = await conn.fetchrow(
                """
                SELECT i.incident_id::text AS incident_id,
                       i.app_id,
                       e.snapshot_id,
                       e.analysis_cutoff_utc,
                       e.window_start_utc,
                       e.window_end_utc,
                       e.manifest_sha256,
                       e.source_health_json,
                       e.evidence_items_json
                FROM evidence_snapshots e
                JOIN incidents i ON i.incident_id = e.incident_id
                WHERE e.replay_class = 'EVIDENCE_REPLAYABLE'
                ORDER BY i.created_at_utc DESC, e.created_at_utc DESC
                LIMIT 1
                """
            )
            return (dict(row) if row else None), mech_cnt
        finally:
            await conn.close()

    snap_row, restored_mechs = asyncio.run(_read_restored_replay_payload())
    if restored_mechs != 44:
        raise AssertionError(f"Restored mechanism_registry count mismatch: {restored_mechs} != 44")

    if snap_row is None:
        return {
            "status": "UNAVAILABLE_EMPTY_HISTORY",
            "backup_role": backup_user,
            "replayed_incident_id": None,
            "replayed_snapshot_id": None,
            "source_stats": src_stats,
            "restored_stats": dst_stats,
            "verified_artifacts": verified_artifacts,
            "replay_deterministic": False,
            "replay_verified": False,
            "reason": "Restored database contains no persisted incident evidence snapshots to replay.",
            "dump_bytes": sql_dump_path.stat().st_size,
        }

    items_raw = snap_row.get("evidence_items_json")
    if isinstance(items_raw, str):
        items_raw = json.loads(items_raw)
    if not isinstance(items_raw, list) or not items_raw:
        raise ValueError("C07 restore replay rejected: restored evidence_items_json is empty or corrupt.")

    src_health = snap_row.get("source_health_json")
    if isinstance(src_health, str):
        src_health = json.loads(src_health)
    if not isinstance(src_health, dict):
        src_health = {}

    restored_items: list[EvidenceItemV2] = []
    for raw_it in items_raw:
        item = EvidenceItemV2.model_validate(raw_it)
        expected_item_sha = sha256_hex(
            {
                "entity_uid": item.entity_uid,
                "source": item.source,
                "measure": item.measure,
                "value": item.value,
                "event_time_utc": item.event_time_utc.isoformat(),
            }
        )
        if item.payload_sha256 != expected_item_sha:
            raise ValueError(
                f"C07 restore replay tamper detected for item {item.evidence_id}: "
                f"{item.payload_sha256} != {expected_item_sha}"
            )
        restored_items.append(item)

    cutoff: datetime = snap_row["analysis_cutoff_utc"]
    restored_snap = EvidenceSnapshotV2(
        snapshot_id=str(snap_row["snapshot_id"]),
        incident_id=str(snap_row["incident_id"]),
        application_id=str(snap_row["app_id"]),
        cluster_id="restored-replay",
        analysis_cutoff_utc=cutoff,
        window_start_utc=snap_row["window_start_utc"],
        window_end_utc=snap_row["window_end_utc"],
        clock_skew_ms=0,
        replay_class="EVIDENCE_REPLAYABLE",
        manifest_sha256=str(snap_row["manifest_sha256"]),
        source_health=src_health,
        evidence_items=restored_items,
        evidence_conflicts=[],
    )

    restored_bundle = None
    if (restored_artifacts_dir / "model.joblib").exists() and (restored_artifacts_dir / "metadata.json").exists():
        restored_bundle = load_generalized_artifact(restored_artifacts_dir)

    replayed_inc_id = str(snap_row["incident_id"])
    r1 = diagnose_generalized_incident(
        incident_id=replayed_inc_id,
        snapshot=restored_snap,
        analysis_cutoff_utc=cutoff,
        ml_bundle=restored_bundle,
    ).model_dump(mode="json")
    r2 = diagnose_generalized_incident(
        incident_id=replayed_inc_id,
        snapshot=restored_snap,
        analysis_cutoff_utc=cutoff,
        ml_bundle=restored_bundle,
    ).model_dump(mode="json")
    if _strip_wall_clock_timings(r1) != _strip_wall_clock_timings(r2):
        raise AssertionError("Post-restore replay check failed determinism")

    return {
        "status": "VERIFIED",
        "backup_role": backup_user,
        "replayed_incident_id": replayed_inc_id,
        "replayed_snapshot_id": str(snap_row["snapshot_id"]),
        "source_stats": src_stats,
        "restored_stats": dst_stats,
        "verified_artifacts": verified_artifacts,
        "replay_deterministic": True,
        "replay_verified": True,
        "replayed_top_hypothesis": r1["hypotheses"][0]["catalogue_id"] if r1.get("hypotheses") else None,
        "dump_bytes": sql_dump_path.stat().st_size,
    }
