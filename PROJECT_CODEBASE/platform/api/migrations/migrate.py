"""Idempotent PostgreSQL 16 + pgvector migration and seed runner for ops_db."""

from __future__ import annotations

import argparse
import asyncio
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import sys

# Ensure platform/ is importable without shadowing stdlib 'platform'
_PLATFORM_DIR = Path(__file__).resolve().parents[2]
if str(_PLATFORM_DIR) not in sys.path:
    sys.path.insert(0, str(_PLATFORM_DIR))

import asyncpg

from shared.config import get_settings
from shared.db import normalize_asyncpg_dsn
from shared.models import sha256_hex
from shared.registry import get_action_registry, get_failure_catalogue
from shared.security import hash_password

MIGRATIONS_DIR = Path(__file__).resolve().parent

# Synthetic local-lab accounts (non-production; documented for course demo & RBAC testing)
SEED_USERS = [
    ("admin", os.getenv("AIOPS_SEED_ADMIN_PASS", "Admin@AIOps2026!"), "ADMIN"),
    ("operator", os.getenv("AIOPS_SEED_OPERATOR_PASS", "Operator@AIOps2026!"), "OPERATOR"),
    ("viewer", os.getenv("AIOPS_SEED_VIEWER_PASS", "Viewer@AIOps2026!"), "VIEWER"),
]


async def apply_migrations(conn: asyncpg.Connection) -> list[str]:
    await conn.execute(
        """
        CREATE TABLE IF NOT EXISTS schema_migrations (
            filename       VARCHAR(128) PRIMARY KEY,
            applied_at_utc TIMESTAMPTZ  NOT NULL DEFAULT NOW()
        );
        """
    )
    applied = {
        row["filename"]
        for row in await conn.fetch("SELECT filename FROM schema_migrations")
    }
    newly_applied: list[str] = []
    for sql_file in sorted(MIGRATIONS_DIR.glob("*.sql")):
        if sql_file.name in applied:
            continue
        sql_text = sql_file.read_text(encoding="utf-8")
        async with conn.transaction():
            await conn.execute(sql_text)
            await conn.execute(
                "INSERT INTO schema_migrations (filename) VALUES ($1)",
                sql_file.name,
            )
        newly_applied.append(sql_file.name)
    return newly_applied


async def seed_initial_data(conn: asyncpg.Connection) -> dict[str, int]:
    """Idempotently seed synthetic lab users, seat-reservation app, services, profiles, and OBSERVE_ONLY policy."""
    counts = {"users": 0, "apps": 0, "services": 0, "pool_profiles": 0, "policies": 0, "models": 0}

    # 1. Users
    admin_user_id = None
    for username, raw_password, role in SEED_USERS:
        existing = await conn.fetchrow(
            "SELECT user_id FROM users WHERE username = $1", username
        )
        if existing:
            uid = existing["user_id"]
        else:
            uid = await conn.fetchval(
                """
                INSERT INTO users (username, password_hash, role, is_active)
                VALUES ($1, $2, $3, TRUE)
                RETURNING user_id
                """,
                username,
                hash_password(raw_password),
                role,
            )
            counts["users"] += 1
        if username == "admin":
            admin_user_id = uid

    # 2. Monitored Application (seat-reservation)
    sli_config = {
        "availability_target": 0.99,
        "latency_p95_ms_target": 500,
        "min_attempts": 20,
        "window_seconds": 30,
        "consecutive_windows": 2,
        "primary_operation": "POST /reservations",
        "allowed_mechanisms": [
            "M1_CLIENT_POOL_EXHAUSTION",
            "M2_RELEASE_REGRESSION",
            "M3_TRANSIENT_RESOURCE_STALL",
            "M4_DB_LOCK_CONTENTION",
            "M5_AMBIGUOUS_DEPENDENCY_PATH",
        ],
    }
    inserted_app = await conn.fetchval(
        """
        INSERT INTO monitored_apps (
            app_id, display_name, cluster_name, namespace, adapter_version, sli_config_json, is_active
        )
        VALUES ($1, $2, $3, $4, $5, $6::jsonb, TRUE)
        ON CONFLICT (app_id) DO NOTHING
        RETURNING app_id
        """,
        "seat-reservation",
        "Seat Reservation Workload",
        "kind-aiops",
        "app-workload",
        "1.0.0",
        json.dumps(sli_config),
    )
    if inserted_app:
        counts["apps"] += 1

    # 3. Logical Services
    service_specs = [
        ("booking-gateway", "service", "aiops-local/booking-gateway@sha256:" + "1" * 64, None, 1, 1, False),
        ("availability-service", "service", "aiops-local/availability-service@sha256:" + "2" * 64, "availability-pool-good-v1", 1, 1, True),
        ("reservation-service", "service", "aiops-local/reservation-service@sha256:" + "3" * 64, "reservation-pool-good-v1", 1, 1, True),
        ("app-postgres", "database", "postgres:16-alpine", None, 1, 1, False),
    ]
    service_ids: dict[str, object] = {}
    for logical_name, comp_type, img, pool_prof, desired, ready, uses_db in service_specs:
        row = await conn.fetchrow(
            """
            SELECT service_id FROM services
            WHERE app_id = 'seat-reservation' AND namespace = 'app-workload' AND logical_name = $1
            """,
            logical_name,
        )
        if row:
            service_ids[logical_name] = row["service_id"]
        else:
            sid = await conn.fetchval(
                """
                INSERT INTO services (
                    app_id, namespace, logical_name, component_type,
                    k8s_uid, current_image_digest, current_pool_profile,
                    replicas_desired, replicas_ready, uses_app_db
                )
                VALUES ('seat-reservation', 'app-workload', $1, $2, NULL, $3, $4, $5, $6, $7)
                RETURNING service_id
                """,
                logical_name,
                comp_type,
                img,
                pool_prof,
                desired,
                ready,
                uses_db,
            )
            service_ids[logical_name] = sid
            counts["services"] += 1

        # Seed known-good revision for services
        if comp_type == "service":
            await conn.execute(
                """
                INSERT INTO service_revisions (
                    service_id, image_digest, schema_compat, is_known_good, verified_at_utc
                )
                VALUES ($1, $2, 'v1', TRUE, NOW())
                ON CONFLICT (service_id, image_digest) DO NOTHING
                """,
                service_ids[logical_name],
                img,
            )

    # 4. Known-Good Pool Profiles
    profiles = [
        ("reservation-pool-good-v1", service_ids["reservation-service"], "reservation-pool-good", 10, 5, 5.00),
        ("availability-pool-good-v1", service_ids["availability-service"], "availability-pool-good", 6, 2, 5.00),
    ]
    for prof_id, sid, cm_name, p_size, m_over, p_timeout in profiles:
        res = await conn.fetchval(
            """
            INSERT INTO pool_profiles (
                profile_id, service_id, configmap_name, pool_size, max_overflow, pool_timeout_s, is_approved
            )
            VALUES ($1, $2, $3, $4, $5, $6, TRUE)
            ON CONFLICT (profile_id) DO NOTHING
            RETURNING profile_id
            """,
            prof_id,
            sid,
            cm_name,
            p_size,
            m_over,
            p_timeout,
        )
        if res:
            counts["pool_profiles"] += 1

    # 5. Initial Observed Topology Edges
    edges = [
        ("booking-gateway", "availability-service", "HTTP"),
        ("booking-gateway", "reservation-service", "HTTP"),
        ("availability-service", "app-postgres", "SQL"),
        ("reservation-service", "app-postgres", "SQL"),
    ]
    for src, dst, rel in edges:
        await conn.execute(
            """
            INSERT INTO topology_edges (app_id, source_service, target_service, relation_type, observed_count)
            VALUES ('seat-reservation', $1, $2, $3, 0)
            ON CONFLICT (app_id, source_service, target_service, relation_type) DO NOTHING
            """,
            src,
            dst,
            rel,
        )

    # 6. Initial OBSERVE_ONLY Policy (BR-01)
    has_policy = await conn.fetchval(
        "SELECT 1 FROM remediation_policies WHERE app_id = 'seat-reservation' AND is_active = TRUE"
    )
    if not has_policy and admin_user_id is not None:
        expires = datetime.now(timezone.utc) + timedelta(days=30)
        allowed_targets = ["reservation-service", "availability-service"]
        allowed_actions = [
            "RESTORE_POOL_PROFILE",
            "ROLLBACK_IMAGE_DIGEST",
            "CONTROLLED_ROLLING_RESTART",
        ]
        p_digest = sha256_hex(
            {
                "app_id": "seat-reservation",
                "version": 1,
                "mode": "OBSERVE_ONLY",
                "allowed_targets": allowed_targets,
                "allowed_actions": allowed_actions,
                "max_actions_per_incident": 1,
                "cooldown_seconds": 600,
                "expires_at_utc": expires.isoformat(),
            }
        )
        await conn.execute(
            """
            INSERT INTO remediation_policies (
                app_id, version, mode, allowed_targets, allowed_actions,
                max_actions_per_incident, cooldown_seconds, expires_at_utc,
                policy_digest, updated_by, is_active
            )
            VALUES ('seat-reservation', 1, 'OBSERVE_ONLY', $1, $2, 1, 600, $3, $4, $5, TRUE)
            """,
            allowed_targets,
            allowed_actions,
            expires,
            p_digest,
            admin_user_id,
        )
        counts["policies"] += 1

    # 7. Baseline Model Version Entry (honest metadata, zero fabricated accuracy)
    inserted_model = await conn.fetchval(
        """
        INSERT INTO model_versions (
            model_version_id, algorithm, feature_schema, training_manifest_uri,
            artifact_uri, artifact_sha256, hyperparams_json, val_metrics_json, is_active
        )
        VALUES (
            'expert_rules_v1', 'deterministic_expert_rules', '18d_v1',
            'local://manifests/expert_rules_v1.json', 'local://models/expert_rules_v1',
            $1, $2::jsonb, $3::jsonb, TRUE
        )
        ON CONFLICT (model_version_id) DO NOTHING
        RETURNING model_version_id
        """,
        sha256_hex("expert_rules_v1"),
        json.dumps({"tau_min": 0.55, "delta_margin": 0.12, "min_coverage": 0.60}),
        json.dumps({"status": "not_evaluated_yet"}),
    )
    if inserted_model:
        counts["models"] += 1

    # 8. Generalized Stage 9 Registries, Cluster, Application, Policy Generations & Capabilities (W3)
    await seed_generalized_registries(conn, counts)
    return counts


async def seed_generalized_registries(conn: asyncpg.Connection, counts: dict[str, int] | None = None) -> None:
    """Idempotently seed Stage 9 44 mechanisms, 23 action contracts, cluster, app, and policy generations."""
    has_tenants = await conn.fetchval("SELECT to_regclass('public.tenants') IS NOT NULL")
    if not has_tenants:
        return

    await conn.execute(
        """
        INSERT INTO clusters (
            cluster_id, tenant_id, fingerprint, api_server_identity_hash,
            environment, capability_state, credential_ref, k8s_version, cni_version, profile_name
        )
        VALUES (
            'cls-local-01', 'tenant-default', 'kind-aiops-local-primary', $1,
            'LOCAL_KIND', 'PARTIAL', 'sa://aiops-platform/aiops-worker-sa', 'v1.35.0', 'calico-v3.29.1', 'primary-kind-local'
        )
        ON CONFLICT (cluster_id) DO NOTHING
        """,
        sha256_hex("kind-aiops-local-primary"),
    )
    await conn.execute(
        """
        INSERT INTO cluster_namespaces (cluster_id, namespace, ownership, allowlisted)
        VALUES ('cls-local-01', 'app-workload', 'seat-reservation', TRUE)
        ON CONFLICT (cluster_id, namespace) DO NOTHING
        """
    )
    await conn.execute(
        """
        INSERT INTO applications (
            application_id, tenant_id, owner, criticality,
            onboarding_state, capability_level, capability_status, adapter_type
        )
        VALUES (
            'seat-reservation', 'tenant-default', 'course-sre-team', 'HIGH',
            'DIAGNOSABLE', 'L2', 'PARTIAL', 'kubernetes-http-postgres'
        )
        ON CONFLICT (application_id) DO NOTHING
        """
    )
    await conn.execute(
        """
        INSERT INTO application_scopes (application_id, cluster_id, namespace, status)
        VALUES ('seat-reservation', 'cls-local-01', 'app-workload', 'ACTIVE')
        ON CONFLICT (application_id, cluster_id, namespace) DO NOTHING
        """
    )

    if os.getenv("AIOPS_REGISTER_ORDER_PROCESSOR") == "true":
        async with conn.transaction():
            await conn.execute(
                """
                INSERT INTO monitored_apps (app_id, display_name, cluster_name, namespace, adapter_version, sli_config_json)
                VALUES ('order-processor', 'Order Processor', 'cls-local-01', 'app-workload', 'v2.0',
                        '{"primary_operation":"POST /orders","window_seconds":60,"consecutive_windows":2}')
                ON CONFLICT (app_id) DO NOTHING;

                INSERT INTO applications (application_id, tenant_id, owner, criticality, onboarding_state,
                                          capability_level, capability_status, adapter_type)
                VALUES ('order-processor', 'tenant-default', 'course-sre-team', 'HIGH', 'OBSERVABLE',
                        'L0', 'UNTESTED', 'kubernetes-queue-consumer')
                ON CONFLICT (application_id) DO NOTHING;

                INSERT INTO application_scopes (application_id, cluster_id, namespace, status)
                VALUES ('order-processor', 'cls-local-01', 'app-workload', 'ACTIVE')
                ON CONFLICT (application_id, cluster_id, namespace) DO NOTHING;

                INSERT INTO services (app_id, namespace, logical_name, component_type,
                                      replicas_desired, replicas_ready, last_seen_utc, observation_state)
                VALUES ('order-processor', 'app-workload', 'order-processor', 'service', 1, 0, NULL, 'UNOBSERVED')
                ON CONFLICT (app_id, namespace, logical_name) DO NOTHING
                """
            )

    cat = get_failure_catalogue()
    for entry in cat["entries"]:
        await conn.execute(
            """
            INSERT INTO mechanism_registry (
                catalogue_id, taxonomy, default_authorities, summary, required_evidence_json, qualification_status
            )
            VALUES ($1, $2, $3, $4, $5::jsonb, $6)
            ON CONFLICT (catalogue_id) DO UPDATE SET
                taxonomy = EXCLUDED.taxonomy,
                default_authorities = EXCLUDED.default_authorities,
                summary = EXCLUDED.summary
            """,
            entry["catalogue_id"],
            entry["taxonomy"],
            entry["default_authorities"],
            entry["summary"],
            json.dumps([sc["case_id"] for sc in entry.get("subcases", [])]),
            entry.get("qualification_status", "PENDING independent evidence"),
        )

    acts = get_action_registry()
    for act in acts["actions"]:
        await conn.execute(
            """
            INSERT INTO action_contract_versions (
                contract_id, version, schema_hash, default_authority, disposition,
                executable, parameter_schema_json, diff_allowlist_json, verification_contract_json
            )
            VALUES ($1, 'v2.0', $2, $3, $4, $5, $6::jsonb, $7::jsonb, $8::jsonb)
            ON CONFLICT (contract_id, version) DO NOTHING
            """,
            act["action_id"],
            sha256_hex(act),
            act["default_authority"],
            act["disposition"],
            bool(act["executable_contract_supported"]),
            json.dumps({"requires_adapter": act["requires_adapter"], "requires_digest": act["requires_immutable_digest"]}),
            json.dumps(act.get("allowed_paths", [])),
            json.dumps({"operation": act["operation"], "irreversible": act["irreversible"]}),
        )

    await conn.execute(
        """
        INSERT INTO policy_generations (scope_type, scope_id, action_type, generation, mode, kill_switch, updated_by)
        VALUES
            ('GLOBAL', 'global', NULL, 1, 'OBSERVE_ONLY', FALSE, 'system:migrate'),
            ('APPLICATION', 'seat-reservation', NULL, 1, 'OBSERVE_ONLY', FALSE, 'system:migrate')
        ON CONFLICT (scope_type, scope_id, action_type) DO NOTHING
        """
    )
    cap_rows = [
        ("seat-reservation:L0", "P0", "L0", "MET", "OBSERVE", "VERIFIED-IN-TEST"),
        ("seat-reservation:L1", "P0", "L1", "MET", "OBSERVE", "PARTIAL"),
        ("seat-reservation:L2", "P0", "L2", "MET", "OBSERVE", "PARTIAL"),
        ("seat-reservation:L3", "P0", "L3", "PARTIAL", "APPROVAL", "UNTESTED"),
        ("seat-reservation:L4", "P0", "L4", "MISSING", "OBSERVE", "UNTESTED"),
        ("seat-reservation:L5", "P0", "L5", "PARTIAL", "OBSERVE", "UNTESTED"),
    ]
    for cap_key, prio, lvl, prereq, auth, ev_status in cap_rows:
        await conn.execute(
            """
            INSERT INTO capability_registry (
                capability_key, priority, capability_level, prerequisite_status, action_authority, evaluation_status
            )
            VALUES ($1, $2, $3, $4, $5, $6)
            ON CONFLICT (capability_key) DO NOTHING
            """,
            cap_key, prio, lvl, prereq, auth, ev_status,
        )

    manifest_path = Path(__file__).resolve().parents[3] / "release_manifest.json"
    if manifest_path.exists():
        m_text = manifest_path.read_text(encoding="utf-8")
        await conn.execute(
            """
            INSERT INTO release_manifests (manifest_id, manifest_json, manifest_sha256)
            VALUES ('primary-kind-v2', $1::jsonb, $2)
            ON CONFLICT (manifest_id) DO NOTHING
            """,
            m_text,
            sha256_hex(m_text),
        )
    if counts is not None:
        counts["mechanisms"] = len(cat["entries"])
        counts["action_contracts"] = len(acts["actions"])


async def run_migrate(dsn: str, skip_seed: bool = False) -> None:
    conn = await asyncpg.connect(normalize_asyncpg_dsn(dsn))
    try:
        applied = await apply_migrations(conn)
        print(f"Applied migrations: {applied or ['(none - already up to date)']}")
        if not skip_seed:
            seeded = await seed_initial_data(conn)
            print(f"Seeded rows: {seeded}")
        table_count = await conn.fetchval(
            "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema = 'public' AND table_type = 'BASE TABLE'"
        )
        print(f"Public base tables in ops_db: {table_count}")
    finally:
        await conn.close()


def main() -> None:
    parser = argparse.ArgumentParser(description="Run ops_db PostgreSQL migrations and seed data.")
    parser.add_argument("--dsn", default=None, help="PostgreSQL admin DSN (defaults to OPS_DB_ADMIN_URL)")
    parser.add_argument("--no-seed", action="store_true", help="Skip seeding initial lab data")
    args = parser.parse_args()
    settings = get_settings()
    dsn = args.dsn or os.getenv("OPS_DB_ADMIN_URL") or os.getenv("OPS_DB_URL") or settings.ops_db_admin_url
    asyncio.run(run_migrate(dsn, skip_seed=args.no_seed))


if __name__ == "__main__":
    main()
