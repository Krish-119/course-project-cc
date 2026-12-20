"""Isolated Lab-Only Controlled Repair Gate (R4, A6-ACT-009 qualification boundary).

Operational dispatch remains DISABLED everywhere outside the explicitly authorized
isolated Seat Reservation lab (`LAB_REPAIR_ENABLED=true` AND `IS_ISOLATED_TEST_ENV=true`).
"""

from __future__ import annotations

import os

LAB_ALLOWED_APP_ID = "seat-reservation"
LAB_ALLOWED_ACTION_TYPE = "RESTORE_POOL_PROFILE"
LAB_ALLOWED_NAMESPACE = "app-workload"
LAB_ALLOWED_WORKLOADS = frozenset({"reservation-service", "availability-service"})
LAB_ALLOWED_CONFIGMAP = "reservation-pool-config"
LAB_ALLOWED_POOL_PROFILE_ID = "reservation-pool-good-v1"


def is_lab_repair_enabled() -> bool:
    """Return True ONLY when both isolated lab flags are explicitly enabled."""
    lab_flag = os.getenv("LAB_REPAIR_ENABLED", "false").strip().lower() == "true"
    isolated_flag = os.getenv("IS_ISOLATED_TEST_ENV", "false").strip().lower() == "true"
    return lab_flag and isolated_flag


def is_lab_repair_target_allowed(
    *,
    app_id: str,
    action_type: str,
    target_namespace: str,
    target_workload: str,
) -> bool:
    """Return True ONLY for the qualified isolated Seat Reservation pool-restore contract."""
    if not is_lab_repair_enabled():
        return False
    return (
        app_id == LAB_ALLOWED_APP_ID
        and action_type == LAB_ALLOWED_ACTION_TYPE
        and target_namespace == LAB_ALLOWED_NAMESPACE
        and target_workload in LAB_ALLOWED_WORKLOADS
    )
