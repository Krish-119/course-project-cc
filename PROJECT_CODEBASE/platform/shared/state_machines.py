"""Stage 9 10-aggregate deterministic state-machine guard engine (S8-10)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel, Field

from .registry import get_state_machines


class InvalidTransitionError(ValueError):
    """Raised when an aggregate transition violates state, actor, or guard contracts."""


class StateTransitionRecord(BaseModel):
    aggregate: str
    aggregate_id: str
    previous_state: str
    next_state: str
    event: str
    actor_identity: str
    guard_name: str
    guard_decision: bool
    transaction_owner: str
    policy_version: int | None = None
    permit_id: str | None = None
    evidence_snapshot_id: str | None = None
    occurred_at_utc: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    metadata: dict[str, Any] = Field(default_factory=dict)


def validate_transition(
    *,
    aggregate: str,
    aggregate_id: str,
    current_state: str,
    event: str,
    actor: str,
    guards_satisfied: bool = True,
    policy_version: int | None = None,
    permit_id: str | None = None,
    evidence_snapshot_id: str | None = None,
    metadata: dict[str, Any] | None = None,
) -> StateTransitionRecord:
    """Validate (aggregate, current_state, event, actor, guards_satisfied) against Stage 9 lock."""
    machines = get_state_machines()["aggregates"]
    if aggregate not in machines:
        raise InvalidTransitionError(f"Unknown aggregate '{aggregate}'")

    spec = machines[aggregate]
    if current_state not in spec["states"]:
        raise InvalidTransitionError(f"Unknown state '{current_state}' for aggregate '{aggregate}'")

    matched = [
        t for t in spec["transitions"]
        if t["from"] == current_state and t["event"] == event
    ]
    if not matched:
        raise InvalidTransitionError(
            f"Illegal transition for {aggregate}: ({current_state}) -[{event}]-> ?"
        )

    rule = matched[0]
    if rule["actor"] != actor:
        raise InvalidTransitionError(
            f"Actor '{actor}' cannot trigger {aggregate}.{event}; expected '{rule['actor']}'"
        )

    if not guards_satisfied:
        raise InvalidTransitionError(
            f"Guard '{rule['guard']}' failed for {aggregate}: {current_state} -> {rule['to']}"
        )

    return StateTransitionRecord(
        aggregate=aggregate,
        aggregate_id=aggregate_id,
        previous_state=current_state,
        next_state=rule["to"],
        event=event,
        actor_identity=actor,
        guard_name=rule["guard"],
        guard_decision=True,
        transaction_owner=rule["transaction_owner"],
        policy_version=policy_version,
        permit_id=permit_id,
        evidence_snapshot_id=evidence_snapshot_id,
        metadata=metadata or {},
    )
