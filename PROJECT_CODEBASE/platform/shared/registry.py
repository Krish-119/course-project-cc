"""Cached loaders for normative Stage 3/6/9 registries under contracts/registries/."""

from __future__ import annotations

from functools import lru_cache
import json
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
REGISTRIES_DIR = REPO_ROOT / "contracts" / "registries"


@lru_cache(maxsize=8)
def _load_json(filename: str) -> dict[str, Any]:
    path = REGISTRIES_DIR / filename
    return json.loads(path.read_text(encoding="utf-8"))


def get_service_identities() -> dict[str, Any]:
    return _load_json("service_identities_v2.json")


def get_failure_catalogue() -> dict[str, Any]:
    return _load_json("failure_catalogue_v2.json")


def get_action_registry() -> dict[str, Any]:
    return _load_json("action_registry_v2.json")


def get_state_machines() -> dict[str, Any]:
    return _load_json("state_machines_v2.json")


def get_traceability_matrix() -> dict[str, Any]:
    return _load_json("traceability_matrix_v2.json")


def get_catalogue_entry(catalogue_id: str) -> dict[str, Any] | None:
    for entry in get_failure_catalogue()["entries"]:
        if entry["catalogue_id"] == catalogue_id:
            return entry
    return None


def get_action_contract(action_id: str) -> dict[str, Any] | None:
    for entry in get_action_registry()["actions"]:
        if entry["action_id"] == action_id:
            return entry
    return None
