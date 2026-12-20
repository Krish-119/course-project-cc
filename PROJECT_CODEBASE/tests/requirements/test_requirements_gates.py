"""Independent Requirements Gate Checks (Retention, K8s HPA/Calico/Isolation, Curated RAG Docs).

Verifies: FR-08, FR-17, BR-23, NFR-07, NFR-08, ADR-05, ADR-10, ADR-11, ADR-12, FT-04.
"""

from __future__ import annotations

import os
from pathlib import Path

import pytest
import yaml

STRICT_GATES = os.getenv("AIOPS_STRICT_GATES", "0") == "1"


@pytest.mark.req("NFR-08, ADR-12")
def test_observability_configs_enforce_24h_retention(repo_root: Path) -> None:
    """Prometheus, Loki, and Tempo configs must cap raw telemetry retention to 24h (<=24h)."""
    obs_dir = repo_root / "deploy" / "observability"
    compose_dir = repo_root / "deploy" / "compose"
    if not obs_dir.exists() and not compose_dir.exists():
        msg = "Observability / Compose configs not yet delivered by @cloud-workload"
        if STRICT_GATES:
            pytest.fail(msg)
        pytest.skip(msg)

    combined = ""
    for base in (obs_dir, compose_dir):
        if base.exists():
            for p in base.rglob("*"):
                if p.is_file() and p.suffix.lower() in {".yml", ".yaml"}:
                    combined += "\n" + p.read_text(encoding="utf-8", errors="ignore")

    assert "24h" in combined or "12h" in combined, (
        "NFR-08 DEFECT: Expected explicit 24h (or 12h fallback) retention config in deploy/observability or compose"
    )
    assert "kafka" not in combined.lower(), "ADR-15 DEFECT: Kafka is explicitly excluded!"
    assert "redis:" not in combined.lower(), "ADR-15 DEFECT: Redis is explicitly excluded!"


@pytest.mark.req("ADR-11, NFR-07")
def test_compose_physically_separates_app_and_ops_postgres(repo_root: Path) -> None:
    """app-postgres (5432) and ops-postgres (5433, pgvector) must be separate containers."""
    compose_file = repo_root / "deploy" / "compose" / "docker-compose.yml"
    if not compose_file.exists():
        msg = f"Compose stack not yet delivered by @cloud-workload at {compose_file}"
        if STRICT_GATES:
            pytest.fail(msg)
        pytest.skip(msg)

    doc = yaml.safe_load(compose_file.read_text(encoding="utf-8"))
    services = doc.get("services", {})
    assert "app-postgres" in services, "Missing app-postgres service (ADR-11)"
    assert "ops-postgres" in services, "Missing ops-postgres service (ADR-11)"
    assert "pgvector" in str(services["ops-postgres"].get("image", "")).lower(), (
        "ops-postgres must use pgvector image (ADR-05)"
    )


@pytest.mark.req("FR-17, ADR-10, FT-04")
def test_k8s_kind_calico_hpa_and_networkpolicy_manifests(repo_root: Path) -> None:
    """KIND config disables default CNI for Calico; K8s manifests include HPA (1..3) and NetworkPolicy."""
    k8s_dir = repo_root / "deploy" / "k8s"
    if not k8s_dir.exists():
        msg = f"K8s manifests not yet delivered by @cloud-workload at {k8s_dir}"
        if STRICT_GATES:
            pytest.fail(msg)
        pytest.skip(msg)

    kind_cfg = k8s_dir / "kind-config.yaml"
    assert kind_cfg.exists(), "Missing deploy/k8s/kind-config.yaml (ADR-10)"
    kind_data = yaml.safe_load(kind_cfg.read_text(encoding="utf-8"))
    assert kind_data.get("networking", {}).get("disableDefaultCNI") is True, (
        "ADR-10 DEFECT: KIND config MUST set networking.disableDefaultCNI: true for Calico NetworkPolicy"
    )

    kinds: list[dict] = []
    for p in k8s_dir.rglob("*.yaml"):
        if p.name == "kind-config.yaml" or p.name == "kustomization.yaml":
            continue
        for doc in yaml.safe_load_all(p.read_text(encoding="utf-8")):
            if isinstance(doc, dict) and doc.get("kind"):
                kinds.append(doc)

    hpas = [d for d in kinds if d.get("kind") == "HorizontalPodAutoscaler"]
    assert hpas, "FR-17 DEFECT: Missing HorizontalPodAutoscaler for booking-gateway"
    gw_hpa = hpas[0]
    assert gw_hpa["spec"].get("minReplicas") == 1
    assert gw_hpa["spec"].get("maxReplicas") == 3

    netpols = [d for d in kinds if d.get("kind") == "NetworkPolicy"]
    assert netpols, "FR-16/ADR-10 DEFECT: Missing Calico NetworkPolicy manifests"


@pytest.mark.req("FR-08, BR-23, docs/07 §7.3")
def test_curated_knowledge_base_yaml_frontmatter_valid(repo_root: Path) -> None:
    """Every curated Markdown doc under knowledge/ must have valid YAML frontmatter metadata."""
    kb_dir = repo_root / "knowledge"
    if not kb_dir.exists():
        msg = "Curated knowledge base not yet delivered by @ai-intelligence at knowledge/"
        if STRICT_GATES:
            pytest.fail(msg)
        pytest.skip(msg)

    md_files = list(kb_dir.rglob("*.md"))
    assert md_files, "knowledge/ directory contains no Markdown runbooks/mechanisms"

    required_meta = {
        "doc_id",
        "doc_type",
        "version",
        "status",
        "trust_level",
        "applicable_mechanisms",
        "applicable_components",
    }
    valid_doc_types = {
        "MECHANISM_CATALOGUE",
        "APPROVED_RUNBOOK",
        "INFRA_POLICY_DOC",
        "VERIFIED_INCIDENT_SUMMARY",
    }

    for md in md_files:
        text = md.read_text(encoding="utf-8")
        assert text.startswith("---"), f"Missing YAML frontmatter in {md}"
        parts = text.split("---", 2)
        assert len(parts) >= 3, f"Malformed YAML frontmatter in {md}"
        meta = yaml.safe_load(parts[1])
        assert isinstance(meta, dict), f"Frontmatter not a YAML mapping in {md}"
        missing = required_meta - set(meta.keys())
        assert not missing, f"{md.name} missing required frontmatter keys: {sorted(missing)}"
        assert meta["doc_type"] in valid_doc_types, f"Invalid doc_type in {md.name}: {meta['doc_type']}"
        assert meta["status"] in {"draft", "approved", "deprecated"}
