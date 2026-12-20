"""Offline deterministic replay CLI (`python -m context.replay` / `platform.context.replay`)."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .store import BundleStore


def _load_ranker_imports():
    if __package__ and __package__.startswith("platform."):
        from platform.ranking.models import load_model_artifact
        from platform.ranking.ranker import rank_incident_mechanisms
        from platform.ranking.rules import ExpertRuleRanker
        from platform.ranking.schema import AbstentionPolicy
    else:
        platform_dir = str(Path(__file__).resolve().parents[1])
        if platform_dir not in sys.path:
            sys.path.insert(0, platform_dir)
        from ranking.models import load_model_artifact
        from ranking.ranker import rank_incident_mechanisms
        from ranking.rules import ExpertRuleRanker
        from ranking.schema import AbstentionPolicy
    return load_model_artifact, rank_incident_mechanisms, ExpertRuleRanker, AbstentionPolicy


def replay_bundle(bundle_uri: str, model_path: str | None = None, verify_determinism: bool = True) -> dict:
    """Load an immutable ContextBundle offline and re-run feature extraction, graph, and ranking."""
    store = BundleStore()
    bundle = store.load(bundle_uri)
    load_model_artifact, rank_incident_mechanisms, ExpertRuleRanker, AbstentionPolicy = _load_ranker_imports()
    model = load_model_artifact(model_path) if model_path else ExpertRuleRanker()
    policy = AbstentionPolicy()

    first = rank_incident_mechanisms(bundle=bundle, model=model, policy=policy)
    first_json = json.dumps(first.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
    if verify_determinism:
        second = rank_incident_mechanisms(bundle=bundle, model=model, policy=policy)
        second_json = json.dumps(second.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
        if first_json != second_json:
            raise RuntimeError("Replay determinism check FAILED: two offline runs differed")
    return first.model_dump(mode="json")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Deterministic offline ContextBundle replay CLI")
    parser.add_argument("--bundle-uri", required=True, help="Local path or s3:// URI to gzipped ContextBundle")
    parser.add_argument("--model-path", default=None, help="Optional path to joblib model artifact (defaults to ExpertRuleRanker)")
    parser.add_argument("--no-verify-determinism", action="store_true", help="Skip double-run byte-identity check")
    args = parser.parse_args(argv)

    result = replay_bundle(
        bundle_uri=args.bundle_uri,
        model_path=args.model_path,
        verify_determinism=not args.no_verify_determinism,
    )
    print(json.dumps(result, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
