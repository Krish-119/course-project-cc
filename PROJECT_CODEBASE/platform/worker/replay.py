"""Replay CLI alias (`python -m worker.replay` / `platform.worker.replay`, docs/06 §6.5)."""

from __future__ import annotations

import sys
from pathlib import Path

if __package__ and __package__.startswith("platform."):
    from platform.context.replay import main, replay_bundle
else:
    _PLATFORM_DIR = str(Path(__file__).resolve().parents[1])
    if _PLATFORM_DIR not in sys.path:
        sys.path.insert(0, _PLATFORM_DIR)
    from context.replay import main, replay_bundle

__all__ = ["main", "replay_bundle"]

if __name__ == "__main__":
    raise SystemExit(main())
