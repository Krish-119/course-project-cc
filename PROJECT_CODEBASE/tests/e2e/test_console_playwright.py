"""Pytest wrapper for live Operations Console browser verification via playwright-cli.

Verifies: R2, R3, R4, FR-18, FR-16, NFR-11, ADR-13.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from tests.conftest import is_http_reachable
from tests.e2e.run_console_e2e import run_e2e


@pytest.mark.live_console
@pytest.mark.req("R2, R3, R4, FR-18, FR-16, NFR-11, ADR-13")
def test_console_renders_cleanly_at_desktop_and_compact_viewports(
    console_base_url: str,
    tmp_path: Path,
) -> None:
    """When operations-console is live, verify real login, multi-route M4 rendering, 0 console errors,
    no probability mislabeling, viewer read-only safety, and zero horizontal overflow at 1440/1024/390."""
    if not is_http_reachable(console_base_url):
        pytest.skip(f"operations-console not running at {console_base_url}")

    report = run_e2e(
        base_url=console_base_url,
        out_dir=tmp_path / "e2e_shots",
        username="operator",
        password="Operator@AIOps2026!",
        full_walkthrough=True,
    )
    assert report["console_errors"] == [], f"Console errors detected: {report['console_errors']}"
    assert report["checks"].get("no_horizontal_overflow_1440") is True, (
        "Horizontal overflow detected at 1440x900 viewport"
    )
    assert report["checks"].get("no_horizontal_overflow_1024") is True, (
        "Horizontal overflow detected at 1024x768 viewport"
    )
    assert report["checks"].get("no_horizontal_overflow_390") is True, (
        "Horizontal overflow detected at 390x844 mobile viewport"
    )
    assert report["checks"].get("no_calibrated_probability_mislabel") is True, (
        "Forbidden '% probability' / '% confidence' label found in Operations Console UI"
    )
    assert report["checks"].get("metrics_wording_ok") is True, (
        "Metrics page missing required R2 wording ('95% of requests finished within this time' / 'Server errors')"
    )
    assert report["checks"].get("capacity_no_misleading_zero_coverage") is True, (
        "Capacity page rendered misleading '0/5 CPU · 0/5 Memory' coverage string"
    )
    assert report["checks"].get("viewer_readonly_safe") is True, (
        "VIEWER role must not have active Pause/Approve controls"
    )
    assert report["checks"].get("incident_title_keyboard_opens_workspace") is True, (
        "Enter on an incident title link did not open that incident's workspace"
    )
    assert report["passed"] is True, f"Console E2E check failed: {report}"
