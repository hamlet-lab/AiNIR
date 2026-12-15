from __future__ import annotations

from pathlib import Path

from ainir.conformance_suites.release_readiness import run_release_readiness_suite


def test_release_readiness_suite_passes(tmp_path: Path) -> None:
    report = run_release_readiness_suite(tmp_path / "phase21")
    assert report["overall_status"] == "passed"
    assert report["private_github_trial_ready"] is True
    assert report["public_release_ready"] is False
    assert report["production_runtime_ready"] is False
    assert report["v1_final_ready"] is False
