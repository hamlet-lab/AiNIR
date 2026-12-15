from pathlib import Path

from ainir.conformance_suites.intent_hardening import run_intent_hardening_suite


def test_intent_hardening_suite_passes(tmp_path: Path):
    summary = run_intent_hardening_suite(tmp_path)
    assert summary["overall_status"] == "passed"
    assert summary["case_count"] >= 10
