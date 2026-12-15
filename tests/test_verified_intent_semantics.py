from pathlib import Path

from ainir.conformance_suites.intent_semantics import run_intent_semantics_suite


def test_intent_semantics_suite_passes(tmp_path: Path):
    summary = run_intent_semantics_suite(tmp_path)
    assert summary["overall_status"] == "passed"
    assert summary["case_count"] >= 12
