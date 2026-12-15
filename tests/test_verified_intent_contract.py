from pathlib import Path

from ainir.conformance_suites.intent_contract import run_intent_contract_suite


def test_intent_contract_suite_passes(tmp_path: Path) -> None:
    summary = run_intent_contract_suite(tmp_path / "phase25")
    assert summary["overall_status"] == "passed"
    assert summary["case_count"] >= 16
