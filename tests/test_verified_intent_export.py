from pathlib import Path

from ainir.core import load_draft
from ainir.execution_context import TrustedExecutionContext
from ainir.verified_intent_export import export_verified_intent_packet, validate_verified_intent_packet
from ainir.conformance_suites.intent_export import run_intent_export_suite

ROOT = Path(__file__).resolve().parents[1]


def test_pii_export_verified_intent_packet_exports():
    draft = load_draft(ROOT / "fixtures/aivl_consumer_profile/pii_export_allowed/draft.yaml")
    result = export_verified_intent_packet(draft, TrustedExecutionContext.public_demo(), "AIVL")
    assert result.status == "exported"
    assert result.packet is not None
    assert validate_verified_intent_packet(result.packet) == []
    slots = result.packet["slots"]
    assert slots["trust"]["status"] == "verified"
    assert "pii_export_authorized" in slots["required_contracts"]
    assert "PIIExport" in slots["effects"]["consumer_allowed"]
    assert "PIIExport" in slots["capabilities"]["consumer_allowed"]
    assert slots["groundings"] == []
    assert slots["grounding_status"]["status"] == "consumer_must_ground"
    assert any(c.get("classification") == "PII" and c.get("classification_scope") == "export_payload" for c in slots["security_classifications"])
    assert slots["receipt_links"]["ainir_receipt_id"].startswith("ainir.trust.receipt.")


def test_intent_export_suite_passes(tmp_path: Path):
    summary = run_intent_export_suite(tmp_path)
    assert summary["overall_status"] == "passed"
    assert summary["case_count"] == 5
