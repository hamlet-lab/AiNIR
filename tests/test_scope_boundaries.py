from pathlib import Path

from ainir.core import DraftModule
from ainir.verifier import verify_draft

ROOT = Path(__file__).resolve().parents[1]


def test_patch3_scope_docs_exist():
    required = [
        "docs/workflow_registry_extension.md",
        "docs/evidence_provider_interface.md",
        "docs/effect_taxonomy_and_canonical_effects.md",
        "docs/trust_receipt_registry_evolution.md",
        "docs/executable_claim_semantics.md",
        "docs/verified_intent_packet_scope.md",
        "docs/v1_roadmap.md",
        "docs/archive/release-history/v1_rc_candidate_patch3.md",
    ]
    for rel in required:
        assert (ROOT / rel).exists(), rel


def test_unknown_workflow_finding_suggests_profile_registration():
    draft = DraftModule({
        "module": "demo.unknown_workflow",
        "workflow": "UnknownWorkflow",
        "task": "UnknownWorkflow",
        "operations": [
            {
                "id": "op.noop",
                "op": "data.noop",
                "effects": [],
                "capabilities": [],
            }
        ],
    })
    report = verify_draft(draft)
    finding = next(f for f in report.findings if f.rule == "W001.unknown_workflow")
    assert finding.severity == "critical"
    assert finding.suggestion
    assert "Register a workflow profile" in finding.suggestion


def test_readme_declares_its_limits_in_one_section():
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    assert text.count("\n## Limits\n") == 1
    before, limits = text.split("\n## Limits\n")
    limits = limits.split("\n## ", 1)[0]
    for phrase in (
        "v1.0 RC candidate",
        "pre-v1",
        "not a v1.0 final",
        "not a production runtime",
        "closed-world",
        "workflow registry",
        "does not verify arbitrary AI-generated code",
        "no outside reviewer",
        "docs/v1_known_limitations.md",
        "docs/shell_gate.md#what-it-cannot-stop",
        "docs/mcp_proxy.md#limits",
    ):
        assert phrase in limits, phrase
    # The section is near the end, so the top of the page has to lead to it. PyPI
    # gives headings other ids, so the link names the file and works there too.
    assert "(README.md#limits)" in before.split("\n## ", 1)[0]
