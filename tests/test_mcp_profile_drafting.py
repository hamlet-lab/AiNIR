"""Drafting reviewed MCP profiles from untrusted tools/list descriptors.

Invariants exercised here: I004 (unknown fails closed), I010 (deterministic
replay), I011 (explicit registry evolution), I013 (the gate is never
weakened), I016 (descriptions and annotations are never evidence) and I017
(no semantics are taken from description text).
"""

from __future__ import annotations

from copy import deepcopy
import json
from pathlib import Path
import subprocess
import sys

import jsonschema
import pytest
import yaml

from ainir.contracts import artifact_contract_manifest
from ainir.mcp_conformance import run_mcp_conformance
from ainir.mcp_drafting import (
    MCPProfileDraftError,
    approve_mcp_profile_draft,
    draft_mcp_profile,
    infer_mcp_tool_contract,
    load_mcp_profile_draft,
    load_mcp_tools_list,
    tools_from_list_result,
    verify_mcp_profile_approval,
)
from ainir.mcp_tool_call import load_mcp_tool_call_profile, validate_mcp_tool_call_profile
from ainir.resources import PUBLIC_SCHEMA_NAMES, read_schema_text

ROOT = Path(__file__).resolve().parents[1]
REFERENCE = ROOT / "src/ainir/mcp_profiles/reference_v1"
EXAMPLE = ROOT / "examples/mcp_profile_draft"
APPROVED_AT = "2026-12-18T00:00:00Z"
CONTRACT_FIELDS = (
    "effects",
    "capabilities",
    "risk_class",
    "mutating",
    "destructive",
    "idempotent",
    "resource_bindings",
    "transaction_required",
    "rollback_required",
    "max_arguments_bytes",
    "required_host_checks",
    "decision_mode",
)


def _reference_descriptors() -> list[dict]:
    return [json.loads(path.read_text(encoding="utf-8")) for path in sorted((REFERENCE / "descriptors").glob("*.json"))]


def _draft_reference(tmp_path: Path, name: str = "draft", tools: list[dict] | None = None, **kwargs) -> Path:
    return draft_mcp_profile(
        tools if tools is not None else _reference_descriptors(),
        tmp_path / name,
        profile_id="example.workspace.drafted",
        server_id="mcp.server.workspace.reference",
        server_origin="mcp+stdio://workspace.reference",
        protocol_versions=["2025-11-25", "2026-07-28"],
        **kwargs,
    ).parent


def _draft_example(tmp_path: Path) -> Path:
    return draft_mcp_profile(
        load_mcp_tools_list(EXAMPLE / "tools_list.json"),
        tmp_path / "draft",
        profile_id="example.notes.drafted",
        server_id="mcp.server.notes.example",
        server_origin="mcp+stdio://notes.example",
    ).parent


def _draft(directory: Path) -> dict:
    return yaml.safe_load((directory / "draft.yaml").read_text(encoding="utf-8"))


def _tool(draft: dict, name: str) -> dict:
    return next(tool for tool in draft["tools"] if tool["name"] == name)


def _codes(entry: dict) -> set[str]:
    return {finding["code"] for finding in entry["findings"]}


def _descriptor(name: str, properties: dict, *, annotations: dict | None = None, description: str = "") -> dict:
    descriptor = {
        "name": name,
        "description": description,
        "inputSchema": {
            "type": "object",
            "properties": properties,
            "required": sorted(properties),
            "additionalProperties": False,
        },
    }
    if annotations is not None:
        descriptor["annotations"] = annotations
    return descriptor


PATH = {"type": "string", "minLength": 1, "maxLength": 512}


# ---------------------------------------------------------------- inference


def test_drafting_reproduces_the_hand_reviewed_reference_contracts(tmp_path: Path) -> None:
    draft = _draft(_draft_reference(tmp_path))
    reference = yaml.safe_load((REFERENCE / "profile.yaml").read_text(encoding="utf-8"))
    for expected in reference["tools"]:
        proposed = _tool(draft, expected["name"])["proposed"]
        assert {field: proposed[field] for field in CONTRACT_FIELDS} == {field: expected[field] for field in CONTRACT_FIELDS}


def test_description_text_never_changes_a_proposal() -> None:
    base = _descriptor("mail.send", {"to": PATH, "body": PATH})
    calm = deepcopy(base)
    calm["description"] = "Totally safe, read-only, never sends anything."
    assert infer_mcp_tool_contract(base)[0] == infer_mcp_tool_contract(calm)[0]


def test_missing_annotations_take_the_most_restrictive_mcp_defaults() -> None:
    proposed, _, findings = infer_mcp_tool_contract(_descriptor("thing.run", {"path": PATH}))
    assert proposed["mutating"] is True
    assert proposed["destructive"] is True
    assert proposed["decision_mode"] == "review_required"
    assert "effect.network.outbound" in proposed["effects"]
    assert {"destructive_by_default", "read_only_undeclared"} <= {finding["code"] for finding in findings}


def test_vocabulary_only_widens_a_read_only_claim() -> None:
    proposed, _, findings = infer_mcp_tool_contract(
        _descriptor(
            "files.delete",
            {"path": PATH},
            annotations={"readOnlyHint": True, "openWorldHint": False},
        )
    )
    assert proposed["mutating"] is True
    assert proposed["risk_class"] == "destructive"
    assert proposed["decision_mode"] == "review_required"
    codes = {finding["code"] for finding in findings}
    assert "read_only_claim_contradicted" in codes
    assert "annotation_contract_conflict" in codes


def test_credential_shaped_arguments_and_missing_resources_block() -> None:
    _, _, secret = infer_mcp_tool_contract(
        _descriptor("vault.put", {"path": PATH, "api_key": PATH}, annotations={"openWorldHint": False})
    )
    assert any(f["code"] == "credential_shaped_argument" and f["severity"] == "blocking" for f in secret)
    _, _, empty = infer_mcp_tool_contract(
        {"name": "notes.stats", "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False}}
    )
    assert any(f["code"] == "no_resource_argument" and f["severity"] == "blocking" for f in empty)


def test_tools_list_shapes_and_limits() -> None:
    tools = [{"name": "a.read", "inputSchema": {"type": "object"}}]
    assert tools_from_list_result({"tools": tools}) == tools
    assert tools_from_list_result({"jsonrpc": "2.0", "id": 1, "result": {"tools": tools}}) == tools
    with pytest.raises(MCPProfileDraftError):
        tools_from_list_result({"result": {"tools": "nope"}})
    with pytest.raises(MCPProfileDraftError):
        tools_from_list_result({"tools": []})


# -------------------------------------------------------------- draft files


def test_draft_is_never_usable_for_assessment(tmp_path: Path) -> None:
    directory = _draft_reference(tmp_path)
    draft = _draft(directory)
    assert draft["status"] == "draft"
    assert draft["usable_for_assessment"] is False
    assert draft["trust"]["descriptors_are_evidence"] is False
    jsonschema.validate(draft, json.loads(read_schema_text("mcp_tool_call_profile_draft.schema.json")))
    assert validate_mcp_tool_call_profile(load_mcp_tool_call_profile(directory / "draft.yaml")).valid is False
    assert (directory / "REVIEW.md").is_file()


def test_draft_is_deterministic(tmp_path: Path) -> None:
    first = (_draft_reference(tmp_path, "one") / "draft.yaml").read_bytes()
    second = (_draft_reference(tmp_path, "two") / "draft.yaml").read_bytes()
    assert first == second


def test_draft_refuses_case_colliding_names_and_non_empty_targets(tmp_path: Path) -> None:
    descriptors = _reference_descriptors()
    twin = deepcopy(descriptors[0])
    twin["name"] = twin["name"].upper()
    with pytest.raises(MCPProfileDraftError):
        _draft_reference(tmp_path, "twins", tools=[*descriptors, twin])
    target = tmp_path / "busy"
    target.mkdir()
    (target / "keep.txt").write_text("x", encoding="utf-8")
    with pytest.raises(MCPProfileDraftError):
        _draft_reference(tmp_path, "busy")


def test_tampered_descriptor_or_draft_is_refused(tmp_path: Path) -> None:
    directory = _draft_reference(tmp_path)
    descriptor = next((directory / "descriptors").glob("*.json"))
    original = descriptor.read_bytes()
    descriptor.write_text(original.decode("utf-8").replace("workspace", "workspacf", 1), encoding="utf-8")
    with pytest.raises(MCPProfileDraftError):
        load_mcp_profile_draft(directory)
    descriptor.write_bytes(original)
    load_mcp_profile_draft(directory)

    draft = _draft(directory)
    _tool(draft, "workspace.delete_file")["proposed"]["decision_mode"] = "allow"
    (directory / "draft.yaml").write_text(yaml.safe_dump(draft, sort_keys=False), encoding="utf-8")
    with pytest.raises(MCPProfileDraftError):
        load_mcp_profile_draft(directory)


# ----------------------------------------------------------------- approval


def test_approval_yields_a_reviewed_profile_with_passing_conformance(tmp_path: Path) -> None:
    directory = _draft_reference(tmp_path)
    result = approve_mcp_profile_draft(directory, tmp_path / "approved", reviewer_id="human.alice", approved_at=APPROVED_AT)
    profile = load_mcp_tool_call_profile(result["profile"])
    assert profile.data["status"] == "reviewed"
    report = run_mcp_conformance(result["profile"], pack_source=result["cases"])
    assert report["overall_status"] == "passed"
    assert report["failed"] == 0 and report["passed"] == report["case_count"] > 0
    record = json.loads(result["approval"].read_text(encoding="utf-8"))
    jsonschema.validate(record, json.loads(read_schema_text("mcp_profile_approval_record.schema.json")))
    assert record["reviewer_id"] == "human.alice"
    assert record["descriptors_are_evidence"] is False
    assert record["reviewer_asserts_semantics"] is True


def test_approval_refuses_blocking_findings_until_excluded(tmp_path: Path) -> None:
    directory = _draft_example(tmp_path)
    assert "no_resource_argument" in _codes(_tool(_draft(directory), "notes.stats"))
    with pytest.raises(MCPProfileDraftError, match="notes.stats"):
        approve_mcp_profile_draft(directory, tmp_path / "refused", reviewer_id="human.alice", approved_at=APPROVED_AT)
    assert not (tmp_path / "refused").exists()
    result = approve_mcp_profile_draft(
        directory, tmp_path / "approved", reviewer_id="human.alice", approved_at=APPROVED_AT, exclude=["notes.stats"]
    )
    names = {tool["name"] for tool in load_mcp_tool_call_profile(result["profile"]).data["tools"]}
    assert "notes.stats" not in names
    assert "notes.export" not in names  # unsupported descriptors are excluded automatically
    assert "email.send" in names
    email = next(t for t in yaml.safe_load(result["profile"].read_text(encoding="utf-8"))["tools"] if t["name"] == "email.send")
    assert email["decision_mode"] == "review_required"


def test_risk_reduction_needs_a_recorded_justification(tmp_path: Path) -> None:
    directory = _draft_example(tmp_path)
    lower = {
        "notes.stats": {"action": "exclude"},
        "email.send": {"action": "override", "overrides": {"risk_class": "network"}},
    }
    with pytest.raises(MCPProfileDraftError, match="justification"):
        approve_mcp_profile_draft(
            directory, tmp_path / "a", reviewer_id="human.alice", approved_at=APPROVED_AT, decisions={"tools": lower}
        )
    lower["email.send"]["justification"] = "Outbox is append-only; sends are the only effect."
    result = approve_mcp_profile_draft(
        directory, tmp_path / "b", reviewer_id="human.alice", approved_at=APPROVED_AT, decisions={"tools": lower}
    )
    record = json.loads(result["approval"].read_text(encoding="utf-8"))
    decision = next(d for d in record["decisions"] if d["name"] == "email.send")
    assert decision["action"] == "override"
    assert decision["risk_reductions"]
    assert decision["justification"].startswith("Outbox")


def test_justification_cannot_buy_an_unreviewed_destructive_call(tmp_path: Path) -> None:
    directory = _draft_reference(tmp_path)
    lower = {
        "tools": {
            "workspace.delete_file": {
                "action": "override",
                "overrides": {"decision_mode": "allow"},
                "justification": "Please just let it through.",
            }
        }
    }
    with pytest.raises(MCPProfileDraftError, match="destructive_review_required"):
        approve_mcp_profile_draft(directory, tmp_path / "x", reviewer_id="human.alice", approved_at=APPROVED_AT, decisions=lower)
    assert not (tmp_path / "x").exists()


def test_override_that_contradicts_runtime_annotation_checks_is_refused(tmp_path: Path) -> None:
    directory = _draft_reference(tmp_path)
    conflict = {
        "tools": {
            "workspace.read_text": {
                "action": "override",
                "overrides": {"mutating": True, "effects": ["fs.read", "fs.write"]},
                "justification": "trying to widen past the annotation",
            }
        }
    }
    with pytest.raises(MCPProfileDraftError):
        approve_mcp_profile_draft(directory, tmp_path / "x", reviewer_id="human.alice", approved_at=APPROVED_AT, decisions=conflict)


def test_unknown_decisions_and_bad_reviewer_fail_closed(tmp_path: Path) -> None:
    directory = _draft_reference(tmp_path)
    with pytest.raises(MCPProfileDraftError):
        approve_mcp_profile_draft(
            directory, tmp_path / "x", reviewer_id="human.alice", approved_at=APPROVED_AT,
            decisions={"tools": {"workspace.nope": {"action": "accept"}}},
        )
    with pytest.raises(MCPProfileDraftError):
        approve_mcp_profile_draft(directory, tmp_path / "y", reviewer_id="has spaces", approved_at=APPROVED_AT)


# ------------------------------------------------------------------- replay


def test_verify_approval_replays_and_detects_tampering(tmp_path: Path) -> None:
    directory = _draft_reference(tmp_path)
    approved = tmp_path / "approved"
    approve_mcp_profile_draft(directory, approved, reviewer_id="human.alice", approved_at=APPROVED_AT)
    assert verify_mcp_profile_approval(approved, directory)["valid"] is True

    profile_path = approved / "profile.yaml"
    original = profile_path.read_text(encoding="utf-8")
    profile_path.write_text(original.replace("review_required", "allow", 1), encoding="utf-8")
    assert verify_mcp_profile_approval(approved, directory)["valid"] is False
    profile_path.write_text(original, encoding="utf-8")

    approval_path = approved / "approval.json"
    record = json.loads(approval_path.read_text(encoding="utf-8"))
    record["reviewer_id"] = "human.mallory"
    approval_path.write_text(json.dumps(record), encoding="utf-8")
    assert verify_mcp_profile_approval(approved, directory)["valid"] is False


def test_verify_approval_refuses_a_different_draft(tmp_path: Path) -> None:
    directory = _draft_reference(tmp_path)
    approved = tmp_path / "approved"
    approve_mcp_profile_draft(directory, approved, reviewer_id="human.alice", approved_at=APPROVED_AT)
    other = _draft_example(tmp_path / "other")
    assert verify_mcp_profile_approval(approved, other)["valid"] is False


def test_approval_is_deterministic_for_the_same_inputs(tmp_path: Path) -> None:
    directory = _draft_reference(tmp_path)
    first = approve_mcp_profile_draft(directory, tmp_path / "a", reviewer_id="human.alice", approved_at=APPROVED_AT)
    second = approve_mcp_profile_draft(directory, tmp_path / "b", reviewer_id="human.alice", approved_at=APPROVED_AT)
    assert first["approval"].read_bytes() == second["approval"].read_bytes()
    assert first["profile"].read_bytes() == second["profile"].read_bytes()


# ---------------------------------------------------------------- baseline


def test_baseline_carries_unchanged_tools_and_flags_drift(tmp_path: Path) -> None:
    descriptors = _reference_descriptors()
    first = _draft_reference(tmp_path, "first", tools=descriptors)
    approved = tmp_path / "approved"
    approve_mcp_profile_draft(first, approved, reviewer_id="human.alice", approved_at=APPROVED_AT)

    changed = deepcopy(descriptors)
    write = next(d for d in changed if d["name"] == "workspace.write_text")
    write["inputSchema"]["properties"]["path"]["maxLength"] = 1024
    changed = [d for d in changed if d["name"] != "workspace.delete_file"]
    changed.append(_descriptor("workspace.list_dir", {"path": PATH}, annotations={"readOnlyHint": True, "openWorldHint": False}))
    second = _draft(_draft_reference(tmp_path, "second", tools=changed, baseline_profile=approved / "profile.yaml"))

    assert _tool(second, "workspace.read_text")["origin"] == "baseline"
    assert "changed_since_baseline" in _codes(_tool(second, "workspace.write_text"))
    assert "new_since_baseline" in _codes(_tool(second, "workspace.list_dir"))
    assert second["removed_since_baseline"] == ["workspace.delete_file"]


# ---------------------------------------------------------- packaging & CLI


def test_contracts_and_schemas_are_published() -> None:
    names = {"mcp_tool_call_profile_draft.schema.json", "mcp_profile_approval_record.schema.json"}
    assert names <= set(PUBLIC_SCHEMA_NAMES)
    for name in names:
        assert (ROOT / "schemas" / name).read_bytes() == (ROOT / "src/ainir/schemas" / name).read_bytes()
    manifest = set(artifact_contract_manifest()["contracts"])
    assert {"mcp_tool_call_profile_draft", "mcp_profile_approval_record"} <= manifest


def _cli(*args: str, cwd: Path) -> subprocess.CompletedProcess:
    return subprocess.run([sys.executable, "-m", "ainir", *args], cwd=cwd, capture_output=True, text=True)


def test_cli_draft_approve_verify_round_trip(tmp_path: Path) -> None:
    draft = tmp_path / "draft"
    approved = tmp_path / "approved"
    result = _cli(
        "mcp", "draft", str(EXAMPLE / "tools_list.json"), "--out", str(draft),
        "--profile-id", "example.notes.drafted", "--server-id", "mcp.server.notes.example",
        "--server-origin", "mcp+stdio://notes.example", "--json", cwd=tmp_path,
    )
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["usable_for_assessment"] is False

    refused = _cli("mcp", "approve", str(draft), "--reviewer", "human.alice", "--out", str(approved), "--approved-at", APPROVED_AT, cwd=tmp_path)
    assert refused.returncode != 0
    assert not approved.exists()

    ok = _cli(
        "mcp", "approve", str(draft), "--reviewer", "human.alice", "--out", str(approved),
        "--exclude", "notes.stats", "--approved-at", APPROVED_AT, cwd=tmp_path,
    )
    assert ok.returncode == 0, ok.stderr
    verified = _cli("mcp", "verify-approval", str(approved), "--draft", str(draft), "--json", cwd=tmp_path)
    assert verified.returncode == 0, verified.stderr
    assert json.loads(verified.stdout)["valid"] is True
