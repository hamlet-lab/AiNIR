"""What comes back from an MCP server is inspected before the client sees it.

Unit tests cover the checks themselves (shape, declared output, size, content
types, credentials, trust labels).  The end-to-end tests run the real proxy
in front of the example notes server: a credential in a note is redacted, a
result from an untrusted tool makes the next change wait for a person, a
restart remembers that, and every result has a signed receipt that holds
hashes, not the content.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import jsonschema
import pytest

from ainir.canonical import canonical_json
from ainir.mcp_call_receipts import (
    MCPCallReceiptLog,
    load_mcp_call_decisions,
    load_mcp_result_receipts,
    verify_mcp_call_receipt_log,
)
from ainir.mcp_results import (
    REDACTION_TEXT,
    ResultPolicy,
    default_result_trust,
    inspect_result,
    result_policy_findings,
)
from ainir.resources import read_schema_text
from ainir.signing import load_or_create_signing_key

from test_mcp_approvals import (  # noqa: F401  (fixtures)
    _approvers,
    _args,
    _await,
    _call,
    _decide,
    _open_requests,
    _proxy_keys,
    alice,
)
from test_mcp_proxy import Session, approved, work  # noqa: F401  (fixtures)

GITHUB_TOKEN = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"
AWS_KEY = "AKIA" + "ABCDEFGHIJKLMNOP"
POLICY = ResultPolicy()
TOOL = {"name": "t", "risk_class": "read_only", "result_trust": "trusted"}


def _text(value: str, **extra: Any) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": value}], "isError": False, **extra}


def _failed(inspection: Any) -> set[str]:
    return {item["check"] for item in inspection.checks if item["status"] == "failed"}


# -- the checks ---------------------------------------------------------------


def test_a_clean_result_is_delivered_unchanged() -> None:
    result = _text("hello")
    inspection = inspect_result("tools/call", result, policy=POLICY, tool=TOOL)
    assert inspection.action == "delivered"
    assert inspection.delivered == result
    assert inspection.trust == "trusted" and inspection.trust_source == "profile"
    assert not _failed(inspection)


def test_credentials_are_redacted_and_never_recorded() -> None:
    result = _text(f"token {GITHUB_TOKEN} and key {AWS_KEY}", structuredContent={"note": f"password={GITHUB_TOKEN}"})
    inspection = inspect_result("tools/call", result, policy=POLICY, tool=TOOL)
    assert inspection.action == "redacted"
    delivered = canonical_json(inspection.delivered)
    assert GITHUB_TOKEN not in delivered and AWS_KEY not in delivered
    assert REDACTION_TEXT in inspection.delivered["content"][0]["text"]
    assert _failed(inspection) == {"result.credentials"}
    summary = canonical_json(inspection.summary())
    assert GITHUB_TOKEN not in summary and AWS_KEY not in summary
    paths = next(item for item in inspection.checks if item["check"] == "result.credentials")["detail"]
    assert paths == ["/content/0/text", "/structuredContent/note"]


@pytest.mark.parametrize("line", [
    "AWS_SECRET_ACCESS_KEY=demo-not-a-real-key-7f3a9c",
    "STRIPE_KEY=sk_demo_not_real_51Hx",
    'export GITHUB_TOKEN="abcdefgh12345"',
    "db.password: hunter2hunter",
    '{"api_key": "abcd1234efgh"}',
])
def test_credentials_assigned_to_named_settings_are_redacted(line: str) -> None:
    secret = line.split("=", 1)[-1] if "=" in line else line.split(": ", 1)[-1]
    secret = secret.strip('"{} ')
    inspection = inspect_result("tools/call", _text(f"config:\n{line}\nend"), policy=POLICY, tool=TOOL)
    assert inspection.action == "redacted"
    assert secret not in canonical_json(inspection.delivered)


@pytest.mark.parametrize("line", [
    "max_tokens=4096",
    "tokens_used=12345678",
    "Token count: 12345678",
    "keyboard=mechanical123",
    "the key: remember to lock up",
])
def test_ordinary_settings_are_not_mistaken_for_credentials(line: str) -> None:
    inspection = inspect_result("tools/call", _text(line), policy=POLICY, tool=TOOL)
    assert inspection.action == "delivered"


def test_a_profile_can_withhold_results_that_hold_credentials() -> None:
    inspection = inspect_result("tools/call", _text(GITHUB_TOKEN), policy=ResultPolicy(credentials="withhold"), tool=TOOL, label="'t'")
    assert inspection.action == "withheld"
    assert inspection.delivered["isError"] is True
    assert GITHUB_TOKEN not in canonical_json(inspection.delivered)
    assert "withheld the result of 't'" in inspection.delivered["content"][0]["text"]


def test_binary_content_is_not_rewritten_and_is_noted_as_unscanned() -> None:
    image = {"type": "image", "data": "eyJhbGciOiJI" + "a" * 40 + ".eyJzdWIiOiIx" + "b" * 40 + ".sig" + "c" * 40, "mimeType": "image/png"}
    result = {"content": [image], "isError": False}
    inspection = inspect_result("tools/call", result, policy=POLICY, tool=TOOL)
    assert inspection.action == "delivered"
    assert inspection.delivered["content"][0]["data"] == image["data"]
    assert any(item["check"] == "result.binary_unscanned" and item["status"] == "noted" for item in inspection.checks)


@pytest.mark.parametrize(
    "result, check",
    [
        ({"content": "not a list"}, "result.shape"),
        ({"content": [{"type": "hologram", "text": "x"}]}, "result.shape"),
        ({"content": [{"type": "text"}]}, "result.shape"),
        ({"content": [], "isError": "yes"}, "result.shape"),
        (["not", "an", "object"], "result.shape"),
    ],
)
def test_malformed_results_are_withheld(result: Any, check: str) -> None:
    inspection = inspect_result("tools/call", result, policy=POLICY, tool=TOOL)
    assert inspection.action == "withheld"
    assert check in _failed(inspection)


def test_size_and_content_types_follow_the_profile() -> None:
    small = dict(TOOL, max_result_bytes=64)
    big = inspect_result("tools/call", _text("x" * 200), policy=POLICY, tool=small)
    assert big.action == "withheld" and "result.size" in _failed(big)
    text_only = dict(TOOL, result_content_types=["text"])
    link = {"content": [{"type": "resource_link", "uri": "file:///x", "name": "x"}], "isError": False}
    refused = inspect_result("tools/call", link, policy=POLICY, tool=text_only)
    assert refused.action == "withheld" and "result.content_types" in _failed(refused)


def test_declared_output_must_be_present_and_conform() -> None:
    descriptor = {
        "name": "t",
        "outputSchema": {
            "type": "object",
            "additionalProperties": False,
            "required": ["count"],
            "properties": {"count": {"type": "integer", "minimum": 0}},
        },
    }
    ok = inspect_result("tools/call", _text("3", structuredContent={"count": 3}), policy=POLICY, tool=TOOL, descriptor=descriptor)
    assert ok.action == "delivered"
    missing = inspect_result("tools/call", _text("3"), policy=POLICY, tool=TOOL, descriptor=descriptor)
    assert missing.action == "withheld" and "result.output_schema" in _failed(missing)
    wrong = inspect_result("tools/call", _text("x", structuredContent={"count": -1, "extra": 1}), policy=POLICY, tool=TOOL, descriptor=descriptor)
    assert wrong.action == "withheld" and "result.output_schema" in _failed(wrong)
    # A tool error does not have to carry structured output.
    error = inspect_result("tools/call", {"content": [{"type": "text", "text": "boom"}], "isError": True}, policy=POLICY, tool=TOOL, descriptor=descriptor)
    assert error.action == "delivered"


def test_trust_labels_default_to_untrusted_unless_the_server_is_closed_world() -> None:
    assert default_result_trust({"risk_class": "network"}, {"annotations": {"openWorldHint": False}}) == ("untrusted", "risk_class:network")
    assert default_result_trust({"risk_class": "read_only"}, {"annotations": {}}) == ("untrusted", "open_world")
    assert default_result_trust({"risk_class": "read_only"}, None) == ("untrusted", "open_world")
    assert default_result_trust({"risk_class": "read_only"}, {"annotations": {"openWorldHint": False}}) == ("trusted", "closed_world")
    assert default_result_trust({"risk_class": "network", "result_trust": "trusted"}, None) == ("trusted", "profile")


def test_resources_and_prompts_are_untrusted_by_default() -> None:
    read = inspect_result("resources/read", {"contents": [{"uri": "file:///a", "text": f"k={AWS_KEY}"}]}, policy=POLICY)
    assert read.trust == "untrusted" and read.action == "redacted"
    prompt = inspect_result("prompts/get", {"messages": []}, policy=ResultPolicy(resources_and_prompts="trusted"))
    assert prompt.trust == "trusted" and prompt.action == "delivered"


def test_profile_result_settings_are_validated() -> None:
    profile = {
        "policies": {"results": {"credentials": "ignore", "after_untrusted": "allow", "bogus": 1}},
        "tools": [{"result_trust": "maybe", "max_result_bytes": 0, "result_content_types": ["video"]}],
    }
    failed = {name for name, ok, _expected, _actual in result_policy_findings(profile) if not ok}
    assert failed == {
        "profile.policies.results.fields",
        "profile.policies.results.credentials",
        "profile.tools[0].result_trust",
        "profile.tools[0].max_result_bytes",
        "profile.tools[0].result_content_types",
    }


# -- the receipt log ------------------------------------------------------------


def _call_fields(forwarded: bool = True) -> dict[str, Any]:
    return {
        "decision": "passed" if forwarded else "refused",
        "forwarded": forwarded,
        "reason": "test",
        "failed_checks": [] if forwarded else ["proxy.test"],
        "error": None,
        "transport": {"kind": "stdio"},
        "proxy_binding": {},
        "profile": {},
        "request": {"tool_name": "t", "jsonrpc_id": 1, "request_sha256": "sha256:" + "0" * 64},
        "envelope": None,
        "host_context": None,
        "assessment": None,
    }


def test_result_receipts_chain_with_calls_and_tampering_is_detected(tmp_path: Path) -> None:
    key, _ = load_or_create_signing_key(tmp_path / "k.pem")
    log = MCPCallReceiptLog(tmp_path / "r", key)
    call = log.append(**dict(_call_fields(False), failed_checks=["proxy.test"]))
    with pytest.raises(Exception, match="forwarded call"):
        log.append_result(request={"method": "tools/call", "tool_name": "t", "target_sha256": None, "request_sha256": None}, inspection=inspect_result("tools/call", _text("x"), policy=POLICY, tool=TOOL).summary(), call_receipt=call)
    good = verify_mcp_call_receipt_log(tmp_path / "r")
    assert good.overall_status == "passed", good.as_dict()

    # A forged result receipt for a call that was never forwarded fails.
    forged = dict(call, forwarded=True)
    log.append_result(
        request={"method": "tools/call", "tool_name": "t", "target_sha256": None, "request_sha256": None},
        inspection=inspect_result("tools/call", _text("x"), policy=POLICY, tool=TOOL).summary(),
        call_receipt=forged,
    )
    report = verify_mcp_call_receipt_log(tmp_path / "r")
    assert "result.call_receipt" in {f["check"] for f in report.failures}


# -- end to end -------------------------------------------------------------------


def test_a_credential_in_a_note_never_reaches_the_client(approved: Path, work: Path) -> None:
    (work / "notes" / "secret.md").write_text(f"deploy token: {GITHUB_TOKEN}\n", encoding="utf-8")
    session = Session(_args(approved, work, None), cwd=work)
    session.initialize()
    reply = session.call("notes.read", {"path": "secret.md"})
    text = reply["result"]["content"][0]["text"]
    assert GITHUB_TOKEN not in text and REDACTION_TEXT in text
    code, stderr = session.close()
    assert code == 0, stderr
    assert "redacted" in stderr

    [result] = load_mcp_result_receipts(work / "receipts")
    [call] = load_mcp_call_decisions(work / "receipts")
    assert result["inspection"]["action"] == "redacted"
    assert result["call_receipt_id"] == call["receipt_id"]
    assert result["inspection"]["trust"] == "trusted"  # notes.read says openWorldHint: false
    jsonschema.validate(result, json.loads(read_schema_text("mcp_result_receipt.schema.json")))
    assert GITHUB_TOKEN not in (work / "receipts" / "mcp_call_receipts.jsonl").read_text(encoding="utf-8")
    report = verify_mcp_call_receipt_log(work / "receipts", trusted_keys=_proxy_keys(work))
    assert report.overall_status == "passed", report.as_dict()
    assert report.result_actions == {"redacted": 1}


def test_after_an_untrusted_result_a_change_waits_for_a_person(approved: Path, work: Path, alice: dict[str, str]) -> None:
    # Before any untrusted content, notes.write (an allow tool) just runs.
    session = Session(_args(approved, work, alice, "--approval-wait", "25"), cwd=work)
    session.initialize()
    first = session.call("notes.write", {"path": "a.md", "content": "a"})
    assert first["result"]["isError"] is False

    # email.send is a network tool: its result is untrusted content.
    send = _call(session, "email.send", {"to": "bob@example.com", "subject": "hi", "body": "x"})
    [send_request] = _open_requests(work)
    _decide(work, alice, send_request)
    assert _await(session, send)["result"]["isError"] is False

    # Now the same kind of change needs a person.
    write = _call(session, "notes.write", {"path": "b.md", "content": "b"})
    requests = _open_requests(work, 2)
    [write_request] = [item for item in requests if item != send_request]
    assert not (work / "notes" / "b.md").exists()
    shown = json.loads((work / "approvals" / "requests" / f"{write_request}.json").read_text(encoding="utf-8"))
    assert "untrusted content" in shown["display"]["why_review"]
    _decide(work, alice, write_request)
    assert _await(session, write)["result"]["isError"] is False
    assert (work / "notes" / "b.md").read_text(encoding="utf-8") == "b"
    # Reading stays possible without asking.
    assert session.call("notes.read", {"path": "a.md"})["result"]["content"][0]["text"] == "a"
    code, stderr = session.close()
    assert code == 0, stderr

    calls = load_mcp_call_decisions(work / "receipts")
    escalated = [r for r in calls if (r.get("assessment") or {}).get("escalation")]
    assert escalated and all(r["request"]["tool_name"] == "notes.write" for r in escalated)
    approved_write = next(r for r in escalated if r["forwarded"])
    assert approved_write["decision"] == "review_required"
    assert approved_write["human_review"]["status"] == "approved"
    [untrusted] = [r for r in load_mcp_result_receipts(work / "receipts") if r["inspection"]["trust"] == "untrusted"]
    assert untrusted["request"]["tool_name"] == "email.send"
    assert approved_write["host_context"]["provenance"]["untrusted_receipt_ids"] == [untrusted["receipt_id"]]
    report = verify_mcp_call_receipt_log(work / "receipts", trusted_keys=_proxy_keys(work), trusted_approvers=_approvers(alice))
    assert report.overall_status == "passed", report.as_dict()

    # A restart does not forget it: the receipt log says the session read it.
    again = Session(_args(approved, work, alice, "--approval-wait", "1"), cwd=work)
    again.initialize()
    refused = again.call("notes.write", {"path": "c.md", "content": "c"})
    assert "error" in refused and not (work / "notes" / "c.md").exists()
    assert "untrusted content" in refused["error"]["message"] or "approve" in refused["error"]["message"]
    again.close()
