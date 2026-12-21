"""Human approval in the MCP proxy.

A ``review_required`` call waits while the proxy writes an approval request
to a private store.  A person answers out of band (``ainir mcp approvals``),
signing with their own passphrase-protected key.  The approval is bound to
that exact call, used once, and recorded in the signed receipt log.
"""

from __future__ import annotations

from datetime import timedelta
import json
from pathlib import Path
import sys
import time
from typing import Any

import jsonschema
import pytest

from ainir.canonical import sha256_json

from ainir.mcp_approvals import (
    ApprovalStore,
    MCPApprovalError,
    build_approval_decision,
    generate_approver_key,
    load_approver_key,
    parse_trusted_approvers,
    utc_now,
)
from ainir.mcp_call_receipts import (
    load_mcp_call_decisions,
    MCPCallReceiptLog,
    load_mcp_call_receipts,
    replay_mcp_call_receipts,
    verify_mcp_call_receipt_log,
)
from ainir.mcp_proxy import resolve_profile_path
from ainir.mcp_proxy_config import add_trusted_signer, build_proxy_config, sign_proxy_config, write_proxy_config
from ainir.mcp_tool_call import load_mcp_tool_call_profile
from ainir.resources import read_schema_text
from ainir.signing import load_or_create_signing_key, trusted_key_ids

from test_mcp_proxy import SERVER, TIMEOUT, Session, _cli, approved, work  # noqa: F401  (fixtures)

PASSPHRASE = b"correct horse battery"


@pytest.fixture()
def alice(work: Path) -> dict[str, str]:
    return generate_approver_key(work / "approvers", "alice", PASSPHRASE)


def _signed_config(
    approved: Path,
    work: Path,
    alice: dict[str, str],
    *,
    approval_wait: float = 50.0,
    approval_ttl: int = 600,
    approvers: bool = True,
    name: str = "proxy.json",
) -> tuple[Path, Path]:
    """Write a configuration signed by alice and a trust file that trusts her."""

    trust = work / "trust" / "trusted_config_signers.json"
    add_trusted_signer(trust, "alice", alice["public_key_path"])
    receipt_key, _ = load_or_create_signing_key(work / "keys" / "proxy.pem")
    config = build_proxy_config(
        profile_dir=approved,
        upstream_command=[sys.executable, str(SERVER), "--notes-dir", str(work / "notes")],
        receipts_dir=work / "receipts",
        signing_key=receipt_key,
        approvers={"alice": alice["public_key_path"]} if approvers else {},
        approvals_dir=work / "approvals",
        transactions_dir=work / "transactions",
        workspace_root=work / "notes",
        approval_wait=approval_wait,
        approval_ttl=approval_ttl,
    )
    document = sign_proxy_config(config, approver_id="alice", key=load_approver_key(alice["private_key_path"], PASSPHRASE))
    path = write_proxy_config(work / "config" / name, document)
    return path, trust


def _args(approved: Path, work: Path, alice: dict[str, str] | None, *extra: str) -> list[str]:
    """Signed-config proxy args when there is an approver, unsigned trial mode otherwise."""

    if alice is None:
        args = [
            "mcp", "proxy", "--profile", str(approved),
            "--receipts", str(work / "receipts"),
            "--signing-key", str(work / "keys" / "proxy.pem"),
            "--transactions-dir", str(work / "transactions"),
            "--workspace-root", str(work / "notes"),
        ]
        return [*args, *extra, "--", sys.executable, str(SERVER), "--notes-dir", str(work / "notes")]
    settings = dict(zip(extra[::2], extra[1::2]))
    config, trust = _signed_config(
        approved, work, alice,
        approval_wait=float(settings.get("--approval-wait", 50.0)),
        approval_ttl=int(settings.get("--approval-ttl", 600)),
    )
    return ["mcp", "proxy", "--config", str(config), "--trust", str(trust)]


def _call(session: Session, name: str, arguments: dict[str, Any], *, progress_token: Any = None) -> int:
    request_id = session.next_id
    session.next_id += 1
    params: dict[str, Any] = {"name": name, "arguments": arguments}
    if progress_token is not None:
        params["_meta"] = {"progressToken": progress_token}
    session.send({"jsonrpc": "2.0", "id": request_id, "method": "tools/call", "params": params})
    return request_id


def _await(session: Session, request_id: int, seen: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    while True:
        message = json.loads(session.lines.get(timeout=TIMEOUT))
        if seen is not None:
            seen.append(message)
        if message.get("id") == request_id and "method" not in message:
            return message


def _pending_receipt_request_ids(work: Path) -> set[str]:
    try:
        receipts = load_mcp_call_receipts(work / "receipts")
    except (OSError, ValueError):  # log not written yet, or a line still being appended
        return set()
    return {
        str(review.get("request_id"))
        for review in ((r.get("human_review") or {}) for r in receipts)
        if review.get("status") == "pending"
    }


def _open_requests(work: Path, count: int = 1) -> list[str]:
    """Wait until the proxy has opened the requests and recorded each as pending.

    The proxy opens the request file and then takes its first look at the
    store before it writes the pending receipt.  A decision written between
    those two steps is legitimately seen at once, with no pending receipt, so
    tests that decide must wait for the receipt, not only for the file.
    """

    store = ApprovalStore(work / "approvals")
    deadline = time.monotonic() + TIMEOUT
    while time.monotonic() < deadline:
        ids = store.request_ids()
        if len(ids) >= count and set(ids) <= _pending_receipt_request_ids(work):
            return ids
        time.sleep(0.05)
    raise AssertionError("the proxy never opened and recorded an approval request")


def _decide(work: Path, alice: dict[str, str], request_id: str, decision: str = "approved") -> dict[str, Any]:
    store = ApprovalStore(work / "approvals")
    key = load_approver_key(alice["private_key_path"], PASSPHRASE)
    record = build_approval_decision(store.read_request(request_id), decision=decision, approver_id="alice", key=key)
    store.write_decision(record)
    return record


def _approvers(alice: dict[str, str]) -> dict[str, str]:
    return parse_trusted_approvers([f"alice={alice['public_key_path']}"])


def _proxy_keys(work: Path) -> set[str]:
    return trusted_key_ids([str(work / "keys" / "proxy.pub.pem")])


def test_a_waiting_call_goes_through_once_a_person_approves(approved: Path, work: Path, alice: dict[str, str]) -> None:
    session = Session(_args(approved, work, alice, "--approval-wait", "25"), cwd=work)
    session.initialize()
    seen: list[dict[str, Any]] = []
    call = _call(session, "notes.delete", {"path": "welcome.md"}, progress_token="p1")
    [request_id] = _open_requests(work)
    assert (work / "notes" / "welcome.md").exists()  # nothing happens while it waits
    _decide(work, alice, request_id)
    reply = _await(session, call, seen)
    assert reply["result"]["content"][0]["text"] == "deleted welcome.md", reply
    assert not (work / "notes" / "welcome.md").exists()
    progress = [m for m in seen if m.get("method") == "notifications/progress"]
    assert progress and progress[0]["params"]["progressToken"] == "p1"
    assert request_id in progress[0]["params"]["message"]
    code, stderr = session.close()
    assert code == 0, stderr

    receipts = load_mcp_call_decisions(work / "receipts")
    assert [r["human_review"]["status"] for r in receipts] == ["pending", "approved"]
    assert [r["forwarded"] for r in receipts] == [False, True]
    approved_receipt = receipts[1]
    assert approved_receipt["human_review"]["approver_id"] == "alice"
    assert approved_receipt["human_review"]["decision_record"]["decision"] == "approved"
    assert approved_receipt["host_context"]["consent"]["decision"] == "approved"
    # notes.delete also needs a transaction with a rollback plan: a snapshot.
    assert approved_receipt["proxy_transaction"]["files"] == ["welcome.md"]
    schema = json.loads(read_schema_text("mcp_call_receipt.schema.json"))
    for receipt in receipts:
        jsonschema.validate(receipt, schema)

    report = verify_mcp_call_receipt_log(work / "receipts", trusted_keys=_proxy_keys(work), trusted_approvers=_approvers(alice))
    assert report.overall_status == "passed", report.as_dict()
    profile = load_mcp_tool_call_profile(resolve_profile_path(approved))
    assert replay_mcp_call_receipts(work / "receipts", profile)["overall_status"] == "passed"

    # The deleted note comes back from the snapshot.
    rolled = _cli("mcp", "transactions", "--transactions-dir", str(work / "transactions"), "rollback",
                  approved_receipt["proxy_transaction"]["snapshot_id"], "--workspace-root", str(work / "notes"), cwd=work)
    assert rolled.returncode == 0, rolled.stderr
    assert (work / "notes" / "welcome.md").read_text(encoding="utf-8") == "hello world\n"


def test_a_denied_call_is_refused_and_stays_refused(approved: Path, work: Path, alice: dict[str, str]) -> None:
    session = Session(_args(approved, work, alice, "--approval-wait", "25"), cwd=work)
    session.initialize()
    call = _call(session, "notes.delete", {"path": "welcome.md"})
    [request_id] = _open_requests(work)
    _decide(work, alice, request_id, "denied")
    reply = _await(session, call)
    assert reply["error"]["data"]["ainir"]["approval"] == {
        "status": "denied", "request_id": request_id, "expires_at": reply["error"]["data"]["ainir"]["approval"]["expires_at"],
    }
    # Asking again does not ask the person again: the denial stands until it expires.
    again = session.call("notes.delete", {"path": "welcome.md"})
    assert again["error"]["data"]["ainir"]["approval"]["status"] == "denied"
    assert ApprovalStore(work / "approvals").request_ids() == [request_id]
    session.close()
    assert (work / "notes" / "welcome.md").exists()
    receipts = load_mcp_call_decisions(work / "receipts")
    assert [r["human_review"]["status"] for r in receipts] == ["pending", "denied", "denied"]
    assert not any(r["forwarded"] for r in receipts)


def test_wait_timeout_then_approval_is_used_by_the_identical_retry_once(approved: Path, work: Path, alice: dict[str, str]) -> None:
    session = Session(_args(approved, work, alice, "--approval-wait", "0.5"), cwd=work)
    session.initialize()
    first = session.call("notes.delete", {"path": "welcome.md"})
    approval = first["error"]["data"]["ainir"]["approval"]
    assert approval["status"] == "wait_timed_out"
    assert "repeat exactly the same call" in first["error"]["message"]
    _decide(work, alice, approval["request_id"])

    # A different call cannot use that approval.
    (work / "notes" / "other.md").write_text("keep me\n", encoding="utf-8")
    other = session.call("notes.delete", {"path": "other.md"})
    assert other["error"]["data"]["ainir"]["approval"]["status"] == "wait_timed_out"
    assert other["error"]["data"]["ainir"]["approval"]["request_id"] != approval["request_id"]
    assert (work / "notes" / "other.md").exists()

    retry = session.call("notes.delete", {"path": "welcome.md"})  # same call, new JSON-RPC id
    assert retry["result"]["content"][0]["text"] == "deleted welcome.md", retry
    (work / "notes" / "welcome.md").write_text("back\n", encoding="utf-8")
    third = session.call("notes.delete", {"path": "welcome.md"})  # used once: a new request
    assert third["error"]["data"]["ainir"]["approval"]["status"] == "wait_timed_out"
    assert third["error"]["data"]["ainir"]["approval"]["request_id"] != approval["request_id"]
    assert (work / "notes" / "welcome.md").exists()
    session.close()
    report = verify_mcp_call_receipt_log(work / "receipts", trusted_keys=_proxy_keys(work), trusted_approvers=_approvers(alice))
    assert report.overall_status == "passed", report.as_dict()


def test_cancelling_a_waiting_call_sends_nothing_and_is_recorded(approved: Path, work: Path, alice: dict[str, str]) -> None:
    session = Session(_args(approved, work, alice, "--approval-wait", "25"), cwd=work)
    session.initialize()
    call = _call(session, "notes.delete", {"path": "welcome.md"})
    _open_requests(work)
    session.send({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": call, "reason": "user gave up"}})
    read = session.call("notes.read", {"path": "welcome.md"})  # the proxy keeps serving
    assert read["result"]["content"][0]["text"] == "hello world\n"
    deadline = time.monotonic() + TIMEOUT
    while time.monotonic() < deadline:
        statuses = [(r.get("human_review") or {}).get("status") for r in load_mcp_call_decisions(work / "receipts")]
        if "cancelled" in statuses:
            break
        time.sleep(0.05)
    session.close()
    statuses = [(r.get("human_review") or {}).get("status") for r in load_mcp_call_decisions(work / "receipts")]
    assert statuses.count("cancelled") == 1
    assert (work / "notes" / "welcome.md").exists()


def test_forged_or_misplaced_decisions_are_ignored(approved: Path, work: Path, alice: dict[str, str]) -> None:
    mallory = generate_approver_key(work / "other", "alice", PASSPHRASE)  # same name, untrusted key
    session = Session(_args(approved, work, alice, "--approval-wait", "0.5"), cwd=work)
    session.initialize()
    store = ApprovalStore(work / "approvals")

    first = session.call("notes.delete", {"path": "welcome.md"})["error"]["data"]["ainir"]["approval"]["request_id"]
    # 1. Signed by a key the proxy does not trust.
    forged = build_approval_decision(store.read_request(first), decision="approved", approver_id="alice",
                                     key=load_approver_key(mallory["private_key_path"], PASSPHRASE))
    (store.directory / "decisions" / f"{first}.json").write_text(json.dumps(forged), encoding="utf-8")
    assert session.call("notes.delete", {"path": "welcome.md"})["error"]["data"]["ainir"]["approval"]["status"] == "wait_timed_out"

    # 2. A real denial edited to say approved (self-hash recomputed, signature not).
    real = build_approval_decision(store.read_request(first), decision="denied", approver_id="alice",
                                   key=load_approver_key(alice["private_key_path"], PASSPHRASE))
    edited = dict(real, decision="approved")
    from ainir.mcp_approvals import _decision_hash

    edited["decision_sha256"] = _decision_hash(edited)
    (store.directory / "decisions" / f"{first}.json").write_text(json.dumps(edited), encoding="utf-8")
    assert session.call("notes.delete", {"path": "welcome.md"})["error"]["data"]["ainir"]["approval"]["status"] == "wait_timed_out"

    # 3. A real approval of another call, copied onto this request.
    (work / "notes" / "other.md").write_text("x\n", encoding="utf-8")
    second = session.call("notes.delete", {"path": "other.md"})["error"]["data"]["ainir"]["approval"]["request_id"]
    other_approval = _decide(work, alice, second)
    (store.directory / "decisions" / f"{first}.json").write_text(json.dumps(other_approval), encoding="utf-8")
    assert session.call("notes.delete", {"path": "welcome.md"})["error"]["data"]["ainir"]["approval"]["status"] == "wait_timed_out"
    assert (work / "notes" / "welcome.md").exists()

    # 4. The request on disk edited after the proxy wrote it (so a person
    #    would approve something else than what the agent asked for).
    request_path = store.directory / "requests" / f"{second}.json"
    request = json.loads(request_path.read_text(encoding="utf-8"))
    request["display"]["arguments"] = {"path": "harmless.md"}
    request_path.write_text(json.dumps(request), encoding="utf-8")
    tampered = session.call("notes.delete", {"path": "other.md"})["error"]["data"]["ainir"]["approval"]
    # The proxy no longer trusts that request or its approval and asks afresh.
    assert tampered["status"] == "wait_timed_out" and tampered["request_id"] != second
    assert (work / "notes" / "other.md").exists()
    with pytest.raises(MCPApprovalError, match="damaged request"):
        build_approval_decision(request, decision="approved", approver_id="alice",
                                key=load_approver_key(alice["private_key_path"], PASSPHRASE))
    session.close()
    receipts = load_mcp_call_decisions(work / "receipts")
    assert not any(r["forwarded"] for r in receipts if r["request"]["tool_name"] == "notes.delete")


def test_without_an_approver_review_required_calls_are_refused(approved: Path, work: Path) -> None:
    session = Session(_args(approved, work, None), cwd=work)
    session.initialize()
    reply = session.call("notes.delete", {"path": "welcome.md"})
    assert "signed configuration" in reply["error"]["message"]
    assert "approval" not in reply["error"]["data"]["ainir"]
    _, stderr = session.close()
    assert "review_required calls are refused" in stderr
    assert "unsigned trial mode" in stderr
    assert not (work / "approvals" / "requests").exists() or not list((work / "approvals" / "requests").iterdir())


def test_a_proxy_key_alone_cannot_fake_a_human_approval(approved: Path, work: Path, alice: dict[str, str]) -> None:
    """Whoever holds the proxy's signing key can write receipts, but not approvals."""

    session = Session(_args(approved, work, alice, "--approval-wait", "25"), cwd=work)
    session.initialize()
    call = _call(session, "notes.delete", {"path": "welcome.md"})
    [request_id] = _open_requests(work)
    _decide(work, alice, request_id)
    _await(session, call)
    session.close()

    receipts = load_mcp_call_decisions(work / "receipts")
    forged_dir = work / "forged"
    key, _ = load_or_create_signing_key(work / "keys" / "proxy.pem")
    log = MCPCallReceiptLog(forged_dir, key)
    for receipt in receipts:
        fields = {k: receipt[k] for k in (
            "decision", "forwarded", "reason", "failed_checks", "error", "transport", "proxy_binding",
            "profile", "request", "envelope", "host_context", "assessment", "human_review", "proxy_transaction",
        )}
        if receipt["forwarded"]:
            # Re-sign the approval as if a different call had been approved.
            review = dict(fields["human_review"])
            review["call_binding_sha256"] = "sha256:" + "0" * 64
            fields["human_review"] = review
        log.append(**fields)
    honest = verify_mcp_call_receipt_log(forged_dir, trusted_keys=_proxy_keys(work))
    assert honest.overall_status == "failed"  # the binding no longer matches the decision record
    pinned = verify_mcp_call_receipt_log(forged_dir, trusted_keys=_proxy_keys(work), trusted_approvers=_approvers(alice))
    assert pinned.overall_status == "failed"
    assert any(f["check"].startswith("human_review") for f in pinned.as_dict()["failures"])

    # A decision signed by an approver key the verifier does not trust fails when pinned.
    mallory = generate_approver_key(work / "other", "mallory", PASSPHRASE)
    report = verify_mcp_call_receipt_log(work / "receipts", trusted_keys=_proxy_keys(work), trusted_approvers=_approvers(mallory))
    assert report.overall_status == "failed"


def test_approver_keys_must_be_passphrase_protected(work: Path) -> None:
    with pytest.raises(MCPApprovalError, match="at least 8"):
        generate_approver_key(work / "a", "bob", b"short")
    info = generate_approver_key(work / "a", "bob", PASSPHRASE)
    with pytest.raises(MCPApprovalError, match="wrong passphrase"):
        load_approver_key(info["private_key_path"], b"not the passphrase")
    with pytest.raises(MCPApprovalError, match="overwrite"):
        generate_approver_key(work / "a", "bob", PASSPHRASE)
    plain, _ = load_or_create_signing_key(work / "plain.pem")
    with pytest.raises(MCPApprovalError, match="not passphrase-protected"):
        load_approver_key(work / "plain.pem", PASSPHRASE)
    assert (Path(info["private_key_path"]).stat().st_mode & 0o077) == 0


def test_decisions_outside_the_request_window_are_ignored(work: Path, alice: dict[str, str]) -> None:
    from ainir.mcp_approvals import ApprovalGate, approval_status

    gate = ApprovalGate(ApprovalStore(work / "approvals"), _approvers(alice), ttl_seconds=60, wait_seconds=1)
    now = utc_now()
    binding = {
        "tool_name": "notes.delete", "arguments_sha256": sha256_json(None), "requested_resources_sha256": None,
        "descriptor_sha256": None, "input_schema_sha256": None, "output_schema_sha256": None, "protocol_version": "x",
        "profile_id": "p", "profile_sha256": None, "profile_approval_sha256": None, "server_id": "s", "server_origin": "o",
        "authorization_audience": "a", "workspace_root_sha256": None,
    }
    request, created = gate.find_or_open(binding, {"tool_name": "notes.delete", "arguments": None}, now)
    assert created
    key = load_approver_key(alice["private_key_path"], PASSPHRASE)
    late = build_approval_decision(request, decision="approved", approver_id="alice", key=key, decided_at=now + timedelta(seconds=120))
    gate.store.write_decision(late)
    assert gate.status(request["request_id"], now).status == "pending"
    assert gate.status(request["request_id"], now + timedelta(seconds=61)).status == "expired"
    # Another process's store entry is not trusted by this gate.
    assert ApprovalGate(gate.store, _approvers(alice)).status(request["request_id"]).status == "invalid"
    assert approval_status(gate.store, request["request_id"], trusted_approvers=_approvers(alice), now=now).status == "pending"


def test_cli_approvers_and_approvals(work: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    from ainir import cli
    from ainir.mcp_approvals import ApprovalGate, approval_status

    answers = iter(["correct horse battery", "correct horse battery"])
    monkeypatch.setattr("getpass.getpass", lambda prompt="": next(answers))
    assert cli.main(["mcp", "approvers", "init", "--id", "carol", "--dir", str(work / "approvers")]) == 0
    out = capsys.readouterr().out
    assert "--approver carol=" in out
    public = work / "approvers" / "carol.pub.pem"

    gate = ApprovalGate(ApprovalStore(work / "approvals"), parse_trusted_approvers([f"carol={public}"]))
    binding = {
        "tool_name": "notes.delete", "arguments_sha256": sha256_json({"path": "welcome.md"}), "requested_resources_sha256": None,
        "descriptor_sha256": None, "input_schema_sha256": None, "output_schema_sha256": None, "protocol_version": "x",
        "profile_id": "p", "profile_sha256": None, "profile_approval_sha256": None, "server_id": "s", "server_origin": "o",
        "authorization_audience": "a", "workspace_root_sha256": None,
    }
    request, _ = gate.find_or_open(binding, {"tool_name": "notes.delete", "arguments": {"path": "welcome.md"}, "undo": "snapshot"}, utc_now())
    request_id = request["request_id"]
    base = ["mcp", "approvals", "--approvals-dir", str(work / "approvals")]

    assert cli.main([*base, "list"]) == 0
    assert request_id in capsys.readouterr().out
    assert cli.main([*base, "show", request_id]) == 0
    shown = capsys.readouterr().out
    assert '"path": "welcome.md"' in shown and "undo:      snapshot" in shown

    monkeypatch.setattr("builtins.input", lambda prompt="": "n")
    assert cli.main([*base, "approve", request_id, "--approver", "carol", "--key", str(work / "approvers" / "carol.key.pem")]) == 1
    assert gate.status(request_id).status == "pending"

    monkeypatch.setattr("builtins.input", lambda prompt="": "y")
    monkeypatch.setattr("getpass.getpass", lambda prompt="": "wrong passphrase")
    assert cli.main([*base, "approve", request_id, "--approver", "carol", "--key", str(work / "approvers" / "carol.key.pem")]) == 2
    assert gate.status(request_id).status == "pending"

    monkeypatch.setattr("getpass.getpass", lambda prompt="": "correct horse battery")
    assert cli.main([*base, "approve", request_id, "--approver", "carol", "--key", str(work / "approvers" / "carol.key.pem")]) == 0
    assert gate.status(request_id).status == "approved"
    # A second decision on the same request is refused.
    assert cli.main([*base, "deny", request_id, "--approver", "carol", "--yes", "--key", str(work / "approvers" / "carol.key.pem")]) == 2
    assert approval_status(gate.store, request_id, trusted_approvers=gate.trusted_approvers).status == "approved"
    capsys.readouterr()
    assert cli.main([*base, "list", "--all", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)[0]["status"] == "approved"


def test_proxy_refuses_bad_approval_settings(approved: Path, work: Path, alice: dict[str, str]) -> None:
    started = _cli(*_args(approved, work, alice, "--approval-wait", "700"), cwd=work)
    assert started.returncode == 2 and "shorter than --approval-ttl" in started.stderr
    # Approvers on the command line are refused: whoever can edit it could name their own key.
    bad = _cli(*_args(approved, work, None, "--approver", f"alice={alice['public_key_path']}"), cwd=work)
    assert bad.returncode == 2 and "signed configuration" in bad.stderr
