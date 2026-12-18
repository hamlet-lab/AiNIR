"""The stdio MCP proxy: AiNIR in front of a real MCP server.

The client talks to ``ainir mcp proxy`` exactly as it would talk to the
server.  Only calls that pass preflight under the approved profile reach the
server; every decision, forwarded or refused, gets a signed, hash-chained
receipt that can be verified and replayed later.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import queue
import shutil
import subprocess
import sys
import threading
from typing import Any

import jsonschema
import pytest

from ainir.mcp_call_receipts import (
    MCPCallReceiptLog,
    load_mcp_call_receipts,
    replay_mcp_call_receipts,
    verify_mcp_call_receipt_log,
)
from ainir.mcp_proxy import resolve_profile_path
from ainir.mcp_tool_call import load_mcp_tool_call_profile
from ainir.resources import read_schema_text
from ainir.signing import load_or_create_signing_key, trusted_key_ids

ROOT = Path(__file__).resolve().parents[1]
TOOLS_LIST = ROOT / "examples" / "mcp_profile_draft" / "tools_list.json"
DECISIONS = ROOT / "examples" / "mcp_profile_draft" / "decisions.yaml"
SERVER = ROOT / "examples" / "mcp_proxy" / "notes_server.py"
TIMEOUT = 30


def _cli(*args: str, cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, "-m", "ainir", *args], cwd=cwd, capture_output=True, text=True)


@pytest.fixture(scope="module")
def approved(tmp_path_factory: pytest.TempPathFactory) -> Path:
    base = tmp_path_factory.mktemp("approved")
    draft = _cli(
        "mcp", "draft", str(TOOLS_LIST), "--out", str(base / "draft"),
        "--profile-id", "example.notes.v1",
        "--server-id", "mcp.server.notes.example",
        "--server-origin", "mcp+stdio://notes.example",
        cwd=base,
    )
    assert draft.returncode == 0, draft.stdout + draft.stderr
    approve = _cli(
        "mcp", "approve", str(base / "draft"), "--reviewer", "human.alice",
        "--out", str(base / "approved"), "--decisions", str(DECISIONS), cwd=base,
    )
    assert approve.returncode == 0, approve.stdout + approve.stderr
    return base / "approved"


class Session:
    """A minimal line-based MCP client driving the proxy subprocess."""

    def __init__(self, args: list[str], cwd: Path) -> None:
        self.proc = subprocess.Popen(
            [sys.executable, "-m", "ainir", *args],
            cwd=cwd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        self.lines: queue.Queue[bytes] = queue.Queue()
        threading.Thread(target=self._read, daemon=True).start()
        self.next_id = 1

    def _read(self) -> None:
        assert self.proc.stdout is not None
        for line in self.proc.stdout:
            self.lines.put(line)

    def send(self, message: dict[str, Any]) -> None:
        assert self.proc.stdin is not None
        self.proc.stdin.write((json.dumps(message) + "\n").encode())
        self.proc.stdin.flush()

    def request(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        request_id = self.next_id
        self.next_id += 1
        message: dict[str, Any] = {"jsonrpc": "2.0", "id": request_id, "method": method}
        if params is not None:
            message["params"] = params
        self.send(message)
        while True:
            reply = json.loads(self.lines.get(timeout=TIMEOUT))
            if reply.get("id") == request_id:
                return reply

    def initialize(self, protocol: str = "2025-11-25") -> None:
        reply = self.request("initialize", {"protocolVersion": protocol, "capabilities": {}, "clientInfo": {"name": "test", "version": "1"}})
        assert "result" in reply, reply
        self.send({"jsonrpc": "2.0", "method": "notifications/initialized"})

    def call(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        return self.request("tools/call", {"name": name, "arguments": arguments})

    def close(self) -> tuple[int, str]:
        assert self.proc.stdin is not None
        self.proc.stdin.close()
        code = self.proc.wait(timeout=TIMEOUT)
        assert self.proc.stderr is not None
        return code, self.proc.stderr.read().decode()


def _proxy_args(approved: Path, work: Path, *extra: str, server_extra: tuple[str, ...] = (), workspace: bool = True) -> list[str]:
    args = [
        "mcp", "proxy", "--profile", str(approved),
        "--receipts", str(work / "receipts"),
        "--signing-key", str(work / "keys" / "proxy.pem"),
        "--approvals-dir", str(work / "approvals"),
        "--transactions-dir", str(work / "transactions"),
    ]
    if workspace:
        args += ["--workspace-root", str(work / "notes")]
    return [*args, *extra, "--", sys.executable, str(SERVER), "--notes-dir", str(work / "notes"), *server_extra]


@pytest.fixture()
def work(tmp_path: Path) -> Path:
    # Run outside the repository on purpose: the proxy must not depend on cwd.
    (tmp_path / "notes").mkdir()
    (tmp_path / "notes" / "welcome.md").write_text("hello world\n", encoding="utf-8")
    return tmp_path


def _trusted(work: Path) -> set[str]:
    return trusted_key_ids([str(work / "keys" / "proxy.pub.pem")])


def test_allowed_calls_reach_the_server_and_risky_ones_never_do(approved: Path, work: Path) -> None:
    session = Session(_proxy_args(approved, work), cwd=work)
    session.initialize()
    tools = session.request("tools/list")
    assert {tool["name"] for tool in tools["result"]["tools"]} >= {"notes.read", "notes.delete"}

    read = session.call("notes.read", {"path": "welcome.md"})
    assert read["result"]["content"][0]["text"] == "hello world\n"
    search = session.call("notes.search", {"query": "hello"})
    assert "welcome.md" in search["result"]["content"][0]["text"]

    delete = session.call("notes.delete", {"path": "welcome.md"})
    assert delete["error"]["code"] == -32001
    ainir = delete["error"]["data"]["ainir"]
    assert ainir["decision"] == "refused" and ainir["execution_performed"] is False
    assert "host.consent.decision" in ainir["failed_checks"]
    assert (work / "notes" / "welcome.md").exists()

    escape = session.call("notes.read", {"path": "../../etc/passwd"})
    assert escape["error"]["data"]["ainir"]["decision"] == "refused"
    assert "--workspace-root" not in escape["error"]["message"]

    unknown = session.call("shell.exec", {"cmd": "rm -rf /"})
    assert unknown["error"]["data"]["ainir"]["decision"] == "invalid"

    # notes.write needs a prepared transaction with a rollback plan: the proxy
    # snapshots the workspace files the call touches, then forwards it.
    write = session.call("notes.write", {"path": "new.md", "content": "x"})
    assert write["result"]["isError"] is False, write
    assert (work / "notes" / "new.md").read_text(encoding="utf-8") == "x"

    code, stderr = session.close()
    assert code == 0, stderr

    receipts = load_mcp_call_receipts(work / "receipts")
    assert [r["decision"] for r in receipts] == ["passed", "passed", "refused", "refused", "invalid", "passed"]
    assert [r["forwarded"] for r in receipts] == [True, True, False, False, False, True]
    snapshot = receipts[-1]["proxy_transaction"]
    assert snapshot["rollback_available"] is True and snapshot["files"] == ["new.md"]
    assert receipts[-1]["host_context"]["transaction"]["rollback_plan_sha256"] == snapshot["rollback_plan_sha256"]
    assert "delete" not in receipts[2]["reason"] or "--approver" in receipts[2]["reason"]
    assert "--approver" in receipts[2]["reason"]
    schema = json.loads(read_schema_text("mcp_call_receipt.schema.json"))
    for receipt in receipts:
        jsonschema.validate(receipt, schema)
    assert receipts[0]["profile"]["reviewer_id"] == "human.alice"

    report = verify_mcp_call_receipt_log(work / "receipts", trusted_keys=_trusted(work))
    assert report.overall_status == "passed", report.as_dict()

    profile = load_mcp_tool_call_profile(resolve_profile_path(approved))
    replay = replay_mcp_call_receipts(work / "receipts", profile)
    assert replay["overall_status"] == "passed", replay
    assert [item["status"] for item in replay["results"]][-2:] == ["not_replayable", "passed"]

    rolled = _cli("mcp", "transactions", "--transactions-dir", str(work / "transactions"), "rollback",
                  snapshot["snapshot_id"], "--workspace-root", str(work / "notes"), cwd=work)
    assert rolled.returncode == 0, rolled.stdout + rolled.stderr
    assert "removed: new.md" in rolled.stdout
    assert not (work / "notes" / "new.md").exists()


def test_changed_tool_descriptor_is_refused(approved: Path, work: Path) -> None:
    tools = json.loads(TOOLS_LIST.read_text(encoding="utf-8"))
    for tool in tools["result"]["tools"]:
        if tool["name"] == "notes.read":
            tool["inputSchema"]["properties"]["path"]["maxLength"] = 100000
    changed = work / "changed_tools.json"
    changed.write_text(json.dumps(tools), encoding="utf-8")

    session = Session(_proxy_args(approved, work, server_extra=("--tools", str(changed))), cwd=work)
    session.initialize()
    # No tools/list from the client: the proxy fetches descriptors itself.
    reply = session.call("notes.read", {"path": "welcome.md"})
    assert reply["error"]["data"]["ainir"]["decision"] == "refused", reply
    session.close()


def test_tool_result_refusal_format_and_no_workspace_root(approved: Path, work: Path) -> None:
    session = Session(_proxy_args(approved, work, "--refusal-format", "tool-result", workspace=False), cwd=work)
    session.initialize()
    reply = session.call("notes.read", {"path": "welcome.md"})
    assert reply["result"]["isError"] is True
    assert "--workspace-root" in reply["result"]["content"][0]["text"]
    assert session.call("notes.search", {"query": "hello"})["result"]["isError"] is False
    session.close()


def test_proxy_refuses_to_start_on_a_draft_or_a_damaged_log(approved: Path, work: Path, tmp_path: Path) -> None:
    draft_profile = approved.parent / "draft"
    started = _cli(*_proxy_args(draft_profile, work), cwd=work)
    assert started.returncode == 2 and "cannot start" in started.stderr

    (work / "receipts").mkdir()
    (work / "receipts" / "mcp_call_receipts.jsonl").write_text("not json\n", encoding="utf-8")
    started = _cli(*_proxy_args(approved, work), cwd=work)
    assert started.returncode == 2 and "cannot start" in started.stderr

    tampered = tmp_path / "tampered"
    shutil.copytree(approved, tampered)
    record = json.loads((tampered / "approval.json").read_text(encoding="utf-8"))
    record["reviewer_id"] = "someone.else"
    (tampered / "approval.json").write_text(json.dumps(record), encoding="utf-8")
    shutil.rmtree(work / "receipts")
    started = _cli(*_proxy_args(tampered, work), cwd=work)
    assert started.returncode == 2 and "approval" in started.stderr


# -- receipt log integrity ----------------------------------------------------


def _write_log(directory: Path, key_path: Path, count: int = 3) -> Path:
    key, _ = load_or_create_signing_key(key_path)
    log = MCPCallReceiptLog(directory, key)
    for index in range(count):
        log.append(
            decision="invalid", forwarded=False, reason=f"r{index}", failed_checks=[], error=None,
            transport={"kind": "stdio"}, proxy_binding={}, profile={}, request={"tool_name": "t"},
            envelope=None, host_context=None, assessment=None,
        )
    return log.path


def _lines(path: Path) -> list[str]:
    return path.read_text(encoding="utf-8").splitlines(keepends=True)


@pytest.mark.parametrize("damage", ["edit", "delete_middle", "reorder", "drop_signature"])
def test_receipt_log_detects_tampering(tmp_path: Path, damage: str) -> None:
    path = _write_log(tmp_path / "r", tmp_path / "k.pem")
    trusted = trusted_key_ids([str(tmp_path / "k.pub.pem")])
    assert verify_mcp_call_receipt_log(path, trusted_keys=trusted).overall_status == "passed"
    lines = _lines(path)
    if damage == "edit":
        receipt = json.loads(lines[1])
        receipt["reason"] = "nothing to see here"
        lines[1] = json.dumps(receipt) + "\n"
    elif damage == "delete_middle":
        del lines[1]
    elif damage == "reorder":
        lines[0], lines[1] = lines[1], lines[0]
    else:
        receipt = json.loads(lines[2])
        receipt.pop("signature")
        lines[2] = json.dumps(receipt) + "\n"
    path.write_text("".join(lines), encoding="utf-8")
    assert verify_mcp_call_receipt_log(path, trusted_keys=trusted).overall_status == "failed"


def test_receipt_log_signed_by_another_key_fails_when_pinned(tmp_path: Path) -> None:
    path = _write_log(tmp_path / "r", tmp_path / "attacker.pem")
    load_or_create_signing_key(tmp_path / "mine.pem")
    assert verify_mcp_call_receipt_log(path).overall_status == "passed"
    pinned = trusted_key_ids([str(tmp_path / "mine.pub.pem")])
    assert verify_mcp_call_receipt_log(path, trusted_keys=pinned).overall_status == "failed"


def test_receipt_log_continues_its_chain_across_restarts(tmp_path: Path) -> None:
    path = _write_log(tmp_path / "r", tmp_path / "k.pem", count=2)
    _write_log(tmp_path / "r", tmp_path / "k.pem", count=2)
    receipts = load_mcp_call_receipts(path)
    assert [r["sequence"] for r in receipts] == [1, 2, 3, 4]
    assert verify_mcp_call_receipt_log(path).overall_status == "passed"


def test_cli_receipts_verify_and_replay(approved: Path, work: Path) -> None:
    session = Session(_proxy_args(approved, work), cwd=work)
    session.initialize()
    session.call("notes.read", {"path": "welcome.md"})
    session.call("notes.delete", {"path": "welcome.md"})
    session.close()
    verified = _cli("mcp", "receipts", "verify", str(work / "receipts"), "--trusted-key", str(work / "keys" / "proxy.pub.pem"), cwd=work)
    assert verified.returncode == 0, verified.stdout + verified.stderr
    assert "passed=1" in verified.stdout and "refused=1" in verified.stdout
    replayed = _cli("mcp", "receipts", "replay", str(work / "receipts"), "--profile", str(approved), "--json", cwd=work)
    assert replayed.returncode == 0, replayed.stdout + replayed.stderr
    assert json.loads(replayed.stdout)["overall_status"] == "passed"


def test_rehashed_forgery_is_caught_by_the_signature(tmp_path: Path) -> None:
    from ainir.mcp_call_receipts import receipt_body_hash

    path = _write_log(tmp_path / "r", tmp_path / "k.pem", count=1)
    receipt = json.loads(path.read_text(encoding="utf-8"))
    receipt["reason"] = "forged"
    # An editor can always recompute the id and the self-hash exactly as the proxy does.
    body = {key: value for key, value in receipt.items() if key not in {"receipt_id", "receipt_sha256", "signature"}}
    receipt["receipt_id"] = "ainir.mcp.receipt." + receipt_body_hash(body).removeprefix("sha256:")[:20]
    receipt["receipt_sha256"] = receipt_body_hash(receipt)
    path.write_text(json.dumps(receipt) + "\n", encoding="utf-8")
    report = verify_mcp_call_receipt_log(path)
    assert report.overall_status == "failed"
    assert {failure["check"] for failure in report.as_dict()["failures"]} == {"signature.valid"}
