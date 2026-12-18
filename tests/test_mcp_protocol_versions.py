"""Which MCP protocol revisions the proxy accepts, and how it says no.

Desktop clients still negotiate the handshake revisions before 2025-11-25.
``tools/call`` has the same shape in all of them, so a profile drafted today
covers them; a profile that leaves a revision out makes the proxy refuse the
session at the handshake, with the reason, instead of refusing every call.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from ainir.mcp_tool_call import SUPPORTED_MCP_PROTOCOL_VERSIONS
from test_mcp_proxy import DECISIONS, TOOLS_LIST, Session, _cli, _proxy_args, approved, work  # noqa: F401  (fixtures)


def _profile(base: Path, *versions: str) -> Path:
    base.mkdir(parents=True, exist_ok=True)
    flags = [part for version in versions for part in ("--protocol-version", version)]
    draft = _cli(
        "mcp", "draft", str(TOOLS_LIST), "--out", str(base / "draft"), "--profile-id", "example.notes.v1",
        "--server-id", "mcp.server.notes.example", "--server-origin", "mcp+stdio://notes.example", *flags, cwd=base,
    )
    assert draft.returncode == 0, draft.stderr
    approve = _cli("mcp", "approve", str(base / "draft"), "--reviewer", "human.alice", "--out", str(base / "approved"),
                   "--decisions", str(DECISIONS), cwd=base)
    assert approve.returncode == 0, approve.stderr
    return base / "approved"


def test_handshake_revisions_are_supported() -> None:
    assert {"2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25", "2026-07-28"} <= SUPPORTED_MCP_PROTOCOL_VERSIONS


@pytest.mark.parametrize("version", ["2024-11-05", "2025-03-26", "2025-06-18"])
def test_older_handshake_clients_are_assessed_not_refused(approved: Path, work: Path, version: str) -> None:  # noqa: F811
    session = Session(_proxy_args(approved, work), cwd=work)
    try:
        session.initialize(version)
        read = session.call("notes.read", {"path": "welcome.md"})
        assert "hello world" in read["result"]["content"][0]["text"], read
        delete = session.call("notes.delete", {"path": "welcome.md"})
        assert "error" in delete and (work / "notes" / "welcome.md").exists()
    finally:
        session.close()


def test_a_revision_the_profile_leaves_out_is_refused_at_the_handshake(tmp_path: Path, work: Path) -> None:  # noqa: F811
    narrow = _profile(tmp_path / "narrow", "2025-11-25")
    session = Session(_proxy_args(narrow, work), cwd=work)
    try:
        reply = session.request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}})
        assert reply["error"]["code"] == -32602
        assert "2025-06-18" in reply["error"]["message"] and "does not cover" in reply["error"]["message"]
        assert reply["error"]["data"]["ainir"]["profile_protocol_versions"] == ["2025-11-25"]
    finally:
        _, stderr = session.close()
    assert "refused the session" in stderr


def test_a_call_under_an_unknown_revision_names_the_failed_check(tmp_path: Path, work: Path) -> None:  # noqa: F811
    profile = _profile(tmp_path / "all")
    session = Session(_proxy_args(profile, work), cwd=work)
    try:
        # A stateless request that claims a revision nobody supports.
        reply = session.request("tools/call", {
            "name": "notes.read", "arguments": {"path": "welcome.md"},
            "_meta": {"io.modelcontextprotocol/protocolVersion": "2031-01-01"},
        })
        assert "error" in reply
        assert "envelope.protocol_version" in reply["error"]["message"], reply
    finally:
        session.close()
