"""``ainir mcp desktop-config`` and ``ainir mcp doctor``: the desktop app's side.

A desktop app starts a stdio server from a JSON entry.  These tests write the
entry the way each app keeps it (Claude Desktop, Cursor, VS Code, Claude
Code), then start it exactly as written, with a desktop app's small
environment, and speak MCP to it: what an app does when it starts.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from ainir.mcp_desktop import APPS, MCPDesktopError, doctor, read_entry, server_entry, write_entry

from test_mcp_approvals import _signed_config, alice  # noqa: F401  (fixtures)
from test_mcp_proxy import approved, work  # noqa: F401  (fixtures)


@pytest.mark.parametrize("app", sorted(APPS))
def test_the_written_entry_starts_the_proxy_the_way_the_app_will(approved: Path, work: Path, alice: dict[str, str], app: str) -> None:
    config, trust = _signed_config(approved, work, alice)
    app_file = work / "app" / "settings.json"
    app_file.parent.mkdir()
    # The app already has another server: it must be kept.
    key = APPS[app]["key"]
    app_file.write_text(json.dumps({key: {"other": {"command": "/bin/true"}}, "theme": "dark"}), encoding="utf-8")
    entry = server_entry(app, config=config, trust=trust)
    assert Path(entry["command"]).is_absolute() and entry["args"][:3] == ["-I", "-m", "ainir"]
    write_entry(app, "notes", entry, app_file)
    saved = json.loads(app_file.read_text(encoding="utf-8"))
    assert set(saved[key]) == {"other", "notes"} and saved["theme"] == "dark"
    assert (work / "app" / "settings.json.bak").exists()
    if app == "vscode":
        assert saved[key]["notes"]["type"] == "stdio"

    report = doctor(app, "notes", path=app_file, call=("notes.read", {"path": "welcome.md"}))
    assert report.ok, report.as_dict()
    assert {"notes.read", "notes.write", "notes.delete"} <= set(report.tools)
    assert report.call is not None and report.call["content"][0]["text"] == "hello world\n"
    assert not report.findings, report.findings
    assert any("signed configuration" in line for line in report.proxy_log), report.proxy_log


def test_a_refused_configuration_is_reported_with_the_proxys_reason(approved: Path, work: Path, alice: dict[str, str]) -> None:
    config, trust = _signed_config(approved, work, alice)
    document = json.loads(config.read_text(encoding="utf-8"))
    document["config"]["approval_wait"] = 1.0  # edited after signing
    config.write_text(json.dumps(document), encoding="utf-8")
    app_file = work / "claude.json"
    write_entry("claude-desktop", "notes", server_entry("claude-desktop", config=config, trust=trust), app_file)
    report = doctor("claude-desktop", "notes", path=app_file)
    assert not report.ok
    assert any("cannot start" in line and "edited after it was signed" in line for line in report.proxy_log), report.proxy_log


def test_common_mistakes_in_an_entry_are_named(work: Path) -> None:
    app_file = work / "cursor.json"
    app_file.write_text(json.dumps({"mcpServers": {"notes": {"command": "ainir", "args": ["mcp", "proxy", "--profile", "x", "--", "server"]}}}), encoding="utf-8")
    report = doctor("cursor", "notes", path=app_file, timeout=5)
    assert not report.ok
    text = " ".join(report.findings)
    assert "not an absolute path" in text and "without a signed configuration" in text
    with pytest.raises(MCPDesktopError, match="no server named"):
        read_entry("cursor", "missing", app_file)
    app_file.write_text("{not json", encoding="utf-8")
    with pytest.raises(MCPDesktopError, match="not valid JSON"):
        write_entry("cursor", "notes", {"command": "/bin/true"}, app_file)


def test_the_separate_user_entry_is_the_sudo_line_from_the_docs() -> None:
    entry = server_entry("claude-desktop", run_as="ainir-proxy", wrapper="/usr/local/bin/ainir-notes-proxy")
    assert entry["args"] == ["-n", "-u", "ainir-proxy", "-H", "/usr/local/bin/ainir-notes-proxy"]
    with pytest.raises(MCPDesktopError, match="go together"):
        server_entry("claude-desktop", run_as="ainir-proxy")


def test_the_cli_prints_and_writes_the_entry(approved: Path, work: Path, alice: dict[str, str]) -> None:
    config, trust = _signed_config(approved, work, alice)
    app_file = work / "code" / "mcp.json"
    printed = subprocess.run(
        [sys.executable, "-m", "ainir", "mcp", "desktop-config", "--app", "claude-code", "--name", "notes",
         "--config", str(config), "--trust", str(trust), "--app-config", str(app_file)],
        capture_output=True, text=True, cwd=work,
    )
    assert printed.returncode == 0, printed.stderr
    assert '"mcpServers"' in printed.stdout and not app_file.exists()
    written = subprocess.run(
        [sys.executable, "-m", "ainir", "mcp", "desktop-config", "--app", "claude-code", "--name", "notes",
         "--config", str(config), "--trust", str(trust), "--app-config", str(app_file), "--write"],
        capture_output=True, text=True, cwd=work,
    )
    assert written.returncode == 0, written.stderr
    checked = subprocess.run(
        [sys.executable, "-m", "ainir", "mcp", "doctor", "--app", "claude-code", "--name", "notes", "--app-config", str(app_file)],
        capture_output=True, text=True, cwd=work,
    )
    assert checked.returncode == 0, checked.stdout + checked.stderr
    assert "mcp_doctor: passed" in checked.stdout and "notes.read" in checked.stdout
