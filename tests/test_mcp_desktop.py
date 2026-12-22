"""``ainir mcp desktop-config`` and ``ainir mcp doctor``: the desktop app's side.

An app starts a stdio server from an entry in its configuration.  These tests
write the entry the way each app keeps it (Claude Desktop, Cursor, VS Code,
Claude Code, Windsurf and Gemini CLI in JSON; Codex in TOML), then start it
exactly as written, with a desktop app's small environment, and speak MCP to
it: what an app does when it starts.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from ainir.mcp_desktop import APPS, MCPDesktopError, default_config_path, doctor, read_entry, render_entry, server_entry, write_entry

try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    try:
        import tomli as tomllib  # type: ignore[no-redef]
    except ModuleNotFoundError:
        tomllib = None  # type: ignore[assignment]

needs_toml = pytest.mark.skipif(tomllib is None, reason="reading TOML needs Python 3.11+ or tomli")

from test_mcp_approvals import _signed_config, alice  # noqa: F401  (fixtures)
from test_mcp_proxy import approved, work  # noqa: F401  (fixtures)


@pytest.mark.parametrize("app", sorted(APPS))
def test_the_written_entry_starts_the_proxy_the_way_the_app_will(approved: Path, work: Path, alice: dict[str, str], app: str) -> None:
    config, trust = _signed_config(approved, work, alice)
    toml = APPS[app].get("format") == "toml"
    if toml and tomllib is None:
        pytest.skip("reading TOML needs Python 3.11+ or tomli")
    app_file = work / "app" / ("config.toml" if toml else "settings.json")
    app_file.parent.mkdir()
    # The app already has another server: it must be kept.
    key = APPS[app]["key"]
    if toml:
        app_file.write_text(f'theme = "dark"\n\n[{key}.other]\ncommand = "/bin/true"\n', encoding="utf-8")
    else:
        app_file.write_text(json.dumps({key: {"other": {"command": "/bin/true"}}, "theme": "dark"}), encoding="utf-8")
    entry = server_entry(app, config=config, trust=trust)
    assert Path(entry["command"]).is_absolute() and entry["args"][:3] == ["-I", "-m", "ainir"]
    write_entry(app, "notes", entry, app_file)
    text = app_file.read_text(encoding="utf-8")
    saved = tomllib.loads(text) if toml else json.loads(text)
    assert set(saved[key]) == {"other", "notes"} and saved["theme"] == "dark"
    assert saved[key]["notes"] == entry
    assert app_file.with_name(app_file.name + ".bak").exists()
    if app == "vscode":
        assert saved[key]["notes"]["type"] == "stdio"
    if app == "codex":
        # The default approval wait is 50 s: Codex gets 15 s more than that.
        assert saved[key]["notes"]["startup_timeout_sec"] == 30 and saved[key]["notes"]["tool_timeout_sec"] == 65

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


# --- Codex: TOML ------------------------------------------------------------

CODEX_FILE = """# my Codex settings
model = "gpt-5"   # keep this comment

[mcp_servers.other]
command = "npx"
args = ["-y", "@example/server"]

[mcp_servers.notes]
command = "/old/python"
args = ["old"]

[mcp_servers.notes.env]
OLD = "1"

[profiles.fast]
model = "gpt-5-mini"
"""


@needs_toml
def test_codex_keeps_every_other_line_and_replaces_only_the_entry(work: Path) -> None:
    app_file = work / "codex" / "config.toml"
    app_file.parent.mkdir()
    app_file.write_text(CODEX_FILE, encoding="utf-8")
    entry = {"command": "C:\\Program Files\\Python\\python.exe", "args": ["-I", "-m", "ainir", 'a "quoted" é'], "env": {"NEW": "2"}}
    write_entry("codex", "notes", entry, app_file)
    text = app_file.read_text(encoding="utf-8")
    saved = tomllib.loads(text)
    assert saved["mcp_servers"]["notes"] == entry
    assert saved["mcp_servers"]["other"] == {"command": "npx", "args": ["-y", "@example/server"]}
    assert saved["profiles"] == {"fast": {"model": "gpt-5-mini"}} and saved["model"] == "gpt-5"
    assert "# my Codex settings" in text and "# keep this comment" in text and "OLD" not in text
    assert (work / "codex" / "config.toml.bak").read_text(encoding="utf-8") == CODEX_FILE
    # A name that is not a bare key is quoted.
    write_entry("codex", "my notes", {"command": "/bin/true"}, app_file)
    assert tomllib.loads(app_file.read_text(encoding="utf-8"))["mcp_servers"]["my notes"] == {"command": "/bin/true"}
    assert read_entry("codex", "my notes", app_file)[1] == {"command": "/bin/true"}


@needs_toml
def test_codex_refuses_what_it_cannot_rewrite_safely_and_changes_nothing(work: Path) -> None:
    app_file = work / "config.toml"
    inline = 'mcp_servers.notes = { command = "/old/python" }\n'
    app_file.write_text(inline, encoding="utf-8")
    with pytest.raises(MCPDesktopError, match="does not rewrite"):
        write_entry("codex", "notes", {"command": "/bin/true"}, app_file)
    assert app_file.read_text(encoding="utf-8") == inline and not (work / "config.toml.bak").exists()
    app_file.write_text("model = \n", encoding="utf-8")
    with pytest.raises(MCPDesktopError, match="not valid TOML"):
        write_entry("codex", "notes", {"command": "/bin/true"}, app_file)
    app_file.write_text('mcp_servers = "nope"\n', encoding="utf-8")
    with pytest.raises(MCPDesktopError, match="not a table"):
        write_entry("codex", "notes", {"command": "/bin/true"}, app_file)
    fresh = work / "new" / "config.toml"
    write_entry("codex", "notes", {"command": "/bin/true"}, fresh)
    assert tomllib.loads(fresh.read_text(encoding="utf-8")) == {"mcp_servers": {"notes": {"command": "/bin/true"}}}


@needs_toml
def test_codex_waits_longer_than_an_approval_and_doctor_says_when_it_does_not(approved: Path, work: Path, alice: dict[str, str]) -> None:
    config, trust = _signed_config(approved, work, alice, approval_wait=120.0)
    entry = server_entry("codex", config=config, trust=trust)
    assert entry["tool_timeout_sec"] == 135
    entry["tool_timeout_sec"] = 60
    app_file = work / "config.toml"
    write_entry("codex", "notes", entry, app_file)
    report = doctor("codex", "notes", path=app_file)
    assert report.ok, report.as_dict()
    assert any("Codex will give up first" in line for line in report.findings), report.findings


def test_codex_home_moves_the_file(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("CODEX_HOME", str(tmp_path / "codex-home"))
    assert default_config_path("codex") == tmp_path / "codex-home" / "config.toml"
    monkeypatch.delenv("CODEX_HOME")
    assert default_config_path("codex") == Path.home() / ".codex" / "config.toml"


def test_default_files_of_the_other_apps() -> None:
    assert default_config_path("windsurf") == Path.home() / ".codeium" / "windsurf" / "mcp_config.json"
    assert default_config_path("gemini-cli") == Path.home() / ".gemini" / "settings.json"


def test_gemini_trust_is_named(work: Path) -> None:
    app_file = work / "settings.json"
    app_file.write_text(json.dumps({"mcpServers": {"notes": {"command": "/no/such/python", "args": ["--config", "x"], "trust": True}}}), encoding="utf-8")
    report = doctor("gemini-cli", "notes", path=app_file, timeout=5)
    assert any("Gemini CLI will not ask" in line for line in report.findings), report.findings


@needs_toml
def test_the_cli_prints_toml_for_codex(approved: Path, work: Path, alice: dict[str, str]) -> None:
    config, trust = _signed_config(approved, work, alice)
    app_file = work / "codex.toml"
    printed = subprocess.run(
        [sys.executable, "-m", "ainir", "mcp", "desktop-config", "--app", "codex", "--name", "notes",
         "--config", str(config), "--trust", str(trust), "--app-config", str(app_file)],
        capture_output=True, text=True, cwd=work,
    )
    assert printed.returncode == 0, printed.stderr
    body = "\n".join(line for line in printed.stdout.splitlines() if not line.startswith("#"))
    assert tomllib.loads(body)["mcp_servers"]["notes"]["args"][:3] == ["-I", "-m", "ainir"]
    assert render_entry("codex", "notes", {"command": "/bin/true"}) == '[mcp_servers.notes]\ncommand = "/bin/true"\n'
    assert not app_file.exists()
