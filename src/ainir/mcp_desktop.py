"""Put the proxy into a desktop MCP app's configuration, and check it the way the app will start it.

Desktop and terminal apps (Claude Desktop, Cursor, VS Code, Claude Code,
Codex, Windsurf, Gemini CLI) start a stdio MCP server from an entry in their
configuration: a command, its arguments and maybe environment variables.
Codex keeps it in TOML (``~/.codex/config.toml``, ``[mcp_servers.<name>]``);
the others in JSON.  Most of what goes wrong is in that entry: a command the app cannot
find (apps do not read your shell's ``PATH``), a Python that is not the one
AiNIR is installed in, a configuration file the proxy refuses.

* :func:`server_entry` builds the entry for the proxy: an absolute
  interpreter path, ``-I`` (so a stray ``PYTHONPATH`` cannot swap modules) and
  the signed configuration; or, for the separate-user setup, the ``sudo``
  line from the docs.
* :func:`write_entry` adds it to the app's file, keeping every other server
  (and, for Codex's TOML, every other line: only the entry's own tables are
  rewritten, and the result is parsed back and compared before it is saved).
* :func:`doctor` reads the app's file, starts exactly the command it names
  with the environment it gives, and speaks MCP to it as a client:
  ``initialize`` (with the protocol revision the app would offer),
  ``notifications/initialized``, ``tools/list``, and optionally one call.
  What the proxy prints at start (the signed configuration, the profile, the
  receipts) is shown with the result.

None of this replaces trying the app itself; it removes the guesswork before
you do.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import math
import os
import re
from pathlib import Path
import queue
import shutil
import subprocess
import sys
import threading
import time
from typing import Any, Mapping, Sequence

APPS: dict[str, dict[str, Any]] = {
    "claude-desktop": {
        "label": "Claude Desktop",
        "key": "mcpServers",
        "paths": {
            "darwin": "~/Library/Application Support/Claude/claude_desktop_config.json",
            "win32": "%APPDATA%/Claude/claude_desktop_config.json",
            "linux": "~/.config/Claude/claude_desktop_config.json",
        },
    },
    "cursor": {"label": "Cursor", "key": "mcpServers", "paths": {"*": "~/.cursor/mcp.json"}},
    "vscode": {"label": "VS Code", "key": "servers", "paths": {"*": ".vscode/mcp.json"}, "extra": {"type": "stdio"}},
    "claude-code": {"label": "Claude Code", "key": "mcpServers", "paths": {"*": ".mcp.json"}},
    # Codex CLI, its IDE extension and the ChatGPT desktop app share this file
    # (developers.openai.com/codex/mcp); CODEX_HOME moves it.  Codex gives a
    # server 10 s to start and a tool 60 s by default.
    "codex": {
        "label": "Codex",
        "key": "mcp_servers",
        "format": "toml",
        "paths": {"*": "~/.codex/config.toml"},
        "home_env": "CODEX_HOME",
        "extra": {"startup_timeout_sec": 30},
    },
    # The Windsurf editor's MCP file (docs.windsurf.com, Cascade MCP).
    "windsurf": {"label": "Windsurf", "key": "mcpServers", "paths": {"*": "~/.codeium/windsurf/mcp_config.json"}},
    # Gemini CLI's user settings (google-gemini/gemini-cli docs/tools/mcp-server.md).
    "gemini-cli": {"label": "Gemini CLI", "key": "mcpServers", "paths": {"*": "~/.gemini/settings.json"}},
}
APP_NAMES = list(APPS)
# What each app offers in initialize today; the proxy must accept it.
APP_PROTOCOL_VERSION = "2025-06-18"
TIMEOUT_SECONDS = 30.0


class MCPDesktopError(ValueError):
    pass


def default_config_path(app: str) -> Path:
    home_env = APPS[app].get("home_env")
    if home_env and os.environ.get(home_env):
        return Path(os.path.expanduser(os.environ[home_env])) / Path(APPS[app]["paths"]["*"]).name
    spec = APPS[app]["paths"]
    raw = spec.get(sys.platform) or spec.get("linux" if sys.platform.startswith("linux") else sys.platform) or spec.get("*")
    if raw is None:
        raise MCPDesktopError(f"no default configuration path for {APPS[app]['label']} on {sys.platform}; pass --app-config")
    return Path(os.path.expandvars(os.path.expanduser(raw)))


def server_entry(
    app: str,
    *,
    config: str | Path | None = None,
    trust: str | Path | None = None,
    run_as: str | None = None,
    wrapper: str | Path | None = None,
    python: str | None = None,
) -> dict[str, Any]:
    """The JSON entry that starts the proxy for ``app``."""

    if app not in APPS:
        raise MCPDesktopError(f"unknown app {app!r} (one of {', '.join(sorted(APPS))})")
    if (run_as is None) != (wrapper is None):
        raise MCPDesktopError("--run-as and --wrapper go together (the separate-user setup)")
    if run_as is not None:
        sudo = shutil.which("sudo") or "/usr/bin/sudo"
        entry: dict[str, Any] = {"command": sudo, "args": ["-n", "-u", run_as, "-H", str(Path(str(wrapper)).absolute())]}
    else:
        if config is None:
            raise MCPDesktopError("name the signed proxy configuration (--config)")
        interpreter = str(Path(python or sys.executable).absolute())
        args = ["-I", "-m", "ainir", "mcp", "proxy", "--config", str(Path(config).absolute())]
        if trust is not None:
            args += ["--trust", str(Path(trust).absolute())]
        entry = {"command": interpreter, "args": args}
    entry.update(APPS[app].get("extra", {}))
    if app == "codex" and config is not None:
        # Codex stops waiting for a tool after tool_timeout_sec (60 s by
        # default); a call held for a human approval must not be cut off first.
        wait = _approval_wait(config)
        if wait is not None and math.ceil(wait) + 15 > 60:
            entry["tool_timeout_sec"] = int(math.ceil(wait)) + 15
    return entry


def _approval_wait(config: str | Path) -> float | None:
    try:
        document = json.loads(Path(config).read_text(encoding="utf-8"))
        return float(document["config"]["approval_wait"])
    except (OSError, ValueError, KeyError, TypeError):
        return None


# --- TOML (Codex) -----------------------------------------------------------

def _toml_loads(text: str) -> dict[str, Any]:
    try:
        import tomllib  # Python 3.11+
    except ModuleNotFoundError:  # pragma: no cover - Python 3.10
        try:
            import tomli as tomllib  # type: ignore[no-redef]
        except ModuleNotFoundError:
            raise MCPDesktopError("reading Codex's config.toml needs Python 3.11 or later (or `pip install tomli`)") from None
    try:
        return tomllib.loads(text)
    except tomllib.TOMLDecodeError as exc:
        raise MCPDesktopError(f"not valid TOML ({exc})") from exc


_BARE_KEY = re.compile(r"[A-Za-z0-9_-]+")


def _toml_key(key: str) -> str:
    return key if _BARE_KEY.fullmatch(key) else _toml_string(key)


def _toml_string(value: str) -> str:
    out = []
    for char in value:
        if char == "\\":
            out.append("\\\\")
        elif char == '"':
            out.append('\\"')
        elif ord(char) < 0x20 or ord(char) == 0x7F:
            out.append(f"\\u{ord(char):04X}")
        else:
            out.append(char)
    return '"' + "".join(out) + '"'


def _toml_value(value: Any) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float) and math.isfinite(value):
        return repr(value)
    if isinstance(value, str):
        return _toml_string(value)
    if isinstance(value, (list, tuple)):
        return "[" + ", ".join(_toml_value(item) for item in value) + "]"
    raise MCPDesktopError(f"cannot write {value!r} into TOML")


def _toml_block(key: str, name: str, entry: Mapping[str, Any]) -> str:
    header = f"{key}.{_toml_key(name)}"
    lines = [f"[{header}]"]
    tables: list[tuple[str, Mapping[str, Any]]] = []
    for field_name, value in entry.items():
        if isinstance(value, Mapping):
            tables.append((field_name, value))
        else:
            lines.append(f"{_toml_key(field_name)} = {_toml_value(value)}")
    for field_name, table in tables:
        lines.append("")
        lines.append(f"[{header}.{_toml_key(field_name)}]")
        lines.extend(f"{_toml_key(str(k))} = {_toml_value(v)}" for k, v in table.items())
    return "\n".join(lines) + "\n"


_HEADER = re.compile(r"^[ \t]*(\[\[?)([^\[\]]*)\]\]?[ \t]*(#.*)?$")


def _key_path(raw: str) -> list[str] | None:
    """``a."b c".d`` -> ``["a", "b c", "d"]``; ``None`` if it is not a plain key path."""

    parts: list[str] = []
    rest = raw.strip()
    while True:
        if rest.startswith('"'):
            match = re.match(r'"((?:[^"\\]|\\.)*)"', rest)
            if not match:
                return None
            try:
                parts.append(json.loads(match.group(0)))
            except json.JSONDecodeError:
                return None
        elif rest.startswith("'"):
            match = re.match(r"'([^']*)'", rest)
            if not match:
                return None
            parts.append(match.group(1))
        else:
            match = _BARE_KEY.match(rest)
            if not match:
                return None
            parts.append(match.group(0))
        rest = rest[match.end():].lstrip()
        if not rest:
            return parts
        if not rest.startswith("."):
            return None
        rest = rest[1:].lstrip()


def _toml_with_entry(text: str, key: str, name: str, entry: Mapping[str, Any]) -> str:
    """``text`` with the tables of ``[key.name]`` replaced by ``entry``; every other line is kept."""

    lines = text.splitlines(keepends=True)
    kept: list[str] = []
    insert_at: int | None = None
    dropping = False
    for line in lines:
        match = _HEADER.match(line.rstrip("\r\n"))
        if match:
            path = _key_path(match.group(2))
            dropping = path is not None and path[:2] == [key, name]
            if dropping and insert_at is None:
                insert_at = len(kept)
        if not dropping:
            kept.append(line)
    block = _toml_block(key, name, entry)
    if insert_at is None:
        if kept and not kept[-1].endswith("\n"):
            kept[-1] += "\n"
        if kept and kept[-1].strip():
            kept.append("\n")
        kept.append(block)
    else:
        kept.insert(insert_at, block + "\n")
    return "".join(kept)


def write_entry(app: str, name: str, entry: Mapping[str, Any], path: str | Path | None = None) -> Path:
    """Add or replace ``name`` in the app's file; other servers are kept; the old file is kept as ``.bak``."""

    target = Path(path) if path is not None else default_config_path(app)
    key = APPS[app]["key"]
    if APPS[app].get("format") == "toml":
        return _write_toml_entry(target, key, name, entry)
    document: dict[str, Any] = {}
    if target.exists():
        try:
            document = json.loads(target.read_text(encoding="utf-8") or "{}")
        except json.JSONDecodeError as exc:
            raise MCPDesktopError(f"{target} is not valid JSON ({exc}); fix it first, nothing was changed") from exc
        if not isinstance(document, dict):
            raise MCPDesktopError(f"{target} does not hold a JSON object; nothing was changed")
        shutil.copy2(target, target.with_name(target.name + ".bak"))
    servers = document.setdefault(key, {})
    if not isinstance(servers, dict):
        raise MCPDesktopError(f"{target}: {key} is not an object; nothing was changed")
    servers[name] = dict(entry)
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = target.with_name(target.name + ".tmp")
    temporary.write_text(json.dumps(document, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(temporary, target)
    return target


def _write_toml_entry(target: Path, key: str, name: str, entry: Mapping[str, Any]) -> Path:
    text = ""
    if target.exists():
        text = target.read_text(encoding="utf-8")
    try:
        before = _toml_loads(text)
    except MCPDesktopError as exc:
        raise MCPDesktopError(f"{target} is {exc}; fix it first, nothing was changed") from exc
    servers = before.get(key, {})
    if not isinstance(servers, dict):
        raise MCPDesktopError(f"{target}: {key} is not a table; nothing was changed")
    updated = _toml_with_entry(text, key, name, entry)
    expected = json.loads(json.dumps(before))
    expected.setdefault(key, {})[name] = json.loads(json.dumps(dict(entry)))
    try:
        after = _toml_loads(updated)
    except MCPDesktopError:
        after = None
    if after != expected:
        raise MCPDesktopError(
            f"{target} defines {key}.{name} in a form this command does not rewrite (inline or dotted keys); "
            f"remove that entry or edit it by hand. Nothing was changed"
        )
    if target.exists():
        shutil.copy2(target, target.with_name(target.name + ".bak"))
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = target.with_name(target.name + ".tmp")
    temporary.write_text(updated, encoding="utf-8")
    os.replace(temporary, target)
    return target


def render_entry(app: str, name: str, entry: Mapping[str, Any]) -> str:
    """The text to paste into the app's file by hand."""

    key = APPS[app]["key"]
    if APPS[app].get("format") == "toml":
        return _toml_block(key, name, entry)
    return json.dumps({key: {name: dict(entry)}}, indent=2, ensure_ascii=False) + "\n"


def read_entry(app: str, name: str, path: str | Path | None = None) -> tuple[Path, dict[str, Any]]:
    target = Path(path) if path is not None else default_config_path(app)
    try:
        text = target.read_text(encoding="utf-8")
        document = _toml_loads(text) if APPS[app].get("format") == "toml" else json.loads(text)
    except (OSError, json.JSONDecodeError, MCPDesktopError) as exc:
        raise MCPDesktopError(f"cannot read {target}: {exc}") from exc
    servers = document.get(APPS[app]["key"]) if isinstance(document, dict) else None
    if not isinstance(servers, dict) or name not in servers:
        known = ", ".join(sorted(servers)) if isinstance(servers, dict) else "none"
        raise MCPDesktopError(f"{target} has no server named {name!r} (servers: {known})")
    entry = servers[name]
    if not isinstance(entry, dict) or not isinstance(entry.get("command"), str):
        raise MCPDesktopError(f"the entry {name!r} in {target} has no command")
    return target, entry


@dataclass
class DoctorReport:
    ok: bool
    config_path: str
    command: list[str]
    findings: list[str] = field(default_factory=list)
    server_info: Mapping[str, Any] | None = None
    protocol_version: str | None = None
    tools: list[str] = field(default_factory=list)
    call: Mapping[str, Any] | None = None
    proxy_log: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "config_path": self.config_path,
            "command": self.command,
            "findings": self.findings,
            "server_info": dict(self.server_info) if self.server_info else None,
            "protocol_version": self.protocol_version,
            "tools": self.tools,
            "call": dict(self.call) if self.call else None,
            "proxy_log": self.proxy_log,
        }


def _app_environment(entry: Mapping[str, Any]) -> dict[str, str]:
    """Roughly what a desktop app passes: a small base environment plus the entry's own variables."""

    keep = ("HOME", "USER", "LOGNAME", "PATH", "SHELL", "TMPDIR", "TEMP", "TMP", "SYSTEMROOT", "APPDATA", "LOCALAPPDATA", "USERPROFILE", "COMSPEC", "PATHEXT")
    env = {key: os.environ[key] for key in keep if key in os.environ}
    env.update({str(k): str(v) for k, v in (entry.get("env") or {}).items()})
    return env


def doctor(
    app: str,
    name: str,
    *,
    path: str | Path | None = None,
    call: tuple[str, Mapping[str, Any]] | None = None,
    timeout: float = TIMEOUT_SECONDS,
) -> DoctorReport:
    """Start the entry exactly as written and talk to it as an MCP client."""

    target, entry = read_entry(app, name, path)
    command = [str(entry["command"]), *[str(item) for item in entry.get("args") or []]]
    report = DoctorReport(ok=False, config_path=str(target), command=command)
    if not os.path.isabs(command[0]):
        report.findings.append(
            f"the command {command[0]!r} is not an absolute path; desktop apps do not read your shell's PATH, so they may not find it"
        )
    if "ainir" in " ".join(command) and "-I" not in command[1:2] and command[0].endswith(("python", "python3", "python.exe")):
        report.findings.append("the interpreter is started without -I; a PYTHONPATH set for the app could replace AiNIR's modules")
    if "--config" not in command and "-u" not in command:
        report.findings.append("the proxy is started without a signed configuration (--config): its settings come from this file, which an agent may be able to edit")
    if app == "gemini-cli" and entry.get("trust") is True:
        report.findings.append("trust is true: Gemini CLI will not ask before calling this server's tools (the proxy's own gate still applies)")
    if app == "codex":
        timeout = entry.get("tool_timeout_sec", 60)
        wait = _approval_wait(command[command.index("--config") + 1]) if "--config" in command[:-1] else None
        if wait is not None and isinstance(timeout, (int, float)) and timeout <= wait:
            report.findings.append(
                f"tool_timeout_sec is {timeout:g}s but the proxy holds a call for approval up to {wait:g}s; Codex will give up first"
            )
    try:
        process = subprocess.Popen(
            command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            env=_app_environment(entry), cwd=str(entry.get("cwd") or Path.home()),
        )
    except OSError as exc:
        report.findings.append(f"the app could not start {command[0]!r}: {exc}")
        return report
    lines: "queue.Queue[bytes]" = queue.Queue()
    logged: list[str] = []

    def pump_out() -> None:
        assert process.stdout is not None
        for raw in process.stdout:
            lines.put(raw)

    def pump_err() -> None:
        assert process.stderr is not None
        for raw in process.stderr:
            logged.append(raw.decode("utf-8", "replace").rstrip())

    threading.Thread(target=pump_out, daemon=True).start()
    threading.Thread(target=pump_err, daemon=True).start()
    next_id = 0

    def request(method: str, params: Mapping[str, Any]) -> dict[str, Any]:
        nonlocal next_id
        next_id += 1
        assert process.stdin is not None
        process.stdin.write((json.dumps({"jsonrpc": "2.0", "id": next_id, "method": method, "params": dict(params)}) + "\n").encode())
        process.stdin.flush()
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            try:
                raw = lines.get(timeout=0.2)
            except queue.Empty:
                if process.poll() is not None:
                    raise MCPDesktopError(f"the server exited (code {process.returncode}) before answering {method}")
                continue
            try:
                message = json.loads(raw)
            except json.JSONDecodeError:
                raise MCPDesktopError(f"the server wrote something that is not JSON-RPC on stdout: {raw[:120]!r}") from None
            if isinstance(message, dict) and message.get("id") == next_id and "method" not in message:
                return message
        raise MCPDesktopError(f"no answer to {method} within {timeout:g}s")

    try:
        init = request("initialize", {
            "protocolVersion": APP_PROTOCOL_VERSION,
            "capabilities": {},
            "clientInfo": {"name": f"ainir-doctor ({APPS[app]['label']})", "version": "1"},
        })
        if "error" in init:
            raise MCPDesktopError(f"initialize failed: {init['error'].get('message')}")
        result = init.get("result") or {}
        report.server_info = result.get("serverInfo")
        report.protocol_version = result.get("protocolVersion")
        assert process.stdin is not None
        process.stdin.write((json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n").encode())
        process.stdin.flush()
        listed = request("tools/list", {})
        if "error" in listed:
            raise MCPDesktopError(f"tools/list failed: {listed['error'].get('message')}")
        report.tools = sorted(str(tool.get("name")) for tool in (listed.get("result") or {}).get("tools") or [] if isinstance(tool, dict))
        if not report.tools:
            report.findings.append("the server lists no tools")
        if call is not None:
            answer = request("tools/call", {"name": call[0], "arguments": dict(call[1])})
            report.call = answer.get("result") if "result" in answer else {"error": answer.get("error")}
        report.ok = bool(report.tools)
    except MCPDesktopError as exc:
        report.findings.append(str(exc))
    finally:
        try:
            if process.stdin:
                process.stdin.close()
            process.wait(timeout=10)
        except (OSError, subprocess.TimeoutExpired):
            process.kill()
        time.sleep(0.1)
        report.proxy_log = [line for line in logged if line][-20:]
    return report


__all__ = [
    "APPS", "APP_NAMES", "DoctorReport", "MCPDesktopError", "default_config_path", "doctor", "read_entry",
    "render_entry", "server_entry", "write_entry",
]
