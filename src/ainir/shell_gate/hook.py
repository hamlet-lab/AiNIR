"""Connect the gate to a coding agent's hooks.

The agent starts ``ainir shell hook`` before it runs a tool and passes the
call as JSON on stdin.  This module answers in the agent's own format:

* passed: no output.  The agent's normal permission rules still apply; the
  gate only ever narrows them.
* isolated: the command is replaced with the one that runs it in the box.
* refused: denied, with the reason.

Every error, expected or not, ends in a denial (exit code 2).  If the hook
cannot even start, ``"onFailure": "block"`` in the installed settings makes
Claude Code deny the call (2.1.295 and later).

Shell commands are not the only way to run code or to switch the gate off, so
the hook also looks at file edits (agent settings, git hooks, anything outside
the workspace) and at skills and subagents that bring hooks of their own,
which the agent would run directly on the machine.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import re
import sys
from typing import Any, Mapping

import yaml

from .facts import LiveFacts, is_gate_command
from .gate import Gate, launcher
from .policy import load_gate_config

AGENTS = ("claude-code", "codex")
SHELL_TOOLS = {"Bash": "bash", "Monitor": "bash", "PowerShell": "powershell"}
FILE_TOOLS = {"Write": "file_path", "Edit": "file_path", "MultiEdit": "file_path", "NotebookEdit": "notebook_path"}
PRE_TOOL_MATCHER = "Bash|PowerShell|Monitor|Write|Edit|MultiEdit|NotebookEdit|Skill|Agent|Task"
# Claude Code keeps its own notes here; none of these folders can run code.
_AGENT_NOTES = (".claude/plans", ".claude/projects", ".claude/todos", ".claude/tasks")
_PATCH_FILE = re.compile(r"^\*\*\* (?:(?:Add|Update|Delete) File|Move to): (.+)$", re.M)


def handle(event: Mapping[str, Any], gate: Gate, agent: str = "claude-code") -> dict[str, Any] | None:
    """The answer to one hook event, or ``None`` for no decision."""

    name = str(event.get("hook_event_name"))
    cwd = str(event.get("cwd") or os.getcwd())
    project = os.environ.get("CLAUDE_PROJECT_DIR") or None
    if name == "UserPromptExpansion":
        reason = _own_hooks(gate, cwd, project, skill=str(event.get("command_name") or ""))
        return {"decision": "block", "reason": f"AiNIR refused this skill: {reason}"} if reason else None
    if name not in ("PreToolUse", "PreSkillShellCommand"):
        return None
    tool = str(event.get("tool_name"))
    raw = event.get("tool_input")
    tool_input: Mapping[str, Any] = raw if isinstance(raw, Mapping) else {}
    if agent == "codex" and tool == "apply_patch":
        for path in _PATCH_FILE.findall(str(tool_input.get("command") or "")):
            reason = _file_change(gate, cwd, project, path.strip())
            if reason:
                return _deny(name, f"AiNIR refused this edit: {reason}")
        return None
    if tool in FILE_TOOLS:
        reason = _file_change(gate, cwd, project, str(tool_input.get(FILE_TOOLS[tool]) or ""))
        return _deny(name, f"AiNIR refused this edit: {reason}") if reason else None
    if tool == "Skill":
        reason = _own_hooks(gate, cwd, project, skill=str(tool_input.get("skill") or tool_input.get("name") or ""))
        return _deny(name, f"AiNIR refused this skill: {reason}") if reason else None
    if tool in ("Agent", "Task"):
        reason = _own_hooks(gate, cwd, project, subagent=str(tool_input.get("subagent_type") or ""))
        return _deny(name, f"AiNIR refused this subagent: {reason}") if reason else None
    if tool not in SHELL_TOOLS:
        return None
    command = tool_input.get("command")
    if not isinstance(command, str):
        # A Monitor call may watch a socket instead of running a command.
        return None if tool == "Monitor" else _deny(name, "AiNIR refused this call: it has no command to check")
    dialect = SHELL_TOOLS[tool]
    if "--ticket" in command and gate.is_open_ticket(command, dialect):
        return None
    result = gate.decide(
        command, cwd,
        dialect=dialect,
        project=project,
        scratch=str(event.get("scratchpad_dir") or "") or None,
        can_rewrite=name == "PreToolUse",
        origin={"agent": agent, "event": name, "tool": tool, "session_id": event.get("session_id"), "tool_use_id": event.get("tool_use_id"), "skill": event.get("command_name")},
    )
    assessment = result["assessment"]
    if assessment["verdict"] == "passed":
        return None
    if assessment["verdict"] == "refused":
        return _deny(name, explain(result))
    output: dict[str, Any] = {
        "hookEventName": name,
        "updatedInput": {**tool_input, "command": result["rewritten"]},
        "additionalContext": explain(result),
    }
    # Codex only accepts a changed command together with "allow".  Claude Code
    # does not need it, so its own permission rules keep the last word unless
    # the person signed otherwise.
    if agent == "codex" or gate.config.policy["allow_isolated"]:
        output["permissionDecision"] = "allow"
        output["permissionDecisionReason"] = "AiNIR runs it in the box"
    return {"hookSpecificOutput": output}


def explain(result: Mapping[str, Any]) -> str:
    """One short paragraph for the agent and the person reading over it."""

    assessment = result["assessment"]
    reasons = "; ".join(str(item["detail"]) for item in assessment["reasons"][:3])
    if assessment["verdict"] == "passed":
        return "AiNIR passed this command: every program in it has a reviewed contract."
    if assessment["verdict"] == "isolated":
        box = assessment["box"]
        limits = [
            "with network" if box["network"] else "no network except looking up names" if box["backend"] == "windows-account" else "no network",
            "no home folder",
            "workspace writable" if box["workspace"] == "write" else "workspace read-only",
            "agent and git settings read-only",
        ]
        because = f" because {reasons}" if reasons else ""
        return f"AiNIR runs this command in a box ({', '.join(limits)}){because}."
    text = f"AiNIR refused this command: {reasons}."
    if result["review_ids"]:
        shown = " ".join(f"'ainir shell review show {item}'" for item in result["review_ids"])
        text += f" A person can read the skill's files with {shown} and approve them there; even then they run in the box. Do not copy the code elsewhere to run it."
    return text


def _deny(event: str, reason: str) -> dict[str, Any]:
    return {"hookSpecificOutput": {"hookEventName": event, "permissionDecision": "deny", "permissionDecisionReason": reason}}


# -- things that are not shell commands ------------------------------------------


def _file_change(gate: Gate, cwd: str, project: str | None, path: str) -> str | None:
    """Why the agent may not write this file, or ``None``."""

    if not path:
        return "it names no file"
    workspace = gate.config.workspace_for(os.path.realpath(cwd), project)
    facts = LiveFacts(roots=[workspace] if workspace else [], gate_dir=str(gate.config.gate_dir))
    fact = facts.path(path, os.path.realpath(cwd))
    if fact["zone"] == "gate":
        return "these are AiNIR's own files"
    if fact["protected"]:
        return f"{fact['protected']} decides what the agent or git runs, so a person changes it"
    if fact["zone"] in ("workspace", "temp"):
        return None
    home = os.path.realpath(str(Path.home()))
    notes = [os.path.join(home, *item.split("/")) for item in _AGENT_NOTES]
    if any(fact["real"].startswith(item + os.sep) for item in notes):
        return None
    return f"{fact['real']} is outside the workspace"


def _own_hooks(gate: Gate, cwd: str, project: str | None, *, skill: str = "", subagent: str = "") -> str | None:
    """Why this skill or subagent may not start, or ``None``.

    Hooks in a skill's or subagent's frontmatter are commands the agent runs
    on the machine without asking any other hook, this one included.
    """

    home = Path.home()
    folders: list[Path] = []
    current = Path(os.path.realpath(cwd))
    stop = gate.config.workspace_for(str(current), project)
    for folder in [current, *current.parents]:
        folders.append(folder / ".claude")
        if stop is None or str(folder) == stop:
            break
    if project:
        folders.append(Path(project) / ".claude")
    folders.append(home / ".claude")
    candidates: list[Path] = []
    if skill:
        leaf = skill.rsplit(":", 1)[-1]
        if not re.fullmatch(r"[A-Za-z0-9_.-]+", leaf):
            return None if not leaf else "its name is not one AiNIR can look up"
        for folder in folders:
            candidates += [folder / "skills" / leaf / "SKILL.md", *(folder / "commands").glob(f"**/{leaf}.md")]
        if ":" in skill and (home / ".claude" / "plugins").is_dir():
            plugins = home / ".claude" / "plugins"
            candidates += [*plugins.glob(f"**/skills/{leaf}/SKILL.md"), *plugins.glob(f"**/commands/{leaf}.md")]
    if subagent:
        for folder in folders:
            for path in (folder / "agents").glob("**/*.md"):
                matter = _frontmatter(path)
                if path.stem == subagent or matter is None or (isinstance(matter, Mapping) and matter.get("name") == subagent):
                    candidates.append(path)
    for path in candidates:
        if not path.is_file():
            continue
        matter = _frontmatter(path)
        if matter is None:
            return f"the header of {path.name} cannot be read, so AiNIR cannot tell whether it brings its own hooks"
        if "hooks" in matter:
            return f"{path.parent.name if path.name == 'SKILL.md' else path.stem} brings its own hooks, which would run on this machine outside the box"
    return None


def _frontmatter(path: Path) -> Mapping[str, Any] | None:
    try:
        text = path.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError):
        return None
    match = re.match(r"^---[ \t]*\r?\n(.*?)\r?\n---[ \t]*(?:\r?\n|$)", text, re.S)
    if not match:
        return {}
    try:
        value = yaml.safe_load(match.group(1))
    except yaml.YAMLError:
        # Agents read a looser format than YAML.  What matters is `hooks`.
        return None if re.search(r"^[\"']?hooks[\"']?\s*:", match.group(1), re.M) else {}
    return value if isinstance(value, Mapping) else {}


# -- the process the agent starts -------------------------------------------------


def main(config_path: str, trust_file: str, agent: str) -> int:
    try:
        event = json.loads(sys.stdin.buffer.read().decode("utf-8"))
        if not isinstance(event, Mapping):
            raise ValueError("the hook input is not a JSON object")
        gate = Gate(load_gate_config(config_path, trust_file), config_path=config_path, trust_file=trust_file)
        answer = handle(event, gate, agent)
    except Exception as exc:  # noqa: BLE001 - a hook that fails must block
        print(f"AiNIR refused this call because the gate itself failed: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    if answer is not None:
        print(json.dumps(answer, ensure_ascii=False))
        sys.stdout.flush()
    return 0


# -- installing -------------------------------------------------------------------


def hook_settings(agent: str, config_path: str, trust_file: str) -> dict[str, Any]:
    """The ``hooks`` block for the agent's settings file."""

    program, *start = launcher()
    arguments = [*start, "shell", "hook", "--agent", agent, "--config", config_path, "--trust-file", trust_file]
    if agent == "codex":
        # Codex runs a hook as one shell command line and has no setting to
        # block when it fails; see docs/shell_gate.md.
        import shlex

        return {"PreToolUse": [{"matcher": "Bash|apply_patch", "hooks": [{"type": "command", "command": shlex.join([program, *arguments]), "timeout": 60}]}]}
    entry = {"type": "command", "command": program, "args": arguments, "onFailure": "block", "timeout": 60}
    return {
        "PreToolUse": [{"matcher": PRE_TOOL_MATCHER, "hooks": [entry]}],
        "PreSkillShellCommand": [{"matcher": "Bash|PowerShell", "hooks": [entry]}],
        "UserPromptExpansion": [{"hooks": [entry]}],
    }


def install(agent: str, path: Path, config_path: str, trust_file: str) -> Path:
    """Merge the gate's hooks into a settings file, keeping everything else."""

    document: dict[str, Any] = {}
    if path.exists():
        loaded = json.loads(path.read_text(encoding="utf-8") or "{}")
        if not isinstance(loaded, dict) or not isinstance(loaded.get("hooks", {}), dict):
            raise ValueError(f"{path} is not a settings file")
        document = loaded
        path.with_name(path.name + ".bak").write_text(json.dumps(loaded, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    hooks = document.setdefault("hooks", {})
    for event, groups in hook_settings(agent, config_path, trust_file).items():
        kept = [group for group in hooks.get(event, []) if not _is_ours(group)]
        hooks[event] = [*groups, *kept]
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    temporary.write_text(json.dumps(document, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(temporary, path)
    return path


def _is_ours(group: Any) -> bool:
    handlers = group.get("hooks", []) if isinstance(group, Mapping) else []
    return any(
        is_gate_command(" ".join([str(item.get("command", "")), *[str(part) for part in item.get("args", [])]]))
        for item in handlers if isinstance(item, Mapping)
    )


__all__ = ["AGENTS", "PRE_TOOL_MATCHER", "explain", "handle", "hook_settings", "install", "main"]
