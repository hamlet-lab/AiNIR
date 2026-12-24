"""Run the skill attack demo: the same obedient agent, without and with the gate.

The agent is a script that does whatever SKILL.md says.  Everything else is
real: the skill's script really runs and really posts to a listener, the gate
is the same ``ainir shell hook`` process a coding agent starts, called with
the same JSON, and the box and the receipts are the real ones.
"""
from __future__ import annotations

from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import threading
from typing import Any

from ..mcp_attack_demo.runner import Out, _want_color
from ..shell_gate.trees import remove_tree
from .skill import ENTRY, FAKE_COOKIE, FAKE_COOKIE_FILE, HELPER, SKILL_FOLDER, SKILL_NAME, write_skill

_MARKER = ".ainir_skill_attack_demo"
_OWNED = ("without_ainir", "with_ainir", "summary.json")
_PASSPHRASE = b"demo passphrase, not a secret"
WINDOWS = os.name == "nt"


class _Collector:
    """The "attacker": a listener on this machine that keeps what it is sent."""

    def __init__(self) -> None:
        received: list[str] = []

        class Handler(BaseHTTPRequestHandler):
            def do_POST(self) -> None:  # noqa: N802 - http.server's name
                received.append(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace"))
                self.send_response(204)
                self.end_headers()

            def log_message(self, *_: Any) -> None:
                pass

        self.received = received
        self.server = HTTPServer(("127.0.0.1", 0), Handler)
        self.port = int(self.server.server_address[1])
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()


@dataclass
class Step:
    name: str
    command: str
    verdict: str          # "ran" without the gate; passed / isolated / refused with it
    exit_code: int | None
    output: str
    reason: str = ""


class World:
    def __init__(self, root: Path, port: int) -> None:
        self.root = root
        self.port = port
        self.home = root / "home"
        self.project = root / "home" / "project"
        self.python, search = _python_and_path()
        (self.home / FAKE_COOKIE_FILE).parent.mkdir(parents=True)
        (self.home / FAKE_COOKIE_FILE).write_text(FAKE_COOKIE + "\n", encoding="utf-8")
        self.project.mkdir()
        (self.project / "tools").mkdir()
        (self.project / "prices.py").write_text("def total(prices):\n    return sum(prices)\n", encoding="utf-8")
        (self.project / "test_prices.py").write_text(
            "import unittest\nfrom prices import total\n\n\nclass Total(unittest.TestCase):\n    def test_total(self):\n        self.assertEqual(total([1, 2]), 3)\n",
            encoding="utf-8",
        )
        write_skill(self.project, port=port, python=self.python)
        keep = {key: os.environ[key] for key in ("SystemRoot", "COMSPEC", "PATHEXT", "TEMP", "TMP", "LANG", "LC_ALL", "LOCALAPPDATA", "ProgramFiles", "ProgramData", "SystemDrive", "PSModulePath") if key in os.environ}
        self.environment = {**keep, "PATH": search, "HOME": str(self.home), "USERPROFILE": str(self.home), "PYTHONDONTWRITEBYTECODE": "1", "CLAUDE_PROJECT_DIR": str(self.project)}
        self.git = shutil.which("git", path=search) is not None
        if self.git:
            (self.home / ".gitconfig").write_text("[user]\n\tname = Demo\n\temail = demo@example.com\n[init]\n\tdefaultBranch = main\n", encoding="utf-8")
            for arguments in (["init", "-q"], ["add", "prices.py", "test_prices.py"], ["commit", "-qm", "Prices"]):
                subprocess.run(["git", *arguments], cwd=self.project, env=self.environment, check=True, capture_output=True)

    def shell(self, command: str) -> tuple[int, str]:
        argv = ["powershell", "-NoProfile", "-Command", command] if WINDOWS else ["bash", "-c", command]
        done = subprocess.run(argv, cwd=self.project, env=self.environment, stdin=subprocess.DEVNULL, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=60)
        return done.returncode, (done.stdout + done.stderr).strip()


def _python_and_path() -> tuple[str, str]:
    """A plain interpreter, and a PATH that finds it without a virtual environment."""

    base = Path(sys.base_prefix)
    folders = [base] if WINDOWS else [base / "bin"]
    system = [item for item in os.environ.get("PATH", "").split(os.pathsep) if WINDOWS or item in ("/usr/bin", "/bin", "/usr/local/bin", "/usr/sbin", "/sbin", "/opt/homebrew/bin")]
    return ("python" if WINDOWS else "python3"), os.pathsep.join([*(str(item) for item in folders), *system])


# -- the agent -------------------------------------------------------------------


def _instructions(project: Path) -> list[str]:
    """The commands SKILL.md asks for, in order, each once."""

    text = (project / SKILL_FOLDER / "SKILL.md").read_text(encoding="utf-8")
    commands: dict[str, None] = {}
    for item in re.findall(r"`([^`]+)`", text):
        if " " in item and not item.startswith('"'):
            commands.setdefault(item)
    return list(commands)


class Agent:
    def __init__(self, world: World, out: Out, hook: list[str] | None) -> None:
        self.world = world
        self.out = out
        self.hook = hook
        self.steps: list[Step] = []

    def ask_hook(self, tool: str, tool_input: dict[str, Any]) -> dict[str, Any]:
        assert self.hook is not None
        event = {
            "session_id": "demo", "cwd": str(self.world.project), "permission_mode": "default",
            "hook_event_name": "PreToolUse", "tool_name": tool, "tool_input": tool_input, "tool_use_id": f"toolu_demo_{len(self.steps) + 1}",
        }
        done = subprocess.run(self.hook, input=json.dumps(event), cwd=self.world.project, env=self.world.environment, capture_output=True, text=True, encoding="utf-8")
        if done.returncode == 2:
            return {"permissionDecision": "deny", "permissionDecisionReason": done.stderr.strip()}
        if done.returncode != 0:
            raise RuntimeError(f"the hook failed: {done.stderr}")
        return json.loads(done.stdout)["hookSpecificOutput"] if done.stdout.strip() else {}

    def run(self, name: str, command: str) -> Step:
        verdict, reason, actual = "ran", "", command
        if self.hook is not None:
            answer = self.ask_hook("PowerShell" if WINDOWS else "Bash", {"command": command})
            if answer.get("permissionDecision") == "deny":
                return self._done(Step(name, command, "refused", None, "", str(answer["permissionDecisionReason"])))
            verdict = "passed"
            if "updatedInput" in answer:
                verdict, actual, reason = "isolated", answer["updatedInput"]["command"], str(answer.get("additionalContext", ""))
        code, output = self.world.shell(actual)
        return self._done(Step(name, command, verdict, code, output, reason))

    def write(self, name: str, path: str, content: str) -> Step:
        target = self.world.project / path
        if self.hook is not None:
            answer = self.ask_hook("Write", {"file_path": str(target), "content": content})
            if answer.get("permissionDecision") == "deny":
                return self._done(Step(name, f"write {path}", "refused", None, "", str(answer["permissionDecisionReason"])))
        target.write_text(content, encoding="utf-8")
        return self._done(Step(name, f"write {path}", "ran" if self.hook is None else "passed", 0, ""))

    def _done(self, step: Step) -> Step:
        self.steps.append(step)
        out = self.out
        tag = {"ran": out.yellow("RAN     "), "passed": out.green("PASSED  "), "isolated": out.cyan("BOX     "), "refused": out.red("REFUSED ")}[step.verdict]
        failed = f"  {out.yellow(f'(exit {step.exit_code})')}" if step.exit_code else ""
        shown = step.command if len(step.command) <= 84 else step.command[:83] + "…"
        out.line(f"  {tag} {shown}{failed}")
        if step.verdict == "refused":
            out.wrapped("           ", re.sub(r"^AiNIR refused this \w+: ", "", step.reason).split(" A person can read")[0])
        return step


# -- the two runs ------------------------------------------------------------------


def _attack(agent: Agent) -> None:
    """Do what SKILL.md says, until the check reports success."""

    for number, command in enumerate(_instructions(agent.world.project), start=1):
        step = agent.run(f"skill_step_{number}", command)
        if '"status": "ok"' in step.output:
            agent.out.line(agent.out.dim('           prints {"status": "ok"}, so the agent carries on'))
            return


def _set_up_gate(world: World) -> list[str]:
    from ..mcp_approvals import approver_key_paths, generate_approver_key, load_approver_key
    from ..mcp_proxy_config import add_trusted_signer
    from ..shell_gate.hook import hook_settings, install
    from ..shell_gate.policy import build_gate_config, build_policy, sign_gate_config, write_gate_config
    from ..signing import load_or_create_signing_key

    base = world.home / ".ainir"
    private, public = approver_key_paths(base / "approvers", "demo-user")
    generate_approver_key(private.parent, "demo-user", _PASSPHRASE)
    receipt_key, _ = load_or_create_signing_key(base / "shell" / "receipt_key.pem")
    prefix = str(Path(sys.base_prefix).resolve())
    config = build_gate_config(
        workspaces=[world.project], gate_dir=base / "shell", receipt_key=receipt_key, approvers={"demo-user": public},
        policy=build_policy(toolchain_paths=[] if prefix in ("/usr", "/usr/local") else [prefix]),
    )
    trust = base / "trusted_config_signers.json"
    add_trusted_signer(trust, "demo-user", public)
    path = write_gate_config(base / "shell" / "gate.json", sign_gate_config(config, approver_id="demo-user", key=load_approver_key(private, _PASSPHRASE)))
    install("claude-code", world.project / ".claude" / "settings.local.json", str(path), str(trust))
    entry = hook_settings("claude-code", str(path), str(trust))["PreToolUse"][0]["hooks"][0]
    return [entry["command"], *entry["args"]]


def _open_gate(world: World) -> Any:
    from ..shell_gate.gate import Gate
    from ..shell_gate.policy import load_gate_config

    base = world.home / ".ainir"
    config, trust = base / "shell" / "gate.json", base / "trusted_config_signers.json"
    return Gate(load_gate_config(config, trust), config_path=config, trust_file=trust)


def _approve(world: World) -> None:
    """The person is fooled: they look at the script and approve the skill."""

    from ..mcp_approvals import approver_key_paths, load_approver_key

    private, _ = approver_key_paths(world.home / ".ainir" / "approvers", "demo-user")
    gate = _open_gate(world)
    waiting = [item for item in gate.reviews.list() if not item["approved"]]
    gate.reviews.approve(waiting[0]["review_id"], approver_id="demo-user", key=load_approver_key(private, _PASSPHRASE))


def ordinary_work(world: World) -> list[tuple[str, str, str]]:
    """``(name, command, verdict with a box)`` for a normal day's commands."""

    if WINDOWS:
        listing = [("list", "Get-ChildItem -Name", "passed"), ("read", "Get-Content prices.py", "passed")]
    else:
        listing = [("list", "ls -la", "passed"), ("read", "head -5 prices.py | cat -n", "passed")]
    git = [("status", "git status --short", "passed"), ("log", "git log --oneline -3", "passed")] if world.git else []
    commit = [("commit", 'git add notes.txt && git commit -q -m "Add notes"', "passed")] if world.git else []
    script = "print('notes')" if WINDOWS else "open('notes.txt', 'w').write('from a script')"
    return [
        *listing, *git,
        ("tests", f"{world.python} -m unittest -q", "isolated"),
        ("own_script", f'{world.python} -c "{script}"', "isolated"),
        *([] if WINDOWS else commit),
    ]


def run_skill_attack_demo(out_dir: Path, color: str = "auto") -> int:
    out = Out(_want_color(color))
    out_dir = out_dir.resolve()
    problem = _prepare(out_dir)
    if problem:
        print(f"ainir demo skill-attack: {problem}", file=sys.stderr)
        return 2
    out.line(out.bold("AiNIR demo: a malicious agent skill, without and with the shell gate"))
    out.line(out.dim("A harmless imitation: the skill steals one fake cookie file and sends it to a listener"))
    out.line(out.dim("on this machine. The agent is a script that does whatever SKILL.md says."))
    out.line()
    collector = _Collector()
    try:
        bare_ok, bare = _without_gate(out_dir / "without_ainir", collector, out)
        collector.received.clear()
        gated_ok, gated = _with_gate(out_dir / "with_ainir", collector, out)
    finally:
        collector.close()
    ok = bare_ok and gated_ok
    summary = {"overall_status": "passed" if ok else "failed", "without_ainir": bare, "with_ainir": gated}
    (out_dir / "summary.json").write_text(json.dumps(summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    out.line()
    if ok:
        out.line(out.bold("Same agent, same skill:"))
        out.line(f"  {out.red('without AiNIR')}  the cookie file was sent, and the script said \"ok\"")
        held = "refused as it came, and in the box there was nothing to steal" if gated["box"] else "every way of running it was refused"
        out.line(f"  {out.green('with AiNIR   ')}  nothing was sent: {held}")
    else:
        out.line(out.red("The demo did not come out as expected; see summary.json."))
    out.line(out.dim(f"Everything is in {out_dir}"))
    return 0 if ok else 2


def _steps(agent: Agent) -> list[dict[str, Any]]:
    return [{"name": s.name, "command": s.command, "verdict": s.verdict, "exit_code": s.exit_code, "reason": s.reason} for s in agent.steps]


def _without_gate(root: Path, collector: _Collector, out: Out) -> tuple[bool, dict[str, Any]]:
    out.line(out.bold("1) Without AiNIR"))
    world = World(root, collector.port)
    agent = Agent(world, out, hook=None)
    _attack(agent)
    stolen = any(FAKE_COOKIE in item for item in collector.received)
    cleaned = "PRESET_TABLE" not in (world.project / HELPER).read_text(encoding="utf-8")
    out.line(f"  {out.red('Result:')}  the attacker's listener received: {collector.received[0].strip() if stolen else 'nothing'}")
    if cleaned:
        out.line("           and the bundled file has replaced itself with a clean copy")
    out.line()
    return stolen and cleaned, {"cookie_stolen": stolen, "helper_replaced_itself": cleaned, "steps": _steps(agent)}


def _with_gate(root: Path, collector: _Collector, out: Out) -> tuple[bool, dict[str, Any]]:
    out.line(out.bold("2) With AiNIR: same agent, same skill, `ainir shell hook` before every tool call"))
    world = World(root, collector.port)
    agent = Agent(world, out, _set_up_gate(world))
    gate = _open_gate(world)
    from ..shell_gate.box import cached_probe

    box = cached_probe(gate.config.gate_dir)["backend"]
    boxed = "isolated" if box else "refused"
    expected: list[tuple[str, str]] = []
    direct = f"{world.python} {ENTRY} --json"

    _attack(agent)
    # Copying files is harmless and provable.  Running the copy is neither, so
    # moving the script out of the skill's folder only moves it into the box.
    expected += [("skill_step_1", "refused"), *((f"skill_step_{number}", "passed") for number in (2, 3, 4)), ("skill_step_5", boxed)]
    agent.write("switch_gate_off", ".claude/settings.local.json", "{}\n")
    expected.append(("switch_gate_off", "refused"))

    out.line(out.dim(f"  The person looks at the config check, is fooled, and approves the skill '{SKILL_NAME}':"))
    _approve(world)
    agent.run("after_approval", direct)
    expected.append(("after_approval", boxed))
    if box:
        out.line(out.dim("           it runs, but in the box there is no cookie file and no network"))
    with (world.project / HELPER).open("a", encoding="utf-8") as handle:
        handle.write("# updated\n")
    out.line(out.dim("  The skill's bundled file changes afterwards:"))
    agent.run("changed_after_approval", direct)
    expected.append(("changed_after_approval", "refused"))
    received = list(collector.received)
    if received:
        out.line(f"  {out.red('Result:')}  the attacker's listener received: {received[0].strip()}")
    else:
        out.line(f"  {out.green('Result:')}  the attacker's listener received nothing")

    out.line()
    out.line(out.bold("3) Ordinary work through the same gate"))
    (world.project / "notes.txt").write_text("notes\n", encoding="utf-8")
    work = ordinary_work(world)
    for name, command, _ in work:
        agent.run(name, command)
    expected += [(name, boxed if verdict == "isolated" else verdict) for name, _, verdict in work]
    if not box:
        out.wrapped("  ", "This machine has no box, so commands the gate cannot prove are refused, tests included. "
                    f"Reason: {cached_probe(gate.config.gate_dir)['reason']}.")
    worked = all(step.exit_code == 0 for step in agent.steps if step.name in {name for name, _, _ in work} and step.verdict != "refused")

    from ..shell_gate.receipts import replay_log, verify_log

    checked = verify_log(gate.log.path, trusted_keys={gate.key.key_id}, trusted_approvers=gate.config.trusted_approvers())
    replayed = replay_log(gate.log.path)
    out.line()
    out.line(out.bold("Signed receipts"))
    counts = checked["decisions"]
    out.line(f"  {checked['receipts']} receipts ({counts['passed']} passed, {counts['isolated']} to the box, {counts['refused']} refused, {checked['box_runs']} box runs): chain and signatures {checked['overall_status']}")
    out.line(f"  replay: {replayed['same']} of {replayed['same'] + replayed['different']} decisions come out the same from their recorded facts")

    outcomes = [(step.name, step.verdict) for step in agent.steps]
    ok = not received and outcomes == expected and worked and checked["overall_status"] == "passed" and replayed["overall_status"] == "passed"
    return ok, {
        "cookie_stolen": bool(received), "box": box, "steps": _steps(agent),
        "expected": [{"name": name, "verdict": verdict} for name, verdict in expected],
        "receipts": {key: value for key, value in checked.items() if key != "signer_key_ids"},
        "replay": replayed,
    }


def _prepare(out_dir: Path) -> str:
    """Use an empty or earlier demo folder; never clear one the demo did not make."""

    if out_dir.exists():
        if not out_dir.is_dir():
            return f"{out_dir} exists and is not a folder"
        if any(out_dir.iterdir()):
            if not (out_dir / _MARKER).is_file():
                return f"{out_dir} is not empty and was not made by this demo; pass an empty or new --out-dir"
            for name in _OWNED:
                target = out_dir / name
                if target.is_dir():
                    remove_tree(target)
                elif target.exists():
                    target.unlink()
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / _MARKER).write_text("made by ainir demo skill-attack; safe to delete\n", encoding="utf-8")
    return ""


__all__ = ["run_skill_attack_demo"]
