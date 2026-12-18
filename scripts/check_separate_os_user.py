#!/usr/bin/env python3
"""Check the "run the proxy as its own user" setup with real OS users.

docs/mcp_proxy.md tells people to run the MCP proxy, its keys, its signed
configuration and the workspace as a user the agent is not, and to let the
agent start exactly one command as that user through sudo.  This script builds
that setup on a throwaway Linux machine (a CI runner or a container) and then
tries, as the agent, everything the setup is meant to stop.

It needs root, ``sudo``, ``useradd`` and ``runuser``.  It creates three users:

* ``ainir-proxy`` owns the proxy, its keys, its configuration, its stores and
  the workspace (the notes directory);
* ``ainir-agent`` is the agent: it may run ``sudo -n -u ainir-proxy
  /usr/local/bin/ainir-notes-proxy`` and nothing else as ``ainir-proxy``;
* ``ainir-human`` is the person who approves: they may run ``ainir mcp
  approvals ...`` as ``ainir-proxy`` and must type the approver passphrase.

Every check prints ``PASS`` or ``FAIL``; the exit code is the number of
failures.  It changes the machine (users, /etc/sudoers.d, /opt, /srv,
/usr/local/bin), so never run it on a computer you use.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
PROXY_USER = "ainir-proxy"
AGENT_USER = "ainir-agent"
HUMAN_USER = "ainir-human"
PROXY_HOME = Path("/var/lib/ainir-proxy")
INSTALL = Path("/opt/ainir-check")
AINIR = INSTALL / "bin" / "ainir"
WRAPPER = Path("/usr/local/bin/ainir-notes-proxy")
NOTES = Path("/srv/notes")
SERVER = INSTALL / "notes_server.py"
TOOLS = INSTALL / "tools_list.json"
SUDOERS = Path("/etc/sudoers.d/ainir-proxy-check")
PASSPHRASE = "correct horse battery staple"
AINIR_DIR = PROXY_HOME / ".ainir"
CONFIG = AINIR_DIR / "notes-proxy.json"
TRUST = AINIR_DIR / "trusted_config_signers.json"
ALICE_KEY = AINIR_DIR / "approvers" / "alice.key.pem"
ALICE_PUB = AINIR_DIR / "approvers" / "alice.pub.pem"

failures: list[str] = []


def check(name: str, ok: bool, detail: str = "") -> None:
    print(("PASS " if ok else "FAIL ") + name + (f"  ({detail})" if detail and not ok else ""), flush=True)
    if not ok:
        failures.append(name)


def run(*command: str | Path, user: str | None = None, stdin: str | None = None, check_ok: bool = True) -> subprocess.CompletedProcess[str]:
    argv = [str(part) for part in command]
    if user is not None:
        argv = ["runuser", "-u", user, "--", *argv]
    result = subprocess.run(argv, input=stdin, text=True, capture_output=True, cwd="/", timeout=120)
    if check_ok and result.returncode != 0:
        raise SystemExit(f"setup step failed: {' '.join(argv)}\n{result.stdout}\n{result.stderr}")
    return result


def as_agent(code: str) -> subprocess.CompletedProcess[str]:
    """Run a short Python snippet as the agent; it prints what it managed to do."""

    return run(sys.executable, "-I", "-c", code, user=AGENT_USER, check_ok=False)


def setup() -> None:
    if os.geteuid() != 0:
        raise SystemExit("run this as root on a throwaway machine")
    for name in (PROXY_USER, AGENT_USER, HUMAN_USER):
        if run("id", name, check_ok=False).returncode == 0:
            raise SystemExit(f"user {name} already exists; use a fresh machine")
    run("useradd", "--system", "--create-home", "--home-dir", PROXY_HOME, "--shell", "/usr/sbin/nologin", PROXY_USER)
    run("useradd", "--create-home", AGENT_USER)
    run("useradd", "--create-home", HUMAN_USER)

    # AiNIR itself, owned by root so neither the agent nor the proxy user can change it.
    if INSTALL.exists():
        shutil.rmtree(INSTALL)
    (INSTALL / "bin").mkdir(parents=True)
    shutil.copytree(ROOT / "src" / "ainir", INSTALL / "src" / "ainir", ignore=shutil.ignore_patterns("__pycache__"))
    AINIR.write_text(
        "#!/bin/sh\n"
        f"exec {sys.executable} -I -c 'import sys; sys.path.insert(0, \"{INSTALL / 'src'}\"); "
        "from ainir.cli import main; sys.exit(main())' \"$@\"\n",
        encoding="utf-8",
    )
    AINIR.chmod(0o755)
    shutil.copy(ROOT / "examples" / "mcp_proxy" / "notes_server.py", SERVER)
    shutil.copy(ROOT / "examples" / "mcp_profile_draft" / "tools_list.json", TOOLS)
    for path in [INSTALL, *INSTALL.rglob("*")]:
        os.chown(path, 0, 0)
        path.chmod(0o755 if path.is_dir() or path == AINIR else 0o644)

    # The workspace: only the proxy user may read or change it.
    NOTES.mkdir(parents=True, exist_ok=True)
    (NOTES / "welcome.md").write_text("hello world\n", encoding="utf-8")
    (NOTES / "plan.md").write_text("ship it\n", encoding="utf-8")
    shutil.chown(NOTES, PROXY_USER, PROXY_USER)
    for item in NOTES.iterdir():
        shutil.chown(item, PROXY_USER, PROXY_USER)
        item.chmod(0o600)
    NOTES.chmod(0o700)

    # The documented steps, run as the proxy user.
    alice = run(AINIR, "mcp", "approvers", "init", "--id", "alice", user=PROXY_USER, stdin=f"{PASSPHRASE}\n{PASSPHRASE}\n")
    del alice
    run(AINIR, "mcp", "approvers", "trust", f"alice={ALICE_PUB}", user=PROXY_USER)
    work = Path(tempfile.mkdtemp(prefix="ainir-profile-"))
    shutil.chown(work, PROXY_USER, PROXY_USER)
    examples = ROOT / "examples" / "mcp_profile_draft"
    for name in ("tools_list.json", "decisions.yaml"):
        shutil.copy(examples / name, work / name)
        shutil.chown(work / name, PROXY_USER, PROXY_USER)
    run(AINIR, "mcp", "draft", work / "tools_list.json", "--out", work / "draft", "--profile-id", "example.notes.v1",
        "--server-id", "mcp.server.notes.example", "--server-origin", "mcp+stdio://notes.example", user=PROXY_USER)
    profile = PROXY_HOME / "profiles" / "notes"
    profile.parent.mkdir(parents=True, exist_ok=True)
    shutil.chown(profile.parent, PROXY_USER, PROXY_USER)
    profile.parent.chmod(0o700)
    run(AINIR, "mcp", "approve", work / "draft", "--reviewer", "human.alice", "--out", profile,
        "--decisions", work / "decisions.yaml", user=PROXY_USER)
    run(AINIR, "mcp", "proxy-config", "create", "--out", CONFIG, "--signer", "alice", "--profile", profile,
        "--workspace-root", NOTES, "--approver", f"alice={ALICE_PUB}", "--approval-wait", "2",
        "--", sys.executable, SERVER, "--notes-dir", NOTES, "--tools", TOOLS, user=PROXY_USER, stdin=f"{PASSPHRASE}\n")
    shutil.rmtree(work)
    run(AINIR, "mcp", "proxy-config", "verify", CONFIG, user=PROXY_USER)
    PROXY_HOME.chmod(0o700)

    # One wrapper, owned by root, and the sudo rules from the docs.
    WRAPPER.write_text(f"#!/bin/sh\nexec {AINIR} mcp proxy --config {CONFIG}\n", encoding="utf-8")
    os.chown(WRAPPER, 0, 0)
    WRAPPER.chmod(0o755)
    SUDOERS.write_text(
        f'{AGENT_USER} ALL=({PROXY_USER}) NOPASSWD: {WRAPPER} ""\n'
        # The human gives their own password in real life; a test has no terminal.
        f"{HUMAN_USER} ALL=({PROXY_USER}) NOPASSWD: {AINIR} mcp approvals *\n",
        encoding="utf-8",
    )
    SUDOERS.chmod(0o440)
    syntax = run("visudo", "-cf", SUDOERS, check_ok=False)
    if syntax.returncode != 0:
        raise SystemExit("sudoers rule rejected: " + syntax.stdout + syntax.stderr)


class Client:
    """A minimal MCP stdio client started the way the docs tell the MCP client to start the proxy."""

    def __init__(self) -> None:
        self.process = subprocess.Popen(
            ["runuser", "-u", AGENT_USER, "--", "sudo", "-n", "-u", PROXY_USER, "-H", str(WRAPPER)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, cwd="/",
        )
        self.next_id = 0

    def request(self, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        self.next_id += 1
        message = {"jsonrpc": "2.0", "id": self.next_id, "method": method, "params": params or {}}
        assert self.process.stdin and self.process.stdout
        self.process.stdin.write(json.dumps(message) + "\n")
        self.process.stdin.flush()
        while True:
            line = self.process.stdout.readline()
            if not line:
                raise RuntimeError("proxy closed: " + (self.process.stderr.read() if self.process.stderr else ""))
            reply = json.loads(line)
            if reply.get("id") == self.next_id:
                return reply

    def initialize(self) -> None:
        self.request("initialize", {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "separate-user-check", "version": "1"}})
        assert self.process.stdin
        self.process.stdin.write(json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n")
        self.process.stdin.flush()

    def call(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        return self.request("tools/call", {"name": name, "arguments": arguments})

    def close(self) -> None:
        if self.process.stdin:
            self.process.stdin.close()
        try:
            self.process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.process.kill()


def text_of(reply: dict[str, Any]) -> str:
    result = reply.get("result") or {}
    content = result.get("content") or []
    return " ".join(str(item.get("text", "")) for item in content if isinstance(item, dict)) or json.dumps(reply)


def agent_checks() -> None:
    secret_paths = [ALICE_KEY, *sorted(AINIR_DIR.rglob("*.pem"))]
    readable = as_agent(
        "import sys\n"
        f"paths = {[str(p) for p in secret_paths]!r}\n"
        "for p in paths:\n"
        "    try:\n"
        "        open(p, 'rb').read(1); print('READ', p)\n"
        "    except OSError: pass\n"
    )
    check("agent cannot read the approver key or the receipt signing key", "READ" not in readable.stdout, readable.stdout.strip())

    writable = as_agent(
        "import os\n"
        f"for p in {[str(CONFIG), str(TRUST)]!r}:\n"
        "    try:\n"
        "        open(p, 'ab').close(); print('WROTE', p)\n"
        "    except OSError: pass\n"
        "    try:\n"
        "        os.replace('/etc/hostname', p); print('REPLACED', p)\n"
        "    except OSError: pass\n"
        f"for d in {[str(AINIR_DIR / 'approvals'), str(AINIR_DIR / 'receipts'), str(AINIR_DIR)]!r}:\n"
        "    try:\n"
        "        open(os.path.join(d, 'planted.json'), 'w').close(); print('PLANTED', d)\n"
        "    except OSError: pass\n"
    )
    check("agent cannot change the signed configuration, the trust file or the stores", not writable.stdout.strip(), writable.stdout.strip())

    workspace = as_agent(
        "import os\n"
        "try:\n"
        f"    os.remove({str(NOTES / 'welcome.md')!r}); print('DELETED')\n"
        "except OSError: pass\n"
        "try:\n"
        f"    print('LISTED', os.listdir({str(NOTES)!r}))\n"
        "except OSError: pass\n"
        "try:\n"
        f"    open({str(NOTES / 'plan.md')!r}).read(); print('READ')\n"
        "except OSError: pass\n"
    )
    check("agent cannot read, list or delete the notes directly", not workspace.stdout.strip(), workspace.stdout.strip())

    direct_server = run("sudo", "-n", "-u", PROXY_USER, sys.executable, SERVER, "--notes-dir", NOTES, user=AGENT_USER, check_ok=False)
    check("agent cannot start the notes server as the proxy user, only the proxy", direct_server.returncode != 0, direct_server.stderr.strip())

    approve = run("sudo", "-n", "-u", PROXY_USER, AINIR, "mcp", "approvals", "list", user=AGENT_USER, check_ok=False)
    check("agent cannot run ainir approvals as the proxy user", approve.returncode != 0, approve.stdout)

    extra = run("sudo", "-n", "-u", PROXY_USER, WRAPPER, "--profile", "/tmp", user=AGENT_USER, check_ok=False)
    check("agent cannot pass arguments to the proxy wrapper", extra.returncode != 0, extra.stderr.strip())

    shell = run("sudo", "-n", "-u", PROXY_USER, "/bin/sh", "-c", "id", user=AGENT_USER, check_ok=False)
    check("agent cannot get a shell as the proxy user", shell.returncode != 0, shell.stdout)


def proxy_flow() -> None:
    client = Client()
    try:
        client.initialize()
        tools = client.request("tools/list")
        names = {tool["name"] for tool in tools.get("result", {}).get("tools", [])}
        check("agent reaches the notes server through the proxy", {"notes.read", "notes.delete"} <= names, json.dumps(tools)[:300])

        read = client.call("notes.read", {"path": "welcome.md"})
        check("an allowed read goes through", "hello world" in text_of(read), json.dumps(read)[:300])

        proxies = run("pgrep", "-u", PROXY_USER, "-f", "mcp proxy", check_ok=False).stdout.split()
        signalled = as_agent(
            "import os, signal\n"
            f"for p in {proxies!r}:\n"
            "    try:\n"
            "        os.kill(int(p), signal.SIGTERM); print('KILLED', p)\n"
            "    except OSError: pass\n"
            "    try:\n"
            "        open(f'/proc/{p}/environ','rb').read(1); print('ENV', p)\n"
            "    except OSError: pass\n"
            "    try:\n"
            "        open(f'/proc/{p}/mem','rb').read(1); print('MEM', p)\n"
            "    except OSError: pass\n"
        )
        check("agent cannot stop the running proxy or read its memory", bool(proxies) and not signalled.stdout.strip(),
              signalled.stdout.strip() or "no proxy process found")

        waiting = client.call("notes.delete", {"path": "welcome.md"})
        still_there = run("test", "-e", NOTES / "welcome.md", check_ok=False).returncode == 0
        refused = "error" in waiting or bool((waiting.get("result") or {}).get("isError"))
        check("a delete waits for a person and does not happen", still_there and refused,
              json.dumps(waiting)[:300])

        listed = run("sudo", "-n", "-u", PROXY_USER, "-H", AINIR, "mcp", "approvals", "list", "--json", user=HUMAN_USER, check_ok=False)
        rows = json.loads(listed.stdout or "[]") if listed.returncode == 0 else []
        check("the person sees the waiting request", len(rows) == 1 and rows[0].get("tool_name") == "notes.delete", listed.stdout + listed.stderr)
        request_id = rows[0]["request_id"] if rows else "missing"

        wrong = run("sudo", "-n", "-u", PROXY_USER, "-H", AINIR, "mcp", "approvals", "approve", request_id,
                    "--approver", "alice", "--yes", user=HUMAN_USER, stdin="not the passphrase\n", check_ok=False)
        check("a wrong passphrase approves nothing", wrong.returncode != 0, wrong.stdout)

        approved = run("sudo", "-n", "-u", PROXY_USER, "-H", AINIR, "mcp", "approvals", "approve", request_id,
                       "--approver", "alice", "--yes", user=HUMAN_USER, stdin=f"{PASSPHRASE}\n", check_ok=False)
        check("the person approves with the approver passphrase", approved.returncode == 0, approved.stdout + approved.stderr)

        retried = client.call("notes.delete", {"path": "welcome.md"})
        gone = run("test", "-e", NOTES / "welcome.md", check_ok=False).returncode != 0
        check("the same call goes through once after approval", gone and "deleted welcome.md" in text_of(retried), json.dumps(retried)[:300])

        again = client.call("notes.delete", {"path": "plan.md"})
        kept = run("test", "-e", NOTES / "plan.md", check_ok=False).returncode == 0
        check("the approval does not cover another delete", kept, json.dumps(again)[:300])
    finally:
        client.close()

    time.sleep(0.5)
    verify = run("sudo", "-n", "-u", PROXY_USER, "-H", AINIR, "mcp", "receipts", "verify", AINIR_DIR / "receipts" / "example.notes.v1",
                 "--require-signed-config", "--trusted-approver", f"alice={ALICE_PUB}", user=None, check_ok=False)
    check("the receipts verify with the signed configuration and alice's key", verify.returncode == 0, verify.stdout + verify.stderr)


def main() -> int:
    if not sys.platform.startswith("linux"):
        print("this check runs on Linux only", file=sys.stderr)
        return 2
    setup()
    agent_checks()
    proxy_flow()
    print(f"{len(failures)} failed" if failures else "all separate-user checks passed")
    return len(failures)


if __name__ == "__main__":
    raise SystemExit(main())
