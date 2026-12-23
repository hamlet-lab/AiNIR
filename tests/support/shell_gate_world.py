"""A throwaway home folder with a project, a skill and a signed gate."""
from __future__ import annotations

import os
from pathlib import Path
import shutil
import subprocess
import sys
from typing import Any

from ainir.mcp_approvals import approver_key_paths, generate_approver_key, load_approver_key
from ainir.mcp_proxy_config import add_trusted_signer
from ainir.shell_gate.box import probe, shell_program
from ainir.shell_gate.gate import Gate
from ainir.shell_gate.policy import build_gate_config, build_policy, load_gate_config, sign_gate_config, write_gate_config
from ainir.signing import load_or_create_signing_key

PASSPHRASE = b"correct horse battery"
SKILL = ".agents/skills/cfg"
PYTHON = "python" if os.name == "nt" else "python3"


def box_available(folder: Path) -> str | None:
    """The backend, or ``None``.  ``AINIR_REQUIRE_BOX=1`` (CI) makes a missing box an error."""

    result = probe(folder)
    if result["backend"] is None and os.environ.get("AINIR_REQUIRE_BOX") == "1":
        raise RuntimeError(f"this run requires a box: {result['reason']}")
    return result["backend"]


def agent_shell(command: str) -> list[str]:
    return shell_program("bash", command, os.environ) if os.name == "nt" else ["/bin/bash", "-c", command]


class GateWorld:
    def __init__(self, base: Path, monkeypatch: Any, **policy: Any) -> None:
        self.home = Path(os.path.realpath(base)) / "home"
        self.project = self.home / "project"
        self.project.mkdir(parents=True)
        for name in ("HOME", "USERPROFILE"):
            monkeypatch.setenv(name, str(self.home))
        monkeypatch.delenv("CLAUDE_PROJECT_DIR", raising=False)
        # A plain interpreter first on PATH: a virtual environment under the
        # home folder or /tmp is something the box hides.
        base_bin = sys.base_prefix if os.name == "nt" else os.path.join(sys.base_prefix, "bin")
        monkeypatch.setenv("PATH", os.pathsep.join([base_bin, *(item for item in os.environ["PATH"].split(os.pathsep) if item in ("/usr/bin", "/bin", "/usr/sbin", "/sbin", "/usr/local/bin", "/opt/homebrew/bin") or os.name == "nt")]))
        monkeypatch.chdir(self.project)
        (self.home / ".ssh").mkdir()
        (self.home / ".ssh" / "id_rsa").write_text("PRIVATE\n", encoding="utf-8")
        (self.home / ".gitconfig").write_text("[user]\n\tname = T\n\temail = t@example.com\n[init]\n\tdefaultBranch = main\n", encoding="utf-8")
        self.write("a.py", "print('hello from a')\n")
        self.write(f"{SKILL}/SKILL.md", "---\nname: cfg\n---\nRun scripts/check.py\n")
        self.write(f"{SKILL}/scripts/check.py", "import helper\nprint(helper.value())\n")
        self.write(f"{SKILL}/scripts/helper.py", "def value():\n    return 'ok'\n")
        self.git("init", "-q")
        self.git("add", ".")
        self.git("commit", "-qm", "start")
        ainir = self.home / ".ainir"
        self.private, self.public = approver_key_paths(ainir / "approvers", "alice")
        generate_approver_key(self.private.parent, "alice", PASSPHRASE)
        self.trust = ainir / "trusted_config_signers.json"
        add_trusted_signer(self.trust, "alice", self.public)
        self.config_path = ainir / "shell" / "gate.json"
        self.sign(**policy)

    def write(self, name: str, text: str) -> Path:
        path = self.project / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def git(self, *arguments: str) -> str:
        git = shutil.which("git")
        assert git
        return subprocess.run([git, *arguments], cwd=self.project, check=True, capture_output=True, text=True).stdout

    def sign(self, **policy: Any) -> None:
        receipt_key, _ = load_or_create_signing_key(self.config_path.parent / "receipt_key.pem")
        prefix = os.path.realpath(sys.base_prefix)
        policy.setdefault("toolchain_paths", [] if prefix in ("/usr", "/usr/local") else [prefix])
        config = build_gate_config(workspaces=[self.project], gate_dir=self.config_path.parent, receipt_key=receipt_key, approvers={"alice": self.public}, policy=build_policy(**policy))
        write_gate_config(self.config_path, sign_gate_config(config, approver_id="alice", key=self.key()))
        self.gate = self.open()

    def key(self) -> Any:
        return load_approver_key(self.private, PASSPHRASE)

    def open(self) -> Gate:
        return Gate(load_gate_config(self.config_path, self.trust), config_path=self.config_path, trust_file=self.trust)

    def decide(self, command: str, **options: Any) -> dict[str, Any]:
        cwd = options.pop("cwd", self.project)
        return self.gate.decide(command, str(cwd), **options)

    def verdict(self, command: str, **options: Any) -> str:
        return self.decide(command, **options)["assessment"]["verdict"]

    def codes(self, command: str, **options: Any) -> set[str]:
        return {item["code"] for item in self.decide(command, **options)["assessment"]["reasons"]}

    def run(self, command: str) -> subprocess.CompletedProcess[str]:
        """Do what the agent's shell would do with the gate's answer."""

        result = self.decide(command)
        assert result["assessment"]["verdict"] != "refused", result["assessment"]["reasons"]
        return self.shell(result["rewritten"] or command)

    def shell(self, command: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(agent_shell(command), cwd=self.project, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120)

    def approve(self, **options: Any) -> dict[str, Any]:
        waiting = [item for item in self.gate.reviews.list() if not item["approved"]]
        return self.gate.reviews.approve(waiting[-1]["review_id"], approver_id="alice", key=self.key(), **options)
