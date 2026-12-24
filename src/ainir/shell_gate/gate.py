"""The gate itself: decide, write the receipt, and run what belongs in the box."""
from __future__ import annotations

import json
import os
from functools import lru_cache
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any, Mapping

from .assess import assess
from .box import Box, BoxError, bash_search_path, cached_probe, is_busy
from .contracts import bundled_contracts
from .facts import LiveFacts
from .policy import GateConfig, GateConfigError
from .receipts import ShellReceiptLog, verify_receipt
from .reviews import ReviewStore

TICKET_LIFETIME_SECONDS = 24 * 3600
_TICKET = re.compile(r"^ainir\.shell\.receipt\.[0-9a-f]{20}$")


@lru_cache(maxsize=1)
def launcher() -> tuple[str, ...]:
    """How to start this same AiNIR in isolated mode (``-I``), where neither
    the current folder nor the environment can add Python code."""

    started = list(sys.orig_argv)
    if sys.flags.isolated and len(started) > 4 and started[1] == "-I" and started[2] in ("-m", "-c") and started[4] == "shell":
        return (sys.executable, *started[1:4])
    module = (sys.executable, "-I", "-m", "ainir")
    package_parent = str(Path(__file__).resolve().parents[2])
    look = "import ainir, os; print(os.path.dirname(os.path.dirname(os.path.realpath(ainir.__file__))))"
    found = subprocess.run([sys.executable, "-I", "-c", look], stdin=subprocess.DEVNULL, capture_output=True, text=True)
    if found.returncode == 0 and os.path.realpath(found.stdout.strip()) == package_parent:
        return module
    # Installed where only PYTHONPATH finds it: name that one folder.
    code = f"import sys; sys.path.insert(0, {package_parent!r}); from ainir.entrypoint import main; raise SystemExit(main(sys.argv[1:]))"
    return (sys.executable, "-I", "-c", code)


class Gate:
    def __init__(self, config: GateConfig, *, config_path: str | Path, trust_file: str | Path) -> None:
        self.config = config
        self.config_path = os.path.abspath(config_path)
        self.trust_file = os.path.abspath(trust_file)
        self.key = config.receipt_key()
        self.log = ShellReceiptLog(config.gate_dir / "receipts", self.key)
        self.reviews = ReviewStore(config.gate_dir, config.trusted_approvers())

    def decide(
        self,
        command: str,
        cwd: str,
        *,
        dialect: str = "bash",
        project: str | None = None,
        scratch: str | None = None,
        can_rewrite: bool = True,
        origin: Mapping[str, Any] | None = None,
        record: bool = True,
    ) -> dict[str, Any]:
        """``{"assessment", "receipt", "review_ids", "rewritten"}``."""

        real_cwd = os.path.realpath(cwd)
        workspace = self.config.workspace_for(real_cwd, project)
        roots = [item for item in (workspace, _scratch(scratch, self.config)) if item]
        facts = LiveFacts(
            roots=roots,
            gate_dir=str(self.config.gate_dir),
            read_paths=self.config.policy["read_paths"],
            search_path=bash_search_path(os.environ) if dialect == "bash" else None,
            approvals=self.reviews,
            box_probe=lambda: cached_probe(self.config.gate_dir),
            box_busy=lambda: is_busy(self.config.gate_dir, workspace),
        )
        request = {
            "command": command, "cwd": real_cwd, "dialect": dialect, "can_rewrite": can_rewrite,
            "workspace": workspace, "scratch": roots[1] if workspace and len(roots) > 1 else None, "origin": dict(origin or {}),
        }
        if dialect == "powershell" and os.name == "nt":
            request["powershell_box"] = True
        policy = dict(self.config.policy)
        assessment = assess(request, policy=policy, contracts=bundled_contracts(), facts=facts)
        reviews: list[str] = []
        if assessment["verdict"] == "refused" and any(reason["code"] == "skill.not_reviewed" for reason in assessment["reasons"]):
            for key, value in facts.recorded.items():
                if key.startswith("skill ") and not value["approval"] and not value["problem"]:
                    identifier = self.reviews.open(json.loads(key.removeprefix("skill "))[0], command)
                    if identifier:
                        reviews.append(identifier)
        result: dict[str, Any] = {"assessment": assessment, "receipt": None, "review_ids": reviews, "rewritten": None}
        if not record:
            return result
        receipt = self.log.append_decision(request=request, gate_config=self.config.summary, policy=policy, facts=facts.recorded, assessment=assessment)
        result["receipt"] = receipt
        if assessment["verdict"] == "isolated":
            result["rewritten"] = self._issue_ticket(receipt)
        return result

    # -- tickets --

    def _tickets(self) -> Path:
        folder = self.config.gate_dir / "tickets"
        folder.mkdir(parents=True, exist_ok=True, mode=0o700)
        return folder

    def box_command(self, ticket: str, command: str, dialect: str = "bash") -> str:
        """What the agent's shell runs instead.  The command is repeated so a
        person who is asked for permission can read what will run."""

        argv = [*launcher(), "shell", "run", "--config", self.config_path, "--trust-file", self.trust_file, "--ticket", ticket]
        if dialect == "powershell":
            # Windows PowerShell loses quotes inside an argument, so here the
            # command is a comment, and the ticket alone says what runs.
            quoted = " ".join("'" + item.replace("'", "''") + "'" for item in argv)
            return f"& {quoted} <# {command.replace('#>', '# >')} #>"
        return shlex.join([*argv, "--", command])

    def _issue_ticket(self, receipt: Mapping[str, Any]) -> str:
        folder = self._tickets()
        for old in folder.glob("*.json"):
            try:
                if time.time() - old.stat().st_mtime > TICKET_LIFETIME_SECONDS:
                    old.unlink()
            except OSError:
                pass
        path = folder / f"{receipt['receipt_id']}.json"
        temporary = path.with_suffix(".tmp")
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(receipt, handle)
        os.replace(temporary, path)
        return self.box_command(str(receipt["receipt_id"]), str(receipt["request"]["command"]), str(receipt["request"]["dialect"]))

    def is_open_ticket(self, command: str, dialect: str = "bash") -> bool:
        """Whether ``command`` is exactly what the gate wrote for a decision
        that has not run yet.  An agent may show a rewritten command to the
        hook a second time."""

        named = re.search(r"--ticket'? '?([^\s']+)", command)
        ticket = named.group(1) if named else ""
        if not _TICKET.match(ticket) or not (self._tickets() / f"{ticket}.json").is_file():
            return False
        request = self._read_ticket(self._tickets() / f"{ticket}.json")["request"]
        return request["dialect"] == dialect and command == self.box_command(ticket, request["command"], dialect)

    def _read_ticket(self, path: Path) -> dict[str, Any]:
        try:
            receipt = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise GateConfigError("this ticket was already used, or was never issued") from exc
        problems = verify_receipt(receipt, trusted_keys={self.key.key_id})
        if problems:
            raise GateConfigError(f"the ticket is not valid: {problems[0]}")
        return receipt

    # -- running --

    def run_ticket(self, ticket: str, command: str | None, *, stdin: Any = None, stdout: Any = None, stderr: Any = None) -> int:
        """Run one isolated command, once."""

        if not _TICKET.match(ticket):
            raise GateConfigError("that is not a ticket")
        issued = self._tickets() / f"{ticket}.json"
        receipt = self._read_ticket(issued)
        request, box = receipt["request"], receipt["assessment"]["box"]
        if command is not None and command != request["command"]:
            raise GateConfigError("the command is not the one the gate decided on")
        if receipt["assessment"]["verdict"] != "isolated" or not box:
            raise GateConfigError("the decision was not to run this in the box")
        if receipt["gate_config"]["config_sha256"] != self.config.config_sha256:
            raise GateConfigError("the gate's configuration changed since the decision")
        if os.path.realpath(os.getcwd()) != request["cwd"]:
            raise GateConfigError("the current folder is not the one the gate decided on")
        try:
            os.unlink(issued)  # claimed: whoever unlinks it runs it
        except FileNotFoundError as exc:
            raise GateConfigError("this ticket was already used") from exc
        for skill in box["skills"]:
            approval = self.reviews.find(skill["tree_sha256"])
            if approval is None or approval["record_sha256"] != skill["approval_sha256"]:
                raise GateConfigError("the review of this skill was withdrawn")
        outcome: dict[str, Any]
        try:
            with Box(
                workspace=request["workspace"],
                cwd=request["cwd"],
                gate_dir=str(self.config.gate_dir),
                extra_roots=[request["scratch"]] if request["scratch"] else [],
                network=box["network"],
                write=box["workspace"] == "write",
                skills=box["skills"],
                toolchains=self.config.policy["toolchain_paths"],
                environment_names=self.config.policy["environment"],
                identity=_git_identity(request["cwd"]),
            ) as started:
                if started.backend != box["backend"]:
                    raise BoxError("the box is not the kind the decision named")
                with started.hold():
                    code = started.run(request["command"], dialect=request["dialect"], stdin=stdin, stdout=stdout, stderr=stderr)
                outcome = {"status": "finished", "exit_code": code, "quarantined": started.quarantined}
        except (BoxError, OSError, ValueError) as exc:
            outcome = {"status": "not_started", "exit_code": None, "quarantined": [], "problem": str(exc)[:500]}
        self.log.append_run(decision_receipt_id=receipt["receipt_id"], decision_receipt_sha256=receipt["receipt_sha256"], box=box, outcome=outcome)
        if outcome["status"] == "not_started":
            raise BoxError(str(outcome["problem"]))
        if outcome["quarantined"]:
            print(
                f"AiNIR: the command created {', '.join(outcome['quarantined'])}, which would change what runs outside the box. "
                f"It was moved to {self.config.gate_dir / 'quarantine'}.",
                file=stderr or sys.stderr,
            )
        return code if code >= 0 else 128 - code


def _scratch(path: str | None, config: GateConfig) -> str | None:
    """The agent's own scratch folder, if it is where such folders are."""

    if not path or not os.path.isdir(path):
        return None
    real = os.path.realpath(path)
    allowed = {os.path.realpath(tempfile.gettempdir()), *([os.path.realpath("/tmp")] if os.name != "nt" else [])}
    gate = os.path.realpath(config.gate_dir)
    if any(real.startswith(base + os.sep) for base in allowed) and not (gate + os.sep).startswith(real + os.sep):
        return real
    return None


def _git_identity(cwd: str) -> dict[str, str]:
    """The person's git name and email, because the box hides ``~/.gitconfig``."""

    git = shutil.which("git")
    found: dict[str, str] = {}
    for key, names in (("user.name", ("GIT_AUTHOR_NAME", "GIT_COMMITTER_NAME")), ("user.email", ("GIT_AUTHOR_EMAIL", "GIT_COMMITTER_EMAIL"))):
        if not git:
            break
        done = subprocess.run([git, "-C", cwd, "config", "--get", key], stdin=subprocess.DEVNULL, capture_output=True, text=True)
        value = done.stdout.strip()
        if done.returncode == 0 and value:
            found.update({name: value for name in names})
    return found


__all__ = ["Gate", "launcher", "TICKET_LIFETIME_SECONDS"]
