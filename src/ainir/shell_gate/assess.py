"""The verdict on one shell command.

Three answers, in this order:

``passed``
    Every program in the command has a reviewed contract for exactly this
    form, and every effect is allowed.  The gate steps aside; the agent's own
    permission rules still apply.
``isolated``
    The gate cannot prove what the command does, so it does not try to.  The
    *whole* command runs in the box, whose limits hold whatever the command
    turns out to be: no network, no home folder, no way to change the agent's
    settings, only the workspace.
``refused``
    A contract covers the command and its effect is not allowed; or it runs
    code from a skill folder that no person has reviewed; or it needs the box
    and there is none.

The function is pure: everything it knows about the machine comes through
``facts``, so the same call on recorded facts gives the same verdict.
"""
from __future__ import annotations

import json
from typing import Any, Mapping

from ..canonical import canonical_json, sha256_json
from .contracts import Prover, Refused, contracts_sha256
from .parse import Script, Step, Unproven, fragments, parse_command

ASSESSMENT_VERSION = "ainir.shell-assessment.v1"
VERDICTS = ("passed", "isolated", "refused")
UNREVIEWED_CODE = "effect.code.execute.unreviewed"
REVIEWED_CODE = "effect.code.execute.reviewed"


def assess(request: Mapping[str, Any], *, policy: Mapping[str, Any], contracts: Mapping[str, Any], facts: Any) -> dict[str, Any]:
    """``request``: ``command``, ``cwd``, ``dialect`` and ``can_rewrite``.

    ``can_rewrite`` is false where the agent only lets a hook block (commands
    a skill runs while it loads); what would be isolated is refused there.
    """

    result = _Assessment(request, policy, contracts, facts).run()
    result["version"] = ASSESSMENT_VERSION
    result["contracts_sha256"] = contracts_sha256(contracts)
    result["policy_sha256"] = sha256_json(policy)
    result = json.loads(canonical_json(result))
    result["assessment_sha256"] = sha256_json(result)
    return result


class _Assessment:
    def __init__(self, request: Mapping[str, Any], policy: Mapping[str, Any], contracts: Mapping[str, Any], facts: Any) -> None:
        self.command = str(request["command"])
        self.cwd = str(request["cwd"])
        self.dialect = str(request["dialect"])
        self.can_rewrite = bool(request.get("can_rewrite", True))
        self.powershell_box = bool(request.get("powershell_box"))
        self.policy = policy
        self.facts = facts
        self.prover = Prover(contracts, facts, policy, self.dialect)
        self.steps: list[dict[str, Any]] = []
        self.unproven: list[dict[str, str]] = []
        self.refusals: list[dict[str, str]] = []
        self.wants_network = False
        self.box_only = False
        self.final_cwds: list[str] = [self.cwd]

    def run(self) -> dict[str, Any]:
        here = self.facts.path(".", self.cwd)
        script: Script | None = None
        try:
            script = parse_command(self.command, self.dialect)
        except Unproven as exc:
            self.unproven.append({"code": exc.code, "detail": exc.detail})
        if script is not None:
            self._script(script, self.cwd)
        if self.refusals:
            return self._result("refused", self.refusals)
        if not self.unproven and not self.box_only:
            touches = {effect for step in self.steps for effect in step["effects"]} - {"effect.process.output"}
            if not touches or not self.facts.busy():
                return self._result("passed", [])
            # Something the gate could not prove is still running and can
            # change the workspace between this check and the command: turn a
            # file into a link, for example.  In the box that gains nothing.
            busy = "another command is still running in the box and could change files while this one runs"
            if "effect.network.outbound" in touches:
                return self._refuse("box.busy", f"{busy}; stop it or wait for it first")
            self.unproven.append({"code": "box.busy", "detail": busy})
        return self._box(here)

    # -- proving --

    def _script(self, script: Script, cwd: str) -> str:
        for position, step in enumerate(script.steps):
            later = {item.connector for item in script.steps[position + 1:]}
            for inner in step.nested:
                self._script(inner, cwd)
            record: dict[str, Any] = {"argv": [_clip(item) for item in step.argv], "contract": None, "effects": []}
            self.steps.append(record)
            try:
                proof = self.prover.prove_step(step, cwd)
            except Refused as exc:
                self.refusals.append({"code": exc.code, "detail": exc.detail})
                continue
            except Unproven as exc:
                task = self._task(step)
                if task is None and exc.needs_network:
                    self.refusals.append({"code": "network.not_proven", "detail": f"{exc.detail}, and in the box it would have no network"})
                elif task is not None:
                    record.update(contract="task:" + " ".join(task), effects=[UNREVIEWED_CODE, "effect.network.outbound"])
                    self.wants_network = True
                    self.box_only = True
                else:
                    self.unproven.append({"code": exc.code, "detail": exc.detail})
                continue
            record.update(contract=proof.contract, effects=proof.effects)
            if proof.hosts:
                record["hosts"] = sorted(set(proof.hosts))
            if proof.box_network and self.can_rewrite and self.facts.box().get("backend"):
                self.wants_network = True
                self.box_only = True
            if step.words[0].text.lower() in ("cd", "set-location", "sl", "chdir"):
                # Where later commands run is only certain if every one of them
                # needs this `cd` to have worked.
                if step.connector in ("|", "||") or (len(script.steps) > position + 1 and script.steps[position + 1].connector == "|"):
                    self.unproven.append({"code": "parse.chdir", "detail": "it changes folder inside a pipeline or a condition"})
                elif later - {"&&", "|"}:
                    self.unproven.append({"code": "parse.chdir", "detail": "what follows 'cd' may run even if 'cd' fails; join it with '&&'"})
                else:
                    target = self.facts.path(step.words[1].text, cwd)
                    cwd = target["real"]
                    self.final_cwds.append(cwd)
        return cwd

    def _task(self, step: Step) -> list[str] | None:
        """A command the signed configuration lets use the network, in the box."""

        if any(word.dynamic or word.glob or word.tilde for word in step.words):
            return None
        argv = step.argv
        for task in self.policy.get("network_tasks") or []:
            if argv[: len(task)] == list(task):
                return list(task)
        return None

    # -- the box --

    def _box(self, here: Mapping[str, Any]) -> dict[str, Any]:
        skills = self._skills()
        if skills is None:
            return self._result("refused", self.refusals)
        if here["zone"] != "workspace":
            return self._refuse("workspace.unknown", "the current folder is not in a workspace the signed configuration lists, so there is no box to run this in")
        for cwd in self.final_cwds[1:]:
            fact = self.facts.path(".", cwd)
            if fact["zone"] != "workspace" and not any(cwd == item["root"] or cwd.startswith(item["root"]) for item in skills):
                return self._refuse("path.outside_workspace", f"it changes to {_clip(cwd)}, which the box does not show")
        if not self.can_rewrite:
            return self._refuse("box.not_possible_here", "a command that runs while a skill loads cannot be moved into the box")
        if self.dialect != "bash" and not self.powershell_box:
            return self._refuse("box.unavailable", "there is no box for PowerShell commands, and the gate cannot prove this one")
        box = self.facts.box()
        if not box.get("backend"):
            return self._refuse("box.unavailable", f"it would have to run in the box, and there is none on this machine ({box.get('reason')})")
        outside = self._outside_code()
        if outside:
            return self._refuse("path.outside_workspace", f"it names {_clip(outside)}, which is outside the workspace, so the box does not show it; work on a copy in the workspace")
        network = self.wants_network and not self.unproven and not skills
        write = not skills or all(item["workspace"] == "write" for item in skills)
        effects = {effect for step in self.steps for effect in step["effects"]}
        if self.unproven or skills:
            effects |= {REVIEWED_CODE if skills else UNREVIEWED_CODE, "effect.resource.read"}
            if write:
                effects |= {"effect.resource.write", "effect.resource.delete"}
        result = self._result("isolated", self.unproven)
        result["effects"] = sorted(effects)
        result["box"] = {
            "backend": box["backend"],
            "network": network,
            "workspace": "write" if write else "read",
            "skills": skills,
        }
        return result

    def _skills(self) -> list[dict[str, Any]] | None:
        """Skill folders this command names.  ``None`` if one is not approved.

        Only a command that reaches this point can run code (a proven command
        such as ``cat SKILL.md`` never does), so naming a skill's file here
        means running it, or something the gate cannot tell apart from that.
        """

        roots: dict[str, None] = {}
        for cwd in self.final_cwds:
            fact = self.facts.path(".", cwd)
            if fact["skill_root"]:
                roots.setdefault(fact["skill_root"])
        for cwd in self.final_cwds:
            for root in self.facts.mentions(fragments(self.command), cwd)["skills"]:
                roots.setdefault(root)
        approved: list[dict[str, Any]] = []
        for root in sorted(roots):
            skill = self.facts.skill(root)
            name = _clip(root.replace("\\", "/").rstrip("/").rsplit("/", 1)[-1])
            if skill["problem"]:
                self.refusals.append({"code": "skill.not_reviewable", "detail": f"it runs, or may run, code from the skill '{name}', which cannot be reviewed: {skill['problem']}"})
            elif not skill["approval"]:
                self.refusals.append({"code": "skill.not_reviewed", "detail": f"it runs, or may run, code from the skill '{name}', and nobody has reviewed that skill's files as they are now"})
            else:
                approved.append({
                    "root": root,
                    "tree_sha256": skill["tree_sha256"],
                    "approval_sha256": skill["approval"]["record_sha256"],
                    "approver_id": skill["approval"]["approver_id"],
                    "workspace": skill["approval"]["workspace"],
                })
        return None if self.refusals else approved

    def _outside_code(self) -> str | None:
        """An existing file the command names that the box would hide."""

        return self.facts.mentions(fragments(self.command), self.cwd)["hidden"]

    # -- results --

    def _refuse(self, code: str, detail: str) -> dict[str, Any]:
        return self._result("refused", [{"code": code, "detail": detail}, *self.unproven])

    def _result(self, verdict: str, reasons: list[dict[str, str]]) -> dict[str, Any]:
        unique = [dict(item) for item in {canonical_json(reason): reason for reason in reasons}.values()]
        return {
            "verdict": verdict,
            "reasons": unique[:20],
            "effects": sorted({effect for step in self.steps for effect in step["effects"]}),
            "steps": self.steps[:200],
            "box": None,
        }


def _clip(text: str, limit: int = 200) -> str:
    return text if len(text) <= limit else text[: limit - 1] + "…"


__all__ = ["ASSESSMENT_VERSION", "REVIEWED_CODE", "UNREVIEWED_CODE", "VERDICTS", "assess"]
