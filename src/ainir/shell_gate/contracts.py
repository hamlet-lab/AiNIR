"""Match one simple command against the reviewed program contracts.

``prove_step`` either returns what the command does, in effects, or raises:

* :class:`Unproven` when no contract covers this program, option or argument
  form.  Nothing is wrong with the command; the gate just cannot vouch for it.
* :class:`Refused` when a contract does cover it and what it would do is not
  allowed: reading outside the workspace, writing the agent's own settings,
  reaching a host nobody signed for.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from functools import lru_cache
from importlib import resources
import os
import re
from typing import Any, Mapping, Sequence
from urllib.parse import urlsplit

import yaml

from ..canonical import sha256_json
from .parse import Redirect, Step, Unproven, Word

CONTRACTS_KIND = "AiNIRShellProgramContracts"
CONTRACTS_VERSION = "ainir.shell-program-contracts.v1"
EFFECTS = frozenset({
    "effect.process.output",
    "effect.resource.read",
    "effect.resource.write",
    "effect.resource.delete",
    "effect.network.outbound",
})
_TYPES = frozenset({
    "text", "int", "read_path", "read_file", "write_path", "sed_print", "jq_filter", "date_format", "url", "clone_url",
    "git_remote", "refspec", "npm_package", "chdir", "rev_or_path",
})
_NEEDS = frozenset({"git_config_plain", "git_no_hooks", "npm_config_plain"})
_ENTRY_KEYS = frozenset({
    "id", "names", "dialects", "builtin", "raw_text", "changes_directory", "flags", "values", "pattern_options",
    "no_pattern_options", "require_flags", "require_any", "numeric_flag", "operands", "min_operands", "max_operands",
    "into_last", "effects", "per_name", "style", "exact", "needs", "network", "box", "subcommands", "global_flags",
    "global_values", "global_literals",
})
READABLE_ZONES = frozenset({"workspace", "readable", "temp", "system"})
_INT = re.compile(r"^[+-]?[0-9]+[bkKmMgG]?$")
_URL = re.compile(r"^https?://[A-Za-z0-9.-]+(?::[0-9]{1,5})?(?:/[A-Za-z0-9._~:/?#@!$&'()*+,;=%-]*)?$")
_SED_PRINT = re.compile(r"^(?:[0-9]+|\$|/[A-Za-z0-9 _.:=<>\"'-]*/)(?:,(?:\+?[0-9]+|\$|/[A-Za-z0-9 _.:=<>\"'-]*/))?p$")
_JQ_FORBIDDEN = re.compile(r"\$ENV|\$__|\b(?:env|import|include|modulemeta|get_search_list)\b")
_REFSPEC = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_./@~^-]*(?::[A-Za-z0-9_][A-Za-z0-9_./@-]*)?$")
_NPM_PACKAGE = re.compile(r"^(?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*(?:@[A-Za-z0-9^~<>=.*-][A-Za-z0-9.^~<>=*+-]*)?$")


class Refused(Exception):
    """A contract covers the command and the result is not allowed."""

    def __init__(self, code: str, detail: str) -> None:
        super().__init__(detail)
        self.code = code
        self.detail = detail


class ContractError(ValueError):
    """The contract file itself is not valid."""


@dataclass
class Proof:
    contract: str
    effects: list[str]
    box_network: bool = False
    chdir: str | None = None
    hosts: list[str] = field(default_factory=list)


# -- loading ------------------------------------------------------------------


def _words(value: Any) -> list[str]:
    if value is None:
        return []
    return value.split() if isinstance(value, str) else [str(item) for item in value]


def validate_contracts(document: Any) -> None:
    if not isinstance(document, Mapping) or document.get("kind") != CONTRACTS_KIND or document.get("version") != CONTRACTS_VERSION:
        raise ContractError("not an AiNIR shell program contract file")
    seen: set[str] = set()

    def check(entry: Mapping[str, Any], where: str) -> None:
        unknown = sorted(set(entry) - _ENTRY_KEYS)
        if unknown:
            raise ContractError(f"{where}: unknown fields {unknown}")
        for effect in entry.get("effects", []):
            if effect not in EFFECTS:
                raise ContractError(f"{where}: unknown effect {effect}")
        for need in entry.get("needs", []) or []:
            if need not in _NEEDS:
                raise ContractError(f"{where}: unknown need {need}")
        for table in ("values", "pattern_options", "global_values"):
            for option, kind in (entry.get(table) or {}).items():
                if kind not in _TYPES:
                    raise ContractError(f"{where}: {option} has unknown type {kind}")
        for kind in entry.get("operands", []) or []:
            if str(kind).removesuffix("...") not in _TYPES:
                raise ContractError(f"{where}: unknown operand type {kind}")

    for entry in document.get("programs", []):
        where = str(entry.get("id"))
        if where in seen or not entry.get("names"):
            raise ContractError(f"{where}: duplicate id or no names")
        seen.add(where)
        check(entry, where)
        parts = [*(entry.get("per_name") or {}).items(), *(entry.get("subcommands") or {}).items()]
        for name, part in parts:
            check(part, f"{where}.{name}")
        leaves = [part for _, part in (entry.get("subcommands") or {}).items()] or [entry]
        if any(not leaf.get("effects") and not entry.get("effects") for leaf in leaves):
            raise ContractError(f"{where}: a contract must state its effects")


@lru_cache(maxsize=1)
def bundled_contracts() -> dict[str, Any]:
    text = resources.files(__package__).joinpath("program_contracts.yaml").read_text(encoding="utf-8")
    # The C loader is five times faster, and this runs before every command.
    document = yaml.load(text, Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader))
    validate_contracts(document)
    return document


def contracts_sha256(document: Mapping[str, Any]) -> str:
    return sha256_json(document)


# -- matching -----------------------------------------------------------------


class Prover:
    def __init__(self, contracts: Mapping[str, Any], facts: Any, policy: Mapping[str, Any], dialect: str) -> None:
        self.contracts = contracts
        self.facts = facts
        self.policy = policy
        self.dialect = dialect
        # Set once a step of this command has downloaded files: what exists
        # when a later step runs is then not what exists now.
        self.downloaded = False

    def candidates(self, name: str) -> list[Mapping[str, Any]]:
        wanted = name.lower() if self.dialect == "powershell" else name
        return [
            entry for entry in self.contracts["programs"]
            if wanted in entry["names"] and self.dialect in entry.get("dialects", ["bash", "powershell"])
        ]

    def prove_step(self, step: Step, cwd: str) -> Proof:
        name = step.words[0].text
        found = self.candidates(name)
        if not found:
            raise Unproven("program.unknown", f"no reviewed contract says what {_short(name)} does")
        redirect_effects = self._redirects(step.redirects, cwd)
        problem: Unproven | None = None
        for entry in found:
            try:
                proof = self._prove_entry(entry, name, step, cwd)
            except Unproven as exc:
                problem = problem or exc
                continue
            proof.effects = sorted(set(proof.effects) | redirect_effects)
            if {"effect.network.outbound", "effect.resource.write"} <= set(proof.effects):
                self.downloaded = True
            return proof
        assert problem is not None
        raise problem

    def _prove_entry(self, entry: Mapping[str, Any], name: str, step: Step, cwd: str) -> Proof:
        if not entry.get("builtin"):
            program = self.facts.program(name)
            if program["zone"] != "host":
                raise Unproven("program.not_installed", _program_problem(name, program))
        words = list(step.words[1:])
        if entry.get("raw_text"):
            for word in words:
                if word.glob or word.tilde:
                    self._expand(word, cwd)
            return Proof(entry["id"], list(entry["effects"]))
        if entry.get("style") == "exact":
            if [word.text for word in words] in entry["exact"] and not any(w.dynamic or w.glob for w in words):
                return Proof(entry["id"], list(entry["effects"]))
            raise Unproven("program.form", f"{name} is only known in the form '{name} {' '.join(entry['exact'][0])}'")
        spec: Mapping[str, Any] = entry
        contract = entry["id"]
        needs = set(entry.get("needs") or [])
        if entry.get("subcommands"):
            spec, sub, words, cwd, hooks_off = self._subcommand(entry, name, words, cwd)
            contract = f"{entry['id']}.{sub}"
            needs |= set(spec.get("needs") or [])
            if hooks_off:
                needs.discard("git_no_hooks")
        elif entry.get("per_name"):
            part = dict(entry["per_name"].get(name.lower()) or {})
            spec = {**{key: value for key, value in entry.items() if key != "per_name"}, **part}
        try:
            return self._prove_form(entry, spec, contract, needs, name, words, cwd)
        except Unproven as exc:
            exc.needs_network = "effect.network.outbound" in spec["effects"]
            raise

    def _prove_form(self, entry: Mapping[str, Any], spec: Mapping[str, Any], contract: str, needs: set[str], name: str, words: list[Word], cwd: str) -> Proof:
        # What a program reads without being told to is its current folder.
        if spec["effects"] != ["effect.process.output"]:
            self._path(cwd, cwd, "read_path")
        self._needs(needs, name, cwd)
        proof = Proof(contract, list(spec["effects"]), box_network=entry.get("box") == "network")
        self._arguments(spec, name, words, cwd, proof)
        network = spec.get("network")
        if network == "configured_remote":
            self._configured_remotes(name, cwd)
        elif network:
            self._hosts(network, name)
            proof.hosts = list(network)
        return proof

    def _subcommand(self, entry: Mapping[str, Any], name: str, words: list[Word], cwd: str) -> tuple[Mapping[str, Any], str, list[Word], str, bool]:
        flags = _words(entry.get("global_flags"))
        hooks_off = False
        while words:
            head = words[0]
            if head.dynamic or head.glob or head.tilde:
                break
            if head.text in flags:
                words = words[1:]
                continue
            literal = next((item for item in entry.get("global_literals") or [] if [w.text for w in words[:len(item)]] == item), None)
            if literal:
                hooks_off = True
                words = words[len(literal):]
                continue
            if head.text in (entry.get("global_values") or {}) and len(words) > 1:
                cwd = self._path(words[1].text, cwd, "read_path", word=words[1])["real"]
                words = words[2:]
                continue
            break
        if not words or words[0].dynamic or words[0].text not in entry["subcommands"]:
            shown = words[0].text if words else ""
            raise Unproven("program.form", f"no reviewed contract covers '{name} {_short(shown)}'")
        return entry["subcommands"][words[0].text], words[0].text, words[1:], cwd, hooks_off

    # -- arguments --

    def _arguments(self, spec: Mapping[str, Any], name: str, words: list[Word], cwd: str, proof: Proof) -> None:
        powershell = spec.get("style") == "powershell"
        flags = set(_words(spec.get("flags")))
        values: Mapping[str, str] = spec.get("values") or {}
        patterns: Mapping[str, str] = spec.get("pattern_options") or {}
        options = {**values, **patterns}
        operands: list[Word] = []
        used: set[str] = set()
        index = 0
        only_operands = False
        find = spec.get("style") == "find"
        while index < len(words):
            word = words[index]
            index += 1
            text = word.text.lower() if powershell and word.text.startswith("-") else word.text
            if only_operands or text == "-" or not text.startswith("-") and not (find and text in flags):
                operands.append(word)
                continue
            if word.dynamic and not any(key.endswith("=") and text.startswith(key) for key in options):
                raise Unproven("argument.computed", f"an option of {name} is computed")
            if text == "--" and not powershell and not find:
                only_operands = True
                continue
            if text in flags:
                used.add(text)
                continue
            if text in options:
                if index >= len(words):
                    raise Unproven("argument.option", f"{name} {text} has no value")
                self._value(options[text], words[index], cwd, name, proof)
                index += 1
                used.add(text)
                continue
            joined = next((key for key in options if key.endswith("=") and text.startswith(key)), None)
            if joined:
                self._value(options[joined], Word(word.text[len(joined):], dynamic=word.dynamic), cwd, name, proof)
                used.add(joined)
                continue
            if spec.get("numeric_flag") and re.fullmatch(r"-[0-9]+", text):
                continue
            if not powershell and not find and not text.startswith("--") and self._cluster(text, flags, options, words, index, cwd, name, proof, used):
                if self._cluster_takes_next(text, flags, options):
                    index += 1
                continue
            raise Unproven("argument.option", f"no reviewed contract covers '{name} {_short(word.text)}'")
        missing = [flag for flag in _words(spec.get("require_flags")) if flag not in used]
        if missing:
            raise Unproven("argument.required", f"{name} is only known with {' '.join(missing)}")
        if spec.get("require_any") and not used & set(spec["require_any"]):
            raise Unproven("argument.required", f"{name} would open an editor here; pass the message as an option")
        kinds = list(spec.get("operands") or [])
        if patterns and (used & set(patterns) or used & set(spec.get("no_pattern_options") or [])):
            kinds = kinds[1:]  # the pattern came from an option
        self._operands(kinds, operands, spec, cwd, name, proof)

    def _cluster(self, text: str, flags: set[str], options: Mapping[str, str], words: list[Word], index: int, cwd: str, name: str, proof: Proof, used: set[str]) -> bool:
        """``-la``, ``-n5`` and ``-rn``: every letter must be known on its own."""

        for position, letter in enumerate(text[1:], start=1):
            option = "-" + letter
            if option in flags:
                used.add(option)
                continue
            if option in options:
                rest = text[position + 1:]
                if rest:
                    self._value(options[option], Word(rest), cwd, name, proof)
                elif index < len(words):
                    self._value(options[option], words[index], cwd, name, proof)
                else:
                    return False
                used.add(option)
                return True
            return False
        return True

    @staticmethod
    def _cluster_takes_next(text: str, flags: set[str], options: Mapping[str, str]) -> bool:
        for position, letter in enumerate(text[1:], start=1):
            option = "-" + letter
            if option in flags:
                continue
            return option in options and position == len(text) - 1
        return False

    def _operands(self, kinds: list[str], operands: list[Word], spec: Mapping[str, Any], cwd: str, name: str, proof: Proof) -> None:
        expanded: list[Word] = []
        for word in operands:
            expanded.extend(self._expand(word, cwd) if word.glob else [word])
        if len(expanded) < int(spec.get("min_operands", 0)):
            raise Unproven("argument.count", f"{name} needs more arguments than it has")
        limit = spec.get("max_operands")
        if limit is not None and len(expanded) > int(limit):
            raise Unproven("argument.count", f"{name} is only known with at most {limit} arguments")
        assigned = _assign(kinds, len(expanded))
        if assigned is None:
            raise Unproven("argument.count", f"{name} is not known with {len(expanded)} arguments")
        seen: list[dict[str, Any] | None] = [self._value(kind, word, cwd, name, proof) for kind, word in zip(assigned, expanded)]
        if spec.get("into_last") and len(seen) >= 2 and seen[-1] is not None and seen[-1]["kind"] == "dir":
            # Copying into a folder writes folder/name, which may be a link.
            for word in expanded[:-1]:
                leaf = os.path.basename(word.text.rstrip("/\\")) or "."
                self._path(os.path.join(seen[-1]["real"], leaf), cwd, "write_path")

    def _expand(self, word: Word, cwd: str) -> list[Word]:
        result = self.facts.glob(word.text, cwd)
        if result["too_many"]:
            raise Unproven("argument.glob", f"{_short(word.text)} matches too many files to check")
        # A shell passes the pattern itself on when nothing matches.
        if not os.path.isabs(word.text) and not word.tilde and not word.text.startswith("./"):
            # A file named `--pre=./x` turns into an option once the shell
            # has expanded the pattern.
            if any(os.path.relpath(item, cwd).startswith("-") for item in result["matches"]):
                raise Unproven("argument.glob", f"{_short(word.text)} matches a name that reads as an option")
        return [Word(item) for item in result["matches"]] or [Word(word.text)]

    def _value(self, kind: str, word: Word, cwd: str, name: str, proof: Proof) -> dict[str, Any] | None:
        if kind == "text":
            if word.glob:
                self._expand(word, cwd)
            return None
        if word.dynamic:
            raise Unproven("argument.computed", f"an argument of {name} is computed")
        text = word.text
        if kind in ("read_path", "write_path"):
            return self._path(text, cwd, kind, word=word)
        if kind == "read_file":
            # For programs that would follow links they find in a folder.
            fact = self._path(text, cwd, "read_path", word=word)
            if fact["kind"] == "dir":
                raise Unproven("argument.form", f"{name} would follow links inside {_short(text)}")
            return fact
        if kind == "rev_or_path":
            # `git diff A B` compares any two files when they are outside the
            # repository, so a name that is a path is checked as one.
            if text.startswith(("/", "~", "..", "\\")) or self.facts.path(text, cwd)["kind"] != "missing":
                return self._path(text, cwd, "read_path", word=word)
            return None
        if word.glob or word.tilde:
            raise Unproven("argument.form", f"{_short(text)} is not a plain value for {name}")
        good = {
            "int": lambda: bool(_INT.match(text)),
            "sed_print": lambda: bool(_SED_PRINT.match(text)),
            "jq_filter": lambda: not _JQ_FORBIDDEN.search(text),
            "date_format": lambda: text.startswith("+"),
            "refspec": lambda: bool(_REFSPEC.match(text)),
            "npm_package": lambda: bool(_NPM_PACKAGE.match(text)),
            "git_remote": lambda: bool(re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*", text)),
        }.get(kind)
        if good is not None:
            if not good():
                raise Unproven("argument.form", f"no reviewed contract covers '{name}' with {_short(text)}")
            if kind == "git_remote" and text not in self.facts.git(cwd)["remotes"]:
                raise Refused("network.unknown_remote", f"{_short(text)} is not a remote this repository is configured with")
            return None
        if kind in ("url", "clone_url"):
            if not _URL.match(text):
                raise Unproven("argument.form", f"{_short(text)} is not a plain http(s) address")
            host = (urlsplit(text).hostname or "").lower()
            self._hosts([host], name)
            proof.hosts.append(host)
            return None
        raise Unproven("argument.form", f"unknown argument type {kind}")

    # -- places --

    def _path(self, text: str, cwd: str, kind: str, *, word: Word | None = None) -> dict[str, Any]:
        if word is not None and word.dynamic:
            raise Unproven("argument.computed", "a path is computed")
        if self.dialect == "powershell":
            # Cmdlets expand wildcards even inside quotes, and a colon names a
            # drive, a registry hive or a hidden stream of a file.
            if set(text) & set("*?[]"):
                raise Unproven("argument.glob", f"{_short(text)} is a pattern PowerShell expands")
            if ":" in text[:1] + text[2:]:
                raise Unproven("argument.form", f"{_short(text)} is not a plain file path")
        if text.startswith(("\\\\", "//")):
            raise Refused("path.network_share", f"{_short(text)} is on another machine")
        if text == "/dev/null":
            return {"real": "/dev/null", "zone": "system", "kind": "special"}
        if text == "-" and kind == "read_path":
            return {"real": "-", "zone": "system", "kind": "special"}
        fact = self.facts.path(text, cwd)
        zone = fact["zone"]
        if self.downloaded and fact["kind"] == "missing":
            raise Refused("path.not_there_yet", f"{_short(text)} does not exist yet, so the gate cannot check it; run the download on its own first")
        if zone == "gate":
            raise Refused("gate.own_files", "it touches AiNIR's own keys, configuration or receipts")
        if kind == "read_path":
            if zone not in READABLE_ZONES:
                raise Refused("path.outside_workspace", f"it reads {_short(fact['real'])}, outside the workspace")
            if fact["kind"] == "special" and zone != "workspace":
                raise Unproven("path.special", f"{_short(text)} is a device")
            return fact
        if zone not in ("workspace", "temp"):
            raise Refused("path.outside_workspace", f"it writes {_short(fact['real'])}, outside the workspace")
        if fact.get("protected"):
            raise Refused("gate.agent_settings", f"it changes {fact['protected']}, which decides what the agent or git runs")
        return fact

    def _redirects(self, redirects: Sequence[Redirect], cwd: str) -> set[str]:
        effects: set[str] = set()
        for item in redirects:
            if item.op in (">&", "<<", "<<<"):
                continue
            target = item.target.text
            if target in ("/dev/null", "/dev/stdout", "/dev/stderr"):
                continue
            if target.startswith("/dev/"):
                raise Unproven("path.special", f"it redirects to {_short(target)}")
            if item.op == "<":
                self._path(target, cwd, "read_path", word=item.target)
                effects.add("effect.resource.read")
            else:
                self._path(target, cwd, "write_path", word=item.target)
                effects.add("effect.resource.write")
        return effects

    # -- conditions --

    def _needs(self, needs: set[str], name: str, cwd: str) -> None:
        if needs & {"git_config_plain", "git_no_hooks"}:
            git = self.facts.git(cwd)
            if git.get("problem"):
                raise Unproven("git.config", git["problem"])
            if git["repository"]:
                if git.get("zone") not in ("workspace", "readable", "temp"):
                    raise Unproven("git.outside", "the repository is outside the workspace")
                if git["odd_keys"]:
                    raise Unproven("git.config", f"this repository's git configuration sets {', '.join(git['odd_keys'][:3])}, which can make git run a program")
                if git["gitlinks"]:
                    raise Unproven("git.submodule", "the repository has a submodule, which brings its own git configuration")
                if "git_no_hooks" in needs and git["hooks"]:
                    raise Unproven("git.hooks", f"git would run this repository's {git['hooks'][0]} hook")
        if "npm_config_plain" in needs:
            odd = self.facts.npm(cwd)["odd"]
            if odd:
                raise Unproven("npm.config", f"{odd[0]}, which can change what npm runs or writes")

    def _configured_remotes(self, name: str, cwd: str) -> None:
        remotes = self.facts.git(cwd)["remotes"]
        if not remotes:
            raise Refused("network.unknown_remote", "this repository has no remote")
        bad = sorted(key for key, plain in remotes.items() if not plain)
        if bad:
            raise Unproven("git.remote", f"remote {_short(bad[0])} is not a plain https or ssh address")

    def _hosts(self, hosts: Sequence[str], name: str) -> None:
        allowed = {str(item).lower() for item in self.policy.get("network_hosts") or []}
        for host in hosts:
            if host in ("localhost", "127.0.0.1"):
                continue
            if host.lower() not in allowed:
                raise Refused("network.host_not_signed", f"{name} would contact {_short(host)}, which the signed configuration does not list")


def _assign(kinds: list[str], count: int) -> list[str] | None:
    """Give each of ``count`` operands a type.  One kind may repeat (``...``)."""

    repeat = next((i for i, kind in enumerate(kinds) if kind.endswith("...")), None)
    if repeat is None:
        return kinds[:count] if count <= len(kinds) else None
    head, tail = kinds[:repeat], kinds[repeat + 1:]
    if count <= len(head):
        return head[:count]
    middle = count - len(head) - len(tail)
    if middle < 0:
        return None
    return head + [kinds[repeat][:-3]] * middle + tail


def _program_problem(name: str, program: Mapping[str, Any]) -> str:
    return {
        "missing": f"{name} is not installed",
        "workspace": f"{name} here is a file in the workspace, not the installed program",
        "temp": f"{name} here is a file in a temporary folder",
        "shim": f"{name} is a version-manager shim that a project file can redirect",
        "explicit": f"{_short(name)} is a path to a program, not a reviewed one",
        "relative_path_entry": "PATH contains the current folder",
    }.get(str(program["zone"]), f"{name} is not a program the gate can identify")


def _short(text: str, limit: int = 80) -> str:
    shown = " ".join(str(text).split())
    return shown if len(shown) <= limit else shown[: limit - 1] + "…"


__all__ = ["ContractError", "Proof", "Prover", "Refused", "bundled_contracts", "contracts_sha256", "validate_contracts"]
