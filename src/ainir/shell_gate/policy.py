"""The signed configuration of the gate.

Everything a person decides about the gate is in one file they signed with
their approver key (the same keys and trust file as the MCP proxy): which
folders are workspaces, which hosts and commands may use the network, where
receipts go.  A changed or unsigned file stops every command, because the
agent the gate watches is exactly who would like to change it.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import secrets
from typing import Any, Mapping, Sequence

from ..canonical import sha256_json
from ..mcp_approvals import validate_approver_id
from ..mcp_proxy_config import (
    MCPProxyConfigError,
    _trusted_key_ids,
    _write_private,
    ensure_private_dir,
    load_trust_file,
    private_path_problems,
)
from ..signing import SigningError, SigningKey, key_id_for, load_public_key, load_signing_key, public_key_to_b64, sign_digest, verify_signature_block

GATE_CONFIG_KIND = "AiNIRShellGateConfig"
GATE_CONFIG_CONTRACT = "ainir.shell-gate-config.v1"
CONFIG_NAME = "gate.json"

_DOCUMENT_KEYS = frozenset({"kind", "version", "config", "config_sha256", "signed_by", "signed_at", "signature"})
_CONFIG_KEYS = frozenset({
    "config_id", "created_at", "workspaces", "gate_dir", "receipt_key_path", "receipt_key_id", "approvers", "policy",
})
_POLICY_KEYS = frozenset({"network_hosts", "network_tasks", "read_paths", "toolchain_paths", "environment", "allow_isolated"})
DEFAULT_NETWORK_HOSTS = ("registry.npmjs.org",)
_HOST = re.compile(r"^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?$")


class GateConfigError(ValueError):
    """The gate has no configuration it may trust."""


def default_gate_dir() -> Path:
    return Path.home() / ".ainir" / "shell"


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def build_policy(
    *,
    network_hosts: Sequence[str] = (),
    network_tasks: Sequence[Sequence[str]] = (),
    read_paths: Sequence[str] = (),
    toolchain_paths: Sequence[str] = (),
    environment: Sequence[str] = (),
    allow_isolated: bool = False,
) -> dict[str, Any]:
    hosts = sorted({*DEFAULT_NETWORK_HOSTS, *(str(host).lower() for host in network_hosts)})
    for host in hosts:
        if not _HOST.match(host):
            raise GateConfigError(f"not a host name: {host!r}")
    tasks = [[str(part) for part in task] for task in network_tasks]
    if any(not task or not all(task) for task in tasks):
        raise GateConfigError("a network task needs at least a program name")
    names = sorted(set(environment))
    if any(not re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name) for name in names):
        raise GateConfigError("an environment entry must be a variable name")
    return {
        "network_hosts": hosts,
        "network_tasks": tasks,
        "read_paths": [os.path.realpath(os.path.expanduser(item)) for item in read_paths],
        "toolchain_paths": [os.path.realpath(os.path.expanduser(item)) for item in toolchain_paths],
        "environment": names,
        "allow_isolated": bool(allow_isolated),
    }


def _workspace_problem(root: str, gate_dir: str) -> str | None:
    home = os.path.realpath(str(Path.home()))
    if not os.path.isdir(root):
        return "is not a folder"
    for inner, what in ((home, "your home folder"), (gate_dir, "the gate's own files")):
        if inner == root or inner.startswith(root.rstrip(os.sep) + os.sep):
            return f"contains {what}"
    if root.startswith(gate_dir.rstrip(os.sep) + os.sep):
        return "is inside the gate's own folder"
    return None


def build_gate_config(
    *,
    workspaces: Sequence[str | Path],
    gate_dir: str | Path,
    receipt_key: SigningKey,
    approvers: Mapping[str, str | Path],
    policy: Mapping[str, Any],
) -> dict[str, Any]:
    gate = os.path.realpath(os.path.expanduser(str(gate_dir)))
    roots = sorted({os.path.realpath(os.path.expanduser(str(item))) for item in workspaces})
    if not roots:
        raise GateConfigError("name at least one workspace")
    for root in roots:
        problem = _workspace_problem(root, gate)
        if problem:
            raise GateConfigError(f"{root} cannot be a workspace: it {problem}")
    if set(policy) != _POLICY_KEYS:
        raise GateConfigError("the policy does not match the contract")
    if not approvers:
        raise GateConfigError("name at least one approver, who can review code")
    if not receipt_key.path:
        raise GateConfigError("the receipt key must be a file")
    encoded: dict[str, str] = {}
    for approver_id, key in approvers.items():
        validate_approver_id(approver_id)
        encoded[approver_id] = public_key_to_b64(load_public_key(key))
    return {
        "config_id": "ainir.shell.gate." + secrets.token_hex(8),
        "created_at": _now(),
        "workspaces": roots,
        "gate_dir": gate,
        "receipt_key_path": os.path.abspath(receipt_key.path),
        "receipt_key_id": receipt_key.key_id,
        "approvers": encoded,
        "policy": json.loads(json.dumps(dict(policy))),
    }


def _document_hash(document: Mapping[str, Any]) -> str:
    return sha256_json({key: value for key, value in document.items() if key != "signature"})


def sign_gate_config(config: Mapping[str, Any], *, approver_id: str, key: SigningKey) -> dict[str, Any]:
    if set(config) != _CONFIG_KEYS:
        raise GateConfigError("the configuration does not match the contract")
    document: dict[str, Any] = {
        "kind": GATE_CONFIG_KIND,
        "version": GATE_CONFIG_CONTRACT,
        "config": json.loads(json.dumps(dict(config))),
        "config_sha256": sha256_json(dict(config)),
        "signed_by": validate_approver_id(approver_id),
        "signed_at": _now(),
    }
    document["signature"] = sign_digest(key, artifact_kind=GATE_CONFIG_KIND, digest=_document_hash(document))
    return document


def write_gate_config(path: str | Path, document: Mapping[str, Any]) -> Path:
    target = Path(path)
    _write_private(target, document)
    return target


@dataclass(frozen=True)
class GateConfig:
    path: Path
    config: Mapping[str, Any]
    config_sha256: str
    signer_id: str

    @property
    def gate_dir(self) -> Path:
        return Path(str(self.config["gate_dir"]))

    @property
    def policy(self) -> Mapping[str, Any]:
        return self.config["policy"]

    @property
    def workspaces(self) -> list[str]:
        return list(self.config["workspaces"])

    @property
    def summary(self) -> dict[str, Any]:
        return {"config_id": self.config["config_id"], "config_sha256": self.config_sha256, "signed_by": self.signer_id}

    def trusted_approvers(self) -> dict[str, str]:
        return _trusted_key_ids(self.config["approvers"])

    def receipt_key(self) -> SigningKey:
        path = str(self.config["receipt_key_path"])
        problems = private_path_problems(path, label="receipt key", secret=True)
        if problems:
            raise GateConfigError("; ".join(problems))
        try:
            key = load_signing_key(path)
        except SigningError as exc:
            raise GateConfigError(str(exc)) from exc
        if key.key_id != self.config["receipt_key_id"]:
            raise GateConfigError("the receipt key is not the one the configuration names")
        return key

    def workspace_for(self, *candidates: str | None) -> str | None:
        """The listed workspace that holds the first candidate that is in one."""

        for candidate in candidates:
            if not candidate:
                continue
            real = os.path.realpath(candidate)
            inside = [root for root in self.workspaces if real == root or real.startswith(root.rstrip(os.sep) + os.sep)]
            if inside:
                return max(inside, key=len)
        return None


def load_gate_config(path: str | Path, trust_file: str | Path) -> GateConfig:
    """Load a configuration, or raise with the first reason not to trust it."""

    source = Path(path)
    try:
        signers = load_trust_file(trust_file)
    except MCPProxyConfigError as exc:
        raise GateConfigError(str(exc)) from exc
    problems = private_path_problems(source, label="gate configuration")
    if problems:
        raise GateConfigError("; ".join(problems))
    try:
        document = json.loads(source.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise GateConfigError(f"cannot read {source}: {exc}") from exc
    if not isinstance(document, Mapping) or set(document) != _DOCUMENT_KEYS:
        raise GateConfigError("the configuration is not signed or has unknown fields")
    if document["kind"] != GATE_CONFIG_KIND or document["version"] != GATE_CONFIG_CONTRACT:
        raise GateConfigError("this is not an AiNIR shell gate configuration")
    config = document["config"]
    if not isinstance(config, Mapping) or set(config) != _CONFIG_KEYS or set(config.get("policy") or {}) != _POLICY_KEYS:
        raise GateConfigError("the configuration body does not match the contract")
    if sha256_json(dict(config)) != document["config_sha256"]:
        raise GateConfigError("the configuration was edited after it was signed")
    trusted = _trusted_key_ids(signers)
    checked = verify_signature_block(document["signature"], artifact_kind=GATE_CONFIG_KIND, digest=_document_hash(document), trusted_keys=set(trusted))
    if checked["status"] != "valid":
        raise GateConfigError(f"the configuration signature is not trusted: {checked['reason']}")
    if trusted.get(str(checked["key_id"])) != document["signed_by"]:
        raise GateConfigError("the configuration names a different signer than the key that signed it")
    problems = ensure_private_dir(str(config["gate_dir"]), label="gate folder")
    if problems:
        raise GateConfigError("; ".join(problems))
    return GateConfig(source, dict(config), str(document["config_sha256"]), str(document["signed_by"]))


__all__ = [
    "CONFIG_NAME", "DEFAULT_NETWORK_HOSTS", "GATE_CONFIG_CONTRACT", "GATE_CONFIG_KIND", "GateConfig", "GateConfigError",
    "build_gate_config", "build_policy", "default_gate_dir", "key_id_for", "load_gate_config", "sign_gate_config", "write_gate_config",
]
