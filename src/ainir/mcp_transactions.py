"""File-snapshot transactions the MCP proxy prepares before a write.

AiNIR's preflight refuses a tool whose approved contract says
``transaction_required`` unless the host has *prepared* a transaction for that
exact call, and, when the contract also says ``rollback_required``, a rollback
plan.  The proxy only claims what it can actually do:

* **Workspace files.**  Before forwarding a call that writes or deletes
  ``workspace_path`` resources, the proxy copies each target file (or records
  that it does not exist yet) into a private transaction directory.  The copy
  list is the rollback plan; its hash goes into the host context and the
  receipt.  ``ainir mcp transactions rollback`` puts the files back.
* **Anything else** (an e-mail address, a URL, an opaque id) cannot be rolled
  back by the proxy.  For a contract that needs a rollback, no transaction is
  prepared and the call is refused.  For a contract that needs a transaction
  but no rollback (outbound effects such as sending), the proxy prepares a
  transaction record with ``rollback_available: false``: the call is staged,
  bound to its envelope, and forwarded at most once.

This is a snapshot, not an atomic transaction: it restores the named files to
their state just before the call.  It does not capture changes the server
makes to files the call did not name.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
from typing import Any, Mapping

from .winacl import make_private
from .canonical import sha256_json

TRANSACTION_KIND = "AiNIRMCPProxyTransaction"
TRANSACTION_CONTRACT = "ainir.mcp-proxy-transaction.v1"
MANIFEST_NAME = "transaction.json"
MAX_SNAPSHOT_BYTES = 64 * 1024 * 1024
_SNAPSHOT_ID_RE = re.compile(r"^ainir\.mcp\.transaction\.[0-9a-f]{20}\.[0-9a-f]{8}$")
_READ_PERMISSIONS = frozenset({"read"})


class MCPTransactionError(ValueError):
    """Raised when a transaction cannot be prepared or rolled back."""


@dataclass(frozen=True)
class TransactionPlan:
    """What the proxy would snapshot for one call (no files touched yet)."""

    rollback_available: bool
    targets: tuple[str, ...]
    reason: str | None = None


def transaction_id_for(envelope_sha256: str) -> str:
    # Must match the id AiNIR's host context derives from the envelope hash.
    return "ainir.mcp.transaction." + str(envelope_sha256).removeprefix("sha256:")[:20]


def _file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1 << 20), b""):
            digest.update(chunk)
    return "sha256:" + digest.hexdigest()


def _inside(root: str, candidate: str) -> bool:
    try:
        return os.path.commonpath([root, candidate]) == root
    except ValueError:
        return False


def plan_transaction(
    envelope: Mapping[str, Any],
    *,
    rollback_required: bool,
    workspace_root: str | None,
) -> TransactionPlan:
    """Decide whether the proxy can prepare a transaction for this call."""

    writes = [
        item for item in envelope.get("requested_resources", []) or []
        if isinstance(item, Mapping) and item.get("permission") not in _READ_PERMISSIONS
    ]
    if not rollback_required:
        return TransactionPlan(False, ())
    if not writes:
        return TransactionPlan(False, (), "the tool needs a rollback plan but names no resource it changes")
    targets: list[str] = []
    for item in writes:
        if item.get("resource_type") != "workspace_path":
            return TransactionPlan(False, (), f"the proxy cannot roll back changes to a {item.get('resource_type')} resource")
        if workspace_root is None:
            return TransactionPlan(False, (), "rolling back workspace files needs --workspace-root")
        if item.get("status") != "normalized" or not isinstance(item.get("normalized_value"), str):
            return TransactionPlan(False, (), "a resource argument is invalid")
        real_root = os.path.realpath(workspace_root)
        candidate = os.path.realpath(os.path.join(real_root, item["normalized_value"]))
        if not _inside(real_root, candidate):
            return TransactionPlan(False, (), "a resource leaves the workspace")
        if os.path.isdir(candidate):
            return TransactionPlan(False, (), "the proxy snapshots files, not whole directories")
        targets.append(item["normalized_value"])
    return TransactionPlan(True, tuple(sorted(set(targets))))


def _manifest_projection(manifest: Mapping[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in manifest.items() if key != "rollback_plan_sha256"}


class TransactionStore:
    """Private directory of prepared transactions and their file snapshots."""

    def __init__(self, directory: str | Path) -> None:
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.directory, 0o700)
            make_private(self.directory)
        except OSError:  # pragma: no cover - best effort
            pass

    def _dir(self, snapshot_id: str) -> Path:
        if not isinstance(snapshot_id, str) or not _SNAPSHOT_ID_RE.fullmatch(snapshot_id):
            raise MCPTransactionError(f"not a transaction snapshot id: {snapshot_id!r}")
        return self.directory / snapshot_id

    def prepare(
        self,
        envelope: Mapping[str, Any],
        plan: TransactionPlan,
        *,
        workspace_root: str | None,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Snapshot the plan's targets and write the manifest."""

        envelope_hash = str(envelope.get("envelope_sha256"))
        transaction_id = transaction_id_for(envelope_hash)
        # MCP clients restart JSON-RPC ids in every session, so the same call can
        # produce the same envelope again later: each snapshot gets its own id.
        snapshot_id = f"{transaction_id}.{secrets.token_hex(4)}"
        target_dir = self._dir(snapshot_id)
        target_dir.mkdir(mode=0o700)
        entries: list[dict[str, Any]] = []
        total = 0
        try:
            if plan.rollback_available:
                assert workspace_root is not None
                real_root = os.path.realpath(workspace_root)
                for index, relative in enumerate(plan.targets):
                    source = Path(os.path.realpath(os.path.join(real_root, relative)))
                    if not _inside(real_root, str(source)):
                        raise MCPTransactionError("a resource leaves the workspace")
                    if source.is_dir():
                        raise MCPTransactionError("the proxy snapshots files, not whole directories")
                    if source.is_file():
                        total += source.stat().st_size
                        if total > MAX_SNAPSHOT_BYTES:
                            raise MCPTransactionError("the files to snapshot are larger than the proxy's snapshot limit")
                        backup = f"file-{index}"
                        shutil.copy2(source, target_dir / backup)
                        entries.append({"path": relative, "existed": True, "sha256": _file_sha256(source), "backup": backup})
                    else:
                        entries.append({"path": relative, "existed": False, "sha256": None, "backup": None})
            manifest: dict[str, Any] = {
                "kind": TRANSACTION_KIND,
                "version": TRANSACTION_CONTRACT,
                "transaction_id": transaction_id,
                "snapshot_id": snapshot_id,
                "status": "prepared",
                "envelope_sha256": envelope_hash,
                "requested_resources_sha256": envelope.get("requested_resources_sha256"),
                "tool_name": envelope.get("tool_name"),
                "prepared_at": (now or datetime.now(timezone.utc)).isoformat(timespec="seconds").replace("+00:00", "Z"),
                "workspace_root_sha256": sha256_json(os.path.realpath(workspace_root)) if workspace_root else None,
                "rollback_available": plan.rollback_available,
                "entries": entries,
            }
            manifest["rollback_plan_sha256"] = sha256_json(_manifest_projection(manifest)) if plan.rollback_available else None
            (target_dir / MANIFEST_NAME).write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        except BaseException:
            shutil.rmtree(target_dir, ignore_errors=True)
            raise
        return manifest

    def discard(self, snapshot_id: str) -> None:
        shutil.rmtree(self._dir(snapshot_id), ignore_errors=True)

    def load(self, snapshot_id: str) -> dict[str, Any]:
        path = self._dir(snapshot_id) / MANIFEST_NAME
        try:
            manifest = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise MCPTransactionError(f"cannot read transaction {snapshot_id}: {exc}") from exc
        if manifest.get("kind") != TRANSACTION_KIND or manifest.get("snapshot_id") != snapshot_id:
            raise MCPTransactionError(f"{path} is not the manifest of {snapshot_id}")
        if manifest.get("rollback_available") and sha256_json(_manifest_projection(manifest)) != manifest.get("rollback_plan_sha256"):
            raise MCPTransactionError(f"transaction {snapshot_id} fails its rollback-plan hash (it was edited)")
        return manifest

    def list(self) -> list[dict[str, Any]]:
        items = []
        for path in sorted(self.directory.glob("ainir.mcp.transaction.*")):
            try:
                items.append(self.load(path.name))
            except MCPTransactionError as exc:
                items.append({"snapshot_id": path.name, "error": str(exc)})
        return items

    def rollback(self, snapshot_id: str, workspace_root: str) -> dict[str, Any]:
        """Restore every file in the plan to its state before the call."""

        manifest = self.load(snapshot_id)
        if not manifest.get("rollback_available"):
            raise MCPTransactionError(f"transaction {snapshot_id} has no rollback plan (its effect cannot be undone by the proxy)")
        real_root = os.path.realpath(workspace_root)
        if sha256_json(real_root) != manifest.get("workspace_root_sha256"):
            raise MCPTransactionError("that is not the workspace this transaction was prepared in")
        target_dir = self._dir(snapshot_id)
        restored: list[dict[str, Any]] = []
        for entry in manifest.get("entries", []):
            destination = Path(os.path.realpath(os.path.join(real_root, str(entry.get("path")))))
            if not _inside(real_root, str(destination)):
                raise MCPTransactionError("a snapshot entry leaves the workspace")
            if entry.get("existed"):
                backup = target_dir / str(entry.get("backup"))
                if _file_sha256(backup) != entry.get("sha256"):
                    raise MCPTransactionError(f"the snapshot of {entry.get('path')} is damaged")
                destination.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(backup, destination)
                restored.append({"path": entry.get("path"), "action": "restored"})
            elif destination.is_file():
                destination.unlink()
                restored.append({"path": entry.get("path"), "action": "removed"})
            else:
                restored.append({"path": entry.get("path"), "action": "unchanged"})
        return {"snapshot_id": snapshot_id, "transaction_id": manifest.get("transaction_id"), "tool_name": manifest.get("tool_name"), "files": restored}


__all__ = [
    "MCPTransactionError",
    "TRANSACTION_CONTRACT",
    "TRANSACTION_KIND",
    "TransactionPlan",
    "TransactionStore",
    "plan_transaction",
    "transaction_id_for",
]
