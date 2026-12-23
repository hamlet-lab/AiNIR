"""A person's review of a skill folder, signed and bound to its content.

The gate opens a review when it refuses to run a skill's code.  The person
reads the files and answers with ``ainir shell review approve``, signing with
an approver key whose passphrase the agent does not know.  The signature
covers the hash of every file in the folder: change one byte and the approval
no longer applies.

An approval does not say the code is safe.  It lets the code run *in the
box*.  Someone who is fooled by a script that poses as a config check still
only lets it see the workspace, without a network.
"""
from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
from typing import Any, Mapping

from ..canonical import sha256_json
from ..mcp_approvals import _atomic_write_json, validate_approver_id
from ..signing import SigningKey, sign_digest, verify_signature_block
from .trees import SkillTreeError, digest_of, list_tree

APPROVAL_KIND = "AiNIRShellCodeApproval"
APPROVAL_CONTRACT = "ainir.shell-code-approval.v1"
_APPROVAL_KEYS = frozenset({
    "kind", "version", "skill_name", "tree_sha256", "file_count", "workspace", "approver_id", "decided_at", "note",
    "record_sha256", "signature",
})
_ID = re.compile(r"^[0-9a-f]{16}$")


class ReviewError(ValueError):
    """A review cannot be opened, shown or answered."""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


def review_id(tree_sha256: str) -> str:
    return tree_sha256.removeprefix("sha256:")[:16]


def _record_hash(record: Mapping[str, Any]) -> str:
    return sha256_json({key: value for key, value in record.items() if key not in ("record_sha256", "signature")})


class ReviewStore:
    def __init__(self, gate_dir: str | Path, trusted_approvers: Mapping[str, str]) -> None:
        self.base = Path(gate_dir) / "reviews"
        self.trusted_approvers = dict(trusted_approvers)

    def _file(self, kind: str, identifier: str) -> Path:
        if not _ID.match(identifier):
            raise ReviewError(f"not a review id: {identifier!r}")
        folder = self.base / kind
        folder.mkdir(parents=True, exist_ok=True, mode=0o700)
        return folder / f"{identifier}.json"

    # -- opening --

    def open(self, root: str, command: str) -> str | None:
        """Record that this folder needs a review.  Returns the review id."""

        try:
            files = list_tree(root)
        except (SkillTreeError, OSError):
            return None
        digest = digest_of(files)
        identifier = review_id(digest)
        path = self._file("requests", identifier)
        if not path.exists():
            _atomic_write_json(path, {
                "review_id": identifier, "root": root, "tree_sha256": digest, "file_count": len(files),
                "first_command": command[:2000], "opened_at": _now(),
            }, exclusive=False)
        return identifier

    def list(self) -> list[dict[str, Any]]:
        folder = self.base / "requests"
        found = []
        for path in sorted(folder.glob("*.json")) if folder.is_dir() else []:
            try:
                item = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                continue
            item["approved"] = self.find(str(item.get("tree_sha256"))) is not None
            found.append(item)
        return found

    def request(self, identifier: str) -> dict[str, Any]:
        path = self._file("requests", identifier)
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            raise ReviewError(f"there is no open review {identifier}") from exc

    # -- answering --

    def approve(self, identifier: str, *, approver_id: str, key: SigningKey, workspace: str = "read", note: str | None = None) -> dict[str, Any]:
        if workspace not in ("read", "write"):
            raise ReviewError("workspace access is 'read' or 'write'")
        request = self.request(identifier)
        files = list_tree(str(request["root"]))
        digest = digest_of(files)
        if digest != request["tree_sha256"]:
            raise ReviewError("the folder changed since this review was opened; look at the new review")
        record: dict[str, Any] = {
            "kind": APPROVAL_KIND,
            "version": APPROVAL_CONTRACT,
            "skill_name": os.path.basename(str(request["root"]).rstrip("/\\")),
            "tree_sha256": digest,
            "file_count": len(files),
            "workspace": workspace,
            "approver_id": validate_approver_id(approver_id),
            "decided_at": _now(),
            "note": note,
        }
        record["record_sha256"] = _record_hash(record)
        record["signature"] = sign_digest(key, artifact_kind=APPROVAL_KIND, digest=record["record_sha256"])
        if verify_approval(record, self.trusted_approvers) is not None:
            raise ReviewError("this key is not one of the approvers in the gate's signed configuration")
        _atomic_write_json(self._file("approvals", identifier), record, exclusive=False)
        return record

    def revoke(self, identifier: str) -> bool:
        path = self._file("approvals", identifier)
        if not path.exists():
            return False
        path.unlink()
        return True

    # -- looking up --

    def find(self, tree_sha256: str) -> dict[str, Any] | None:
        """The valid approval for exactly this content, or ``None``."""

        try:
            record = json.loads(self._file("approvals", review_id(tree_sha256)).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        if verify_approval(record, self.trusted_approvers) is not None or record["tree_sha256"] != tree_sha256:
            return None
        return record


def verify_approval(record: Any, trusted_approvers: Mapping[str, str] | None) -> str | None:
    """``None`` when the approval holds; otherwise why it does not."""

    if not isinstance(record, Mapping) or set(record) != _APPROVAL_KEYS:
        return "the approval has missing or unknown fields"
    if record["kind"] != APPROVAL_KIND or record["version"] != APPROVAL_CONTRACT or record["workspace"] not in ("read", "write"):
        return "this is not an AiNIR code approval"
    if _record_hash(record) != record["record_sha256"]:
        return "the approval was edited"
    keys = None if trusted_approvers is None else set(trusted_approvers)
    checked = verify_signature_block(record["signature"], artifact_kind=APPROVAL_KIND, digest=record["record_sha256"], trusted_keys=keys)
    if checked["status"] != "valid":
        return f"approval signature: {checked['reason']}"
    if trusted_approvers is not None and trusted_approvers.get(str(checked["key_id"])) != record["approver_id"]:
        return "the approval names a different person than the key that signed it"
    return None


def describe_tree(root: str) -> list[dict[str, Any]]:
    """What a reviewer should see first: every file, and how readable it is.

    These are measurements, not a verdict.  A line of 40,000 characters in a
    script is where a hidden payload lives, and it is also what a minified
    library looks like; the reviewer decides.
    """

    described = []
    for item in list_tree(root):
        data = Path(root, *item["path"].split("/")).read_bytes()
        entry = dict(item)
        try:
            text = data.decode("utf-8")
            entry["text"] = "\0" not in text
            entry["longest_line"] = max((len(line) for line in text.splitlines()), default=0)
        except UnicodeDecodeError:
            entry["text"] = False
            entry["longest_line"] = None
        entry["bundled_dependency"] = bool({"node_modules", "site-packages", "vendor", "vendored"} & set(item["path"].split("/")[:-1]))
        described.append(entry)
    return described


__all__ = ["APPROVAL_CONTRACT", "APPROVAL_KIND", "ReviewError", "ReviewStore", "describe_tree", "review_id", "verify_approval"]
