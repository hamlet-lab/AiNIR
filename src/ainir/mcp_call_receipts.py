"""Signed, hash-chained receipts for MCP ``tools/call`` decisions.

The MCP proxy writes one receipt per decision, whether the call was forwarded
or refused.  Each receipt:

* carries the full envelope, host context and assessment the decision was
  computed from, so it can be **replayed** against the approved profile;
* is **self-hashed** (``receipt_sha256``) and **signed** with Ed25519, so an
  edited or forged receipt fails verification;
* links to the previous receipt (``previous_receipt_sha256``) and carries a
  ``sequence`` number, so deleting, reordering or inserting receipts in the log
  is detected.

Receipts contain the call arguments.  Keep the receipt directory private.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import threading
from typing import Any, Iterable, Mapping

from .winacl import make_private
from .canonical import canonical_json, sha256_json
from .contracts import (
    MCP_CALL_RECEIPT_CONTRACT,
    MCP_CALL_RECEIPT_KIND,
    MCP_RESULT_RECEIPT_CONTRACT,
    MCP_RESULT_RECEIPT_KIND,
)
from .mcp_tool_call import (
    LoadedMCPToolCallProfile,
    MCPToolCallError,
    assess_mcp_tool_call,
    mcp_tool_call_assessment_projection,
)
from .filelock import exclusive_lock, read_last_line
from .signing import SigningKey, sign_digest, verify_signature_block

RECEIPT_LOG_NAME = "mcp_call_receipts.jsonl"
MCP_CALL_DECISIONS = frozenset({"passed", "refused", "review_required", "invalid"})
_RECEIPT_KEYS = frozenset({
    "kind", "version", "receipt_id", "sequence", "issued_at", "decision", "forwarded", "reason",
    "failed_checks", "error", "transport", "proxy_binding", "profile", "request", "envelope",
    "host_context", "assessment", "previous_receipt_sha256", "production_runtime_ready",
    "receipt_sha256", "signature", "human_review", "proxy_transaction", "proxy_config",
})
_RESULT_RECEIPT_KEYS = frozenset({
    "kind", "version", "receipt_id", "sequence", "issued_at", "call_receipt_id", "call_receipt_sha256",
    "request", "inspection", "previous_receipt_sha256", "production_runtime_ready", "receipt_sha256",
    "signature",
})
RESULT_ACTIONS = frozenset({"delivered", "redacted", "withheld"})
RESULT_METHODS = frozenset({"tools/call", "resources/read", "prompts/get"})
PROXY_CONFIG_MODES = frozenset({"signed", "unsigned", "refused"})
HUMAN_REVIEW_STATUSES = frozenset({
    "pending", "approved", "denied", "wait_timed_out", "cancelled", "expired", "used", "invalid",
})


class MCPCallReceiptError(ValueError):
    """Raised when a receipt log cannot be read or extended safely."""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def receipt_body_hash(receipt: Mapping[str, Any]) -> str:
    return sha256_json({key: value for key, value in receipt.items() if key not in {"receipt_sha256", "signature"}})


def build_mcp_call_receipt(
    *,
    sequence: int,
    previous_receipt_sha256: str | None,
    decision: str,
    forwarded: bool,
    reason: str,
    failed_checks: Iterable[str],
    error: str | None,
    transport: Mapping[str, Any],
    proxy_binding: Mapping[str, Any],
    profile: Mapping[str, Any],
    request: Mapping[str, Any],
    envelope: Mapping[str, Any] | None,
    host_context: Mapping[str, Any] | None,
    assessment: Mapping[str, Any] | None,
    signing_key: SigningKey | None,
    issued_at: str | None = None,
    human_review: Mapping[str, Any] | None = None,
    proxy_transaction: Mapping[str, Any] | None = None,
    proxy_config: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    if decision not in MCP_CALL_DECISIONS:
        raise MCPCallReceiptError(f"unsupported decision {decision!r}")
    if proxy_config is not None and proxy_config.get("mode") not in PROXY_CONFIG_MODES:
        raise MCPCallReceiptError(f"unsupported proxy config mode {proxy_config.get('mode')!r}")
    if human_review is not None and human_review.get("status") not in HUMAN_REVIEW_STATUSES:
        raise MCPCallReceiptError(f"unsupported human review status {human_review.get('status')!r}")
    human_approved = human_review is not None and human_review.get("status") == "approved"
    if forwarded and not (decision == "passed" or (decision == "review_required" and human_approved)):
        raise MCPCallReceiptError("only a passed decision, or a review_required decision a person approved, may be forwarded")
    receipt: dict[str, Any] = {
        "kind": MCP_CALL_RECEIPT_KIND,
        "version": MCP_CALL_RECEIPT_CONTRACT,
        "sequence": sequence,
        "issued_at": issued_at or _now(),
        "decision": decision,
        "forwarded": forwarded,
        "reason": reason,
        "failed_checks": sorted(set(failed_checks)),
        "error": error,
        "transport": dict(transport),
        "proxy_binding": dict(proxy_binding),
        "profile": dict(profile),
        "request": dict(request),
        "envelope": None if envelope is None else json.loads(canonical_json(envelope)),
        "host_context": None if host_context is None else json.loads(canonical_json(host_context)),
        "assessment": None if assessment is None else json.loads(canonical_json(assessment)),
        "human_review": None if human_review is None else json.loads(canonical_json(human_review)),
        "proxy_transaction": None if proxy_transaction is None else json.loads(canonical_json(proxy_transaction)),
        "proxy_config": None if proxy_config is None else json.loads(canonical_json(proxy_config)),
        "previous_receipt_sha256": previous_receipt_sha256,
        "production_runtime_ready": False,
    }
    digest = receipt_body_hash(receipt)
    receipt["receipt_id"] = "ainir.mcp.receipt." + digest.removeprefix("sha256:")[:20]
    # receipt_id is derived from the body without itself; rehash with it bound.
    digest = receipt_body_hash(receipt)
    receipt["receipt_sha256"] = digest
    if signing_key is not None:
        receipt["signature"] = sign_digest(signing_key, artifact_kind=MCP_CALL_RECEIPT_KIND, digest=digest)
    return receipt


def build_mcp_result_receipt(
    *,
    sequence: int,
    previous_receipt_sha256: str | None,
    request: Mapping[str, Any],
    inspection: Mapping[str, Any],
    call_receipt: Mapping[str, Any] | None,
    signing_key: SigningKey | None,
    issued_at: str | None = None,
) -> dict[str, Any]:
    """A receipt for what came back from the server: hashes and check names, never the content."""

    if inspection.get("action") not in RESULT_ACTIONS:
        raise MCPCallReceiptError(f"unsupported result action {inspection.get('action')!r}")
    if request.get("method") not in RESULT_METHODS:
        raise MCPCallReceiptError(f"unsupported result method {request.get('method')!r}")
    if request.get("method") == "tools/call" and (call_receipt is None or call_receipt.get("forwarded") is not True):
        raise MCPCallReceiptError("a tool result needs the receipt of the forwarded call it answers")
    receipt: dict[str, Any] = {
        "kind": MCP_RESULT_RECEIPT_KIND,
        "version": MCP_RESULT_RECEIPT_CONTRACT,
        "sequence": sequence,
        "issued_at": issued_at or _now(),
        "call_receipt_id": None if call_receipt is None else call_receipt.get("receipt_id"),
        "call_receipt_sha256": None if call_receipt is None else call_receipt.get("receipt_sha256"),
        "request": json.loads(canonical_json(request)),
        "inspection": json.loads(canonical_json(inspection)),
        "previous_receipt_sha256": previous_receipt_sha256,
        "production_runtime_ready": False,
    }
    digest = receipt_body_hash(receipt)
    receipt["receipt_id"] = "ainir.mcp.result." + digest.removeprefix("sha256:")[:20]
    digest = receipt_body_hash(receipt)
    receipt["receipt_sha256"] = digest
    if signing_key is not None:
        receipt["signature"] = sign_digest(signing_key, artifact_kind=MCP_RESULT_RECEIPT_KIND, digest=digest)
    return receipt


class MCPCallReceiptLog:
    """Append-only JSONL receipt log that continues the hash chain across runs."""

    def __init__(self, directory: str | Path, signing_key: SigningKey | None) -> None:
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.directory, 0o700)
            make_private(self.directory)
        except OSError:  # pragma: no cover - best effort
            pass
        self.path = self.directory / RECEIPT_LOG_NAME
        self.lock_path = self.directory / (RECEIPT_LOG_NAME + ".lock")
        self.signing_key = signing_key
        self._lock = threading.Lock()
        with exclusive_lock(self.lock_path):
            self._sequence, self._previous = self._tail()

    def _tail(self) -> tuple[int, str | None]:
        last = read_last_line(self.path)
        if last is None:
            return 0, None
        try:
            receipt = json.loads(last)
        except json.JSONDecodeError as exc:
            raise MCPCallReceiptError(f"last line of {self.path} is not JSON; refusing to extend a damaged receipt chain") from exc
        if not isinstance(receipt, Mapping) or receipt_body_hash(receipt) != receipt.get("receipt_sha256") or not isinstance(receipt.get("sequence"), int):
            raise MCPCallReceiptError(f"last receipt in {self.path} fails its self-hash; refusing to extend a damaged receipt chain")
        return int(receipt["sequence"]), str(receipt["receipt_sha256"])

    def append(self, **fields: Any) -> dict[str, Any]:
        """Append a call receipt."""

        return self._append(build_mcp_call_receipt, fields)

    def append_result(self, **fields: Any) -> dict[str, Any]:
        """Append a result receipt (see :func:`build_mcp_result_receipt`)."""

        return self._append(build_mcp_result_receipt, fields)

    def _append(self, builder: Any, fields: Mapping[str, Any]) -> dict[str, Any]:
        # Another process (a second proxy on the same receipt directory) may
        # have appended since we last looked: take the cross-process lock and
        # continue from the chain's real tail, never from a cached one.
        with self._lock, exclusive_lock(self.lock_path):
            self._sequence, self._previous = self._tail()
            receipt = builder(
                sequence=self._sequence + 1,
                previous_receipt_sha256=self._previous,
                signing_key=self.signing_key,
                **fields,
            )
            line = canonical_json(receipt) + "\n"
            fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
            try:
                os.write(fd, line.encode("utf-8"))
                os.fsync(fd)
            finally:
                os.close(fd)
            self._sequence = receipt["sequence"]
            self._previous = receipt["receipt_sha256"]
            return receipt


def _resolve_log_path(path: str | Path) -> Path:
    source = Path(path)
    return source / RECEIPT_LOG_NAME if source.is_dir() else source


def load_mcp_call_receipts(path: str | Path) -> list[Any]:
    source = _resolve_log_path(path)
    try:
        text = source.read_text(encoding="utf-8")
    except OSError as exc:
        raise MCPCallReceiptError(f"cannot read receipt log {source}: {exc}") from exc
    receipts: list[Any] = []
    for number, line in enumerate(text.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            receipts.append(json.loads(line))
        except json.JSONDecodeError:
            receipts.append({"__unparseable_line__": number})
    return receipts


def load_mcp_call_decisions(path: str | Path) -> list[dict[str, Any]]:
    """Only the call receipts (decisions) of a log, without result receipts."""

    return [item for item in load_mcp_call_receipts(path) if isinstance(item, dict) and item.get("kind") == MCP_CALL_RECEIPT_KIND]


def load_mcp_result_receipts(path: str | Path) -> list[dict[str, Any]]:
    """Only the result receipts of a log."""

    return [item for item in load_mcp_call_receipts(path) if isinstance(item, dict) and item.get("kind") == MCP_RESULT_RECEIPT_KIND]


@dataclass(frozen=True)
class MCPCallReceiptLogReport:
    overall_status: str
    log_path: str
    receipt_count: int
    decisions: Mapping[str, int]
    signer_key_ids: tuple[str, ...]
    failures: tuple[dict[str, Any], ...] = field(default_factory=tuple)
    unsigned_count: int = 0
    result_actions: Mapping[str, int] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {
            "overall_status": self.overall_status,
            "log_path": self.log_path,
            "receipt_count": self.receipt_count,
            "decisions": dict(self.decisions),
            "result_actions": dict(self.result_actions),
            "signer_key_ids": list(self.signer_key_ids),
            "unsigned_count": self.unsigned_count,
            "failures": [dict(item) for item in self.failures],
        }


def _check_human_review(receipt: Mapping[str, Any], trusted_approvers: Mapping[str, str] | None) -> list[tuple[str, Any]]:
    """Problems with a forwarded call that a person approved."""

    from .mcp_approvals import call_binding, verify_approval_decision

    problems: list[tuple[str, Any]] = []
    review = receipt.get("human_review")
    if not isinstance(review, Mapping):
        return [("human_review.object", "missing")]
    record = review.get("decision_record")
    ok, reason = verify_approval_decision(record, trusted_approvers=trusted_approvers)
    if not ok:
        problems.append(("human_review.decision_record", reason))
        return problems
    assert isinstance(record, Mapping)
    if record.get("decision") != "approved":
        problems.append(("human_review.decision", record.get("decision")))
    for key in ("request_id", "request_sha256", "call_binding_sha256"):
        if record.get(key) != review.get(key):
            problems.append((f"human_review.{key}", {"review": review.get(key), "decision_record": record.get(key)}))
    if record.get("approver_id") != review.get("approver_id"):
        problems.append(("human_review.approver_id", {"review": review.get("approver_id"), "decision_record": record.get("approver_id")}))
    envelope = receipt.get("envelope")
    if isinstance(envelope, Mapping):
        computed = sha256_json(call_binding(envelope, receipt.get("profile") or {}, receipt.get("proxy_binding") or {}))
        if computed != review.get("call_binding_sha256"):
            problems.append(("human_review.call_binding", {"approved": review.get("call_binding_sha256"), "forwarded_call": computed}))
    else:
        problems.append(("human_review.envelope", "a forwarded call must carry its envelope"))
    consent = (receipt.get("host_context") or {}).get("consent") or {}
    if consent.get("decision") != "approved":
        problems.append(("human_review.consent", consent.get("decision")))
    assessment = receipt.get("assessment") or {}
    failed = [item.get("check") for item in assessment.get("checks", []) if isinstance(item, Mapping) and item.get("status") != "passed"]
    if failed:
        problems.append(("human_review.assessment_clean", failed))
    return problems


def verify_mcp_call_receipt_log(
    path: str | Path,
    *,
    trusted_keys: set[str] | None = None,
    require_signature: bool = True,
    trusted_approvers: Mapping[str, str] | None = None,
    require_signed_config: bool = False,
) -> MCPCallReceiptLogReport:
    """Verify every receipt's self-hash, signature, chain link and consistency.

    ``trusted_approvers`` (``{key_id: approver_id}``) additionally pins who may
    have approved forwarded ``review_required`` calls.
    """

    source = _resolve_log_path(path)
    receipts = load_mcp_call_receipts(source)
    failures: list[dict[str, Any]] = []
    decisions: dict[str, int] = {}
    signers: set[str] = set()
    unsigned = 0
    previous_hash: str | None = None
    previous_sequence: int | None = None
    used_approvals: set[str] = set()
    result_actions: dict[str, int] = {}
    forwarded_calls: dict[str, tuple[Any, Any]] = {}
    answered_calls: set[str] = set()

    def fail(index: int, receipt: Any, check: str, detail: Any) -> None:
        receipt_id = receipt.get("receipt_id") if isinstance(receipt, Mapping) else None
        failures.append({"index": index, "receipt_id": receipt_id, "check": check, "detail": detail})

    for index, receipt in enumerate(receipts):
        if not isinstance(receipt, Mapping) or "__unparseable_line__" in receipt:
            fail(index, receipt, "receipt.json", "line is not a JSON object")
            previous_hash, previous_sequence = None, None
            continue
        if receipt.get("kind") == MCP_RESULT_RECEIPT_KIND:
            digest = receipt_body_hash(receipt)
            for check, detail in _result_receipt_problems(receipt, index, digest, previous_hash, previous_sequence, forwarded_calls, answered_calls):
                fail(index, receipt, check, detail)
            action = str((receipt.get("inspection") or {}).get("action")) if isinstance(receipt.get("inspection"), Mapping) else "?"
            result_actions[action] = result_actions.get(action, 0) + 1
            block = receipt.get("signature")
            if block is None:
                unsigned += 1
                if require_signature or trusted_keys is not None:
                    fail(index, receipt, "signature.present", "receipt is unsigned")
            else:
                result = verify_signature_block(block, artifact_kind=MCP_RESULT_RECEIPT_KIND, digest=digest, trusted_keys=trusted_keys)
                if result.get("key_id"):
                    signers.add(str(result["key_id"]))
                if result["status"] != "valid":
                    fail(index, receipt, "signature.valid", result.get("reason"))
            previous_hash = receipt.get("receipt_sha256") if isinstance(receipt.get("receipt_sha256"), str) else None
            previous_sequence = receipt.get("sequence") if isinstance(receipt.get("sequence"), int) else None
            continue
        unknown = sorted(set(receipt) - _RECEIPT_KEYS)
        if unknown:
            fail(index, receipt, "receipt.unknown_fields", unknown)
        if receipt.get("kind") != MCP_CALL_RECEIPT_KIND or receipt.get("version") != MCP_CALL_RECEIPT_CONTRACT:
            fail(index, receipt, "receipt.contract", [receipt.get("kind"), receipt.get("version")])
        digest = receipt_body_hash(receipt)
        if digest != receipt.get("receipt_sha256"):
            fail(index, receipt, "receipt.self_hash", {"stored": receipt.get("receipt_sha256"), "computed": digest})
        expected_id = "ainir.mcp.receipt." + receipt_body_hash({k: v for k, v in receipt.items() if k != "receipt_id"}).removeprefix("sha256:")[:20]
        if receipt.get("receipt_id") != expected_id:
            fail(index, receipt, "receipt.id", {"stored": receipt.get("receipt_id"), "computed": expected_id})
        sequence = receipt.get("sequence")
        if index == 0:
            # A log always starts at the genesis receipt; a missing head means
            # receipts were cut from the front.
            if sequence != 1 or receipt.get("previous_receipt_sha256") is not None:
                fail(index, receipt, "chain.genesis", {"sequence": sequence, "previous_receipt_sha256": receipt.get("previous_receipt_sha256")})
        else:
            if receipt.get("previous_receipt_sha256") != previous_hash:
                fail(index, receipt, "chain.previous_receipt_sha256", {"expected": previous_hash, "actual": receipt.get("previous_receipt_sha256")})
            if not isinstance(sequence, int) or previous_sequence is None or sequence != previous_sequence + 1:
                fail(index, receipt, "chain.sequence", {"expected": None if previous_sequence is None else previous_sequence + 1, "actual": sequence})
        decision = receipt.get("decision")
        decisions[str(decision)] = decisions.get(str(decision), 0) + 1
        if decision not in MCP_CALL_DECISIONS:
            fail(index, receipt, "receipt.decision", decision)
        review = receipt.get("human_review")
        human_approved = isinstance(review, Mapping) and review.get("status") == "approved"
        if review is not None and (not isinstance(review, Mapping) or review.get("status") not in HUMAN_REVIEW_STATUSES):
            fail(index, receipt, "human_review.status", review.get("status") if isinstance(review, Mapping) else review)
        may_forward = decision == "passed" or (decision == "review_required" and human_approved)
        if receipt.get("forwarded") is not may_forward:
            fail(index, receipt, "receipt.forwarded", {"decision": decision, "forwarded": receipt.get("forwarded"), "human_review": review.get("status") if isinstance(review, Mapping) else None})
        if receipt.get("forwarded") is True and human_approved:
            for check, detail in _check_human_review(receipt, trusted_approvers):
                fail(index, receipt, check, detail)
            request_id = str(review.get("request_id"))
            if request_id in used_approvals:
                fail(index, receipt, "human_review.used_once", request_id)
            used_approvals.add(request_id)
        transaction = receipt.get("proxy_transaction")
        if transaction is not None:
            context_tx = (receipt.get("host_context") or {}).get("transaction") or {}
            if not isinstance(transaction, Mapping) or context_tx.get("transaction_id") != transaction.get("transaction_id") or context_tx.get("rollback_plan_sha256") != transaction.get("rollback_plan_sha256"):
                fail(index, receipt, "proxy_transaction.binding", "transaction does not match the host context")
        assessment = receipt.get("assessment")
        if isinstance(assessment, Mapping):
            recomputed = sha256_json(mcp_tool_call_assessment_projection(assessment))
            if recomputed != assessment.get("assessment_sha256"):
                fail(index, receipt, "assessment.self_hash", {"stored": assessment.get("assessment_sha256"), "computed": recomputed})
            if assessment.get("overall_status") != decision:
                fail(index, receipt, "assessment.decision", {"assessment": assessment.get("overall_status"), "receipt": decision})
        elif decision == "invalid":
            pass
        elif decision == "refused" and receipt.get("forwarded") is False and receipt.get("failed_checks") and all(
            str(check).startswith("proxy.") for check in receipt.get("failed_checks") or []
        ):
            pass  # refused by the proxy itself (configuration changed or start refused)
        else:
            fail(index, receipt, "assessment.present", "only an invalid decision, or a refusal by the proxy itself, may lack an assessment")
        config = receipt.get("proxy_config")
        if config is not None and (not isinstance(config, Mapping) or config.get("mode") not in PROXY_CONFIG_MODES):
            fail(index, receipt, "proxy_config.mode", config.get("mode") if isinstance(config, Mapping) else config)
        if require_signed_config and receipt.get("forwarded") is True and not (isinstance(config, Mapping) and config.get("mode") == "signed"):
            fail(index, receipt, "proxy_config.signed", "a call was forwarded without a signed proxy configuration")
        block = receipt.get("signature")
        if block is None:
            unsigned += 1
            if require_signature or trusted_keys is not None:
                fail(index, receipt, "signature.present", "receipt is unsigned")
        else:
            result = verify_signature_block(block, artifact_kind=MCP_CALL_RECEIPT_KIND, digest=digest, trusted_keys=trusted_keys)
            if result.get("key_id"):
                signers.add(str(result["key_id"]))
            if result["status"] != "valid":
                fail(index, receipt, "signature.valid", result.get("reason"))
        if receipt.get("forwarded") is True and isinstance(receipt.get("receipt_id"), str):
            forwarded_calls[str(receipt["receipt_id"])] = (receipt.get("receipt_sha256"), (receipt.get("request") or {}).get("tool_name"))
        previous_hash = receipt.get("receipt_sha256") if isinstance(receipt.get("receipt_sha256"), str) else None
        previous_sequence = sequence if isinstance(sequence, int) else None
    if not receipts:
        failures.append({"index": None, "receipt_id": None, "check": "log.empty", "detail": "no receipts"})
    return MCPCallReceiptLogReport(
        overall_status="passed" if not failures else "failed",
        log_path=str(source),
        receipt_count=len(receipts),
        decisions=decisions,
        signer_key_ids=tuple(sorted(signers)),
        failures=tuple(failures),
        unsigned_count=unsigned,
        result_actions=result_actions,
    )


def _result_receipt_problems(
    receipt: Mapping[str, Any],
    index: int,
    digest: str,
    previous_hash: str | None,
    previous_sequence: int | None,
    forwarded_calls: Mapping[str, tuple[Any, Any]],
    answered_calls: set[str],
) -> list[tuple[str, Any]]:
    problems: list[tuple[str, Any]] = []
    unknown = sorted(set(receipt) - _RESULT_RECEIPT_KEYS)
    if unknown:
        problems.append(("receipt.unknown_fields", unknown))
    if receipt.get("version") != MCP_RESULT_RECEIPT_CONTRACT:
        problems.append(("receipt.contract", [receipt.get("kind"), receipt.get("version")]))
    if digest != receipt.get("receipt_sha256"):
        problems.append(("receipt.self_hash", {"stored": receipt.get("receipt_sha256"), "computed": digest}))
    expected_id = "ainir.mcp.result." + receipt_body_hash({k: v for k, v in receipt.items() if k != "receipt_id"}).removeprefix("sha256:")[:20]
    if receipt.get("receipt_id") != expected_id:
        problems.append(("receipt.id", {"stored": receipt.get("receipt_id"), "computed": expected_id}))
    sequence = receipt.get("sequence")
    if index == 0:
        problems.append(("chain.genesis", "a log cannot start with a result receipt"))
    else:
        if receipt.get("previous_receipt_sha256") != previous_hash:
            problems.append(("chain.previous_receipt_sha256", {"expected": previous_hash, "actual": receipt.get("previous_receipt_sha256")}))
        if not isinstance(sequence, int) or previous_sequence is None or sequence != previous_sequence + 1:
            problems.append(("chain.sequence", {"expected": None if previous_sequence is None else previous_sequence + 1, "actual": sequence}))
    request = receipt.get("request") if isinstance(receipt.get("request"), Mapping) else {}
    inspection = receipt.get("inspection") if isinstance(receipt.get("inspection"), Mapping) else {}
    method = request.get("method")
    if method not in RESULT_METHODS:
        problems.append(("result.method", method))
    action = inspection.get("action")
    if action not in RESULT_ACTIONS:
        problems.append(("result.action", action))
    if inspection.get("trust") not in {"trusted", "untrusted"}:
        problems.append(("result.trust", inspection.get("trust")))
    checks = inspection.get("checks") if isinstance(inspection.get("checks"), list) else []
    failed = {str(item.get("check")) for item in checks if isinstance(item, Mapping) and item.get("status") == "failed"}
    if failed - {"result.credentials"} and action != "withheld":
        problems.append(("result.action_consistent", {"failed": sorted(failed), "action": action}))
    if failed == {"result.credentials"} and action not in {"redacted", "withheld"}:
        problems.append(("result.action_consistent", {"failed": sorted(failed), "action": action}))
    if not failed and action != "delivered":
        problems.append(("result.action_consistent", {"failed": [], "action": action}))
    if method == "tools/call":
        call_id = receipt.get("call_receipt_id")
        call = forwarded_calls.get(str(call_id))
        if call is None:
            problems.append(("result.call_receipt", f"{call_id} is not an earlier forwarded call in this log"))
        else:
            if call[0] != receipt.get("call_receipt_sha256"):
                problems.append(("result.call_receipt_sha256", {"expected": call[0], "actual": receipt.get("call_receipt_sha256")}))
            if call[1] != request.get("tool_name"):
                problems.append(("result.tool_name", {"call": call[1], "result": request.get("tool_name")}))
            if str(call_id) in answered_calls:
                problems.append(("result.answered_once", call_id))
            answered_calls.add(str(call_id))
    return problems


def untrusted_results_since(path: str | Path, since: datetime) -> list[tuple[str, str]]:
    """(receipt_id, issued_at) of untrusted results delivered at or after ``since``.

    Used by the proxy at start to remember that the session (which may span
    a proxy restart) has read content someone else may have written.  Reading
    a damaged line only ever adds caution, so this does not verify the chain.
    """

    source = _resolve_log_path(path)
    if not source.exists():
        return []
    found: list[tuple[str, str]] = []
    for receipt in load_mcp_call_receipts(source):
        if not isinstance(receipt, Mapping) or receipt.get("kind") != MCP_RESULT_RECEIPT_KIND:
            continue
        inspection = receipt.get("inspection") if isinstance(receipt.get("inspection"), Mapping) else {}
        if inspection.get("trust") != "untrusted" or inspection.get("action") == "withheld":
            continue
        issued = str(receipt.get("issued_at") or "")
        try:
            when = datetime.fromisoformat(issued.replace("Z", "+00:00"))
        except ValueError:
            continue
        if when >= since:
            found.append((str(receipt.get("receipt_id")), issued))
    return found


def replay_mcp_call_receipts(path: str | Path, profile: LoadedMCPToolCallProfile) -> dict[str, Any]:
    """Re-run the assessment of every receipt against ``profile``.

    Exact replay requires the profile the receipt was issued under (matched by
    ``profile_sha256``).  Under another profile the fresh decision is reported
    next to the historical one; the receipt itself is never changed.
    """

    receipts = load_mcp_call_receipts(path)
    profile_sha = profile.data.get("profile_sha256")
    results: list[dict[str, Any]] = []
    result_receipts = 0
    for receipt in receipts:
        if not isinstance(receipt, Mapping) or "__unparseable_line__" in receipt:
            results.append({"receipt_id": None, "status": "failed", "detail": "unparseable receipt"})
            continue
        if receipt.get("kind") == MCP_RESULT_RECEIPT_KIND:
            # Results are recorded by hash only; there is no decision to re-run.
            result_receipts += 1
            continue
        entry: dict[str, Any] = {
            "receipt_id": receipt.get("receipt_id"),
            "sequence": receipt.get("sequence"),
            "tool_name": (receipt.get("request") or {}).get("tool_name"),
            "historical_decision": receipt.get("decision"),
            "same_profile": (receipt.get("profile") or {}).get("profile_sha256") == profile_sha,
        }
        envelope = receipt.get("envelope")
        context = receipt.get("host_context")
        if not isinstance(envelope, Mapping) or not isinstance(context, Mapping):
            entry.update({"status": "not_replayable", "detail": "decision was made before an envelope could be built", "replayed_decision": None})
            results.append(entry)
            continue
        try:
            fresh = assess_mcp_tool_call(profile, envelope, context)
        except MCPToolCallError as exc:
            entry.update({"status": "failed", "detail": str(exc), "replayed_decision": None})
            results.append(entry)
            continue
        historical_hash = (receipt.get("assessment") or {}).get("assessment_sha256")
        entry["replayed_decision"] = fresh.get("overall_status")
        entry["assessment_reproduced"] = fresh.get("assessment_sha256") == historical_hash
        entry["decision_changed"] = fresh.get("overall_status") != receipt.get("decision")
        if entry["same_profile"]:
            entry["status"] = "passed" if entry["assessment_reproduced"] else "failed"
        else:
            entry["status"] = "decision_changed" if entry["decision_changed"] else "passed_under_other_profile"
        results.append(entry)
    failed = [item for item in results if item["status"] == "failed"]
    return {
        "overall_status": "failed" if failed or not results else "passed",
        "profile_id": profile.profile_id,
        "profile_sha256": profile_sha,
        "receipt_count": len(results),
        "result_receipt_count": result_receipts,
        "results": results,
        "execution_performed": False,
    }


__all__ = [
    "HUMAN_REVIEW_STATUSES",
    "MCPCallReceiptError",
    "MCPCallReceiptLog",
    "MCPCallReceiptLogReport",
    "RECEIPT_LOG_NAME",
    "build_mcp_call_receipt",
    "build_mcp_result_receipt",
    "load_mcp_call_decisions",
    "load_mcp_result_receipts",
    "untrusted_results_since",
    "load_mcp_call_receipts",
    "receipt_body_hash",
    "replay_mcp_call_receipts",
    "verify_mcp_call_receipt_log",
]
