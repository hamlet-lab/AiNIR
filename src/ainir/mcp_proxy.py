"""Drop-in stdio MCP proxy that puts AiNIR in front of an MCP server.

An MCP client normally launches a server with a command such as
``npx some-mcp-server``.  To put AiNIR in front of it, the client launches
``ainir mcp proxy --profile <approved profile> -- npx some-mcp-server``
instead.  Nothing else changes for the client or the server.

For every ``tools/call`` the proxy:

1. takes the tool's descriptor as the upstream server advertised it in
   ``tools/list`` (fetching it itself if the client has not listed tools);
2. runs AiNIR's existing preflight (``build_mcp_tool_call_envelope``,
   ``build_mcp_host_context``, ``assess_mcp_tool_call``) against the reviewed
   profile from ``ainir mcp draft`` / ``ainir mcp approve``;
3. forwards the call unchanged only when the assessment is ``passed``, and
   otherwise answers the client with an MCP error that says why;
4. appends a signed, hash-chained receipt for the decision either way.  If the
   receipt cannot be written the call is refused (fail closed).

Every other message passes through unchanged.

What the proxy asserts as the host, and why:

* **Server binding.**  The proxy launched the upstream process itself, so it
  treats that process as the server the operator named (``--server-id`` /
  ``--server-origin``, defaulting to the single binding in the profile).
* **Capability grants.**  The reviewer's approval is the grant: a tool gets
  exactly the capabilities its approved contract names.
* **Consent.**  A tool the reviewer marked ``allow`` is consented for every
  call.  A ``review_required`` tool needs a person per call.  When the proxy
  is started with ``--approver``, such a call waits while the proxy writes an
  approval request to a private store; a person answers out of band with
  ``ainir mcp approvals approve|deny``, signing with their own passphrase-
  protected key (see ``mcp_approvals``).  The approval is bound to that exact
  call and used once.  Without an approver those calls are refused.
* **Transactions.**  For tools whose contract requires a transaction the
  proxy prepares only what it can honour: a snapshot of the workspace files
  the call changes (with a rollback plan), or, for effects that need no
  rollback, a staged one-time record.  Anything else is refused (see
  ``mcp_transactions``).
* **Workspace paths.**  Resolved against ``--workspace-root`` (symlinks
  included) and refused if they leave it.  Without a root, workspace-path
  tools are refused because the proxy cannot resolve them.

AiNIR still executes nothing: the upstream server does the work.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import hashlib
import itertools
import json
import os
from pathlib import Path
import queue
import subprocess
import sys
import threading
import time
from typing import Any, BinaryIO, Callable, Mapping, Sequence, TextIO

from .canonical import sha256_json
from .mcp_approvals import (
    DEFAULT_APPROVAL_TTL_SECONDS,
    DEFAULT_APPROVAL_WAIT_SECONDS,
    ApprovalGate,
    ApprovalStatus,
    ApprovalStore,
    MCPApprovalError,
    call_binding,
    parse_trusted_approvers,
)
from .mcp_call_receipts import MCPCallReceiptLog
from .mcp_proxy_config import (
    REFUSALS_DIRNAME,
    ConfigWatch,
    TrustedProxyConfig,
    unsigned_config_summary,
)
from .mcp_tool_call import (
    LoadedMCPToolCallProfile,
    MCPToolCallError,
    assess_mcp_tool_call,
    build_mcp_host_context,
    build_mcp_tool_call_envelope,
    load_mcp_tool_call_profile,
    validate_mcp_tool_call_profile,
)
from .mcp_transactions import (
    MCPTransactionError,
    TransactionPlan,
    TransactionStore,
    plan_transaction,
)
from .signing import SigningKey

PROXY_HOST_ID = "ainir.mcp-proxy"
PROXY_SCHEMA_VALIDATOR_ID = "ainir.proxy.bounded-json-schema.v1"
REFUSAL_ERROR_CODE = -32001
REFUSAL_FORMATS = ("jsonrpc-error", "tool-result")
CONSENT_WINDOW_SECONDS = 60
PROGRESS_INTERVAL_SECONDS = 10.0
_INTERNAL_ID_PREFIX = "ainir-proxy-"

_CHECK_EXPLANATIONS: tuple[tuple[str, str], ...] = (
    ("profile.tool_known", "the tool is not in the approved profile"),
    ("tool.descriptor_sha256", "the server's description of this tool changed since it was approved"),
    ("tool.input_schema_sha256", "the tool's input schema changed since it was approved"),
    ("tool.output_schema_sha256", "the tool's output schema changed since it was approved"),
    ("protocol.supported", "the negotiated MCP protocol version is not in the approved profile"),
    ("arguments.sensitive_paths", "the arguments contain a credential-like value"),
    ("resources.normalized", "a resource argument is invalid (for example a path that escapes the workspace)"),
    ("host.resource_resolution.status", "a resource could not be resolved inside the workspace"),
    ("host.resource_resolution.symlinks", "workspace paths cannot be resolved (start the proxy with --workspace-root)"),
    ("host.transaction.present", "the tool requires a prepared transaction, which the proxy cannot provide"),
    ("host.server.id", "the upstream server is not the server the tool was approved for"),
    ("host.server.origin", "the upstream server is not the server the tool was approved for"),
    ("host.schema_validation.status", "the arguments do not match the tool's input schema"),
    ("arguments.size", "the arguments are larger than the approved limit"),
    ("task.not_requested", "task-based execution is not allowed"),
)


class MCPProxyError(ValueError):
    """Raised when the proxy cannot start safely."""


@dataclass(frozen=True)
class ProxyBinding:
    server_id: str
    server_origin: str
    authorization_audience: str
    actor_id: str = "ainir.proxy.operator"
    workspace_root: str | None = None


@dataclass(frozen=True)
class ProxyDecision:
    decision: str
    forwarded: bool
    reason: str
    failed_checks: tuple[str, ...]
    receipt: Mapping[str, Any]
    assessment: Mapping[str, Any] | None = None
    error: str | None = None
    # Set when the call waits for a person: the approval request to watch.
    pending_request_id: str | None = None
    human_review: Mapping[str, Any] | None = None


@dataclass(frozen=True)
class _Preflight:
    tool_name: str | None
    request_summary: dict[str, Any]
    envelope: dict[str, Any] | None
    context: dict[str, Any] | None
    assessment: dict[str, Any] | None
    error: str | None
    decision: str
    failed: tuple[str, ...]


@dataclass(frozen=True)
class _Route:
    """What a person and/or a transaction could add to make a call pass."""

    needs_consent: bool
    needs_transaction: bool
    plan: TransactionPlan | None
    blocked: str | None


def _utc_now() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def resolve_profile_path(source: str | Path) -> Path:
    path = Path(source)
    return path / "profile.yaml" if path.is_dir() else path


def load_approval_record(profile: LoadedMCPToolCallProfile) -> dict[str, Any] | None:
    """Load ``approval.json`` beside the profile and check it binds this profile."""

    from .mcp_drafting import mcp_profile_approval_projection

    path = profile.root / "approval.json"
    if not path.exists():
        return None
    try:
        record = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise MCPProxyError(f"cannot read approval record {path}: {exc}") from exc
    if not isinstance(record, dict):
        raise MCPProxyError(f"approval record {path} is not an object")
    if sha256_json(mcp_profile_approval_projection(record)) != record.get("approval_sha256"):
        raise MCPProxyError(f"approval record {path} fails its self-hash")
    if record.get("profile_sha256") != profile.data.get("profile_sha256"):
        raise MCPProxyError(f"approval record {path} was made for a different profile")
    return record


def default_binding(profile: LoadedMCPToolCallProfile) -> tuple[str, str, str] | None:
    bindings = {
        (str(tool.get("server_id")), str(tool.get("server_origin")), str(tool.get("authorization_audience")))
        for tool in profile.data.get("tools", []) or []
        if isinstance(tool, Mapping)
    }
    return next(iter(bindings)) if len(bindings) == 1 else None


class MCPProxyPolicy:
    """Decides one ``tools/call`` and records a receipt.  No I/O to the client.

    A call goes one of four ways:

    * it passes preflight as-is and is forwarded;
    * it fails only because the approved contract needs a prepared transaction:
      the proxy prepares one it can honour (a file snapshot, or a staged
      no-rollback record for outbound effects), re-assesses and forwards;
    * it fails only because the contract needs a person (``review_required``),
      possibly plus a transaction: the proxy opens an approval request and the
      call waits (see ``StdioMCPProxy``) until a trusted approver decides;
    * anything else is refused.
    """

    def __init__(
        self,
        profile: LoadedMCPToolCallProfile,
        binding: ProxyBinding,
        receipts: MCPCallReceiptLog,
        *,
        approval: Mapping[str, Any] | None = None,
        upstream_command: Sequence[str] = (),
        clock: Callable[[], datetime] = _utc_now,
        approvals: ApprovalGate | None = None,
        transactions: TransactionStore | None = None,
        config_summary: Mapping[str, Any] | None = None,
        config_watch: ConfigWatch | None = None,
    ) -> None:
        report = validate_mcp_tool_call_profile(profile)
        if not report.valid:
            failed = [item["check"] for item in report.checks if item.get("status") != "passed"]
            raise MCPProxyError(f"profile {profile.path} failed validation: {failed[:5]}")
        self.profile = profile
        self.binding = binding
        self.receipts = receipts
        self.approval = approval
        self.clock = clock
        self.approvals = approvals
        self.transactions = transactions
        self.config_summary = dict(config_summary) if config_summary is not None else unsigned_config_summary()
        self.config_watch = config_watch
        # Filled by build_proxy_policy: what a restart picked up from the store.
        self.resume_report: dict[str, list[str]] = {"resumed": [], "ignored": []}
        self.tools = {str(tool.get("name")): tool for tool in profile.data.get("tools", []) or [] if isinstance(tool, Mapping)}
        workspace_hash = None
        if binding.workspace_root is not None:
            workspace_hash = sha256_json(os.path.realpath(binding.workspace_root))
        self._transport = {"kind": "stdio", "upstream_command_sha256": sha256_json(list(upstream_command))}
        consent_basis = "approved_profile_allow_decisions"
        if approvals is not None:
            consent_basis += "+signed_human_approval"
        self._proxy_binding = {
            "host_id": PROXY_HOST_ID,
            "server_id": binding.server_id,
            "server_origin": binding.server_origin,
            "authorization_audience": binding.authorization_audience,
            "actor_id": binding.actor_id,
            "workspace_root_sha256": workspace_hash,
            "consent_basis": consent_basis,
        }
        self._profile_summary = {
            "profile_id": profile.profile_id,
            "profile_sha256": profile.data.get("profile_sha256"),
            "profile_file_sha256": profile.raw_sha256,
            "approval_id": approval.get("approval_id") if approval else None,
            "approval_sha256": approval.get("approval_sha256") if approval else None,
            "reviewer_id": approval.get("reviewer_id") if approval else None,
        }

    # -- host observations -------------------------------------------------

    def _resolve_resources(self, envelope: Mapping[str, Any]) -> tuple[str, bool]:
        resources = [item for item in envelope.get("requested_resources", []) or [] if isinstance(item, Mapping)]
        workspace = [item for item in resources if item.get("resource_type") == "workspace_path"]
        root = self.binding.workspace_root
        # Symlink resolution is only impossible when workspace paths exist and no root was given.
        can_resolve = root is not None or not workspace
        if any(item.get("status") != "normalized" for item in resources):
            return "failed", can_resolve
        if not workspace:
            return "passed", True
        if root is None:
            return "failed", False
        real_root = os.path.realpath(root)
        for item in workspace:
            candidate = os.path.realpath(os.path.join(real_root, str(item.get("normalized_value"))))
            try:
                inside = os.path.commonpath([real_root, candidate]) == real_root
            except ValueError:
                inside = False
            if not inside:
                return "failed", True
        return "passed", True

    def _host_context(
        self,
        envelope: Mapping[str, Any],
        now: datetime,
        *,
        human_consent: bool = False,
        transaction: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        tool = self.tools.get(str(envelope.get("tool_name"))) or {}
        schema_failed = any(
            isinstance(item, Mapping) and str(item.get("rule", "")).startswith("MCP004")
            for item in envelope.get("normalization_findings", []) or []
        )
        resolution_status, symlinks_resolved = self._resolve_resources(envelope)
        # Consent comes from the reviewer's ``allow`` decision, or for a
        # ``review_required`` tool from a person's signed approval of this call.
        consent = "approved" if tool.get("decision_mode") == "allow" or human_consent else "not_requested"
        return build_mcp_host_context(
            envelope=envelope,
            host_id=PROXY_HOST_ID,
            actor_id=self.binding.actor_id,
            evaluation_time=now,
            server_id=self.binding.server_id,
            server_origin=self.binding.server_origin,
            authorization_audience=self.binding.authorization_audience,
            authenticated=True,
            schema_validator_id=PROXY_SCHEMA_VALIDATOR_ID,
            schema_validation_status="failed" if schema_failed else "passed",
            capability_grants=list(tool.get("capabilities", []) or []),
            resource_scope_ids=[f"proxy:{self.profile.profile_id}"],
            resource_resolution_status=resolution_status,
            symlinks_resolved=symlinks_resolved,
            consent_decision=consent,
            consent_issued_at=now,
            consent_valid_until=now + timedelta(seconds=CONSENT_WINDOW_SECONDS),
            transaction_status="prepared" if transaction is not None else None,
            rollback_available=None if transaction is None else bool(transaction.get("rollback_available")),
            rollback_plan_sha256=None if transaction is None else transaction.get("rollback_plan_sha256"),
        )

    # -- preflight ---------------------------------------------------------

    def _preflight(
        self,
        request: Mapping[str, Any],
        descriptor: Mapping[str, Any] | None,
        protocol_version: str | None,
        *,
        human_consent: bool = False,
        transaction: Mapping[str, Any] | None = None,
    ) -> _Preflight:
        params = request.get("params") if isinstance(request.get("params"), Mapping) else {}
        tool_name = params.get("name") if isinstance(params.get("name"), str) else None
        request_summary = {
            "jsonrpc_id": request.get("id") if isinstance(request.get("id"), (str, int)) and not isinstance(request.get("id"), bool) else None,
            "tool_name": tool_name,
            "request_sha256": sha256_json(request),
        }
        envelope: dict[str, Any] | None = None
        context: dict[str, Any] | None = None
        assessment: dict[str, Any] | None = None
        error: str | None = None
        now = self.clock()
        try:
            if descriptor is None:
                raise MCPToolCallError("the upstream server does not advertise this tool in tools/list")
            transport = {
                "protocol_version": protocol_version or "unknown",
                # stdio has no HTTP header layer: the observed method and name
                # are the JSON-RPC message's own.
                "method_header": "tools/call" if protocol_version == "2026-07-28" else None,
                "name_header": tool_name if protocol_version == "2026-07-28" else None,
            }
            envelope = build_mcp_tool_call_envelope(self.profile, descriptor, request, transport)
            context = self._host_context(envelope, now, human_consent=human_consent, transaction=transaction)
            assessment = assess_mcp_tool_call(self.profile, envelope, context)
        except MCPToolCallError as exc:
            error = str(exc)
            context = None
            assessment = None
        if assessment is not None:
            decision = str(assessment.get("overall_status"))
            failed = tuple(sorted(item["check"] for item in assessment.get("checks", []) if item.get("status") != "passed"))
        else:
            decision, failed = "invalid", ()
        return _Preflight(tool_name, request_summary, envelope, context, assessment, error, decision, failed)

    def _route(self, pre: _Preflight) -> _Route | None:
        """Return how the call could still pass, or None when it cannot."""

        if pre.assessment is None or pre.envelope is None or not pre.failed:
            return None
        tool = self.tools.get(pre.tool_name or "") or {}
        fixable: set[str] = set()
        if tool.get("decision_mode") == "review_required":
            fixable.add("host.consent.decision")
        if tool.get("transaction_required") is True:
            fixable.add("host.transaction.present")
        if not set(pre.failed) <= fixable:
            return None
        needs_consent = "host.consent.decision" in pre.failed
        needs_transaction = "host.transaction.present" in pre.failed
        plan: TransactionPlan | None = None
        blocked: str | None = None
        if needs_transaction:
            if self.transactions is None:
                blocked = "the tool requires a prepared transaction, and transactions are turned off (--no-transactions)"
            else:
                plan = plan_transaction(
                    pre.envelope,
                    rollback_required=tool.get("rollback_required") is True,
                    workspace_root=self.binding.workspace_root,
                )
                if plan.reason is not None:
                    blocked = f"the tool requires a prepared transaction with a rollback plan, and {plan.reason}"
        if blocked is None and needs_consent and self.approvals is None:
            blocked = (
                "the tool is review_required, so each call needs a person's approval, "
                "and the proxy was started without approvers (they are named in a signed configuration: --config)"
            )
        return _Route(needs_consent, needs_transaction, plan, blocked)

    # -- reasons and receipts ------------------------------------------------

    def _reason(self, decision: str, tool_name: str | None, failed: Sequence[str], error: str | None) -> str:
        label = f"'{tool_name}'" if tool_name else "this call"
        if decision == "passed":
            return f"{label} passed AiNIR preflight under the approved profile"
        if error is not None:
            return f"{label} could not be assessed: {error}"
        tool = self.tools.get(tool_name or "") or {}
        reasons: list[str] = []
        for check, text in _CHECK_EXPLANATIONS:
            if check in failed and text not in reasons:
                reasons.append(text)
        if tool.get("decision_mode") == "review_required" and "host.consent.decision" in failed:
            reasons.append("the tool is review_required, so each call needs a person's review")
        if not reasons:
            reasons.append("failed checks: " + ", ".join(failed[:6]))
        return f"{label} refused: " + "; ".join(reasons)

    def _record(
        self,
        pre: _Preflight,
        *,
        forwarded: bool,
        reason: str | None = None,
        human_review: Mapping[str, Any] | None = None,
        transaction: Mapping[str, Any] | None = None,
        pending_request_id: str | None = None,
    ) -> ProxyDecision:
        text = reason or self._reason(pre.decision, pre.tool_name, pre.failed, pre.error)
        receipt = self.receipts.append(
            decision=pre.decision,
            forwarded=forwarded,
            reason=text,
            failed_checks=pre.failed,
            error=pre.error,
            transport=self._transport,
            proxy_binding=self._proxy_binding,
            profile=self._profile_summary,
            request=pre.request_summary,
            envelope=pre.envelope if pre.assessment is not None else None,
            host_context=pre.context,
            assessment=pre.assessment,
            human_review=human_review,
            proxy_transaction=None if transaction is None else _transaction_summary(transaction),
            proxy_config=self.config_summary,
        )
        return ProxyDecision(
            pre.decision, forwarded, text, pre.failed, receipt, pre.assessment, pre.error,
            pending_request_id=pending_request_id, human_review=human_review,
        )

    def _config_refusal(self, pre: _Preflight, human_review: Mapping[str, Any] | None = None) -> ProxyDecision | None:
        """Refuse every call once the signed configuration or a pinned file changed."""

        if self.config_watch is None:
            return None
        why = self.config_watch.changed()
        if why is None:
            return None
        label = f"'{pre.tool_name}'" if pre.tool_name else "this call"
        text = f"{label} refused: the signed proxy configuration no longer holds ({why}); restart the proxy with a newly signed configuration"
        receipt = self.receipts.append(
            decision="refused",
            forwarded=False,
            reason=text,
            failed_checks=["proxy.config_unchanged"],
            error=None,
            transport=self._transport,
            proxy_binding=self._proxy_binding,
            profile=self._profile_summary,
            request=pre.request_summary,
            envelope=pre.envelope,
            host_context=None,
            assessment=None,
            human_review=human_review,
            proxy_config=self.config_summary,
        )
        return ProxyDecision("refused", False, text, ("proxy.config_unchanged",), receipt, None, None, human_review=human_review)

    def _call_binding(self, envelope: Mapping[str, Any]) -> dict[str, Any]:
        return call_binding(envelope, self._profile_summary, self._proxy_binding)

    def _display(self, pre: _Preflight, route: _Route) -> dict[str, Any]:
        assert pre.envelope is not None
        tool = self.tools.get(pre.tool_name or "") or {}
        if not route.needs_transaction:
            undo = "no transaction needed"
        elif route.plan is not None and route.plan.rollback_available:
            undo = "the proxy snapshots these files before the call; 'ainir mcp transactions rollback' restores them"
        else:
            undo = "the proxy cannot undo this effect"
        return {
            "tool_name": pre.tool_name,
            "arguments": pre.envelope.get("arguments"),
            "resources": [
                {"permission": item.get("permission"), "resource_type": item.get("resource_type"), "value": item.get("normalized_value")}
                for item in pre.envelope.get("requested_resources", []) or []
                if isinstance(item, Mapping)
            ],
            "risk_class": tool.get("risk_class"),
            "effects": sorted(set(tool.get("effects", []) or [])),
            "capabilities": sorted(set(tool.get("capabilities", []) or [])),
            "server_id": self.binding.server_id,
            "profile_id": self.profile.profile_id,
            "undo": undo,
        }

    @staticmethod
    def _review(status: str, request: Mapping[str, Any], record: Mapping[str, Any] | None = None) -> dict[str, Any]:
        return {
            "status": status,
            "request_id": request.get("request_id"),
            "request_sha256": request.get("request_sha256"),
            "call_binding_sha256": request.get("call_binding_sha256"),
            "expires_at": request.get("expires_at"),
            "approver_id": record.get("approver_id") if record else None,
            "decided_at": record.get("decided_at") if record else None,
            "decision_record": dict(record) if record else None,
        }

    # -- decision ----------------------------------------------------------

    def decide(self, request: Mapping[str, Any], descriptor: Mapping[str, Any] | None, protocol_version: str | None) -> ProxyDecision:
        """Decide a call now.  May return a pending decision (see ``resolve``)."""

        pre = self._preflight(request, descriptor, protocol_version)
        refused = self._config_refusal(pre)
        if refused is not None:
            return refused
        if pre.decision == "passed":
            return self._record(pre, forwarded=True)
        route = self._route(pre)
        if route is None:
            return self._record(pre, forwarded=False)
        label = f"'{pre.tool_name}'"
        if route.blocked is not None:
            return self._record(pre, forwarded=False, reason=f"{label} refused: {route.blocked}")
        if not route.needs_consent:
            return self._complete(request, descriptor, protocol_version, pre)
        assert self.approvals is not None and pre.envelope is not None
        binding = self._call_binding(pre.envelope)
        approval_request, created = self.approvals.find_or_open(binding, self._display(pre, route), self.clock())
        request_id = str(approval_request["request_id"])
        status = self.approvals.status(request_id, self.clock())
        if status.status == "approved":
            return self._complete(request, descriptor, protocol_version, pre, status)
        if status.status == "denied":
            return self._record(
                pre, forwarded=False,
                reason=f"{label} refused: {status.reason} (approval request {request_id})",
                human_review=self._review("denied", approval_request, status.decision),
            )
        what = "opened" if created else "still open"
        return self._record(
            pre, forwarded=False,
            reason=f"{label} is waiting for a person's approval (request {request_id} {what}; run 'ainir mcp approvals show {request_id}')",
            human_review=self._review("pending", approval_request),
            pending_request_id=request_id,
        )

    def resolve(
        self,
        request: Mapping[str, Any],
        descriptor: Mapping[str, Any] | None,
        protocol_version: str | None,
        request_id: str,
        wait_outcome: str,
    ) -> ProxyDecision:
        """Finish a call that waited for a person.

        ``wait_outcome`` is why the wait ended when nobody decided:
        ``wait_timed_out`` or ``cancelled``.
        """

        assert self.approvals is not None
        status = self.approvals.status(request_id, self.clock())
        pre = self._preflight(request, descriptor, protocol_version)
        if self.config_watch is not None and self.config_watch.changed() is not None:
            approval_request = status.request or {"request_id": request_id}
            refused = self._config_refusal(pre, self._review("invalid", approval_request, status.decision))
            assert refused is not None
            return refused
        if status.status == "approved":
            return self._complete(request, descriptor, protocol_version, pre, status)
        label = f"'{pre.tool_name}'"
        approval_request = status.request or {"request_id": request_id}
        if status.status in {"denied", "expired", "used", "invalid"}:
            review_status = status.status
            reason = f"{label} refused: approval request {request_id} {status.reason}"
        elif wait_outcome == "cancelled":
            review_status = "cancelled"
            reason = f"{label} was cancelled by the client while waiting for approval request {request_id}"
        else:
            review_status = "wait_timed_out"
            reason = (
                f"{label} refused for now: nobody approved request {request_id} in time. "
                f"A person can still approve it until {approval_request.get('expires_at')} with "
                f"'ainir mcp approvals approve {request_id}'; then repeat exactly the same call"
            )
        return self._record(pre, forwarded=False, reason=reason, human_review=self._review(review_status, approval_request, status.decision))

    def _complete(
        self,
        request: Mapping[str, Any],
        descriptor: Mapping[str, Any] | None,
        protocol_version: str | None,
        initial: _Preflight,
        approval: ApprovalStatus | None = None,
    ) -> ProxyDecision:
        """Add a person's consent and/or a transaction, re-assess, forward."""

        label = f"'{initial.tool_name}'"
        review: dict[str, Any] | None = None
        if approval is not None:
            assert approval.request is not None and approval.decision is not None
            review = self._review("approved", approval.request, approval.decision)
            # The call being forwarded must be the call that was approved.
            if initial.envelope is None or sha256_json(self._call_binding(initial.envelope)) != approval.request.get("call_binding_sha256"):
                refused = dict(review, status="invalid")
                return self._record(initial, forwarded=False, reason=f"{label} refused: approval request {approval.request_id} was for a different call", human_review=refused)
        consented = self._preflight(request, descriptor, protocol_version, human_consent=approval is not None)
        route = self._route(consented) if consented.failed else None
        transaction: dict[str, Any] | None = None
        final = consented
        if consented.failed:
            if route is None or route.needs_consent or route.blocked is not None or route.plan is None or consented.envelope is None:
                why = route.blocked if route is not None and route.blocked else None
                refused = None if review is None else dict(review, status="invalid")
                return self._record(consented, forwarded=False, reason=(f"{label} refused: {why}" if why else None), human_review=refused)
            assert self.transactions is not None
            try:
                transaction = self.transactions.prepare(consented.envelope, route.plan, workspace_root=self.binding.workspace_root, now=self.clock())
            except (MCPTransactionError, OSError) as exc:
                refused = None if review is None else dict(review, status="invalid")
                return self._record(consented, forwarded=False, reason=f"{label} refused: the transaction could not be prepared: {exc}", human_review=refused)
            final = self._preflight(request, descriptor, protocol_version, human_consent=approval is not None, transaction=transaction)
            if final.envelope is None or final.envelope.get("envelope_sha256") != transaction.get("envelope_sha256"):
                self.transactions.discard(str(transaction["snapshot_id"]))
                return self._record(final, forwarded=False, reason=f"{label} refused: the call changed while its transaction was prepared")
        if final.failed or final.decision not in {"passed", "review_required"}:
            if transaction is not None:
                self.transactions.discard(str(transaction["snapshot_id"]))  # type: ignore[union-attr]
            refused = None if review is None else dict(review, status="invalid")
            return self._record(final, forwarded=False, human_review=refused)
        if approval is not None:
            assert self.approvals is not None
            if not self.approvals.consume(approval.request_id, {"request_id": approval.request_id, "used_at": self.clock().isoformat(), "envelope_sha256": (final.envelope or {}).get("envelope_sha256")}):
                if transaction is not None:
                    self.transactions.discard(str(transaction["snapshot_id"]))  # type: ignore[union-attr]
                return self._record(initial, forwarded=False, reason=f"{label} refused: approval request {approval.request_id} was already used once", human_review=dict(review or {}, status="used"))
        if approval is None and final.decision != "passed":
            return self._record(final, forwarded=False)
        if approval is not None:
            reason = f"{label} approved by {approval.decision.get('approver_id') if approval.decision else '?'} (request {approval.request_id})"
        else:
            reason = f"{label} passed AiNIR preflight under the approved profile"
        if transaction is not None:
            reason += (
                f"; files snapshotted as {transaction['snapshot_id']}"
                if transaction.get("rollback_available")
                else "; staged as a one-time transaction (no rollback)"
            )
        return self._record(final, forwarded=True, reason=reason, human_review=review, transaction=transaction)


def _label(decision: ProxyDecision) -> str:
    """One word for the stderr log: what happened to the call."""

    if decision.pending_request_id is not None:
        return "waiting"
    status = (decision.human_review or {}).get("status")
    if decision.forwarded and status == "approved":
        return "approved"
    return decision.decision


def _transaction_summary(transaction: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "transaction_id": transaction.get("transaction_id"),
        "snapshot_id": transaction.get("snapshot_id"),
        "rollback_available": transaction.get("rollback_available"),
        "rollback_plan_sha256": transaction.get("rollback_plan_sha256"),
        "files": [entry.get("path") for entry in transaction.get("entries", []) or []],
    }


def refusal_response(request_id: Any, decision: ProxyDecision, refusal_format: str) -> dict[str, Any]:
    data: dict[str, Any] = {
        "ainir": {
            "decision": decision.decision,
            "failed_checks": list(decision.failed_checks),
            "receipt_id": decision.receipt.get("receipt_id"),
            "execution_performed": False,
        }
    }
    if decision.human_review is not None:
        data["ainir"]["approval"] = {
            "status": decision.human_review.get("status"),
            "request_id": decision.human_review.get("request_id"),
            "expires_at": decision.human_review.get("expires_at"),
        }
    message = f"AiNIR refused this tools/call: {decision.reason}"
    if refusal_format == "tool-result":
        return {
            "jsonrpc": "2.0",
            "id": request_id,
            "result": {"content": [{"type": "text", "text": message}], "isError": True, "_meta": data},
        }
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": REFUSAL_ERROR_CODE, "message": message, "data": data}}


@dataclass
class _ToolCache:
    tools: dict[str, dict[str, Any]] = field(default_factory=dict)
    fresh: bool = False


class StdioMCPProxy:
    """Relay newline-delimited JSON-RPC between a client and an upstream process."""

    def __init__(
        self,
        policy: MCPProxyPolicy,
        upstream_command: Sequence[str],
        *,
        client_in: BinaryIO | None = None,
        client_out: BinaryIO | None = None,
        log: TextIO | None = None,
        refusal_format: str = "jsonrpc-error",
        tools_list_timeout: float = 15.0,
        upstream_env: Mapping[str, str] | None = None,
    ) -> None:
        if not upstream_command:
            raise MCPProxyError("an upstream command is required after --")
        if refusal_format not in REFUSAL_FORMATS:
            raise MCPProxyError(f"refusal format must be one of {REFUSAL_FORMATS}")
        self.policy = policy
        self.upstream_command = list(upstream_command)
        self.client_in = client_in if client_in is not None else sys.stdin.buffer
        self.client_out = client_out if client_out is not None else sys.stdout.buffer
        self.log = log if log is not None else sys.stderr
        self.refusal_format = refusal_format
        self.tools_list_timeout = tools_list_timeout
        self.upstream_env = dict(upstream_env) if upstream_env is not None else None
        self._client_lock = threading.Lock()
        self._upstream_lock = threading.Lock()
        self._state_lock = threading.Lock()
        self._done = threading.Event()
        self._ids = itertools.count(1)
        self._internal: dict[str, "queue.Queue[dict[str, Any]]"] = {}
        self._pending_initialize: set[Any] = set()
        self._pending_tools_list: dict[Any, bool] = {}
        self._cache = _ToolCache()
        self._protocol_version: str | None = None
        self.proc: subprocess.Popen[bytes] | None = None
        # tools/call requests waiting for a person, keyed by client request id.
        self._waiting: dict[Any, threading.Event] = {}

    # -- plumbing ------------------------------------------------------------

    def _note(self, text: str) -> None:
        try:
            print(f"[ainir proxy] {text}", file=self.log, flush=True)
        except (OSError, ValueError):  # pragma: no cover - log closed
            pass

    @staticmethod
    def _key(value: Any) -> Any:
        return json.dumps(value, sort_keys=True)

    def _send_client(self, message: Mapping[str, Any] | bytes) -> None:
        data = message if isinstance(message, bytes) else json.dumps(message, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        with self._client_lock:
            self.client_out.write(data.rstrip(b"\r\n") + b"\n")
            self.client_out.flush()

    def _send_upstream(self, message: Mapping[str, Any] | bytes) -> None:
        assert self.proc is not None and self.proc.stdin is not None
        data = message if isinstance(message, bytes) else json.dumps(message, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        with self._upstream_lock:
            self.proc.stdin.write(data.rstrip(b"\r\n") + b"\n")
            self.proc.stdin.flush()

    # -- tools/list observation -------------------------------------------

    def _absorb_tools_page(self, result: Any, first_page: bool) -> None:
        tools = result.get("tools") if isinstance(result, Mapping) else None
        if not isinstance(tools, list):
            return
        with self._state_lock:
            if first_page:
                self._cache.tools = {}
            for tool in tools:
                if isinstance(tool, Mapping) and isinstance(tool.get("name"), str):
                    self._cache.tools[tool["name"]] = json.loads(json.dumps(tool))
            if not (isinstance(result, Mapping) and result.get("nextCursor")):
                self._cache.fresh = True

    def _fetch_tools(self) -> None:
        cursor: Any = None
        first = True
        while True:
            request_id = f"{_INTERNAL_ID_PREFIX}{next(self._ids)}"
            inbox: "queue.Queue[dict[str, Any]]" = queue.Queue()
            with self._state_lock:
                self._internal[request_id] = inbox
            params: dict[str, Any] = {"cursor": cursor} if cursor else {}
            self._send_upstream({"jsonrpc": "2.0", "id": request_id, "method": "tools/list", "params": params})
            try:
                response = inbox.get(timeout=self.tools_list_timeout)
            except queue.Empty:
                self._note("upstream did not answer tools/list in time")
                return
            finally:
                with self._state_lock:
                    self._internal.pop(request_id, None)
            result = response.get("result")
            if not isinstance(result, Mapping):
                return
            self._absorb_tools_page(result, first)
            first = False
            cursor = result.get("nextCursor")
            if not cursor:
                return

    def _descriptor_for(self, name: Any) -> Mapping[str, Any] | None:
        with self._state_lock:
            fresh = self._cache.fresh
            found = self._cache.tools.get(name) if isinstance(name, str) else None
        if found is None or not fresh:
            self._fetch_tools()
            with self._state_lock:
                found = self._cache.tools.get(name) if isinstance(name, str) else None
        return found

    # -- client -> upstream --------------------------------------------------

    def _handle_client(self, raw: bytes) -> None:
        try:
            message = json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError):
            self._send_client({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}})
            return
        if isinstance(message, list):
            self._send_client({"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "JSON-RPC batches are not supported by the AiNIR proxy"}})
            return
        if not isinstance(message, dict):
            self._send_client({"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "invalid request"}})
            return
        method = message.get("method")
        has_id = "id" in message
        if method == "tools/call":
            self._handle_tools_call(message, raw)
            return
        if method == "notifications/cancelled":
            params = message.get("params") if isinstance(message.get("params"), Mapping) else {}
            with self._state_lock:
                event = self._waiting.get(self._key(params.get("requestId")))
            if event is not None:
                # The request never reached upstream; stop waiting, send nothing.
                event.set()
                return
        if method == "initialize" and has_id:
            with self._state_lock:
                self._pending_initialize.add(self._key(message["id"]))
        elif method == "tools/list" and has_id:
            params = message.get("params") if isinstance(message.get("params"), Mapping) else {}
            with self._state_lock:
                self._pending_tools_list[self._key(message["id"])] = not params.get("cursor")
        self._send_upstream(raw)

    def _handle_tools_call(self, message: dict[str, Any], raw: bytes) -> None:
        params = message.get("params") if isinstance(message.get("params"), Mapping) else {}
        descriptor = self._descriptor_for(params.get("name"))
        try:
            decision = self.policy.decide(message, descriptor, self._protocol_version)
        except Exception as exc:  # fail closed: no receipt, no forward
            self._note(f"refusing tools/call because no receipt could be recorded: {exc}")
            if "id" in message:
                self._send_client({
                    "jsonrpc": "2.0",
                    "id": message.get("id"),
                    "error": {"code": REFUSAL_ERROR_CODE, "message": "AiNIR refused this tools/call: the decision receipt could not be recorded"},
                })
            return
        self._note(f"{_label(decision)}: {decision.reason} [{decision.receipt.get('receipt_id')}]")
        if decision.pending_request_id is not None and "id" in message:
            self._start_wait(message, raw, decision.pending_request_id)
            return
        self._finish(message, raw, decision)

    def _finish(self, message: Mapping[str, Any], raw: bytes, decision: ProxyDecision) -> None:
        if decision.forwarded:
            self._send_upstream(raw)
        elif "id" in message:
            self._send_client(refusal_response(message.get("id"), decision, self.refusal_format))

    # -- waiting for a person ----------------------------------------------

    def _start_wait(self, message: dict[str, Any], raw: bytes, approval_request_id: str) -> None:
        key = self._key(message.get("id"))
        cancelled = threading.Event()
        with self._state_lock:
            self._waiting[key] = cancelled
        thread = threading.Thread(
            target=self._await_approval,
            args=(message, raw, approval_request_id, key, cancelled),
            daemon=True,
            name=f"ainir-approval-{approval_request_id}",
        )
        thread.start()

    def _await_approval(
        self,
        message: dict[str, Any],
        raw: bytes,
        approval_request_id: str,
        key: Any,
        cancelled: threading.Event,
    ) -> None:
        """Hold the client's request open while a person decides.

        Most MCP clients give up on a request after about 60 seconds unless
        progress resets their timer, so the proxy holds it for at most
        ``approval_wait`` seconds (sending progress notifications when the
        client asked for them) and then refuses with the request id.  The
        approval request itself stays open until it expires, so the same call
        repeated later is forwarded once a person has approved it.
        """

        gate = self.policy.approvals
        assert gate is not None
        params = message.get("params") if isinstance(message.get("params"), Mapping) else {}
        meta = params.get("_meta") if isinstance(params.get("_meta"), Mapping) else {}
        progress_token = meta.get("progressToken")
        outcome = "wait_timed_out"
        try:
            deadline = time.monotonic() + gate.wait_seconds
            next_progress = time.monotonic()
            progress = 0
            while not self._done.is_set():
                if cancelled.is_set():
                    outcome = "cancelled"
                    break
                status = gate.status(approval_request_id, self.policy.clock())
                if status.status != "pending":
                    break
                now = time.monotonic()
                if now >= deadline:
                    break
                if progress_token is not None and now >= next_progress:
                    progress += 1
                    self._send_client({
                        "jsonrpc": "2.0",
                        "method": "notifications/progress",
                        "params": {
                            "progressToken": progress_token,
                            "progress": progress,
                            "message": f"waiting for a person to approve AiNIR request {approval_request_id}",
                        },
                    })
                    next_progress = now + PROGRESS_INTERVAL_SECONDS
                cancelled.wait(min(gate.poll_seconds, max(0.0, deadline - now)))
            if self._done.is_set():
                outcome = "cancelled"
            descriptor = self._descriptor_for(params.get("name"))
            decision = self.policy.resolve(message, descriptor, self._protocol_version, approval_request_id, outcome)
            self._note(f"{_label(decision)}: {decision.reason} [{decision.receipt.get('receipt_id')}]")
            if outcome == "cancelled" and not decision.forwarded:
                return
            self._finish(message, raw, decision)
        except Exception as exc:  # fail closed
            self._note(f"refusing tools/call after waiting: {exc}")
            if not cancelled.is_set():
                try:
                    self._send_client({
                        "jsonrpc": "2.0",
                        "id": message.get("id"),
                        "error": {"code": REFUSAL_ERROR_CODE, "message": "AiNIR refused this tools/call: the approval could not be resolved"},
                    })
                except (OSError, ValueError):
                    pass
        finally:
            with self._state_lock:
                self._waiting.pop(key, None)

    # -- upstream -> client --------------------------------------------------

    def _handle_upstream(self, raw: bytes) -> None:
        try:
            message = json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError):
            self._send_client(raw)
            return
        if isinstance(message, dict) and "method" not in message and "id" in message:
            identifier = message.get("id")
            if isinstance(identifier, str) and identifier.startswith(_INTERNAL_ID_PREFIX):
                with self._state_lock:
                    inbox = self._internal.get(identifier)
                if inbox is not None:
                    inbox.put(message)
                    return
            key = self._key(identifier)
            with self._state_lock:
                was_initialize = key in self._pending_initialize
                self._pending_initialize.discard(key)
                first_page = self._pending_tools_list.pop(key, None)
            result = message.get("result")
            if was_initialize and isinstance(result, Mapping) and isinstance(result.get("protocolVersion"), str):
                self._protocol_version = result["protocolVersion"]
            if first_page is not None:
                self._absorb_tools_page(result, first_page)
        elif isinstance(message, dict) and message.get("method") == "notifications/tools/list_changed":
            with self._state_lock:
                self._cache.fresh = False
        self._send_client(raw)

    # -- run -----------------------------------------------------------------

    def _pump(self, stream: BinaryIO, handler: Callable[[bytes], None], name: str) -> None:
        try:
            for raw in iter(stream.readline, b""):
                if raw.strip():
                    try:
                        handler(raw.strip())
                    except (BrokenPipeError, OSError, ValueError) as exc:
                        self._note(f"{name} relay stopped: {exc}")
                        break
        finally:
            self._done.set()

    def run(self) -> int:
        self.proc = subprocess.Popen(
            self.upstream_command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=None,
            env=self.upstream_env,
        )
        assert self.proc.stdout is not None
        threads = [
            threading.Thread(target=self._pump, args=(self.proc.stdout, self._handle_upstream, "upstream"), daemon=True),
            threading.Thread(target=self._pump, args=(self.client_in, self._handle_client, "client"), daemon=True),
        ]
        for thread in threads:
            thread.start()
        self._done.wait()
        try:
            if self.proc.stdin is not None:
                self.proc.stdin.close()
        except OSError:
            pass
        try:
            code = self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.terminate()
            try:
                code = self.proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.proc.kill()
                code = self.proc.wait()
        threads[0].join(timeout=2)
        return 0 if code is None else int(code)


def build_proxy_policy(
    *,
    profile_source: str | Path,
    receipts_dir: str | Path,
    signing_key: SigningKey | None,
    upstream_command: Sequence[str],
    server_id: str | None = None,
    server_origin: str | None = None,
    authorization_audience: str | None = None,
    actor_id: str = "ainir.proxy.operator",
    workspace_root: str | None = None,
    approvers: Sequence[str] = (),
    approvals_dir: str | Path | None = None,
    approval_wait: float = DEFAULT_APPROVAL_WAIT_SECONDS,
    approval_ttl: int = DEFAULT_APPROVAL_TTL_SECONDS,
    transactions_dir: str | Path | None = None,
    transactions_enabled: bool = True,
    trusted_approvers: Mapping[str, str] | None = None,
    config_summary: Mapping[str, Any] | None = None,
    config_watch: ConfigWatch | None = None,
) -> MCPProxyPolicy:
    """Build the policy.  ``approvers`` are ``ID=PUBLIC_KEY`` specs;
    ``trusted_approvers`` is the already-parsed ``{key_id: approver_id}`` form
    a signed configuration provides."""

    profile_path = resolve_profile_path(profile_source)
    if not profile_path.is_file():
        raise MCPProxyError(f"profile not found: {profile_path}")
    try:
        profile = load_mcp_tool_call_profile(profile_path)
    except MCPToolCallError as exc:
        raise MCPProxyError(str(exc)) from exc
    if profile.data.get("status") == "draft" or profile.data.get("usable_for_assessment") is False:
        raise MCPProxyError("a draft cannot be used; approve it first with 'ainir mcp approve'")
    approval = load_approval_record(profile)
    defaults = default_binding(profile)
    if (server_id is None or server_origin is None) and defaults is None:
        raise MCPProxyError("the profile names several servers; pass --server-id and --server-origin")
    sid = server_id or defaults[0]  # type: ignore[index]
    origin = server_origin or defaults[1]  # type: ignore[index]
    audience = authorization_audience or (defaults[2] if defaults and defaults[0] == sid else sid)
    if workspace_root is not None and not Path(workspace_root).is_dir():
        raise MCPProxyError(f"workspace root is not a directory: {workspace_root}")
    binding = ProxyBinding(sid, origin, audience, actor_id, workspace_root)
    gate: ApprovalGate | None = None
    if approvers or trusted_approvers:
        try:
            trusted = dict(trusted_approvers or {})
            trusted.update(parse_trusted_approvers(approvers))
        except MCPApprovalError as exc:
            raise MCPProxyError(str(exc)) from exc
        if approval_wait < 0 or approval_ttl <= 0:
            raise MCPProxyError("--approval-wait must be >= 0 and --approval-ttl > 0")
        if approval_wait >= approval_ttl:
            raise MCPProxyError("--approval-wait must be shorter than --approval-ttl")
        gate = ApprovalGate(
            ApprovalStore(approvals_dir if approvals_dir is not None else Path.home() / ".ainir" / "approvals"),
            trusted,
            ttl_seconds=approval_ttl,
            wait_seconds=approval_wait,
            issuer_key=signing_key,
        )
    store: TransactionStore | None = None
    if transactions_enabled:
        store = TransactionStore(transactions_dir if transactions_dir is not None else Path.home() / ".ainir" / "transactions")
    policy = MCPProxyPolicy(
        profile,
        binding,
        MCPCallReceiptLog(receipts_dir, signing_key),
        approval=approval,
        upstream_command=upstream_command,
        approvals=gate,
        transactions=store,
        config_summary=config_summary,
        config_watch=config_watch,
    )
    if gate is not None:
        try:
            policy.resume_report = gate.resume()
        except OSError as exc:
            # The store cannot even be listed: refuse to start rather than
            # guess which approvals are still open.
            raise MCPProxyError(f"cannot read the approval store {gate.store.directory}: {exc}") from exc
    return policy


def build_proxy_policy_from_config(trusted: TrustedProxyConfig, signing_key: SigningKey) -> MCPProxyPolicy:
    """Build the policy from a configuration that passed every start-up check."""

    config = trusted.config
    if signing_key.key_id != config.get("signing_key_id"):
        raise MCPProxyError("the receipt signing key is not the one the configuration pins")
    return build_proxy_policy(
        profile_source=str(config["profile_path"]),
        receipts_dir=str(config["receipts_dir"]),
        signing_key=signing_key,
        upstream_command=list(config["upstream_command"]),
        server_id=config.get("server_id"),
        server_origin=config.get("server_origin"),
        authorization_audience=config.get("authorization_audience"),
        actor_id=str(config.get("actor_id") or "ainir.proxy.operator"),
        workspace_root=config.get("workspace_root"),
        approvals_dir=str(config["approvals_dir"]),
        approval_wait=float(config["approval_wait"]),
        approval_ttl=int(config["approval_ttl"]),
        transactions_dir=str(config["transactions_dir"]),
        transactions_enabled=bool(config["transactions_enabled"]),
        trusted_approvers=trusted.trusted_approvers(),
        config_summary=trusted.summary,
        config_watch=ConfigWatch(trusted),
    )


def record_start_refusal(
    trust_file: str | Path,
    reason: str,
    *,
    config_path: str | Path | None,
    failed_checks: Sequence[str] = ("proxy.config_trusted",),
) -> dict[str, Any] | None:
    """Write a signed receipt saying the proxy refused to start.

    The refused configuration cannot say where receipts go or which key
    signs them (it is not trusted), so refusals go next to the trust file,
    the anchor the person controls, signed by a key kept there for this one
    purpose.  Returns ``None`` when even that cannot be written.
    """

    from .signing import load_or_create_signing_key

    directory = Path(trust_file).parent / REFUSALS_DIRNAME
    config_sha: str | None = None
    if config_path is not None:
        try:
            config_sha = "sha256:" + hashlib.sha256(Path(config_path).read_bytes()).hexdigest()
        except OSError:
            config_sha = None
    try:
        directory.mkdir(parents=True, exist_ok=True, mode=0o700)
        signing_key, _ = load_or_create_signing_key(directory / "refusal_signing_key.pem")
        log = MCPCallReceiptLog(directory, signing_key)
        return log.append(
            decision="refused",
            forwarded=False,
            reason=f"proxy start refused: {reason}",
            failed_checks=list(failed_checks),
            error=None,
            transport={"kind": "stdio", "upstream_command_sha256": None},
            proxy_binding={"host_id": PROXY_HOST_ID},
            profile={},
            request={"event": "proxy_start", "config_path": None if config_path is None else str(config_path), "config_file_sha256": config_sha},
            envelope=None,
            host_context=None,
            assessment=None,
            proxy_config={"mode": "refused", "config_id": None, "config_sha256": None, "signed_by": None, "signer_key_id": None},
        )
    except Exception:  # pragma: no cover - best effort; the refusal itself already happened
        return None


__all__ = [
    "MCPProxyError",
    "MCPProxyPolicy",
    "ProxyBinding",
    "ProxyDecision",
    "REFUSAL_ERROR_CODE",
    "REFUSAL_FORMATS",
    "StdioMCPProxy",
    "build_proxy_policy",
    "build_proxy_policy_from_config",
    "record_start_refusal",
    "refusal_response",
]
