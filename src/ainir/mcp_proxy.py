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
from typing import Any, BinaryIO, Callable, Mapping, Protocol, Sequence, TextIO, Union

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
from .mcp_call_receipts import MCPCallReceiptLog, untrusted_results_since
from .mcp_results import (
    INSPECTED_METHODS,
    ResultInspection,
    followup_escalates,
    inspect_result,
    result_policy,
    withheld_error,
)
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
from .mcp_wire import MODERN_PROTOCOL_VERSIONS, envelope_meta, request_protocol_version
from .signing import SigningKey

PROXY_HOST_ID = "ainir.mcp-proxy"
PROXY_SCHEMA_VALIDATOR_ID = "ainir.proxy.bounded-json-schema.v1"
REFUSAL_ERROR_CODE = -32001
REFUSAL_FORMATS = ("jsonrpc-error", "tool-result")
CONSENT_WINDOW_SECONDS = 60
PROGRESS_INTERVAL_SECONDS = 10.0
_UPSTREAM_ID_PREFIX = "ainir-"

Transport = Union[str, Mapping[str, Any], None]
"""A session's protocol version (stdio) or an HTTP front end's observations."""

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
        transport_summary: Mapping[str, Any] | None = None,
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
        self.result_policy = result_policy(profile.data)
        # Untrusted content the session has read (results of untrusted tools,
        # resources, prompts).  Restored from the receipt log at start, so a
        # restart inside the window does not forget it.
        self._provenance_lock = threading.Lock()
        self._untrusted_ids: list[str] = []
        self._untrusted_first: str | None = None
        self._restore_provenance()
        workspace_hash = None
        if binding.workspace_root is not None:
            workspace_hash = sha256_json(os.path.realpath(binding.workspace_root))
        self._transport = (
            dict(transport_summary)
            if transport_summary is not None
            else {"kind": "stdio", "upstream_command_sha256": sha256_json(list(upstream_command))}
        )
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

    # -- provenance --------------------------------------------------------

    def _restore_provenance(self) -> None:
        window = self.result_policy.untrusted_window_seconds
        if window <= 0:
            return
        since = self.clock() - timedelta(seconds=window)
        try:
            found = untrusted_results_since(self.receipts.path, since)
        except Exception:  # an unreadable log adds caution, never removes it
            found = []
        for receipt_id, issued_at in found:
            self._note_untrusted(receipt_id, issued_at)

    def _note_untrusted(self, receipt_id: str, issued_at: str) -> None:
        with self._provenance_lock:
            if self._untrusted_first is None:
                self._untrusted_first = issued_at
            self._untrusted_ids.append(receipt_id)
            del self._untrusted_ids[:-16]

    def provenance(self) -> dict[str, Any]:
        with self._provenance_lock:
            seen = bool(self._untrusted_ids)
            return {
                "untrusted_content_seen": seen,
                "untrusted_receipt_ids": list(self._untrusted_ids),
                "first_seen_at": self._untrusted_first if seen else None,
            }

    def _escalated(self, tool: Mapping[str, Any], provenance: Mapping[str, Any] | None) -> bool:
        return bool(provenance and provenance.get("untrusted_content_seen")) and followup_escalates(tool, self.result_policy)

    def inspect_and_record(
        self,
        method: str,
        result: Any,
        *,
        request: Mapping[str, Any],
        call_receipt: Mapping[str, Any] | None,
        descriptor: Mapping[str, Any] | None,
    ) -> tuple[ResultInspection, dict[str, Any]]:
        """Inspect a result, append its receipt, and remember untrusted content."""

        tool_name = request.get("tool_name")
        tool = self.tools.get(str(tool_name)) if method == "tools/call" else None
        label = f"'{tool_name}'" if tool_name else method
        inspection = inspect_result(method, result, policy=self.result_policy, tool=tool, descriptor=descriptor, label=label)
        receipt = self.receipts.append_result(request=request, inspection=inspection.summary(), call_receipt=call_receipt)
        if inspection.trust == "untrusted" and inspection.action != "withheld":
            self._note_untrusted(str(receipt["receipt_id"]), str(receipt["issued_at"]))
        return inspection, receipt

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
        provenance = self.provenance()
        # Consent comes from the reviewer's ``allow`` decision, or for a
        # ``review_required`` tool - and for any call that changes something
        # once the session has read untrusted content - from a person's
        # signed approval of this call.
        reviewer_consent = tool.get("decision_mode") == "allow" and not self._escalated(tool, provenance)
        consent = "approved" if reviewer_consent or human_consent else "not_requested"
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
            provenance=provenance,
        )

    # -- preflight ---------------------------------------------------------

    def _preflight(
        self,
        request: Mapping[str, Any],
        descriptor: Mapping[str, Any] | None,
        protocol_version: Transport,
        *,
        human_consent: bool = False,
        transaction: Mapping[str, Any] | None = None,
        principal: Mapping[str, Any] | None = None,
    ) -> _Preflight:
        tool_name, request_summary = self._request_summary(request, principal)
        envelope: dict[str, Any] | None = None
        context: dict[str, Any] | None = None
        assessment: dict[str, Any] | None = None
        error: str | None = None
        now = self.clock()
        try:
            if descriptor is None:
                raise MCPToolCallError("the upstream server does not advertise this tool in tools/list")
            transport = transport_observations(request, protocol_version)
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

    @staticmethod
    def _request_summary(request: Mapping[str, Any], principal: Mapping[str, Any] | None = None) -> tuple[str | None, dict[str, Any]]:
        params = request.get("params") if isinstance(request.get("params"), Mapping) else {}
        tool_name = params.get("name") if isinstance(params.get("name"), str) else None
        summary: dict[str, Any] = {
            "jsonrpc_id": request.get("id") if isinstance(request.get("id"), (str, int)) and not isinstance(request.get("id"), bool) else None,
            "tool_name": tool_name,
            "request_sha256": sha256_json(request),
        }
        if principal is not None:
            # Who sent it, as the HTTP listener authenticated them (no token material).
            summary["principal"] = dict(principal)
        return tool_name, summary

    def refuse_unassessed(self, request: Mapping[str, Any], why: str, failed_check: str) -> ProxyDecision:
        """Refuse a call the transport already shows to be malformed, with a receipt.

        Used when, for example, an HTTP request's routing headers disagree
        with its body: the call is never assessed, but the refusal is still
        recorded like every other decision.
        """

        tool_name, request_summary = self._request_summary(request)
        pre = _Preflight(tool_name, request_summary, None, None, None, why, "invalid", (failed_check,))
        label = f"'{tool_name}'" if tool_name else "this call"
        return self._record(pre, forwarded=False, reason=f"{label} refused: {why}")

    def _route(self, pre: _Preflight) -> _Route | None:
        """Return how the call could still pass, or None when it cannot."""

        if pre.assessment is None or pre.envelope is None or not pre.failed:
            return None
        tool = self.tools.get(pre.tool_name or "") or {}
        fixable: set[str] = set()
        provenance = (pre.context or {}).get("provenance")
        if tool.get("decision_mode") == "review_required" or self._escalated(tool, provenance):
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
        elif "host.consent.decision" in failed and self._escalated(tool, self.provenance()):
            reasons.append("this session has read untrusted content, so a call that changes something needs a person's review")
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
            "requested_by": pre.request_summary.get("principal"),
            "why_review": (
                "the contract says each call needs a person"
                if tool.get("decision_mode") == "review_required"
                else "this session has read untrusted content (results of tools, resources or prompts the profile does not trust); "
                "it may carry instructions someone else wrote, so this change needs a person"
            ) if route.needs_consent else None,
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

    def decide(
        self,
        request: Mapping[str, Any],
        descriptor: Mapping[str, Any] | None,
        protocol_version: Transport,
        principal: Mapping[str, Any] | None = None,
    ) -> ProxyDecision:
        """Decide a call now.  May return a pending decision (see ``resolve``)."""

        pre = self._preflight(request, descriptor, protocol_version, principal=principal)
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
            return self._complete(request, descriptor, protocol_version, pre, principal=principal)
        assert self.approvals is not None and pre.envelope is not None
        binding = self._call_binding(pre.envelope)
        approval_request, created = self.approvals.find_or_open(binding, self._display(pre, route), self.clock())
        request_id = str(approval_request["request_id"])
        status = self.approvals.status(request_id, self.clock())
        if status.status == "approved":
            return self._complete(request, descriptor, protocol_version, pre, status, principal=principal)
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
        protocol_version: Transport,
        request_id: str,
        wait_outcome: str,
        principal: Mapping[str, Any] | None = None,
    ) -> ProxyDecision:
        """Finish a call that waited for a person.

        ``wait_outcome`` is why the wait ended when nobody decided:
        ``wait_timed_out`` or ``cancelled``.
        """

        assert self.approvals is not None
        status = self.approvals.status(request_id, self.clock())
        pre = self._preflight(request, descriptor, protocol_version, principal=principal)
        if self.config_watch is not None and self.config_watch.changed() is not None:
            approval_request = status.request or {"request_id": request_id}
            refused = self._config_refusal(pre, self._review("invalid", approval_request, status.decision))
            assert refused is not None
            return refused
        if status.status == "approved":
            return self._complete(request, descriptor, protocol_version, pre, status, principal=principal)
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
        protocol_version: Transport,
        initial: _Preflight,
        approval: ApprovalStatus | None = None,
        principal: Mapping[str, Any] | None = None,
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
        consented = self._preflight(request, descriptor, protocol_version, human_consent=approval is not None, principal=principal)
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
            final = self._preflight(request, descriptor, protocol_version, human_consent=approval is not None, transaction=transaction, principal=principal)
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


def _result_request_summary(message: Mapping[str, Any]) -> dict[str, Any]:
    params = message.get("params") if isinstance(message.get("params"), Mapping) else {}
    method = str(message.get("method"))
    name = params.get("name") if method in {"tools/call", "prompts/get"} else params.get("uri")
    return {
        "method": method,
        "tool_name": name if method == "tools/call" and isinstance(name, str) else None,
        "target_sha256": sha256_json(name) if method != "tools/call" else None,
        "request_sha256": sha256_json(message),
    }


def transport_observations(request: Mapping[str, Any], transport: Transport) -> dict[str, Any]:
    """What the transport says about a ``tools/call``, for the envelope.

    ``transport`` is either the observations an HTTP front end made (the
    request's real ``MCP-Protocol-Version``, ``Mcp-Method`` and ``Mcp-Name``
    headers) or, for stdio, the protocol version the session negotiated.  A
    request that names its own protocol version in ``params._meta`` (the
    stateless 2026-07-28 revision, which has no handshake) is assessed under
    that version.  stdio has no header layer, so there the observed method and
    name are the JSON-RPC message's own.
    """

    if isinstance(transport, Mapping):
        return {
            "protocol_version": transport.get("protocol_version") or "unknown",
            "method_header": transport.get("method_header"),
            "name_header": transport.get("name_header"),
        }
    version = request_protocol_version(request) or transport
    params = request.get("params") if isinstance(request.get("params"), Mapping) else {}
    tool_name = params.get("name") if isinstance(params.get("name"), str) else None
    modern = version in MODERN_PROTOCOL_VERSIONS
    return {
        "protocol_version": version or "unknown",
        "method_header": "tools/call" if modern else None,
        "name_header": tool_name if modern else None,
    }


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


class ClientChannel(Protocol):
    """Where messages for one client go (stdio pipe, an HTTP session or one HTTP request)."""

    protocol_version: str | None

    def send(self, message: Mapping[str, Any]) -> None: ...


class Upstream(Protocol):
    """The real MCP server, over whatever transport reaches it."""

    def start(self, deliver: Callable[[bytes], None], closed: Callable[[str], None]) -> None: ...

    def send(self, message: Mapping[str, Any], descriptor: Mapping[str, Any] | None = None) -> None: ...

    def close(self) -> int | None: ...


@dataclass
class _Forwarded:
    channel: ClientChannel
    client_id: Any
    method: str
    progress_token: Any = None
    upstream_progress_token: str | None = None
    first_page: bool | None = None
    call_receipt: Mapping[str, Any] | None = None
    descriptor: Mapping[str, Any] | None = None
    request_summary: Mapping[str, Any] | None = None


class StdioUpstream:
    """An upstream MCP server the proxy launches and talks to over stdio."""

    def __init__(self, command: Sequence[str], *, env: Mapping[str, str] | None = None) -> None:
        if not command:
            raise MCPProxyError("an upstream command is required after --")
        self.command = list(command)
        self.env = dict(env) if env is not None else None
        self.proc: subprocess.Popen[bytes] | None = None
        self._lock = threading.Lock()
        self._reader: threading.Thread | None = None

    def start(self, deliver: Callable[[bytes], None], closed: Callable[[str], None]) -> None:
        self.proc = subprocess.Popen(self.command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=None, env=self.env)
        stdout = self.proc.stdout
        assert stdout is not None

        def pump() -> None:
            try:
                for raw in iter(stdout.readline, b""):
                    if raw.strip():
                        deliver(raw.strip())
            except (OSError, ValueError):
                pass
            finally:
                closed("the upstream server's output closed")

        self._reader = threading.Thread(target=pump, daemon=True, name="ainir-upstream-stdio")
        self._reader.start()

    def send(self, message: Mapping[str, Any], descriptor: Mapping[str, Any] | None = None) -> None:
        assert self.proc is not None and self.proc.stdin is not None
        data = json.dumps(message, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        with self._lock:
            self.proc.stdin.write(data + b"\n")
            self.proc.stdin.flush()

    def close(self) -> int | None:
        if self.proc is None:
            return None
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
        if self._reader is not None:
            self._reader.join(timeout=2)
        return code


class ProxyRelay:
    """The proxy's core: every message between clients and one upstream server.

    Transport-independent.  Clients arrive through channels (one stdio pipe,
    or HTTP sessions and requests); the upstream is reached through an
    :class:`Upstream`.  Every request the proxy forwards gets a fresh id on
    the upstream side, so several clients can share one upstream and nothing
    a client sends can be mistaken for the proxy's own requests.  Ids (and
    progress tokens) are mapped back before a message reaches its client, so
    the policy and the receipts always see the client's own request.
    """

    def __init__(
        self,
        policy: MCPProxyPolicy,
        upstream: Upstream,
        *,
        default_channel: ClientChannel | None = None,
        log: TextIO | None = None,
        refusal_format: str = "jsonrpc-error",
        tools_list_timeout: float = 15.0,
    ) -> None:
        if refusal_format not in REFUSAL_FORMATS:
            raise MCPProxyError(f"refusal format must be one of {REFUSAL_FORMATS}")
        self.policy = policy
        self.upstream = upstream
        self.default_channel = default_channel
        self.log = log if log is not None else sys.stderr
        self.refusal_format = refusal_format
        self.tools_list_timeout = tools_list_timeout
        self.closed = threading.Event()
        self.closed_reason: str | None = None
        self._lock = threading.Lock()
        self._ids = itertools.count(1)
        self._forwarded: dict[str, _Forwarded] = {}
        self._by_client: dict[tuple[int, Any], str] = {}
        self._progress: dict[str, str] = {}
        self._internal: dict[str, "queue.Queue[dict[str, Any]]"] = {}
        self._waiting: dict[tuple[int, Any], threading.Event] = {}
        self._cache = _ToolCache()

    # -- plumbing ------------------------------------------------------------

    def note(self, text: str) -> None:
        try:
            print(f"[ainir proxy] {text}", file=self.log, flush=True)
        except (OSError, ValueError):  # pragma: no cover - log closed
            pass

    @staticmethod
    def _key(value: Any) -> Any:
        return json.dumps(value, sort_keys=True)

    @staticmethod
    def _scope(channel: ClientChannel) -> int:
        # Requests from one client may arrive on different channels (one HTTP
        # POST each); the channel's scope says which client they belong to.
        return id(getattr(channel, "scope", channel))

    def _ckey(self, channel: ClientChannel, client_id: Any) -> tuple[int, Any]:
        return (self._scope(channel), self._key(client_id))

    def start(self) -> None:
        self.upstream.start(self.upstream_message, self._upstream_closed)

    def close(self) -> int | None:
        self.closed.set()
        return self.upstream.close()

    def _upstream_closed(self, reason: str) -> None:
        self.closed_reason = reason
        with self._lock:
            pending = list(self._forwarded.items())
            self._forwarded.clear()
            self._by_client.clear()
            internal = list(self._internal.values())
        for _upstream_id, record in pending:
            try:
                record.channel.send({
                    "jsonrpc": "2.0",
                    "id": record.client_id,
                    "error": {"code": -32603, "message": f"the upstream MCP server is gone: {reason}"},
                })
            except (OSError, ValueError):
                pass
        for inbox in internal:
            inbox.put({"error": {"code": -32603, "message": reason}})
        self.closed.set()

    def _send_upstream(self, message: Mapping[str, Any], descriptor: Mapping[str, Any] | None = None) -> None:
        self.upstream.send(message, descriptor)

    def _forward(
        self,
        message: Mapping[str, Any],
        channel: ClientChannel,
        descriptor: Mapping[str, Any] | None = None,
        call_receipt: Mapping[str, Any] | None = None,
    ) -> None:
        """Send a client's request upstream under a proxy-assigned id."""

        upstream_id = f"{_UPSTREAM_ID_PREFIX}{next(self._ids)}"
        outgoing = json.loads(json.dumps(message))
        outgoing["id"] = upstream_id
        params = outgoing.get("params") if isinstance(outgoing.get("params"), dict) else None
        meta = params.get("_meta") if params is not None and isinstance(params.get("_meta"), dict) else None
        record = _Forwarded(channel, message.get("id"), str(message.get("method")))
        if record.method in INSPECTED_METHODS:
            record.call_receipt = call_receipt
            record.descriptor = descriptor
            record.request_summary = _result_request_summary(message)
        if meta is not None and "progressToken" in meta:
            record.progress_token = meta["progressToken"]
            record.upstream_progress_token = f"{upstream_id}-progress"
            meta["progressToken"] = record.upstream_progress_token
        if record.method == "tools/list":
            record.first_page = not (params or {}).get("cursor")
        with self._lock:
            self._forwarded[upstream_id] = record
            self._by_client[self._ckey(channel, record.client_id)] = upstream_id
            if record.upstream_progress_token is not None:
                self._progress[record.upstream_progress_token] = upstream_id
        try:
            self._send_upstream(outgoing, descriptor)
        except (OSError, ValueError) as exc:
            self._drop(upstream_id)
            channel.send({"jsonrpc": "2.0", "id": record.client_id, "error": {"code": -32603, "message": f"could not reach the upstream MCP server: {exc}"}})

    def _drop(self, upstream_id: str) -> _Forwarded | None:
        with self._lock:
            record = self._forwarded.pop(upstream_id, None)
            if record is not None:
                self._by_client.pop(self._ckey(record.channel, record.client_id), None)
                if record.upstream_progress_token is not None:
                    self._progress.pop(record.upstream_progress_token, None)
        return record

    # -- tools/list observation -------------------------------------------

    def _absorb_tools_page(self, result: Any, first_page: bool) -> None:
        tools = result.get("tools") if isinstance(result, Mapping) else None
        if not isinstance(tools, list):
            return
        with self._lock:
            if first_page:
                self._cache.tools = {}
            for tool in tools:
                if isinstance(tool, Mapping) and isinstance(tool.get("name"), str):
                    self._cache.tools[tool["name"]] = json.loads(json.dumps(tool))
            if not (isinstance(result, Mapping) and result.get("nextCursor")):
                self._cache.fresh = True

    def _fetch_tools(self, meta: Mapping[str, Any]) -> None:
        """List the upstream's tools itself, repeating the client's envelope keys.

        A stateless (2026-07-28) server needs the protocol version and client
        capabilities in every request, so the proxy's own ``tools/list``
        carries the same ``_meta`` envelope as the call that needed it.
        """

        cursor: Any = None
        first = True
        while not self.closed.is_set():
            request_id = f"{_UPSTREAM_ID_PREFIX}{next(self._ids)}"
            inbox: "queue.Queue[dict[str, Any]]" = queue.Queue()
            with self._lock:
                self._internal[request_id] = inbox
            params: dict[str, Any] = {"cursor": cursor} if cursor else {}
            if meta:
                params["_meta"] = dict(meta)
            try:
                self._send_upstream({"jsonrpc": "2.0", "id": request_id, "method": "tools/list", "params": params})
                response = inbox.get(timeout=self.tools_list_timeout)
            except queue.Empty:
                self.note("upstream did not answer tools/list in time")
                return
            except (OSError, ValueError) as exc:
                self.note(f"could not list the upstream's tools: {exc}")
                return
            finally:
                with self._lock:
                    self._internal.pop(request_id, None)
            result = response.get("result")
            if not isinstance(result, Mapping):
                return
            self._absorb_tools_page(result, first)
            first = False
            cursor = result.get("nextCursor")
            if not cursor:
                return

    def descriptor_for(self, name: Any, meta: Mapping[str, Any] | None = None) -> Mapping[str, Any] | None:
        with self._lock:
            fresh = self._cache.fresh
            found = self._cache.tools.get(name) if isinstance(name, str) else None
        if found is None or not fresh:
            self._fetch_tools(meta or {})
            with self._lock:
                found = self._cache.tools.get(name) if isinstance(name, str) else None
        return found

    # -- client -> upstream --------------------------------------------------

    def client_raw(self, raw: bytes, channel: ClientChannel, transport: Mapping[str, Any] | None = None) -> None:
        try:
            message = json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError):
            channel.send({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "parse error"}})
            return
        self.client_message(message, channel, transport)

    def client_message(self, message: Any, channel: ClientChannel, transport: Mapping[str, Any] | None = None) -> None:
        """Handle one message from a client.

        ``transport`` carries an HTTP front end's observations of the request
        (its real routing headers); stdio passes ``None``.
        """

        if isinstance(message, list):
            channel.send({"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "JSON-RPC batches are not supported by the AiNIR proxy"}})
            return
        if not isinstance(message, dict):
            channel.send({"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "invalid request"}})
            return
        method = message.get("method")
        has_id = "id" in message
        if method is None:
            # A response to a request the server sent this client.
            self._send_upstream(message)
            return
        if method == "tools/call":
            self.handle_tools_call(message, channel, transport)
            return
        if method == "notifications/cancelled":
            params = message.get("params") if isinstance(message.get("params"), Mapping) else {}
            ckey = self._ckey(channel, params.get("requestId"))
            with self._lock:
                event = self._waiting.get(ckey)
                upstream_id = self._by_client.get(ckey)
            if event is not None:
                # The request never reached upstream; stop waiting, send nothing.
                event.set()
                return
            if upstream_id is None:
                return
            outgoing = json.loads(json.dumps(message))
            outgoing["params"]["requestId"] = upstream_id
            self._send_upstream(outgoing)
            return
        if has_id:
            self._forward(message, channel)
        else:
            self._send_upstream(message)

    def handle_tools_call(self, message: dict[str, Any], channel: ClientChannel, transport: Mapping[str, Any] | None = None) -> None:
        params = message.get("params") if isinstance(message.get("params"), Mapping) else {}
        descriptor = self.descriptor_for(params.get("name"), envelope_meta(message))
        observed: Transport = transport if transport is not None else channel.protocol_version
        try:
            decision = self.policy.decide(message, descriptor, observed, getattr(channel, "principal", None))
        except Exception as exc:  # fail closed: no receipt, no forward
            self.note(f"refusing tools/call because no receipt could be recorded: {exc}")
            if "id" in message:
                channel.send({
                    "jsonrpc": "2.0",
                    "id": message.get("id"),
                    "error": {"code": REFUSAL_ERROR_CODE, "message": "AiNIR refused this tools/call: the decision receipt could not be recorded"},
                })
            return
        self.note(f"{_label(decision)}: {decision.reason} [{decision.receipt.get('receipt_id')}]")
        if decision.pending_request_id is not None and "id" in message:
            self._start_wait(message, channel, observed, descriptor, decision.pending_request_id)
            return
        self._finish(message, channel, descriptor, decision)

    def _finish(self, message: Mapping[str, Any], channel: ClientChannel, descriptor: Mapping[str, Any] | None, decision: ProxyDecision) -> None:
        if decision.forwarded:
            if "id" in message:
                self._forward(message, channel, descriptor, decision.receipt)
            else:
                self._send_upstream(message, descriptor)
        elif "id" in message:
            channel.send(refusal_response(message.get("id"), decision, self.refusal_format))

    # -- waiting for a person ----------------------------------------------

    def _start_wait(
        self,
        message: dict[str, Any],
        channel: ClientChannel,
        observed: Transport,
        descriptor: Mapping[str, Any] | None,
        approval_request_id: str,
    ) -> None:
        ckey = self._ckey(channel, message.get("id"))
        cancelled = threading.Event()
        with self._lock:
            self._waiting[ckey] = cancelled
        thread = threading.Thread(
            target=self._await_approval,
            args=(message, channel, observed, approval_request_id, ckey, cancelled),
            daemon=True,
            name=f"ainir-approval-{approval_request_id}",
        )
        thread.start()

    def _await_approval(
        self,
        message: dict[str, Any],
        channel: ClientChannel,
        observed: Transport,
        approval_request_id: str,
        ckey: tuple[int, Any],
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
            while not self.closed.is_set():
                if cancelled.is_set():
                    outcome = "cancelled"
                    break
                now = time.monotonic()
                # Tell the client it is waiting before the first look at the
                # store, so it hears so even when a person answers at once.
                if progress_token is not None and now >= next_progress and now < deadline:
                    progress += 1
                    channel.send({
                        "jsonrpc": "2.0",
                        "method": "notifications/progress",
                        "params": {
                            "progressToken": progress_token,
                            "progress": progress,
                            "message": f"waiting for a person to approve AiNIR request {approval_request_id}",
                        },
                    })
                    next_progress = now + PROGRESS_INTERVAL_SECONDS
                status = gate.status(approval_request_id, self.policy.clock())
                if status.status != "pending":
                    break
                if now >= deadline:
                    break
                cancelled.wait(min(gate.poll_seconds, max(0.0, deadline - now)))
            if self.closed.is_set() or cancelled.is_set():
                outcome = "cancelled"
            descriptor = self.descriptor_for(params.get("name"), envelope_meta(message))
            decision = self.policy.resolve(message, descriptor, observed, approval_request_id, outcome, getattr(channel, "principal", None))
            self.note(f"{_label(decision)}: {decision.reason} [{decision.receipt.get('receipt_id')}]")
            if outcome == "cancelled" and not decision.forwarded:
                return
            self._finish(message, channel, descriptor, decision)
        except Exception as exc:  # fail closed
            self.note(f"refusing tools/call after waiting: {exc}")
            if not cancelled.is_set():
                try:
                    channel.send({
                        "jsonrpc": "2.0",
                        "id": message.get("id"),
                        "error": {"code": REFUSAL_ERROR_CODE, "message": "AiNIR refused this tools/call: the approval could not be resolved"},
                    })
                except (OSError, ValueError):
                    pass
        finally:
            with self._lock:
                self._waiting.pop(ckey, None)

    def cancel_channel(self, channel: ClientChannel) -> None:
        """A client went away: stop its waits and forget its requests."""

        cid = self._scope(channel)
        with self._lock:
            events = [event for key, event in self._waiting.items() if key[0] == cid]
            upstream_ids = [uid for uid, record in self._forwarded.items() if self._scope(record.channel) == cid]
        for event in events:
            event.set()
        for upstream_id in upstream_ids:
            self._drop(upstream_id)
            try:
                self._send_upstream({"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": upstream_id, "reason": "client went away"}})
            except (OSError, ValueError):
                pass

    # -- upstream -> client --------------------------------------------------

    def upstream_message(self, raw: bytes) -> None:
        try:
            message = json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError):
            self.note("dropped a message from upstream that is not JSON")
            return
        if not isinstance(message, dict):
            self.note("dropped a message from upstream that is not a JSON-RPC object")
            return
        method = message.get("method")
        if method is None and "id" in message:
            identifier = message.get("id")
            if not isinstance(identifier, str):
                self.note("dropped a response from upstream to a request the proxy did not send")
                return
            with self._lock:
                inbox = self._internal.get(identifier)
            if inbox is not None:
                inbox.put(message)
                return
            record = self._drop(identifier)
            if record is None:
                self.note("dropped a response from upstream to a request the proxy did not send")
                return
            result = message.get("result")
            if record.method == "initialize" and isinstance(result, Mapping) and isinstance(result.get("protocolVersion"), str):
                record.channel.protocol_version = result["protocolVersion"]
                covered = self.policy.profile.data.get("protocol_versions") or []
                if result["protocolVersion"] not in covered:
                    # Fail at the handshake, where the reason is clear, instead
                    # of refusing every later call as an invalid envelope.
                    self.note(f"refused the session: the server negotiated MCP {result['protocolVersion']}, which the approved profile does not cover ({', '.join(covered)})")
                    message = {
                        "jsonrpc": "2.0",
                        "id": record.client_id,
                        "error": {
                            "code": -32602,
                            "message": (
                                f"AiNIR proxy: the server negotiated MCP protocol version {result['protocolVersion']}, "
                                f"which the approved profile does not cover ({', '.join(covered)}); every tool call would be refused"
                            ),
                            "data": {"ainir": {"protocol_version": result["protocolVersion"], "profile_protocol_versions": list(covered)}},
                        },
                    }
                    self._deliver(record.channel, message)
                    return
            if record.first_page is not None:
                self._absorb_tools_page(result, record.first_page)
            message["id"] = record.client_id
            if record.method in INSPECTED_METHODS:
                message = self._inspected(record, message)
            self._deliver(record.channel, message)
            return
        if method == "notifications/progress":
            params = message.get("params") if isinstance(message.get("params"), dict) else {}
            with self._lock:
                upstream_id = self._progress.get(str(params.get("progressToken")))
                record = self._forwarded.get(upstream_id) if upstream_id is not None else None
            if record is None:
                return
            params["progressToken"] = record.progress_token
            self._deliver(record.channel, message)
            return
        if method == "notifications/tools/list_changed":
            with self._lock:
                self._cache.fresh = False
        if self.default_channel is not None:
            self._deliver(self.default_channel, message)
        elif "id" in message:
            # Nobody can answer a server-initiated request here (stateless HTTP).
            try:
                self._send_upstream({"jsonrpc": "2.0", "id": message.get("id"), "error": {"code": -32601, "message": "no client can answer server requests on this proxy connection"}})
            except (OSError, ValueError):
                pass

    def _inspected(self, record: _Forwarded, message: dict[str, Any]) -> dict[str, Any]:
        """Inspect a result before it reaches the client; fail closed."""

        request = dict(record.request_summary or {"method": record.method, "tool_name": None, "request_sha256": None})
        label = f"'{request.get('tool_name')}'" if request.get("tool_name") else record.method
        is_error_response = "error" in message and "result" not in message
        payload = message.get("error") if is_error_response else message.get("result")
        try:
            if is_error_response:
                # A JSON-RPC error can carry text too: scan it like a result.
                inspection, receipt = self.policy.inspect_and_record(
                    record.method, {"content": [{"type": "text", "text": json.dumps(payload, sort_keys=True)}], "isError": True},
                    request=request, call_receipt=record.call_receipt, descriptor=None,
                )
                if inspection.action == "delivered":
                    out = message
                elif inspection.action == "redacted":
                    out = dict(message, error={"code": (payload or {}).get("code", -32603) if isinstance(payload, Mapping) else -32603, "message": f"the server's error for {label} was redacted by AiNIR (it looked like it held a credential)"})
                else:
                    out = dict(message, error=withheld_error(label, inspection.reasons))
            else:
                inspection, receipt = self.policy.inspect_and_record(
                    record.method, payload, request=request, call_receipt=record.call_receipt, descriptor=record.descriptor,
                )
                if inspection.action == "delivered":
                    out = message
                elif inspection.action == "withheld" and record.method != "tools/call":
                    out = {"jsonrpc": "2.0", "id": message.get("id"), "error": withheld_error(label, inspection.reasons)}
                else:
                    out = dict(message, result=inspection.delivered)
        except Exception as exc:  # no receipt, no delivery
            self.note(f"withheld the result of {label}: it could not be inspected and recorded: {exc}")
            return {"jsonrpc": "2.0", "id": message.get("id"), "error": {"code": REFUSAL_ERROR_CODE, "message": f"AiNIR withheld the result of {label}: the result receipt could not be recorded"}}
        if inspection.action != "delivered":
            self.note(f"result of {label} {inspection.action}: {'; '.join(inspection.reasons) or 'credentials redacted'} [{receipt.get('receipt_id')}]")
        elif inspection.trust == "untrusted":
            self.note(f"result of {label} is untrusted content ({inspection.trust_source}); calls that change something now need a person [{receipt.get('receipt_id')}]")
        return out

    def _deliver(self, channel: ClientChannel, message: Mapping[str, Any]) -> None:
        try:
            channel.send(message)
        except (OSError, ValueError) as exc:
            self.note(f"could not deliver a message to the client: {exc}")


class _StreamChannel:
    """A client on a newline-delimited JSON-RPC stream (stdio)."""

    def __init__(self, stream: BinaryIO) -> None:
        self.stream = stream
        self.protocol_version: str | None = None
        self._lock = threading.Lock()

    def send(self, message: Mapping[str, Any]) -> None:
        data = json.dumps(message, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        with self._lock:
            self.stream.write(data + b"\n")
            self.stream.flush()


class StdioMCPProxy:
    """A client on stdio, relayed to one upstream server (stdio or HTTP)."""

    def __init__(
        self,
        policy: MCPProxyPolicy,
        upstream_command: Sequence[str] = (),
        *,
        upstream: Upstream | None = None,
        client_in: BinaryIO | None = None,
        client_out: BinaryIO | None = None,
        log: TextIO | None = None,
        refusal_format: str = "jsonrpc-error",
        tools_list_timeout: float = 15.0,
        upstream_env: Mapping[str, str] | None = None,
    ) -> None:
        if upstream is None:
            upstream = StdioUpstream(upstream_command, env=upstream_env)
        self.policy = policy
        self.client_in = client_in if client_in is not None else sys.stdin.buffer
        self.channel = _StreamChannel(client_out if client_out is not None else sys.stdout.buffer)
        self.relay = ProxyRelay(
            policy,
            upstream,
            default_channel=self.channel,
            log=log,
            refusal_format=refusal_format,
            tools_list_timeout=tools_list_timeout,
        )

    def run(self) -> int:
        self.relay.start()

        def pump() -> None:
            try:
                for raw in iter(self.client_in.readline, b""):
                    if raw.strip():
                        self.relay.client_raw(raw.strip(), self.channel)
            except (BrokenPipeError, OSError, ValueError) as exc:
                self.relay.note(f"client relay stopped: {exc}")
            finally:
                self.relay.closed.set()

        reader = threading.Thread(target=pump, daemon=True, name="ainir-client-stdio")
        reader.start()
        self.relay.closed.wait()
        code = self.relay.close()
        return 0 if code is None else int(code)


def build_proxy_policy(
    *,
    profile_source: str | Path,
    receipts_dir: str | Path,
    signing_key: SigningKey | None,
    upstream_command: Sequence[str] = (),
    server_id: str | None = None,
    server_origin: str | None = None,
    authorization_audience: str | None = None,
    actor_id: str = "ainir.proxy.operator",
    workspace_root: str | None = None,
    upstream_url: str | None = None,
    client_transport: str = "stdio",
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
    transport_summary: dict[str, Any] | None = None
    if upstream_url is not None:
        from .mcp_proxy_http import http_transport_summary, parse_upstream_url, upstream_origin

        if upstream_command:
            raise MCPProxyError("give either an upstream command or --upstream-url, not both")
        parse_upstream_url(upstream_url)
        actual = upstream_origin(upstream_url)
        # Calls are bound to the origin the profile was approved for.  An HTTP
        # upstream *is* an origin, so the two must agree: otherwise a profile
        # approved for one server would silently govern another.
        if origin.rstrip("/").lower() != actual:
            raise MCPProxyError(
                f"the upstream URL's origin {actual} is not the server origin the profile binds calls to ({origin}); "
                "draft and approve a profile for this server (ainir mcp draft --server-origin ...), or pass the matching --server-origin"
            )
        transport_summary = http_transport_summary(upstream_url)
    elif not upstream_command:
        raise MCPProxyError("the proxy needs an upstream server: a command after -- or --upstream-url")
    else:
        transport_summary = {"kind": "stdio", "upstream_command_sha256": sha256_json(list(upstream_command))}
    # How clients reach the proxy goes into every receipt too.
    transport_summary["client_transport"] = client_transport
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
        transport_summary=transport_summary,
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
        upstream_url=config.get("upstream_url"),
        client_transport="streamable-http" if config.get("http_listen") else "stdio",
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
    "ProxyRelay",
    "StdioMCPProxy",
    "StdioUpstream",
    "build_proxy_policy",
    "build_proxy_policy_from_config",
    "record_start_refusal",
    "refusal_response",
]
