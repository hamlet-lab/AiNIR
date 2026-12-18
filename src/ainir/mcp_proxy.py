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
  call.  A ``review_required`` tool needs a person per call; the proxy has no
  way to ask one, so those calls are refused.
* **Transactions.**  The proxy cannot prepare a transaction, so tools whose
  contract requires one are refused.
* **Workspace paths.**  Resolved against ``--workspace-root`` (symlinks
  included) and refused if they leave it.  Without a root, workspace-path
  tools are refused because the proxy cannot resolve them.

AiNIR still executes nothing: the upstream server does the work.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import itertools
import json
import os
from pathlib import Path
import queue
import subprocess
import sys
import threading
from typing import Any, BinaryIO, Callable, Mapping, Sequence, TextIO

from .canonical import sha256_json
from .mcp_call_receipts import MCPCallReceiptLog
from .mcp_tool_call import (
    LoadedMCPToolCallProfile,
    MCPToolCallError,
    assess_mcp_tool_call,
    build_mcp_host_context,
    build_mcp_tool_call_envelope,
    load_mcp_tool_call_profile,
    validate_mcp_tool_call_profile,
)
from .signing import SigningKey

PROXY_HOST_ID = "ainir.mcp-proxy"
PROXY_SCHEMA_VALIDATOR_ID = "ainir.proxy.bounded-json-schema.v1"
REFUSAL_ERROR_CODE = -32001
REFUSAL_FORMATS = ("jsonrpc-error", "tool-result")
CONSENT_WINDOW_SECONDS = 60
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
    """Decides one ``tools/call`` and records a receipt.  No I/O to the client."""

    def __init__(
        self,
        profile: LoadedMCPToolCallProfile,
        binding: ProxyBinding,
        receipts: MCPCallReceiptLog,
        *,
        approval: Mapping[str, Any] | None = None,
        upstream_command: Sequence[str] = (),
        clock: Callable[[], datetime] = _utc_now,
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
        self.tools = {str(tool.get("name")): tool for tool in profile.data.get("tools", []) or [] if isinstance(tool, Mapping)}
        workspace_hash = None
        if binding.workspace_root is not None:
            workspace_hash = sha256_json(os.path.realpath(binding.workspace_root))
        self._transport = {"kind": "stdio", "upstream_command_sha256": sha256_json(list(upstream_command))}
        self._proxy_binding = {
            "host_id": PROXY_HOST_ID,
            "server_id": binding.server_id,
            "server_origin": binding.server_origin,
            "authorization_audience": binding.authorization_audience,
            "actor_id": binding.actor_id,
            "workspace_root_sha256": workspace_hash,
            "consent_basis": "approved_profile_allow_decisions",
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

    def _host_context(self, envelope: Mapping[str, Any], now: datetime) -> dict[str, Any]:
        tool = self.tools.get(str(envelope.get("tool_name"))) or {}
        schema_failed = any(
            isinstance(item, Mapping) and str(item.get("rule", "")).startswith("MCP004")
            for item in envelope.get("normalization_findings", []) or []
        )
        resolution_status, symlinks_resolved = self._resolve_resources(envelope)
        consent = "approved" if tool.get("decision_mode") == "allow" else "not_requested"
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
        )

    # -- decision ----------------------------------------------------------

    def _reason(self, decision: str, tool_name: str | None, failed: Sequence[str], error: str | None) -> str:
        label = f"'{tool_name}'" if tool_name else "this call"
        if decision == "passed":
            return f"{label} passed AiNIR preflight under the approved profile"
        if error is not None:
            return f"{label} could not be assessed: {error}"
        tool = self.tools.get(tool_name or "") or {}
        if tool.get("decision_mode") == "review_required" and set(failed) <= {"host.consent.decision"}:
            return f"{label} needs a person to review each call (review_required in the approved profile), and the proxy cannot ask one"
        reasons: list[str] = []
        for check, text in _CHECK_EXPLANATIONS:
            if check in failed and text not in reasons:
                reasons.append(text)
        if tool.get("decision_mode") == "review_required" and "host.consent.decision" in failed:
            reasons.append("the tool is review_required, so each call needs a person's review")
        if not reasons:
            reasons.append("failed checks: " + ", ".join(failed[:6]))
        return f"{label} refused: " + "; ".join(reasons)

    def decide(self, request: Mapping[str, Any], descriptor: Mapping[str, Any] | None, protocol_version: str | None) -> ProxyDecision:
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
            context = self._host_context(envelope, now)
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
        forwarded = decision == "passed"
        reason = self._reason(decision, tool_name, failed, error)
        receipt = self.receipts.append(
            decision=decision,
            forwarded=forwarded,
            reason=reason,
            failed_checks=failed,
            error=error,
            transport=self._transport,
            proxy_binding=self._proxy_binding,
            profile=self._profile_summary,
            request=request_summary,
            envelope=envelope if assessment is not None else None,
            host_context=context,
            assessment=assessment,
        )
        return ProxyDecision(decision, forwarded, reason, failed, receipt, assessment, error)


def refusal_response(request_id: Any, decision: ProxyDecision, refusal_format: str) -> dict[str, Any]:
    data = {
        "ainir": {
            "decision": decision.decision,
            "failed_checks": list(decision.failed_checks),
            "receipt_id": decision.receipt.get("receipt_id"),
            "execution_performed": False,
        }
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
        self._note(f"{decision.decision}: {decision.reason} [{decision.receipt.get('receipt_id')}]")
        if decision.forwarded:
            self._send_upstream(raw)
        elif "id" in message:
            self._send_client(refusal_response(message.get("id"), decision, self.refusal_format))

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
) -> MCPProxyPolicy:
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
    return MCPProxyPolicy(
        profile,
        binding,
        MCPCallReceiptLog(receipts_dir, signing_key),
        approval=approval,
        upstream_command=upstream_command,
    )


__all__ = [
    "MCPProxyError",
    "MCPProxyPolicy",
    "ProxyBinding",
    "ProxyDecision",
    "REFUSAL_ERROR_CODE",
    "REFUSAL_FORMATS",
    "StdioMCPProxy",
    "build_proxy_policy",
    "refusal_response",
]
