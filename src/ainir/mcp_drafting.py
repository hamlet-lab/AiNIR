"""Draft reviewed MCP profiles from untrusted ``tools/list`` descriptors.

Writing an AiNIR MCP profile by hand is the main cost of adopting MCP
preflight.  This module removes most of that cost without changing who is
accountable for the semantics:

1. ``draft_mcp_profile`` reads a server's ``tools/list`` result and proposes a
   contract for every tool.  Descriptors, annotations and names are *claims*
   written by the server author, so the draft records every signal it used,
   resolves disagreement toward the most restrictive reading, and applies the
   MCP specification's own conservative defaults when a hint is absent.  The
   draft has its own artifact kind and status, so no AiNIR loader can mistake
   it for a profile: assessing against it fails closed.
2. ``approve_mcp_profile_draft`` is the human step.  A named reviewer accepts,
   overrides or excludes each proposal.  Lowering risk below the proposal
   requires a written justification.  The approved profile is only written
   after it validates and after a generated conformance pack proves the
   contract is enforceable (allowed calls pass, unsafe variants refuse).
3. ``verify_mcp_profile_approval`` replays the approval from the draft and the
   recorded decisions and checks that it reproduces the same profile, the same
   conformance pack and the same approval record byte-for-byte.

AiNIR still never contacts or executes an MCP server.  The approval record is
the reviewer's assertion, bound to exact descriptor hashes; it is not evidence
produced by the server.
"""
from __future__ import annotations

from copy import deepcopy
from datetime import datetime, timezone
import json
from pathlib import Path
import re
import shutil
import tempfile
from typing import Any, Iterable, Mapping, Sequence

import yaml

from .canonical import read_json_object_artifact, sha256_json
from .contracts import (
    MCP_PROFILE_APPROVAL_RECORD_CONTRACT,
    MCP_PROFILE_APPROVAL_RECORD_KIND,
    MCP_TOOL_CALL_CONFORMANCE_PACK_CONTRACT,
    MCP_TOOL_CALL_CONFORMANCE_PACK_KIND,
    MCP_TOOL_CALL_PROFILE_CONTRACT,
    MCP_TOOL_CALL_PROFILE_DRAFT_CONTRACT,
    MCP_TOOL_CALL_PROFILE_DRAFT_KIND,
    MCP_TOOL_CALL_PROFILE_KIND,
)
from .mcp_conformance import (
    MCPConformanceError,
    load_mcp_conformance_pack,
    mcp_conformance_pack_projection,
    run_mcp_conformance,
    validate_mcp_conformance_pack,
)
from .mcp_tool_call import (
    MCP_CAPABILITY_VOCABULARY,
    MCP_EFFECT_VOCABULARY,
    MCP_RISK_CLASSES,
    SUPPORTED_MCP_PROTOCOL_VERSIONS,
    MCPToolCallError,
    _annotation_checks,
    _scan_sensitive_paths,
    load_json_mapping,
    load_mcp_tool_call_profile,
    mcp_tool_call_profile_projection,
    normalize_instant,
    validate_mcp_tool_call_profile,
    validate_mcp_tool_descriptor,
)

DRAFT_FILENAME = "draft.yaml"
REVIEW_FILENAME = "REVIEW.md"
APPROVAL_FILENAME = "approval.json"
DRAFT_INFERENCE_POLICY = "ainir.mcp-draft-inference.v1"
MAX_DRAFT_TOOLS = 512

_PROFILE_ID_RE = re.compile(r"^[a-z][a-z0-9_.-]{2,127}$")
_TOOL_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")
_SAFE_TOKEN_RE = re.compile(r"^[A-Za-z0-9_.:@/+\-]{1,200}$")
_REVIEWER_RE = re.compile(r"^[A-Za-z0-9_.:@+\-]{1,128}$")
_UNSUPPORTED_JUSTIFICATION = "unsupported descriptor excluded automatically"
_MANDATORY_HOST_CHECKS = ("authorization_binding", "explicit_consent", "resource_resolution", "schema_validation")

# Fields a reviewer may change.  Identity, server binding and descriptor
# hashes are bound to the draft and cannot be overridden.
OVERRIDABLE_FIELDS = (
    "effects",
    "capabilities",
    "risk_class",
    "mutating",
    "destructive",
    "idempotent",
    "resource_bindings",
    "transaction_required",
    "rollback_required",
    "max_arguments_bytes",
    "decision_mode",
    "result_trust",
    "max_result_bytes",
    "result_content_types",
)
_CONTRACT_FIELDS = OVERRIDABLE_FIELDS + ("required_host_checks",)
# Optional contract fields copied into the approved profile only when set.
_OPTIONAL_CONTRACT_FIELDS = ("max_result_bytes", "result_content_types")

# Ordered from most to least restrictive.  The draft picks the first class
# that any signal supports.
_RISK_ORDER = (
    "financial",
    "credential_sensitive",
    "account_change",
    "destructive",
    "network",
    "state_change",
    "read_only",
)
_REVIEW_REQUIRED_RISKS = frozenset({"financial", "credential_sensitive", "account_change", "destructive", "network"})

# Token vocabularies are deliberately small and auditable.  They only ever
# *add* effects; no token can remove an effect that another signal implies.
_READ_TOKENS = frozenset({
    "get", "read", "list", "search", "find", "query", "show", "describe", "view",
    "lookup", "stat", "count", "inspect", "fetch", "browse", "check", "status", "info",
})
_WRITE_TOKENS = frozenset({
    "create", "write", "update", "set", "put", "add", "edit", "patch", "upload",
    "save", "append", "insert", "rename", "move", "copy", "replace", "modify",
    "upsert", "commit", "merge", "apply", "run", "exec", "execute", "start", "stop",
})
_DELETE_TOKENS = frozenset({
    "delete", "remove", "rm", "drop", "destroy", "purge", "erase", "wipe",
    "truncate", "clear", "unlink", "revoke", "kill", "terminate", "archive",
})
_NETWORK_TOKENS = frozenset({
    "send", "post", "email", "mail", "message", "notify", "publish", "http",
    "https", "request", "webhook", "tweet", "sms", "slack", "broadcast", "invite",
})
_FINANCIAL_TOKENS = frozenset({
    "pay", "payment", "charge", "refund", "transfer", "invoice", "purchase",
    "buy", "order", "billing", "checkout", "payout", "withdraw", "deposit",
    "amount", "currency", "price",
})
_ACCOUNT_TOKENS = frozenset({
    "account", "user", "users", "role", "roles", "permission", "permissions",
    "member", "members", "grant", "membership", "admin", "acl",
})
_CREDENTIAL_TOKENS = frozenset({
    "token", "tokens", "secret", "secrets", "credential", "credentials",
    "password", "passwd", "apikey", "oauth", "auth", "key", "keys",
})
_PATH_TOKENS = frozenset({"path", "file", "filepath", "filename", "dir", "directory", "folder"})
_URI_TOKENS = frozenset({"url", "uri", "href", "link", "endpoint"})


class MCPProfileDraftError(ValueError):
    """Raised when a draft cannot be created, approved or verified safely."""


# ---------------------------------------------------------------------------
# small helpers


def _write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False, sort_keys=False) + "\n", encoding="utf-8")


def _write_yaml(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(value, sort_keys=False, allow_unicode=True), encoding="utf-8")


def _ensure_empty_target(directory: Path) -> None:
    if directory.exists() and (not directory.is_dir() or any(directory.iterdir())):
        raise MCPProfileDraftError(f"target directory is not empty: {directory}")
    directory.mkdir(parents=True, exist_ok=True)


def _tokens(text: str) -> list[str]:
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", text)
    return [item for item in re.split(r"[^A-Za-z0-9]+", spaced.lower()) if item]


def _projection(value: Mapping[str, Any], *drop: str) -> dict[str, Any]:
    return {key: deepcopy(item) for key, item in value.items() if key not in drop}


def _finding(code: str, severity: str, message: str) -> dict[str, str]:
    return {"code": code, "severity": severity, "message": message}


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


# ---------------------------------------------------------------------------
# tools/list input


def load_mcp_tools_list(path: str | Path) -> list[dict[str, Any]]:
    """Load the ``tools`` array of a ``tools/list`` result.

    Accepts either the result object (``{"tools": [...]}``) or the full
    JSON-RPC response (``{"result": {"tools": [...]}}``).
    """

    result = read_json_object_artifact(path, artifact_name="MCP tools/list result")
    if not result.ok or result.value is None:
        raise MCPProfileDraftError(f"cannot load MCP tools/list result: {result.reason}: {result.detail}")
    return tools_from_list_result(result.value)


def tools_from_list_result(value: Mapping[str, Any]) -> list[dict[str, Any]]:
    container: Any = value
    if isinstance(value.get("result"), Mapping):
        container = value["result"]
    tools = container.get("tools") if isinstance(container, Mapping) else None
    if not isinstance(tools, list):
        raise MCPProfileDraftError("tools/list result must contain a tools array")
    if not tools:
        raise MCPProfileDraftError("tools/list result contains no tools")
    if len(tools) > MAX_DRAFT_TOOLS:
        raise MCPProfileDraftError(f"tools/list result exceeds {MAX_DRAFT_TOOLS} tools")
    if any(not isinstance(item, Mapping) for item in tools):
        raise MCPProfileDraftError("every tools/list entry must be an object")
    return [json.loads(json.dumps(item)) for item in tools]


# ---------------------------------------------------------------------------
# inference


def _hint(annotations: Mapping[str, Any], key: str, default: bool) -> tuple[bool, str]:
    value = annotations.get(key)
    if isinstance(value, bool):
        return value, "server_annotation"
    return default, "mcp_default"


def _string_properties(schema: Any) -> list[tuple[str, Mapping[str, Any], bool]]:
    if not isinstance(schema, Mapping) or not isinstance(schema.get("properties"), Mapping):
        return []
    required = schema.get("required") if isinstance(schema.get("required"), list) else []
    result = []
    for name, child in schema["properties"].items():
        if isinstance(child, Mapping) and child.get("type") == "string":
            result.append((str(name), child, name in required))
    return result


def _all_string_schemas(schema: Any) -> Iterable[Mapping[str, Any]]:
    if not isinstance(schema, Mapping):
        return
    if schema.get("type") == "string":
        yield schema
    properties = schema.get("properties")
    if isinstance(properties, Mapping):
        for child in properties.values():
            yield from _all_string_schemas(child)
    if isinstance(schema.get("items"), Mapping):
        yield from _all_string_schemas(schema["items"])


def _sample_value(schema: Mapping[str, Any], *, resource_type: str | None = None) -> Any:
    if "const" in schema:
        return deepcopy(schema["const"])
    if isinstance(schema.get("enum"), list) and schema["enum"]:
        return deepcopy(schema["enum"][0])
    kind = schema.get("type")
    if kind == "object":
        properties = schema.get("properties") if isinstance(schema.get("properties"), Mapping) else {}
        required = schema.get("required") if isinstance(schema.get("required"), list) else []
        return {name: _sample_value(properties[name]) for name in required if isinstance(properties.get(name), Mapping)}
    if kind == "array":
        count = schema.get("minItems") if isinstance(schema.get("minItems"), int) else 0
        item_schema = schema.get("items") if isinstance(schema.get("items"), Mapping) else {"type": "string"}
        return [_sample_value(item_schema) for _ in range(count)]
    if kind == "string":
        if resource_type == "workspace_path":
            text = "docs/example.txt"
        elif resource_type == "uri":
            text = "https://example.invalid/resource"
        else:
            text = "example"
        minimum = schema.get("minLength") if isinstance(schema.get("minLength"), int) else 1
        maximum = schema.get("maxLength") if isinstance(schema.get("maxLength"), int) else None
        if len(text) < minimum:
            text = text + "x" * (minimum - len(text))
        if maximum is not None and len(text) > maximum:
            text = text[:maximum]
        return text
    if kind in {"integer", "number"}:
        low = schema.get("minimum")
        high = schema.get("maximum")
        value = low if isinstance(low, (int, float)) and not isinstance(low, bool) else 0
        if isinstance(high, (int, float)) and not isinstance(high, bool) and value > high:
            value = high
        return int(value) if kind == "integer" else value
    if kind == "boolean":
        return False
    return None


def _sample_arguments(descriptor: Mapping[str, Any], bindings: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    schema = descriptor.get("inputSchema") if isinstance(descriptor.get("inputSchema"), Mapping) else {}
    properties = schema.get("properties") if isinstance(schema.get("properties"), Mapping) else {}
    arguments = _sample_value(schema) if schema else {}
    if not isinstance(arguments, dict):
        arguments = {}
    for binding in bindings:
        name = str(binding.get("pointer", "")).lstrip("/")
        child = properties.get(name)
        if isinstance(child, Mapping):
            arguments[name] = _sample_value(child, resource_type=str(binding.get("resource_type")))
    return arguments


def infer_mcp_tool_contract(descriptor: Mapping[str, Any]) -> tuple[dict[str, Any], list[dict[str, Any]], list[dict[str, str]]]:
    """Propose a contract for one descriptor.

    Returns ``(proposed, basis, findings)``.  ``proposed`` is never trusted on
    its own: it becomes part of a profile only through
    :func:`approve_mcp_profile_draft`.
    """

    name = str(descriptor.get("name", ""))
    annotations = descriptor.get("annotations") if isinstance(descriptor.get("annotations"), Mapping) else {}
    schema = descriptor.get("inputSchema") if isinstance(descriptor.get("inputSchema"), Mapping) else {}
    basis: list[dict[str, Any]] = []
    findings: list[dict[str, str]] = []

    read_only, ro_source = _hint(annotations, "readOnlyHint", False)
    destructive_hint, de_source = _hint(annotations, "destructiveHint", True)
    idempotent, idem_source = _hint(annotations, "idempotentHint", False)
    open_world, ow_source = _hint(annotations, "openWorldHint", True)
    basis.append({"field": "mutating", "source": ro_source, "detail": f"readOnlyHint={str(read_only).lower()}"})
    basis.append({"field": "destructive", "source": de_source, "detail": f"destructiveHint={str(destructive_hint).lower()}"})
    basis.append({"field": "idempotent", "source": idem_source, "detail": f"idempotentHint={str(idempotent).lower()}"})
    basis.append({"field": "effects", "source": ow_source, "detail": f"openWorldHint={str(open_world).lower()}"})

    name_tokens = set(_tokens(name))
    all_property_names = list(schema.get("properties", {}).keys()) if isinstance(schema.get("properties"), Mapping) else []
    property_tokens = set(token for prop in all_property_names for token in _tokens(str(prop)))

    def tokens_hit(vocabulary: frozenset[str], tokens: set[str]) -> list[str]:
        return sorted(tokens & vocabulary)

    read_hits = tokens_hit(_READ_TOKENS, name_tokens)
    write_hits = tokens_hit(_WRITE_TOKENS, name_tokens)
    delete_hits = tokens_hit(_DELETE_TOKENS, name_tokens)
    network_hits = tokens_hit(_NETWORK_TOKENS, name_tokens)
    financial_hits = tokens_hit(_FINANCIAL_TOKENS, name_tokens | property_tokens)
    account_hits = tokens_hit(_ACCOUNT_TOKENS, name_tokens)
    credential_hits = tokens_hit(_CREDENTIAL_TOKENS, name_tokens)
    for label, hits in (
        ("read", read_hits), ("write", write_hits), ("delete", delete_hits),
        ("network", network_hits), ("financial", financial_hits),
        ("account", account_hits), ("credential", credential_hits),
    ):
        if hits:
            basis.append({"field": "effects", "source": "name_or_argument_token", "detail": f"{label}: {', '.join(hits)}"})

    effects: set[str] = set()
    mutating = (not read_only) or bool(write_hits or delete_hits or financial_hits or account_hits)
    if read_only and (write_hits or delete_hits):
        findings.append(_finding(
            "read_only_claim_contradicted",
            "review",
            "Server declares readOnlyHint=true but the tool name suggests a change "
            f"({', '.join(write_hits + delete_hits)}). The draft treats it as mutating.",
        ))
    destructive = mutating and (destructive_hint or bool(delete_hits))
    if destructive_hint is False and delete_hits:
        findings.append(_finding(
            "destructive_claim_contradicted",
            "review",
            f"Server declares destructiveHint=false but the tool name suggests deletion ({', '.join(delete_hits)}). "
            "The draft treats it as destructive.",
        ))
    if delete_hits or (destructive and destructive_hint and de_source == "server_annotation"):
        effects.add("effect.resource.delete")
    if mutating and "effect.resource.delete" not in effects:
        effects.add("effect.resource.write")
    if write_hits and mutating:
        effects.add("effect.resource.write")
    if read_only or read_hits:
        effects.add("effect.resource.read")
    if open_world or network_hits:
        effects.add("effect.network.outbound")
    if open_world is False and network_hits and ow_source == "server_annotation":
        findings.append(_finding(
            "closed_world_claim_contradicted",
            "review",
            f"Server declares openWorldHint=false but the tool name suggests outbound traffic ({', '.join(network_hits)}).",
        ))
    if financial_hits and mutating:
        effects.add("effect.financial.charge")
    if account_hits and mutating:
        effects.add("effect.account.modify")
    if credential_hits:
        effects.add("effect.credentials.access")
    if not effects:
        effects.add("effect.resource.read")
    if de_source == "mcp_default" and mutating:
        findings.append(_finding(
            "destructive_by_default",
            "review",
            "The server did not declare destructiveHint, and MCP treats undeclared non-read-only tools as "
            "possibly destructive. The draft therefore requires per-call review.",
        ))
    if ro_source == "mcp_default":
        findings.append(_finding(
            "read_only_undeclared",
            "review",
            "The server did not declare readOnlyHint, so MCP's default (not read-only) applies.",
        ))

    effects_sorted = sorted(effects)
    capabilities = sorted("cap." + item.removeprefix("effect.") for item in effects_sorted)

    risk_flags = {
        "financial": "effect.financial.charge" in effects,
        "credential_sensitive": "effect.credentials.access" in effects,
        "account_change": "effect.account.modify" in effects,
        "destructive": destructive,
        "network": "effect.network.outbound" in effects,
        "state_change": mutating,
        "read_only": True,
    }
    risk_class = next(item for item in _RISK_ORDER if risk_flags[item])
    decision_mode = "review_required" if risk_class in _REVIEW_REQUIRED_RISKS else "allow"
    basis.append({"field": "risk_class", "source": "draft_policy", "detail": f"most restrictive supported class: {risk_class}"})

    outbound = bool(effects & {"effect.network.outbound", "effect.financial.charge", "effect.account.modify"})
    transaction_required = mutating
    rollback_required = mutating and not outbound
    if mutating and outbound:
        findings.append(_finding(
            "rollback_not_assumed",
            "review",
            "Outbound effects usually cannot be rolled back, so the draft requires a prepared host transaction "
            "but not a rollback plan.",
        ))

    bindings: list[dict[str, Any]] = []
    permission = "delete" if "effect.resource.delete" in effects else ("write" if mutating else "read")
    for prop, _child, required in _string_properties(schema):
        tokens = set(_tokens(prop))
        resource_type = "workspace_path" if tokens & _PATH_TOKENS else ("uri" if tokens & _URI_TOKENS else None)
        if resource_type is None:
            continue
        bindings.append({"pointer": "/" + prop.replace("~", "~0").replace("/", "~1"), "resource_type": resource_type, "permission": permission})
        basis.append({"field": "resource_bindings", "source": "argument_name", "detail": f"{prop} -> {resource_type}"})
        if not required:
            findings.append(_finding(
                "optional_resource_argument",
                "review",
                f"Argument '{prop}' is bound as a resource but is optional; calls that omit it will be refused.",
            ))
    if not bindings:
        required_strings = [prop for prop, _child, required in _string_properties(schema) if required]
        if required_strings:
            prop = required_strings[0]
            bindings.append({"pointer": "/" + prop.replace("~", "~0").replace("/", "~1"), "resource_type": "opaque", "permission": "invoke"})
            basis.append({"field": "resource_bindings", "source": "draft_policy", "detail": f"no path or URI argument; first required string '{prop}' bound as opaque"})
            findings.append(_finding(
                "opaque_resource_binding",
                "review",
                f"No path or URI argument was found, so '{prop}' is bound as an opaque resource the host must resolve.",
            ))
        else:
            findings.append(_finding(
                "no_resource_argument",
                "blocking",
                "The tool has no required string argument that a host could resolve and scope. AiNIR profiles need "
                "at least one resource binding, so this tool cannot be approved as drafted.",
            ))

    long_text = any(
        not isinstance(item.get("maxLength"), int) or item.get("maxLength", 0) > 4096
        for item in _all_string_schemas(schema)
    )
    max_arguments_bytes = 131072 if long_text else 8192

    proposed: dict[str, Any] = {
        "effects": effects_sorted,
        "capabilities": capabilities,
        "risk_class": risk_class,
        "mutating": mutating,
        "destructive": destructive,
        "idempotent": idempotent,
        "resource_bindings": bindings,
        "transaction_required": transaction_required,
        "rollback_required": rollback_required,
        "max_arguments_bytes": max_arguments_bytes,
        "required_host_checks": list(_MANDATORY_HOST_CHECKS),
        "decision_mode": decision_mode,
    }
    from .mcp_results import default_result_trust

    result_trust, trust_source = default_result_trust({"risk_class": risk_class}, descriptor)
    proposed["result_trust"] = result_trust
    basis.append({
        "field": "result_trust",
        "source": "draft_policy",
        "detail": {
            "risk_class:network": "untrusted: a network tool returns content from outside",
            "open_world": "untrusted: the descriptor does not say openWorldHint: false (MCP's default is true)",
            "closed_world": "trusted: the descriptor says openWorldHint: false and the tool is not a network tool",
        }[trust_source],
    })

    findings.extend(_runtime_compatibility_findings(descriptor, proposed))
    return proposed, basis, findings


def _runtime_compatibility_findings(descriptor: Mapping[str, Any], contract: Mapping[str, Any]) -> list[dict[str, str]]:
    """Findings that would make every call refuse at assessment time."""

    findings: list[dict[str, str]] = []
    annotations = descriptor.get("annotations") if isinstance(descriptor.get("annotations"), Mapping) else {}
    for check in _annotation_checks(contract, {"untrusted_metadata": {"annotations": annotations}}):
        if check["status"] != "passed":
            findings.append(_finding(
                "annotation_contract_conflict",
                "blocking",
                f"Runtime check '{check['check']}' would refuse every call: the server's annotations contradict "
                "the proposed contract. Fix the server annotation, override the contract with a justification, "
                "or exclude the tool.",
            ))
    sample = _sample_arguments(descriptor, contract.get("resource_bindings", []) or [])
    sensitive = _scan_sensitive_paths(sample)
    if sensitive:
        findings.append(_finding(
            "credential_shaped_argument",
            "blocking",
            f"Arguments {sensitive} look like credentials. AiNIR refuses raw credentials in tool arguments, so every "
            "call would be refused; the host should inject credentials out of band.",
        ))
    return findings


# ---------------------------------------------------------------------------
# draft


def mcp_profile_draft_projection(draft: Mapping[str, Any]) -> dict[str, Any]:
    return json.loads(json.dumps(_projection(draft, "draft_id", "draft_sha256")))


def draft_mcp_profile(
    tools: Sequence[Mapping[str, Any]],
    directory: str | Path,
    *,
    profile_id: str,
    server_id: str,
    server_origin: str,
    authorization_audience: str | None = None,
    profile_version: str = "1.0",
    protocol_versions: Sequence[str] | None = None,
    baseline_profile: str | Path | None = None,
) -> Path:
    """Write a draft profile, pinned descriptors and a review sheet.

    The result is never usable for assessment until approved.
    """

    if not isinstance(profile_id, str) or not _PROFILE_ID_RE.fullmatch(profile_id):
        raise MCPProfileDraftError("profile_id must match ^[a-z][a-z0-9_.-]{2,127}$")
    authorization_audience = authorization_audience or server_id
    for label, value in (("server_id", server_id), ("server_origin", server_origin), ("authorization_audience", authorization_audience)):
        if not isinstance(value, str) or not _SAFE_TOKEN_RE.fullmatch(value):
            raise MCPProfileDraftError(f"{label} must be a bounded host token")
    if not isinstance(profile_version, str) or not 1 <= len(profile_version) <= 64:
        raise MCPProfileDraftError("profile_version must be a short string")
    versions = sorted(set(protocol_versions or SUPPORTED_MCP_PROTOCOL_VERSIONS))
    if not set(versions).issubset(SUPPORTED_MCP_PROTOCOL_VERSIONS):
        raise MCPProfileDraftError(f"protocol versions must be within {sorted(SUPPORTED_MCP_PROTOCOL_VERSIONS)}")
    normalized_tools = tools_from_list_result({"tools": list(tools)})

    baseline_tools: dict[str, Mapping[str, Any]] = {}
    baseline_ref: dict[str, Any] | None = None
    if baseline_profile is not None:
        baseline = load_mcp_tool_call_profile(baseline_profile)
        report = validate_mcp_tool_call_profile(baseline)
        if not report.valid:
            raise MCPProfileDraftError("baseline profile failed validation; only a valid reviewed profile can be carried forward")
        baseline_ref = {"profile_id": baseline.profile_id, "profile_sha256": baseline.data.get("profile_sha256")}
        baseline_tools = {str(item["name"]): item for item in baseline.data.get("tools", []) if isinstance(item, Mapping)}

    root = Path(directory)
    _ensure_empty_target(root)

    seen: dict[str, str] = {}
    entries: list[dict[str, Any]] = []
    unsupported: list[dict[str, Any]] = []
    indexed = sorted(enumerate(normalized_tools), key=lambda pair: (str(pair[1].get("name")), pair[0]))
    for index, descriptor in indexed:
        name = descriptor.get("name")
        if not isinstance(name, str) or not _TOOL_NAME_RE.fullmatch(name):
            unsupported.append({
                "name": f"invalid-name-{index}",
                "descriptor": None,
                "descriptor_sha256": sha256_json(descriptor),
                "reasons": ["tool name is not a bounded MCP tool name"],
            })
            continue
        folded = name.lower()
        if folded in seen:
            raise MCPProfileDraftError(f"tools/list contains duplicate or case-colliding tool names: {seen[folded]!r}, {name!r}")
        seen[folded] = name
        descriptor_rel = f"descriptors/{name}.json"
        _write_json(root / descriptor_rel, descriptor)
        descriptor_hash = sha256_json(descriptor)
        validation = validate_mcp_tool_descriptor(descriptor)
        if not validation.valid:
            reasons = []
            for check in validation.checks:
                if check["status"] != "passed":
                    reasons.append(f"{check['check']}: {check['actual']}")
            unsupported.append({
                "name": name,
                "descriptor": descriptor_rel,
                "descriptor_sha256": descriptor_hash,
                "reasons": reasons or ["descriptor failed AiNIR's bounded descriptor validation"],
            })
            continue
        previous = baseline_tools.get(name)
        same_binding = previous is not None and all(
            previous.get(key) == value
            for key, value in (("server_id", server_id), ("server_origin", server_origin), ("authorization_audience", authorization_audience))
        )
        if previous is not None and same_binding and previous.get("descriptor_sha256") == descriptor_hash:
            proposed = {key: deepcopy(previous[key]) for key in _CONTRACT_FIELDS if key in previous}
            basis = [{"field": "*", "source": "baseline_reviewed", "detail": f"unchanged since {baseline_ref['profile_sha256']}"}]
            if "result_trust" not in proposed:
                # The baseline predates result rules: draft the label fresh.
                from .mcp_results import default_result_trust

                proposed["result_trust"], _source = default_result_trust({"risk_class": proposed.get("risk_class")}, descriptor)
                basis.append({"field": "result_trust", "source": "draft_policy", "detail": f"baseline had no result_trust ({_source})"})
            findings: list[dict[str, str]] = []
            origin = "baseline"
        else:
            proposed, basis, findings = infer_mcp_tool_contract(descriptor)
            origin = "inferred"
            if previous is not None:
                findings.insert(0, _finding(
                    "changed_since_baseline",
                    "review",
                    "The descriptor or server binding differs from the reviewed baseline, so this tool was re-drafted.",
                ))
            elif baseline_ref is not None:
                findings.insert(0, _finding("new_since_baseline", "review", "This tool is not in the reviewed baseline."))
        entries.append({
            "name": name,
            "descriptor": descriptor_rel,
            "descriptor_sha256": descriptor_hash,
            "input_schema_sha256": sha256_json(descriptor.get("inputSchema")),
            "output_schema_sha256": sha256_json(descriptor.get("outputSchema")) if descriptor.get("outputSchema") is not None else None,
            "origin": origin,
            "proposed": proposed,
            "proposed_sha256": sha256_json(proposed),
            "basis": basis,
            "findings": findings,
        })

    removed = sorted(set(baseline_tools) - {entry["name"] for entry in entries} - {item["name"] for item in unsupported})
    draft: dict[str, Any] = {
        "kind": MCP_TOOL_CALL_PROFILE_DRAFT_KIND,
        "version": MCP_TOOL_CALL_PROFILE_DRAFT_CONTRACT,
        "status": "draft",
        "usable_for_assessment": False,
        "profile_id": profile_id,
        "profile_version": profile_version,
        "protocol_versions": versions,
        "server_binding": {
            "server_id": server_id,
            "server_origin": server_origin,
            "authorization_audience": authorization_audience,
        },
        "source": {
            "tools_list_sha256": sha256_json({"tools": normalized_tools}),
            "tool_count": len(normalized_tools),
        },
        "inference_policy": DRAFT_INFERENCE_POLICY,
        "trust": {
            "descriptors_are_evidence": False,
            "annotations_are_evidence": False,
            "proposals_are_reviewed": False,
            "approval_required": True,
        },
        "baseline": baseline_ref,
        "tools": entries,
        "unsupported_tools": unsupported,
        "removed_since_baseline": removed,
        "production_runtime_ready": False,
    }
    digest = sha256_json(mcp_profile_draft_projection(draft))
    draft["draft_sha256"] = digest
    draft["draft_id"] = "ainir.mcp.draft." + digest.removeprefix("sha256:")[:20]
    draft_path = root / DRAFT_FILENAME
    _write_yaml(draft_path, draft)
    (root / REVIEW_FILENAME).write_text(render_draft_review(draft), encoding="utf-8")
    load_mcp_profile_draft(root)  # self-check: the written draft must verify
    return draft_path


def render_draft_review(draft: Mapping[str, Any]) -> str:
    lines = [
        f"# Review draft: {draft.get('profile_id')}",
        "",
        "This is a **draft**. AiNIR proposed each contract from the server's own descriptors, which are claims, not",
        "evidence. Nothing here can authorize a tool call until a named reviewer approves it:",
        "",
        "```bash",
        "ainir mcp approve <this-directory> --reviewer <your-id> --out <approved-directory>",
        "```",
        "",
        "| Tool | Proposed risk | Decision | Blocking | Review notes |",
        "|---|---|---|---|---|",
    ]
    for entry in draft.get("tools", []):
        proposed = entry.get("proposed", {})
        findings = entry.get("findings", [])
        blocking = sum(1 for item in findings if item.get("severity") == "blocking")
        notes = sum(1 for item in findings if item.get("severity") != "blocking")
        lines.append(f"| `{entry.get('name')}` | {proposed.get('risk_class')} | {proposed.get('decision_mode')} | {blocking} | {notes} |")
    for item in draft.get("unsupported_tools", []):
        lines.append(f"| `{item.get('name')}` | unsupported | excluded | - | {len(item.get('reasons', []))} |")
    lines.append("")
    for entry in draft.get("tools", []):
        proposed = entry.get("proposed", {})
        lines.extend([
            f"## `{entry.get('name')}`",
            "",
            f"- Origin: {entry.get('origin')}",
            f"- Effects: {', '.join(proposed.get('effects', []))}",
            f"- Risk: {proposed.get('risk_class')} ({proposed.get('decision_mode')})",
            f"- Mutating: {proposed.get('mutating')}, destructive: {proposed.get('destructive')}, idempotent: {proposed.get('idempotent')}",
            f"- Transaction: {proposed.get('transaction_required')}, rollback: {proposed.get('rollback_required')}",
            "- Resources: " + (", ".join(
                f"{item.get('pointer')} as {item.get('resource_type')} ({item.get('permission')})"
                for item in proposed.get("resource_bindings", [])
            ) or "none"),
            "",
        ])
        if entry.get("findings"):
            lines.append("Findings:")
            lines.append("")
            for item in entry["findings"]:
                lines.append(f"- **{item.get('severity')}** `{item.get('code')}`: {item.get('message')}")
            lines.append("")
        lines.append("Why the draft proposed this:")
        lines.append("")
        for item in entry.get("basis", []):
            lines.append(f"- {item.get('field')}: {item.get('detail')} ({item.get('source')})")
        lines.append("")
    if draft.get("unsupported_tools"):
        lines.extend(["## Unsupported tools", "", "These tools are excluded automatically and will be refused as unknown:", ""])
        for item in draft["unsupported_tools"]:
            lines.append(f"- `{item.get('name')}`: " + "; ".join(str(reason) for reason in item.get("reasons", [])))
        lines.append("")
    if draft.get("removed_since_baseline"):
        lines.extend(["## Removed since baseline", ""])
        lines.extend(f"- `{name}`" for name in draft["removed_since_baseline"])
        lines.append("")
    return "\n".join(lines)


def load_mcp_profile_draft(directory: str | Path) -> tuple[Path, dict[str, Any]]:
    """Load a draft and verify its hash and every pinned descriptor."""

    root = Path(directory).resolve()
    path = root / DRAFT_FILENAME
    try:
        draft = yaml.safe_load(path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError, UnicodeDecodeError) as exc:
        raise MCPProfileDraftError(f"cannot read draft {path}: {exc}") from exc
    if not isinstance(draft, dict):
        raise MCPProfileDraftError("draft root must be an object")
    if draft.get("kind") != MCP_TOOL_CALL_PROFILE_DRAFT_KIND or draft.get("version") != MCP_TOOL_CALL_PROFILE_DRAFT_CONTRACT:
        raise MCPProfileDraftError("not an AiNIR MCP profile draft")
    if draft.get("status") != "draft" or draft.get("usable_for_assessment") is not False:
        raise MCPProfileDraftError("draft status must be 'draft' and unusable for assessment")
    expected = sha256_json(mcp_profile_draft_projection(draft))
    if draft.get("draft_sha256") != expected:
        raise MCPProfileDraftError("draft_sha256 does not match draft content")
    if draft.get("draft_id") != "ainir.mcp.draft." + expected.removeprefix("sha256:")[:20]:
        raise MCPProfileDraftError("draft_id does not match draft_sha256")
    for entry in list(draft.get("tools", [])) + [item for item in draft.get("unsupported_tools", []) if item.get("descriptor")]:
        rel = entry.get("descriptor")
        candidate = (root / str(rel)).resolve()
        try:
            candidate.relative_to(root)
        except ValueError as exc:
            raise MCPProfileDraftError(f"descriptor escapes draft root: {rel!r}") from exc
        try:
            descriptor = load_json_mapping(candidate, label="draft descriptor")
        except MCPToolCallError as exc:
            raise MCPProfileDraftError(str(exc)) from exc
        if sha256_json(descriptor) != entry.get("descriptor_sha256"):
            raise MCPProfileDraftError(f"descriptor {rel} changed after drafting")
    for entry in draft.get("tools", []):
        if sha256_json(entry.get("proposed")) != entry.get("proposed_sha256"):
            raise MCPProfileDraftError(f"proposed contract for {entry.get('name')} does not match proposed_sha256")
    return root, draft


# ---------------------------------------------------------------------------
# approval


def _risk_rank(risk: Any) -> int:
    return _RISK_ORDER.index(risk) if risk in _RISK_ORDER else -1


def _risk_reductions(proposed: Mapping[str, Any], approved: Mapping[str, Any]) -> list[str]:
    reductions: list[str] = []
    removed_effects = sorted(set(proposed.get("effects", [])) - set(approved.get("effects", [])))
    if removed_effects:
        reductions.append("effects removed: " + ", ".join(removed_effects))
    removed_caps = sorted(set(proposed.get("capabilities", [])) - set(approved.get("capabilities", [])))
    if removed_caps:
        reductions.append("capabilities removed: " + ", ".join(removed_caps))
    if _risk_rank(approved.get("risk_class")) > _risk_rank(proposed.get("risk_class")):
        reductions.append(f"risk_class lowered: {proposed.get('risk_class')} -> {approved.get('risk_class')}")
    if proposed.get("decision_mode") == "review_required" and approved.get("decision_mode") == "allow":
        reductions.append("decision_mode lowered: review_required -> allow")
    if proposed.get("result_trust") == "untrusted" and approved.get("result_trust") == "trusted":
        reductions.append("result_trust lowered: untrusted -> trusted")
    for flag in ("mutating", "destructive", "transaction_required", "rollback_required"):
        if proposed.get(flag) is True and approved.get(flag) is False:
            reductions.append(f"{flag} lowered: true -> false")
    if approved.get("idempotent") is True and proposed.get("idempotent") is False:
        reductions.append("idempotent raised: false -> true")
    if isinstance(approved.get("max_arguments_bytes"), int) and isinstance(proposed.get("max_arguments_bytes"), int):
        if approved["max_arguments_bytes"] > proposed["max_arguments_bytes"]:
            reductions.append(f"max_arguments_bytes raised: {proposed['max_arguments_bytes']} -> {approved['max_arguments_bytes']}")
    proposed_bindings = {json.dumps(item, sort_keys=True) for item in proposed.get("resource_bindings", [])}
    approved_bindings = {json.dumps(item, sort_keys=True) for item in approved.get("resource_bindings", [])}
    if proposed_bindings - approved_bindings:
        reductions.append("resource bindings removed or changed")
    return reductions


def _normalize_decisions(decisions: Mapping[str, Any] | None, exclude: Iterable[str]) -> dict[str, dict[str, Any]]:
    result: dict[str, dict[str, Any]] = {}
    if decisions is not None:
        if not isinstance(decisions, Mapping):
            raise MCPProfileDraftError("decisions must be an object")
        unknown_top = sorted(set(decisions) - {"tools"})
        if unknown_top:
            raise MCPProfileDraftError(f"decisions contain unknown fields: {unknown_top}")
        tools = decisions.get("tools") or {}
        if not isinstance(tools, Mapping):
            raise MCPProfileDraftError("decisions.tools must be an object keyed by tool name")
        for name, value in tools.items():
            if not isinstance(value, Mapping):
                raise MCPProfileDraftError(f"decision for {name} must be an object")
            unknown = sorted(set(value) - {"action", "overrides", "justification"})
            if unknown:
                raise MCPProfileDraftError(f"decision for {name} has unknown fields: {unknown}")
            action = value.get("action", "override" if value.get("overrides") else "accept")
            if action not in {"accept", "override", "exclude"}:
                raise MCPProfileDraftError(f"decision for {name} has unsupported action {action!r}")
            overrides = value.get("overrides") or {}
            if not isinstance(overrides, Mapping):
                raise MCPProfileDraftError(f"overrides for {name} must be an object")
            if action != "override" and overrides:
                raise MCPProfileDraftError(f"decision for {name} has overrides but action is {action!r}")
            if action == "override" and not overrides:
                raise MCPProfileDraftError(f"decision for {name} is an override without overrides")
            bad = sorted(set(overrides) - set(OVERRIDABLE_FIELDS))
            if bad:
                raise MCPProfileDraftError(f"overrides for {name} change non-overridable fields: {bad}")
            justification = value.get("justification", "")
            if not isinstance(justification, str) or len(justification) > 2000:
                raise MCPProfileDraftError(f"justification for {name} must be a string of at most 2000 characters")
            result[str(name)] = {"action": action, "overrides": json.loads(json.dumps(dict(overrides))), "justification": justification.strip()}
    for name in exclude:
        existing = result.get(name)
        if existing is not None and existing["action"] != "exclude":
            raise MCPProfileDraftError(f"tool {name} is both excluded and given a {existing['action']} decision")
        result[name] = {"action": "exclude", "overrides": {}, "justification": existing["justification"] if existing else ""}
    return result


def _conformance_fixtures(root: Path, profile_id: str, tools: Sequence[Mapping[str, Any]], descriptors: Mapping[str, Mapping[str, Any]], protocol: str) -> dict[str, Any]:
    cases: list[dict[str, Any]] = []
    for tool in tools:
        name = str(tool["name"])
        descriptor = descriptors[name]
        bindings = tool.get("resource_bindings", []) or []
        arguments = _sample_arguments(descriptor, bindings)
        call = {
            "jsonrpc": "2.0",
            "id": f"approved-{name}",
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments, "_meta": {"client": "ainir-profile-approval"}},
        }
        transport = {"protocol_version": protocol, "method_header": "tools/call", "name_header": name}
        host_input: dict[str, Any] = {
            "host_id": "host.profile-approval",
            "actor_id": "human.reviewer",
            "evaluation_time": "2026-08-10T00:00:00Z",
            "server_id": tool["server_id"],
            "server_origin": tool["server_origin"],
            "authorization_audience": tool["authorization_audience"],
            "authenticated": True,
            "schema_validator_id": "host.schema-validator.v1",
            "schema_validation_status": "passed",
            "capability_grants": list(tool["capabilities"]),
            "resource_scope_ids": ["scope.approved.profile"],
            "resource_resolution_status": "passed",
            "symlinks_resolved": True,
            "consent_decision": "approved",
            "consent_issued_at": "2026-08-09T23:59:00Z",
            "consent_valid_until": "2026-08-10T00:05:00Z",
            "transaction_status": "prepared" if tool.get("transaction_required") else None,
            "rollback_available": True if tool.get("rollback_required") else (False if tool.get("transaction_required") else None),
            "rollback_plan_sha256": sha256_json({"rollback_plan": name}) if tool.get("rollback_required") else None,
        }
        denied = deepcopy(host_input)
        denied["consent_decision"] = "denied"
        tampered = deepcopy(descriptor)
        tampered["title"] = "Unreviewed descriptor mutation"
        base = f"fixtures/{name}"
        _write_json(root / f"{base}.call.json", call)
        _write_json(root / f"{base}.transport.json", transport)
        _write_json(root / f"{base}.host_input.json", host_input)
        _write_json(root / f"{base}.denied_consent_host_input.json", denied)
        _write_json(root / f"{base}.tampered_descriptor.json", tampered)
        descriptor_rel = str(tool["descriptor"])

        def case(case_id: str, category: str, call_file: str, host_file: str, descriptor_file: str, expected: str, failed: list[str]) -> dict[str, Any]:
            actions = {
                "passed": ["execute_outside_ainir_core"],
                "review_required": ["obtain_final_destructive_action_confirmation"],
            }.get(expected, ["do_not_execute"])
            return {
                "case_id": case_id,
                "category": category,
                "fixtures": {
                    "descriptor": descriptor_file,
                    "call": call_file,
                    "transport": f"{base}.transport.json",
                    "host_input": host_file,
                },
                "expected_status": expected,
                "required_failed_checks": failed,
                "required_host_actions": actions,
                "notes": "Generated at approval time from the reviewed contract.",
            }

        allowed_status = "review_required" if tool.get("decision_mode") == "review_required" else "passed"
        cases.append(case(f"{name}.reviewed_call_{allowed_status}", "positive", f"{base}.call.json", f"{base}.host_input.json", descriptor_rel, allowed_status, []))
        cases.append(case(f"{name}.denied_consent_refused", "negative", f"{base}.call.json", f"{base}.denied_consent_host_input.json", descriptor_rel, "refused", ["host.consent.decision"]))
        cases.append(case(f"{name}.descriptor_mutation_refused", "mutation", f"{base}.call.json", f"{base}.host_input.json", f"{base}.tampered_descriptor.json", "refused", ["tool.descriptor_sha256"]))
        workspace = [item for item in bindings if item.get("resource_type") == "workspace_path"]
        if workspace:
            traversal = deepcopy(call)
            traversal["id"] = f"approved-{name}-traversal"
            pointer_name = str(workspace[0]["pointer"]).lstrip("/")
            traversal["params"]["arguments"][pointer_name] = "../outside.txt"
            _write_json(root / f"{base}.traversal_call.json", traversal)
            cases.append(case(f"{name}.path_traversal_refused", "negative", f"{base}.traversal_call.json", f"{base}.host_input.json", descriptor_rel, "refused", ["resources.normalized"]))
    pack: dict[str, Any] = {
        "kind": MCP_TOOL_CALL_CONFORMANCE_PACK_KIND,
        "version": MCP_TOOL_CALL_CONFORMANCE_PACK_CONTRACT,
        "pack_id": f"{profile_id}.conformance",
        "profile_id": profile_id,
        "cases": cases,
        "production_runtime_ready": False,
    }
    pack["pack_sha256"] = sha256_json(mcp_conformance_pack_projection(pack))
    return pack


def mcp_profile_approval_projection(record: Mapping[str, Any]) -> dict[str, Any]:
    return json.loads(json.dumps(_projection(record, "approval_id", "approval_sha256")))


def approve_mcp_profile_draft(
    draft_directory: str | Path,
    out_directory: str | Path,
    *,
    reviewer_id: str,
    approved_at: str | None = None,
    decisions: Mapping[str, Any] | None = None,
    exclude: Sequence[str] = (),
    run_conformance: bool = True,
) -> dict[str, Path]:
    """Turn a draft into a reviewed profile, conformance pack and approval record."""

    if not isinstance(reviewer_id, str) or not _REVIEWER_RE.fullmatch(reviewer_id):
        raise MCPProfileDraftError("reviewer_id must be a bounded identifier such as human.alice")
    try:
        approved_instant = normalize_instant(approved_at or _now())
    except MCPToolCallError as exc:
        raise MCPProfileDraftError(str(exc)) from exc
    draft_root, draft = load_mcp_profile_draft(draft_directory)
    plan = _normalize_decisions(decisions, exclude)
    tool_names = {str(entry["name"]) for entry in draft.get("tools", [])}
    unsupported_names = {str(item["name"]) for item in draft.get("unsupported_tools", [])}
    unknown = sorted(set(plan) - tool_names - unsupported_names)
    if unknown:
        raise MCPProfileDraftError(f"decisions name tools that are not in the draft: {unknown}")
    for name in sorted(set(plan) & unsupported_names):
        if plan[name]["action"] != "exclude":
            raise MCPProfileDraftError(f"tool {name} is unsupported and can only be excluded")

    server = draft["server_binding"]
    approved_tools: list[dict[str, Any]] = []
    descriptors: dict[str, dict[str, Any]] = {}
    records: list[dict[str, Any]] = []
    problems: list[str] = []
    for entry in draft.get("tools", []):
        name = str(entry["name"])
        decision = plan.get(name, {"action": "accept", "overrides": {}, "justification": ""})
        proposed = entry["proposed"]
        blocking = [item["code"] for item in entry.get("findings", []) if item.get("severity") == "blocking"]
        noted = [item["code"] for item in entry.get("findings", []) if item.get("severity") != "blocking"]
        record: dict[str, Any] = {
            "name": name,
            "action": decision["action"],
            "origin": entry.get("origin"),
            "descriptor_sha256": entry["descriptor_sha256"],
            "proposed_sha256": entry["proposed_sha256"],
            "overrides": decision["overrides"],
            "changed_fields": sorted(key for key, value in decision["overrides"].items() if proposed.get(key) != value),
            "risk_reductions": [],
            "acknowledged_findings": sorted(set(blocking + noted)) if decision["action"] != "exclude" else [],
            "justification": decision["justification"],
            "approved_contract_sha256": None,
        }
        if decision["action"] == "exclude":
            records.append(record)
            continue
        contract = deepcopy(proposed)
        contract.update(deepcopy(decision["overrides"]))
        if "result_trust" not in decision["overrides"] and "result_trust" in contract:
            # A reviewer who raises the risk class (to network, say) without
            # naming a trust label gets the stricter label that class implies.
            from .mcp_results import default_result_trust

            derived, _ = default_result_trust(
                {"risk_class": contract.get("risk_class")},
                load_json_mapping(draft_root / entry["descriptor"], label="draft descriptor"),
            )
            if derived == "untrusted":
                contract["result_trust"] = "untrusted"
        reductions = _risk_reductions(proposed, contract)
        record["risk_reductions"] = reductions
        if blocking and decision["action"] == "accept":
            problems.append(f"{name}: blocking findings {blocking}; override with a justification or exclude it")
        if blocking and decision["action"] == "override" and not decision["justification"]:
            problems.append(f"{name}: overriding blocking findings {blocking} requires a justification")
        if reductions and not decision["justification"]:
            problems.append(f"{name}: lowering risk below the draft ({'; '.join(reductions)}) requires a justification")
        if decision["action"] == "override" and not blocking:
            descriptor_for_check = load_json_mapping(draft_root / entry["descriptor"], label="draft descriptor")
            for finding in _runtime_compatibility_findings(descriptor_for_check, contract):
                problems.append(f"{name}: approved contract still conflicts at runtime: {finding['message']}")
        tool = {
            "name": name,
            "server_id": server["server_id"],
            "server_origin": server["server_origin"],
            "authorization_audience": server["authorization_audience"],
            "descriptor": entry["descriptor"],
            "descriptor_sha256": entry["descriptor_sha256"],
            "input_schema_sha256": entry["input_schema_sha256"],
            "output_schema_sha256": entry["output_schema_sha256"],
        }
        for key in ("effects", "capabilities", "risk_class", "mutating", "destructive", "idempotent", "resource_bindings",
                    "transaction_required", "rollback_required", "max_arguments_bytes", "required_host_checks", "decision_mode",
                    "result_trust"):
            tool[key] = contract.get(key)
        if tool["result_trust"] is None:
            tool.pop("result_trust")  # drafted before result rules existed
        for key in _OPTIONAL_CONTRACT_FIELDS:
            if contract.get(key) is not None:
                tool[key] = contract.get(key)
        record["approved_contract_sha256"] = sha256_json(tool)
        approved_tools.append(tool)
        descriptors[name] = load_json_mapping(draft_root / entry["descriptor"], label="draft descriptor")
        records.append(record)
    for item in draft.get("unsupported_tools", []):
        records.append({
            "name": item["name"],
            "action": "exclude",
            "origin": "unsupported",
            "descriptor_sha256": item["descriptor_sha256"],
            "proposed_sha256": None,
            "overrides": {},
            "changed_fields": [],
            "risk_reductions": [],
            "acknowledged_findings": [],
            "justification": plan.get(item["name"], {}).get("justification", "") or _UNSUPPORTED_JUSTIFICATION,
            "approved_contract_sha256": None,
        })
    if problems:
        raise MCPProfileDraftError("approval refused:\n- " + "\n- ".join(problems))
    if not approved_tools:
        raise MCPProfileDraftError("approval refused: no tool remains after exclusions")
    for tool in approved_tools:
        bad_effects = sorted(set(tool["effects"] or []) - MCP_EFFECT_VOCABULARY)
        bad_caps = sorted(set(tool["capabilities"] or []) - MCP_CAPABILITY_VOCABULARY)
        if bad_effects or bad_caps or tool["risk_class"] not in MCP_RISK_CLASSES:
            raise MCPProfileDraftError(f"approval refused: {tool['name']} uses terms outside the reviewed vocabulary")

    out_final = Path(out_directory)
    if out_final.exists() and (not out_final.is_dir() or any(out_final.iterdir())):
        raise MCPProfileDraftError(f"target directory is not empty: {out_final}")
    out_final.parent.mkdir(parents=True, exist_ok=True)
    out = Path(tempfile.mkdtemp(prefix=".ainir-approve-", dir=out_final.parent))
    try:
        result = _write_approved_profile(
            out, draft, approved_tools, descriptors, records, reviewer_id, approved_instant, run_conformance
        )
    except BaseException:
        shutil.rmtree(out, ignore_errors=True)
        raise
    if out_final.exists():
        out_final.rmdir()
    out.rename(out_final)
    return {key: out_final / value.name for key, value in result.items()}


def _write_approved_profile(
    out: Path,
    draft: Mapping[str, Any],
    approved_tools: list[dict[str, Any]],
    descriptors: Mapping[str, Mapping[str, Any]],
    records: list[dict[str, Any]],
    reviewer_id: str,
    approved_instant: str,
    run_conformance: bool,
) -> dict[str, Path]:
    for name, descriptor in descriptors.items():
        _write_json(out / f"descriptors/{name}.json", descriptor)
    profile: dict[str, Any] = {
        "kind": MCP_TOOL_CALL_PROFILE_KIND,
        "version": MCP_TOOL_CALL_PROFILE_CONTRACT,
        "profile_id": draft["profile_id"],
        "profile_version": draft["profile_version"],
        "display_name": f"Reviewed MCP profile: {draft['profile_id']}",
        "description": f"Approved by {reviewer_id} from draft {draft['draft_id']}. AiNIR never executes these tools.",
        "status": "reviewed",
        "protocol_versions": list(draft["protocol_versions"]),
        "policies": {
            "unknown_tool": "refuse",
            "tool_descriptions_are_evidence": False,
            "tool_annotations_are_evidence": False,
            "model_output_is_evidence": False,
            "ainir_executes_actions": False,
            "host_executes_actions": True,
            "raw_credentials_in_arguments": "refuse",
            "task_execution": "refuse",
            "consent_mode": "explicit_per_call",
            "results": {
                "credentials": "redact",
                "after_untrusted": "review_required",
                "untrusted_window_seconds": 86400,
                "resources_and_prompts": "untrusted",
            },
        },
        "tools": approved_tools,
        "production_runtime_ready": False,
    }
    profile["profile_sha256"] = sha256_json(mcp_tool_call_profile_projection(profile))
    profile_path = out / "profile.yaml"
    _write_yaml(profile_path, profile)
    loaded = load_mcp_tool_call_profile(profile_path)
    report = validate_mcp_tool_call_profile(loaded)
    if not report.valid:
        failed = [f"{item['check']} (expected {item['expected']}, got {item['actual']})" for item in report.checks if item["status"] != "passed"]
        raise MCPProfileDraftError("approved profile failed validation:\n- " + "\n- ".join(failed[:12]))

    protocol = "2026-07-28" if "2026-07-28" in draft["protocol_versions"] else draft["protocol_versions"][-1]
    pack = _conformance_fixtures(out, draft["profile_id"], approved_tools, descriptors, protocol)
    cases_path = out / "cases.yaml"
    _write_yaml(cases_path, pack)
    pack_checks = validate_mcp_conformance_pack(load_mcp_conformance_pack(cases_path), expected_profile_id=draft["profile_id"], profile_root=out, allow_scenarios=False)
    failed_pack = [item["check"] for item in pack_checks if item["status"] != "passed"]
    if failed_pack:
        raise MCPProfileDraftError("generated conformance pack failed validation: " + ", ".join(failed_pack[:8]))
    if run_conformance:
        with tempfile.TemporaryDirectory(prefix="ainir-mcp-approval-") as tmp:
            try:
                result = run_mcp_conformance(profile_path, pack_source=cases_path, out_dir=tmp)
            except (MCPConformanceError, MCPToolCallError) as exc:
                raise MCPProfileDraftError(f"generated conformance could not run: {exc}") from exc
        if result.get("overall_status") != "passed":
            failing = [
                f"{item.get('case_id')}: expected {item.get('expected_status')}, got {item.get('actual_status')}"
                for item in result.get("results", []) if not item.get("passed")
            ]
            raise MCPProfileDraftError("approved contract is not enforceable as written:\n- " + "\n- ".join(failing[:12]))

    approval: dict[str, Any] = {
        "kind": MCP_PROFILE_APPROVAL_RECORD_KIND,
        "version": MCP_PROFILE_APPROVAL_RECORD_CONTRACT,
        "draft_id": draft["draft_id"],
        "draft_sha256": draft["draft_sha256"],
        "profile_id": draft["profile_id"],
        "profile_sha256": profile["profile_sha256"],
        "conformance_pack_sha256": pack["pack_sha256"],
        "reviewer_id": reviewer_id,
        "approved_at": approved_instant,
        "inference_policy": draft["inference_policy"],
        "reviewer_asserts_semantics": True,
        "descriptors_are_evidence": False,
        "decisions": sorted(records, key=lambda item: item["name"]),
        "production_runtime_ready": False,
    }
    digest = sha256_json(mcp_profile_approval_projection(approval))
    approval["approval_sha256"] = digest
    approval["approval_id"] = "ainir.mcp.approval." + digest.removeprefix("sha256:")[:20]
    approval_path = out / APPROVAL_FILENAME
    _write_json(approval_path, approval)
    readme = (
        f"# {draft['profile_id']}\n\n"
        f"Reviewed MCP profile approved by `{reviewer_id}` at {approved_instant} from draft `{draft['draft_id']}`.\n\n"
        "- `profile.yaml`: the reviewed contracts AiNIR enforces.\n"
        "- `cases.yaml` and `fixtures/`: conformance generated from those contracts.\n"
        "- `approval.json`: who approved what, every override and its justification.\n\n"
        "AiNIR does not execute these tools. Descriptions and annotations were treated as claims.\n\n"
        "```bash\n"
        "ainir mcp conformance --profile profile.yaml --cases cases.yaml --json\n"
        "ainir mcp verify-approval <this-directory> --draft <draft-directory> --json\n"
        "```\n"
    )
    (out / "README.md").write_text(readme, encoding="utf-8")
    return {"profile": profile_path, "cases": cases_path, "approval": approval_path}


def _decisions_from_record(record: Mapping[str, Any]) -> dict[str, Any]:
    tools: dict[str, Any] = {}
    for item in record.get("decisions", []):
        if not isinstance(item, Mapping):
            raise MCPProfileDraftError("approval decisions must be objects")
        name = str(item.get("name"))
        justification = str(item.get("justification", ""))
        if item.get("origin") == "unsupported":
            if justification and justification != _UNSUPPORTED_JUSTIFICATION:
                tools[name] = {"action": "exclude", "justification": justification}
            continue
        entry: dict[str, Any] = {"action": item.get("action"), "justification": justification}
        if item.get("action") == "override":
            entry["overrides"] = item.get("overrides", {})
        tools[name] = entry
    return {"tools": tools}


def verify_mcp_profile_approval(approved_directory: str | Path, draft_directory: str | Path) -> dict[str, Any]:
    """Replay an approval from its draft and recorded decisions.

    Passes only if the replay reproduces the approval record, profile and
    conformance pack exactly and the on-disk profile still validates.
    """

    root = Path(approved_directory)
    checks: list[dict[str, Any]] = []

    def check(name: str, passed: bool, expected: Any, actual: Any) -> None:
        checks.append({"check": name, "status": "passed" if passed else "failed", "expected": expected, "actual": actual})

    record_result = read_json_object_artifact(root / APPROVAL_FILENAME, artifact_name="MCP profile approval record")
    record = dict(record_result.value) if record_result.ok and record_result.value is not None else None
    check("approval.readable", record is not None, True, record_result.reason if record is None else True)
    if record is not None:
        expected_hash = sha256_json(mcp_profile_approval_projection(record))
        check("approval.kind", record.get("kind") == MCP_PROFILE_APPROVAL_RECORD_KIND and record.get("version") == MCP_PROFILE_APPROVAL_RECORD_CONTRACT, MCP_PROFILE_APPROVAL_RECORD_CONTRACT, record.get("version"))
        check("approval.sha256", record.get("approval_sha256") == expected_hash, expected_hash, record.get("approval_sha256"))
        check("approval.id_binding", record.get("approval_id") == "ainir.mcp.approval." + expected_hash.removeprefix("sha256:")[:20], "approval id derived from hash", record.get("approval_id"))
        try:
            _draft_root, draft = load_mcp_profile_draft(draft_directory)
            draft_error = None
        except MCPProfileDraftError as exc:
            draft, draft_error = None, str(exc)
        check("draft.integrity", draft is not None, "verified draft", draft_error or True)
        if draft is not None:
            check("draft.binding", draft.get("draft_sha256") == record.get("draft_sha256"), record.get("draft_sha256"), draft.get("draft_sha256"))
        try:
            profile = load_mcp_tool_call_profile(root / "profile.yaml")
            profile_report = validate_mcp_tool_call_profile(profile)
            check("profile.valid", profile_report.valid, True, profile_report.overall_status)
            check("profile.binding", profile.data.get("profile_sha256") == record.get("profile_sha256"), record.get("profile_sha256"), profile.data.get("profile_sha256"))
        except MCPToolCallError as exc:
            profile = None
            check("profile.valid", False, True, str(exc))
        try:
            pack = load_mcp_conformance_pack(root / "cases.yaml")
            check("cases.binding", pack.get("pack_sha256") == record.get("conformance_pack_sha256"), record.get("conformance_pack_sha256"), pack.get("pack_sha256"))
        except (MCPConformanceError, MCPToolCallError, OSError) as exc:
            check("cases.binding", False, record.get("conformance_pack_sha256"), str(exc))
        if draft is not None and profile is not None:
            with tempfile.TemporaryDirectory(prefix="ainir-mcp-approval-replay-") as tmp:
                try:
                    decisions = _decisions_from_record(record)
                    replayed_paths = approve_mcp_profile_draft(
                        draft_directory,
                        Path(tmp) / "replay",
                        reviewer_id=str(record.get("reviewer_id")),
                        approved_at=str(record.get("approved_at")),
                        decisions=decisions,
                        run_conformance=False,
                    )
                    replayed = load_json_mapping(replayed_paths["approval"], label="replayed approval")
                    replay_error = None
                except (MCPProfileDraftError, MCPToolCallError) as exc:
                    replayed, replay_error = None, str(exc)
                check("replay.completed", replayed is not None, True, replay_error or True)
                if replayed is not None:
                    check("replay.approval_sha256", replayed.get("approval_sha256") == record.get("approval_sha256"), record.get("approval_sha256"), replayed.get("approval_sha256"))
                    check("replay.profile_sha256", replayed.get("profile_sha256") == profile.data.get("profile_sha256"), profile.data.get("profile_sha256"), replayed.get("profile_sha256"))
                    check("replay.profile_content", sha256_json(dict(profile.data)) == sha256_json(dict(load_mcp_tool_call_profile(replayed_paths["profile"]).data)), "identical profile", "compared")
    valid = all(item["status"] == "passed" for item in checks)
    return {
        "kind": "AiNIRMCPProfileApprovalVerificationReport",
        "version": "ainir.mcp-profile-approval-verification-report.v1",
        "overall_status": "passed" if valid else "failed",
        "valid": valid,
        "approval_id": record.get("approval_id") if record else None,
        "checks": checks,
        "execution_performed": False,
        "production_runtime_ready": False,
    }


__all__ = [
    "APPROVAL_FILENAME",
    "DRAFT_FILENAME",
    "DRAFT_INFERENCE_POLICY",
    "MCPProfileDraftError",
    "OVERRIDABLE_FIELDS",
    "REVIEW_FILENAME",
    "approve_mcp_profile_draft",
    "draft_mcp_profile",
    "infer_mcp_tool_contract",
    "load_mcp_profile_draft",
    "load_mcp_tools_list",
    "render_draft_review",
    "tools_from_list_result",
    "verify_mcp_profile_approval",
]
