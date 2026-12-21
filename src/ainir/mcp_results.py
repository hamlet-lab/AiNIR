"""Inspection of what an MCP server sends back: tool results, resources, prompts.

The proxy's gate decides whether a call may run.  This module looks at what
comes back before the client (and the model behind it) sees it:

* **shape** - a ``tools/call`` result must be a well-formed ``CallToolResult``
  made only of the content block types the MCP specification defines;
* **declared output** - when the reviewed tool descriptor declares an
  ``outputSchema``, ``structuredContent`` must be present and conform to it
  (AiNIR's bounded schema subset, the same one arguments are checked with);
* **size** and **content types** - the reviewed profile can cap a result's
  size and the kinds of content a tool may return;
* **credentials** - text that looks like a raw credential (private keys,
  bearer tokens, provider API keys, JWTs, ``password=...``) is redacted, or the
  whole result withheld, as the profile says.  This is pattern matching, so it
  catches the common formats, not every secret;
* **provenance** - every result is labelled *trusted* or *untrusted* by the
  reviewed profile.  An untrusted result can carry instructions written by
  someone else (a web page, an email, a file from outside), so the proxy
  remembers that the session has read one, and the gate then asks a person
  before any call that is not read-only.  That decision is recorded in the
  host context of the call, so it is part of the replayable assessment.

The functions here never perform I/O and never keep the content: receipts
record hashes, sizes and the names of the checks, not the text.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
import re
from typing import Any, Mapping, Sequence

from .canonical import canonical_json, sha256_json
from .mcp_tool_call import (
    SENSITIVE_VALUE_PATTERNS,
    schema_value_findings,
)

RESULT_TRUST_VALUES = frozenset({"trusted", "untrusted"})
RESULT_CONTENT_TYPES = frozenset({"text", "image", "audio", "resource_link", "resource"})
CREDENTIAL_ACTIONS = frozenset({"redact", "withhold"})
FOLLOWUP_ACTIONS = frozenset({"review_required", "allow"})
DEFAULT_MAX_RESULT_BYTES = 1_048_576
DEFAULT_UNTRUSTED_WINDOW_SECONDS = 86_400
MAX_UNTRUSTED_WINDOW_SECONDS = 30 * 86_400
REDACTION_TEXT = "[redacted by AiNIR: looked like a credential]"
RESULT_POLICY_KEYS = frozenset({"credentials", "after_untrusted", "untrusted_window_seconds", "resources_and_prompts"})
INSPECTED_METHODS = frozenset({"tools/call", "resources/read", "prompts/get"})

_BLOCK_REQUIRED = {
    "text": ("text",),
    "image": ("data", "mimeType"),
    "audio": ("data", "mimeType"),
    "resource_link": ("uri", "name"),
    "resource": ("resource",),
}


@dataclass(frozen=True)
class ResultPolicy:
    credentials: str = "redact"
    after_untrusted: str = "review_required"
    untrusted_window_seconds: int = DEFAULT_UNTRUSTED_WINDOW_SECONDS
    resources_and_prompts: str = "untrusted"


@dataclass(frozen=True)
class ToolResultRules:
    trust: str
    trust_source: str
    max_bytes: int
    content_types: frozenset[str]


@dataclass
class ResultInspection:
    """What happened to one result, without its content."""

    method: str
    action: str  # delivered | redacted | withheld
    trust: str
    trust_source: str
    checks: list[dict[str, Any]]
    raw_sha256: str
    delivered_sha256: str
    raw_bytes: int
    is_error: bool | None
    delivered: dict[str, Any] = field(repr=False, default_factory=dict)
    reasons: list[str] = field(default_factory=list)

    def summary(self) -> dict[str, Any]:
        return {
            "method": self.method,
            "action": self.action,
            "trust": self.trust,
            "trust_source": self.trust_source,
            "checks": [dict(item) for item in self.checks],
            "result_sha256": self.raw_sha256,
            "delivered_sha256": self.delivered_sha256,
            "result_bytes": self.raw_bytes,
            "is_error": self.is_error,
        }


def _bad_policy(message: str) -> ValueError:
    return ValueError(message)


def result_policy_findings(profile: Mapping[str, Any]) -> list[tuple[str, bool, Any, Any]]:
    """Checks for the optional result settings of a profile: (check, ok, expected, actual)."""

    out: list[tuple[str, bool, Any, Any]] = []
    policies = profile.get("policies") if isinstance(profile.get("policies"), Mapping) else {}
    results = policies.get("results")
    if results is not None:
        ok = isinstance(results, Mapping) and not (set(results) - RESULT_POLICY_KEYS)
        out.append(("profile.policies.results.fields", ok, sorted(RESULT_POLICY_KEYS), sorted(results) if isinstance(results, Mapping) else type(results).__name__))
        if isinstance(results, Mapping):
            if "credentials" in results:
                out.append(("profile.policies.results.credentials", results["credentials"] in CREDENTIAL_ACTIONS, sorted(CREDENTIAL_ACTIONS), results["credentials"]))
            if "after_untrusted" in results:
                out.append(("profile.policies.results.after_untrusted", results["after_untrusted"] in FOLLOWUP_ACTIONS, sorted(FOLLOWUP_ACTIONS), results["after_untrusted"]))
            if "untrusted_window_seconds" in results:
                value = results["untrusted_window_seconds"]
                ok = isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= MAX_UNTRUSTED_WINDOW_SECONDS
                out.append(("profile.policies.results.untrusted_window_seconds", ok, f"0..{MAX_UNTRUSTED_WINDOW_SECONDS}", value))
            if "resources_and_prompts" in results:
                out.append(("profile.policies.results.resources_and_prompts", results["resources_and_prompts"] in RESULT_TRUST_VALUES, sorted(RESULT_TRUST_VALUES), results["resources_and_prompts"]))
    for index, tool in enumerate(profile.get("tools") or []):
        if not isinstance(tool, Mapping):
            continue
        prefix = f"profile.tools[{index}]"
        if "result_trust" in tool:
            out.append((f"{prefix}.result_trust", tool["result_trust"] in RESULT_TRUST_VALUES, sorted(RESULT_TRUST_VALUES), tool["result_trust"]))
        if "max_result_bytes" in tool:
            value = tool["max_result_bytes"]
            ok = isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= 64 * DEFAULT_MAX_RESULT_BYTES
            out.append((f"{prefix}.max_result_bytes", ok, f"1..{64 * DEFAULT_MAX_RESULT_BYTES}", value))
        if "result_content_types" in tool:
            value = tool["result_content_types"]
            ok = (
                isinstance(value, list)
                and bool(value)
                and len(set(value)) == len(value)
                and all(isinstance(item, str) for item in value)
                and set(value) <= RESULT_CONTENT_TYPES
            )
            out.append((f"{prefix}.result_content_types", ok, sorted(RESULT_CONTENT_TYPES), value))
    return out


def result_policy(profile: Mapping[str, Any]) -> ResultPolicy:
    policies = profile.get("policies") if isinstance(profile.get("policies"), Mapping) else {}
    raw = policies.get("results") if isinstance(policies.get("results"), Mapping) else {}
    return ResultPolicy(
        credentials=str(raw.get("credentials", "redact")),
        after_untrusted=str(raw.get("after_untrusted", "review_required")),
        untrusted_window_seconds=int(raw.get("untrusted_window_seconds", DEFAULT_UNTRUSTED_WINDOW_SECONDS)),
        resources_and_prompts=str(raw.get("resources_and_prompts", "untrusted")),
    )


def default_result_trust(tool: Mapping[str, Any], descriptor: Mapping[str, Any] | None = None) -> tuple[str, str]:
    """The trust label a tool's results get when the profile does not say.

    Untrusted when the reviewed contract classes the tool as ``network``, or
    when its descriptor does not say ``openWorldHint: false`` (MCP's default
    for that hint is true: the tool may reach things outside the server).  A
    hint can only make the label stricter here; it never makes a result
    trusted, because annotations are not evidence.
    """

    if tool.get("result_trust") in RESULT_TRUST_VALUES:
        return str(tool["result_trust"]), "profile"
    if tool.get("risk_class") == "network":
        return "untrusted", "risk_class:network"
    source = descriptor if isinstance(descriptor, Mapping) else tool.get("descriptor_object")
    annotations = source.get("annotations") if isinstance(source, Mapping) and isinstance(source.get("annotations"), Mapping) else {}
    if annotations.get("openWorldHint") is not False:
        return "untrusted", "open_world"
    return "trusted", "closed_world"


def tool_result_rules(tool: Mapping[str, Any], descriptor: Mapping[str, Any] | None = None) -> ToolResultRules:
    trust, source = default_result_trust(tool, descriptor)
    max_bytes = tool.get("max_result_bytes")
    types = tool.get("result_content_types")
    return ToolResultRules(
        trust=trust,
        trust_source=source,
        max_bytes=int(max_bytes) if isinstance(max_bytes, int) and not isinstance(max_bytes, bool) else DEFAULT_MAX_RESULT_BYTES,
        content_types=frozenset(types) if isinstance(types, list) else RESULT_CONTENT_TYPES,
    )


def followup_escalates(tool: Mapping[str, Any], policy: ResultPolicy) -> bool:
    """Whether a call to ``tool`` needs a person once the session read untrusted content."""

    return policy.after_untrusted == "review_required" and tool.get("risk_class") != "read_only"


# -- credentials ---------------------------------------------------------------


def _redact_text(value: str) -> tuple[str, int]:
    count = 0
    for pattern in SENSITIVE_VALUE_PATTERNS:
        value, hits = pattern.subn(REDACTION_TEXT, value)
        count += hits
    return value, count


def _redact_value(value: Any, path: str, hits: list[str]) -> Any:
    if isinstance(value, str):
        redacted, count = _redact_text(value)
        if count:
            hits.append(path or "/")
        return redacted
    if isinstance(value, list):
        return [_redact_value(item, f"{path}/{index}", hits) for index, item in enumerate(value)]
    if isinstance(value, Mapping):
        binary = value.get("type") in {"image", "audio"}
        out: dict[str, Any] = {}
        for key, item in value.items():
            if key == "blob" or (binary and key == "data"):
                out[key] = item  # base64: not text, and rewriting it would corrupt it
                continue
            out[key] = _redact_value(item, f"{path}/{str(key).replace('~', '~0').replace('/', '~1')}", hits)
        return out
    return value


# -- shape -------------------------------------------------------------------------


def _block_findings(block: Any, index: int, allowed: frozenset[str]) -> tuple[list[str], list[str], list[str]]:
    """(malformed, disallowed, unscanned) findings for one content block."""

    path = f"/content/{index}"
    if not isinstance(block, Mapping):
        return [f"{path}: content block is not an object"], [], []
    kind = block.get("type")
    if kind not in _BLOCK_REQUIRED:
        return [f"{path}: unknown content type {kind!r}"], [], []
    malformed: list[str] = []
    for key in _BLOCK_REQUIRED[kind]:
        if key not in block:
            malformed.append(f"{path}: {kind} block lacks {key}")
    if kind == "text" and not isinstance(block.get("text"), str):
        malformed.append(f"{path}: text is not a string")
    unscanned: list[str] = []
    if kind in {"image", "audio"}:
        unscanned.append(path)
    if kind == "resource":
        resource = block.get("resource")
        if not isinstance(resource, Mapping) or "uri" not in resource or not ("text" in resource or "blob" in resource):
            malformed.append(f"{path}: embedded resource needs uri and text or blob")
        elif "blob" in resource:
            unscanned.append(path)
    disallowed = [f"{path}: {kind}"] if kind not in allowed else []
    return malformed, disallowed, unscanned


def _check(name: str, passed: bool, detail: Any = None) -> dict[str, Any]:
    out: dict[str, Any] = {"check": name, "status": "passed" if passed else "failed"}
    if detail:
        out["detail"] = detail
    return out


def _withheld_result(label: str, reasons: Sequence[str]) -> dict[str, Any]:
    text = f"AiNIR proxy withheld the result of {label}: " + "; ".join(reasons)
    return {"content": [{"type": "text", "text": text}], "isError": True}


def inspect_result(
    method: str,
    result: Any,
    *,
    policy: ResultPolicy,
    tool: Mapping[str, Any] | None = None,
    descriptor: Mapping[str, Any] | None = None,
    label: str = "this request",
) -> ResultInspection:
    """Inspect one result.  ``tool`` (the reviewed contract) is required for ``tools/call``."""

    raw_bytes = len(canonical_json(result).encode("utf-8")) if result is not None else 0
    raw_sha = sha256_json(result)
    checks: list[dict[str, Any]] = []
    reasons: list[str] = []
    withhold = False
    is_error: bool | None = None
    if method == "tools/call":
        rules = tool_result_rules(tool or {}, descriptor)
        trust, trust_source = rules.trust, rules.trust_source
        max_bytes, allowed = rules.max_bytes, rules.content_types
    else:
        trust, trust_source = policy.resources_and_prompts, f"policy:{method}"
        max_bytes, allowed = DEFAULT_MAX_RESULT_BYTES, RESULT_CONTENT_TYPES

    size_ok = raw_bytes <= max_bytes
    checks.append(_check("result.size", size_ok, None if size_ok else f"{raw_bytes} bytes > {max_bytes}"))
    if not size_ok:
        withhold = True
        reasons.append(f"it is {raw_bytes} bytes, over the reviewed limit of {max_bytes}")

    shape_ok = isinstance(result, Mapping)
    malformed: list[str] = []
    disallowed: list[str] = []
    unscanned: list[str] = []
    if shape_ok and method == "tools/call":
        content = result.get("content")
        if not isinstance(content, list):
            malformed.append("/content: missing or not an array")
        else:
            for index, block in enumerate(content):
                bad, nope, blind = _block_findings(block, index, allowed)
                malformed += bad
                disallowed += nope
                unscanned += blind
        if "isError" in result and not isinstance(result.get("isError"), bool):
            malformed.append("/isError: not a boolean")
        is_error = result.get("isError") is True
        if "structuredContent" in result and not isinstance(result.get("structuredContent"), Mapping):
            malformed.append("/structuredContent: not an object")
    elif shape_ok and method == "resources/read":
        contents = result.get("contents")
        if not isinstance(contents, list):
            malformed.append("/contents: missing or not an array")
        else:
            for index, item in enumerate(contents):
                if not isinstance(item, Mapping) or "uri" not in item or not ("text" in item or "blob" in item):
                    malformed.append(f"/contents/{index}: needs uri and text or blob")
                elif "blob" in item:
                    unscanned.append(f"/contents/{index}")
    elif shape_ok and method == "prompts/get":
        messages = result.get("messages")
        if not isinstance(messages, list):
            malformed.append("/messages: missing or not an array")
    if not shape_ok:
        malformed.append("/: result is not an object")
    checks.append(_check("result.shape", not malformed, malformed[:8]))
    if malformed:
        withhold = True
        reasons.append("it is not a well-formed MCP result (" + "; ".join(malformed[:3]) + ")")
    checks.append(_check("result.content_types", not disallowed, disallowed[:8]))
    if disallowed:
        withhold = True
        reasons.append("it contains content the reviewed profile does not allow for this tool (" + ", ".join(disallowed[:3]) + ")")
    if unscanned:
        # Binary content cannot be scanned for credentials; say so in the receipt.
        checks.append({"check": "result.binary_unscanned", "status": "noted", "detail": unscanned[:8]})

    output_schema = descriptor.get("outputSchema") if method == "tools/call" and isinstance(descriptor, Mapping) else None
    delivered: Any = result
    if isinstance(output_schema, Mapping) and isinstance(result, Mapping) and not is_error:
        structured = result.get("structuredContent")
        findings = ["/structuredContent: missing, but the tool declares an outputSchema"] if structured is None else schema_value_findings(structured, output_schema, path="/structuredContent")
        checks.append(_check("result.output_schema", not findings, findings[:8]))
        if findings:
            withhold = True
            reasons.append("its structured output does not match the reviewed outputSchema (" + "; ".join(findings[:3]) + ")")

    action = "delivered"
    if isinstance(result, Mapping) and not withhold:
        hits: list[str] = []
        redacted = _redact_value(result, "", hits)
        checks.append(_check("result.credentials", not hits, sorted(set(hits))[:16]))
        if hits:
            if policy.credentials == "withhold":
                withhold = True
                reasons.append("it contains text that looks like a credential (" + ", ".join(sorted(set(hits))[:3]) + ")")
            else:
                action = "redacted"
                delivered = redacted
                if isinstance(output_schema, Mapping) and not is_error and isinstance(redacted.get("structuredContent"), Mapping):
                    after = schema_value_findings(redacted["structuredContent"], output_schema, path="/structuredContent")
                    if after:
                        withhold = True
                        reasons.append("redacting a credential would break its reviewed outputSchema")
    if withhold:
        action = "withheld"
        delivered = _withheld_result(label, reasons)
        if method != "tools/call":
            delivered = None
    delivered_sha = sha256_json(delivered)
    return ResultInspection(
        method=method,
        action=action,
        trust=trust,
        trust_source=trust_source,
        checks=checks,
        raw_sha256=raw_sha,
        delivered_sha256=delivered_sha,
        raw_bytes=raw_bytes,
        is_error=is_error,
        delivered=delivered if isinstance(delivered, dict) else {},
        reasons=reasons,
    )


def withheld_error(label: str, reasons: Sequence[str]) -> dict[str, Any]:
    """The JSON-RPC error for a withheld resources/read or prompts/get result."""

    return {"code": -32603, "message": f"AiNIR proxy withheld the result of {label}: " + "; ".join(reasons)}


__all__ = [
    "CREDENTIAL_ACTIONS",
    "DEFAULT_MAX_RESULT_BYTES",
    "DEFAULT_UNTRUSTED_WINDOW_SECONDS",
    "FOLLOWUP_ACTIONS",
    "INSPECTED_METHODS",
    "REDACTION_TEXT",
    "RESULT_CONTENT_TYPES",
    "RESULT_TRUST_VALUES",
    "ResultInspection",
    "ResultPolicy",
    "ToolResultRules",
    "default_result_trust",
    "followup_escalates",
    "inspect_result",
    "result_policy",
    "result_policy_findings",
    "tool_result_rules",
    "withheld_error",
]
