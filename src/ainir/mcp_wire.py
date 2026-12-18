"""MCP wire details the proxy needs, with the standard library only.

* the per-request envelope keys of the stateless MCP revision (2026-07-28),
  where every request carries its protocol version in ``params._meta`` and
  there is no ``initialize`` handshake;
* the Streamable HTTP routing headers (``MCP-Protocol-Version``,
  ``Mcp-Method``, ``Mcp-Name``, ``Mcp-Param-*``) and their value encoding;
* ``x-mcp-header`` input-schema annotations, which name the arguments a
  client mirrors into ``Mcp-Param-*`` headers;
* reading and writing ``text/event-stream`` (server-sent events).

These follow the MCP specification and behave like the reference SDKs, so a
proxy built on them reads and writes the same headers that real clients and
servers do.  Nothing here trusts what it parses: callers compare headers with
the JSON-RPC body and refuse on any mismatch.
"""
from __future__ import annotations

import base64
import binascii
import json
import re
from typing import Any, BinaryIO, Iterator, Mapping

PROTOCOL_VERSION_META_KEY = "io.modelcontextprotocol/protocolVersion"
CLIENT_CAPABILITIES_META_KEY = "io.modelcontextprotocol/clientCapabilities"
CLIENT_INFO_META_KEY = "io.modelcontextprotocol/clientInfo"
ENVELOPE_META_KEYS = (PROTOCOL_VERSION_META_KEY, CLIENT_CAPABILITIES_META_KEY, CLIENT_INFO_META_KEY)

MODERN_PROTOCOL_VERSIONS = frozenset({"2026-07-28"})
"""Revisions where each request carries its own protocol version (no handshake)."""

PROTOCOL_VERSION_HEADER = "mcp-protocol-version"
METHOD_HEADER = "mcp-method"
NAME_HEADER = "mcp-name"
SESSION_HEADER = "mcp-session-id"
PARAM_HEADER_PREFIX = "mcp-param-"
X_MCP_HEADER_KEY = "x-mcp-header"
ROUTING_HEADERS = frozenset({PROTOCOL_VERSION_HEADER, METHOD_HEADER, NAME_HEADER})

NAME_BEARING_METHODS: Mapping[str, str] = {
    "tools/call": "name",
    "prompts/get": "name",
    "resources/read": "uri",
}
"""Method -> the params key mirrored into the ``Mcp-Name`` header."""

_B64_SENTINEL = re.compile(r"^=\?base64\?(?P<payload>.*)\?=$")
_HEADER_SAFE = re.compile(r"^[\x20-\x7E]*$")
_TOKEN = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_HEADER_TYPES = frozenset({"string", "integer", "boolean"})
_SUBSCHEMA_SINGLE = frozenset({
    "items", "contains", "unevaluatedItems", "additionalProperties", "propertyNames",
    "unevaluatedProperties", "not", "if", "then", "else", "contentSchema",
})
_SUBSCHEMA_LIST = frozenset({"allOf", "anyOf", "oneOf", "prefixItems"})
_SUBSCHEMA_MAP = frozenset({"patternProperties", "dependentSchemas", "$defs", "definitions"})


# -- per-request envelope ------------------------------------------------------


def request_meta(message: Mapping[str, Any]) -> Mapping[str, Any]:
    params = message.get("params")
    meta = params.get("_meta") if isinstance(params, Mapping) else None
    return meta if isinstance(meta, Mapping) else {}


def request_protocol_version(message: Mapping[str, Any]) -> str | None:
    """The protocol version a stateless request names for itself, if any."""

    value = request_meta(message).get(PROTOCOL_VERSION_META_KEY)
    return value if isinstance(value, str) else None


def envelope_meta(message: Mapping[str, Any]) -> dict[str, Any]:
    """The per-request envelope keys of ``message`` (to repeat on the proxy's own requests)."""

    meta = request_meta(message)
    return {key: meta[key] for key in ENVELOPE_META_KEYS if key in meta}


# -- header values ---------------------------------------------------------------


def encode_header_value(value: str) -> str:
    """Base64-wrap a value that would not survive as a plain HTTP field value."""

    if _HEADER_SAFE.fullmatch(value) and value == value.strip() and not _B64_SENTINEL.fullmatch(value):
        return value
    return "=?base64?" + base64.b64encode(value.encode("utf-8")).decode("ascii") + "?="


def decode_header_value(value: str | None) -> str | None:
    """Inverse of :func:`encode_header_value`; a malformed sentinel decodes to ``None``."""

    if value is None:
        return None
    match = _B64_SENTINEL.fullmatch(value)
    if match is None:
        return value
    payload = match.group("payload")
    try:
        decoded = base64.b64decode(payload, validate=True)
    except (binascii.Error, ValueError):
        return None
    if base64.b64encode(decoded).decode("ascii") != payload:
        return None
    try:
        return decoded.decode("utf-8")
    except UnicodeDecodeError:
        return None


# -- x-mcp-header ----------------------------------------------------------------


def _schema_positions(root: Any) -> Iterator[tuple[tuple[str, ...] | None, Mapping[str, Any]]]:
    stack: list[tuple[tuple[str, ...] | None, Any]] = [((), root)]
    while stack:
        path, node = stack.pop()
        if not isinstance(node, Mapping):
            continue
        yield path, node
        for keyword, value in node.items():
            if keyword == "properties" and isinstance(value, Mapping):
                for name, sub in value.items():
                    stack.append(((*path, str(name)) if path is not None else None, sub))
            elif keyword in _SUBSCHEMA_SINGLE:
                stack.append((None, value))
            elif keyword in _SUBSCHEMA_LIST and isinstance(value, list):
                stack.extend((None, sub) for sub in value)
            elif keyword in _SUBSCHEMA_MAP and isinstance(value, Mapping):
                stack.extend((None, sub) for sub in value.values())


def invalid_x_mcp_header(input_schema: Any) -> str | None:
    """Why the schema's ``x-mcp-header`` annotations are invalid, or ``None``."""

    seen: dict[str, str] = {}
    for path, schema in _schema_positions(input_schema):
        if X_MCP_HEADER_KEY not in schema:
            continue
        if not path:
            return "x-mcp-header outside a plain properties chain"
        where = ".".join(path)
        header = schema[X_MCP_HEADER_KEY]
        if not isinstance(header, str) or not _TOKEN.fullmatch(header):
            return f"property {where!r}: x-mcp-header is not an HTTP token"
        if schema.get("type") not in _HEADER_TYPES:
            return f"property {where!r}: x-mcp-header is only allowed on string, integer or boolean properties"
        if header.lower() in seen:
            return f"property {where!r}: x-mcp-header {header!r} duplicates property {seen[header.lower()]!r}"
        seen[header.lower()] = where
    return None


def x_mcp_header_map(input_schema: Any) -> dict[tuple[str, ...], tuple[str, Any]]:
    """Property path -> (header token, declared type) for each annotated property."""

    found: dict[tuple[str, ...], tuple[str, Any]] = {}
    for path, schema in _schema_positions(input_schema):
        token = schema.get(X_MCP_HEADER_KEY)
        if path and isinstance(token, str):
            found[path] = (token, schema.get("type"))
    return found


def _value_at(arguments: Any, path: tuple[str, ...]) -> Any:
    node = arguments
    for key in path:
        if not isinstance(node, Mapping):
            return None
        node = node.get(key)
    return node


def _render(value: Any) -> str | None:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (str, int, float)):
        try:
            return str(value)
        except ValueError:
            return None
    return None


def param_headers(descriptor: Mapping[str, Any] | None, arguments: Any) -> dict[str, str]:
    """The ``Mcp-Param-*`` headers a ``tools/call`` with these arguments carries."""

    if not isinstance(descriptor, Mapping):
        return {}
    schema = descriptor.get("inputSchema")
    if invalid_x_mcp_header(schema) is not None:
        return {}
    headers: dict[str, str] = {}
    for path, (token, _kind) in x_mcp_header_map(schema).items():
        rendered = _render(_value_at(arguments, path))
        if rendered is not None:
            headers[PARAM_HEADER_PREFIX + token.lower()] = encode_header_value(rendered)
    return headers


def routing_headers(message: Mapping[str, Any], descriptor: Mapping[str, Any] | None = None) -> dict[str, str]:
    """Every routing header a stateless (2026-07-28) request must carry, from its body."""

    method = message.get("method")
    version = request_protocol_version(message)
    headers: dict[str, str] = {}
    if version is not None:
        headers[PROTOCOL_VERSION_HEADER] = version
    if isinstance(method, str):
        headers[METHOD_HEADER] = method
        key = NAME_BEARING_METHODS.get(method)
        params = message.get("params") if isinstance(message.get("params"), Mapping) else {}
        if key is not None and isinstance(params.get(key), str):
            headers[NAME_HEADER] = encode_header_value(params[key])
        if method == "tools/call":
            headers.update(param_headers(descriptor, params.get("arguments")))
    return headers


def header_mismatch(
    message: Mapping[str, Any],
    headers: Mapping[str, str],
    descriptor: Mapping[str, Any] | None = None,
) -> str | None:
    """Why the request's routing headers disagree with its body, or ``None``.

    ``headers`` are keyed by lowercase name.  ``Mcp-Param-*`` headers are only
    checked when the tool's descriptor is known.
    """

    expected = routing_headers(message, descriptor)
    for name in (PROTOCOL_VERSION_HEADER, METHOD_HEADER):
        if headers.get(name) != expected.get(name):
            return f"the {name} header does not match the request body"
    if NAME_HEADER in expected or NAME_HEADER in headers:
        if decode_header_value(headers.get(NAME_HEADER)) != decode_header_value(expected.get(NAME_HEADER)):
            return f"the {NAME_HEADER} header does not match the request body"
    if descriptor is not None:
        sent = {name: value for name, value in headers.items() if name.startswith(PARAM_HEADER_PREFIX)}
        wanted = {name: value for name, value in expected.items() if name.startswith(PARAM_HEADER_PREFIX)}
        for name in set(sent) | set(wanted):
            if decode_header_value(sent.get(name)) != decode_header_value(wanted.get(name)):
                return f"the {name} header does not match the tool's arguments"
    return None


# -- server-sent events --------------------------------------------------------


def iter_sse(stream: BinaryIO) -> Iterator[tuple[str, str, str | None]]:
    """Yield ``(event, data, id)`` for each event on a ``text/event-stream``."""

    event = "message"
    data: list[str] = []
    event_id: str | None = None
    while True:
        line = stream.readline()
        if not line:
            if data:
                yield event, "\n".join(data), event_id
            return
        text = line.decode("utf-8", errors="replace").rstrip("\r\n")
        if text == "":
            if data:
                yield event, "\n".join(data), event_id
            event, data, event_id = "message", [], None
            continue
        if text.startswith(":"):
            continue
        name, _, value = text.partition(":")
        if value.startswith(" "):
            value = value[1:]
        if name == "event":
            event = value or "message"
        elif name == "data":
            data.append(value)
        elif name == "id":
            event_id = value


def sse_event(message: Mapping[str, Any] | bytes, event_id: str | None = None) -> bytes:
    payload = message if isinstance(message, bytes) else json.dumps(message, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    lines = [b"event: message"]
    if event_id is not None:
        lines.append(b"id: " + event_id.encode("ascii"))
    for part in payload.split(b"\n"):
        lines.append(b"data: " + part.rstrip(b"\r"))
    return b"\n".join(lines) + b"\n\n"
