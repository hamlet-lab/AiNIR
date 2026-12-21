"""Streamable HTTP for the AiNIR MCP proxy.

Two halves, usable together or apart:

* :class:`HTTPUpstream` puts the proxy in front of an MCP server that is
  reached over Streamable HTTP (``--upstream-url``) instead of a process the
  proxy launches.
* :class:`MCPProxyHTTPServer` lets MCP clients reach the proxy over
  Streamable HTTP (``--listen``) instead of stdio.

Both speak the two shapes of the transport that clients and servers use
today: sessions opened with ``initialize`` (``Mcp-Session-Id``, protocol
revisions up to 2025-11-25) and the stateless revision 2026-07-28, where
every POST names its own protocol version in ``params._meta`` and repeats
the method, tool name and ``x-mcp-header`` arguments in routing headers.

The decision path is the proxy's own and is the same for every transport:
each ``tools/call`` goes through the same policy, the same human approvals,
the same signed configuration and the same signed receipts as on stdio
(see :class:`ainir.mcp_proxy.ProxyRelay`).  What HTTP adds is checked
before that: the listener binds to loopback unless told otherwise, refuses
requests whose ``Host`` or ``Origin`` is not its own (so a web page cannot
reach it through DNS rebinding), requires a bearer token and TLS for any
non-loopback address, and refuses requests whose routing headers disagree
with their JSON-RPC body (with a receipt when the request is a tool call).
"""
from __future__ import annotations

from dataclasses import dataclass, field
import hmac
from http import HTTPStatus
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import os
import queue
import secrets
import socket
import ssl
import sys
import threading
import time
from typing import Any, Callable, Mapping, Sequence, TextIO
from urllib.parse import urlsplit

from .canonical import sha256_json
from .mcp_oauth import ClientCredentialsToken, MCPOAuthError, OAuthResourceServer, Principal, TokenRefusal
from .mcp_proxy import (
    REFUSAL_FORMATS,
    MCPProxyError,
    MCPProxyPolicy,
    ProxyRelay,
    Upstream,
)
from .mcp_wire import (
    METHOD_HEADER,
    MODERN_PROTOCOL_VERSIONS,
    NAME_HEADER,
    PROTOCOL_VERSION_HEADER,
    ROUTING_HEADERS,
    SESSION_HEADER,
    decode_header_value,
    envelope_meta,
    header_mismatch,
    iter_sse,
    request_protocol_version,
    routing_headers,
    sse_event,
)

HEADER_MISMATCH_CODE = -32020
MAX_BODY_BYTES = 4 * 1024 * 1024
DEFAULT_MAX_SESSIONS = 16
DEFAULT_SESSION_IDLE_SECONDS = 30 * 60
KEEPALIVE_SECONDS = 15.0
DEFAULT_LISTEN_PATH = "/mcp"


class MCPProxyHTTPError(MCPProxyError):
    """Raised when the HTTP transport cannot be set up safely."""


def is_loopback_host(host: str) -> bool:
    name = host.strip("[]").lower()
    if name == "localhost":
        return True
    try:
        return ipaddress.ip_address(name).is_loopback
    except ValueError:
        return False


# -- upstream over HTTP ----------------------------------------------------------


def parse_upstream_url(url: str) -> tuple[str, str, int, str]:
    """``(scheme, host, port, path)``; plain http only for a loopback server."""

    parts = urlsplit(url)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        raise MCPProxyHTTPError(f"the upstream URL must be http(s)://host[:port]/path, not {url!r}")
    if parts.username or parts.password:
        raise MCPProxyHTTPError("put credentials in --upstream-header from an environment variable, not in the URL")
    if parts.query or parts.fragment:
        raise MCPProxyHTTPError("the upstream URL may not carry a query or fragment")
    if parts.scheme == "http" and not is_loopback_host(parts.hostname):
        raise MCPProxyHTTPError("plain http is only allowed for a server on this machine (localhost); use https")
    port = parts.port or (443 if parts.scheme == "https" else 80)
    return parts.scheme, parts.hostname, port, parts.path or "/"


def upstream_origin(url: str) -> str:
    scheme, host, port, _path = parse_upstream_url(url)
    default = 443 if scheme == "https" else 80
    shown = f"[{host}]" if ":" in host else host
    return f"{scheme}://{shown}" if port == default else f"{scheme}://{shown}:{port}"


def read_header_env(specs: Mapping[str, str], environ: Mapping[str, str] | None = None) -> dict[str, str]:
    """Header name -> value, read from the named environment variables."""

    env = os.environ if environ is None else environ
    headers: dict[str, str] = {}
    for name, variable in specs.items():
        lowered = name.lower()
        if lowered in ROUTING_HEADERS or lowered in {SESSION_HEADER, "host", "content-length", "content-type", "accept"} or lowered.startswith("mcp-"):
            raise MCPProxyHTTPError(f"--upstream-header may not set the {name} header")
        value = env.get(variable)
        if value is None:
            raise MCPProxyHTTPError(f"--upstream-header {name}: the environment variable {variable} is not set")
        if "\r" in value or "\n" in value:
            raise MCPProxyHTTPError(f"--upstream-header {name}: the value contains a line break")
        headers[name] = value
    return headers


@dataclass
class _InFlight:
    connection: http.client.HTTPConnection
    modern: bool


class HTTPUpstream:
    """An MCP server reached over Streamable HTTP."""

    def __init__(
        self,
        url: str,
        *,
        headers: Mapping[str, str] | None = None,
        timeout: float = 300.0,
        log: TextIO | None = None,
        token_source: ClientCredentialsToken | None = None,
    ) -> None:
        self.url = url
        self.scheme, self.host, self.port, self.path = parse_upstream_url(url)
        self.extra_headers = dict(headers or {})
        if token_source is not None and any(name.lower() == "authorization" for name in self.extra_headers):
            raise MCPProxyHTTPError("an Authorization header and upstream OAuth cannot both be configured")
        # The proxy's own OAuth token for the upstream (never a client's token).
        self.token_source = token_source
        self.timeout = timeout
        self.log = log if log is not None else sys.stderr
        self.session_id: str | None = None
        self.negotiated_version: str | None = None
        self._deliver: Callable[[bytes], None] | None = None
        self._closed_cb: Callable[[str], None] | None = None
        self._lock = threading.Lock()
        self._in_flight: dict[Any, _InFlight] = {}
        self._stream_started = False
        self._closing = threading.Event()

    def _note(self, text: str) -> None:
        try:
            print(f"[ainir proxy] upstream: {text}", file=self.log, flush=True)
        except (OSError, ValueError):  # pragma: no cover
            pass

    def _connection(self) -> http.client.HTTPConnection:
        if self.scheme == "https":
            return http.client.HTTPSConnection(self.host, self.port, timeout=self.timeout, context=ssl.create_default_context())
        return http.client.HTTPConnection(self.host, self.port, timeout=self.timeout)

    def _headers(self, message: Mapping[str, Any] | None, descriptor: Mapping[str, Any] | None, *, accept: str, renew: bool = False) -> dict[str, str]:
        headers = dict(self.extra_headers)
        if self.token_source is not None:
            headers["Authorization"] = self.token_source.header(renew=renew)
        headers["Accept"] = accept
        if message is not None:
            headers["Content-Type"] = "application/json"
        if self.session_id is not None:
            headers["Mcp-Session-Id"] = self.session_id
        version = request_protocol_version(message) if message is not None else None
        if version in MODERN_PROTOCOL_VERSIONS and message is not None:
            headers.update(routing_headers(message, descriptor))
        elif self.negotiated_version is not None:
            headers["MCP-Protocol-Version"] = self.negotiated_version
        return headers

    def start(self, deliver: Callable[[bytes], None], closed: Callable[[str], None]) -> None:
        self._deliver = deliver
        self._closed_cb = closed

    def _emit(self, message: Mapping[str, Any]) -> None:
        assert self._deliver is not None
        self._deliver(json.dumps(message, ensure_ascii=False, separators=(",", ":")).encode("utf-8"))

    def _error(self, request_id: Any, code: int, text: str) -> None:
        self._emit({"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": text}})

    def send(self, message: Mapping[str, Any], descriptor: Mapping[str, Any] | None = None) -> None:
        if self._closing.is_set():
            raise OSError("the upstream connection is closed")
        method = message.get("method")
        if method is not None and "id" in message:
            threading.Thread(target=self._request, args=(dict(message), descriptor), daemon=True, name="ainir-upstream-http").start()
            return
        if method == "notifications/cancelled":
            params = message.get("params") if isinstance(message.get("params"), Mapping) else {}
            with self._lock:
                flight = self._in_flight.get(json.dumps(params.get("requestId")))
            if flight is not None and flight.modern:
                # In the stateless revision, closing the response stream is the cancellation.
                try:
                    flight.connection.close()
                except OSError:
                    pass
                return
            if flight is None and self.session_id is None:
                return
        elif method is not None and self.session_id is None and self.negotiated_version is None:
            # The stateless revision defines no client-to-server notifications over HTTP.
            return
        threading.Thread(target=self._post_one_way, args=(dict(message),), daemon=True, name="ainir-upstream-http").start()
        if method == "notifications/initialized" and self.session_id is not None:
            self._start_stream()

    def _post_one_way(self, message: dict[str, Any]) -> None:
        connection = self._connection()
        try:
            body = json.dumps(message, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            connection.request("POST", self.path, body=body, headers=self._headers(message, None, accept="application/json, text/event-stream"))
            response = connection.getresponse()
            response.read()
            if response.status == 401 and self.token_source is not None:
                connection.close()
                connection = self._connection()
                connection.request("POST", self.path, body=body, headers=self._headers(message, None, accept="application/json, text/event-stream", renew=True))
                response = connection.getresponse()
                response.read()
            if response.status >= 400:
                self._note(f"the server answered a notification with HTTP {response.status}")
        except (OSError, http.client.HTTPException, MCPOAuthError) as exc:
            self._note(f"could not send a notification: {exc}")
        finally:
            connection.close()

    def _request(self, message: dict[str, Any], descriptor: Mapping[str, Any] | None) -> None:
        request_id = message.get("id")
        key = json.dumps(request_id)
        modern = request_protocol_version(message) in MODERN_PROTOCOL_VERSIONS
        connection = self._connection()
        with self._lock:
            self._in_flight[key] = _InFlight(connection, modern)
        answered = False
        try:
            body = json.dumps(message, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            connection.request("POST", self.path, body=body, headers=self._headers(message, descriptor, accept="application/json, text/event-stream"))
            response = connection.getresponse()
            if response.status == 401 and self.token_source is not None:
                # The token may have been revoked or expired early: get a new one, once.
                response.read()
                connection.close()
                connection = self._connection()
                with self._lock:
                    self._in_flight[key] = _InFlight(connection, modern)
                connection.request("POST", self.path, body=body, headers=self._headers(message, descriptor, accept="application/json, text/event-stream", renew=True))
                response = connection.getresponse()
            content_type = (response.getheader("Content-Type") or "").lower()
            if message.get("method") == "initialize" and response.status < 300:
                session = response.getheader("Mcp-Session-Id")
                if session:
                    self.session_id = session
            if response.status == 202:
                response.read()
                self._error(request_id, -32600, "the upstream server answered a request with 202 Accepted")
                answered = True
                return
            if response.status >= 400:
                data = response.read(MAX_BODY_BYTES)
                if content_type.startswith("application/json"):
                    try:
                        parsed = json.loads(data)
                    except (json.JSONDecodeError, UnicodeDecodeError):
                        parsed = None
                    if isinstance(parsed, dict) and isinstance(parsed.get("error"), Mapping):
                        self._emit({"jsonrpc": "2.0", "id": request_id, "error": parsed["error"]})
                        answered = True
                        return
                if response.status == 404 and self.session_id is not None:
                    self._error(request_id, -32600, "the upstream server ended the session")
                else:
                    self._error(request_id, -32603, f"the upstream server answered HTTP {response.status}")
                answered = True
                return
            if content_type.startswith("application/json"):
                parsed = json.loads(response.read(MAX_BODY_BYTES))
                for item in parsed if isinstance(parsed, list) else [parsed]:
                    if isinstance(item, Mapping):
                        answered = answered or self._is_answer(item, request_id)
                        self._absorb(message, item)
                        self._emit(item)
                return
            if content_type.startswith("text/event-stream"):
                for _event, data, _event_id in iter_sse(response):
                    if not data.strip():
                        continue
                    try:
                        item = json.loads(data)
                    except json.JSONDecodeError:
                        continue
                    if not isinstance(item, Mapping):
                        continue
                    self._absorb(message, item)
                    self._emit(item)
                    if self._is_answer(item, request_id):
                        answered = True
                        break
                return
            response.read()
            self._error(request_id, -32603, f"the upstream server answered with an unexpected content type {content_type!r}")
            answered = True
        except MCPOAuthError as exc:
            self._note(f"could not get the proxy's OAuth token for the upstream server: {exc}")
            self._error(request_id, -32603, "the proxy could not get an OAuth token for the upstream server")
            answered = True
        except (OSError, http.client.HTTPException, json.JSONDecodeError, UnicodeDecodeError) as exc:
            if not self._closing.is_set():
                self._note(f"request failed: {exc}")
        finally:
            with self._lock:
                if self._in_flight.get(key) is not None and self._in_flight[key].connection is connection:
                    del self._in_flight[key]
            connection.close()
            if not answered and not self._closing.is_set():
                self._error(request_id, -32603, "the upstream server closed the response without answering")

    @staticmethod
    def _is_answer(item: Mapping[str, Any], request_id: Any) -> bool:
        return "method" not in item and item.get("id") == request_id

    def _absorb(self, request: Mapping[str, Any], item: Mapping[str, Any]) -> None:
        if request.get("method") == "initialize" and self._is_answer(item, request.get("id")):
            result = item.get("result")
            if isinstance(result, Mapping) and isinstance(result.get("protocolVersion"), str):
                self.negotiated_version = result["protocolVersion"]

    def _start_stream(self) -> None:
        with self._lock:
            if self._stream_started:
                return
            self._stream_started = True
        threading.Thread(target=self._listen, daemon=True, name="ainir-upstream-http-stream").start()

    def _listen(self) -> None:
        """The session's GET stream: messages the server sends on its own."""

        failures = 0
        renew = False
        while not self._closing.is_set() and failures < 3:
            connection = self._connection()
            try:
                connection.request("GET", self.path, headers=self._headers(None, None, accept="text/event-stream", renew=renew))
                renew = False
                response = connection.getresponse()
                if response.status == 405:
                    response.read()
                    return
                if response.status == 401 and self.token_source is not None:
                    renew = True
                if response.status >= 400 or not (response.getheader("Content-Type") or "").lower().startswith("text/event-stream"):
                    response.read()
                    failures += 1
                    time.sleep(1.0)
                    continue
                failures = 0
                for _event, data, _event_id in iter_sse(response):
                    if self._closing.is_set():
                        return
                    try:
                        item = json.loads(data)
                    except json.JSONDecodeError:
                        continue
                    if isinstance(item, Mapping):
                        self._emit(item)
            except (OSError, http.client.HTTPException, MCPOAuthError):
                failures += 1
                time.sleep(1.0)
            finally:
                connection.close()

    def close(self) -> int | None:
        self._closing.set()
        with self._lock:
            flights = list(self._in_flight.values())
            self._in_flight.clear()
        for flight in flights:
            try:
                flight.connection.close()
            except OSError:
                pass
        if self.session_id is not None:
            connection = self._connection()
            try:
                connection.request("DELETE", self.path, headers=self._headers(None, None, accept="application/json"))
                connection.getresponse().read()
            except (OSError, http.client.HTTPException, MCPOAuthError):
                pass
            finally:
                connection.close()
        return None


def http_transport_summary(url: str) -> dict[str, Any]:
    return {"kind": "streamable-http", "upstream_url_sha256": sha256_json(url), "upstream_origin": upstream_origin(url)}


# -- serving clients over HTTP ---------------------------------------------------


class _Closed(Exception):
    pass


class _Context:
    """One relay and its upstream: a session opened with initialize, or the stateless context."""

    def __init__(self, relay: ProxyRelay, session_id: str | None) -> None:
        self.relay = relay
        self.session_id = session_id
        self.protocol_version: str | None = None
        self.last_used = time.monotonic()
        self.stream: "queue.Queue[Mapping[str, Any] | None]" = queue.Queue(maxsize=256)
        self.stream_open = False
        self.lock = threading.Lock()
        # With OAuth, a session belongs to the subject and client that opened it.
        self.principal_binding: str | None = None

    def push(self, message: Mapping[str, Any]) -> None:
        """A message the server sent on its own: it goes on the session's GET stream."""

        if self.session_id is None:
            return
        try:
            self.stream.put_nowait(message)
        except queue.Full:
            pass


class _SessionDefault:
    """The default channel of a session: its GET stream."""

    def __init__(self, context: _Context) -> None:
        self.context = context
        self.scope = context

    @property
    def protocol_version(self) -> str | None:
        return self.context.protocol_version

    @protocol_version.setter
    def protocol_version(self, value: str | None) -> None:
        self.context.protocol_version = value

    def send(self, message: Mapping[str, Any]) -> None:
        self.context.push(message)


class _PostChannel:
    """The response stream of one POST."""

    def __init__(self, context: _Context, request_id: Any, principal: Mapping[str, Any] | None = None) -> None:
        self.context = context
        self.request_id = request_id
        # Who sent the request (recorded in the call receipt); no token material.
        self.principal = principal
        self.queue: "queue.Queue[Mapping[str, Any]]" = queue.Queue()
        # Requests of one session belong together (for cancellation and waits);
        # in the stateless context each POST stands alone.
        self.scope: Any = context if context.session_id is not None else self

    @property
    def protocol_version(self) -> str | None:
        return self.context.protocol_version

    @protocol_version.setter
    def protocol_version(self, value: str | None) -> None:
        self.context.protocol_version = value

    def send(self, message: Mapping[str, Any]) -> None:
        if "method" not in message and "id" in message and message.get("id") != self.request_id:
            self.context.push(message)
            return
        self.queue.put(message)


@dataclass
class HTTPListenSettings:
    host: str = "127.0.0.1"
    port: int = 8765
    path: str = DEFAULT_LISTEN_PATH
    token: str | None = None
    tls_cert: str | None = None
    tls_key: str | None = None
    allowed_origins: Sequence[str] = ()
    allowed_hosts: Sequence[str] = ()
    oauth: OAuthResourceServer | None = None
    max_sessions: int = DEFAULT_MAX_SESSIONS
    session_idle_seconds: float = DEFAULT_SESSION_IDLE_SECONDS
    extra: dict[str, Any] = field(default_factory=dict)


def parse_listen(value: str) -> tuple[str, int]:
    """``PORT``, ``HOST:PORT`` or ``[IPv6]:PORT``; the host defaults to 127.0.0.1."""

    text = value.strip()
    if text.isdigit():
        host, port_text = "127.0.0.1", text
    elif text.startswith("["):
        host, _, port_text = text[1:].partition("]:")
    else:
        host, _, port_text = text.rpartition(":")
    if not host or not port_text.isdigit() or not 0 <= int(port_text) <= 65535:
        raise MCPProxyHTTPError(f"--listen must be PORT or HOST:PORT, not {value!r}")
    return host, int(port_text)


class MCPProxyHTTPServer:
    """Serve MCP clients over Streamable HTTP, each call through the same policy."""

    def __init__(
        self,
        policy: MCPProxyPolicy,
        upstream_factory: Callable[[], Upstream],
        settings: HTTPListenSettings,
        *,
        log: TextIO | None = None,
        refusal_format: str = "jsonrpc-error",
        tools_list_timeout: float = 15.0,
    ) -> None:
        if refusal_format not in REFUSAL_FORMATS:
            raise MCPProxyHTTPError(f"refusal format must be one of {REFUSAL_FORMATS}")
        loopback = is_loopback_host(settings.host)
        if settings.token is not None and settings.oauth is not None:
            raise MCPProxyHTTPError("use either a static bearer token or OAuth on the listener, not both")
        authenticated = settings.token is not None or settings.oauth is not None
        if not loopback and (not authenticated or settings.tls_cert is None or settings.tls_key is None):
            raise MCPProxyHTTPError(
                f"listening on {settings.host} (not this machine only) needs authentication "
                "(OAuth: --oauth-issuer, or a bearer token: --http-token-file) and TLS (--tls-cert, --tls-key)"
            )
        if (settings.tls_cert is None) != (settings.tls_key is None):
            raise MCPProxyHTTPError("--tls-cert and --tls-key go together")
        if not settings.path.startswith("/"):
            raise MCPProxyHTTPError("the listen path must start with /")
        self.policy = policy
        self.upstream_factory = upstream_factory
        self.settings = settings
        self.log = log if log is not None else sys.stderr
        self.refusal_format = refusal_format
        self.tools_list_timeout = tools_list_timeout
        self._sessions: dict[str, _Context] = {}
        self._stateless: _Context | None = None
        self._lock = threading.Lock()
        self._stopping = threading.Event()
        self.httpd = self._make_server()
        self.port = self.httpd.server_address[1]
        self.scheme = "https" if settings.tls_cert else "http"

    # -- setup ---------------------------------------------------------------

    def _make_server(self) -> ThreadingHTTPServer:
        handler = self._handler_class()
        family = socket.AF_INET6 if ":" in self.settings.host.strip("[]") else socket.AF_INET

        class Server(ThreadingHTTPServer):
            address_family = family
            daemon_threads = True
            allow_reuse_address = True

        httpd = Server((self.settings.host.strip("[]"), self.settings.port), handler)
        if self.settings.tls_cert is not None:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.load_cert_chain(self.settings.tls_cert, self.settings.tls_key)
            httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
        return httpd

    @property
    def url(self) -> str:
        host = self.settings.host
        shown = f"[{host.strip('[]')}]" if ":" in host.strip("[]") else host
        return f"{self.scheme}://{shown}:{self.port}{self.settings.path}"

    def _allowed_hosts(self) -> set[str]:
        if self.settings.allowed_hosts:
            return {item.lower() for item in self.settings.allowed_hosts}
        port = self.port
        host = self.settings.host.strip("[]").lower()
        names = {host}
        if is_loopback_host(host):
            names |= {"localhost", "127.0.0.1", "::1"}
        allowed: set[str] = set()
        for name in names:
            shown = f"[{name}]" if ":" in name else name
            allowed.add(f"{shown}:{port}")
            if (self.scheme == "http" and port == 80) or (self.scheme == "https" and port == 443):
                allowed.add(shown)
        return allowed

    def _allowed_origins(self) -> set[str]:
        if self.settings.allowed_origins:
            return {item.rstrip("/").lower() for item in self.settings.allowed_origins}
        return {f"{self.scheme}://{host}" for host in self._allowed_hosts()}

    def _note(self, text: str) -> None:
        try:
            print(f"[ainir proxy] http: {text}", file=self.log, flush=True)
        except (OSError, ValueError):  # pragma: no cover
            pass

    # -- contexts ------------------------------------------------------------

    def _new_relay(self) -> ProxyRelay:
        upstream = self.upstream_factory()
        return ProxyRelay(
            self.policy,
            upstream,
            default_channel=None,
            log=self.log,
            refusal_format=self.refusal_format,
            tools_list_timeout=self.tools_list_timeout,
        )

    def _open_session(self) -> _Context:
        with self._lock:
            self._reap_locked()
            if len(self._sessions) >= self.settings.max_sessions:
                raise _Closed("too many open sessions")
            session_id = secrets.token_urlsafe(24)
            relay = self._new_relay()
            context = _Context(relay, session_id)
            relay.default_channel = _SessionDefault(context)
            self._sessions[session_id] = context
        try:
            relay.start()
        except Exception:
            with self._lock:
                self._sessions.pop(session_id, None)
            raise
        return context

    def _stateless_context(self) -> _Context:
        with self._lock:
            if self._stateless is not None and not self._stateless.relay.closed.is_set():
                return self._stateless
            relay = self._new_relay()
            context = _Context(relay, None)
            self._stateless = context
        relay.start()
        return context

    def _close_session(self, session_id: str) -> bool:
        with self._lock:
            context = self._sessions.pop(session_id, None)
        if context is None:
            return False
        context.stream.put(None)
        context.relay.close()
        return True

    def _reap_locked(self) -> None:
        now = time.monotonic()
        stale = [sid for sid, ctx in self._sessions.items() if ctx.relay.closed.is_set() or now - ctx.last_used > self.settings.session_idle_seconds]
        for sid in stale:
            context = self._sessions.pop(sid)
            context.stream.put(None)
            threading.Thread(target=context.relay.close, daemon=True).start()

    # -- run -----------------------------------------------------------------

    def serve_forever(self) -> None:
        self._note(f"listening on {self.url}")
        try:
            self.httpd.serve_forever(poll_interval=0.5)
        finally:
            self.shutdown()

    def start_background(self) -> threading.Thread:
        thread = threading.Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": 0.2}, daemon=True, name="ainir-http")
        thread.start()
        return thread

    def shutdown(self) -> None:
        if self._stopping.is_set():
            return
        self._stopping.set()
        try:
            self.httpd.shutdown()
        except Exception:  # pragma: no cover
            pass
        self.httpd.server_close()
        with self._lock:
            contexts = list(self._sessions.values())
            self._sessions.clear()
            if self._stateless is not None:
                contexts.append(self._stateless)
                self._stateless = None
        for context in contexts:
            context.stream.put(None)
            context.relay.close()

    # -- request handling ----------------------------------------------------

    def _handler_class(self) -> type[BaseHTTPRequestHandler]:
        server = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"
            server_version = "ainir-mcp-proxy"
            sys_version = ""

            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002 - stdlib signature
                return

            # -- helpers -------------------------------------------------

            def _closing(self, status: int) -> None:
                # A refusal may come before the request body was read: never
                # reuse the connection, or the unread body would be parsed as
                # the next request.
                if status >= 400:
                    self.close_connection = True
                    self.send_header("Connection", "close")

            def _plain(self, status: int, text: str, headers: Mapping[str, str] | None = None) -> None:
                body = text.encode("utf-8")
                self.send_response(status)
                self._closing(status)
                self.send_header("Content-Type", "text/plain; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                for name, value in (headers or {}).items():
                    self.send_header(name, value)
                self.end_headers()
                self.wfile.write(body)

            def _json(self, status: int, message: Mapping[str, Any], headers: Mapping[str, str] | None = None) -> None:
                body = json.dumps(message, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                self.send_response(status)
                self._closing(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                for name, value in (headers or {}).items():
                    self.send_header(name, value)
                self.end_headers()
                self.wfile.write(body)

            def _error(self, status: int, request_id: Any, code: int, text: str) -> None:
                self._json(status, {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": text}})

            def _lower_headers(self) -> dict[str, str]:
                return {name.lower(): value for name, value in self.headers.items()}

            def _host_ok(self) -> bool:
                hosts = self.headers.get_all("Host") or []
                if len(hosts) != 1 or hosts[0].lower() not in server._allowed_hosts():
                    self._plain(HTTPStatus.FORBIDDEN, "this proxy does not answer for that Host")
                    return False
                return True

            def _metadata(self) -> bool:
                """Serve OAuth Protected Resource Metadata (RFC 9728); True when this was such a request."""

                oauth = server.settings.oauth
                if oauth is None or self.command not in {"GET", "OPTIONS"}:
                    return False
                if self.path.split("?", 1)[0] not in oauth.metadata_paths(server.settings.path):
                    return False
                if not self._host_ok():
                    return True
                # Public metadata: any web page may read it (browser-based MCP clients do).
                cors = {"Access-Control-Allow-Origin": "*", "Access-Control-Allow-Methods": "GET", "Cache-Control": "max-age=300"}
                if self.command == "OPTIONS":
                    self._plain(HTTPStatus.NO_CONTENT, "", cors)
                else:
                    self._json(HTTPStatus.OK, oauth.metadata(), cors)
                return True

            def _guard(self) -> bool:
                """Path, Host, Origin and authentication checks for every method."""

                self.principal: Principal | None = None
                if self.path.split("?", 1)[0] != server.settings.path:
                    self._plain(HTTPStatus.NOT_FOUND, "not found")
                    return False
                if not self._host_ok():
                    return False
                origin = self.headers.get("Origin")
                if origin is not None and origin.rstrip("/").lower() not in server._allowed_origins():
                    self._plain(HTTPStatus.FORBIDDEN, "requests from that Origin are not allowed")
                    return False
                oauth = server.settings.oauth
                if oauth is not None:
                    try:
                        self.principal = oauth.authenticate(self.headers.get("Authorization"))
                    except TokenRefusal as refusal:
                        status = HTTPStatus.FORBIDDEN if refusal.status == 403 else HTTPStatus.UNAUTHORIZED
                        self._plain(status, refusal.description, {"WWW-Authenticate": oauth.challenge(refusal)})
                        return False
                token = server.settings.token
                if token is not None:
                    supplied = self.headers.get("Authorization", "")
                    expected = "Bearer " + token
                    if not hmac.compare_digest(supplied.encode("utf-8"), expected.encode("utf-8")):
                        self._plain(HTTPStatus.UNAUTHORIZED, "a valid bearer token is required", {"WWW-Authenticate": 'Bearer realm="ainir-mcp-proxy"'})
                        return False
                for name in ROUTING_HEADERS:
                    if len(self.headers.get_all(name) or []) > 1:
                        self._error(HTTPStatus.BAD_REQUEST, None, HEADER_MISMATCH_CODE, f"the {name} header appears more than once")
                        return False
                return True

            def _owns(self, context: _Context) -> bool:
                binding = None if self.principal is None else self.principal.binding
                return context.principal_binding == binding

            def _principal_summary(self) -> dict[str, Any] | None:
                if self.principal is not None:
                    return self.principal.summary()
                if server.settings.token is not None:
                    return {"auth": "static_bearer_token"}
                return None

            def _context_for(self) -> _Context | None:
                session_id = self.headers.get("Mcp-Session-Id")
                if session_id is None:
                    return None
                with server._lock:
                    context = server._sessions.get(session_id)
                if context is None or context.relay.closed.is_set() or not self._owns(context):
                    self._plain(HTTPStatus.NOT_FOUND, "unknown or ended session")
                    raise _Closed("unknown session")
                context.last_used = time.monotonic()
                return context

            # -- methods -------------------------------------------------

            def do_POST(self) -> None:  # noqa: N802 - stdlib name
                if not server_ready():
                    return
                if not self._guard():
                    return
                content_type = (self.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
                if content_type != "application/json":
                    self._plain(HTTPStatus.UNSUPPORTED_MEDIA_TYPE, "send application/json")
                    return
                accept = (self.headers.get("Accept") or "").lower()
                wants_sse = "text/event-stream" in accept
                if "application/json" not in accept and not wants_sse and "*/*" not in accept:
                    self._plain(HTTPStatus.NOT_ACCEPTABLE, "accept application/json or text/event-stream")
                    return
                try:
                    length = int(self.headers.get("Content-Length", ""))
                except ValueError:
                    self._plain(HTTPStatus.LENGTH_REQUIRED, "Content-Length is required")
                    return
                if length < 0 or length > MAX_BODY_BYTES:
                    self._plain(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, "request too large")
                    return
                raw = self.rfile.read(length)
                try:
                    message = json.loads(raw)
                except (json.JSONDecodeError, UnicodeDecodeError):
                    self._error(HTTPStatus.BAD_REQUEST, None, -32700, "parse error")
                    return
                if isinstance(message, list):
                    self._error(HTTPStatus.BAD_REQUEST, None, -32600, "JSON-RPC batches are not supported by the AiNIR proxy")
                    return
                if not isinstance(message, dict):
                    self._error(HTTPStatus.BAD_REQUEST, None, -32600, "invalid request")
                    return
                headers = self._lower_headers()
                try:
                    context = self._context_for()
                except _Closed:
                    return
                method = message.get("method")
                request_id = message.get("id")
                is_request = method is not None and "id" in message
                version = request_protocol_version(message)
                observations: dict[str, Any] | None = None
                new_session = False
                if context is not None:
                    negotiated = context.protocol_version
                    sent_version = headers.get(PROTOCOL_VERSION_HEADER)
                    if negotiated is not None and sent_version is not None and sent_version != negotiated:
                        self._error(HTTPStatus.BAD_REQUEST, request_id, -32600, "the MCP-Protocol-Version header does not match this session")
                        return
                    if version in MODERN_PROTOCOL_VERSIONS:
                        self._error(HTTPStatus.BAD_REQUEST, request_id, -32600, "a stateless (2026-07-28) request cannot use a session")
                        return
                elif method == "initialize" and is_request:
                    try:
                        context = server._open_session()
                    except _Closed as exc:
                        self._plain(HTTPStatus.SERVICE_UNAVAILABLE, str(exc))
                        return
                    except Exception as exc:
                        self._error(HTTPStatus.BAD_GATEWAY, request_id, -32603, f"could not start the upstream server: {exc}")
                        return
                    context.principal_binding = None if self.principal is None else self.principal.binding
                    new_session = True
                elif version in MODERN_PROTOCOL_VERSIONS:
                    try:
                        context = server._stateless_context()
                    except Exception as exc:
                        self._error(HTTPStatus.BAD_GATEWAY, request_id, -32603, f"could not start the upstream server: {exc}")
                        return
                    descriptor = None
                    if method == "tools/call":
                        params = message.get("params") if isinstance(message.get("params"), Mapping) else {}
                        descriptor = context.relay.descriptor_for(params.get("name"), envelope_meta(message))
                    mismatch = header_mismatch(message, headers, descriptor)
                    if mismatch is not None:
                        if method == "tools/call":
                            try:
                                decision = server.policy.refuse_unassessed(message, mismatch, "transport.headers_match_body")
                                context.relay.note(f"refused: {decision.reason} [{decision.receipt.get('receipt_id')}]")
                            except Exception as exc:
                                context.relay.note(f"refusing tools/call; no receipt could be recorded: {exc}")
                        self._error(HTTPStatus.BAD_REQUEST, request_id, HEADER_MISMATCH_CODE, mismatch)
                        return
                    if not is_request:
                        # The stateless revision has no client notifications over HTTP.
                        self._plain(HTTPStatus.ACCEPTED, "")
                        return
                    observations = {
                        "protocol_version": headers.get(PROTOCOL_VERSION_HEADER),
                        "method_header": headers.get(METHOD_HEADER),
                        "name_header": decode_header_value(headers.get(NAME_HEADER)),
                    }
                else:
                    self._error(HTTPStatus.BAD_REQUEST, request_id, -32600, "open a session with initialize first (Mcp-Session-Id), or name a stateless protocol version in params._meta")
                    return
                assert context is not None
                if not is_request:
                    context.relay.client_message(message, _SessionDefault(context))
                    self._plain(HTTPStatus.ACCEPTED, "")
                    return
                channel = _PostChannel(context, request_id, self._principal_summary())
                extra = {"Mcp-Session-Id": context.session_id} if new_session and context.session_id else {}
                context.relay.client_message(message, channel, observations if method == "tools/call" else None)
                # Stream when the client can read a stream and either has to
                # (it accepts nothing else) or may wait for a person (tools/call:
                # progress keeps its request alive); otherwise answer in JSON.
                stream = wants_sse and ("application/json" not in accept or method == "tools/call")
                self._respond(channel, context, request_id, stream, extra, new_session)

            def _respond(self, channel: _PostChannel, context: _Context, request_id: Any, stream: bool, extra: Mapping[str, str], new_session: bool) -> None:
                answered = False
                failed = False
                item: Any = None
                try:
                    if stream:
                        self.send_response(HTTPStatus.OK)
                        self.send_header("Content-Type", "text/event-stream")
                        self.send_header("Cache-Control", "no-cache")
                        self.send_header("Connection", "close")
                        for name, value in extra.items():
                            self.send_header(name, value)
                        self.end_headers()
                        self.close_connection = True
                        while not answered:
                            try:
                                item = channel.queue.get(timeout=KEEPALIVE_SECONDS)
                            except queue.Empty:
                                if context.relay.closed.is_set():
                                    item = {"jsonrpc": "2.0", "id": request_id, "error": {"code": -32603, "message": "the upstream MCP server is gone"}}
                                else:
                                    self.wfile.write(b": keepalive\n\n")
                                    self.wfile.flush()
                                    continue
                            answered = "method" not in item and item.get("id") == request_id
                            self.wfile.write(sse_event(item))
                            self.wfile.flush()
                    else:
                        while not answered:
                            try:
                                item = channel.queue.get(timeout=1.0)
                            except queue.Empty:
                                if context.relay.closed.is_set():
                                    item = {"jsonrpc": "2.0", "id": request_id, "error": {"code": -32603, "message": "the upstream MCP server is gone"}}
                                else:
                                    continue
                            if "method" not in item and item.get("id") == request_id:
                                answered = True
                                self._json(HTTPStatus.OK, item, extra)
                            # notifications for a JSON-only client are dropped
                    if new_session and isinstance(item, Mapping) and "error" in item and context.session_id is not None:
                        server._close_session(context.session_id)
                except (OSError, ValueError):
                    failed = True
                finally:
                    if failed and not answered:
                        if context.session_id is None:
                            context.relay.cancel_channel(channel)
                        else:
                            context.relay.client_message(
                                {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": request_id, "reason": "the HTTP client went away"}},
                                channel,
                            )

            def do_GET(self) -> None:  # noqa: N802
                if not server_ready():
                    return
                if self._metadata():
                    return
                if not self._guard():
                    return
                try:
                    context = self._context_for()
                except _Closed:
                    return
                if context is None:
                    self._plain(HTTPStatus.METHOD_NOT_ALLOWED, "GET needs a session", {"Allow": "POST"})
                    return
                if "text/event-stream" not in (self.headers.get("Accept") or "").lower():
                    self._plain(HTTPStatus.NOT_ACCEPTABLE, "accept text/event-stream")
                    return
                with context.lock:
                    if context.stream_open:
                        self._plain(HTTPStatus.CONFLICT, "this session already has a stream")
                        return
                    context.stream_open = True
                try:
                    self.send_response(HTTPStatus.OK)
                    self.send_header("Content-Type", "text/event-stream")
                    self.send_header("Cache-Control", "no-cache")
                    self.send_header("Connection", "close")
                    self.end_headers()
                    self.close_connection = True
                    while not server._stopping.is_set():
                        try:
                            item = context.stream.get(timeout=KEEPALIVE_SECONDS)
                        except queue.Empty:
                            self.wfile.write(b": keepalive\n\n")
                            self.wfile.flush()
                            continue
                        if item is None:
                            return
                        self.wfile.write(sse_event(item))
                        self.wfile.flush()
                except (OSError, ValueError):
                    pass
                finally:
                    with context.lock:
                        context.stream_open = False

            def do_DELETE(self) -> None:  # noqa: N802
                if not server_ready():
                    return
                if not self._guard():
                    return
                session_id = self.headers.get("Mcp-Session-Id")
                with server._lock:
                    owned = session_id is not None and session_id in server._sessions and self._owns(server._sessions[session_id])
                if session_id is None or not owned or not server._close_session(session_id):
                    self._plain(HTTPStatus.NOT_FOUND, "unknown session")
                    return
                self._plain(HTTPStatus.OK, "")

            def do_OPTIONS(self) -> None:  # noqa: N802
                if self._metadata():
                    return
                self._plain(HTTPStatus.METHOD_NOT_ALLOWED, "not allowed", {"Allow": "GET, POST, DELETE"})

            def do_PUT(self) -> None:  # noqa: N802
                self._plain(HTTPStatus.METHOD_NOT_ALLOWED, "not allowed", {"Allow": "GET, POST, DELETE"})

            do_PATCH = do_PUT

        def server_ready() -> bool:
            return not server._stopping.is_set()

        return Handler


def load_token_file(path: str) -> str:
    """Read a bearer token from a private file (one line, at least 32 characters)."""

    from .mcp_proxy_config import private_path_problems

    problems = private_path_problems(path, label="HTTP token file", secret=True)
    if problems:
        raise MCPProxyHTTPError(f"the token file is not private: {'; '.join(problems)}")
    try:
        token = open(path, "r", encoding="utf-8").read().strip()
    except OSError as exc:
        raise MCPProxyHTTPError(f"cannot read the token file: {exc}") from exc
    if len(token) < 32 or any(ch.isspace() for ch in token) or not token.isprintable():
        raise MCPProxyHTTPError("the token file must hold one token of at least 32 printable characters")
    return token


__all__ = [
    "HTTPListenSettings",
    "HTTPUpstream",
    "MCPProxyHTTPError",
    "MCPProxyHTTPServer",
    "http_transport_summary",
    "is_loopback_host",
    "load_token_file",
    "parse_listen",
    "parse_upstream_url",
    "read_header_env",
    "upstream_origin",
]
