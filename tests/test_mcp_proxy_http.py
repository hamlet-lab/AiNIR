"""The proxy's Streamable HTTP side: who may talk to it and what it refuses.

These use only the standard library (raw HTTP), so they run everywhere.
``test_mcp_real_clients.py`` covers the official SDK clients end to end.
"""

from __future__ import annotations

import http.client
import json
import sys
import threading
from pathlib import Path
from typing import Any, Iterator

import pytest

from ainir.mcp_call_receipts import load_mcp_call_decisions, MCPCallReceiptLog, load_mcp_call_receipts, verify_mcp_call_receipt_log
from ainir.mcp_proxy import StdioUpstream, build_proxy_policy
from ainir.mcp_proxy_config import MCPProxyConfigError, build_proxy_config, config_contract_for
from ainir.mcp_proxy_http import (
    HTTPListenSettings,
    MCPProxyHTTPError,
    MCPProxyHTTPServer,
    load_token_file,
    parse_listen,
    parse_upstream_url,
    read_header_env,
    upstream_origin,
)
from ainir.mcp_wire import decode_header_value, encode_header_value, header_mismatch, param_headers
from ainir.signing import load_or_create_signing_key, trusted_key_ids

from test_mcp_proxy import SERVER, approved, work  # noqa: F401  (fixtures)

MODERN = "2026-07-28"
LEGACY = "2025-11-25"
TOKEN = "t" * 40


def _policy(approved: Path, work: Path) -> Any:
    key, _ = load_or_create_signing_key(work / "keys" / "proxy.pem")
    return build_proxy_policy(
        profile_source=approved,
        receipts_dir=work / "receipts",
        signing_key=key,
        upstream_command=[sys.executable, str(SERVER), "--notes-dir", str(work / "notes")],
        workspace_root=str(work / "notes"),
        transactions_dir=work / "transactions",
        client_transport="streamable-http",
    )


@pytest.fixture()
def proxy(approved: Path, work: Path, request: pytest.FixtureRequest) -> Iterator[MCPProxyHTTPServer]:
    settings = getattr(request, "param", {})
    policy = _policy(approved, work)
    command = [sys.executable, str(SERVER), "--notes-dir", str(work / "notes")]
    server = MCPProxyHTTPServer(
        policy, lambda: StdioUpstream(command), HTTPListenSettings(port=0, **settings), log=open(work / "proxy.log", "w")
    )
    server.start_background()
    try:
        yield server
    finally:
        server.shutdown()


def _post(server: MCPProxyHTTPServer, body: Any, headers: dict[str, str] | None = None, *, host: str | None = None) -> tuple[int, dict[str, str], str]:
    connection = http.client.HTTPConnection("127.0.0.1", server.port, timeout=30)
    data = json.dumps(body).encode("utf-8")
    sent = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream"}
    sent.update(headers or {})
    connection.putrequest("POST", "/mcp", skip_host=True)
    connection.putheader("Host", host or f"127.0.0.1:{server.port}")
    for name, value in sent.items():
        connection.putheader(name, value)
    connection.putheader("Content-Length", str(len(data)))
    connection.endheaders(data)
    response = connection.getresponse()
    text = response.read().decode("utf-8")
    result = response.status, {k.lower(): v for k, v in response.getheaders()}, text
    connection.close()
    return result


def _message(text: str) -> dict[str, Any]:
    """The JSON-RPC answer, whether the proxy replied with JSON or a stream."""

    if text.lstrip().startswith("{"):
        return json.loads(text)
    found = [json.loads(line[5:]) for line in text.splitlines() if line.startswith("data:")]
    return [item for item in found if "method" not in item][-1]


def _modern(request_id: int, method: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
    body = dict(params or {})
    body["_meta"] = {
        "io.modelcontextprotocol/protocolVersion": MODERN,
        "io.modelcontextprotocol/clientCapabilities": {},
    }
    return {"jsonrpc": "2.0", "id": request_id, "method": method, "params": body}


def _modern_headers(method: str, name: str | None = None) -> dict[str, str]:
    headers = {"MCP-Protocol-Version": MODERN, "Mcp-Method": method}
    if name is not None:
        headers["Mcp-Name"] = name
    return headers


def _initialize(server: MCPProxyHTTPServer, headers: dict[str, str] | None = None) -> str:
    status, got, text = _post(
        server,
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": LEGACY, "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}},
        headers,
    )
    assert status == 200, text
    assert _message(text)["result"]["protocolVersion"] == LEGACY
    return got["mcp-session-id"]


# -- who may connect ---------------------------------------------------------------


def test_it_refuses_to_listen_beyond_this_machine_without_a_token_and_tls(approved: Path, work: Path) -> None:
    policy = _policy(approved, work)
    with pytest.raises(MCPProxyHTTPError, match="needs both a bearer token"):
        MCPProxyHTTPServer(policy, lambda: StdioUpstream(["true"]), HTTPListenSettings(host="0.0.0.0", port=0))
    with pytest.raises(MCPProxyHTTPError, match="needs both a bearer token"):
        MCPProxyHTTPServer(policy, lambda: StdioUpstream(["true"]), HTTPListenSettings(host="0.0.0.0", port=0, token=TOKEN))
    assert parse_listen("8765") == ("127.0.0.1", 8765)
    assert parse_listen("[::1]:9") == ("::1", 9)
    with pytest.raises(MCPProxyHTTPError):
        parse_listen("nope")


def test_foreign_host_and_origin_are_refused(proxy: MCPProxyHTTPServer) -> None:
    # DNS rebinding: a web page resolves its own name to 127.0.0.1.
    status, _, _ = _post(proxy, {"jsonrpc": "2.0", "id": 1, "method": "ping"}, host=f"evil.example:{proxy.port}")
    assert status == 403
    status, _, _ = _post(proxy, {"jsonrpc": "2.0", "id": 1, "method": "ping"}, {"Origin": "https://evil.example"})
    assert status == 403
    status, _, text = _post(proxy, {"jsonrpc": "2.0", "id": 1, "method": "ping"}, {"Origin": f"http://localhost:{proxy.port}"})
    assert status == 400 and "initialize" in text  # passed the guard; no session yet


@pytest.mark.parametrize("proxy", [{"token": TOKEN}], indirect=True)
def test_a_token_is_required_when_one_is_set(proxy: MCPProxyHTTPServer) -> None:
    status, headers, _ = _post(proxy, {"jsonrpc": "2.0", "id": 1, "method": "ping"})
    assert status == 401 and headers["www-authenticate"].startswith("Bearer")
    status, _, _ = _post(proxy, {"jsonrpc": "2.0", "id": 1, "method": "ping"}, {"Authorization": "Bearer " + "x" * 40})
    assert status == 401
    session = _initialize(proxy, {"Authorization": "Bearer " + TOKEN})
    assert session


def test_batches_and_wrong_media_types_are_refused(proxy: MCPProxyHTTPServer) -> None:
    status, _, text = _post(proxy, [{"jsonrpc": "2.0", "id": 1, "method": "ping"}])
    assert status == 400 and "batches" in text
    status, _, _ = _post(proxy, {"jsonrpc": "2.0", "id": 1, "method": "ping"}, {"Content-Type": "text/plain"})
    assert status == 415


# -- sessions (handshake protocol) ----------------------------------------------------


def test_a_session_goes_through_the_gate_and_can_be_closed(proxy: MCPProxyHTTPServer, work: Path) -> None:
    session = _initialize(proxy)
    headers = {"Mcp-Session-Id": session, "MCP-Protocol-Version": LEGACY}
    status, _, _ = _post(proxy, {"jsonrpc": "2.0", "method": "notifications/initialized"}, headers)
    assert status == 202
    status, _, text = _post(proxy, {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "notes.read", "arguments": {"path": "welcome.md"}}}, headers)
    assert _message(text)["result"]["content"][0]["text"] == "hello world\n"
    status, _, text = _post(proxy, {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "notes.delete", "arguments": {"path": "welcome.md"}}}, headers)
    assert _message(text)["error"]["data"]["ainir"]["decision"] == "refused"
    assert (work / "notes" / "welcome.md").exists()
    # The header must agree with the session.
    status, _, _ = _post(proxy, {"jsonrpc": "2.0", "id": 4, "method": "ping"}, {"Mcp-Session-Id": session, "MCP-Protocol-Version": "2024-11-05"})
    assert status == 400
    connection = http.client.HTTPConnection("127.0.0.1", proxy.port, timeout=10)
    connection.request("DELETE", "/mcp", headers={"Mcp-Session-Id": session, "Host": f"127.0.0.1:{proxy.port}"})
    assert connection.getresponse().status == 200
    connection.close()
    status, _, _ = _post(proxy, {"jsonrpc": "2.0", "id": 5, "method": "ping"}, headers)
    assert status == 404
    receipts = load_mcp_call_decisions(work / "receipts")
    assert [r["decision"] for r in receipts] == ["passed", "refused"]
    assert all(r["transport"]["client_transport"] == "streamable-http" for r in receipts)


# -- stateless requests (2026-07-28) ---------------------------------------------------


def test_stateless_calls_are_gated_and_headers_must_match_the_body(proxy: MCPProxyHTTPServer, work: Path) -> None:
    status, _, text = _post(proxy, _modern(1, "tools/list"), _modern_headers("tools/list"))
    assert status == 200, text
    assert "notes.read" in {tool["name"] for tool in _message(text)["result"]["tools"]}

    call = _modern(2, "tools/call", {"name": "notes.read", "arguments": {"path": "welcome.md"}})
    status, _, text = _post(proxy, call, _modern_headers("tools/call", "notes.read"))
    assert _message(text)["result"]["content"][0]["text"] == "hello world\n"

    # An intermediary that routes on headers would see a harmless read; the
    # body asks for a delete.  Refused before anything is forwarded, with a receipt.
    smuggled = _modern(3, "tools/call", {"name": "notes.delete", "arguments": {"path": "welcome.md"}})
    status, _, text = _post(proxy, smuggled, _modern_headers("tools/call", "notes.read"))
    assert status == 400
    assert json.loads(text)["error"]["code"] == -32020
    missing = _modern(4, "tools/call", {"name": "notes.read", "arguments": {"path": "welcome.md"}})
    status, _, _ = _post(proxy, missing, {"MCP-Protocol-Version": MODERN})
    assert status == 400
    assert (work / "notes" / "welcome.md").exists()

    # Notifications have no meaning in the stateless protocol over HTTP.
    status, _, _ = _post(proxy, {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {"_meta": call["params"]["_meta"]}}, {"MCP-Protocol-Version": MODERN, "Mcp-Method": "notifications/initialized"})
    assert status == 202

    receipts = load_mcp_call_decisions(work / "receipts")
    assert [r["decision"] for r in receipts] == ["passed", "invalid", "invalid"]
    assert "transport.headers_match_body" in receipts[1]["failed_checks"]
    assert receipts[0]["envelope"]["protocol_version"] == MODERN
    report = verify_mcp_call_receipt_log(work / "receipts", trusted_keys=trusted_key_ids([str(work / "keys" / "proxy.pub.pem")]))
    assert report.overall_status == "passed", report.as_dict()


# -- pieces ----------------------------------------------------------------------------


def test_header_values_and_param_headers() -> None:
    for value in ["plain", "with space", "é unicode", " lead", ""]:
        assert decode_header_value(encode_header_value(value)) == value
    descriptor = {"inputSchema": {"type": "object", "properties": {"region": {"type": "string", "x-mcp-header": "Region"}}}}
    assert param_headers(descriptor, {"region": "eu"}) == {"mcp-param-region": "eu"}
    message = {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "t", "arguments": {"region": "eu"}, "_meta": {"io.modelcontextprotocol/protocolVersion": MODERN}}}
    good = {"mcp-protocol-version": MODERN, "mcp-method": "tools/call", "mcp-name": "t", "mcp-param-region": "eu"}
    assert header_mismatch(message, good, descriptor) is None
    assert header_mismatch(message, {**good, "mcp-param-region": "us"}, descriptor) is not None
    assert header_mismatch(message, {**good, "mcp-name": "other"}, descriptor) is not None
    assert header_mismatch(message, {k: v for k, v in good.items() if k != "mcp-param-region"}, descriptor) is not None


def test_upstream_urls_and_header_variables(monkeypatch: pytest.MonkeyPatch) -> None:
    assert upstream_origin("http://127.0.0.1:8811/mcp") == "http://127.0.0.1:8811"
    assert upstream_origin("https://mcp.example.com/x") == "https://mcp.example.com"
    for bad in ["http://mcp.example.com/mcp", "https://u:p@mcp.example.com/", "https://mcp.example.com/?k=v", "ftp://x/"]:
        with pytest.raises(MCPProxyHTTPError):
            parse_upstream_url(bad)
    assert read_header_env({"X-Api-Key": "K"}, {"K": "v"}) == {"X-Api-Key": "v"}
    for name in ["Mcp-Name", "Host", "Mcp-Session-Id"]:
        with pytest.raises(MCPProxyHTTPError):
            read_header_env({name: "K"}, {"K": "v"})
    with pytest.raises(MCPProxyHTTPError, match="not set"):
        read_header_env({"X-Api-Key": "MISSING"}, {})


def test_token_file_must_be_private_and_long(tmp_path: Path) -> None:
    path = tmp_path / "token"
    path.write_text("short\n", encoding="utf-8")
    path.chmod(0o600)
    with pytest.raises(MCPProxyHTTPError, match="at least 32"):
        load_token_file(str(path))
    path.write_text(TOKEN + "\n", encoding="utf-8")
    assert load_token_file(str(path)) == TOKEN
    if sys.platform != "win32":
        path.chmod(0o644)
        with pytest.raises(MCPProxyHTTPError, match="not private"):
            load_token_file(str(path))


def test_http_settings_in_a_signed_configuration(approved: Path, work: Path) -> None:
    key, _ = load_or_create_signing_key(work / "keys" / "proxy.pem")
    common = dict(
        profile_dir=approved, receipts_dir=work / "r", signing_key=key, approvers={},
        approvals_dir=work / "a", transactions_dir=work / "t",
    )
    stdio = build_proxy_config(upstream_command=["server"], **common)
    assert config_contract_for(stdio) == "ainir.mcp-proxy-config.v1"  # unchanged for stdio
    http = build_proxy_config(upstream_command=[], upstream_url="http://127.0.0.1:9/mcp", upstream_headers_env={"X-Api-Key": "K"}, http_listen={"port": 9000}, **common)
    assert config_contract_for(http) == "ainir.mcp-proxy-config.v2"
    assert http["http_listen"]["host"] == "127.0.0.1"
    assert http["upstream_headers_env"] == {"X-Api-Key": "K"}
    with pytest.raises(MCPProxyConfigError, match="exactly one upstream"):
        build_proxy_config(upstream_command=["server"], upstream_url="http://127.0.0.1:9/mcp", **common)
    with pytest.raises(MCPProxyConfigError, match="not this machine only"):
        build_proxy_config(upstream_command=["server"], http_listen={"host": "0.0.0.0", "port": 9000}, **common)


def test_two_processes_appending_to_one_receipt_log_keep_one_chain(tmp_path: Path) -> None:
    key, _ = load_or_create_signing_key(tmp_path / "k.pem")
    first, second = MCPCallReceiptLog(tmp_path / "r", key), MCPCallReceiptLog(tmp_path / "r", key)
    fields = dict(decision="invalid", forwarded=False, reason="x", failed_checks=[], error=None, transport={}, proxy_binding={},
                  profile={}, request={}, envelope=None, host_context=None, assessment=None)

    def append(log: MCPCallReceiptLog) -> None:
        for _ in range(20):
            log.append(**fields)

    threads = [threading.Thread(target=append, args=(log,)) for log in (first, second, first, second)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    report = verify_mcp_call_receipt_log(tmp_path / "r", trusted_keys=trusted_key_ids([str(tmp_path / "k.pub.pem")]))
    assert report.overall_status == "passed", report.as_dict()
    assert report.receipt_count == 80
