"""OAuth on the proxy's HTTP side, as the MCP authorization spec asks.

* Token checks (unit): signature, issuer, audience (RFC 8707), lifetime,
  algorithm and ``typ``, scopes, key rotation.
* The listener (raw HTTP): 401 with ``resource_metadata``, Protected
  Resource Metadata (RFC 9728), the gate behind a valid token, who called in
  the receipt, sessions that belong to whoever opened them, the client's
  token never passed upstream.
* The official MCP Python SDK client's own OAuth flow (discovery, dynamic
  registration, PKCE, resource indicator) against the proxy.
* The proxy's own token for an upstream server (client credentials).

The authorization server is ``tests/support/oauth_server.py``.
"""

from __future__ import annotations

import base64
import json
import os
import sys
import threading
from pathlib import Path
from typing import Any, Iterator

import pytest

from ainir.mcp_call_receipts import load_mcp_call_decisions
from ainir.mcp_oauth import (
    ClientCredentialsToken,
    JWKSCache,
    MCPOAuthError,
    OAuthResourceServer,
    TokenRefusal,
    canonical_resource,
)
from ainir.mcp_proxy import StdioUpstream
from ainir.mcp_proxy_config import MCPProxyConfigError, build_proxy_config, config_contract_for
from ainir.mcp_proxy_http import HTTPListenSettings, HTTPUpstream, MCPProxyHTTPError, MCPProxyHTTPServer
from ainir.signing import load_or_create_signing_key

sys.path.insert(0, str(Path(__file__).resolve().parent / "support"))
from oauth_server import TestAuthorizationServer  # noqa: E402

from test_mcp_proxy import SERVER, approved, work  # noqa: E402,F401  (fixtures)
from test_mcp_proxy_http import LEGACY, _message, _policy  # noqa: E402

RESOURCE = "http://127.0.0.1:{port}/mcp"


@pytest.fixture()
def auth_server() -> Iterator[TestAuthorizationServer]:
    server = TestAuthorizationServer().start()
    try:
        yield server
    finally:
        server.stop()


def _verifier(auth: TestAuthorizationServer, resource: str = "https://proxy.example/mcp", **extra: Any) -> OAuthResourceServer:
    return OAuthResourceServer(resource=resource, issuer=auth.issuer, keys=JWKSCache(auth.issuer + "/jwks"), **extra)


# -- token checks -----------------------------------------------------------------


def test_a_valid_token_names_who_called(auth_server: TestAuthorizationServer) -> None:
    verifier = _verifier(auth_server, required_scopes=("notes",))
    token = auth_server.mint(audience="https://proxy.example/mcp", subject="alice", client_id="desktop-app")
    principal = verifier.authenticate("Bearer " + token)
    assert principal.subject == "alice" and principal.client_id == "desktop-app"
    assert principal.scopes == ("notes",)
    assert token not in json.dumps(principal.summary())


@pytest.mark.parametrize(
    "case, expected",
    [
        ("other_audience", "audience"),
        ("audience_list_without_us", "audience"),
        ("other_issuer", "issued by another"),
        ("expired", "expired"),
        ("not_yet_valid", "not valid yet"),
        ("typ_jwt", "typ at+jwt"),
        ("alg_none", "not accepted"),
        ("alg_hs256", "not accepted"),
        ("embedded_jwk", "names keys"),
        ("tampered", "signature"),
        ("garbage", "not a signed JWT"),
    ],
)
def test_tokens_that_are_not_for_this_server_are_refused(auth_server: TestAuthorizationServer, case: str, expected: str) -> None:
    verifier = _verifier(auth_server)
    audience = "https://proxy.example/mcp"
    if case == "other_audience":
        token = auth_server.mint(audience="https://other.example/mcp")
    elif case == "audience_list_without_us":
        token = auth_server.mint(audience=["https://other.example/mcp", "https://proxy.example/mcpx"])
    elif case == "other_issuer":
        token = auth_server.mint(audience=audience, iss="https://evil.example")
    elif case == "expired":
        token = auth_server.mint(audience=audience, lifetime=-120)
    elif case == "not_yet_valid":
        token = auth_server.mint(audience=audience, nbf=4102444800)
    elif case == "typ_jwt":
        token = auth_server.mint(audience=audience, header={"typ": "JWT"})
    elif case == "alg_none":
        good = auth_server.mint(audience=audience)
        header = base64.urlsafe_b64encode(json.dumps({"alg": "none", "typ": "at+jwt"}).encode()).rstrip(b"=").decode()
        token = header + "." + good.split(".")[1] + "."
    elif case == "alg_hs256":
        good = auth_server.mint(audience=audience)
        header = base64.urlsafe_b64encode(json.dumps({"alg": "HS256", "typ": "at+jwt"}).encode()).rstrip(b"=").decode()
        token = header + "." + good.split(".")[1] + "." + good.split(".")[2]
    elif case == "embedded_jwk":
        token = auth_server.mint(audience=audience, header={"jwk": {"kty": "EC"}})
    elif case == "tampered":
        good = auth_server.mint(audience=audience, subject="alice")
        claims = json.loads(base64.urlsafe_b64decode(good.split(".")[1] + "=="))
        claims["sub"] = "root"
        body = base64.urlsafe_b64encode(json.dumps(claims).encode()).rstrip(b"=").decode()
        token = good.split(".")[0] + "." + body + "." + good.split(".")[2]
    else:
        token = "not-a-jwt"
    with pytest.raises(TokenRefusal) as caught:
        verifier.authenticate("Bearer " + token)
    assert caught.value.status == 401 and caught.value.error == "invalid_token"
    assert expected in caught.value.description


def test_typ_jwt_can_be_allowed_for_servers_that_do_not_set_at_jwt(auth_server: TestAuthorizationServer) -> None:
    verifier = _verifier(auth_server, accept_jwt_typ=True)
    verifier.authenticate("Bearer " + auth_server.mint(audience="https://proxy.example/mcp", header={"typ": "JWT"}))


def test_a_missing_scope_is_403_insufficient_scope(auth_server: TestAuthorizationServer) -> None:
    verifier = _verifier(auth_server, required_scopes=("notes", "admin"))
    with pytest.raises(TokenRefusal) as caught:
        verifier.authenticate("Bearer " + auth_server.mint(audience="https://proxy.example/mcp", scope="notes"))
    assert caught.value.status == 403 and caught.value.error == "insufficient_scope"
    challenge = verifier.challenge(caught.value)
    assert 'error="insufficient_scope"' in challenge and 'scope="notes admin"' in challenge


def test_rotated_keys_are_fetched_again(auth_server: TestAuthorizationServer) -> None:
    verifier = _verifier(auth_server)
    verifier.authenticate("Bearer " + auth_server.mint(audience="https://proxy.example/mcp"))
    auth_server.rotate()
    # A token signed with the new key (unknown kid) makes the proxy refetch the JWKS.
    verifier.authenticate("Bearer " + auth_server.mint(audience="https://proxy.example/mcp"))


def test_issuers_and_key_urls_must_be_https_except_on_this_machine() -> None:
    with pytest.raises(MCPOAuthError, match="https"):
        JWKSCache("http://keys.example/jwks")
    with pytest.raises(MCPOAuthError, match="https"):
        OAuthResourceServer(resource="https://p.example/mcp", issuer="http://as.example", keys=JWKSCache(jwks={"keys": [{"kty": "OKP", "crv": "Ed25519", "x": base64.urlsafe_b64encode(b"\x01" * 32).rstrip(b"=").decode()}]}))
    assert canonical_resource("HTTPS://Proxy.Example/mcp") == "https://proxy.example/mcp"


# -- the listener -----------------------------------------------------------------------


def _get(server: MCPProxyHTTPServer, path: str) -> tuple[int, dict[str, str], str]:
    import http.client

    connection = http.client.HTTPConnection("127.0.0.1", server.port, timeout=30)
    connection.request("GET", path, headers={"Host": f"127.0.0.1:{server.port}"})
    response = connection.getresponse()
    out = response.status, {k.lower(): v for k, v in response.getheaders()}, response.read().decode()
    connection.close()
    return out


def _post(server: MCPProxyHTTPServer, body: Any, headers: dict[str, str] | None = None) -> tuple[int, dict[str, str], str]:
    from test_mcp_proxy_http import _post as post

    return post(server, body, headers)


@pytest.fixture()
def oauth_proxy(approved: Path, work: Path, auth_server: TestAuthorizationServer) -> Iterator[tuple[MCPProxyHTTPServer, TestAuthorizationServer]]:
    policy = _policy(approved, work)
    command = [sys.executable, str(SERVER), "--notes-dir", str(work / "notes")]
    # The resource is fixed before the port is known: bind first, then build the verifier.
    holder: dict[str, Any] = {}
    settings = HTTPListenSettings(port=0)
    server = MCPProxyHTTPServer(policy, lambda: StdioUpstream(command), settings, log=open(work / "proxy.log", "w"))
    settings.oauth = OAuthResourceServer(
        resource=RESOURCE.format(port=server.port), issuer=auth_server.issuer, keys=JWKSCache(auth_server.issuer + "/jwks"), required_scopes=("notes",)
    )
    holder["server"] = server
    server.start_background()
    try:
        yield server, auth_server
    finally:
        server.shutdown()


def _init_body() -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": LEGACY, "capabilities": {}, "clientInfo": {"name": "t", "version": "0"}}}


def test_without_a_token_the_client_is_told_where_to_get_one(oauth_proxy: Any) -> None:
    server, auth = oauth_proxy
    status, headers, _ = _post(server, _init_body())
    assert status == 401
    challenge = headers["www-authenticate"]
    metadata_url = f"http://127.0.0.1:{server.port}/.well-known/oauth-protected-resource/mcp"
    assert f'resource_metadata="{metadata_url}"' in challenge and 'scope="notes"' in challenge
    for path in ("/.well-known/oauth-protected-resource/mcp", "/.well-known/oauth-protected-resource"):
        status, got, text = _get(server, path)
        assert status == 200
        document = json.loads(text)
        assert document["resource"] == RESOURCE.format(port=server.port)
        assert document["authorization_servers"] == [auth.issuer]
        assert got["access-control-allow-origin"] == "*"


def test_a_valid_token_passes_through_the_same_gate_and_is_recorded(oauth_proxy: Any, work: Path) -> None:
    server, auth = oauth_proxy
    resource = RESOURCE.format(port=server.port)
    token = auth.mint(audience=resource, subject="alice", client_id="desktop-app")
    bearer = {"Authorization": "Bearer " + token}
    status, headers, text = _post(server, _init_body(), bearer)
    assert status == 200, text
    session = {"Mcp-Session-Id": headers["mcp-session-id"], "MCP-Protocol-Version": LEGACY, **bearer}
    _post(server, {"jsonrpc": "2.0", "method": "notifications/initialized"}, session)
    status, _, text = _post(server, {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "notes.read", "arguments": {"path": "welcome.md"}}}, session)
    assert _message(text)["result"]["content"][0]["text"] == "hello world\n"
    status, _, text = _post(server, {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "notes.delete", "arguments": {"path": "welcome.md"}}}, session)
    assert "error" in _message(text) and (work / "notes" / "welcome.md").exists()

    # The session belongs to alice's token: someone else's token cannot use it.
    other = {**session, "Authorization": "Bearer " + auth.mint(audience=resource, subject="mallory", client_id="desktop-app")}
    status, _, _ = _post(server, {"jsonrpc": "2.0", "id": 4, "method": "ping"}, other)
    assert status == 404
    # A token minted for another server is refused at the door.
    foreign = {**session, "Authorization": "Bearer " + auth.mint(audience="http://127.0.0.1:1/mcp", subject="alice", client_id="desktop-app")}
    status, got, _ = _post(server, {"jsonrpc": "2.0", "id": 5, "method": "ping"}, foreign)
    assert status == 401 and 'error="invalid_token"' in got["www-authenticate"]

    calls = load_mcp_call_decisions(work / "receipts")
    assert [r["request"]["principal"]["subject"] for r in calls] == ["alice", "alice"]
    assert calls[0]["request"]["principal"]["client_id"] == "desktop-app"
    log = (work / "receipts" / "mcp_call_receipts.jsonl").read_text(encoding="utf-8")
    assert token not in log


def test_listener_settings_for_oauth(approved: Path, work: Path, auth_server: TestAuthorizationServer) -> None:
    policy = _policy(approved, work)
    verifier = _verifier(auth_server)
    with pytest.raises(MCPProxyHTTPError, match="not both"):
        MCPProxyHTTPServer(policy, lambda: StdioUpstream(["true"]), HTTPListenSettings(port=0, token="t" * 40, oauth=verifier))
    with pytest.raises(MCPProxyHTTPError, match="TLS"):
        MCPProxyHTTPServer(policy, lambda: StdioUpstream(["true"]), HTTPListenSettings(host="0.0.0.0", port=0, oauth=verifier))
    key, _ = load_or_create_signing_key(work / "keys" / "proxy.pem")
    common = dict(
        profile_dir=approved, upstream_command=[sys.executable, str(SERVER)], receipts_dir=work / "r", signing_key=key,
        approvers={}, approvals_dir=work / "a", transactions_dir=work / "t",
    )
    config = build_proxy_config(**common, http_listen={"host": "127.0.0.1", "port": 9000}, http_oauth={"issuer": auth_server.issuer, "required_scopes": ["notes"]})
    assert config_contract_for(config) == "ainir.mcp-proxy-config.v3"
    assert config["http_oauth"]["resource"] == "http://127.0.0.1:9000/mcp"
    with pytest.raises(MCPProxyConfigError, match="needs the proxy to listen"):
        build_proxy_config(**common, http_oauth={"issuer": auth_server.issuer})
    with pytest.raises(MCPProxyConfigError, match="https"):
        build_proxy_config(**common, http_listen={"host": "127.0.0.1", "port": 9000}, http_oauth={"issuer": "http://as.example"})
    jwks = work / "jwks.json"
    jwks.write_text(json.dumps(auth_server.jwks()), encoding="utf-8")
    pinned = build_proxy_config(**common, http_listen={"host": "127.0.0.1", "port": 9000}, http_oauth={"issuer": auth_server.issuer, "jwks_file": str(jwks)})
    assert pinned["http_oauth"]["jwks_file_sha256"].startswith("sha256:")


# -- the official SDK client's OAuth flow ------------------------------------------------

try:  # pragma: no cover - environment dependent
    import anyio
    import httpx2
    from mcp import Client
    from mcp.client.auth import OAuthClientProvider
    from mcp.client.streamable_http import streamable_http_client
    from mcp.shared.auth import OAuthClientMetadata

    HAVE_SDK = True
except ImportError:  # pragma: no cover
    HAVE_SDK = False


def _need_sdk() -> None:
    if not HAVE_SDK:
        if os.environ.get("AINIR_REQUIRE_REAL_CLIENTS") == "1":
            pytest.fail("AINIR_REQUIRE_REAL_CLIENTS=1 but the MCP Python SDK is not installed")
        pytest.skip("the MCP Python SDK is not installed")


def test_the_official_python_sdk_client_runs_the_whole_oauth_flow(oauth_proxy: Any, work: Path) -> None:
    _need_sdk()
    server, auth = oauth_proxy
    url = RESOURCE.format(port=server.port)
    redirect = "http://127.0.0.1:1/callback"
    captured: dict[str, str] = {}

    class Memory:
        def __init__(self) -> None:
            self.tokens = None
            self.client = None

        async def get_tokens(self):  # type: ignore[no-untyped-def]
            return self.tokens

        async def set_tokens(self, tokens):  # type: ignore[no-untyped-def]
            self.tokens = tokens

        async def get_client_info(self):  # type: ignore[no-untyped-def]
            return self.client

        async def set_client_info(self, info):  # type: ignore[no-untyped-def]
            self.client = info

    async def on_redirect(authorization_url: str) -> None:
        # The test authorization server approves at once and redirects with a code.
        async with httpx2.AsyncClient(follow_redirects=False) as http:
            response = await http.get(authorization_url)
        location = response.headers["location"]
        from urllib.parse import parse_qs, urlsplit

        query = parse_qs(urlsplit(location).query)
        captured["code"], captured["state"] = query["code"][0], query["state"][0]

    async def on_callback():  # type: ignore[no-untyped-def]
        from mcp.client.auth import AuthorizationCodeResult  # type: ignore[attr-defined]

        return AuthorizationCodeResult(code=captured["code"], state=captured["state"])

    async def run() -> dict[str, Any]:
        provider = OAuthClientProvider(
            server_url=url,
            client_metadata=OAuthClientMetadata(client_name="ainir-test", redirect_uris=[redirect], grant_types=["authorization_code", "refresh_token"], response_types=["code"], scope="notes"),
            storage=Memory(),
            redirect_handler=on_redirect,
            callback_handler=on_callback,
        )
        async with httpx2.AsyncClient(auth=provider, timeout=30) as http:
            async with Client(streamable_http_client(url, http_client=http), mode="legacy", read_timeout_seconds=30) as client:
                tools = await client.list_tools()
                read = await client.call_tool("notes.read", {"path": "welcome.md"})
                return {"tools": [tool.name for tool in tools.tools], "read": read.content[0].text}

    out = anyio.run(run)
    assert "notes.read" in out["tools"]
    assert out["read"] == "hello world\n"
    issued = [item for item in auth.issued if item["aud"] == url]
    assert issued, "the client asked for a token for this proxy (resource indicator)"
    calls = load_mcp_call_decisions(work / "receipts")
    assert calls[-1]["request"]["principal"]["client_id"].startswith("dcr-")


# -- the proxy's own token for an upstream server ------------------------------------


def test_the_proxy_gets_its_own_token_for_an_oauth_upstream(auth_server: TestAuthorizationServer) -> None:
    auth_server.add_client("ainir-proxy", "proxy-secret", subject="proxy")
    source = ClientCredentialsToken(issuer=auth_server.issuer, token_endpoint=None, client_id="ainir-proxy", client_secret="proxy-secret", resource="http://127.0.0.1:9/mcp", scopes=["notes"])
    header = source.header()
    verifier = _verifier(auth_server, resource="http://127.0.0.1:9/mcp", required_scopes=("notes",))
    assert verifier.authenticate(header).subject == "proxy"
    assert source.header() == header  # cached
    assert source.header(renew=True) != header
    bad = ClientCredentialsToken(issuer=auth_server.issuer, token_endpoint=None, client_id="ainir-proxy", client_secret="wrong", resource="http://127.0.0.1:9/mcp")
    with pytest.raises(MCPOAuthError, match="refused"):
        bad.header()
    with pytest.raises(MCPProxyHTTPError, match="cannot both"):
        HTTPUpstream("http://127.0.0.1:9/mcp", headers={"Authorization": "x"}, token_source=source)
