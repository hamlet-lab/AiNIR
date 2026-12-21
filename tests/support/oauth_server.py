#!/usr/bin/env python3
"""A small OAuth 2.1 authorization server for testing the proxy's OAuth.

It does what an MCP client and the proxy need from a real one, and no more:

* RFC 8414 metadata at ``/.well-known/oauth-authorization-server``;
* a JWKS with one ES256 signing key (``/jwks``), which can be rotated;
* dynamic client registration (RFC 7591, ``/register``);
* the authorization-code grant with PKCE (S256), approving every request at
  once (``/authorize`` redirects straight back with a code), so an MCP
  client's whole OAuth flow can run unattended;
* the client-credentials grant for confidential clients (the proxy's own
  token for an upstream server);
* RFC 8707 resource indicators: the token's ``aud`` is the requested resource.

Access tokens are JWTs in the RFC 9068 profile (``typ: at+jwt``).  Tests can
also mint arbitrary tokens with :meth:`TestAuthorizationServer.mint`.
"""

from __future__ import annotations

import base64
import hashlib
import json
import secrets
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import parse_qs, urlencode, urlsplit

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature


def _b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


class _Key:
    def __init__(self) -> None:
        self.private = ec.generate_private_key(ec.SECP256R1())
        self.kid = secrets.token_hex(6)

    def jwk(self) -> dict[str, Any]:
        numbers = self.private.public_key().public_numbers()
        return {
            "kty": "EC", "crv": "P-256", "use": "sig", "alg": "ES256", "kid": self.kid,
            "x": _b64(numbers.x.to_bytes(32, "big")), "y": _b64(numbers.y.to_bytes(32, "big")),
        }

    def sign(self, header: dict[str, Any], claims: dict[str, Any]) -> str:
        signing_input = _b64(json.dumps(header, separators=(",", ":")).encode()) + "." + _b64(json.dumps(claims, separators=(",", ":")).encode())
        r, s = decode_dss_signature(self.private.sign(signing_input.encode("ascii"), ec.ECDSA(hashes.SHA256())))
        return signing_input + "." + _b64(r.to_bytes(32, "big") + s.to_bytes(32, "big"))


class TestAuthorizationServer:
    __test__ = False  # not a pytest class

    def __init__(self, host: str = "127.0.0.1", port: int = 0) -> None:
        self.key = _Key()
        self.old_keys: list[_Key] = []
        self.clients: dict[str, dict[str, Any]] = {}
        self.codes: dict[str, dict[str, Any]] = {}
        self.issued: list[dict[str, Any]] = []
        self.lock = threading.Lock()
        self.default_scope = "notes"
        self.httpd = ThreadingHTTPServer((host, port), self._handler())
        self.httpd.daemon_threads = True
        self.issuer = f"http://{host}:{self.httpd.server_address[1]}"
        self.thread: threading.Thread | None = None

    # -- control ------------------------------------------------------------

    def start(self) -> "TestAuthorizationServer":
        self.thread = threading.Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": 0.1}, daemon=True)
        self.thread.start()
        return self

    def stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()

    def rotate(self) -> None:
        with self.lock:
            self.old_keys.append(self.key)
            self.key = _Key()

    def add_client(self, client_id: str, secret: str | None = None, **extra: Any) -> None:
        self.clients[client_id] = {"client_id": client_id, "client_secret": secret, **extra}

    def jwks(self) -> dict[str, Any]:
        with self.lock:
            return {"keys": [self.key.jwk()] + [item.jwk() for item in self.old_keys]}

    def mint(self, *, audience: Any, scope: str = "notes", subject: str = "user-1", client_id: str = "test-client", lifetime: int = 300, header: dict[str, Any] | None = None, **claims: Any) -> str:
        now = int(time.time())
        body = {
            "iss": self.issuer, "sub": subject, "aud": audience, "client_id": client_id, "scope": scope,
            "iat": now, "exp": now + lifetime, "jti": secrets.token_hex(8), **claims,
        }
        body = {key: value for key, value in body.items() if value is not None}
        with self.lock:
            key = self.key
        token = key.sign({"alg": "ES256", "typ": "at+jwt", "kid": key.kid, **(header or {})}, body)
        self.issued.append(body)
        return token

    # -- HTTP -----------------------------------------------------------------

    def metadata(self) -> dict[str, Any]:
        return {
            "issuer": self.issuer,
            "authorization_endpoint": self.issuer + "/authorize",
            "token_endpoint": self.issuer + "/token",
            "registration_endpoint": self.issuer + "/register",
            "jwks_uri": self.issuer + "/jwks",
            "response_types_supported": ["code"],
            "grant_types_supported": ["authorization_code", "client_credentials", "refresh_token"],
            "code_challenge_methods_supported": ["S256"],
            "token_endpoint_auth_methods_supported": ["client_secret_basic", "client_secret_post", "none"],
            "scopes_supported": ["notes"],
        }

    def _handler(self) -> type[BaseHTTPRequestHandler]:
        server = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
                return

            def _json(self, status: int, body: Any, headers: dict[str, str] | None = None) -> None:
                data = json.dumps(body).encode()
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Cache-Control", "no-store")
                for name, value in (headers or {}).items():
                    self.send_header(name, value)
                self.end_headers()
                self.wfile.write(data)

            def _form(self) -> dict[str, str]:
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length).decode()
                if (self.headers.get("Content-Type") or "").startswith("application/json"):
                    return json.loads(raw or "{}")
                return {key: values[0] for key, values in parse_qs(raw).items()}

            def do_GET(self) -> None:  # noqa: N802
                path = urlsplit(self.path).path
                if path in ("/.well-known/oauth-authorization-server", "/.well-known/openid-configuration"):
                    self._json(200, server.metadata())
                elif path == "/jwks":
                    self._json(200, server.jwks())
                elif path == "/authorize":
                    query = {key: values[0] for key, values in parse_qs(urlsplit(self.path).query).items()}
                    client = server.clients.get(query.get("client_id", ""))
                    redirect = query.get("redirect_uri", "")
                    if client is None or redirect not in client.get("redirect_uris", []) or query.get("code_challenge_method") != "S256":
                        self._json(400, {"error": "invalid_request"})
                        return
                    code = secrets.token_urlsafe(16)
                    server.codes[code] = {
                        "client_id": client["client_id"], "redirect_uri": redirect, "challenge": query.get("code_challenge"),
                        "resource": query.get("resource"), "scope": query.get("scope") or server.default_scope,
                    }
                    self.send_response(302)
                    self.send_header("Location", redirect + ("&" if "?" in redirect else "?") + urlencode({"code": code, "state": query.get("state", "")}))
                    self.send_header("Content-Length", "0")
                    self.end_headers()
                else:
                    self._json(404, {"error": "not_found"})

            def do_POST(self) -> None:  # noqa: N802
                path = urlsplit(self.path).path
                form = self._form()
                if path == "/register":
                    client_id = "dcr-" + secrets.token_hex(6)
                    method = form.get("token_endpoint_auth_method", "client_secret_basic")
                    secret = None if method == "none" else secrets.token_urlsafe(24)
                    record = {**form, "client_id": client_id, "client_secret": secret, "token_endpoint_auth_method": method, "client_id_issued_at": int(time.time())}
                    server.clients[client_id] = record
                    self._json(201, {key: value for key, value in record.items() if value is not None})
                    return
                if path != "/token":
                    self._json(404, {"error": "not_found"})
                    return
                client_id, secret = form.get("client_id"), form.get("client_secret")
                auth = self.headers.get("Authorization", "")
                if auth.startswith("Basic "):
                    from urllib.parse import unquote

                    decoded = base64.b64decode(auth[6:]).decode()
                    client_id, _, secret = decoded.partition(":")
                    client_id, secret = unquote(client_id), unquote(secret)
                client = server.clients.get(client_id or "")
                if client is None or (client.get("client_secret") is not None and client.get("client_secret") != secret):
                    self._json(401, {"error": "invalid_client"})
                    return
                grant = form.get("grant_type")
                if grant == "authorization_code":
                    record = server.codes.pop(form.get("code", ""), None)
                    verifier = form.get("code_verifier", "")
                    challenge = _b64(hashlib.sha256(verifier.encode()).digest())
                    if record is None or record["client_id"] != client_id or record["redirect_uri"] != form.get("redirect_uri") or record["challenge"] != challenge:
                        self._json(400, {"error": "invalid_grant"})
                        return
                    resource = form.get("resource") or record.get("resource")
                    scope = record["scope"]
                elif grant == "client_credentials":
                    if client.get("client_secret") is None:
                        self._json(400, {"error": "unauthorized_client"})
                        return
                    resource = form.get("resource")
                    scope = form.get("scope") or server.default_scope
                else:
                    self._json(400, {"error": "unsupported_grant_type"})
                    return
                if not resource:
                    self._json(400, {"error": "invalid_target", "error_description": "a resource indicator (RFC 8707) is required"})
                    return
                token = server.mint(audience=resource, scope=scope, subject=client.get("subject") or f"user-of-{client_id}", client_id=str(client_id))
                self._json(200, {"access_token": token, "token_type": "Bearer", "expires_in": 300, "scope": scope})

        return Handler


if __name__ == "__main__":  # pragma: no cover - manual use
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=0)
    args = parser.parse_args()
    srv = TestAuthorizationServer(port=args.port).start()
    print(srv.issuer, flush=True)
    threading.Event().wait()
