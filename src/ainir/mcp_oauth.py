"""OAuth 2.1 for the AiNIR MCP proxy's HTTP side, as the MCP authorization spec describes it.

Two roles:

* **Resource server** (the proxy's listener, ``--listen`` with OAuth).  The
  proxy publishes OAuth 2.0 Protected Resource Metadata (RFC 9728) at
  ``/.well-known/oauth-protected-resource`` and answers an unauthenticated
  request with ``401`` and ``WWW-Authenticate: Bearer resource_metadata=...``
  so an MCP client can find the authorization server, get a token for this
  resource (RFC 8707 resource indicator) and retry.  Every request's token is
  a JWT access token (RFC 9068) that is checked here: signature against the
  authorization server's published keys (JWKS), ``iss``, ``aud`` (must name
  this proxy, so a token minted for another service is refused), ``exp`` /
  ``nbf`` / ``iat`` and the required scopes (``403 insufficient_scope``).
  The client's token is never passed on to the upstream server.

* **Client** (the proxy in front of an HTTP MCP server that needs OAuth).
  The proxy gets its own token with the client-credentials grant from the
  authorization server the signed configuration names, asks for the upstream
  server as the resource (RFC 8707), caches it until shortly before it
  expires and fetches a new one when the server answers ``401``.

What is not here: opaque tokens checked by introspection (RFC 7662), and the
interactive authorization-code flow for the upstream side.  Tokens and client
secrets are never written to receipts or logs.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass, field
import ipaddress
import json
import ssl
import threading
import time
from typing import Any, Callable, Mapping, Sequence
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urlsplit, urlunsplit
from urllib.request import ProxyHandler, Request, build_opener, urlopen

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

SUPPORTED_ALGORITHMS = ("RS256", "PS256", "ES256", "EdDSA")
ACCESS_TOKEN_TYPES = frozenset({"at+jwt", "application/at+jwt"})
PRM_PATH = "/.well-known/oauth-protected-resource"
JWKS_TTL_SECONDS = 600.0
JWKS_MIN_REFETCH_SECONDS = 30.0
MAX_TOKEN_BYTES = 16 * 1024
FETCH_TIMEOUT_SECONDS = 10.0
TOKEN_REFRESH_MARGIN_SECONDS = 60.0


class MCPOAuthError(ValueError):
    """A configuration or fetch problem."""


class TokenRefusal(Exception):
    """Why a request's token is not accepted: ``status`` is 401 or 403."""

    def __init__(self, status: int, error: str, description: str) -> None:
        super().__init__(f"{status} {error}: {description}")
        self.status = status
        self.error = error
        self.description = description


@dataclass(frozen=True)
class Principal:
    """Who a verified token speaks for.  Safe to record (no token material)."""

    subject: str | None
    client_id: str | None
    scopes: tuple[str, ...]
    token_id: str | None
    expires_at: int

    def summary(self) -> dict[str, Any]:
        return {
            "auth": "oauth",
            "subject": self.subject,
            "client_id": self.client_id,
            "scopes": list(self.scopes),
            "token_id": self.token_id,
            "expires_at": self.expires_at,
        }

    @property
    def binding(self) -> str:
        """What an MCP session is bound to: the same subject and client."""

        return json.dumps([self.subject, self.client_id])


# -- helpers --------------------------------------------------------------------


def _b64url_decode(text: str) -> bytes:
    if not isinstance(text, str) or any(ch in text for ch in "=+/ \n"):
        raise ValueError("not base64url")
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def _is_loopback(host: str | None) -> bool:
    if not host:
        return False
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


def require_secure_url(url: str, *, label: str) -> str:
    """HTTPS, or plain HTTP only to this machine (for local test servers)."""

    parts = urlsplit(url)
    if parts.scheme == "https" and parts.hostname:
        return url
    if parts.scheme == "http" and _is_loopback(parts.hostname):
        return url
    raise MCPOAuthError(f"{label} must be an https:// URL (plain http only to this machine): {url!r}")


def canonical_resource(url: str) -> str:
    """The canonical resource URI of an MCP server (RFC 8707 / MCP spec): no fragment, lower-case scheme and host."""

    parts = urlsplit(url)
    if parts.fragment:
        raise MCPOAuthError(f"a resource URI has no fragment: {url!r}")
    netloc = parts.netloc.lower()
    path = parts.path if parts.path not in ("", "/") else ""
    return urlunsplit((parts.scheme.lower(), netloc, path, parts.query, ""))


def _fetch_json(url: str, *, data: bytes | None = None, headers: Mapping[str, str] | None = None, context: ssl.SSLContext | None = None) -> tuple[int, Any]:
    request = Request(url, data=data, headers={"Accept": "application/json", **dict(headers or {})}, method="POST" if data is not None else "GET")
    if _is_loopback(urlsplit(url).hostname):
        # Never send a request meant for this machine through a proxy.
        opener = build_opener(ProxyHandler({}))
        open_url: Callable[..., Any] = opener.open
    else:
        open_url = lambda req, **kw: urlopen(req, context=context, **kw)  # noqa: E731,S310 - URL checked by the caller
    try:
        with open_url(request, timeout=FETCH_TIMEOUT_SECONDS) as response:
            body = response.read(1024 * 1024)
            return response.status, json.loads(body.decode("utf-8"))
    except HTTPError as exc:
        try:
            payload = json.loads(exc.read(64 * 1024).decode("utf-8"))
        except Exception:
            payload = None
        return exc.code, payload
    except (URLError, OSError, ValueError) as exc:
        raise MCPOAuthError(f"cannot fetch {url}: {exc}") from exc


def discover_authorization_server(issuer: str, *, context: ssl.SSLContext | None = None) -> dict[str, Any]:
    """RFC 8414 metadata (then OpenID Connect discovery), checked to be for ``issuer``."""

    require_secure_url(issuer, label="the OAuth issuer")
    parts = urlsplit(issuer)
    path = parts.path.rstrip("/")
    candidates = [
        urlunsplit((parts.scheme, parts.netloc, "/.well-known/oauth-authorization-server" + path, "", "")),
        urlunsplit((parts.scheme, parts.netloc, "/.well-known/openid-configuration" + path, "", "")),
        urlunsplit((parts.scheme, parts.netloc, path + "/.well-known/openid-configuration", "", "")),
    ]
    problems: list[str] = []
    for url in dict.fromkeys(candidates):
        try:
            status, document = _fetch_json(url, context=context)
        except MCPOAuthError as exc:
            problems.append(str(exc))
            continue
        if status == 200 and isinstance(document, dict):
            if document.get("issuer") != issuer:
                raise MCPOAuthError(f"authorization server metadata at {url} is for issuer {document.get('issuer')!r}, not {issuer!r}")
            return document
        problems.append(f"{url}: HTTP {status}")
    raise MCPOAuthError(f"no authorization server metadata for {issuer}: " + "; ".join(problems))


# -- keys ---------------------------------------------------------------------------


def _jwk_to_key(jwk: Mapping[str, Any]) -> Any:
    kty = jwk.get("kty")
    if kty == "RSA":
        n = int.from_bytes(_b64url_decode(str(jwk["n"])), "big")
        e = int.from_bytes(_b64url_decode(str(jwk["e"])), "big")
        if n.bit_length() < 2048:
            raise ValueError("RSA keys shorter than 2048 bits are refused")
        return rsa.RSAPublicNumbers(e, n).public_key()
    if kty == "EC":
        if jwk.get("crv") != "P-256":
            raise ValueError(f"unsupported EC curve {jwk.get('crv')!r}")
        x = int.from_bytes(_b64url_decode(str(jwk["x"])), "big")
        y = int.from_bytes(_b64url_decode(str(jwk["y"])), "big")
        return ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()
    if kty == "OKP":
        if jwk.get("crv") != "Ed25519":
            raise ValueError(f"unsupported OKP curve {jwk.get('crv')!r}")
        return Ed25519PublicKey.from_public_bytes(_b64url_decode(str(jwk["x"])))
    raise ValueError(f"unsupported key type {kty!r}")


def _verify_signature(alg: str, key: Any, signing_input: bytes, signature: bytes) -> bool:
    try:
        if alg == "RS256" and isinstance(key, rsa.RSAPublicKey):
            key.verify(signature, signing_input, padding.PKCS1v15(), hashes.SHA256())
        elif alg == "PS256" and isinstance(key, rsa.RSAPublicKey):
            key.verify(signature, signing_input, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256())
        elif alg == "ES256" and isinstance(key, ec.EllipticCurvePublicKey):
            if len(signature) != 64:
                return False
            der = encode_dss_signature(int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big"))
            key.verify(der, signing_input, ec.ECDSA(hashes.SHA256()))
        elif alg == "EdDSA" and isinstance(key, Ed25519PublicKey):
            key.verify(signature, signing_input)
        else:
            return False
    except InvalidSignature:
        return False
    return True


class JWKSCache:
    """The authorization server's signing keys, fetched over HTTPS and refreshed on an unknown ``kid``."""

    def __init__(self, jwks_uri: str | None = None, *, jwks: Mapping[str, Any] | None = None, context: ssl.SSLContext | None = None, clock: Callable[[], float] = time.monotonic) -> None:
        if (jwks_uri is None) == (jwks is None):
            raise MCPOAuthError("give exactly one of a JWKS URL or a pinned JWKS document")
        if jwks_uri is not None:
            require_secure_url(jwks_uri, label="the JWKS URL")
        self.jwks_uri = jwks_uri
        self.context = context
        self.clock = clock
        self._lock = threading.Lock()
        self._keys: dict[str, tuple[Mapping[str, Any], Any]] = {}
        self._fetched_at: float | None = None
        self._forced_at: float | None = None
        if jwks is not None:
            self._load(jwks)
            self._fetched_at = float("inf")

    def _load(self, document: Mapping[str, Any]) -> None:
        keys: dict[str, tuple[Mapping[str, Any], Any]] = {}
        for index, jwk in enumerate(document.get("keys") or []):
            if not isinstance(jwk, Mapping) or jwk.get("use", "sig") != "sig":
                continue
            kid = str(jwk.get("kid") if jwk.get("kid") is not None else f"#{index}")
            try:
                keys[kid] = (jwk, _jwk_to_key(jwk))
            except (KeyError, ValueError, TypeError):
                continue
        if not keys:
            raise MCPOAuthError("the JWKS holds no usable signing key")
        self._keys = keys

    def _refresh(self, *, force: bool) -> None:
        if self.jwks_uri is None:
            return
        now = self.clock()
        if force:
            # An unknown key id: the server may have rotated its keys.  At most
            # one such refetch every JWKS_MIN_REFETCH_SECONDS, so made-up key
            # ids cannot turn every request into a fetch.
            if self._forced_at is not None and now - self._forced_at < JWKS_MIN_REFETCH_SECONDS:
                return
            self._forced_at = now
        elif self._fetched_at is not None and now - self._fetched_at < JWKS_TTL_SECONDS:
            return
        status, document = _fetch_json(self.jwks_uri, context=self.context)
        if status != 200 or not isinstance(document, Mapping):
            raise MCPOAuthError(f"the JWKS at {self.jwks_uri} answered HTTP {status}")
        self._load(document)
        self._fetched_at = now

    def candidates(self, kid: str | None) -> list[tuple[Mapping[str, Any], Any]]:
        with self._lock:
            self._refresh(force=False)
            if kid is not None and kid not in self._keys:
                self._refresh(force=True)
            if kid is not None:
                return [self._keys[kid]] if kid in self._keys else []
            return list(self._keys.values())


# -- the resource server ----------------------------------------------------------


@dataclass
class OAuthResourceServer:
    """Checks the access token on every request to the proxy's listener."""

    resource: str
    issuer: str
    keys: JWKSCache
    required_scopes: tuple[str, ...] = ()
    accept_jwt_typ: bool = False
    leeway_seconds: int = 60
    resource_name: str = "AiNIR MCP proxy"
    clock: Callable[[], float] = field(default=time.time)

    def __post_init__(self) -> None:
        self.resource = canonical_resource(self.resource)
        require_secure_url(self.issuer, label="the OAuth issuer")

    # -- discovery ------------------------------------------------------------

    def metadata_paths(self, listen_path: str) -> tuple[str, ...]:
        suffix = listen_path.rstrip("/")
        return (PRM_PATH + suffix, PRM_PATH) if suffix else (PRM_PATH,)

    def metadata_url(self) -> str:
        parts = urlsplit(self.resource)
        return urlunsplit((parts.scheme, parts.netloc, PRM_PATH + parts.path.rstrip("/"), "", ""))

    def metadata(self) -> dict[str, Any]:
        document: dict[str, Any] = {
            "resource": self.resource,
            "authorization_servers": [self.issuer],
            "bearer_methods_supported": ["header"],
            "resource_name": self.resource_name,
        }
        if self.required_scopes:
            document["scopes_supported"] = list(self.required_scopes)
        return document

    def challenge(self, refusal: TokenRefusal | None = None) -> str:
        parts = [f'resource_metadata="{self.metadata_url()}"']
        if self.required_scopes:
            parts.append(f'scope="{" ".join(self.required_scopes)}"')
        if refusal is not None and refusal.error != "missing_token":
            parts.insert(0, f'error="{refusal.error}"')
            safe = refusal.description.replace('"', "'").replace("\\", "/")
            parts.insert(1, f'error_description="{safe}"')
        return "Bearer " + ", ".join(parts)

    # -- verification -----------------------------------------------------------

    def authenticate(self, authorization: str | None) -> Principal:
        """Return the principal for an ``Authorization`` header or raise :class:`TokenRefusal`."""

        if not authorization:
            raise TokenRefusal(401, "missing_token", "an OAuth access token is required")
        scheme, _, token = authorization.partition(" ")
        if scheme.lower() != "bearer" or not token or " " in token.strip():
            raise TokenRefusal(401, "invalid_request", "use the Authorization: Bearer <token> header")
        return self.verify(token.strip())

    def verify(self, token: str) -> Principal:
        def bad(text: str) -> TokenRefusal:
            return TokenRefusal(401, "invalid_token", text)

        if len(token) > MAX_TOKEN_BYTES:
            raise bad("the token is too long")
        pieces = token.split(".")
        if len(pieces) != 3:
            raise bad("the token is not a signed JWT")
        try:
            header = json.loads(_b64url_decode(pieces[0]))
            claims = json.loads(_b64url_decode(pieces[1]))
            signature = _b64url_decode(pieces[2])
        except (ValueError, UnicodeDecodeError):
            raise bad("the token is not a well-formed JWT") from None
        if not isinstance(header, dict) or not isinstance(claims, dict):
            raise bad("the token is not a well-formed JWT")
        alg = header.get("alg")
        if alg not in SUPPORTED_ALGORITHMS:
            raise bad(f"tokens signed with {alg!r} are not accepted")
        if "crit" in header or "jku" in header or "x5u" in header or "jwk" in header:
            raise bad("the token header names keys or extensions this proxy does not honour")
        typ = str(header.get("typ", "")).lower()
        if typ not in ACCESS_TOKEN_TYPES and not (self.accept_jwt_typ and typ in {"jwt", ""}):
            raise bad("the token is not a JWT access token (typ at+jwt)")
        kid = header.get("kid") if isinstance(header.get("kid"), str) else None
        try:
            candidates = self.keys.candidates(kid)
        except MCPOAuthError as exc:
            raise TokenRefusal(401, "invalid_token", f"the authorization server's keys could not be read: {exc}") from None
        signing_input = f"{pieces[0]}.{pieces[1]}".encode("ascii")
        if not any(
            (jwk.get("alg") in (None, alg)) and _verify_signature(str(alg), key, signing_input, signature)
            for jwk, key in candidates
        ):
            raise bad("the token's signature does not verify with the authorization server's keys")
        if claims.get("iss") != self.issuer:
            raise bad("the token was issued by another authorization server")
        audience = claims.get("aud")
        audiences = [audience] if isinstance(audience, str) else audience if isinstance(audience, list) else []
        if not any(isinstance(item, str) and _same_resource(item, self.resource) for item in audiences):
            raise bad("the token was not issued for this MCP server (audience)")
        now = self.clock()
        exp = claims.get("exp")
        if not isinstance(exp, (int, float)) or isinstance(exp, bool) or exp + self.leeway_seconds <= now:
            raise bad("the token has expired")
        nbf = claims.get("nbf")
        if nbf is not None and (not isinstance(nbf, (int, float)) or nbf - self.leeway_seconds > now):
            raise bad("the token is not valid yet")
        iat = claims.get("iat")
        if iat is not None and (not isinstance(iat, (int, float)) or iat - self.leeway_seconds > now):
            raise bad("the token was issued in the future")
        scopes = _scopes(claims)
        missing = [item for item in self.required_scopes if item not in scopes]
        if missing:
            raise TokenRefusal(403, "insufficient_scope", f"the token lacks the scope {' '.join(missing)}")
        subject = claims.get("sub") if isinstance(claims.get("sub"), str) else None
        client_id = claims.get("client_id") if isinstance(claims.get("client_id"), str) else claims.get("azp") if isinstance(claims.get("azp"), str) else None
        return Principal(
            subject=subject,
            client_id=client_id,
            scopes=tuple(sorted(scopes)),
            token_id=claims.get("jti") if isinstance(claims.get("jti"), str) else None,
            expires_at=int(exp),
        )


def _same_resource(audience: str, resource: str) -> bool:
    try:
        return canonical_resource(audience) == resource
    except MCPOAuthError:
        return False


def _scopes(claims: Mapping[str, Any]) -> set[str]:
    scope = claims.get("scope")
    if isinstance(scope, str):
        return set(scope.split())
    scp = claims.get("scp")
    if isinstance(scp, list):
        return {item for item in scp if isinstance(item, str)}
    if isinstance(scp, str):
        return set(scp.split())
    return set()


def build_resource_server(settings: Mapping[str, Any], *, context: ssl.SSLContext | None = None) -> OAuthResourceServer:
    """From the ``http_oauth`` section of a configuration."""

    issuer = str(settings["issuer"])
    pinned = settings.get("jwks_file")
    if pinned:
        with open(str(pinned), "r", encoding="utf-8") as handle:
            keys = JWKSCache(jwks=json.load(handle))
    else:
        jwks_uri = settings.get("jwks_uri")
        if not jwks_uri:
            jwks_uri = discover_authorization_server(issuer, context=context).get("jwks_uri")
            if not isinstance(jwks_uri, str):
                raise MCPOAuthError(f"the authorization server {issuer} publishes no jwks_uri")
        keys = JWKSCache(str(jwks_uri), context=context)
    return OAuthResourceServer(
        resource=str(settings["resource"]),
        issuer=issuer,
        keys=keys,
        required_scopes=tuple(settings.get("required_scopes") or ()),
        accept_jwt_typ=bool(settings.get("accept_jwt_typ", False)),
    )


HTTP_OAUTH_KEYS = frozenset({"resource", "issuer", "jwks_uri", "jwks_file", "required_scopes", "accept_jwt_typ"})
UPSTREAM_OAUTH_KEYS = frozenset({"issuer", "token_endpoint", "client_id", "client_secret_file", "scopes", "resource"})


def normalized_http_oauth(settings: Mapping[str, Any], *, listen_url: str | None = None) -> dict[str, Any]:
    unknown = sorted(set(settings) - HTTP_OAUTH_KEYS)
    if unknown:
        raise MCPOAuthError(f"unknown OAuth settings {unknown}")
    issuer = settings.get("issuer")
    if not issuer:
        raise MCPOAuthError("OAuth needs the authorization server's issuer URL (--oauth-issuer)")
    require_secure_url(str(issuer), label="the OAuth issuer")
    resource = settings.get("resource") or listen_url
    if not resource:
        raise MCPOAuthError("OAuth needs this proxy's public URL as the resource (--oauth-resource)")
    if settings.get("jwks_uri") and settings.get("jwks_file"):
        raise MCPOAuthError("give a JWKS URL or a pinned JWKS file, not both")
    if settings.get("jwks_uri"):
        require_secure_url(str(settings["jwks_uri"]), label="the JWKS URL")
    scopes = [str(item) for item in settings.get("required_scopes") or []]
    if any(not item or any(ch.isspace() or ch in '"\\' for ch in item) for item in scopes):
        raise MCPOAuthError("scopes are single words without quotes")
    return {
        "resource": canonical_resource(str(resource)),
        "issuer": str(issuer),
        "jwks_uri": str(settings["jwks_uri"]) if settings.get("jwks_uri") else None,
        "jwks_file": str(settings["jwks_file"]) if settings.get("jwks_file") else None,
        "required_scopes": scopes,
        "accept_jwt_typ": bool(settings.get("accept_jwt_typ", False)),
    }


# -- the client (upstream) ---------------------------------------------------------


class ClientCredentialsToken:
    """The proxy's own token for an upstream MCP server (client-credentials grant)."""

    def __init__(
        self,
        *,
        issuer: str | None,
        token_endpoint: str | None,
        client_id: str,
        client_secret: str,
        resource: str,
        scopes: Sequence[str] = (),
        context: ssl.SSLContext | None = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if not token_endpoint:
            if not issuer:
                raise MCPOAuthError("the upstream OAuth settings need an issuer or a token endpoint")
            token_endpoint = discover_authorization_server(issuer, context=context).get("token_endpoint")
            if not isinstance(token_endpoint, str):
                raise MCPOAuthError(f"the authorization server {issuer} publishes no token_endpoint")
        self.token_endpoint = require_secure_url(token_endpoint, label="the token endpoint")
        self.client_id = client_id
        self._secret = client_secret
        self.resource = canonical_resource(resource)
        self.scopes = tuple(scopes)
        self.context = context
        self.clock = clock
        self._lock = threading.Lock()
        self._token: str | None = None
        self._expires = 0.0

    def header(self, *, renew: bool = False) -> str:
        with self._lock:
            if renew or self._token is None or self.clock() >= self._expires - TOKEN_REFRESH_MARGIN_SECONDS:
                self._fetch()
            assert self._token is not None
            return "Bearer " + self._token

    def _fetch(self) -> None:
        form = {"grant_type": "client_credentials", "resource": self.resource}
        if self.scopes:
            form["scope"] = " ".join(self.scopes)
        basic = base64.b64encode(f"{_form_escape(self.client_id)}:{_form_escape(self._secret)}".encode("utf-8")).decode("ascii")
        status, payload = _fetch_json(
            self.token_endpoint,
            data=urlencode(form).encode("ascii"),
            headers={"Content-Type": "application/x-www-form-urlencoded", "Authorization": "Basic " + basic},
            context=self.context,
        )
        if status != 200 or not isinstance(payload, Mapping) or not isinstance(payload.get("access_token"), str):
            error = payload.get("error") if isinstance(payload, Mapping) else None
            raise MCPOAuthError(f"the authorization server refused the proxy's token request (HTTP {status}{', ' + str(error) if error else ''})")
        if str(payload.get("token_type", "")).lower() != "bearer":
            raise MCPOAuthError("the authorization server issued a token that is not a bearer token")
        lifetime = payload.get("expires_in")
        self._token = str(payload["access_token"])
        self._expires = self.clock() + (float(lifetime) if isinstance(lifetime, (int, float)) and not isinstance(lifetime, bool) else 300.0)


def _form_escape(value: str) -> str:
    from urllib.parse import quote

    return quote(value, safe="")


def normalized_upstream_oauth(settings: Mapping[str, Any], *, upstream_url: str) -> dict[str, Any]:
    unknown = sorted(set(settings) - UPSTREAM_OAUTH_KEYS)
    if unknown:
        raise MCPOAuthError(f"unknown upstream OAuth settings {unknown}")
    if not settings.get("client_id") or not settings.get("client_secret_file"):
        raise MCPOAuthError("upstream OAuth needs a client id and a client secret file")
    if not settings.get("issuer") and not settings.get("token_endpoint"):
        raise MCPOAuthError("upstream OAuth needs the authorization server's issuer or token endpoint")
    for key in ("issuer", "token_endpoint"):
        if settings.get(key):
            require_secure_url(str(settings[key]), label=f"the upstream {key.replace('_', ' ')}")
    return {
        "issuer": str(settings["issuer"]) if settings.get("issuer") else None,
        "token_endpoint": str(settings["token_endpoint"]) if settings.get("token_endpoint") else None,
        "client_id": str(settings["client_id"]),
        "client_secret_file": str(settings["client_secret_file"]),
        "scopes": [str(item) for item in settings.get("scopes") or []],
        "resource": canonical_resource(str(settings.get("resource") or upstream_url)),
    }


__all__ = [
    "ClientCredentialsToken",
    "HTTP_OAUTH_KEYS",
    "JWKSCache",
    "MCPOAuthError",
    "OAuthResourceServer",
    "PRM_PATH",
    "Principal",
    "SUPPORTED_ALGORITHMS",
    "TokenRefusal",
    "UPSTREAM_OAUTH_KEYS",
    "build_resource_server",
    "canonical_resource",
    "discover_authorization_server",
    "normalized_http_oauth",
    "normalized_upstream_oauth",
    "require_secure_url",
]
