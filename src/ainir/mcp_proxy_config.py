"""Signed configuration for the MCP proxy.

Everything that decides what the proxy lets through lives in its
configuration: the upstream command, the approved profile, who may approve a
call, where receipts and approval requests go.  If the agent the proxy guards
could change any of that, it could approve itself.  So the proxy can be
started from a **signed configuration**:

* ``ainir mcp proxy-config create`` writes the settings as one JSON document,
  pins the exact bytes of every file the profile is made of, pins the receipt
  signing key, and has an approver sign it with their passphrase-protected key.
* ``ainir mcp proxy --config FILE`` starts only if the document is signed by a
  key listed in a **trust file** (``ainir mcp approvers trust``), every pin
  still matches, and the files and directories that hold the proxy's state are
  private to the user running it.  Otherwise it refuses to start and records
  a signed refusal receipt beside the trust file.
* While it runs, the proxy re-checks the configuration, the trust file and
  every pinned file before each call.  If any of them changed, it refuses
  every call from then on, each with a receipt, until it is restarted with a
  newly signed configuration.

The trust file is the anchor.  It only helps if the agent cannot write it, so
the proxy refuses a trust file (or a state directory) that another user, or
the user's group, could write.  To keep an agent that runs shell commands as
the same OS user away from it, run the proxy as its own OS user (see
``docs/mcp_proxy.md``).
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import secrets
import stat
from typing import Any, Mapping, Sequence

from .canonical import sha256_json
from .winacl import make_private
from .mcp_approvals import MCPApprovalError, validate_approver_id
from .signing import (
    SigningError,
    SigningKey,
    key_id_for,
    load_public_key,
    public_key_to_b64,
    public_key_from_b64,
    sign_digest,
    verify_signature_block,
)

PROXY_CONFIG_KIND = "AiNIRMCPProxyConfig"
PROXY_CONFIG_CONTRACT = "ainir.mcp-proxy-config.v1"
# v2 adds the HTTP settings.  A configuration without them is still written
# (and accepted) as v1, so existing signed files keep working unchanged.
PROXY_CONFIG_CONTRACT_V2 = "ainir.mcp-proxy-config.v2"
# v3 adds OAuth for the listener and for the HTTP upstream.  Written only
# when one of them is set, so v1 and v2 files keep working unchanged.
PROXY_CONFIG_CONTRACT_V3 = "ainir.mcp-proxy-config.v3"
TRUST_FILE_KIND = "AiNIRMCPTrustedConfigSigners"
TRUST_FILE_CONTRACT = "ainir.mcp-trusted-config-signers.v1"
REFUSALS_DIRNAME = "proxy_start_refusals"

_CONFIG_DOC_KEYS = frozenset({"kind", "version", "config", "config_sha256", "signed_by", "signed_at", "signature"})
_CONFIG_KEYS = frozenset({
    "config_id", "created_at", "upstream_command", "profile_path", "profile_tree", "profile_tree_sha256",
    "server_id", "server_origin", "authorization_audience", "actor_id", "workspace_root", "refusal_format",
    "receipts_dir", "signing_key_path", "signing_key_id", "approvers", "approvals_dir", "approval_wait",
    "approval_ttl", "transactions_dir", "transactions_enabled",
})
_HTTP_CONFIG_KEYS = frozenset({"upstream_url", "upstream_headers_env", "http_listen"})
_CONFIG_KEYS_V2 = _CONFIG_KEYS | _HTTP_CONFIG_KEYS
_OAUTH_CONFIG_KEYS = frozenset({"http_oauth", "upstream_oauth"})
_CONFIG_KEYS_V3 = _CONFIG_KEYS_V2 | _OAUTH_CONFIG_KEYS
_CONTRACT_KEYS = {
    PROXY_CONFIG_CONTRACT: _CONFIG_KEYS,
    PROXY_CONFIG_CONTRACT_V2: _CONFIG_KEYS_V2,
    PROXY_CONFIG_CONTRACT_V3: _CONFIG_KEYS_V3,
}
HTTP_LISTEN_KEYS = frozenset({
    "host", "port", "path", "token_file", "tls_cert_file", "tls_key_file", "allowed_origins", "allowed_hosts",
})


def config_contract_for(config: Mapping[str, Any]) -> str:
    """Which contract a configuration body belongs to (by its exact key set)."""

    keys = set(config)
    for contract, expected in _CONTRACT_KEYS.items():
        if keys == expected:
            return contract
    unknown = sorted(keys - _CONFIG_KEYS_V3)
    missing = sorted(_CONFIG_KEYS - keys)
    raise MCPProxyConfigError(f"configuration fields do not match the contract (unknown {unknown}, missing {missing})")


class MCPProxyConfigError(ValueError):
    """Raised when a proxy configuration cannot be created, trusted or honoured."""


def _iso_now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


# -- private paths ------------------------------------------------------------


def private_path_problems(path: str | Path, *, label: str, must_exist: bool = True, secret: bool = False) -> list[str]:
    """Why ``path`` is not private to the user running this process.

    A path is private when it belongs to this user (or the system) and nobody
    else can change it; for a file the directory holding it must be private
    too, so it cannot be swapped.  A ``secret`` file (a signing key, a token)
    must also not be readable by anyone else.

    On POSIX that is the owner and the mode bits.  On Windows it is the owner
    and the access list (DACL), read through the Win32 API (see ``winacl``).
    """

    source = Path(path)
    problems: list[str] = []
    targets = [source]
    if not source.is_dir():
        targets.append(source.parent)
    for target in targets:
        if not target.exists():
            if must_exist or target is not source:
                problems.append(f"{label}: {target} does not exist")
            continue
        is_secret_file = secret and target is source and not source.is_dir()
        if os.name == "nt":  # pragma: no cover - exercised on the Windows CI runner
            from .winacl import WindowsACLError, path_problems

            try:
                problems.extend(f"{label}: {target} {why}" for why in path_problems(target, secret=is_secret_file))
            except WindowsACLError as exc:
                problems.append(f"{label}: cannot inspect {target}: {exc}")
            continue
        try:
            info = target.stat()
        except OSError as exc:
            problems.append(f"{label}: cannot inspect {target}: {exc}")
            continue
        if info.st_uid not in {os.geteuid(), 0}:
            problems.append(f"{label}: {target} belongs to another user (uid {info.st_uid})")
        if info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            problems.append(f"{label}: {target} can be written by other users or the group (mode {stat.S_IMODE(info.st_mode):o})")
        if is_secret_file and info.st_mode & (stat.S_IRGRP | stat.S_IROTH):
            problems.append(f"{label}: {target} can be read by other users or the group (mode {stat.S_IMODE(info.st_mode):o})")
    return problems


def ensure_private_dir(path: str | Path, *, label: str) -> list[str]:
    """Create ``path`` private to this user if missing, then check it is private."""

    target = Path(path)
    if not target.exists():
        try:
            target.mkdir(parents=True, mode=0o700)
            make_private(target)
        except OSError as exc:
            return [f"{label}: cannot create {target}: {exc}"]
    return private_path_problems(target, label=label)


def _write_private(path: Path, payload: Mapping[str, Any]) -> None:
    data = (json.dumps(payload, indent=2, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8")
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    temporary = path.with_name(f".{path.name}.{secrets.token_hex(4)}.tmp")
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    make_private(temporary)
    os.replace(temporary, path)


# -- profile pins -------------------------------------------------------------


def profile_tree(root: str | Path) -> dict[str, str]:
    """``{relative path: sha256 of bytes}`` for every file under the profile root."""

    base = Path(root)
    tree: dict[str, str] = {}
    for path in sorted(base.rglob("*")):
        if path.is_symlink():
            raise MCPProxyConfigError(f"the profile directory may not contain symlinks: {path}")
        if path.is_file():
            tree[path.relative_to(base).as_posix()] = "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()
    if not tree:
        raise MCPProxyConfigError(f"no files under the profile directory {base}")
    return tree


# -- trust file ---------------------------------------------------------------


def default_trust_file() -> Path:
    return Path.home() / ".ainir" / "trusted_config_signers.json"


def add_trusted_signer(trust_file: str | Path, approver_id: str, public_key: str | Path) -> dict[str, Any]:
    """Add (or confirm) an approver whose signature makes a config trusted."""

    validate_approver_id(approver_id)
    key = load_public_key(public_key)
    path = Path(trust_file)
    signers: dict[str, str] = {}
    if path.exists():
        signers = load_trust_file(path, check_private=False)
    encoded = public_key_to_b64(key)
    if approver_id in signers and signers[approver_id] != encoded:
        raise MCPProxyConfigError(f"{approver_id} is already trusted with a different key; edit {path} by hand to replace it")
    signers[approver_id] = encoded
    _write_private(path, {"kind": TRUST_FILE_KIND, "version": TRUST_FILE_CONTRACT, "signers": signers})
    return {"trust_file": str(path), "approver_id": approver_id, "key_id": key_id_for(key)}


def load_trust_file(path: str | Path, *, check_private: bool = True) -> dict[str, str]:
    """Return ``{approver_id: base64 public key}`` from a trust file."""

    source = Path(path)
    if check_private:
        problems = private_path_problems(source, label="trust file")
        if problems:
            raise MCPProxyConfigError("; ".join(problems))
    try:
        data = json.loads(source.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise MCPProxyConfigError(f"no trust file at {source}; add a signer with 'ainir mcp approvers trust'") from exc
    except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise MCPProxyConfigError(f"cannot read trust file {source}: {exc}") from exc
    if not isinstance(data, Mapping) or data.get("kind") != TRUST_FILE_KIND or data.get("version") != TRUST_FILE_CONTRACT:
        raise MCPProxyConfigError(f"{source} is not an AiNIR trust file")
    signers = data.get("signers")
    if not isinstance(signers, Mapping) or not signers:
        raise MCPProxyConfigError(f"{source} lists no trusted signers")
    result: dict[str, str] = {}
    for approver_id, encoded in signers.items():
        try:
            validate_approver_id(str(approver_id))
            public_key_from_b64(str(encoded))
        except (MCPApprovalError, SigningError) as exc:
            raise MCPProxyConfigError(f"{source}: signer {approver_id!r}: {exc}") from exc
        result[str(approver_id)] = str(encoded)
    return result


def _trusted_key_ids(signers: Mapping[str, str]) -> dict[str, str]:
    return {key_id_for(public_key_from_b64(encoded)): approver_id for approver_id, encoded in signers.items()}


# -- building and signing -----------------------------------------------------


def _absolute(value: str | Path | None) -> str | None:
    return None if value is None else os.path.abspath(os.path.expanduser(str(value)))


def build_proxy_config(
    *,
    profile_dir: str | Path,
    upstream_command: Sequence[str],
    receipts_dir: str | Path,
    signing_key: SigningKey,
    approvers: Mapping[str, str | Path],
    approvals_dir: str | Path,
    transactions_dir: str | Path,
    server_id: str | None = None,
    server_origin: str | None = None,
    authorization_audience: str | None = None,
    actor_id: str = "ainir.proxy.operator",
    workspace_root: str | Path | None = None,
    refusal_format: str = "jsonrpc-error",
    approval_wait: float = 50.0,
    approval_ttl: int = 600,
    transactions_enabled: bool = True,
    upstream_url: str | None = None,
    upstream_headers_env: Mapping[str, str] | None = None,
    http_listen: Mapping[str, Any] | None = None,
    http_oauth: Mapping[str, Any] | None = None,
    upstream_oauth: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """The configuration body (unsigned).  Paths are made absolute.

    ``upstream_url`` (an MCP server reached over Streamable HTTP) replaces
    ``upstream_command``; ``upstream_headers_env`` names environment
    variables whose values are sent as request headers to it (the values
    themselves are never written into the file); ``http_listen`` makes the
    proxy serve its clients over HTTP instead of stdio.
    """

    profile_path = Path(profile_dir)
    root = profile_path if profile_path.is_dir() else profile_path.parent
    if not (root / "profile.yaml").is_file():
        raise MCPProxyConfigError(f"no profile.yaml in {root}")
    if bool(upstream_command) == bool(upstream_url):
        raise MCPProxyConfigError("the configuration needs exactly one upstream: a server command or --upstream-url")
    if upstream_headers_env and not upstream_url:
        raise MCPProxyConfigError("upstream headers only apply to an HTTP upstream (--upstream-url)")
    listen = _normalized_listen(http_listen, oauth=http_oauth is not None) if http_listen is not None else None
    if http_oauth is not None and listen is None:
        raise MCPProxyConfigError("OAuth for clients needs the proxy to listen over HTTP (--listen)")
    if upstream_oauth is not None and not upstream_url:
        raise MCPProxyConfigError("upstream OAuth needs an HTTP upstream (--upstream-url)")
    oauth_listen = _normalized_http_oauth(http_oauth, listen) if http_oauth is not None else None
    oauth_upstream = _normalized_upstream_oauth(upstream_oauth, str(upstream_url)) if upstream_oauth is not None else None
    encoded_approvers: dict[str, str] = {}
    seen: set[str] = set()
    for approver_id, key in approvers.items():
        validate_approver_id(approver_id)
        public = load_public_key(key)
        key_id = key_id_for(public)
        if key_id in seen:
            raise MCPProxyConfigError(f"the same key is given for two approvers ({approver_id})")
        seen.add(key_id)
        encoded_approvers[approver_id] = public_key_to_b64(public)
    tree = profile_tree(root)
    config = {
        "config_id": "ainir.mcp.proxy-config." + secrets.token_hex(8),
        "created_at": _iso_now(),
        "upstream_command": [str(part) for part in upstream_command],
        "profile_path": _absolute(root),
        "profile_tree": tree,
        "profile_tree_sha256": sha256_json(tree),
        "server_id": server_id,
        "server_origin": server_origin,
        "authorization_audience": authorization_audience,
        "actor_id": actor_id,
        "workspace_root": _absolute(workspace_root),
        "refusal_format": refusal_format,
        "receipts_dir": _absolute(receipts_dir),
        "signing_key_path": _absolute(signing_key.path) if signing_key.path else None,
        "signing_key_id": signing_key.key_id,
        "approvers": encoded_approvers,
        "approvals_dir": _absolute(approvals_dir),
        "approval_wait": float(approval_wait),
        "approval_ttl": int(approval_ttl),
        "transactions_dir": _absolute(transactions_dir),
        "transactions_enabled": bool(transactions_enabled),
    }
    if upstream_url or listen is not None:
        config["upstream_url"] = upstream_url
        config["upstream_headers_env"] = dict(upstream_headers_env or {})
        config["http_listen"] = listen
    if oauth_listen is not None or oauth_upstream is not None:
        if any(name.lower() == "authorization" for name in config.get("upstream_headers_env") or {}) and oauth_upstream is not None:
            raise MCPProxyConfigError("an upstream Authorization header and upstream OAuth cannot both be configured")
        config["http_oauth"] = oauth_listen
        config["upstream_oauth"] = oauth_upstream
    if config["signing_key_path"] is None:
        raise MCPProxyConfigError("the receipt signing key must be a file the proxy can load")
    return config


def _file_sha256(path: str) -> str:
    return "sha256:" + hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _normalized_http_oauth(settings: Mapping[str, Any], listen: Mapping[str, Any]) -> dict[str, Any]:
    from .mcp_oauth import MCPOAuthError, normalized_http_oauth

    host = str(listen["host"])
    shown = f"[{host.strip('[]')}]" if ":" in host.strip("[]") else host
    scheme = "https" if listen.get("tls_cert_file") else "http"
    try:
        out = normalized_http_oauth(dict(settings), listen_url=f"{scheme}://{shown}:{listen['port']}{listen['path']}")
    except MCPOAuthError as exc:
        raise MCPProxyConfigError(str(exc)) from exc
    if out["jwks_file"]:
        out["jwks_file"] = _absolute(out["jwks_file"])
        try:
            out["jwks_file_sha256"] = _file_sha256(str(out["jwks_file"]))
        except OSError as exc:
            raise MCPProxyConfigError(f"cannot read the JWKS file: {exc}") from exc
    else:
        out["jwks_file_sha256"] = None
    return out


def _normalized_upstream_oauth(settings: Mapping[str, Any], upstream_url: str) -> dict[str, Any]:
    from .mcp_oauth import MCPOAuthError, normalized_upstream_oauth

    try:
        out = normalized_upstream_oauth(dict(settings), upstream_url=upstream_url)
    except MCPOAuthError as exc:
        raise MCPProxyConfigError(str(exc)) from exc
    out["client_secret_file"] = _absolute(out["client_secret_file"])
    return out


def _normalized_listen(listen: Mapping[str, Any], *, oauth: bool = False) -> dict[str, Any]:
    unknown = sorted(set(listen) - HTTP_LISTEN_KEYS)
    if unknown:
        raise MCPProxyConfigError(f"unknown HTTP listen settings {unknown}")
    out = {key: listen.get(key) for key in sorted(HTTP_LISTEN_KEYS)}
    out["host"] = str(out["host"] or "127.0.0.1")
    out["port"] = int(out["port"] if out["port"] is not None else 8765)
    out["path"] = str(out["path"] or "/mcp")
    for key in ("token_file", "tls_cert_file", "tls_key_file"):
        out[key] = _absolute(out[key])
    out["allowed_origins"] = [str(item) for item in out["allowed_origins"] or []]
    out["allowed_hosts"] = [str(item) for item in out["allowed_hosts"] or []]
    from .mcp_proxy_http import is_loopback_host

    if (out["tls_cert_file"] is None) != (out["tls_key_file"] is None):
        raise MCPProxyConfigError("--tls-cert and --tls-key go together")
    if oauth and out["token_file"]:
        raise MCPProxyConfigError("use either OAuth or a static bearer token on the listener, not both")
    if not is_loopback_host(out["host"]) and not ((out["token_file"] or oauth) and out["tls_cert_file"]):
        raise MCPProxyConfigError(
            f"listening on {out['host']} (not this machine only) needs authentication (OAuth, or a bearer token: --http-token-file) "
            "and TLS (--tls-cert, --tls-key)"
        )
    if not out["path"].startswith("/"):
        raise MCPProxyConfigError("the listen path must start with /")
    return out


def _document_hash(document: Mapping[str, Any]) -> str:
    return sha256_json({key: value for key, value in document.items() if key != "signature"})


def sign_proxy_config(config: Mapping[str, Any], *, approver_id: str, key: SigningKey) -> dict[str, Any]:
    validate_approver_id(approver_id)
    contract = config_contract_for(config)
    document: dict[str, Any] = {
        "kind": PROXY_CONFIG_KIND,
        "version": contract,
        "config": json.loads(json.dumps(dict(config))),
        "config_sha256": sha256_json(dict(config)),
        "signed_by": approver_id,
        "signed_at": _iso_now(),
    }
    document["signature"] = sign_digest(key, artifact_kind=PROXY_CONFIG_KIND, digest=_document_hash(document))
    return document


def write_proxy_config(path: str | Path, document: Mapping[str, Any]) -> Path:
    target = Path(path)
    _write_private(target, document)
    return target


# -- verifying ----------------------------------------------------------------


@dataclass(frozen=True)
class TrustedProxyConfig:
    """A configuration that passed every start-up check."""

    path: Path
    trust_file: Path
    document: Mapping[str, Any]
    config: Mapping[str, Any]
    signer_id: str
    signer_key_id: str

    @property
    def summary(self) -> dict[str, Any]:
        return {
            "mode": "signed",
            "config_id": self.config.get("config_id"),
            "config_sha256": self.document.get("config_sha256"),
            "signed_by": self.signer_id,
            "signer_key_id": self.signer_key_id,
        }

    def trusted_approvers(self) -> dict[str, str]:
        """``{key_id: approver_id}`` for the approvers this configuration names."""

        return _trusted_key_ids(self.config.get("approvers") or {})


def verify_proxy_config_document(document: Any, signers: Mapping[str, str]) -> tuple[str, str]:
    """Check shape, self-hash and signature.  Returns ``(signer_id, key_id)``."""

    if not isinstance(document, Mapping):
        raise MCPProxyConfigError("the configuration is not a JSON object")
    unknown = sorted(set(document) - _CONFIG_DOC_KEYS)
    if unknown:
        raise MCPProxyConfigError(f"the configuration has unknown fields {unknown}")
    if document.get("kind") != PROXY_CONFIG_KIND or document.get("version") not in _CONTRACT_KEYS:
        raise MCPProxyConfigError("not an AiNIR proxy configuration")
    config = document.get("config")
    if not isinstance(config, Mapping) or set(config) != _CONTRACT_KEYS[str(document.get("version"))]:
        raise MCPProxyConfigError("the configuration body does not match the contract")
    if sha256_json(dict(config)) != document.get("config_sha256"):
        raise MCPProxyConfigError("the configuration was edited after it was signed (config_sha256 does not match)")
    if document.get("signature") is None:
        raise MCPProxyConfigError("the configuration is not signed")
    trusted = _trusted_key_ids(signers)
    result = verify_signature_block(
        document.get("signature"), artifact_kind=PROXY_CONFIG_KIND, digest=_document_hash(document), trusted_keys=set(trusted)
    )
    if result["status"] != "valid":
        raise MCPProxyConfigError(f"the configuration signature is not trusted: {result.get('reason')}")
    key_id = str(result.get("key_id"))
    if trusted.get(key_id) != document.get("signed_by"):
        raise MCPProxyConfigError("the configuration names a different signer than the key that signed it")
    return str(document.get("signed_by")), key_id


def pin_problems(config: Mapping[str, Any]) -> list[str]:
    """Re-check every pin against the files as they are now."""

    problems: list[str] = []
    root = Path(str(config.get("profile_path")))
    try:
        current = profile_tree(root)
    except (MCPProxyConfigError, OSError) as exc:
        return [f"profile: {exc}"]
    pinned = config.get("profile_tree") or {}
    if sha256_json(pinned) != config.get("profile_tree_sha256"):
        problems.append("profile: the pinned file list fails its hash")
    if current != pinned:
        changed = sorted(set(current) ^ set(pinned) | {name for name in set(current) & set(pinned) if current[name] != pinned[name]})
        problems.append(f"profile: files changed since the configuration was signed: {changed[:5]}")
    oauth = config.get("http_oauth")
    if isinstance(oauth, Mapping) and oauth.get("jwks_file"):
        try:
            if _file_sha256(str(oauth["jwks_file"])) != oauth.get("jwks_file_sha256"):
                problems.append("OAuth: the pinned JWKS file changed since the configuration was signed")
        except OSError as exc:
            problems.append(f"OAuth: cannot read the pinned JWKS file: {exc}")
    return problems


def state_path_problems(config: Mapping[str, Any]) -> list[str]:
    """The proxy's state must be private to the user running it."""

    problems: list[str] = []
    problems += private_path_problems(str(config.get("profile_path")), label="profile directory")
    problems += private_path_problems(str(config.get("signing_key_path")), label="receipt signing key", secret=True)
    problems += ensure_private_dir(str(config.get("receipts_dir")), label="receipts directory")
    if config.get("approvers"):
        problems += ensure_private_dir(str(config.get("approvals_dir")), label="approvals directory")
    if config.get("transactions_enabled"):
        problems += ensure_private_dir(str(config.get("transactions_dir")), label="transactions directory")
    listen = config.get("http_listen")
    if isinstance(listen, Mapping):
        if listen.get("token_file"):
            problems += private_path_problems(str(listen["token_file"]), label="HTTP token file", secret=True)
        if listen.get("tls_key_file"):
            problems += private_path_problems(str(listen["tls_key_file"]), label="TLS private key", secret=True)
        if listen.get("tls_cert_file") and not Path(str(listen["tls_cert_file"])).is_file():
            problems.append(f"TLS certificate {listen['tls_cert_file']} does not exist")
    upstream_oauth = config.get("upstream_oauth")
    if isinstance(upstream_oauth, Mapping) and upstream_oauth.get("client_secret_file"):
        problems += private_path_problems(str(upstream_oauth["client_secret_file"]), label="upstream OAuth client secret", secret=True)
    return problems


def load_trusted_proxy_config(path: str | Path, trust_file: str | Path) -> TrustedProxyConfig:
    """Load a configuration and run every start-up check.  Raises on the first failure group."""

    config_path = Path(path)
    trust_path = Path(trust_file)
    signers = load_trust_file(trust_path)
    problems = private_path_problems(config_path, label="configuration file")
    if problems:
        raise MCPProxyConfigError("; ".join(problems))
    try:
        document = json.loads(config_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise MCPProxyConfigError(f"cannot read configuration {config_path}: {exc}") from exc
    signer_id, key_id = verify_proxy_config_document(document, signers)
    config = document["config"]
    problems = pin_problems(config) + state_path_problems(config)
    if problems:
        raise MCPProxyConfigError("; ".join(problems))
    return TrustedProxyConfig(config_path, trust_path, document, config, signer_id, key_id)


# -- watching for changes -----------------------------------------------------


class ConfigWatch:
    """Notice, before each call, that the configuration or a pinned file changed.

    ``stat`` is checked first (cheap); any change in size, inode, mtime or
    ctime triggers a full re-hash.  ctime cannot be set back by an ordinary
    user, so a write that restores the old mtime is still noticed.
    """

    def __init__(self, trusted: TrustedProxyConfig) -> None:
        self._trusted = trusted
        root = Path(str(trusted.config.get("profile_path")))
        self._hashes: dict[Path, str] = {}
        self._paths = [trusted.path, trusted.trust_file] + [root / name for name in trusted.config.get("profile_tree", {})]
        oauth = trusted.config.get("http_oauth")
        if isinstance(oauth, Mapping) and oauth.get("jwks_file"):
            self._paths.append(Path(str(oauth["jwks_file"])))
        self._root = root
        self._stats: dict[Path, tuple[int, ...]] = {}
        for path in self._paths:
            self._stats[path] = self._fingerprint(path)
            self._hashes[path] = self._digest(path)
        self._tree_names = frozenset(trusted.config.get("profile_tree", {}))
        self._broken: str | None = None

    @staticmethod
    def _fingerprint(path: Path) -> tuple[int, ...]:
        try:
            info = path.stat()
        except OSError:
            return (-1,)
        return (info.st_size, info.st_ino, info.st_mtime_ns, info.st_ctime_ns, info.st_mode, info.st_uid)

    @staticmethod
    def _digest(path: Path) -> str:
        try:
            return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()
        except OSError:
            return "missing"

    def changed(self) -> str | None:
        """``None`` while nothing changed; otherwise why (sticky)."""

        if self._broken is not None:
            return self._broken
        for path in self._paths:
            fingerprint = self._fingerprint(path)
            if fingerprint == self._stats[path]:
                continue
            if self._digest(path) != self._hashes[path]:
                self._broken = f"{path} changed after the proxy started"
                return self._broken
            self._stats[path] = fingerprint
        try:
            names = {p.relative_to(self._root).as_posix() for p in self._root.rglob("*") if p.is_file() or p.is_symlink()}
        except OSError as exc:
            self._broken = f"cannot list the profile directory: {exc}"
            return self._broken
        if names != self._tree_names:
            self._broken = "files were added to or removed from the profile directory after the proxy started"
            return self._broken
        return None


def unsigned_config_summary() -> dict[str, Any]:
    return {"mode": "unsigned", "config_id": None, "config_sha256": None, "signed_by": None, "signer_key_id": None}


__all__ = [
    "ConfigWatch",
    "MCPProxyConfigError",
    "PROXY_CONFIG_CONTRACT",
    "PROXY_CONFIG_CONTRACT_V2",
    "HTTP_LISTEN_KEYS",
    "config_contract_for",
    "PROXY_CONFIG_KIND",
    "REFUSALS_DIRNAME",
    "TRUST_FILE_CONTRACT",
    "TRUST_FILE_KIND",
    "TrustedProxyConfig",
    "add_trusted_signer",
    "build_proxy_config",
    "default_trust_file",
    "ensure_private_dir",
    "load_trust_file",
    "load_trusted_proxy_config",
    "pin_problems",
    "private_path_problems",
    "profile_tree",
    "sign_proxy_config",
    "state_path_problems",
    "unsigned_config_summary",
    "verify_proxy_config_document",
    "write_proxy_config",
]
