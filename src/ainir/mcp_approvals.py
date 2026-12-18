"""Human approval for MCP calls that the approved profile says need a person.

The MCP proxy cannot ask a person anything through the MCP stream: that stream
is the agent's own channel, so anything arriving on it could have been written
by the agent.  Approval therefore travels on a separate channel:

* The proxy writes an **approval request** to a private directory (the
  *approval store*) describing one exact call.
* A person reads it with ``ainir mcp approvals show`` and answers with
  ``ainir mcp approvals approve`` or ``deny``.  The answer is a **decision
  record signed with the approver's own Ed25519 key**, which is stored
  encrypted under a passphrase the agent does not know.
* The proxy accepts a decision only if it is signed by a key it was started
  with (``--approver ID=PUBLIC_KEY``), names the approver that key belongs
  to, answers a request this proxy process issued, and is bound to the same
  call.

Binding: a request carries the *call binding*, the hashes that identify one
call independent of its JSON-RPC id: tool, arguments, resolved resources, the
pinned descriptor and schemas, the profile and its approval, and the server.
An approval for one call can never be used for a call with different
arguments, a changed tool, another profile or another server.  It is used at
most once (an ``used/`` marker is created atomically before the call is
forwarded) and expires with its request.

Writing a file into the store gains the agent nothing: the proxy ignores
requests it did not issue (requests carry the proxy's own signature, which is
also how a restarted proxy resumes the ones it left open), and a decision
without a trusted signature is rejected.  The proxy's command line and
configuration are protected separately, by a signed configuration
(``ainir.mcp_proxy_config``) and by running the proxy as its own OS user.
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
import re
import secrets
import threading
from typing import Any, Iterable, Mapping

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .winacl import make_private
from .canonical import sha256_json
from .signing import (
    SigningError,
    SigningKey,
    key_id_for,
    load_public_key,
    sign_digest,
    verify_signature_block,
)

APPROVAL_REQUEST_KIND = "AiNIRMCPApprovalRequest"
APPROVAL_REQUEST_CONTRACT = "ainir.mcp-approval-request.v1"
APPROVAL_DECISION_KIND = "AiNIRMCPApprovalDecision"
APPROVAL_DECISION_CONTRACT = "ainir.mcp-approval-decision.v1"
APPROVAL_DECISIONS = ("approved", "denied")
DEFAULT_APPROVAL_TTL_SECONDS = 600
DEFAULT_APPROVAL_WAIT_SECONDS = 50.0

CALL_BINDING_KEYS = (
    "tool_name",
    "arguments_sha256",
    "requested_resources_sha256",
    "descriptor_sha256",
    "input_schema_sha256",
    "output_schema_sha256",
    "protocol_version",
    "profile_id",
    "profile_sha256",
    "profile_approval_sha256",
    "server_id",
    "server_origin",
    "authorization_audience",
    "workspace_root_sha256",
)

_REQUEST_ID_RE = re.compile(r"^ainir\.mcp\.approval\.[0-9a-f]{20}$")
_APPROVER_ID_RE = re.compile(r"^[A-Za-z0-9_.:@+\-]{1,120}$")
_REQUEST_KEYS = frozenset({
    "kind", "version", "request_id", "nonce", "created_at", "expires_at", "call_binding",
    "call_binding_sha256", "display", "request_sha256", "issuer_signature",
})
_DECISION_KEYS = frozenset({
    "kind", "version", "request_id", "request_sha256", "call_binding_sha256", "decision",
    "approver_id", "decided_at", "note", "decision_sha256", "signature",
})


class MCPApprovalError(ValueError):
    """Raised when an approval request or decision cannot be created or trusted."""


# -- time ---------------------------------------------------------------------


def _iso(moment: datetime) -> str:
    return moment.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def parse_instant(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else None


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


# -- call binding -------------------------------------------------------------


def call_binding(
    envelope: Mapping[str, Any],
    profile_summary: Mapping[str, Any],
    proxy_binding: Mapping[str, Any],
) -> dict[str, Any]:
    """The hashes that identify one call, independent of its JSON-RPC id."""

    return {
        "tool_name": envelope.get("tool_name"),
        "arguments_sha256": envelope.get("arguments_sha256"),
        "requested_resources_sha256": envelope.get("requested_resources_sha256"),
        "descriptor_sha256": envelope.get("descriptor_sha256"),
        "input_schema_sha256": envelope.get("input_schema_sha256"),
        "output_schema_sha256": envelope.get("output_schema_sha256"),
        "protocol_version": envelope.get("protocol_version"),
        "profile_id": profile_summary.get("profile_id"),
        "profile_sha256": profile_summary.get("profile_sha256"),
        "profile_approval_sha256": profile_summary.get("approval_sha256"),
        "server_id": proxy_binding.get("server_id"),
        "server_origin": proxy_binding.get("server_origin"),
        "authorization_audience": proxy_binding.get("authorization_audience"),
        "workspace_root_sha256": proxy_binding.get("workspace_root_sha256"),
    }


# -- requests -----------------------------------------------------------------


def _request_hash(request: Mapping[str, Any]) -> str:
    return sha256_json({key: value for key, value in request.items() if key not in {"request_sha256", "issuer_signature"}})


def sign_approval_request(request: Mapping[str, Any], key: SigningKey) -> dict[str, Any]:
    """Have the proxy sign a request it issued, so a restarted proxy can tell
    its own requests from files someone else put in the store."""

    signed = dict(request)
    signed["issuer_signature"] = sign_digest(key, artifact_kind=APPROVAL_REQUEST_KIND, digest=str(request["request_sha256"]))
    return signed


def request_issued_by(request: Mapping[str, Any], key_id: str) -> tuple[bool, str | None]:
    result = verify_signature_block(
        request.get("issuer_signature"), artifact_kind=APPROVAL_REQUEST_KIND,
        digest=str(request.get("request_sha256")), trusted_keys={key_id},
    )
    if result["status"] != "valid":
        return False, f"not issued by this proxy ({result.get('reason')})"
    return True, None


def build_approval_request(
    binding: Mapping[str, Any],
    display: Mapping[str, Any],
    *,
    created_at: datetime,
    ttl_seconds: float,
    nonce: str | None = None,
) -> dict[str, Any]:
    if set(binding) != set(CALL_BINDING_KEYS):
        raise MCPApprovalError("call binding has unexpected fields")
    request: dict[str, Any] = {
        "kind": APPROVAL_REQUEST_KIND,
        "version": APPROVAL_REQUEST_CONTRACT,
        "nonce": nonce or secrets.token_hex(16),
        "created_at": _iso(created_at),
        "expires_at": _iso(created_at + timedelta(seconds=ttl_seconds)),
        "call_binding": dict(binding),
        "call_binding_sha256": sha256_json(dict(binding)),
        "display": json.loads(json.dumps(display)),
    }
    request["request_id"] = "ainir.mcp.approval." + sha256_json(request).removeprefix("sha256:")[:20]
    request["request_sha256"] = _request_hash(request)
    return request


def check_approval_request(request: Any) -> list[str]:
    """Return the reasons a request cannot be trusted as-is (empty when fine)."""

    if not isinstance(request, Mapping):
        return ["request is not an object"]
    problems: list[str] = []
    unknown = sorted(set(request) - _REQUEST_KEYS)
    if unknown:
        problems.append(f"unknown fields {unknown}")
    if request.get("kind") != APPROVAL_REQUEST_KIND or request.get("version") != APPROVAL_REQUEST_CONTRACT:
        problems.append("not an AiNIR approval request")
    if not isinstance(request.get("request_id"), str) or not _REQUEST_ID_RE.fullmatch(request["request_id"]):
        problems.append("request id is malformed")
    if _request_hash(request) != request.get("request_sha256"):
        problems.append("request fails its self-hash (it was edited)")
    binding = request.get("call_binding")
    if not isinstance(binding, Mapping) or set(binding) != set(CALL_BINDING_KEYS):
        problems.append("call binding is malformed")
    elif sha256_json(dict(binding)) != request.get("call_binding_sha256"):
        problems.append("call binding hash does not match")
    display = request.get("display")
    if not isinstance(display, Mapping):
        problems.append("display is missing")
    elif isinstance(binding, Mapping):
        if display.get("tool_name") != binding.get("tool_name"):
            problems.append("displayed tool is not the bound tool")
        if sha256_json(display.get("arguments")) != binding.get("arguments_sha256"):
            problems.append("displayed arguments are not the bound arguments")
    if parse_instant(request.get("created_at")) is None or parse_instant(request.get("expires_at")) is None:
        problems.append("timestamps are malformed")
    return problems


# -- approver keys ------------------------------------------------------------


def validate_approver_id(approver_id: str) -> str:
    if not isinstance(approver_id, str) or not _APPROVER_ID_RE.fullmatch(approver_id):
        raise MCPApprovalError(f"approver id must be a short token of letters, digits and _.:@+- (got {approver_id!r})")
    return approver_id


def approver_key_paths(directory: str | Path, approver_id: str) -> tuple[Path, Path]:
    base = Path(directory)
    validate_approver_id(approver_id)
    return base / f"{approver_id}.key.pem", base / f"{approver_id}.pub.pem"


def generate_approver_key(directory: str | Path, approver_id: str, passphrase: bytes) -> dict[str, str]:
    """Create a passphrase-protected approver key and its public key."""

    if not passphrase or len(passphrase) < 8:
        raise MCPApprovalError("the approver passphrase must be at least 8 characters")
    private_path, public_path = approver_key_paths(directory, approver_id)
    private_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(private_path.parent, 0o700)
        make_private(private_path.parent)
    except OSError:  # pragma: no cover - best effort
        pass
    if private_path.exists() or public_path.exists():
        raise MCPApprovalError(f"refusing to overwrite an existing approver key for {approver_id} in {private_path.parent}")
    key = Ed25519PrivateKey.generate()
    data = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(passphrase),
    )
    fd = os.open(private_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)
    make_private(private_path)
    public_path.write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    return {
        "approver_id": approver_id,
        "private_key_path": str(private_path),
        "public_key_path": str(public_path),
        "key_id": key_id_for(key.public_key()),
    }


def load_approver_key(path: str | Path, passphrase: bytes) -> SigningKey:
    """Load an approver key.  Unencrypted keys are refused on purpose."""

    source = Path(path)
    try:
        data = source.read_bytes()
    except OSError as exc:
        raise MCPApprovalError(f"cannot read approver key {source}: {exc}") from exc
    try:
        serialization.load_pem_private_key(data, password=None)
    except TypeError:
        pass  # encrypted: what we want
    except ValueError as exc:
        raise MCPApprovalError(f"{source} is not a PEM private key: {exc}") from exc
    else:
        raise MCPApprovalError(f"{source} is not passphrase-protected; create approver keys with 'ainir mcp approvers init'")
    try:
        key = serialization.load_pem_private_key(data, password=passphrase)
    except (ValueError, TypeError) as exc:
        raise MCPApprovalError("wrong passphrase for the approver key") from exc
    if not isinstance(key, Ed25519PrivateKey):
        raise MCPApprovalError(f"{source} is not an Ed25519 key")
    return SigningKey(key, str(source))


def parse_trusted_approvers(specs: Iterable[str]) -> dict[str, str]:
    """Parse ``ID=PUBLIC_KEY`` specs into ``{key_id: approver_id}``."""

    trusted: dict[str, str] = {}
    for spec in specs:
        approver_id, sep, key = str(spec).partition("=")
        if not sep or not key:
            raise MCPApprovalError(f"--approver must look like ID=PUBLIC_KEY_FILE (got {spec!r})")
        validate_approver_id(approver_id)
        try:
            key_id = key_id_for(load_public_key(key))
        except SigningError as exc:
            raise MCPApprovalError(f"approver {approver_id}: {exc}") from exc
        if key_id in trusted and trusted[key_id] != approver_id:
            raise MCPApprovalError(f"the same key is given for approvers {trusted[key_id]} and {approver_id}")
        trusted[key_id] = approver_id
    return trusted


# -- decisions ----------------------------------------------------------------


def _decision_hash(record: Mapping[str, Any]) -> str:
    return sha256_json({key: value for key, value in record.items() if key not in {"decision_sha256", "signature"}})


def build_approval_decision(
    request: Mapping[str, Any],
    *,
    decision: str,
    approver_id: str,
    key: SigningKey,
    decided_at: datetime | None = None,
    note: str | None = None,
) -> dict[str, Any]:
    if decision not in APPROVAL_DECISIONS:
        raise MCPApprovalError(f"decision must be one of {APPROVAL_DECISIONS}")
    problems = check_approval_request(request)
    if problems:
        raise MCPApprovalError("refusing to sign a decision for a damaged request: " + "; ".join(problems))
    validate_approver_id(approver_id)
    record: dict[str, Any] = {
        "kind": APPROVAL_DECISION_KIND,
        "version": APPROVAL_DECISION_CONTRACT,
        "request_id": request["request_id"],
        "request_sha256": request["request_sha256"],
        "call_binding_sha256": request["call_binding_sha256"],
        "decision": decision,
        "approver_id": approver_id,
        "decided_at": _iso(decided_at or utc_now()),
        "note": note,
    }
    digest = _decision_hash(record)
    record["decision_sha256"] = digest
    record["signature"] = sign_digest(key, artifact_kind=APPROVAL_DECISION_KIND, digest=digest)
    return record


def verify_approval_decision(record: Any, *, trusted_approvers: Mapping[str, str] | None) -> tuple[bool, str | None]:
    """Check a decision's self-hash and signature, and that the signer is trusted.

    ``trusted_approvers`` maps key ids to approver ids.  ``None`` checks
    integrity only (used by ``ainir mcp receipts verify`` without pinned keys).
    """

    if not isinstance(record, Mapping):
        return False, "decision is not an object"
    unknown = sorted(set(record) - _DECISION_KEYS)
    if unknown:
        return False, f"decision has unknown fields {unknown}"
    if record.get("kind") != APPROVAL_DECISION_KIND or record.get("version") != APPROVAL_DECISION_CONTRACT:
        return False, "not an AiNIR approval decision"
    if record.get("decision") not in APPROVAL_DECISIONS:
        return False, "decision is neither approved nor denied"
    digest = _decision_hash(record)
    if digest != record.get("decision_sha256"):
        return False, "decision fails its self-hash"
    keys = None if trusted_approvers is None else set(trusted_approvers)
    result = verify_signature_block(record.get("signature"), artifact_kind=APPROVAL_DECISION_KIND, digest=digest, trusted_keys=keys)
    if result["status"] != "valid":
        return False, f"decision signature: {result.get('reason')}"
    if trusted_approvers is not None and trusted_approvers.get(str(result.get("key_id"))) != record.get("approver_id"):
        return False, "decision names a different approver than the key that signed it"
    return True, None


# -- store --------------------------------------------------------------------


def _atomic_write_json(path: Path, payload: Mapping[str, Any], *, exclusive: bool) -> None:
    data = (json.dumps(payload, indent=2, ensure_ascii=False, sort_keys=True) + "\n").encode("utf-8")
    if exclusive:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            os.write(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)
        return
    temporary = path.with_name(f".{path.name}.{secrets.token_hex(4)}.tmp")
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.replace(temporary, path)


def _read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None
    except (OSError, json.JSONDecodeError, UnicodeDecodeError):
        return {"__unreadable__": str(path)}


class ApprovalStore:
    """Directory of approval requests, signed decisions and used markers."""

    def __init__(self, directory: str | Path) -> None:
        self.directory = Path(directory)
        for sub in ("", "requests", "decisions", "used"):
            path = self.directory / sub
            path.mkdir(parents=True, exist_ok=True)
            try:
                os.chmod(path, 0o700)
                make_private(path)
            except OSError:  # pragma: no cover - best effort
                pass

    @staticmethod
    def _checked_id(request_id: str) -> str:
        if not isinstance(request_id, str) or not _REQUEST_ID_RE.fullmatch(request_id):
            raise MCPApprovalError(f"not an approval request id: {request_id!r}")
        return request_id

    def _path(self, kind: str, request_id: str) -> Path:
        return self.directory / kind / f"{self._checked_id(request_id)}.json"

    def write_request(self, request: Mapping[str, Any]) -> Path:
        path = self._path("requests", str(request.get("request_id")))
        _atomic_write_json(path, request, exclusive=True)
        return path

    def read_request(self, request_id: str) -> Any:
        return _read_json(self._path("requests", request_id))

    def read_decision(self, request_id: str) -> Any:
        return _read_json(self._path("decisions", request_id))

    def write_decision(self, record: Mapping[str, Any], *, trusted_approvers: Mapping[str, str] | None = None) -> Path:
        """Store a decision.  An existing *valid* decision is never replaced."""

        path = self._path("decisions", str(record.get("request_id")))
        existing = _read_json(path)
        if existing is not None:
            ok, _ = verify_approval_decision(existing, trusted_approvers=trusted_approvers)
            if ok and existing.get("request_sha256") == record.get("request_sha256"):
                raise MCPApprovalError(f"request {record.get('request_id')} was already {existing.get('decision')} by {existing.get('approver_id')}")
            # Something unverifiable sits in the decision slot (for example a
            # forged file): set it aside so the real decision can be stored.
            path.rename(path.with_name(f"{path.name}.rejected.{secrets.token_hex(4)}"))
        _atomic_write_json(path, record, exclusive=False)
        return path

    def is_used(self, request_id: str) -> bool:
        return self._path("used", request_id).exists()

    def mark_used(self, request_id: str, payload: Mapping[str, Any]) -> bool:
        """Atomically claim a request.  Returns False if it was already used."""

        try:
            _atomic_write_json(self._path("used", request_id), payload, exclusive=True)
        except FileExistsError:
            return False
        return True

    def request_ids(self) -> list[str]:
        ids = []
        for path in sorted((self.directory / "requests").glob("*.json")):
            if _REQUEST_ID_RE.fullmatch(path.stem):
                ids.append(path.stem)
        return ids


@dataclass(frozen=True)
class ApprovalStatus:
    request_id: str
    status: str  # pending | approved | denied | expired | used | invalid
    reason: str | None
    request: Mapping[str, Any] | None
    decision: Mapping[str, Any] | None


def approval_status(
    store: ApprovalStore,
    request_id: str,
    *,
    trusted_approvers: Mapping[str, str] | None,
    now: datetime | None = None,
    expected_request_sha256: str | None = None,
) -> ApprovalStatus:
    """Classify one request from the store's point of view."""

    moment = now or utc_now()
    request = store.read_request(request_id)
    if request is None:
        return ApprovalStatus(request_id, "invalid", "no such request", None, None)
    problems = check_approval_request(request)
    if problems:
        return ApprovalStatus(request_id, "invalid", "; ".join(problems), request, None)
    if expected_request_sha256 is not None and request.get("request_sha256") != expected_request_sha256:
        return ApprovalStatus(request_id, "invalid", "request on disk is not the one this proxy issued", request, None)
    if store.is_used(request_id):
        return ApprovalStatus(request_id, "used", "the approval was already used once", request, store.read_decision(request_id))
    created = parse_instant(request.get("created_at"))
    expires = parse_instant(request.get("expires_at"))
    record = store.read_decision(request_id)
    if record is not None:
        ok, reason = verify_approval_decision(record, trusted_approvers=trusted_approvers)
        bound = (
            ok
            and record.get("request_id") == request_id
            and record.get("request_sha256") == request.get("request_sha256")
            and record.get("call_binding_sha256") == request.get("call_binding_sha256")
        )
        decided = parse_instant(record.get("decided_at")) if ok else None
        in_window = decided is not None and created is not None and expires is not None and created <= decided < expires
        if bound and in_window:
            if record.get("decision") == "denied":
                return ApprovalStatus(request_id, "denied", f"denied by {record.get('approver_id')}", request, record)
            if expires is not None and moment >= expires:
                return ApprovalStatus(request_id, "expired", "approved, but the request expired before it was used", request, record)
            return ApprovalStatus(request_id, "approved", f"approved by {record.get('approver_id')}", request, record)
        # An untrusted or unbound decision is ignored; the request stays open.
        ignored = reason or ("decision is for another request or call" if ok else "decision rejected")
        if not in_window and ok and bound:
            ignored = "decision was made outside the request's validity window"
        if expires is not None and moment >= expires:
            return ApprovalStatus(request_id, "expired", f"expired without a valid decision ({ignored})", request, None)
        return ApprovalStatus(request_id, "pending", f"waiting for a person; ignored decision: {ignored}", request, None)
    if expires is not None and moment >= expires:
        return ApprovalStatus(request_id, "expired", "expired without a decision", request, None)
    return ApprovalStatus(request_id, "pending", "waiting for a person", request, None)


class ApprovalGate:
    """The proxy's side of the approval channel."""

    def __init__(
        self,
        store: ApprovalStore,
        trusted_approvers: Mapping[str, str],
        *,
        ttl_seconds: float = DEFAULT_APPROVAL_TTL_SECONDS,
        wait_seconds: float = DEFAULT_APPROVAL_WAIT_SECONDS,
        poll_seconds: float = 0.25,
        issuer_key: SigningKey | None = None,
    ) -> None:
        if not trusted_approvers:
            raise MCPApprovalError("an approval gate needs at least one trusted approver key")
        self.store = store
        self.trusted_approvers = dict(trusted_approvers)
        self.ttl_seconds = float(ttl_seconds)
        self.wait_seconds = float(wait_seconds)
        self.poll_seconds = float(poll_seconds)
        # With an issuer key, requests are signed by the proxy, which lets a
        # restarted proxy resume them (see ``resume``).  Without one, only
        # requests opened by this process are honoured.
        self.issuer_key = issuer_key
        self._lock = threading.Lock()
        # Requests this proxy issued (or resumed): request_id -> request_sha256.
        self._issued: dict[str, str] = {}
        # Open request per call binding, so an identical retry finds it.
        self._by_binding: dict[str, str] = {}
        # Approvals used by this process.  Kept in memory as well as on disk,
        # so deleting a used/ marker cannot replay an approval while it runs.
        self._consumed: set[str] = set()

    def status(self, request_id: str, now: datetime | None = None) -> ApprovalStatus:
        with self._lock:
            expected = self._issued.get(request_id)
            consumed = request_id in self._consumed
        if expected is None:
            return ApprovalStatus(request_id, "invalid", "this proxy did not issue that request", None, None)
        if consumed:
            return ApprovalStatus(request_id, "used", "the approval was already used once", self.store.read_request(request_id), self.store.read_decision(request_id))
        return approval_status(self.store, request_id, trusted_approvers=self.trusted_approvers, now=now, expected_request_sha256=expected)

    def resume(self, now: datetime | None = None) -> dict[str, list[str]]:
        """Pick up requests a previous run of this proxy left open.

        A request is resumed only when it is intact, signed by this proxy's
        own issuer key, not yet used and not expired.  Anything else in the
        store (an unreadable file, an edited request, a request someone else
        wrote, a used or expired one) is left alone and never honoured: the
        call behind it simply asks a person again.  That is how a damaged
        store fails closed.  Returns ``{"resumed": [...], "ignored": [...]}``
        where ignored entries carry the reason.
        """

        moment = now or utc_now()
        resumed: list[str] = []
        ignored: list[str] = []
        if self.issuer_key is None:
            return {"resumed": resumed, "ignored": ignored}
        latest: dict[str, tuple[datetime, str]] = {}
        for request_id in self.store.request_ids():
            request = self.store.read_request(request_id)
            problems = check_approval_request(request)
            if problems:
                ignored.append(f"{request_id}: {'; '.join(problems)}")
                continue
            ok, why = request_issued_by(request, self.issuer_key.key_id)
            if not ok:
                ignored.append(f"{request_id}: {why}")
                continue
            if request.get("request_id") != request_id:
                ignored.append(f"{request_id}: file name and request id differ")
                continue
            if self.store.is_used(request_id):
                continue
            created = parse_instant(request.get("created_at"))
            expires = parse_instant(request.get("expires_at"))
            if created is None or expires is None or moment >= expires:
                continue
            if created > moment + timedelta(minutes=5):
                ignored.append(f"{request_id}: created in the future")
                continue
            with self._lock:
                self._issued[request_id] = str(request["request_sha256"])
            resumed.append(request_id)
            binding_sha = str(request["call_binding_sha256"])
            if binding_sha not in latest or latest[binding_sha][0] < created:
                latest[binding_sha] = (created, request_id)
        with self._lock:
            for binding_sha, (_, request_id) in latest.items():
                self._by_binding[binding_sha] = request_id
        return {"resumed": resumed, "ignored": ignored}

    def find_or_open(self, binding: Mapping[str, Any], display: Mapping[str, Any], now: datetime) -> tuple[dict[str, Any], bool]:
        """Return the open request for this call binding, creating one if needed.

        Returns ``(request, created)``.  A request that is expired or already
        used is replaced by a fresh one; a denied request stays in force until
        it expires, so repeating a denied call does not ask the person again.
        """

        binding_sha = sha256_json(dict(binding))
        with self._lock:
            existing = self._by_binding.get(binding_sha)
        if existing is not None:
            current = self.status(existing, now)
            if current.status in {"pending", "approved", "denied"} and current.request is not None:
                return dict(current.request), False
        request = build_approval_request(binding, display, created_at=now, ttl_seconds=self.ttl_seconds)
        if self.issuer_key is not None:
            request = sign_approval_request(request, self.issuer_key)
        self.store.write_request(request)
        with self._lock:
            self._issued[request["request_id"]] = request["request_sha256"]
            self._by_binding[binding_sha] = request["request_id"]
        return request, True

    def consume(self, request_id: str, payload: Mapping[str, Any]) -> bool:
        with self._lock:
            if request_id in self._consumed:
                return False
            self._consumed.add(request_id)
        return self.store.mark_used(request_id, payload)


__all__ = [
    "APPROVAL_DECISIONS",
    "APPROVAL_DECISION_CONTRACT",
    "APPROVAL_DECISION_KIND",
    "APPROVAL_REQUEST_CONTRACT",
    "APPROVAL_REQUEST_KIND",
    "ApprovalGate",
    "ApprovalStatus",
    "ApprovalStore",
    "CALL_BINDING_KEYS",
    "DEFAULT_APPROVAL_TTL_SECONDS",
    "DEFAULT_APPROVAL_WAIT_SECONDS",
    "MCPApprovalError",
    "approval_status",
    "approver_key_paths",
    "build_approval_decision",
    "build_approval_request",
    "call_binding",
    "check_approval_request",
    "generate_approver_key",
    "load_approver_key",
    "parse_instant",
    "parse_trusted_approvers",
    "request_issued_by",
    "sign_approval_request",
    "validate_approver_id",
    "verify_approval_decision",
]
