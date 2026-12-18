"""Ed25519 signatures for AiNIR receipts.

A receipt that is only self-hashed proves that nobody changed it *by
accident*: anyone who edits a receipt can recompute its hashes.  A signature
binds the receipt to a key the editor does not hold, so an edited or forged
receipt fails verification.

Design choices:

* **Ed25519** (RFC 8032) through the PyCA ``cryptography`` package.  The
  standard library has no public-key signatures and AiNIR does not ship its
  own cryptography.
* **Domain separation.**  The signed message is canonical JSON naming the
  signature scheme, the artifact kind and the artifact digest, so a signature
  made for one artifact kind can never be replayed as a signature for another.
* **The public key travels with the signature** so that integrity can be
  checked anywhere.  Integrity alone does not say *who* signed: whoever forges
  a receipt can sign it with their own key.  Callers that need provenance pin
  the expected key with ``trusted_keys`` and get ``key_trusted: true`` only for
  those keys.
"""
from __future__ import annotations

import base64
from dataclasses import dataclass
import hashlib
import os
from pathlib import Path
import re
from typing import Any, Iterable, Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from .winacl import make_private
from .canonical import canonical_json

SIGNATURE_SCHEME = "ainir.signature.ed25519.v1"
SIGNATURE_ALGORITHM = "ed25519"
SIGNATURE_BLOCK_KEYS = frozenset({"scheme", "algorithm", "key_id", "public_key", "artifact_kind", "signed_sha256", "signature"})
DEFAULT_PRIVATE_KEY_NAME = "ainir_signing_key.pem"
DEFAULT_PUBLIC_KEY_NAME = "ainir_signing_key.pub.pem"

_SHA256_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_KEY_ID_RE = re.compile(r"^ed25519:[0-9a-f]{32}$")


class SigningError(ValueError):
    """Raised when a key cannot be created, loaded or used."""


@dataclass(frozen=True)
class SigningKey:
    private_key: Ed25519PrivateKey
    path: str | None = None

    @property
    def public_key(self) -> Ed25519PublicKey:
        return self.private_key.public_key()

    @property
    def public_key_b64(self) -> str:
        return public_key_to_b64(self.public_key)

    @property
    def key_id(self) -> str:
        return key_id_for(self.public_key)


def _raw_public_bytes(public_key: Ed25519PublicKey) -> bytes:
    return public_key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def public_key_to_b64(public_key: Ed25519PublicKey) -> str:
    return base64.b64encode(_raw_public_bytes(public_key)).decode("ascii")


def key_id_for(public_key: Ed25519PublicKey) -> str:
    return "ed25519:" + hashlib.sha256(_raw_public_bytes(public_key)).hexdigest()[:32]


def public_key_from_b64(value: str) -> Ed25519PublicKey:
    try:
        raw = base64.b64decode(value.encode("ascii"), validate=True)
        if len(raw) != 32:
            raise ValueError("Ed25519 public keys are 32 bytes")
        return Ed25519PublicKey.from_public_bytes(raw)
    except (ValueError, TypeError, UnicodeEncodeError) as exc:
        raise SigningError(f"invalid Ed25519 public key: {exc}") from exc


def generate_signing_key(directory: str | Path, *, overwrite: bool = False) -> dict[str, str]:
    """Create a private key (owner-only permissions) and its public key.

    The private key is stored unencrypted, like an SSH key without a
    passphrase: protect the file, or keep it on a host you control.
    """

    target = Path(directory)
    target.mkdir(parents=True, exist_ok=True)
    private_path = target / DEFAULT_PRIVATE_KEY_NAME
    public_path = target / DEFAULT_PUBLIC_KEY_NAME
    if not overwrite and (private_path.exists() or public_path.exists()):
        raise SigningError(f"refusing to overwrite an existing key in {target}")
    key = Ed25519PrivateKey.generate()
    private_bytes = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC
    fd = os.open(private_path, flags, 0o600)
    try:
        os.write(fd, private_bytes)
    finally:
        os.close(fd)
    try:
        os.chmod(private_path, 0o600)
    except OSError:  # pragma: no cover - best effort on filesystems without modes
        pass
    make_private(private_path)
    public_path.write_bytes(
        key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    )
    return {
        "private_key_path": str(private_path),
        "public_key_path": str(public_path),
        "key_id": key_id_for(key.public_key()),
        "public_key": public_key_to_b64(key.public_key()),
    }


def load_signing_key(path: str | Path) -> SigningKey:
    source = Path(path)
    try:
        data = source.read_bytes()
    except OSError as exc:
        raise SigningError(f"cannot read signing key {source}: {exc}") from exc
    try:
        key = serialization.load_pem_private_key(data, password=None)
    except (ValueError, TypeError) as exc:
        raise SigningError(f"{source} is not an unencrypted PEM private key: {exc}") from exc
    if not isinstance(key, Ed25519PrivateKey):
        raise SigningError(f"{source} is not an Ed25519 private key")
    return SigningKey(key, str(source))


def load_or_create_signing_key(path: str | Path) -> tuple[SigningKey, bool]:
    """Load ``path``; create a new key pair there first if it does not exist."""

    source = Path(path)
    if source.exists():
        return load_signing_key(source), False
    source.parent.mkdir(parents=True, exist_ok=True)
    key = Ed25519PrivateKey.generate()
    fd = os.open(source, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        os.write(fd, key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    finally:
        os.close(fd)
    make_private(source)
    public_path = source.with_name(source.stem + ".pub.pem")
    if not public_path.exists():
        public_path.write_bytes(key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo))
    return SigningKey(key, str(source)), True


def load_public_key(value: str | Path) -> Ed25519PublicKey:
    """Load a trusted public key from a PEM file, a private key file, or base64."""

    text = str(value)
    candidate = Path(text)
    if candidate.is_file():
        data = candidate.read_bytes()
        if b"PRIVATE KEY" in data:
            return load_signing_key(candidate).public_key
        try:
            key = serialization.load_pem_public_key(data)
        except ValueError:
            return public_key_from_b64(data.decode("ascii", "replace").strip())
        if not isinstance(key, Ed25519PublicKey):
            raise SigningError(f"{candidate} is not an Ed25519 public key")
        return key
    return public_key_from_b64(text.strip())


def trusted_key_ids(keys: Iterable[str | Path] | None) -> set[str]:
    return {key_id_for(load_public_key(item)) for item in keys or []}


def _signing_message(artifact_kind: str, digest: str) -> bytes:
    return canonical_json({"scheme": SIGNATURE_SCHEME, "artifact_kind": artifact_kind, "sha256": digest}).encode("utf-8")


def sign_digest(key: SigningKey, *, artifact_kind: str, digest: str) -> dict[str, str]:
    if not isinstance(digest, str) or not _SHA256_RE.fullmatch(digest):
        raise SigningError("can only sign a sha256:<64 hex> digest")
    signature = key.private_key.sign(_signing_message(artifact_kind, digest))
    return {
        "scheme": SIGNATURE_SCHEME,
        "algorithm": SIGNATURE_ALGORITHM,
        "key_id": key.key_id,
        "public_key": key.public_key_b64,
        "artifact_kind": artifact_kind,
        "signed_sha256": digest,
        "signature": base64.b64encode(signature).decode("ascii"),
    }


def verify_signature_block(
    block: Any,
    *,
    artifact_kind: str,
    digest: str,
    trusted_keys: set[str] | None = None,
) -> dict[str, Any]:
    """Check one signature block against the digest the caller recomputed.

    Returns ``{"status": "valid"|"invalid", "reason", "key_id", "key_trusted"}``.
    ``key_trusted`` is ``None`` when no trusted keys were supplied.
    """

    def result(status: str, reason: str | None, key_id: Any = None, trusted: bool | None = None) -> dict[str, Any]:
        return {"status": status, "reason": reason, "key_id": key_id if isinstance(key_id, str) else None, "key_trusted": trusted}

    if not isinstance(block, Mapping):
        return result("invalid", "signature block is not an object")
    unknown = sorted(set(block) - SIGNATURE_BLOCK_KEYS)
    if unknown:
        return result("invalid", f"unknown signature fields {unknown}", block.get("key_id"))
    if block.get("scheme") != SIGNATURE_SCHEME or block.get("algorithm") != SIGNATURE_ALGORITHM:
        return result("invalid", "unsupported signature scheme", block.get("key_id"))
    if block.get("artifact_kind") != artifact_kind:
        return result("invalid", f"signature was made for {block.get('artifact_kind')!r}, not {artifact_kind!r}", block.get("key_id"))
    if block.get("signed_sha256") != digest:
        return result("invalid", "artifact content does not match the signed digest", block.get("key_id"))
    try:
        public_key = public_key_from_b64(str(block.get("public_key")))
    except SigningError as exc:
        return result("invalid", str(exc), block.get("key_id"))
    actual_key_id = key_id_for(public_key)
    if block.get("key_id") != actual_key_id or not _KEY_ID_RE.fullmatch(actual_key_id):
        return result("invalid", "key_id does not match the embedded public key", block.get("key_id"))
    try:
        signature = base64.b64decode(str(block.get("signature")).encode("ascii"), validate=True)
        public_key.verify(signature, _signing_message(artifact_kind, digest))
    except (InvalidSignature, ValueError, TypeError, UnicodeEncodeError):
        return result("invalid", "signature does not verify", actual_key_id)
    trusted = None if trusted_keys is None else actual_key_id in trusted_keys
    if trusted is False:
        return result("invalid", "signature is valid but the signing key is not trusted", actual_key_id, False)
    return result("valid", None, actual_key_id, trusted)


__all__ = [
    "DEFAULT_PRIVATE_KEY_NAME",
    "DEFAULT_PUBLIC_KEY_NAME",
    "SIGNATURE_SCHEME",
    "SigningError",
    "SigningKey",
    "generate_signing_key",
    "key_id_for",
    "load_or_create_signing_key",
    "load_public_key",
    "load_signing_key",
    "sign_digest",
    "trusted_key_ids",
    "verify_signature_block",
]
