"""Ed25519 signatures on TrustReceipts.

A self-hash only proves that nobody changed a receipt by accident: whoever
edits it can recompute the hash.  These tests pin what a signature adds: an
edit of any byte, including fields outside the stable projection, fails; a
receipt signed by a key other than the pinned one fails; and unsigned
receipts still verify, marked as unsigned, unless a signature is required.
"""

from __future__ import annotations

import json
from pathlib import Path
import stat
import subprocess
import sys

import jsonschema
import pytest

from ainir.execution_context import TrustedExecutionContext
from ainir.resources import read_schema_text
from ainir.signing import (
    SigningError,
    generate_signing_key,
    key_id_for,
    load_or_create_signing_key,
    load_public_key,
    load_signing_key,
    sign_digest,
    trusted_key_ids,
    verify_signature_block,
)
from ainir.trust_receipt_store import (
    issue_trust_receipt,
    receipt_signature_path,
    sign_trust_receipt_file,
    verify_trust_receipt_artifact,
)

ROOT = Path(__file__).resolve().parents[1]
SAFE_DRAFT = ROOT / "examples" / "create_user_outbox_safe" / "draft.yaml"
DIGEST = "sha256:" + "ab" * 32


def _cli(*args: str, cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, "-m", "ainir", *args], cwd=cwd, capture_output=True, text=True)


@pytest.fixture()
def key_dir(tmp_path: Path) -> Path:
    generate_signing_key(tmp_path / "keys")
    return tmp_path / "keys"


@pytest.fixture()
def signed_receipt(tmp_path: Path, key_dir: Path) -> Path:
    context = TrustedExecutionContext.from_environment(None, source="test", purpose="trust_receipt_issue")
    issued = issue_trust_receipt(SAFE_DRAFT, tmp_path / "receipts", context, signing_key=load_signing_key(key_dir / "ainir_signing_key.pem"))
    assert issued.signature_path is not None
    return Path(issued.receipt_path)


def _pub(key_dir: Path) -> str:
    return str(key_dir / "ainir_signing_key.pub.pem")


# -- signing primitives ------------------------------------------------------


def test_generated_private_key_is_owner_only_and_not_overwritten(key_dir: Path) -> None:
    private = key_dir / "ainir_signing_key.pem"
    if sys.platform != "win32":
        assert stat.S_IMODE(private.stat().st_mode) == 0o600
    with pytest.raises(SigningError):
        generate_signing_key(key_dir)
    key, created = load_or_create_signing_key(private)
    assert created is False
    assert key.key_id == key_id_for(load_public_key(_pub(key_dir)))


def test_signature_is_bound_to_digest_kind_and_key(key_dir: Path, tmp_path: Path) -> None:
    key = load_signing_key(key_dir / "ainir_signing_key.pem")
    block = sign_digest(key, artifact_kind="AiNIRTrustReceipt", digest=DIGEST)
    assert verify_signature_block(block, artifact_kind="AiNIRTrustReceipt", digest=DIGEST)["status"] == "valid"
    # another artifact
    assert verify_signature_block(block, artifact_kind="AiNIRTrustReceipt", digest="sha256:" + "cd" * 32)["status"] == "invalid"
    # replayed as a signature for another artifact kind (domain separation)
    assert verify_signature_block(block, artifact_kind="AiNIRMCPCallReceipt", digest=DIGEST)["status"] == "invalid"
    # swapping in another public key does not make a signature valid
    other, _ = load_or_create_signing_key(tmp_path / "other" / "k.pem")
    forged = dict(block, public_key=other.public_key_b64, key_id=other.key_id)
    assert verify_signature_block(forged, artifact_kind="AiNIRTrustReceipt", digest=DIGEST)["status"] == "invalid"
    # a valid signature by an unpinned key is not trusted
    trusted = trusted_key_ids([other.public_key_b64])
    result = verify_signature_block(block, artifact_kind="AiNIRTrustReceipt", digest=DIGEST, trusted_keys=trusted)
    assert result["status"] == "invalid" and result["key_trusted"] is False


# -- TrustReceipt signatures -------------------------------------------------


def test_signed_receipt_verifies_and_sidecar_matches_schema(signed_receipt: Path, key_dir: Path) -> None:
    report = verify_trust_receipt_artifact(signed_receipt, trusted_keys=trusted_key_ids([_pub(key_dir)]), require_signature=True)
    assert report.overall_status == "passed", report.as_dict()
    assert report.signature["status"] == "valid" and report.signature["key_trusted"] is True
    sidecar = json.loads(receipt_signature_path(signed_receipt).read_text(encoding="utf-8"))
    jsonschema.validate(sidecar, json.loads(read_schema_text("receipt_signature.schema.json")))


def test_edit_outside_the_stable_projection_is_caught_only_by_the_signature(signed_receipt: Path) -> None:
    receipt = json.loads(signed_receipt.read_text(encoding="utf-8"))
    receipt["generated_at"] = "2020-01-01T00:00:00Z"
    signed_receipt.write_text(json.dumps(receipt, indent=2), encoding="utf-8")
    report = verify_trust_receipt_artifact(signed_receipt)
    failed = {check["check"] for check in report.checks if check["status"] != "passed"}
    assert failed == {"receipt_signature"}
    assert report.overall_status == "failed"


def test_receipt_signed_by_another_key_fails_when_key_is_pinned(signed_receipt: Path, tmp_path: Path) -> None:
    other, _ = load_or_create_signing_key(tmp_path / "attacker" / "k.pem")
    sign_trust_receipt_file(signed_receipt, other)  # re-sign with the attacker's key
    assert verify_trust_receipt_artifact(signed_receipt).overall_status == "passed"  # integrity only
    pinned = trusted_key_ids([str(tmp_path / "keys" / "ainir_signing_key.pub.pem")])
    report = verify_trust_receipt_artifact(signed_receipt, trusted_keys=pinned)
    assert report.overall_status == "failed"
    assert report.signature["key_trusted"] is False


def test_signature_sidecar_for_another_receipt_is_refused(signed_receipt: Path) -> None:
    sidecar = receipt_signature_path(signed_receipt)
    data = json.loads(sidecar.read_text(encoding="utf-8"))
    data["receipt_id"] = "ainir.trust.receipt.00000000000000000000"
    sidecar.write_text(json.dumps(data), encoding="utf-8")
    assert verify_trust_receipt_artifact(signed_receipt).overall_status == "failed"


def test_unsigned_receipts_stay_verifiable_and_are_marked(tmp_path: Path) -> None:
    context = TrustedExecutionContext.from_environment(None, source="test", purpose="trust_receipt_issue")
    issued = issue_trust_receipt(SAFE_DRAFT, tmp_path / "receipts", context)
    assert issued.signature_path is None and "signature_path" not in issued.as_dict()
    report = verify_trust_receipt_artifact(issued.receipt_path)
    assert report.overall_status == "passed"
    assert report.signature["status"] == "unsigned"
    assert verify_trust_receipt_artifact(issued.receipt_path, require_signature=True).overall_status == "failed"


def test_cli_keys_sign_and_verify_outside_repository(tmp_path: Path) -> None:
    work = tmp_path / "elsewhere"
    work.mkdir()
    keys = _cli("keys", "generate", "--out", str(work / "keys"), "--json", cwd=work)
    assert keys.returncode == 0, keys.stderr
    key_info = json.loads(keys.stdout)
    issued = _cli("receipt", "issue", str(SAFE_DRAFT), "--out-dir", str(work / "r"), "--signing-key", key_info["private_key_path"], "--json", cwd=work)
    assert issued.returncode == 0, issued.stderr
    receipt_path = json.loads(issued.stdout)["receipt_path"]
    verified = _cli("receipt", "verify", receipt_path, "--trusted-key", key_info["public_key_path"], "--require-signature", cwd=work)
    assert verified.returncode == 0, verified.stdout + verified.stderr
    assert "signature: valid" in verified.stdout and "trusted" in verified.stdout
