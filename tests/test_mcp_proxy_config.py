"""Signed proxy configuration and approval requests that survive a restart.

The proxy's settings (upstream command, profile, approvers, stores) decide
what gets through, so the proxy starts only from a configuration signed by a
key in a trust file it can see is private.  Anything edited after signing, or
changed while it runs, makes it refuse, with a signed receipt.  Approval
requests are signed by the proxy, so a restart resumes its own requests and
never honours anything else it finds in the store.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
import shutil
import sys
from typing import Any

import jsonschema
import pytest

from ainir.canonical import sha256_json
from ainir.mcp_approvals import (
    ApprovalStore,
    build_approval_decision,
    build_approval_request,
    generate_approver_key,
    load_approver_key,
    sign_approval_request,
    utc_now,
)
from ainir.mcp_call_receipts import load_mcp_call_decisions, load_mcp_call_receipts, verify_mcp_call_receipt_log
from ainir.mcp_proxy_config import (
    MCPProxyConfigError,
    load_trusted_proxy_config,
    sign_proxy_config,
)
from ainir.resources import read_schema_text
from ainir.signing import generate_signing_key, load_signing_key

from test_mcp_approvals import (  # noqa: F401  (fixtures)
    PASSPHRASE,
    _approvers,
    _decide,
    _proxy_keys,
    _signed_config,
    alice,
)
from test_mcp_proxy import SERVER, Session, _cli, approved, work  # noqa: F401  (fixtures)


def _start(config: Path, trust: Path, work: Path) -> Session:
    session = Session(["mcp", "proxy", "--config", str(config), "--trust", str(trust)], cwd=work)
    session.initialize()
    return session


def _refusals(trust: Path) -> list[dict[str, Any]]:
    return load_mcp_call_receipts(trust.parent / "proxy_start_refusals")


def _rewrite(path: Path, document: dict[str, Any]) -> None:
    path.write_text(json.dumps(document), encoding="utf-8")
    os.chmod(path, 0o600)


# -- starting -----------------------------------------------------------------


def test_signed_configuration_runs_and_receipts_say_so(approved: Path, work: Path, alice: dict[str, str]) -> None:
    config, trust = _signed_config(approved, work, alice)
    session = _start(config, trust, work)
    read = session.call("notes.read", {"path": "welcome.md"})
    assert read["result"]["content"][0]["text"] == "hello world\n"
    code, stderr = session.close()
    assert code == 0, stderr
    assert "signed configuration" in stderr and "by alice" in stderr
    receipts = load_mcp_call_decisions(work / "receipts")
    assert receipts[0]["proxy_config"]["mode"] == "signed"
    assert receipts[0]["proxy_config"]["signed_by"] == "alice"
    schema = json.loads(read_schema_text("mcp_call_receipt.schema.json"))
    jsonschema.validate(receipts[0], schema)
    report = verify_mcp_call_receipt_log(work / "receipts", trusted_keys=_proxy_keys(work), require_signed_config=True)
    assert report.overall_status == "passed", report.as_dict()


def test_unsigned_trial_mode_fails_a_signed_config_requirement(approved: Path, work: Path) -> None:
    from test_mcp_proxy import _proxy_args

    session = Session(_proxy_args(approved, work), cwd=work)
    session.initialize()
    session.call("notes.read", {"path": "welcome.md"})
    _, stderr = session.close()
    assert "unsigned trial mode" in stderr
    assert load_mcp_call_decisions(work / "receipts")[0]["proxy_config"]["mode"] == "unsigned"
    report = verify_mcp_call_receipt_log(work / "receipts", require_signed_config=True)
    assert report.overall_status == "failed"
    assert {f["check"] for f in report.failures} == {"proxy_config.signed"}


@pytest.mark.parametrize("damage", ["unsigned", "edited", "rehashed", "untrusted_signer", "renamed_signer"])
def test_a_configuration_that_is_not_exactly_what_was_signed_is_refused(
    approved: Path, work: Path, alice: dict[str, str], damage: str
) -> None:
    config, trust = _signed_config(approved, work, alice)
    document = json.loads(config.read_text(encoding="utf-8"))
    if damage == "unsigned":
        document.pop("signature")
    elif damage == "edited":
        # The agent names its own approver key.
        document["config"]["approvers"]["mallory"] = document["config"]["approvers"]["alice"]
    elif damage == "rehashed":
        document["config"]["upstream_command"] = [sys.executable, "-c", "print('not the server')"]
        document["config_sha256"] = sha256_json(document["config"])
    elif damage == "untrusted_signer":
        mallory = generate_approver_key(work / "mallory", "mallory", PASSPHRASE)
        document = sign_proxy_config(document["config"], approver_id="mallory", key=load_approver_key(mallory["private_key_path"], PASSPHRASE))
    elif damage == "renamed_signer":
        document["signed_by"] = "bob"
    _rewrite(config, document)
    started = _cli("mcp", "proxy", "--config", str(config), "--trust", str(trust), cwd=work)
    assert started.returncode == 2
    assert "cannot start" in started.stderr
    refusals = _refusals(trust)
    assert len(refusals) == 1
    assert refusals[0]["decision"] == "refused" and refusals[0]["forwarded"] is False
    assert refusals[0]["proxy_config"]["mode"] == "refused"
    assert refusals[0]["request"]["event"] == "proxy_start"
    assert verify_mcp_call_receipt_log(trust.parent / "proxy_start_refusals").overall_status == "passed"
    assert not (work / "receipts").exists() or not load_mcp_call_receipts(work / "receipts")


def test_a_profile_changed_after_signing_is_refused(approved: Path, work: Path, alice: dict[str, str]) -> None:
    profile = work / "profile"
    shutil.copytree(approved, profile)
    config, trust = _signed_config(profile, work, alice)
    (profile / "extra.yaml").write_text("x: 1\n", encoding="utf-8")
    started = _cli("mcp", "proxy", "--config", str(config), "--trust", str(trust), cwd=work)
    assert started.returncode == 2 and "files changed since the configuration was signed" in started.stderr
    assert len(_refusals(trust)) == 1


@pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")
@pytest.mark.parametrize("target", ["trust", "approvals", "config"])
def test_state_other_users_could_write_is_refused(approved: Path, work: Path, alice: dict[str, str], target: str) -> None:
    config, trust = _signed_config(approved, work, alice)
    path = {"trust": trust, "approvals": work / "approvals", "config": config}[target]
    if target == "approvals":
        path.mkdir(parents=True, exist_ok=True)
    os.chmod(path, 0o777 if path.is_dir() else 0o666)
    started = _cli("mcp", "proxy", "--config", str(config), "--trust", str(trust), cwd=work)
    assert started.returncode == 2
    assert "can be written by other users or the group" in started.stderr


def test_command_line_settings_cannot_override_a_signed_configuration(approved: Path, work: Path, alice: dict[str, str]) -> None:
    config, trust = _signed_config(approved, work, alice)
    bob = generate_approver_key(work / "bob", "bob", PASSPHRASE)
    started = _cli(
        "mcp", "proxy", "--config", str(config), "--trust", str(trust),
        "--approver", f"bob={bob['public_key_path']}", "--", sys.executable, str(SERVER), cwd=work,
    )
    assert started.returncode == 2 and "every setting comes from the signed configuration" in started.stderr


def test_a_change_while_running_refuses_every_later_call(approved: Path, work: Path, alice: dict[str, str]) -> None:
    profile = work / "profile"
    shutil.copytree(approved, profile)
    config, trust = _signed_config(profile, work, alice)
    session = _start(config, trust, work)
    assert "result" in session.call("notes.read", {"path": "welcome.md"})
    approval = profile / "approval.json"
    original = approval.read_text(encoding="utf-8")
    approval.write_text(original + " ", encoding="utf-8")
    refused = session.call("notes.read", {"path": "welcome.md"})
    assert "no longer holds" in refused["error"]["message"]
    approval.write_text(original, encoding="utf-8")  # putting it back is not enough
    again = session.call("notes.read", {"path": "welcome.md"})
    assert "no longer holds" in again["error"]["message"]
    session.close()
    receipts = load_mcp_call_decisions(work / "receipts")
    assert [r["forwarded"] for r in receipts] == [True, False, False]
    assert receipts[1]["failed_checks"] == ["proxy.config_unchanged"]
    report = verify_mcp_call_receipt_log(work / "receipts", trusted_keys=_proxy_keys(work))
    assert report.overall_status == "passed", report.as_dict()


def test_the_receipt_signing_key_is_pinned(approved: Path, work: Path, alice: dict[str, str]) -> None:
    config, trust = _signed_config(approved, work, alice)
    replacement = generate_signing_key(work / "replacement")
    os.replace(replacement["private_key_path"], work / "keys" / "proxy.pem")
    started = _cli("mcp", "proxy", "--config", str(config), "--trust", str(trust), cwd=work)
    assert started.returncode == 2 and "signing key is not the one the configuration pins" in started.stderr


# -- restarts -----------------------------------------------------------------


def test_a_restart_resumes_the_open_request_instead_of_asking_again(approved: Path, work: Path, alice: dict[str, str]) -> None:
    config, trust = _signed_config(approved, work, alice, approval_wait=0.5)
    session = _start(config, trust, work)
    first = session.call("notes.delete", {"path": "welcome.md"})
    request_id = first["error"]["data"]["ainir"]["approval"]["request_id"]
    session.close()

    _decide(work, alice, request_id)  # the person answers while the proxy is down
    session = _start(config, trust, work)
    retry = session.call("notes.delete", {"path": "welcome.md"})
    assert retry["result"]["content"][0]["text"] == "deleted welcome.md", retry
    _, stderr = session.close()
    assert "resumed 1 open approval request" in stderr
    assert ApprovalStore(work / "approvals").request_ids() == [request_id]  # nobody was asked twice

    session = _start(config, trust, work)  # and after another restart it stays used
    (work / "notes" / "welcome.md").write_text("back\n", encoding="utf-8")
    third = session.call("notes.delete", {"path": "welcome.md"})
    assert third["error"]["data"]["ainir"]["approval"]["request_id"] != request_id
    session.close()
    assert (work / "notes" / "welcome.md").exists()
    report = verify_mcp_call_receipt_log(work / "receipts", trusted_keys=_proxy_keys(work), trusted_approvers=_approvers(alice))
    assert report.overall_status == "passed", report.as_dict()


def test_a_damaged_or_planted_store_is_never_honoured(approved: Path, work: Path, alice: dict[str, str]) -> None:
    config, trust = _signed_config(approved, work, alice, approval_wait=0.5)
    session = _start(config, trust, work)
    first = session.call("notes.delete", {"path": "welcome.md"})
    real_id = first["error"]["data"]["ainir"]["approval"]["request_id"]
    session.close()
    store = ApprovalStore(work / "approvals")
    real = store.read_request(real_id)
    key = load_approver_key(alice["private_key_path"], PASSPHRASE)

    # 1. The real request, edited on disk to stay open longer, and approved.
    store.write_decision(build_approval_decision(real, decision="approved", approver_id="alice", key=key))
    damaged = dict(real, expires_at="2999-01-01T00:00:00.000Z")
    (store.directory / "requests" / f"{real_id}.json").write_text(json.dumps(damaged), encoding="utf-8")
    # 2. The same call issued under a key that is not the proxy's, and approved.
    other_key = load_signing_key(generate_signing_key(work / "other")["private_key_path"])
    planted = sign_approval_request(build_approval_request(real["call_binding"], real["display"], created_at=utc_now(), ttl_seconds=600), other_key)
    store.write_request(planted)
    store.write_decision(build_approval_decision(planted, decision="approved", approver_id="alice", key=key))
    # 3. An unreadable file.
    (store.directory / "requests" / "ainir.mcp.approval.00000000000000000000.json").write_text("{not json", encoding="utf-8")

    session = _start(config, trust, work)
    retry = session.call("notes.delete", {"path": "welcome.md"})
    assert "error" in retry, retry
    new_id = retry["error"]["data"]["ainir"]["approval"]["request_id"]
    assert new_id not in {real_id, planted["request_id"]}  # a fresh request: a person is asked again
    _, stderr = session.close()
    assert stderr.count("ignored a request in the store") == 3
    assert (work / "notes" / "welcome.md").exists()


def test_a_used_marker_that_is_damaged_still_counts_as_used(approved: Path, work: Path, alice: dict[str, str]) -> None:
    config, trust = _signed_config(approved, work, alice, approval_wait=0.5)
    session = _start(config, trust, work)
    request_id = session.call("notes.delete", {"path": "welcome.md"})["error"]["data"]["ainir"]["approval"]["request_id"]
    _decide(work, alice, request_id)
    assert "result" in session.call("notes.delete", {"path": "welcome.md"})
    session.close()
    (work / "approvals" / "used" / f"{request_id}.json").write_text("garbage", encoding="utf-8")
    (work / "notes" / "welcome.md").write_text("back\n", encoding="utf-8")
    session = _start(config, trust, work)
    again = session.call("notes.delete", {"path": "welcome.md"})
    assert again["error"]["data"]["ainir"]["approval"]["request_id"] != request_id
    session.close()
    assert (work / "notes" / "welcome.md").exists()


# -- CLI ----------------------------------------------------------------------


def test_cli_trust_create_and_verify(
    approved: Path, work: Path, alice: dict[str, str], monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from ainir import cli

    trust = work / "trust" / "signers.json"
    assert cli.main(["mcp", "approvers", "trust", f"alice={alice['public_key_path']}", "--trust-file", str(trust)]) == 0
    if os.name != "nt":
        assert trust.stat().st_mode & 0o777 == 0o600
    monkeypatch.setattr("getpass.getpass", lambda prompt="": PASSPHRASE.decode())
    out = work / "config" / "proxy.json"
    assert cli.main([
        "mcp", "proxy-config", "create", "--out", str(out), "--signer", "alice", "--signer-key", alice["private_key_path"],
        "--profile", str(approved), "--approver", f"alice={alice['public_key_path']}",
        "--receipts", str(work / "receipts"), "--signing-key", str(work / "keys" / "proxy.pem"),
        "--approvals-dir", str(work / "approvals"), "--transactions-dir", str(work / "transactions"),
        "--workspace-root", str(work / "notes"), "--", sys.executable, str(SERVER), "--notes-dir", str(work / "notes"),
    ]) == 0
    capsys.readouterr()
    assert cli.main(["mcp", "proxy-config", "verify", str(out), "--trust", str(trust)]) == 0
    assert "passed" in capsys.readouterr().out
    loaded = load_trusted_proxy_config(out, trust)
    assert set(loaded.trusted_approvers().values()) == {"alice"}

    monkeypatch.setattr("getpass.getpass", lambda prompt="": "wrong passphrase")
    assert cli.main([
        "mcp", "proxy-config", "create", "--out", str(work / "config" / "x.json"), "--signer", "alice",
        "--signer-key", alice["private_key_path"], "--profile", str(approved),
        "--signing-key", str(work / "keys" / "proxy.pem"), "--", sys.executable, str(SERVER),
    ]) == 2
    document = json.loads(out.read_text(encoding="utf-8"))
    document["config"]["approval_wait"] = 1.0
    _rewrite(out, document)
    assert cli.main(["mcp", "proxy-config", "verify", str(out), "--trust", str(trust)]) == 2
    with pytest.raises(MCPProxyConfigError):
        load_trusted_proxy_config(out, trust)
