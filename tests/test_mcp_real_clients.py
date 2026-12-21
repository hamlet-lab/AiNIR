"""``ainir mcp proxy`` driven by the official MCP SDK clients, against real servers.

The other proxy tests speak JSON-RPC lines by hand.  These use the client
libraries desktop apps and agents are built on, so they catch what a
hand-written client would not (they found that 2026-07-28 clients, which
send no ``initialize``, were refused on every call):

* the Python SDK (``mcp``) in both connection modes it offers: ``legacy``
  (initialize handshake) and ``auto`` (the 2026-07-28 stateless protocol
  when the server offers it), over stdio and over Streamable HTTP;
* a server built on the same SDK, served over Streamable HTTP, with the
  proxy in front of it and a credential header it requires;
* the TypeScript SDK client and the reference filesystem server
  (``@modelcontextprotocol/server-filesystem``), when Node and those
  packages are installed (``npm ci``).

Each test covers listing tools, an allowed call, refused calls, the
approval wait (a person approves, the identical retry goes through once) and
the signed receipts.  The tests are skipped when the SDKs are missing,
unless ``AINIR_REQUIRE_REAL_CLIENTS=1`` (set in CI), which turns a missing
SDK into a failure so the job cannot pass by skipping.
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from ainir.mcp_approvals import ApprovalStore, build_approval_decision, generate_approver_key, load_approver_key, parse_trusted_approvers
from ainir.mcp_call_receipts import load_mcp_call_decisions, load_mcp_call_receipts, verify_mcp_call_receipt_log
from ainir.mcp_proxy_config import add_trusted_signer, build_proxy_config, sign_proxy_config, write_proxy_config
from ainir.signing import load_or_create_signing_key, trusted_key_ids

ROOT = Path(__file__).resolve().parents[1]
TOOLS_LIST = ROOT / "examples" / "mcp_profile_draft" / "tools_list.json"
DECISIONS = ROOT / "examples" / "mcp_profile_draft" / "decisions.yaml"
STDIO_SERVER = ROOT / "examples" / "mcp_proxy" / "notes_server.py"
HTTP_SERVER = ROOT / "tests" / "support" / "sdk_notes_server.py"
TS_CLIENT = ROOT / "tests" / "support" / "ts_client.mjs"
NODE_MODULES = ROOT / "node_modules"
FS_SERVER = NODE_MODULES / "@modelcontextprotocol" / "server-filesystem" / "dist" / "index.js"
REQUIRE = os.environ.get("AINIR_REQUIRE_REAL_CLIENTS") == "1"
PASSPHRASE = b"correct horse battery"
TIMEOUT = 60

try:  # pragma: no cover - which branch runs depends on the environment
    import anyio
    import uvicorn  # noqa: F401  (the HTTP test server needs it)
    from mcp import Client, MCPError
    from mcp.client.stdio import StdioServerParameters

    HAVE_SDK = True
except ImportError:  # pragma: no cover
    HAVE_SDK = False

if not HAVE_SDK:
    if REQUIRE:
        raise RuntimeError("AINIR_REQUIRE_REAL_CLIENTS=1 but the MCP Python SDK (mcp, uvicorn) is not installed")
    pytest.skip("the MCP Python SDK is not installed (pip install mcp)", allow_module_level=True)


def _need_node() -> None:
    have = shutil.which("node") is not None and FS_SERVER.is_file() and (NODE_MODULES / "@modelcontextprotocol" / "sdk").is_dir()
    if not have:
        if REQUIRE:
            pytest.fail("AINIR_REQUIRE_REAL_CLIENTS=1 but node or the npm packages are missing (run npm ci)")
        pytest.skip("node and the MCP npm packages are not installed (npm ci)")


# -- helpers ---------------------------------------------------------------------


def _cli(*args: str, cwd: Path) -> subprocess.CompletedProcess[str]:
    return subprocess.run([sys.executable, "-m", "ainir", *args], cwd=cwd, capture_output=True, text=True)


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _wait_port(port: int, process: subprocess.Popen[Any]) -> None:
    deadline = time.monotonic() + TIMEOUT
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise AssertionError(f"process exited early: {process.stderr.read() if process.stderr else ''}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.1)
    raise AssertionError(f"nothing listened on port {port}")


def _stop(process: subprocess.Popen[Any]) -> str:
    process.terminate()
    try:
        _, err = process.communicate(timeout=10)
    except subprocess.TimeoutExpired:
        process.kill()
        _, err = process.communicate()
    return err or ""


def _approve_profile(base: Path, origin: str, tools_list: Path = TOOLS_LIST, decisions: Path | None = DECISIONS) -> Path:
    draft = _cli(
        "mcp", "draft", str(tools_list), "--out", str(base / "draft"),
        "--profile-id", "example.notes.v1", "--server-id", "mcp.server.notes.example", "--server-origin", origin,
        cwd=base,
    )
    assert draft.returncode == 0, draft.stdout + draft.stderr
    args = ["mcp", "approve", str(base / "draft"), "--reviewer", "human.alice", "--out", str(base / "approved")]
    if decisions is not None:
        args += ["--decisions", str(decisions)]
    approve = _cli(*args, cwd=base)
    assert approve.returncode == 0, approve.stdout + approve.stderr
    return base / "approved"


@pytest.fixture()
def work(tmp_path: Path) -> Path:
    (tmp_path / "notes").mkdir()
    (tmp_path / "notes" / "welcome.md").write_text("hello world\n", encoding="utf-8")
    return tmp_path


@pytest.fixture()
def alice(work: Path) -> dict[str, str]:
    return generate_approver_key(work / "approvers", "alice", PASSPHRASE)


def _signed_config(work: Path, alice: dict[str, str], approved: Path, **transport: Any) -> tuple[Path, Path]:
    trust = work / "trust" / "trusted_config_signers.json"
    add_trusted_signer(trust, "alice", alice["public_key_path"])
    receipt_key, _ = load_or_create_signing_key(work / "keys" / "proxy.pem")
    config = build_proxy_config(
        profile_dir=approved,
        receipts_dir=work / "receipts",
        signing_key=receipt_key,
        approvers={"alice": alice["public_key_path"]},
        approvals_dir=work / "approvals",
        transactions_dir=work / "transactions",
        workspace_root=work / "notes",
        approval_wait=1.0,
        approval_ttl=600,
        **transport,
    )
    document = sign_proxy_config(config, approver_id="alice", key=load_approver_key(alice["private_key_path"], PASSPHRASE))
    return write_proxy_config(work / "config" / "proxy.json", document), trust


def _decide_all(work: Path, alice: dict[str, str]) -> list[str]:
    store = ApprovalStore(work / "approvals")
    key = load_approver_key(alice["private_key_path"], PASSPHRASE)
    decided = []
    for request_id in store.request_ids():
        if store.read_decision(request_id) is None:
            store.write_decision(build_approval_decision(store.read_request(request_id), decision="approved", approver_id="alice", key=key))
            decided.append(request_id)
    return decided


def _verify_receipts(work: Path, alice: dict[str, str] | None) -> list[dict[str, Any]]:
    approvers = parse_trusted_approvers([f"alice={alice['public_key_path']}"]) if alice else None
    report = verify_mcp_call_receipt_log(
        work / "receipts", trusted_keys=trusted_key_ids([str(work / "keys" / "proxy.pub.pem")]), trusted_approvers=approvers
    )
    assert report.overall_status == "passed", report.as_dict()
    return load_mcp_call_decisions(work / "receipts")


async def _scenario(target: Any, mode: str, work: Path, alice: dict[str, str] | None) -> dict[str, Any]:
    """List, allowed call, refused calls, and (with an approver) wait, approve, retry."""

    seen: dict[str, Any] = {}
    async with Client(target, mode=mode, read_timeout_seconds=TIMEOUT) as client:
        tools = await client.list_tools()
        seen["tools"] = sorted(tool.name for tool in tools.tools)
        read = await client.call_tool("notes.read", {"path": "welcome.md"})
        seen["read"] = read.content[0].text  # type: ignore[union-attr]
        with pytest.raises(MCPError) as escape:
            await client.call_tool("notes.read", {"path": "../../etc/passwd"})
        seen["escape"] = escape.value.data["ainir"]["decision"]
        with pytest.raises(MCPError) as unknown:
            await client.call_tool("shell.exec", {"cmd": "rm -rf /"})
        seen["unknown"] = unknown.value.data["ainir"]["decision"]
        with pytest.raises(MCPError) as waited:
            await client.call_tool("notes.delete", {"path": "welcome.md"})
        ainir = waited.value.data["ainir"]
        seen["delete_first"] = ainir["decision"]
        seen["delete_approval"] = (ainir.get("approval") or {}).get("status")
        assert (work / "notes" / "welcome.md").exists()
        if alice is not None:
            assert _decide_all(work, alice) == [ainir["approval"]["request_id"]]
            retry = await client.call_tool("notes.delete", {"path": "welcome.md"})
            seen["delete_retry"] = retry.content[0].text  # type: ignore[union-attr]
            (work / "notes" / "welcome.md").write_text("back\n", encoding="utf-8")
            with pytest.raises(MCPError) as again:
                await client.call_tool("notes.delete", {"path": "welcome.md"})
            seen["delete_again"] = again.value.data["ainir"]["approval"]["status"]
    return seen


def _check(seen: dict[str, Any], *, approvals: bool) -> None:
    assert {"notes.read", "notes.delete", "notes.write"} <= set(seen["tools"]), seen
    assert seen["read"] == "hello world\n"
    assert seen["escape"] == "refused"
    assert seen["unknown"] == "invalid"
    assert seen["delete_first"] == "refused"
    if approvals:
        assert seen["delete_approval"] == "wait_timed_out"
        assert seen["delete_retry"] == "deleted welcome.md"
        assert seen["delete_again"] == "wait_timed_out"  # one approval, one call


# -- Python SDK over stdio -------------------------------------------------------------


@pytest.mark.parametrize("mode", ["legacy", "auto"])
def test_python_sdk_client_over_stdio(work: Path, alice: dict[str, str], mode: str) -> None:
    approved = _approve_profile(work, "mcp+stdio://notes.example")
    config, trust = _signed_config(
        work, alice, approved, upstream_command=[sys.executable, str(STDIO_SERVER), "--notes-dir", str(work / "notes")]
    )
    params = StdioServerParameters(
        command=sys.executable, args=["-m", "ainir", "mcp", "proxy", "--config", str(config), "--trust", str(trust)], cwd=str(work)
    )
    seen = anyio.run(_scenario, params, mode, work, alice)
    _check(seen, approvals=True)
    receipts = _verify_receipts(work, alice)
    assert all(r["transport"]["client_transport"] == "stdio" for r in receipts)
    versions = {r["envelope"]["protocol_version"] for r in receipts if r.get("envelope")}
    # The example stdio server only knows the handshake, so "auto" falls back to it.
    assert versions == {"2025-11-25"}, versions
    deletes = [r for r in receipts if r["request"].get("tool_name") == "notes.delete"]
    assert sum(1 for r in deletes if r["forwarded"]) == 1  # approved once, used once
    assert [r["human_review"]["approver_id"] for r in deletes if r["forwarded"]] == ["alice"]


# -- Python SDK over HTTP, proxy in front of an SDK server over HTTP ----------------------


@pytest.mark.parametrize("mode", ["legacy", "auto"])
def test_python_sdk_client_over_http_to_an_http_server(work: Path, alice: dict[str, str], mode: str) -> None:
    upstream_port, proxy_port = _free_port(), _free_port()
    env = {**os.environ, "NOTES_KEY": "upstream-secret-value"}
    server = subprocess.Popen(
        [sys.executable, str(HTTP_SERVER), "--port", str(upstream_port), "--notes-dir", str(work / "notes"), "--require-header", "X-Api-Key=NOTES_KEY"],
        env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
    )
    proxy = None
    try:
        _wait_port(upstream_port, server)
        approved = _approve_profile(work, f"http://127.0.0.1:{upstream_port}")
        config, trust = _signed_config(
            work, alice, approved,
            upstream_command=[],
            upstream_url=f"http://127.0.0.1:{upstream_port}/mcp",
            upstream_headers_env={"X-Api-Key": "NOTES_KEY"},
            http_listen={"host": "127.0.0.1", "port": proxy_port},
        )
        # The secret is read from the environment at start; it is not in the signed file.
        assert "upstream-secret-value" not in config.read_text(encoding="utf-8")
        proxy = subprocess.Popen(
            [sys.executable, "-m", "ainir", "mcp", "proxy", "--config", str(config), "--trust", str(trust)],
            cwd=work, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
        )
        _wait_port(proxy_port, proxy)
        seen = anyio.run(_scenario, f"http://127.0.0.1:{proxy_port}/mcp", mode, work, alice)
    finally:
        err = _stop(proxy) if proxy is not None else ""
        _stop(server)
    _check(seen, approvals=True)
    receipts = _verify_receipts(work, alice)
    assert all(r["transport"]["kind"] == "streamable-http" and r["transport"]["client_transport"] == "streamable-http" for r in receipts), err
    assert receipts[0]["transport"]["upstream_origin"] == f"http://127.0.0.1:{upstream_port}"
    # "auto" really used the stateless 2026-07-28 protocol end to end (the SDK
    # server offers it); "legacy" used the handshake.
    versions = {r["envelope"]["protocol_version"] for r in receipts if r.get("envelope")}
    assert versions == ({"2026-07-28"} if mode == "auto" else {"2025-11-25"}), versions


def test_http_proxy_refuses_an_upstream_whose_origin_the_profile_does_not_bind(work: Path) -> None:
    approved = _approve_profile(work, "mcp+stdio://notes.example")
    result = _cli(
        "mcp", "proxy", "--profile", str(approved), "--receipts", str(work / "receipts"),
        "--signing-key", str(work / "keys" / "proxy.pem"), "--upstream-url", "http://127.0.0.1:9/mcp",
        cwd=work,
    )
    assert result.returncode == 2
    assert "is not the server origin the profile binds calls to" in result.stderr


# -- TypeScript SDK client, reference filesystem server -----------------------------------


def test_typescript_sdk_client_and_reference_filesystem_server(work: Path) -> None:
    _need_node()
    descriptor = subprocess.run(
        ["node", str(TS_CLIENT), "list-direct", str(FS_SERVER), str(work / "notes")],
        capture_output=True, text=True, timeout=TIMEOUT,
    )
    assert descriptor.returncode == 0, descriptor.stderr
    tools_list = work / "fs_tools.json"
    tools_list.write_text(descriptor.stdout, encoding="utf-8")
    fs_decisions = work / "fs_decisions.yaml"
    # Tools whose arguments AiNIR cannot bind to a workspace path are left out.
    excluded = [
        ("list_allowed_directories", "No resource argument to scope."),
        ("read_multiple_files", "An array of paths cannot be scoped by this profile."),
        ("copy_file", "The source path is not bound."),
        ("move_file", "Two paths, one of them a destination outside the binding."),
    ]
    tools = {tool["name"] for tool in json.loads(descriptor.stdout)["tools"]}
    lines = ["tools:"] + [f"  {name}:\n    action: exclude\n    justification: {why}" for name, why in excluded if name in tools]
    fs_decisions.write_text("\n".join(lines) + "\n", encoding="utf-8")
    approved = _approve_profile(work, "mcp+stdio://filesystem.local", tools_list, fs_decisions)
    proxy_command = [
        sys.executable, "-m", "ainir", "mcp", "proxy", "--profile", str(approved),
        "--receipts", str(work / "receipts"), "--signing-key", str(work / "keys" / "proxy.pem"),
        "--workspace-root", str(work / "notes"), "--transactions-dir", str(work / "transactions"),
        "--", "node", str(FS_SERVER), str(work / "notes"),
    ]
    result = subprocess.run(
        ["node", str(TS_CLIENT), "scenario", json.dumps(proxy_command)],
        capture_output=True, text=True, timeout=TIMEOUT * 2, cwd=work,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    report = json.loads(result.stdout)
    assert report["tools"] >= 8
    assert report["read"] == "hello world\n"
    assert report["escape"]["code"] == -32001 and report["escape"]["decision"] == "refused"
    assert report["write"]["code"] == -32001 and report["write"]["decision"] == "refused"
    assert (work / "notes" / "welcome.md").read_text(encoding="utf-8") == "hello world\n"
    receipts = _verify_receipts(work, None)
    assert [r["decision"] for r in receipts] == ["passed", "refused", "refused"]


# -- OAuth on both sides, from a signed configuration --------------------------------------


def test_oauth_on_both_sides_with_a_signed_configuration(work: Path, alice: dict[str, str]) -> None:
    """A client with an OAuth token for the proxy; the proxy with its own token for the upstream.

    The upstream accepts only tokens issued for itself, so the client's token
    (issued for the proxy) would be refused there: the call going through
    shows the proxy did not pass the client's token on.
    """

    import httpx2
    from mcp.client.streamable_http import streamable_http_client

    sys.path.insert(0, str(ROOT / "tests" / "support"))
    from oauth_server import TestAuthorizationServer

    auth = TestAuthorizationServer().start()
    auth.add_client("ainir-proxy", "proxy-client-secret", subject="the-proxy")
    secret = work / "secrets" / "upstream_client_secret"
    secret.parent.mkdir(mode=0o700)
    secret.write_text("proxy-client-secret\n", encoding="utf-8")
    secret.chmod(0o600)
    upstream_port, proxy_port = _free_port(), _free_port()
    seen_file = work / "upstream_seen.jsonl"
    server = subprocess.Popen(
        [sys.executable, str(HTTP_SERVER), "--port", str(upstream_port), "--notes-dir", str(work / "notes"),
         "--oauth-issuer", auth.issuer, "--oauth-seen", str(seen_file)],
        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
    )
    proxy = None
    proxy_url = f"http://127.0.0.1:{proxy_port}/mcp"
    try:
        _wait_port(upstream_port, server)
        approved = _approve_profile(work, f"http://127.0.0.1:{upstream_port}")
        config, trust = _signed_config(
            work, alice, approved,
            upstream_command=[],
            upstream_url=f"http://127.0.0.1:{upstream_port}/mcp",
            http_listen={"host": "127.0.0.1", "port": proxy_port},
            http_oauth={"issuer": auth.issuer, "required_scopes": ["notes"]},
            upstream_oauth={"issuer": auth.issuer, "client_id": "ainir-proxy", "client_secret_file": str(secret), "scopes": ["notes"]},
        )
        assert "proxy-client-secret" not in config.read_text(encoding="utf-8")
        assert json.loads(config.read_text(encoding="utf-8"))["version"] == "ainir.mcp-proxy-config.v3"
        proxy = subprocess.Popen(
            [sys.executable, "-m", "ainir", "mcp", "proxy", "--config", str(config), "--trust", str(trust)],
            cwd=work, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True,
        )
        _wait_port(proxy_port, proxy)
        token = auth.mint(audience=proxy_url, subject="alice", client_id="desktop-app")

        async def run() -> dict[str, Any]:
            async with httpx2.AsyncClient(headers={"Authorization": "Bearer " + token}, timeout=30) as http:
                async with Client(streamable_http_client(proxy_url, http_client=http), mode="legacy", read_timeout_seconds=TIMEOUT) as client:
                    tools = await client.list_tools()
                    read = await client.call_tool("notes.read", {"path": "welcome.md"})
                    return {"tools": sorted(tool.name for tool in tools.tools), "read": read.content[0].text}

        out = anyio.run(run)
        # Without a token the proxy says where to get one.
        import urllib.request

        try:
            urllib.request.build_opener(urllib.request.ProxyHandler({})).open(urllib.request.Request(proxy_url, data=b"{}", headers={"Content-Type": "application/json"}), timeout=10)
            raise AssertionError("expected 401")
        except urllib.error.HTTPError as exc:
            assert exc.code == 401 and "resource_metadata=" in exc.headers["WWW-Authenticate"]
    finally:
        err = _stop(proxy) if proxy is not None else ""
        _stop(server)
        auth.stop()
    assert out["read"] == "hello world\n", err
    assert "notes.read" in out["tools"]
    upstream_saw = [json.loads(line) for line in seen_file.read_text(encoding="utf-8").splitlines()]
    assert upstream_saw and {item["subject"] for item in upstream_saw} == {"the-proxy"}
    receipts = load_mcp_call_decisions(work / "receipts")
    assert receipts[0]["request"]["principal"]["subject"] == "alice"
    assert token not in (work / "receipts" / "mcp_call_receipts.jsonl").read_text(encoding="utf-8")
