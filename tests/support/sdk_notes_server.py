#!/usr/bin/env python3
"""The example notes server, built on the official MCP Python SDK, over Streamable HTTP.

Used by ``tests/test_mcp_real_clients.py`` to put ``ainir mcp proxy`` in
front of a server that speaks the real transport (sessions, SSE, and the
2026-07-28 stateless requests), not a hand-written stand-in.  It serves the
descriptors in ``examples/mcp_profile_draft/tools_list.json`` byte for byte
and does what they say on files in ``--notes-dir``.

    python tests/support/sdk_notes_server.py --port 8811 --notes-dir /tmp/notes [--require-header X-Api-Key=ENV]
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import sys
from pathlib import Path
from typing import Any

import uvicorn
from mcp import types
from mcp.server.lowlevel import Server

ROOT = Path(__file__).resolve().parents[2]
TOOLS = ROOT / "examples" / "mcp_profile_draft" / "tools_list.json"


def _example_call():
    spec = importlib.util.spec_from_file_location("ainir_example_notes", ROOT / "examples" / "mcp_proxy" / "notes_server.py")
    module = importlib.util.module_from_spec(spec)  # type: ignore[arg-type]
    assert spec and spec.loader
    spec.loader.exec_module(module)
    return module._call


def build_app(notes: Path, required: tuple[str, str] | None, oauth: Any = None, seen: Path | None = None) -> Any:
    raw_tools = json.loads(TOOLS.read_text(encoding="utf-8"))["result"]["tools"]
    call = _example_call()

    async def list_tools(ctx: Any, params: Any) -> types.ListToolsResult:
        return types.ListToolsResult(tools=[types.Tool.model_validate(tool) for tool in raw_tools])

    async def call_tool(ctx: Any, params: types.CallToolRequestParams) -> types.CallToolResult:
        try:
            result = call(notes, params.name, dict(params.arguments or {}))
        except (KeyError, OSError) as exc:
            result = {"content": [{"type": "text", "text": f"error: {exc}"}], "isError": True}
        return types.CallToolResult.model_validate(result)

    server = Server("ainir-sdk-notes", version="0.1", on_list_tools=list_tools, on_call_tool=call_tool)
    app = server.streamable_http_app()
    if required is None and oauth is None:
        return app

    def refused(headers: dict) -> bool:
        if oauth is not None:
            authorization = headers.get(b"authorization", b"").decode("latin-1")
            try:
                principal = oauth.authenticate(authorization)
            except Exception:
                return True
            if seen is not None:
                with open(seen, "a", encoding="utf-8") as handle:
                    handle.write(json.dumps(principal.summary()) + "\n")
            return False
        assert required is not None
        return headers.get(required[0].lower().encode()) != required[1].encode()

    async def guarded(scope: dict, receive: Any, send: Any) -> None:
        if scope["type"] == "http" and refused(dict(scope.get("headers") or [])):
            await send({"type": "http.response.start", "status": 401, "headers": [(b"content-type", b"text/plain")]})
            await send({"type": "http.response.body", "body": b"missing or wrong credential"})
            return
        await app(scope, receive, send)

    return guarded


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--notes-dir", required=True)
    parser.add_argument("--require-header", default=None, metavar="NAME=ENV_VAR")
    parser.add_argument("--oauth-issuer", default=None, help="require OAuth access tokens from this issuer for this server's URL")
    parser.add_argument("--oauth-seen", default=None, help="append who each accepted token speaks for to this file")
    args = parser.parse_args()
    notes = Path(args.notes_dir)
    notes.mkdir(parents=True, exist_ok=True)
    required = None
    if args.require_header:
        name, _, variable = args.require_header.partition("=")
        required = (name, os.environ[variable])
    oauth = None
    if args.oauth_issuer:
        sys.path.insert(0, str(ROOT / "src"))
        from ainir.mcp_oauth import JWKSCache, OAuthResourceServer

        oauth = OAuthResourceServer(
            resource=f"http://127.0.0.1:{args.port}/mcp", issuer=args.oauth_issuer, keys=JWKSCache(args.oauth_issuer + "/jwks"), required_scopes=("notes",)
        )
    uvicorn.run(build_app(notes, required, oauth, Path(args.oauth_seen) if args.oauth_seen else None), host="127.0.0.1", port=args.port, log_level="warning")
    return 0


if __name__ == "__main__":
    sys.exit(main())
