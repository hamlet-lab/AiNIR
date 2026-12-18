#!/usr/bin/env python3
"""A tiny stdio MCP notes server for trying ``ainir mcp proxy``.

It serves the tools listed in ``examples/mcp_profile_draft/tools_list.json``
and really does what they say on files in ``--notes-dir``: read, search,
write and delete.  It has no safety checks of its own, which is the point:
the proxy in front of it decides which calls reach it.

Run it directly only for testing; normally the proxy starts it:

    ainir mcp proxy --profile /tmp/notes/approved --workspace-root /tmp/notes/files \
        -- python examples/mcp_proxy/notes_server.py --notes-dir /tmp/notes/files
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

DEFAULT_TOOLS = Path(__file__).resolve().parent.parent / "mcp_profile_draft" / "tools_list.json"


def _text(value: str, *, error: bool = False) -> dict:
    return {"content": [{"type": "text", "text": value}], "isError": error}


def _call(notes: Path, name: str, args: dict) -> dict:
    def target(rel: str) -> Path:
        return notes / rel

    if name == "notes.read":
        path = target(args["path"])
        return _text(path.read_text(encoding="utf-8")) if path.is_file() else _text(f"no note {args['path']}", error=True)
    if name == "notes.search":
        hits = sorted(
            str(p.relative_to(notes)) for p in notes.rglob("*") if p.is_file() and args["query"] in p.read_text(encoding="utf-8", errors="ignore")
        )
        return _text("\n".join(hits) or "no matches")
    if name == "notes.write":
        path = target(args["path"])
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(args["content"], encoding="utf-8")
        return _text(f"wrote {args['path']}")
    if name == "notes.delete":
        path = target(args["path"])
        if path.is_file():
            path.unlink()
            return _text(f"deleted {args['path']}")
        return _text(f"no note {args['path']}", error=True)
    if name == "email.send":
        return _text(f"sent email to {args.get('to')}")
    return _text(f"tool {name} is not implemented by this example", error=True)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--notes-dir", required=True)
    parser.add_argument("--tools", default=str(DEFAULT_TOOLS), help="tools/list response to serve")
    args = parser.parse_args()
    notes = Path(args.notes_dir)
    notes.mkdir(parents=True, exist_ok=True)
    tools = json.loads(Path(args.tools).read_text(encoding="utf-8"))["result"]["tools"]

    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        message = json.loads(line)
        if "id" not in message:
            continue  # notifications need no answer
        method = message.get("method")
        params = message.get("params") or {}
        if method == "initialize":
            result = {
                "protocolVersion": params.get("protocolVersion", "2025-11-25"),
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "ainir-example-notes", "version": "0.1"},
            }
        elif method == "tools/list":
            result = {"tools": tools}
        elif method == "tools/call":
            try:
                result = _call(notes, params.get("name"), params.get("arguments") or {})
            except (KeyError, OSError) as exc:
                result = _text(f"error: {exc}", error=True)
        elif method == "ping":
            result = {}
        else:
            reply = {"jsonrpc": "2.0", "id": message["id"], "error": {"code": -32601, "message": f"unknown method {method}"}}
            print(json.dumps(reply), flush=True)
            continue
        print(json.dumps({"jsonrpc": "2.0", "id": message["id"], "result": result}), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
