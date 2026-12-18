#!/usr/bin/env python3
"""A tiny MCP client for trying the proxy's human-approval wait.

It starts ``ainir mcp proxy`` with the arguments you give after ``--``, sends
one ``tools/call`` and prints what comes back, including progress
notifications while the call waits for a person.  Approve or deny it from a
second terminal with ``ainir mcp approvals``.

    python examples/mcp_proxy/approval_client.py notes.delete '{"path": "welcome.md"}' \
        -- ainir mcp proxy --profile /tmp/notes/approved ... -- python notes_server.py ...
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("tool")
    parser.add_argument("arguments", help="JSON object of tool arguments")
    parser.add_argument("proxy", nargs=argparse.REMAINDER, help="-- followed by the ainir mcp proxy command")
    args = parser.parse_args()
    command = args.proxy[1:] if args.proxy[:1] == ["--"] else args.proxy
    if not command:
        parser.error("give the proxy command after --")

    proc = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    assert proc.stdin is not None and proc.stdout is not None

    def send(message: dict) -> None:
        proc.stdin.write(json.dumps(message) + "\n")
        proc.stdin.flush()

    def wait_for(request_id: int) -> dict:
        for line in proc.stdout:
            message = json.loads(line)
            if message.get("method") == "notifications/progress":
                print(f"... {message['params'].get('message')}", flush=True)
            elif message.get("id") == request_id:
                return message
        raise SystemExit("the proxy closed the connection")

    send({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "approval-client", "version": "1"}}})
    wait_for(1)
    send({"jsonrpc": "2.0", "method": "notifications/initialized"})
    send({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {
        "name": args.tool, "arguments": json.loads(args.arguments), "_meta": {"progressToken": "approval-client"}}})
    reply = wait_for(2)
    print(json.dumps(reply, indent=2, ensure_ascii=False))
    proc.stdin.close()
    proc.wait(timeout=15)
    return 0 if "result" in reply and not reply["result"].get("isError") else 1


if __name__ == "__main__":
    sys.exit(main())
