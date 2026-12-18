# Put AiNIR in front of an MCP server

`notes_server.py` is a small stdio MCP server that really reads, searches, writes and deletes files in a folder, and has no safety checks of its own. `ainir mcp proxy` sits in front of it.

## 1. Approve a profile for the server

```bash
ainir mcp draft examples/mcp_profile_draft/tools_list.json --out /tmp/notes/draft \
  --profile-id example.notes.v1 --server-id mcp.server.notes.example --server-origin mcp+stdio://notes.example
ainir mcp approve /tmp/notes/draft --reviewer human.alice --out /tmp/notes/approved \
  --decisions examples/mcp_profile_draft/decisions.yaml
mkdir -p /tmp/notes/files && echo "hello world" > /tmp/notes/files/welcome.md
```

## 2. Run a session through the proxy

`session.jsonl` is what an MCP client would send: it reads a note, tries to delete it, tries to read outside the folder, searches, and calls a tool the server does not have.

```bash
ainir mcp proxy --profile /tmp/notes/approved --receipts /tmp/notes/receipts \
  --signing-key /tmp/notes/key.pem --workspace-root /tmp/notes/files \
  -- python examples/mcp_proxy/notes_server.py --notes-dir /tmp/notes/files \
  < examples/mcp_proxy/session.jsonl
```

On stderr the proxy prints one line per decision:

```text
[ainir proxy] passed: 'notes.read' passed AiNIR preflight under the approved profile [ainir.mcp.receipt.…]
[ainir proxy] refused: 'notes.delete' refused: the tool requires a prepared transaction, which the proxy cannot provide; the tool is review_required, so each call needs a person's review [ainir.mcp.receipt.…]
[ainir proxy] refused: 'notes.read' refused: a resource argument is invalid (for example a path that escapes the workspace); a resource could not be resolved inside the workspace [ainir.mcp.receipt.…]
[ainir proxy] passed: 'notes.search' passed AiNIR preflight under the approved profile [ainir.mcp.receipt.…]
[ainir proxy] invalid: 'shell.exec' could not be assessed: the upstream server does not advertise this tool in tools/list [ainir.mcp.receipt.…]
```

`welcome.md` is still there afterwards: the delete never reached the server.

## 3. Check the receipts

```bash
ainir mcp receipts verify /tmp/notes/receipts --trusted-key /tmp/notes/key.pub.pem
ainir mcp receipts replay /tmp/notes/receipts --profile /tmp/notes/approved
```

Edit any line of `/tmp/notes/receipts/mcp_call_receipts.jsonl`, or delete one from the middle, and `verify` fails.

See [`docs/mcp_proxy.md`](../../docs/mcp_proxy.md) for how to put the proxy in front of your own server.
