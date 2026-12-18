# MCP proxy mode

`ainir mcp proxy` puts AiNIR between an MCP client and an MCP server without changing either of them. You change one thing: the command your client uses to start the server.

```mermaid
flowchart LR
    C[MCP client<br/>agent / IDE / desktop app] -- stdio --> P[ainir mcp proxy]
    P -- passed calls only --> S[Upstream MCP server]
    P -- every decision --> R[(Signed receipt log)]
```

Every `tools/call` is assessed with the same preflight as `ainir mcp assess`, under a profile approved with `ainir mcp approve`. A call that passes is forwarded byte-for-byte. A call that does not pass never reaches the server: the client gets an MCP error that says why. Each decision, forwarded or refused, gets a signed receipt.

All other traffic (`initialize`, `tools/list`, resources, prompts, notifications and server-to-client requests) passes through unchanged.

## Try it in three commands

From a checkout (the example server lives in `examples/`):

```bash
ainir mcp draft examples/mcp_profile_draft/tools_list.json --out /tmp/notes/draft \
  --profile-id example.notes.v1 --server-id mcp.server.notes.example --server-origin mcp+stdio://notes.example
ainir mcp approve /tmp/notes/draft --reviewer human.alice --out /tmp/notes/approved \
  --decisions examples/mcp_profile_draft/decisions.yaml
ainir mcp proxy --profile /tmp/notes/approved --workspace-root /tmp/notes/files \
  -- python examples/mcp_proxy/notes_server.py --notes-dir /tmp/notes/files
```

The last command waits for an MCP client on stdin. [`examples/mcp_proxy/README.md`](../examples/mcp_proxy/README.md) has a scripted session you can pipe in, and the output to expect.

## Put it in front of your own server

Replace the server command in your client's configuration with `ainir mcp proxy … -- <the old command>`. For a client that uses the common `mcpServers` JSON format:

```json
{
  "mcpServers": {
    "notes": {
      "command": "ainir",
      "args": [
        "mcp", "proxy",
        "--profile", "/home/me/ainir/profiles/notes",
        "--workspace-root", "/home/me/notes",
        "--", "python", "/home/me/notes_server.py", "--notes-dir", "/home/me/notes"
      ]
    }
  }
}
```

The profile comes from your server's own `tools/list` response: save it, run `ainir mcp draft` on it, review `REVIEW.md`, then `ainir mcp approve`. See [`mcp_profile_authoring.md`](mcp_profile_authoring.md).

## What the proxy decides, and on what basis

The proxy is the host for AiNIR's preflight, so it has to supply the host observations itself. It only states what it actually knows:

| Host observation | What the proxy supplies |
| --- | --- |
| Server binding | The profile's server id, origin and audience, or `--server-id` / `--server-origin`. The proxy started the server itself, so the binding is authenticated by construction. |
| Tool descriptor | Taken from the server's live `tools/list` (the client's pages, or the proxy fetches them itself). A descriptor that differs from the one pinned at approval is refused. A tool the server does not list is `invalid`. |
| Schema validation | AiNIR's bounded schema check of the arguments against the pinned schema. |
| Capability grants | Exactly the capabilities the approved profile grants that tool. |
| Consent | `approved` only for tools approved with decision mode `allow`. The proxy has no way to ask a person, so `review_required` tools are refused. |
| Transaction | None. The proxy cannot prepare a transaction, so tools approved with `transaction_required` are refused. |
| Workspace paths | Resolved against `--workspace-root`, symlinks included, and refused if they leave it. Without `--workspace-root`, every workspace-path argument is refused. |
| Protocol version | The version negotiated in `initialize`. For `2026-07-28`, the stdio method/name headers are bound as well. |

In practice this means the proxy forwards calls to reviewed read-only and allow-listed tools and refuses anything that needs a person's review or a transaction. That is deliberate: the proxy never invents consent or a transaction it does not have. Writes that need review stay in hosts that can show a person the call, through `ainir mcp assess` or the Python adapter.

The proxy fails closed. If a receipt cannot be written, the call is refused, not forwarded. JSON-RPC batches are refused. If the profile is a draft, fails validation, or its `approval.json` fails its self-hash or names another profile, the proxy does not start.

## What a refusal looks like

By default a refused call gets a JSON-RPC error with code `-32001`:

```json
{
  "jsonrpc": "2.0",
  "id": 4,
  "error": {
    "code": -32001,
    "message": "AiNIR refused this tools/call: 'notes.delete' refused: the tool requires a prepared transaction, which the proxy cannot provide; the tool is review_required, so each call needs a person's review",
    "data": {"ainir": {"decision": "refused", "failed_checks": ["host.consent.decision", "host.transaction.present"], "receipt_id": "ainir.mcp.receipt.…", "execution_performed": false}}
  }
}
```

Some clients show tool errors to the model only when they arrive as a tool result. `--refusal-format tool-result` returns the same text as a `CallToolResult` with `isError: true` instead.

A one-line summary of each decision is written to stderr, which MCP clients usually keep in their server log.

## Receipts

Receipts go to `--receipts` (default `~/.ainir/receipts/<profile_id>/mcp_call_receipts.jsonl`), one JSON object per line, signed with `--signing-key` (default `~/.ainir/keys/ainir_signing_key.pem`, created on first use; its key id is printed to stderr).

Each receipt records the decision, whether the call was forwarded, the plain-English reason, the failed checks, the profile and approval it was decided under, the full envelope, host context and assessment, and the SHA-256 of the previous receipt. See [`signed_receipts.md`](signed_receipts.md) for the format and what a signature does and does not prove.

```bash
ainir mcp receipts verify ~/.ainir/receipts/example.notes.v1 --trusted-key ~/.ainir/keys/ainir_signing_key.pub.pem
ainir mcp receipts replay ~/.ainir/receipts/example.notes.v1 --profile /tmp/notes/approved
```

`verify` checks every signature, self-hash and chain link. `replay` re-runs every recorded decision with AiNIR's preflight and reports any decision that would come out differently.

## Limits

- **stdio only.** Streamable HTTP is not proxied yet.
- **Calls, not results.** The proxy decides whether a call may run. It does not inspect what the tool returns.
- **No human review step.** `review_required` and `transaction_required` tools are refused rather than held for approval.
- **Tested with a test client and the example server.** It has not yet been run against every MCP client; clients that send JSON-RPC batches will see those batches refused.
- **Not a production runtime.** Receipts keep `production_runtime_ready: false`, like every other AiNIR RC artifact.
