# MCP proxy mode

`ainir mcp proxy` puts AiNIR between an MCP client and an MCP server without changing either of them. You change one thing: the command your client uses to start the server.

```mermaid
flowchart LR
    C[MCP client<br/>agent / IDE / desktop app] -- stdio --> P[ainir mcp proxy]
    P -- passed calls only --> S[Upstream MCP server]
    P -- every decision --> R[(Signed receipt log)]
```

Every `tools/call` is assessed with the same preflight as `ainir mcp assess`, under a profile approved with `ainir mcp approve`. A call that passes is forwarded byte-for-byte. A call that does not pass never reaches the server: the client gets an MCP error that says why. A call that needs a person's approval waits until a person you named approves it from a separate command. Each decision, forwarded or refused, gets a signed receipt.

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
| Consent | `approved` for tools approved with decision mode `allow`. For a `review_required` tool, `approved` only after a person you named with `--approver` signs an approval of that exact call (see [Human approval](#human-approval)). Without `--approver`, those calls are refused. |
| Transaction | Only what the proxy can honour. For a tool whose contract needs a rollback plan, it snapshots the workspace files the call changes and records how to restore them. For an outbound effect that needs a transaction but no rollback (like sending mail), it stages a one-time record. Anything else is refused. `--no-transactions` turns this off. |
| Workspace paths | Resolved against `--workspace-root`, symlinks included, and refused if they leave it. Without `--workspace-root`, every workspace-path argument is refused. |
| Protocol version | The version negotiated in `initialize`. For `2026-07-28`, the stdio method/name headers are bound as well. |

In practice this means the proxy forwards calls to reviewed read-only and allow-listed tools on its own, holds `review_required` calls until a person approves them, and refuses the rest. The proxy never invents consent or a transaction it does not have: consent comes from the reviewer's `allow` decision or a person's signature, and a transaction is a real snapshot on disk.

The proxy fails closed. If a receipt cannot be written, the call is refused, not forwarded. JSON-RPC batches are refused. If the profile is a draft, fails validation, or its `approval.json` fails its self-hash or names another profile, the proxy does not start.

## What a refusal looks like

By default a refused call gets a JSON-RPC error with code `-32001`:

```json
{
  "jsonrpc": "2.0",
  "id": 4,
  "error": {
    "code": -32001,
    "message": "AiNIR refused this tools/call: 'notes.delete' refused: the tool is review_required, so each call needs a person's approval, and the proxy was started without an approver (--approver)",
    "data": {"ainir": {"decision": "refused", "failed_checks": ["host.consent.decision", "host.transaction.present"], "receipt_id": "ainir.mcp.receipt.…", "execution_performed": false}}
  }
}
```

Some clients show tool errors to the model only when they arrive as a tool result. `--refusal-format tool-result` returns the same text as a `CallToolResult` with `isError: true` instead.

A one-line summary of each decision is written to stderr, which MCP clients usually keep in their server log.

## Human approval

Some tools should run only when a person says so for that call: a delete, a send, a payment. The reviewer marks those `review_required` when approving the profile. Name the people who may approve them when you start the proxy:

```bash
ainir mcp approvers init --id alice          # once: asks for a passphrase, writes ~/.ainir/approvers/alice.{key,pub}.pem
ainir mcp proxy --profile /tmp/notes/approved --workspace-root /tmp/notes/files \
  --approver alice=$HOME/.ainir/approvers/alice.pub.pem \
  -- python examples/mcp_proxy/notes_server.py --notes-dir /tmp/notes/files
```

When the agent calls `notes.delete`, nothing reaches the server. The proxy writes an approval request and holds the call. In another terminal:

```text
$ ainir mcp approvals list
ainir.mcp.approval.abb1452cc5471a881e92  notes.delete  until 2026-12-18T02:32:10.000Z  [pending]
$ ainir mcp approvals approve ainir.mcp.approval.abb1452cc5471a881e92 --approver alice
request:   ainir.mcp.approval.abb1452cc5471a881e92  [pending]
tool:      notes.delete  (server mcp.server.notes.example, profile example.notes.v1)
risk:      destructive; effects: effect.resource.delete
arguments: {"path": "welcome.md"}
resource:  delete workspace_path welcome.md
undo:      the proxy snapshots these files before the call; 'ainir mcp transactions rollback' restores them
open:      2026-12-18T02:22:10.000Z -> 2026-12-18T02:32:10.000Z
Approve exactly this call once? [y/N] y
Passphrase for approver alice:
approved: ainir.mcp.approval.abb1452cc5471a881e92 by alice (key ed25519:e803…)
```

The held call then goes to the server, once. `ainir mcp approvals deny` refuses it instead.

### Why a separate command, signed with a passphrase

The approval has to come from somewhere the agent cannot write. The agent controls everything on the MCP stream, so an approval sent through MCP (or a tool, or a prompt the model answers) would be an approval the agent can forge. A local web page on `localhost` has the same problem for any agent that can fetch URLs.

So an approval is a file the proxy accepts only if it is signed by a key you named with `--approver`, and that key is encrypted with a passphrase the agent never sees. `ainir mcp approvals approve` shows the exact call, asks for confirmation and the passphrase, and writes the signed decision. Anything else in the store is ignored: an unsigned or edited decision, one signed by another key, one copied from another request, or a request edited after the proxy wrote it.

### What an approval is bound to

Each approval covers one call: the tool, the SHA-256 of its exact arguments and resources, the pinned descriptor and schemas, the profile and its approval record, the server binding, the protocol version and the workspace. A different argument, a changed descriptor or another profile needs a new approval. Each approval is used once. A denial stands until the request expires, so asking again does not ask the person again.

### What the client sees while it waits

Most MCP clients give up on a request after about 60 seconds, and only reset that timer on progress notifications if they were built to. So the proxy holds the call for at most `--approval-wait` seconds (default 50), sending `notifications/progress` every 10 seconds when the client asked for progress. If nobody decides in time, the client gets a refusal that names the request:

```text
AiNIR refused this tools/call: 'notes.delete' refused for now: nobody approved request ainir.mcp.approval.… in time.
A person can still approve it until … with 'ainir mcp approvals approve ainir.mcp.approval.…'; then repeat exactly the same call
```

The request stays open for `--approval-ttl` seconds (default 600). Once a person approves it, the same call repeated by the agent is forwarded, once. `notifications/cancelled` from the client stops the wait and nothing is sent to the server.

### What the receipts show

Every step gets a signed receipt: the call opening a request (`human_review.status: pending`), and the outcome (`approved`, `denied`, `wait_timed_out`, `cancelled`, `expired`, `used` or `invalid`). An approved receipt carries the approver's signed decision. `ainir mcp receipts verify --trusted-approver alice=…pub.pem` checks that every forwarded `review_required` call has a valid approval of exactly that call by a trusted approver, and that no approval was used twice. Whoever holds the proxy's signing key can write receipts, but cannot write an approval.

### Undoing an approved change

For tools whose contract needs a rollback plan, the proxy snapshots the files first:

```bash
ainir mcp transactions list
ainir mcp transactions rollback ainir.mcp.transaction.6f3f9de1b7082d3901e7.c5fcfb39 --workspace-root /tmp/notes/files
```

### What this does not protect against

The boundary is the passphrase and the proxy's configuration. An agent that can run shell commands as you can still change the proxy's command line or approvers in your client config, or read a passphrase you typed into a file. Keep approver keys and the client config out of the agent's reach, as you would with any credential.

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
- **Approvals live on one machine.** The approval store is a local directory, and a running proxy only honours requests it opened itself. After a restart, open requests are asked again.
- **Snapshots are files, not a database transaction.** A rollback restores the files a call named. It cannot undo effects a tool has outside them.
- **Tested with a test client and the example server.** It has not yet been run against every MCP client; clients that send JSON-RPC batches will see those batches refused.
- **Not a production runtime.** Receipts keep `production_runtime_ready: false`, like every other AiNIR RC artifact.
