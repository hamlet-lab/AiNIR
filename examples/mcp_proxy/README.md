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
[ainir proxy] refused: 'notes.delete' refused: the tool is review_required, so each call needs a person's approval, and the proxy was started without approvers (they are named in a signed configuration: --config) [ainir.mcp.receipt.…]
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

## 4. Approve a delete from another terminal

Without an approver, `notes.delete` is refused above. Approvers are named in a configuration signed by an approver key, so that whoever can edit the command line cannot add their own:

```bash
ainir mcp approvers init --id alice --dir /tmp/notes/approvers      # asks for a passphrase
ainir mcp approvers trust alice=/tmp/notes/approvers/alice.pub.pem --trust-file /tmp/notes/trust/signers.json
ainir mcp proxy-config create --out /tmp/notes/proxy.json --signer alice --signer-key /tmp/notes/approvers/alice.key.pem \
  --profile /tmp/notes/approved --receipts /tmp/notes/receipts --signing-key /tmp/notes/key.pem \
  --workspace-root /tmp/notes/files --approvals-dir /tmp/notes/approvals --transactions-dir /tmp/notes/transactions \
  --approver alice=/tmp/notes/approvers/alice.pub.pem \
  -- python examples/mcp_proxy/notes_server.py --notes-dir /tmp/notes/files    # asks for alice's passphrase
python examples/mcp_proxy/approval_client.py notes.delete '{"path": "welcome.md"}' \
  -- ainir mcp proxy --config /tmp/notes/proxy.json --trust /tmp/notes/trust/signers.json
```

Edit `/tmp/notes/proxy.json`, or any file in `/tmp/notes/approved`, and the proxy refuses to start and writes a refusal receipt to `/tmp/notes/trust/proxy_start_refusals/`.

`approval_client.py` is a minimal MCP client that sends one call and prints progress while it waits. In a second terminal, within 50 seconds:

```bash
ainir mcp approvals --approvals-dir /tmp/notes/approvals list
ainir mcp approvals --approvals-dir /tmp/notes/approvals approve <request id> \
  --approver alice --key /tmp/notes/approvers/alice.key.pem
```

The first terminal then prints `deleted welcome.md`, and the proxy logs:

```text
[ainir proxy] waiting: 'notes.delete' is waiting for a person's approval (request ainir.mcp.approval.… opened; …) [ainir.mcp.receipt.…]
[ainir proxy] approved: 'notes.delete' approved by alice (request ainir.mcp.approval.…); files snapshotted as ainir.mcp.transaction.… [ainir.mcp.receipt.…]
```

Put the note back from the snapshot, and check that every forwarded call was approved by a trusted person:

```bash
ainir mcp transactions --transactions-dir /tmp/notes/transactions list
ainir mcp transactions --transactions-dir /tmp/notes/transactions rollback <snapshot id> --workspace-root /tmp/notes/files
ainir mcp receipts verify /tmp/notes/receipts --trusted-key /tmp/notes/key.pub.pem \
  --trusted-approver alice=/tmp/notes/approvers/alice.pub.pem --require-signed-config
```

Run `deny` instead of `approve` and the call is refused; wait past 50 seconds and it is refused with the request id, and repeating exactly the same call after a later approval goes through once, even if the proxy was restarted in between.

See [`docs/mcp_proxy.md`](../../docs/mcp_proxy.md) for how to put the proxy in front of your own server.
