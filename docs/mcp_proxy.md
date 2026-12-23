# MCP proxy mode

`ainir mcp proxy` puts AiNIR between an MCP client and an MCP server without changing either of them. You change one thing: the command your client uses to start the server.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="../assets/ainir-mcp-proxy-dark.svg">
    <img src="../assets/ainir-mcp-proxy-light.svg" alt="Three kinds of tool call from an agent meet ainir mcp proxy. Passed: it fits the contract a person approved and goes on to the MCP server. Waits: until a person approves this call. Refused: it never reaches the server. Every decision leaves a signed receipt." width="720">
  </picture>
</p>

Each side speaks stdio or Streamable HTTP. A call waits when the proxy runs from a signed configuration that names an approver; without one, a call that needs a person is refused.

Every `tools/call` is assessed with the same preflight as `ainir mcp assess`, under a profile approved with `ainir mcp approve`. A call that passes is forwarded byte-for-byte. A call that does not pass never reaches the server: the client gets an MCP error that says why. A call that needs a person's approval waits until a person you named approves it from a separate command. Each decision, forwarded or refused, gets a signed receipt.

Everything that comes back from a tool call, a resource read or a prompt is inspected before the client sees it (see [What comes back](#what-comes-back-result-inspection)). All other traffic (`initialize`, `tools/list`, notifications and server-to-client requests) passes through unchanged.

## See it stop an attack

```bash
ainir demo mcp-attack
```

runs the same tricked agent against the same notes server without and with the proxy: a prompt-injected note asks for an SSH key to be emailed out and the note deleted, and the server later rewrites a tool's description. Without the proxy all of it happens; with it, the path escape, the email, the delete and the rewritten tool are refused, each with a signed receipt. The agent is a script that obeys whatever it reads, so the outcome does not depend on a model. Results and receipts go to `summary.json` and the folder it prints.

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

### Check it in your desktop app

Most problems with a desktop or terminal app are in its server entry: a command the app cannot find (apps do not read your shell's `PATH`), a different Python, or a configuration the proxy refuses. Two commands take that guesswork away:

```bash
# Add the entry (absolute interpreter path, -I, your signed configuration); other servers are kept, the old file saved as .bak
ainir mcp desktop-config --app claude-desktop --name notes --config ~/.ainir/notes-proxy.json --write
# Start the entry exactly as the app will (its command, arguments and environment) and speak MCP to it
ainir mcp doctor --app claude-desktop --name notes --call notes.read --arguments '{"path": "welcome.md"}'
```

`--app` is one of these; each keeps its file in its usual place (`--app-config` names another):

| `--app` | App | File it writes |
| --- | --- | --- |
| `claude-desktop` | Claude Desktop | `claude_desktop_config.json` (`mcpServers`) in the app's folder for your OS |
| `cursor` | Cursor | `~/.cursor/mcp.json` (`mcpServers`) |
| `vscode` | VS Code | `.vscode/mcp.json` in the current folder (`servers`, `type: stdio`) |
| `claude-code` | Claude Code | `.mcp.json` in the current folder (`mcpServers`) |
| `codex` | Codex (CLI, IDE extension and the ChatGPT desktop app share it) | `~/.codex/config.toml`, or `$CODEX_HOME/config.toml` (`[mcp_servers.<name>]`) |
| `windsurf` | Windsurf | `~/.codeium/windsurf/mcp_config.json` (`mcpServers`) |
| `gemini-cli` | Gemini CLI | `~/.gemini/settings.json`, the user settings (`mcpServers`) |

Codex keeps its settings in TOML. `desktop-config --write` rewrites only the entry's own tables (`[mcp_servers.<name>]` and its sub-tables) and keeps every other line, comments included; it parses the result back and saves it only if everything else reads exactly as before, and it refuses an entry written as an inline table or dotted keys rather than guess. The Codex entry gets `startup_timeout_sec = 30` (Codex's default is 10 s) and, when the signed configuration holds calls for approval, a `tool_timeout_sec` 15 s longer than that wait, so Codex does not give up on a call while a person is still deciding; `doctor` says so if the entry's timeout is shorter. For Gemini CLI, `doctor` points out `trust: true`, which turns off Gemini's own confirmation for that server. Gemini CLI also accepts a project file (`.gemini/settings.json`) and Codex one for trusted projects (`.codex/config.toml`); pass it with `--app-config`. Reading Codex's file needs Python 3.11 or later (or `tomli`). `doctor` offers `initialize` as an app does (protocol `2025-06-18`), lists the tools, makes the optional call through the proxy's gate, shows what the proxy printed at start (signed configuration, profile, receipts) and names common mistakes in the entry. For the separate-user setup, `desktop-config --run-as ainir-proxy --wrapper /usr/local/bin/ainir-notes-proxy` writes the `sudo` line below.

What is tested where:

- **CI:** the official Python and TypeScript MCP client SDKs drive the proxy against the reference filesystem server and an SDK-built HTTP server, over stdio and Streamable HTTP (`tests/test_mcp_real_clients.py`); `desktop-config` and `doctor` run for all seven app formats, Codex's TOML included (`tests/test_mcp_desktop.py`).
- **Checked by hand:** Claude Code (2.1) lists the proxy as connected (`claude mcp list`) when started from a signed configuration through the entry `desktop-config` writes.
- **Not run:** Claude Desktop, Cursor, VS Code, Codex, Windsurf and Gemini CLI themselves; they need a desktop session or their own sign-in. The file locations and formats for Codex, Windsurf and Gemini CLI come from each app's documentation (December 2026), and `doctor` offers every app the same protocol revision. Windsurf's documentation now lives with Devin's and also describes a separate Devin file (`~/.config/devin/mcp_config.json`); `windsurf` writes the editor's own `mcp_config.json`. Once `doctor` passes, check the app itself: ask it to list the tools, read a note (`ainir mcp receipts verify` shows one more `passed`), and delete a note (it waits; `ainir mcp approvals list` shows the request). If the app reports at start-up that the server negotiated a protocol version the profile does not cover, draft the profile again or add `--protocol-version` for that revision.

### Protocol versions

`tools/call` has the same shape in every MCP revision the proxy accepts: the handshake revisions `2024-11-05`, `2025-03-26`, `2025-06-18` and `2025-11-25`, and the stateless revision `2026-07-28`. A profile drafted with `ainir mcp draft` covers all of them unless you pass `--protocol-version`. If the server negotiates a revision the approved profile leaves out, the proxy answers `initialize` with an error that says so (and refuses calls under that revision), instead of refusing every call later with a less clear reason.

## Streamable HTTP

The proxy speaks MCP's Streamable HTTP transport on either side, with the same gate, approvals, signed configuration and receipts as stdio.

**In front of an HTTP server.** Give the server's URL instead of a command:

```bash
ainir mcp proxy --profile /tmp/notes/approved --upstream-url https://notes.example.com/mcp \
  --upstream-header Authorization=NOTES_TOKEN
```

`--upstream-header NAME=ENV_VAR` sends a header whose value is read from an environment variable when the proxy starts, so the secret is never written into the signed configuration. The profile's `server_origin` must be the URL's origin (`https://notes.example.com`); otherwise the proxy refuses to start, because the profile would bind calls to a different server than the one reached. Plain `http://` is only accepted for loopback addresses.

**Serving HTTP to the client.** Add `--listen [HOST:]PORT` (default host `127.0.0.1`, path `/mcp`, change it with `--listen-path`):

```bash
ainir mcp proxy --profile /tmp/notes/approved --listen 8765 \
  -- python examples/mcp_proxy/notes_server.py --notes-dir /tmp/notes/files
```

The client connects to `http://127.0.0.1:8765/mcp`. Both the session style of the handshake revisions (`Mcp-Session-Id`, `GET` for server messages, `DELETE` to end) and the stateless style of `2026-07-28` work. The proxy checks, before it reads the body:

- the path, and that the `Host` header is one of the allowed hosts (loopback names by default, more with `--allowed-host`), which stops DNS-rebinding pages;
- that a browser `Origin`, if present, is allowed (`--allowed-origin`);
- the bearer token from `--http-token-file` (at least 32 characters, in a file only you can read), when one is set;
- for `2026-07-28`, that the routing headers (`Mcp-Method`, `Mcp-Name`, `Mcp-Param-*`) match the body exactly; a mismatch is refused with a receipt (`transport.headers_match_body`), so a gateway that routes on headers cannot be shown a different call than the one AiNIR assessed.

Listening on anything other than a loopback address requires authentication (OAuth, below, or `--http-token-file`) and TLS (`--tls-cert`, `--tls-key`); the proxy refuses to start otherwise. Batches are refused, as on stdio.

### OAuth

The listener can require OAuth 2.1 access tokens the way the [MCP authorization spec](https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization) describes, so an MCP client that supports OAuth signs in by itself:

```bash
ainir mcp proxy --config … # or, in trial mode:
ainir mcp proxy --profile /tmp/notes/approved --listen 0.0.0.0:8443 --tls-cert cert.pem --tls-key key.pem \
  --oauth-issuer https://auth.example.com --oauth-resource https://notes-proxy.example.com/mcp --oauth-scope notes \
  -- python examples/mcp_proxy/notes_server.py --notes-dir /tmp/notes/files
```

- **Discovery.** The proxy publishes Protected Resource Metadata (RFC 9728) at `/.well-known/oauth-protected-resource` (and under the listen path). A request without a valid token gets `401` with `WWW-Authenticate: Bearer resource_metadata="…"`, which points the client to the authorization server.
- **Token checks.** Every request's token must be a JWT access token (RFC 9068, `typ: at+jwt`; `--oauth-accept-jwt-typ` also accepts `JWT` for servers that do not set it) signed with one of the authorization server's keys (fetched from its metadata or `--oauth-jwks-uri`, refetched when it rotates keys, or a pinned `--oauth-jwks-file` whose hash the signed configuration holds). It must be issued by `--oauth-issuer`, name this proxy (`--oauth-resource`, default the listen URL) as its audience (RFC 8707), so a token minted for another service is refused, be within its lifetime, and carry every `--oauth-scope` (otherwise `403 insufficient_scope`). `RS256`, `PS256`, `ES256` and `EdDSA` are accepted; `none` and HMAC are not.
- **Who called.** Each call receipt records the token's subject, client id, scopes and token id under `request.principal` (never the token). An MCP session belongs to the subject and client that opened it: another token cannot use or close it.
- **No token passthrough.** The client's token never goes to the upstream server.

**An upstream that needs OAuth.** The proxy gets its own token with the client-credentials grant, asks for the upstream URL as the resource, caches it and fetches a new one when the server answers `401`:

```bash
ainir mcp proxy … --upstream-url https://notes.example.com/mcp \
  --upstream-oauth-issuer https://auth.example.com --upstream-oauth-client-id ainir-proxy \
  --upstream-oauth-client-secret-file ~/.ainir/upstream_secret --upstream-oauth-scope notes
```

The secret file must be private to the proxy's user; the secret is never written into the configuration.

CI runs the official MCP Python SDK client's own OAuth flow (discovery, dynamic client registration, PKCE, resource indicator) against the proxy, and OAuth on both sides at once from a signed configuration (`tests/test_mcp_oauth.py`, `tests/test_mcp_real_clients.py`), with a small authorization server in `tests/support/oauth_server.py`.

All of these go into a signed configuration the same way (`ainir mcp proxy-config create … --upstream-url … --listen … --oauth-issuer …`); configurations with HTTP settings carry the contract `ainir.mcp-proxy-config.v2`, with OAuth `v3`, and stdio-only configurations stay `v1`. Receipts record the transport (`transport.kind`, the hashed upstream URL and origin, and `client_transport`). Several proxy processes may share one receipt directory, for example a stdio and an HTTP proxy for the same server: appends take a file lock and continue the chain from its real end.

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

## What comes back: result inspection

A call that passed can still bring back something the client should not see. Before a `tools/call` result, a `resources/read` answer or a `prompts/get` answer reaches the client, the proxy checks:

| Check | What happens when it fails |
| --- | --- |
| **Shape**: a well-formed MCP result, made only of the content types the spec defines | withheld |
| **Declared output**: when the reviewed descriptor has an `outputSchema`, `structuredContent` is present and matches it | withheld |
| **Size**: at most the tool's `max_result_bytes` (default 1 MiB) | withheld |
| **Content types**: only the tool's `result_content_types` (default: all) | withheld |
| **Credentials**: text that looks like a private key, bearer token, provider API key, JWT or `password=…` | redacted (`[redacted by AiNIR: looked like a credential]`), or withheld when the profile's `policies.results.credentials` is `withhold` |

A withheld tool result reaches the client as an `isError` result that says why; a withheld resource or prompt as a JSON-RPC error. Images, audio and blobs cannot be scanned for credentials; the receipt says so.

**Untrusted content.** A result can carry instructions someone else wrote: a web page, an email, a file from outside. Matching words cannot tell those apart from data, so the proxy does not try. Instead each tool's results are labelled `trusted` or `untrusted` in the reviewed profile (`result_trust`), and once the session has read untrusted content, every call that is not read-only needs a person's approval, whatever the tool's decision mode. Reading stays possible. `ainir mcp draft` proposes `untrusted` for network tools and for tools whose descriptor does not say `openWorldHint: false` (MCP's default for that hint is true); marking such a tool `trusted` is recorded as a risk reduction that needs a justification. Resources and prompts are `untrusted` unless `policies.results.resources_and_prompts` says otherwise. The approval request says why it was asked (`why: this session has read untrusted content …`).

That state is part of each call's host context (`provenance`, with the receipts of the untrusted results), so the assessment that escalated the call can be replayed, and it survives a restart: on start the proxy reads the receipt log and treats the session as having read untrusted content if it did within `policies.results.untrusted_window_seconds` (default one day). An HTTP proxy keeps one such state for everything it serves.

**Result receipts.** Each inspected result gets its own signed receipt (`AiNIRMCPResultReceipt`, `ainir.mcp-result-receipt.v1`) in the same hash chain as the call receipts: which call it answers, the hash and size of the result and of what was delivered, the checks and their outcome, the trust label. Never the content. `ainir mcp receipts verify` checks that every result answers an earlier forwarded call, only once, and that its outcome matches its checks.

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

Some tools should run only when a person says so for that call: a delete, a send, a payment. The reviewer marks those `review_required` when approving the profile. Who may approve them is written in a **signed proxy configuration**, not on the command line, so that whoever can edit the command line cannot name their own key:

```bash
ainir mcp approvers init --id alice          # once: asks for a passphrase, writes ~/.ainir/approvers/alice.{key,pub}.pem
ainir mcp approvers trust alice=$HOME/.ainir/approvers/alice.pub.pem   # once: alice may sign proxy configurations
ainir mcp proxy-config create --out ~/.ainir/notes-proxy.json --signer alice \
  --profile /tmp/notes/approved --workspace-root /tmp/notes/files \
  --approver alice=$HOME/.ainir/approvers/alice.pub.pem \
  -- python examples/mcp_proxy/notes_server.py --notes-dir /tmp/notes/files   # asks for alice's passphrase
ainir mcp proxy --config ~/.ainir/notes-proxy.json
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

## The configuration is signed

With `--config`, everything the proxy does comes from one file signed by an approver key: the upstream command, the profile, the workspace, the approvers, where receipts and approvals go, and which key signs the receipts. Before it starts the server, the proxy checks:

- the signature, against the **trust file** (`~/.ainir/trusted_config_signers.json`, written by `ainir mcp approvers trust`), which lists who may sign configurations;
- that the configuration is exactly what was signed, down to its hash;
- that every file of the approved profile still has the hash it had when the configuration was signed, and that no file was added or removed;
- that the receipt signing key is the one the configuration names;
- that the trust file, the configuration and the receipt, approval and transaction directories are owned by the user running the proxy and not writable by anyone else, and that keys and token files are not readable by anyone else (owner and mode bits on Linux and macOS; owner and access list on Windows).

If any check fails, the proxy does not start the server. It writes a signed refusal receipt to `proxy_start_refusals/` next to the trust file, prints why, and exits `2`. While it runs, it looks again before every call: if the configuration, the trust file or a profile file changes, that call and every later one are refused with `proxy.config_unchanged`, and the server never sees them. To change anything, sign a new configuration and restart.

Each receipt records the configuration it ran under (`proxy_config.mode`, its id, hash and signer). `ainir mcp receipts verify --require-signed-config` fails any log written without one.

`ainir mcp proxy --profile … -- <server>` still works for trying the proxy out. That is **unsigned trial mode**: it prints a warning, its receipts say `mode: unsigned`, and it refuses `--approver`, so `review_required` calls are always refused there.

## Run the proxy as its own user

A signature stops a changed configuration from being used. It does not stop an agent that runs commands as you from deleting the trust file, killing the proxy, or reading your files. The way to close that is the usual one for any guard: run the proxy, its keys and its stores as a user the agent is not.

There are three roles. Keep them apart:

| Who | Runs as | May |
|---|---|---|
| the proxy | `ainir-proxy` | read its keys, configuration and stores; reach the workspace |
| the agent (the MCP client or coding agent) | its own user, for example `ainir-agent` | start the proxy through one sudo rule, nothing else as `ainir-proxy` |
| you, the approver | your own user | run `ainir mcp approvals …` as `ainir-proxy` and type the approver passphrase |

If the agent runs as your own user, the passphrase you type to approve is typed in a session that something with your rights could watch. That is weaker; give the agent its own user when you can.

On Linux:

```bash
sudo useradd --system --create-home --home-dir /var/lib/ainir-proxy --shell /usr/sbin/nologin ainir-proxy
sudo -u ainir-proxy -H ainir mcp approvers init --id alice
sudo -u ainir-proxy -H ainir mcp approvers trust alice=/var/lib/ainir-proxy/.ainir/approvers/alice.pub.pem
sudo -u ainir-proxy -H ainir mcp proxy-config create --out /var/lib/ainir-proxy/.ainir/notes-proxy.json \
  --signer alice --profile /var/lib/ainir-proxy/profiles/notes --workspace-root /srv/notes \
  --approver alice=/var/lib/ainir-proxy/.ainir/approvers/alice.pub.pem \
  -- python /opt/notes_server.py --notes-dir /srv/notes
sudo chown -R ainir-proxy: /srv/notes && sudo chmod 700 /srv/notes /var/lib/ainir-proxy
```

`/usr/local/bin/ainir-notes-proxy`, owned by root, mode 0755 (AiNIR itself and Python must also be installed where neither the agent nor `ainir-proxy` can change them, for example by root):

```sh
#!/bin/sh
exec /usr/local/bin/ainir mcp proxy --config /var/lib/ainir-proxy/.ainir/notes-proxy.json
```

`/etc/sudoers.d/ainir-proxy` (edit with `visudo`). The `""` means no arguments may be added:

```text
ainir-agent ALL=(ainir-proxy) NOPASSWD: /usr/local/bin/ainir-notes-proxy ""
youruser    ALL=(ainir-proxy) /usr/local/bin/ainir mcp approvals *
```

In the agent's MCP client config, the server command becomes `sudo -n -u ainir-proxy -H /usr/local/bin/ainir-notes-proxy`. You approve from your own terminal with `sudo -u ainir-proxy -H ainir mcp approvals approve <request id> --approver alice` (sudo asks for your password, then AiNIR for alice's passphrase). Keep sudo's default of remembering your password per terminal (`timestamp_type=tty`), so a process without your terminal cannot reuse it.

`scripts/check_separate_os_user.py` builds exactly this setup with three real users on a throwaway Linux or macOS machine and runs in CI on both (`separate-os-user-setup`, `separate-os-user-setup-macos`). As the agent it checks that it cannot read the approver key or the receipt signing key; cannot change the signed configuration, the trust file, or the approval and receipt stores; cannot read, list or delete the workspace directly; cannot start the server, a shell or `ainir mcp approvals` as `ainir-proxy`, or pass arguments to the wrapper; cannot stop the running proxy or read its memory or its environment (the same look as root must see it, so the check is not empty). Then it runs the flow: tools are listed and a read passes through the proxy, a delete waits and does not happen, the person sees the request, a wrong passphrase approves nothing, the right one approves it, the same delete goes through once and another delete does not, and the receipts verify with `--require-signed-config` and alice's key. Do not run it on a computer you use; it creates users and sudo rules.

On macOS the same works: the script makes the users with `dscl` (no login shell, hidden), keeps the paths under `/private/var` and `/usr/local` because `/` is read-only, and uses the same sudoers rules; Python and AiNIR must be installed where the other users can run them but not change them. On Windows, run the proxy under its own account (for example with a scheduled task or a service account) and keep its `.ainir` directory private to that account: the proxy checks Windows access lists itself and refuses to start if anyone other than its own account, `SYSTEM` or `Administrators` can change the trust file, the configuration, the stores or their folders, or read a key or token. Windows has no equivalent of the sudo rule above built in, so how the agent's account starts the proxy is up to you.

## What no tool-call gateway can stop

A proxy decides what happens to the calls that go through it. An agent that can also run any shell command, as a user who can reach the files, does not need to go through it: it can delete the file itself. That is true of every MCP gateway, firewall or policy engine, not only this one. AiNIR's guarantee is about the calls it sees, and its receipts say which calls those were.

To close that path, put the shell behind a gate too ([`ainir shell`](shell_gate.md) hides the home folder and the gate's own files from whatever it cannot prove, but the workspace stays reachable), or give the agent no raw shell (or one inside a sandbox: a container, a VM, or an OS sandbox with no write access to the workspace and no access to the proxy user's files), and give it the protected resources only through the proxy. The steps above, a separate user plus a sandboxed or absent shell, are what make the approval the only way to the delete.

## Receipts

Receipts go to `--receipts` (default `~/.ainir/receipts/<profile_id>/mcp_call_receipts.jsonl`), one JSON object per line, signed with `--signing-key` (default `~/.ainir/keys/ainir_signing_key.pem`, created on first use; its key id is printed to stderr).

Each receipt records the decision, whether the call was forwarded, the plain-English reason, the failed checks, the profile and approval it was decided under, the full envelope, host context and assessment, and the SHA-256 of the previous receipt. See [`signed_receipts.md`](signed_receipts.md) for the format and what a signature does and does not prove.

```bash
ainir mcp receipts verify ~/.ainir/receipts/example.notes.v1 --trusted-key ~/.ainir/keys/ainir_signing_key.pub.pem
ainir mcp receipts replay ~/.ainir/receipts/example.notes.v1 --profile /tmp/notes/approved
```

`verify` checks every signature, self-hash and chain link. `replay` re-runs every recorded decision with AiNIR's preflight and reports any decision that would come out differently.

## Limits

- **OAuth is JWT access tokens and client credentials.** The listener checks JWT access tokens against the authorization server's keys; opaque tokens that need introspection (RFC 7662) are not supported. For an upstream, the proxy gets tokens with the client-credentials grant; it does not run the interactive authorization-code flow itself.
- **Credential scanning is pattern matching.** It catches the common formats (private keys, bearer tokens, provider API keys, JWTs, `password=…`, and values assigned to settings named like credentials such as `AWS_SECRET_ACCESS_KEY=…`), not every secret, and cannot look inside images or blobs. Untrusted content is handled structurally instead: after it, changes need a person.
- **Untrusted content is tracked per proxy.** One proxy process (one stdio session, or everything one HTTP proxy serves) shares one state, and it is not cleared before its window ends, short of using a new receipt directory.
- **Approvals live on one machine.** The approval store is a local directory. Open requests survive a restart: the proxy signs each request with its receipt key and, on start, picks up the ones that are intact, signed by that key, unused and not expired. A damaged or planted request is ignored and never honoured; the same call then opens a new one. A used marker that is damaged still counts as used.
- **Snapshots are files, not a database transaction.** A rollback restores the files a call named. It cannot undo effects a tool has outside them.
- **Tested with the official SDK clients, not every app.** CI drives the proxy with the official Python and TypeScript MCP clients, the reference filesystem server and the desktop apps' configuration formats; Claude Code was checked by hand. Claude Desktop, Cursor, VS Code, Codex, Windsurf and Gemini CLI are not run (see "Check it in your desktop app"). Clients that send JSON-RPC batches will see those batches refused.
- **Paths are checked as the profile describes them.** With the reference filesystem server, an absolute path inside the workspace and `create_directory` are refused, because the drafted contracts resolve relative paths and snapshot files, not folders. Adjust the profile if you need them.
- **Not a production runtime.** Receipts keep `production_runtime_ready: false`, like every other AiNIR RC artifact.
