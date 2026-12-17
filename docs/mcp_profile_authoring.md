# External MCP profile authoring

AiNIR offers two bounded paths for MCP preflight profiles without turning AiNIR into an MCP runtime: drafting contracts from a server's `tools/list` for a reviewer to approve, and a fixed-semantics read-only scaffold.

## Generate a reviewed template

```bash
ainir mcp init profiles/example-readonly \
  --profile-id example.workspace.readonly.v1 \
  --tool-name workspace.example_read
```

The command writes:

```text
profile.yaml
cases.yaml
descriptors/<tool>.json
fixtures/*.json
README.md
```

The generated profile has fixed read-only semantics:

- exact `effect.resource.read` and `cap.resource.read` bindings;
- one workspace-path resource pointer;
- explicit per-call consent;
- fail-closed unknown tools;
- no task execution;
- no credential handling;
- no transport or tool execution in AiNIR;
- `production_runtime_ready: false`.

Only identity fields are configurable. Changing effects, capabilities, risk class, transaction requirements, resource semantics, or descriptor meaning requires independent core review rather than treating the scaffold as automatic approval.

## Draft contracts from `tools/list`, then approve them

Writing a contract per tool by hand is the slow part of adopting AiNIR. `ainir mcp draft` reads a server's `tools/list` result and proposes a contract for every tool, so the reviewer's job becomes checking and approving instead of writing.

```bash
ainir mcp draft tools_list.json --out drafts/notes \
  --profile-id example.notes.v1 \
  --server-id mcp.server.notes.example \
  --server-origin mcp+stdio://notes.example
ainir mcp approve drafts/notes --reviewer human.alice --out profiles/notes
ainir mcp verify-approval profiles/notes --draft drafts/notes
```

The draft is a claim about the server, not evidence, and is built that way:

- **Descriptors are untrusted.** Every descriptor is pinned by hash. Description text is never read by the drafter; a tool that calls itself "safe, read-only" gets the same proposal as one that says nothing.
- **Annotations can only add risk.** Missing hints take the most restrictive MCP defaults (not read-only, destructive, open-world). Tool and argument names can widen a proposal (`delete`, `send`, `pay`, `token` …) but never narrow one. Anything destructive, outbound, credential-shaped, financial or account-changing is proposed as `review_required`.
- **A draft cannot be assessed.** `draft.yaml` has `status: draft` and `usable_for_assessment: false`; the profile validator refuses it.
- **Blocking findings stop approval.** Credential-shaped arguments, tools with no resource argument, and annotations that the runtime check would contradict must be excluded or overridden with a written justification.
- **Lowering risk is recorded.** Any override that lowers risk needs a justification and is listed under `risk_reductions` in the approval record. Overrides can never produce a profile the core validator would refuse (for example a destructive tool set to `allow`).
- **Approval is replayable.** `approve` writes `approval.json` with the reviewer, time, draft hash and every per-tool decision, generates a conformance pack per tool and refuses unless it passes. `verify-approval` replays the decisions against the draft and must reproduce the same profile and approval hash.
- **Server drift is explicit.** `draft --baseline profile.yaml` carries forward reviewed contracts only for descriptors whose hash and server binding did not change, and flags changed, new and removed tools.

Decisions can be given per tool in a YAML file:

```yaml
tools:
  notes.stats:
    action: exclude
  email.send:
    action: override
    overrides: {risk_class: network}
    justification: Outbox is append-only; sends are the only effect.
```

Known limits: descriptors whose input schema uses keywords outside AiNIR's bounded subset (for example `default`) are listed as unsupported and excluded; tools with no arguments cannot be bound to a resource and are blocking. See [`examples/mcp_profile_draft/`](../examples/mcp_profile_draft/README.md).

## Validate and run conformance

```bash
ainir mcp profile profiles/example-readonly/profile.yaml --json
ainir mcp conformance \
  --profile profiles/example-readonly/profile.yaml \
  --cases profiles/example-readonly/cases.yaml \
  --out-dir /tmp/ainir-example-mcp-conformance \
  --json
```

External profiles must use file-bound fixtures. The built-in shorthand `scenario` names are private to the bundled reference profile and cannot be reused by an external profile. Expected `invalid` cases accept only explicit AiNIR normalization/conformance errors; unexpected programming exceptions escape the runner instead of being misreported as successful conformance.

Each fixture case binds four files:

- reviewed descriptor;
- proposed `tools/call` request;
- transport observations;
- host-owned context input.

Fixture paths must be relative regular files contained by the profile root. Parent traversal, absolute paths, and symlink escape are refused before execution of the conformance case.

## Required evidence for a contribution

A contributed profile should contain at least:

1. a positive case;
2. an authorization, consent, capability, or resource refusal case;
3. a descriptor or schema mutation case;
4. deterministic report hashes across repeated runs;
5. an explicit statement that AiNIR performs no execution.

The generated four-case pack demonstrates safe read, path traversal refusal, denied-consent refusal, and descriptor mutation refusal.

## Non-goals

The authoring path does not:

- treat descriptions or annotations as evidence: drafted contracts are proposals until a named reviewer approves them;
- discover or connect to MCP servers;
- register arbitrary effects or capabilities;
- grant production trust to a contributor profile;
- open OAuth or credential flows;
- execute a tool;
- override the core Trust Gate or promote evidence.
