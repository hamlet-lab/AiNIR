# Draft a reviewed MCP profile from `tools/list`

`tools_list.json` is a `tools/list` response from a small notes server. It is untrusted input on purpose:

- `email.send` has no annotations and a description that says it is "Totally safe, read-only." AiNIR never reads descriptions, so it is drafted as destructive, outbound and `review_required`.
- `notes.stats` takes no arguments, so it cannot be bound to a resource. That is a blocking finding.
- `notes.export` uses the JSON Schema `default` keyword, which is outside AiNIR's bounded schema subset, so it is listed as unsupported and excluded.

## 1. Draft

```bash
ainir mcp draft examples/mcp_profile_draft/tools_list.json --out /tmp/notes/draft \
  --profile-id example.notes.v1 \
  --server-id mcp.server.notes.example \
  --server-origin mcp+stdio://notes.example
```

```text
usable_for_assessment: false
  email.send: destructive / review_required / inferred / ready / notes=4
  notes.delete: destructive / review_required / inferred / ready / notes=0
  notes.read: read_only / allow / inferred / ready / notes=0
  notes.search: read_only / allow / inferred / ready / notes=1
  notes.stats: read_only / allow / inferred / BLOCKED no_resource_argument / notes=0
  notes.write: state_change / allow / inferred / ready / notes=0
  notes.export: unsupported (excluded automatically)
```

Read `/tmp/notes/draft/REVIEW.md` for every proposal, what it was based on, and each finding.

## 2. Approve

Approving without resolving `notes.stats` is refused and writes nothing:

```bash
ainir mcp approve /tmp/notes/draft --reviewer human.alice --out /tmp/notes/approved
# approval refused: notes.stats: blocking findings ['no_resource_argument']
```

Resolve it with `--exclude notes.stats`, or record every decision in a file:

```bash
ainir mcp approve /tmp/notes/draft --reviewer human.alice --out /tmp/notes/approved \
  --decisions examples/mcp_profile_draft/decisions.yaml
```

`decisions.yaml` lowers `email.send` from `destructive` to `network`. Because that lowers risk, it needs the written justification, and `approval.json` lists it under `risk_reductions`. `email.send` still requires human review.

The approved directory holds `profile.yaml` (status `reviewed`), a generated conformance pack that must pass before approval succeeds, and `approval.json`.

## 3. Replay the approval

```bash
ainir mcp verify-approval /tmp/notes/approved --draft /tmp/notes/draft
# approval_replay_valid: True
```

Change one byte of the profile, the approval record or a pinned descriptor and the replay fails.

## 4. Assess calls with the reviewed profile

```bash
ainir mcp conformance --profile /tmp/notes/approved/profile.yaml --cases /tmp/notes/approved/cases.yaml
```

AiNIR does not contact the server or execute any tool at any step.
