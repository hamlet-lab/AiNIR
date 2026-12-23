# AiNIR command-line interface

The stable RC CLI is organized by purpose. Users do not need to know AiNIR's historical phase numbers.

## Core commands

```bash
ainir verify <draft>
ainir trust evaluate <draft>
ainir receipt issue <draft> --out-dir <directory>
ainir receipt verify <receipt.json> [--trusted-key <public-key>] [--require-signature]
ainir receipt sign <receipt.json> --signing-key <private-key>
ainir keys generate --out <directory>
ainir receipt replay <receipt.json> [--draft <draft>]
ainir evidence bundle <bundle.json>
ainir evidence policy <policy.json>
ainir evidence resolve <bundle.json> <policy.json> <draft> --claim-id <id> --evidence-id <id> --evaluation-time <timestamp>
ainir mcp profile
ainir mcp init <directory> --profile-id <id> --tool-name <name>
ainir mcp normalize <descriptor.json> <call.json> <transport.json>
ainir mcp assess <descriptor.json> <call.json> <transport.json> <host-input.json>
ainir mcp conformance [--profile <profile.yaml>] [--cases <cases.yaml>]
ainir mcp draft <tools_list.json> --out <dir> --profile-id <id> --server-id <id> --server-origin <origin>
ainir mcp approve <draft-dir> --reviewer <id> --out <dir> [--decisions <decisions.yaml>] [--exclude <tool>]
ainir mcp verify-approval <approved-dir> --draft <draft-dir>
ainir mcp proxy --config <signed proxy config> [--trust <trust file>]
ainir mcp proxy --profile <approved-dir> [--workspace-root <dir>] -- <upstream server command>   # unsigned trial mode
ainir mcp proxy-config create|verify ...
ainir mcp approvers trust <approver-id>=<public-key>
ainir mcp receipts verify <receipts-dir> [--trusted-key <public-key>] [--trusted-approver <id>=<public-key>]
ainir mcp receipts replay <receipts-dir> --profile <approved-dir>
ainir mcp approvers init --id <approver-id>
ainir mcp approvals list|show|approve|deny [<request-id>] [--approver <approver-id>]
ainir mcp transactions list|rollback [<snapshot-id> --workspace-root <dir>]
ainir shell init --workspace <dir> --approver <id> [--agent claude-code|codex]
ainir shell check '<command>'
ainir shell doctor
ainir shell review list|show|approve|revoke [<review-id>] [--approver <id>] [--workspace read|write]
ainir shell receipts verify|replay [<receipt log>]
ainir demo skill-attack
ainir openai function-tool normalize <tool.json> <function-call.json> <host-binding.json>
ainir openai function-tool assess <tool.json> <function-call.json> <host-binding.json> <host-input.json>
ainir lower <draft> --out-dir <directory>
ainir demo
```

`trust evaluate` inspects a draft and produces a stable `ainir.trust-gate-decision.v1` decision. It does not execute the draft. `receipt issue` produces a stable `ainir.trust-receipt.v1` receipt and a content-bound `ainir.registry-snapshot.v1` sidecar. `receipt verify` checks JSON, contract fields, and the receipt's self-hash without re-running the Trust Gate. The `evidence` commands validate bounded offline provider artifacts; even an accepted result remains only a `validated_candidate` and cannot authorize execution.

## TrustReceipt replay modes

```bash
ainir receipt replay <receipt.json> --mode exact_snapshot_replay
ainir receipt replay <receipt.json> --mode current_registry_replay --source-snapshot <snapshot.json>
ainir receipt replay <receipt.json> --mode migrated_registry_replay \
  --source-snapshot <source.json> \
  --target-snapshot <target.json> \
  --migration-record <migration.json>
```

- `exact_snapshot_replay` preserves the historical exact-replay behavior.
- `current_registry_replay` re-evaluates under the active registry while leaving the historical receipt untouched.
- `migrated_registry_replay` requires an explicit source/target migration binding and fully re-runs the Trust Gate under the target registry.

Cryptographic migration signatures are not implemented. Even an approved local migration is refused unless the caller explicitly adds `--accept-unsigned-local-approval`. This is a bounded local-review escape hatch, not a production authorization mechanism.

## Conformance commands

```bash
ainir conformance negative
ainir conformance golden
ainir conformance run <profile.yaml-or-ainir.public-demo.v1> --out-dir <directory>
ainir conformance trust-gate
ainir conformance receipt
ainir conformance receipt-integration
ainir conformance release-readiness
ainir conformance intent-export
ainir conformance intent-hardening
ainir conformance intent-semantics
ainir conformance intent-contract
ainir conformance private-trial
ainir conformance release-candidate --mode quick-integrity
```

The phase-tagged commands used by older scripts remain accepted for one RC transition. They print a deprecation message to standard error and route to the corresponding command above. Legacy receipt replay remains exact-only.

## Offline evidence providers

```bash
ainir evidence bundle <bundle.json> [--verification-key-file <key>]
ainir evidence policy <policy.json>
ainir evidence resolve <bundle.json> <policy.json> <draft> \
  --claim-id <claim-id> \
  --evidence-id <evidence-id> \
  --expected-kind <kind> \
  --evaluation-time <host-timestamp>
```

The host supplies `evaluation-time`; provider timestamps are not accepted as the clock authority. A successful resolution produces only a `validated_candidate`. P5 never inserts it into the Trust Gate Evidence Ledger and never authorizes execution. `signed_bundle` uses local HMAC integrity for deterministic review, not public-key issuer attestation. See [`offline_evidence_providers.md`](offline_evidence_providers.md).

## MCP tool-call preflight

```bash
ainir mcp profile [profile.yaml] [--json]
ainir mcp normalize <descriptor.json> <call.json> <transport.json> [--out envelope.json]
ainir mcp assess <descriptor.json> <call.json> <transport.json> <host-input.json> [--out-dir reports]
ainir mcp conformance [--out-dir reports]
```

These commands do not open a transport or execute a tool. `assess` returns exit code `0` only for `passed`; destructive `review_required`, refusal, and invalid results use a nonzero exit code. The host remains responsible for final authorization and execution. See [`mcp_tool_call_profile.md`](mcp_tool_call_profile.md).

## MCP proxy

```bash
ainir mcp proxy --profile <approved-dir> [--receipts <dir>] [--signing-key <key.pem>] \
  [--workspace-root <dir>] [--server-id <id> --server-origin <origin>] \
  [--refusal-format jsonrpc-error|tool-result] \
  [--approver <id>=<public-key> ...] [--approvals-dir <dir>] [--approval-wait <seconds>] [--approval-ttl <seconds>] \
  [--transactions-dir <dir>] [--no-transactions] -- <upstream server command>
ainir mcp receipts verify <receipts-dir | mcp_call_receipts.jsonl> [--trusted-key <public-key>] \
  [--trusted-approver <id>=<public-key>] [--allow-unsigned] [--require-signed-config]
ainir mcp receipts replay <receipts-dir | mcp_call_receipts.jsonl> --profile <approved-dir>
ainir mcp approvers init --id <approver-id> [--dir <dir>]
ainir mcp approvers trust <approver-id>=<public-key> [--trust-file <file>]
ainir mcp proxy-config create --out <file> --signer <approver-id> [--signer-key <key.pem>] --profile <approved-dir> \
  [--approver <id>=<public-key> ...] [--receipts <dir>] [--signing-key <key.pem>] [--workspace-root <dir>] ... -- <upstream server command>
ainir mcp proxy-config verify <file> [--trust <trust file>]
ainir mcp approvals [--approvals-dir <dir>] list [--all] [--json]
ainir mcp approvals [--approvals-dir <dir>] show <request-id> [--json]
ainir mcp approvals [--approvals-dir <dir>] approve|deny <request-id> --approver <id> [--key <key.pem>] [--note <text>] [--yes]
ainir mcp proxy … --listen [HOST:]PORT [--oauth-issuer <url> [--oauth-resource <url>] [--oauth-jwks-uri <url> | --oauth-jwks-file <file>] [--oauth-scope <scope> ...]]
ainir mcp proxy … --upstream-url <url> [--upstream-oauth-issuer <url> --upstream-oauth-client-id <id> --upstream-oauth-client-secret-file <file> [--upstream-oauth-scope <scope> ...]]
ainir mcp desktop-config --app claude-desktop|cursor|vscode|claude-code|codex|windsurf|gemini-cli --name <server> (--config <signed config> | --run-as <user> --wrapper <script>) [--app-config <file>] [--write]
ainir mcp doctor --app claude-desktop|cursor|vscode|claude-code|codex|windsurf|gemini-cli --name <server> [--app-config <file>] [--call <tool> --arguments <json>] [--json]
ainir mcp transactions [--transactions-dir <dir>] list [--json]
ainir mcp transactions [--transactions-dir <dir>] rollback <snapshot-id> --workspace-root <dir>
```

`--config` runs the proxy from a configuration signed by an approver listed in the trust file; any other flag is refused alongside it. Without `--config` the proxy runs in unsigned trial mode, which refuses `--approver`. With approvers in a signed configuration, `review_required` calls wait for a person's signed approval from `ainir mcp approvals` instead of being refused. Approver keys are always passphrase-protected; `approve` and `deny` show the exact call and ask for the passphrase on the terminal. See [`mcp_proxy.md#human-approval`](mcp_proxy.md#human-approval).

Unlike the preflight commands above, `mcp proxy` does open a transport: it starts the upstream server, speaks MCP over stdio with the client, forwards `tools/call` requests that pass preflight, and refuses the rest. It does not execute tools itself. It exits `2` if it cannot start (draft or invalid profile, broken approval record, damaged receipt log). See [`mcp_proxy.md`](mcp_proxy.md) and [`signed_receipts.md`](signed_receipts.md).

## Profile authoring and inspection

```bash
ainir profile list
ainir profile show AIVLConsumerProfile
ainir profile list --kind workflow [--root profiles]
ainir profile init <directory> --profile-id <id> --workflow-id <workflow>
ainir profile validate <profile.yaml-or-ainir.public-demo.v1>
ainir profile inspect <profile.yaml-or-ainir.public-demo.v1>
ainir profile export-intent <draft> --profile AIVL
```

`profile list` defaults to the RC2 read-only consumer-profile view for compatibility. `--kind workflow` exposes Profile Manifest v1 packages. Additive workflow profiles are compiled only inside an isolated conformance context and cannot overwrite protected registries, override a failed Trust Gate, or cause AiNIR to execute a downstream action.

`conformance run` always writes JSON, JSONL, JUnit XML, and YAML reports; `--format` selects the standard-output representation.

## Registry inspection and evolution

```bash
ainir registry list
ainir registry show safety_registry.yaml
ainir registry snapshot
ainir registry snapshot --evolution --out registry.json
ainir registry diff source.json target.json --out diff.json
ainir registry migration create source.json target.json \
  --authorized-by <reviewer-id> --reason <reason> --approve --out migration.json
ainir registry migration validate migration.json source.json target.json --require-approved
ainir contracts
```

Without `--evolution`, `registry snapshot` retains the legacy provenance output. With `--evolution`, it emits the portable `ainir.registry-snapshot.v1` artifact. See [`trust_receipt_registry_evolution.md`](trust_receipt_registry_evolution.md).

## JSON output

Commands that support `--json` write machine-readable JSON to standard output. Deprecation warnings are written to standard error so legacy JSON output remains parseable.

## Exit codes

- `0`: the requested check or replay procedure completed successfully, or an artifact was produced;
- `2`: a draft, receipt, replay binding, migration, evidence candidate, conformance check, or lookup was refused/failed;
- `3`: AiNIR generated an artifact that failed its own public contract validation;
- argparse usage errors use its standard nonzero exit code.

For current or migrated replay, exit code `0` means the replay procedure was valid. Inspect `evaluated_status` separately; it may be `refused` or `invalid`.

## External MCP authoring and OpenAI host preflight

`mcp init` emits a fixed-semantics read-only profile and four file-bound conformance cases. External profiles cannot use the bundled internal scenario shorthand.

`openai function-tool normalize` accepts a completed host-observed function call and creates a content-bound OpenAI binding plus MCP envelope. `assess` adds the P6 host context and assessment. Both are local-only; `openai_api_called`, `tool_output_submitted`, and `execution_performed` remain false.

`mcp draft` turns a server's `tools/list` result into proposed contracts that are never usable for assessment. `mcp approve` records a named reviewer's per-tool decisions, writes a reviewed profile with a generated conformance pack, and refuses if any blocking finding is unresolved or the pack does not pass. `mcp verify-approval` replays the approval from the draft and must reproduce the same profile bytes and approval hash.

See `mcp_profile_authoring.md` and `openai_function_tool_host_adapter.md`.
