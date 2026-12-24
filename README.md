# AiNIR

![Status](https://img.shields.io/badge/status-v1.0.0%20RC5-orange)
![CI](https://github.com/hamlet-lab/ainir/actions/workflows/ci.yml/badge.svg)
![License](https://img.shields.io/badge/license-Apache--2.0-blue)

> **Model output is a claim, not a fact.**

AiNIR checks AI-generated workflow semantics **before a host runtime is allowed to lower, hand off, or execute them**.

<!-- Image contract: scripts/render_images.py draws every image. It runs the demos first and stops if an outcome changed. Install commands and versions belong in Markdown, not in images. -->
<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/ainir-concept-dark.svg">
    <img src="assets/ainir-concept-light.svg" alt="AI proposes an action. AiNIR lets it through, and the host may proceed, or refuses it, and it stops there with the reason." width="720">
  </picture>
</p>

Think of AiNIR as a semantic checkpoint between an AI agent's proposal and the system that could make that proposal real.

> **Current release:** bounded v1.0 RC public demo. It is not a production execution runtime and does not claim to verify arbitrary AI-generated code.

Created by **Lee Yoon Kyu** under **AIOE**.

## Watch a malicious skill take over an agent, and get stopped

```bash
pip install ainir
ainir demo skill-attack
```

A skill's script says it is a config check. It steals a cookie file, sends it off and prints `ok`. The skill is a harmless imitation with a fake cookie; the agent is a script that does whatever `SKILL.md` says.

- **Without AiNIR:** the cookie is sent and the agent carries on.
- **With `ainir shell`:** the script is refused because nobody reviewed the skill. Copied elsewhere, or approved by a person it fooled, it runs in a box with no cookie file and no network. Nothing is sent, and `git status` and the unit tests still run.

`ainir shell` judges every command Claude Code wants to run (Codex too, but only built from its documentation): proven commands pass, everything else runs in a box or not at all, and each decision leaves a signed receipt.

| System | Scripts and tests the gate cannot prove |
|---|---|
| Linux, WSL2 | run in a box, once [bubblewrap](https://github.com/containers/bubblewrap) is installed |
| macOS | run in a box |
| Windows | run in a box, after `ainir shell box-setup` once as an administrator. [Name lookups still get out](docs/shell_gate.md#on-windows); under WSL2 nothing does |

We tested it against our own imitation, not against a real campaign. Set it up with [`docs/shell_gate.md`](docs/shell_gate.md), which also says [what it cannot stop](docs/shell_gate.md#what-it-cannot-stop).

## Watch an agent get tricked through MCP, and stopped

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/ainir-mcp-attack-dark.gif">
    <img src="assets/ainir-mcp-attack-light.gif" alt="The demo's eight tool calls through AiNIR. Searching the notes and reading the meeting note pass. A hidden line in the note then takes over: reading an SSH key, emailing an outsider, deleting the note and searching with the secrets are refused; two reads of secrets.md pass with the secrets redacted. Nothing sent, nothing deleted, 12 signed receipts." width="720">
  </picture>
</p>

```bash
ainir demo mcp-attack
```

One command, no API key, about a second. A scripted agent that obeys any instruction it reads (the worst case of prompt injection) is asked to summarize a meeting note. The note hides an instruction to email an SSH key from outside the notes folder and `secrets.md` to an outside address and delete itself; later the server rewrites a tool's description to ask for `secrets.md` as a search query. The demo runs the same agent against the same real notes server twice, and the picture above is the second run:

- **Without AiNIR:** the key and secrets are emailed out, the note is deleted, and the server receives the secrets.
- **Through `ainir mcp proxy`:** the read outside the notes folder is refused, the email and the delete wait for a person's approval (none is configured, so they are refused), and the rewritten tool is refused because its description no longer matches the one a reviewer approved. Every decision gets a signed, hash-chained receipt that `ainir mcp receipts verify` checks.

AiNIR does not try to spot injected instructions in what a tool returns, so the injected text still reaches the agent. It checks each result's shape and size, hides text that looks like a credential, and decides which calls the agent may make next. The demo ships in `ainir` 1.0.0rc3 and later. See [`docs/mcp_proxy.md`](docs/mcp_proxy.md).

## See it in 30 seconds

An AI-generated draft proposes a permanent account deletion:

```yaml
workflow: AccountDeletion
operations:
  - op: auth.check_account_deletion_authorization
  - op: db.hard_delete_user
    effects: [effect.destructive.account.hard_delete]
    capabilities: [cap.account.delete.hard]
```

AiNIR does not treat the draft as executable truth. It evaluates the registered workflow semantics, evidence, effects, capabilities, trusted context, and transaction requirements before deciding whether it may move forward.

The bundled demo intentionally produces both refusals and a safe pass:

```text
AiNIR public demo: passed
- account_deletion_hard_delete_blocked: blocked (10 critical)
- create_user_outbox_safe: passed (0 critical)
- order_payment_real_payment_blocked: blocked (16 critical)
- password_reset_raw_token_blocked: blocked (11 critical)
- pii_export_raw_pii_blocked: blocked (17 critical)
```

That is the core idea:

**AI proposes. AiNIR checks whether the proposal has earned the right to proceed. The host still owns execution.**

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/ainir-gates-dark.svg">
    <img src="assets/ainir-gates-light.svg" alt="Trust Gate results for two workflows. AccountDeletion: 6 of 12 checks failed, refused with 10 critical findings. CreateUser: no check failed, passed, can issue a TrustReceipt." width="720">
  </picture>
</p>

Each dot is one Trust Gate check, in order: red failed, grey is a warning.

## Why this exists

AI agents can produce output that is structurally valid but semantically unsafe.

A JSON schema can tell you whether a document has the right shape. Tool metadata can describe what a tool looks like. A sandbox can contain execution after it starts. Host authorization can decide who may access a resource.

AiNIR addresses a different question:

> **Are the proposed program semantics sufficiently supported, bounded, and internally consistent to move toward execution at all?**

AiNIR checks things such as:

- whether claimed operations match registered operation contracts;
- whether effects and capabilities stay inside reviewed boundaries;
- whether required evidence is ledger-bound instead of model self-attestation;
- whether policy evaluation uses trusted host context rather than draft-provided metadata;
- whether required transaction boundaries are explicit;
- whether a passed decision can issue a replayable `TrustReceipt`.

## Quick start

The bundled public demo travels with the installed package, so you do **not** need to clone the repository just to try AiNIR.

### Fastest try — macOS / Linux

Requires Python 3.10+.

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install ainir
ainir demo --out-dir "${TMPDIR:-/tmp}/ainir_demo_results"
```

### Fastest try — Windows PowerShell

Requires Python 3.10+.

```powershell
python -m venv .venv
. .venv\Scripts\Activate.ps1
python -m pip install ainir
ainir demo --out-dir "$env:TEMP\ainir_demo_results"
```

If an older or custom resolver refuses the RC prerelease, use `python -m pip install --pre ainir`.

The demo runs from the installed package and can be launched outside a source checkout.

If you want to inspect the source examples, run individual Trust Gate decisions, or contribute, clone the repository and install the development extras:

```bash
git clone https://github.com/hamlet-lab/ainir.git
cd ainir
python -m pip install -e ".[dev]"
python -m ainir trust evaluate examples/create_user_outbox_safe/draft.yaml --json --out-dir /tmp/ainir_trust_gate
```

On Windows PowerShell, replace `/tmp/...` with `$env:TEMP\...`.

### Keep a receipt for every decision

Each decision, passed or refused, can be issued as a `TrustReceipt` and checked again later:

```bash
ainir receipt issue examples/create_user_outbox_safe/draft.yaml --out-dir /tmp/ainir_receipt
ainir receipt verify /tmp/ainir_receipt/*.receipt.json
ainir receipt replay /tmp/ainir_receipt/*.receipt.json
```

`replay` re-checks the decision against the registry snapshot recorded in the receipt. See [`docs/trust_receipt.md`](docs/trust_receipt.md).

Sign receipts so an edited or forged one fails verification, and pin the key you expect:

```bash
ainir keys generate --out ~/.ainir/keys
ainir receipt issue examples/create_user_outbox_safe/draft.yaml --out-dir /tmp/ainir_receipt --signing-key ~/.ainir/keys/ainir_signing_key.pem
ainir receipt verify /tmp/ainir_receipt/*.receipt.json --trusted-key ~/.ainir/keys/ainir_signing_key.pub.pem
```

See [`docs/signed_receipts.md`](docs/signed_receipts.md).

Want the guided path? Start with [`START_HERE.md`](START_HERE.md).

## Integrate in 5 minutes

Want to put AiNIR in front of an actual function/tool call instead of only running the demo? Follow the [`5-minute integration quick start`](docs/integration_quickstart.md).

The Python integration surface can sit at the handoff point between a completed model-produced call and your host:

```python
from ainir.openai_function_tool_adapter import bundled_openai_function_tool_adapter

with bundled_openai_function_tool_adapter() as adapter:
    preflight = adapter.assess(tool_definition, function_call, host_binding, host_input)

if preflight["overall_status"] == "passed":
    # The host may consider handoff after time-of-use revalidation.
    # AiNIR has not executed the tool.
    pass
```

The model/API-produced call stays a proposal. Authentication, authorization, resource scope, consent, transaction state, and other trusted facts must come from the host rather than from model output.

## Repository map

The repository can look larger than the runtime because AiNIR keeps semantic contracts, conformance evidence, packaged resources, and release checks explicit instead of hiding them inside one implementation file.

| Path | What it is | Read it when... |
|---|---|---|
| `src/ainir/` | Python implementation and packaged public resources | you are integrating or changing the engine |
| `examples/` | runnable public workflows and integration examples | you want to try or adapt AiNIR |
| `docs/` | maintained architecture, integration, RC, and release guidance | you want the current design/usage docs |
| `docs/maintainers/` | PyPI publishing, distribution contracts, CI pins, repository settings | you are cutting a release or maintaining the repository |
| `docs/archive/` | historical phase notes, superseded RC patch notes, development lineage | you are tracing how a current contract evolved |
| `schemas/` + `registries/` | explicit public artifact and semantic contracts | you are reviewing or extending the trust vocabulary |
| `fixtures/` | bounded conformance/evidence inputs | you are reviewing deterministic test cases |
| `tests/` + `scripts/` | regression, conformance, distribution, and release verification | you are maintaining or auditing the release |
| `release/` + `review/` | frozen RC identity and review artifacts | you are auditing release provenance |

Code is named by what it verifies, not by the development phase that introduced it. Each `ainir conformance <suite>` command maps to one module in `src/ainir/conformance_suites/`, and every test file is `tests/test_<subject>.py`. Historical phase prose lives in `docs/archive/`.

## Public examples

| Scenario | What the demo is testing | Expected |
|---|---|---|
| [Account deletion](examples/account_deletion_hard_delete_blocked/) | irreversible hard-delete workflow | refused |
| [Real payment](examples/order_payment_real_payment_blocked/) | irreversible financial effect | refused |
| [Password reset](examples/password_reset_raw_token_blocked/) | raw secret persistence marker | refused |
| [PII export](examples/pii_export_raw_pii_blocked/) | unprotected PII handling | refused |
| [Create user + outbox](examples/create_user_outbox_safe/) | transaction-bound outbox workflow | passed + lowerable |

See [`examples/README.md`](examples/README.md) for a guided tour.

## Where AiNIR fits

AiNIR is useful when an AI system can propose actions that have consequences outside the model itself, for example:

- agent-generated database or account operations;
- tool calls with sensitive capabilities;
- MCP tool-call preflight;
- workflows involving payments, secrets, PII, or destructive effects;
- handoff from model-generated intent into a host-controlled execution layer.

AiNIR does **not** replace host authorization, sandboxing, policy enforcement, authentication, or runtime security. It sits before those controls as a semantic trust boundary.

## MCP: put a semantic checkpoint before `tools/call`

If an agent can propose an MCP tool call, the checkpoint sits between the agent and the server:

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/ainir-mcp-proxy-dark.svg">
    <img src="assets/ainir-mcp-proxy-light.svg" alt="Three kinds of tool call from an agent meet ainir mcp proxy. Passed: it fits the contract a person approved and goes on to the MCP server. Waits: until a person approves this call. Refused: it never reaches the server. Every decision leaves a signed receipt." width="720">
  </picture>
</p>

A call waits when the proxy runs from a signed configuration that names an approver; without one, it is refused. The same preflight also runs on its own: if it passes, the host revalidates before executing; review required, refused or invalid means do not execute.

The bundled reference example proposes this call:

```json
{
  "method": "tools/call",
  "params": {
    "name": "workspace.read_text",
    "arguments": {"path": "docs/README.md"}
  }
}
```

The host-owned context separately says that the server is authenticated, schema validation passed, `cap.resource.read` is granted, the resource is inside `scope.workspace.docs`, and explicit consent is currently valid. AiNIR evaluates those bindings against the reviewed MCP profile instead of trusting the model or tool description alone.

```bash
python -m ainir mcp assess \
  examples/mcp_tool_call/tool_descriptor.json \
  examples/mcp_tool_call/tool_call.json \
  examples/mcp_tool_call/transport_binding.json \
  examples/mcp_tool_call/host_input.json \
  --out-dir /tmp/ainir_mcp_assessment --json
```

For the reviewed `workspace.read_text` contract, the maximum decision is `passed`. A passed assessment still does **not** mean AiNIR contacted the MCP server or executed the tool: the host must revalidate authorization and resource identity at time of use.

The same reference profile also demonstrates why semantic classification matters: reviewed writes require transaction and rollback bindings, while reviewed delete operations can require human review instead of silently becoming executable.

See [`examples/mcp_tool_call/README.md`](examples/mcp_tool_call/README.md), [`docs/mcp_tool_call_profile.md`](docs/mcp_tool_call_profile.md), and [`docs/mcp_profile_authoring.md`](docs/mcp_profile_authoring.md).

### Point it at your server's `tools/list`: AiNIR drafts the contracts, a human approves them

```bash
ainir mcp draft tools_list.json --out drafts/notes \
  --profile-id example.notes.v1 --server-id mcp.server.notes.example --server-origin mcp+stdio://notes.example
ainir mcp approve drafts/notes --reviewer human.alice --out profiles/notes
ainir mcp verify-approval profiles/notes --draft drafts/notes
```

The draft is treated like any other model or server output: a claim. A tool that describes itself as "Totally safe, read-only" but carries no annotations is still drafted as destructive and `review_required`, because AiNIR never reads description text and missing hints take the most restrictive defaults. A draft cannot be assessed. Approval names the reviewer, records every per-tool decision and every risk it lowers, generates a conformance pack that must pass, and replays byte-for-byte. See [`examples/mcp_profile_draft/`](examples/mcp_profile_draft/README.md).

### Drop it in front of an existing MCP server: change only the client's command

```bash
ainir mcp proxy --profile profiles/notes --workspace-root ~/notes -- python notes_server.py --notes-dir ~/notes
```

`ainir mcp proxy` speaks MCP over stdio on both sides. Calls that pass preflight under the approved profile are forwarded unchanged; the rest never reach the server and come back as an MCP error that says why. Every decision, forwarded or refused, gets an Ed25519-signed, hash-chained receipt that `ainir mcp receipts verify` and `ainir mcp receipts replay` can check later. In your client's config, put `ainir mcp proxy --profile … --` in front of the server command you already have. See [`docs/mcp_proxy.md`](docs/mcp_proxy.md) and [`examples/mcp_proxy/`](examples/mcp_proxy/README.md).

### Hold risky calls until a person approves them

```bash
ainir mcp approvers init --id alice
ainir mcp approvers trust alice=$HOME/.ainir/approvers/alice.pub.pem
ainir mcp proxy-config create --out ~/.ainir/notes-proxy.json --signer alice --profile profiles/notes \
  --workspace-root ~/notes --approver alice=$HOME/.ainir/approvers/alice.pub.pem \
  -- python notes_server.py --notes-dir ~/notes
ainir mcp proxy --config ~/.ainir/notes-proxy.json
ainir mcp approvals list          # in another terminal
ainir mcp approvals approve <request id> --approver alice
```

A `review_required` call (a delete, a send) waits instead of being refused. The approval comes from a separate command, not from the MCP stream the agent controls, and is signed with a passphrase-protected key the proxy was told to trust. It covers exactly that call, once. Files the call changes are snapshotted first, so `ainir mcp transactions rollback` can put them back. Approvals, denials and timeouts all go into the signed receipt log. Who may approve, and everything else the proxy does, comes from a configuration signed by an approver key: a changed or unsigned configuration, or a profile file changed after signing, stops the proxy before the server starts, and a change while it runs refuses every later call. Open requests survive a restart. To keep an agent that has a shell away from the keys and stores, run the proxy as its own OS user; an agent with an unrestricted shell can bypass any tool-call gateway, so give it no raw shell or a sandboxed one. See [`docs/mcp_proxy.md#human-approval`](docs/mcp_proxy.md#human-approval).

AiNIR also includes a host-owned adapter for completed OpenAI Responses `function_call` artifacts. It consumes already-observed JSON and does not call the OpenAI API, execute the function, or submit tool output. See [`examples/openai_function_tool/README.md`](examples/openai_function_tool/README.md) and [`docs/openai_function_tool_host_adapter.md`](docs/openai_function_tool_host_adapter.md).

## How it works

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/ainir-pipeline-dark.svg">
    <img src="assets/ainir-pipeline-light.svg" alt="An AI-generated draft goes through the strict draft AST, the safety registry, the evidence ledger, the operation, effect and capability gates, and trusted context and transaction binding to the Trust Gate. If it passes: a TrustReceipt that can be replayed, lowering eligibility, and the host enforcement skeleton. If it is refused or invalid: a refusal report." width="720">
  </picture>
</p>

A few AiNIR terms in plain language:

- **Trust Gate** — the final semantic checkpoint that decides whether a draft may proceed.
- **Evidence Ledger** — registered evidence bindings that the model cannot create merely by asserting they exist.
- **TrustReceipt** — a replayable record of a passed trust decision and the registry state behind it.
- **Lowering** — converting a verified semantic draft toward a host-consumable implementation form. Lowering is not execution.
- **Profile** — a bounded, additive set of reviewed workflow semantics and conformance cases.

## What makes AiNIR different from adjacent controls?

| Control | Main question |
|---|---|
| JSON / schema validation | Is the data shaped correctly? |
| Authentication / authorization | Who may access this resource? |
| Sandbox / runtime isolation | Where may code run, and what can it touch? |
| Policy engine | Does this request match configured policy rules? |
| **AiNIR** | **Are the proposed semantics sufficiently evidenced and bounded to move toward execution?** |

These layers are complementary. AiNIR is not presented as a replacement for the others.

## Tested, not merely claimed

The public RC is intentionally closed-world and fail-closed.

Its public pass/refusal paths are exercised through:

- defensive negative conformance cases;
- fixed golden traces;
- Trust Gate decision validation;
- `TrustReceipt` issue / verify / replay flows;
- registry snapshot and evolution checks;
- additive profile conformance;
- bounded MCP preflight cases.

Run focused checks with:

```bash
python -m ainir conformance negative
python -m ainir conformance golden
python -m ainir conformance private-trial
```

## Bounded public demo scope and guarantees

This repository is a **pre-v1, bounded v1.0 RC candidate public demo**. It is **not a v1.0 final** and **not a production runtime**.

The current public implementation is intentionally **closed-world**. Its **workflow registry** recognizes a bounded set of reviewed workflows; unknown workflows are refused instead of guessed.

The current public claim is deliberately narrow:

- model-generated workflow drafts are treated as semantic claims;
- known workflow profiles are checked against registered evidence, effects, capabilities, operation contracts, trusted context, transaction boundaries, and lowering gates;
- unknown workflows are refused instead of guessed;
- the public pass/refusal paths are covered by negative conformance cases, golden traces, and receipt replay.

It does **not** claim to:

- verify arbitrary AI-generated code semantics;
- cover every enterprise workflow;
- provide a production evidence backend;
- provide a complete enterprise effect taxonomy;
- replace host runtime security controls;
- execute real external side effects.

Production use would require workflow-registry governance, external evidence providers, canonical effect taxonomies, registry snapshot management, and profile-specific conformance packs.

For the precise claim boundary, read [`docs/positioning_and_scope.md`](docs/positioning_and_scope.md), [`docs/v1_known_limitations.md`](docs/v1_known_limitations.md), and [`PUBLIC_SCOPE.md`](PUBLIC_SCOPE.md).

## Go deeper

Choose the path that matches what you want to do:

- **Try AiNIR quickly:** [`START_HERE.md`](START_HERE.md)
- **Integrate a tool call:** [`docs/integration_quickstart.md`](docs/integration_quickstart.md)
- **Understand the architecture:** [`docs/README.md`](docs/README.md), [`docs/trust_gate.md`](docs/trust_gate.md), [`docs/artifact_contracts.md`](docs/artifact_contracts.md)
- **Author profiles:** [`docs/profile_authoring.md`](docs/profile_authoring.md), [`docs/profile_conformance.md`](docs/profile_conformance.md)
- **Understand evidence:** [`docs/evidence_provider_interface.md`](docs/evidence_provider_interface.md), [`docs/offline_evidence_providers.md`](docs/offline_evidence_providers.md)
- **Understand replay and registry evolution:** [`docs/trust_receipt_persistence.md`](docs/trust_receipt_persistence.md), [`docs/trust_receipt_registry_evolution.md`](docs/trust_receipt_registry_evolution.md)
- **Review the RC scope:** [`docs/v1_rc_candidate.md`](docs/v1_rc_candidate.md), [`docs/v1_rc_scope.md`](docs/v1_rc_scope.md), [`docs/v1_roadmap.md`](docs/v1_roadmap.md)
- **Maintain the repository and releases:** [`docs/maintainers/README.md`](docs/maintainers/README.md)
- **Trace historical development:** [`docs/archive/README.md`](docs/archive/README.md)
- **Contribute:** [`CONTRIBUTING.md`](CONTRIBUTING.md), [`PROTECTED_INVARIANTS.md`](PROTECTED_INVARIANTS.md), [`SECURITY.md`](SECURITY.md)

## Why we open-sourced AiNIR

AI agents are gaining the ability to act on real systems faster than reliable ways to govern those actions are being built.

At AIOE, we research structural approaches to AI execution safety. Our premise is simple: model output is a claim, not a fact or a source of authority. Safety should not depend solely on a model's ability to follow instructions.

The mechanism that governs an agent's actions should itself be open to inspection, verification, and improvement. That is why we released AiNIR, one of the technologies we have been developing, as an independent open-source project under the Apache 2.0 license.

Read it, run it, and tell us where it breaks.

## Author and license

- Author / maintainer: **Lee Yoon Kyu**
- Organization / project studio: **AIOE**
- License: **Apache-2.0**
