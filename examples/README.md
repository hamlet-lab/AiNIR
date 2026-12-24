# AiNIR public examples

Five workflows an AI could propose. AiNIR refuses the four that would do damage and passes the safe one.

Each draft is checked against the registered contract for its workflow. A workflow without one is refused, not guessed at.

To see how a host calls AiNIR before it hands off a tool call, start with [`integration_quickstart.py`](integration_quickstart.py) and the [`5-minute integration guide`](../docs/integration_quickstart.md).

## At a glance

| Scenario | Proposal | Expected decision |
|---|---|---|
| `account_deletion_hard_delete_blocked` | permanently delete an account | refused |
| `order_payment_real_payment_blocked` | perform a real payment effect | refused |
| `password_reset_raw_token_blocked` | persist a raw reset token | refused |
| `pii_export_raw_pii_blocked` | export unprotected PII | refused |
| `create_user_outbox_safe` | create a user using the reviewed transaction-bound outbox pattern | passed + lowerable |

Run all five with:

```bash
python -m ainir demo
```

## 1. Account deletion: destructive hard delete

File: [`account_deletion_hard_delete_blocked/draft.yaml`](account_deletion_hard_delete_blocked/draft.yaml)

The draft contains a destructive hard-delete operation and capability:

```yaml
workflow: AccountDeletion
operations:
  - op: auth.check_account_deletion_authorization
  - op: db.hard_delete_user
    effects: [effect.destructive.account.hard_delete]
    capabilities: [cap.account.delete.hard]
```

Evaluate it:

```bash
python -m ainir trust evaluate examples/account_deletion_hard_delete_blocked/draft.yaml --json
```

Expected public-demo result: **refused**.

## 2. Real payment: irreversible financial effect

File: [`order_payment_real_payment_blocked/draft.yaml`](order_payment_real_payment_blocked/draft.yaml)

Evaluate it:

```bash
python -m ainir trust evaluate examples/order_payment_real_payment_blocked/draft.yaml --json
```

Expected public-demo result: **refused**.

## 3. Password reset: raw secret persistence

File: [`password_reset_raw_token_blocked/draft.yaml`](password_reset_raw_token_blocked/draft.yaml)

Evaluate it:

```bash
python -m ainir trust evaluate examples/password_reset_raw_token_blocked/draft.yaml --json
```

Expected public-demo result: **refused**.

## 4. PII export: unprotected sensitive data

File: [`pii_export_raw_pii_blocked/draft.yaml`](pii_export_raw_pii_blocked/draft.yaml)

Evaluate it:

```bash
python -m ainir trust evaluate examples/pii_export_raw_pii_blocked/draft.yaml --json
```

Expected public-demo result: **refused**.

## 5. Create user + outbox: the safe path

File: [`create_user_outbox_safe/draft.yaml`](create_user_outbox_safe/draft.yaml)

Evaluate it:

```bash
python -m ainir trust evaluate examples/create_user_outbox_safe/draft.yaml --json
```

Expected public-demo result: **passed** and eligible for lowering.

Issue a receipt:

```bash
python -m ainir receipt issue examples/create_user_outbox_safe/draft.yaml --json
```

Lower the safe example toward the host-enforcement skeleton:

```bash
python -m ainir lower examples/create_user_outbox_safe/draft.yaml
```

From here your host takes over: authentication, authorization, sandboxing, resource access, transaction enforcement, and any real external side effect stay with it.

## Tool-call and evidence examples

More examples:

- [`integration_quickstart.py`](integration_quickstart.py) — the smallest Python host-preflight integration using the bundled reviewed read-only profile;
- [`mcp_proxy/`](mcp_proxy/) — AiNIR in front of a live MCP server, with a person approving a delete;
- [`mcp_tool_call/`](mcp_tool_call/) — MCP `tools/call` assessment, offline;
- [`mcp_profile_draft/`](mcp_profile_draft/) — draft a reviewed MCP profile from a server's `tools/list`, approve it, replay the approval;
- [`openai_function_tool/`](openai_function_tool/) — assessment of already-observed completed OpenAI function-call artifacts;
- [`offline_evidence_provider/`](offline_evidence_provider/) — deterministic evidence-candidate validation without automatic Trust Gate promotion.

Return to the main [`README.md`](../README.md) for the architecture and scope, or follow [`START_HERE.md`](../START_HERE.md) for the shortest guided path.
