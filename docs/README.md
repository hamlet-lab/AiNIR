# AiNIR docs

This directory is the **maintained documentation surface** for the public AiNIR RC. Pick the row that matches what you are trying to do; everything else on this page is reference you can come back to.

| You want to | Read |
|---|---|
| Install from PyPI and see a decision in one minute | [`../START_HERE.md`](../START_HERE.md) |
| Put an AiNIR preflight in front of a real tool call | [`integration_quickstart.md`](integration_quickstart.md) |
| Know exactly what this RC claims and does not claim | [`pre_v1_status.md`](pre_v1_status.md) |
| Use the command line | [`cli.md`](cli.md) |
| Understand the decision every check feeds into | [`trust_gate.md`](trust_gate.md) |

## Integration and host boundary

- [`integration_quickstart.md`](integration_quickstart.md) — five-minute integration path.
- [`mcp_tool_call_profile.md`](mcp_tool_call_profile.md) — bounded MCP `tools/call` preflight.
- [`mcp_profile_authoring.md`](mcp_profile_authoring.md) — reviewed external MCP profile scaffolding.
- [`mcp_proxy.md`](mcp_proxy.md) — `ainir mcp proxy`: put AiNIR in front of an MCP server by changing only the client's command.
- [`shell_gate.md`](shell_gate.md) — `ainir shell`: judge a coding agent's shell commands before they run, and box what cannot be proven.
- [`openai_function_tool_host_adapter.md`](openai_function_tool_host_adapter.md) — completed function-call binding without API calls or execution.
- [`mcp_host_owned_adapter.md`](mcp_host_owned_adapter.md) — why final execution remains host-owned.
- [`profile_authoring.md`](profile_authoring.md) / [`profile_conformance.md`](profile_conformance.md) — additive profile authoring and conformance.
- [`workflow_registry_extension.md`](workflow_registry_extension.md) — how the bounded workflow registry is extended.
- [`external_consumer_profiles.md`](external_consumer_profiles.md) / [`future_external_consumer_slots.md`](future_external_consumer_slots.md) — downstream consumer handoff contracts.
- [`packaged_demo.md`](packaged_demo.md) / [`demo_expected_output.md`](demo_expected_output.md) — the bundled demo and its expected decisions.

## How a draft becomes a decision

The pipeline in the order a draft moves through it:

1. [`architecture.md`](architecture.md) — system overview.
2. [`strict_draft_ast.md`](strict_draft_ast.md) — strict intake of model output.
3. [`executable_claim_semantics.md`](executable_claim_semantics.md) — every draft field is a claim, not a fact.
4. [`safety_registry.md`](safety_registry.md) / [`operation_spec_registry.md`](operation_spec_registry.md) / [`effect_taxonomy_and_canonical_effects.md`](effect_taxonomy_and_canonical_effects.md) / [`effect_contracts_and_semantic_roles.md`](effect_contracts_and_semantic_roles.md) — reviewed semantic registries and effect contracts.
5. [`evidence_ledger.md`](evidence_ledger.md) / [`evidence_provider_interface.md`](evidence_provider_interface.md) / [`offline_evidence_providers.md`](offline_evidence_providers.md) — evidence boundaries.
6. [`execution_context.md`](execution_context.md) / [`transaction_binding.md`](transaction_binding.md) / [`verifier_core.md`](verifier_core.md) — trusted context, transaction integrity, and the verifier gates.
7. [`lowering_gate.md`](lowering_gate.md) — post-verification lowering and host enforcement.
8. [`trust_receipt.md`](trust_receipt.md) / [`signed_receipts.md`](signed_receipts.md) / [`trust_receipt_persistence.md`](trust_receipt_persistence.md) / [`trust_receipt_registry_evolution.md`](trust_receipt_registry_evolution.md) — receipt issue, signatures, storage, and replay.
9. [`verified_intent_packet.md`](verified_intent_packet.md) / [`verified_intent_packet_scope.md`](verified_intent_packet_scope.md) — conservative export surface.

Conformance that keeps the pipeline honest:

- [`negative_conformance_corpus.md`](negative_conformance_corpus.md) / [`golden_traces.md`](golden_traces.md) — refusal and deterministic replay expectations.
- [`artifact_contracts.md`](artifact_contracts.md) — public artifact identifiers and compatibility expectations.

## RC scope

- [`v1_rc_candidate.md`](v1_rc_candidate.md) — current RC candidate decision and boundary.
- [`v1_rc_scope.md`](v1_rc_scope.md) — frozen RC review scope.
- [`v1_api_surface.md`](v1_api_surface.md) — public API surface.
- [`v1_acceptance_criteria.md`](v1_acceptance_criteria.md) — RC acceptance criteria.
- [`v1_known_limitations.md`](v1_known_limitations.md) — intentional limitations.
- [`v1_roadmap.md`](v1_roadmap.md) — forward work without widening present claims.
- [`legacy_cli_compatibility.md`](legacy_cli_compatibility.md) — temporary RC compatibility routing.
- [`positioning_and_scope.md`](positioning_and_scope.md) / [`public_private_boundary.md`](public_private_boundary.md) / [`private_archive_boundary.md`](private_archive_boundary.md) — positioning and public/private boundary.

## Background

- [`manifesto.md`](manifesto.md) — why AI-generated semantics, not code, are the artifact.
- [`research_context.md`](research_context.md) — the research direction AiNIR belongs to.

## Release and repository maintenance

Maintainer-only guides (PyPI publishing, distribution contracts, CI supply-chain pins, GitHub settings, release checks) live in [`maintainers/`](maintainers/README.md), including [`maintainers/PYPI_PUBLISHING.md`](maintainers/PYPI_PUBLISHING.md).

## Contributor entry points

- [`../PUBLIC_SCOPE.md`](../PUBLIC_SCOPE.md)
- [`../PROTECTED_INVARIANTS.md`](../PROTECTED_INVARIANTS.md)
- [`../CONTRIBUTING.md`](../CONTRIBUTING.md)
- [`../SECURITY.md`](../SECURITY.md)

## Historical archive

[`archive/README.md`](archive/README.md) contains the development lineage, Phase 13–26 prose, superseded RC patch notes, and the historical public-launch candidate record. Those files are retained for traceability, **not as current installation or release instructions**.

Code and tests are named by what they verify, not by the development phase that introduced them. The repository conformance suites live in `src/ainir/conformance_suites/` and run through `ainir conformance <suite>`.
