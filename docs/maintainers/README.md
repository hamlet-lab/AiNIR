# Maintainer guides

Guides for people who cut releases or maintain the `hamlet-lab/AiNIR` repository. Users and integrators do not need anything in this directory; start at [`../README.md`](../README.md) instead.

- [`PYPI_PUBLISHING.md`](PYPI_PUBLISHING.md) — manual Trusted Publishing and post-publication PyPI smoke.
- [`distribution_contracts.md`](distribution_contracts.md) — wheel/sdist contract checks.
- [`ci_supply_chain_hardening.md`](ci_supply_chain_hardening.md) — pinned actions, locked installs, and CI gate order.
- [`github_repo_settings.md`](github_repo_settings.md) — current GitHub metadata/settings.
- [`github_launch_checklist.md`](github_launch_checklist.md) — public-RC maintenance checklist.
- [`prelaunch_check.md`](prelaunch_check.md) — legacy-named but still useful release regression check.
- [`cross_platform_output_paths.md`](cross_platform_output_paths.md) — keeping generated output outside the checkout on every OS.

## Conformance suites

Each `ainir conformance <suite>` command is backed by one module in `src/ainir/conformance_suites/`:

| Command | Module |
|---|---|
| `ainir conformance trust-gate` | `trust_gate.py` |
| `ainir conformance receipt` | `receipt.py` |
| `ainir conformance receipt-integration` | `receipt_integration.py` |
| `ainir conformance release-readiness` | `release_readiness.py` |
| `ainir conformance intent-export` | `intent_export.py` |
| `ainir conformance intent-hardening` | `intent_hardening.py` |
| `ainir conformance intent-semantics` | `intent_semantics.py` |
| `ainir conformance intent-contract` | `intent_contract.py` |
| `ainir conformance private-trial` | `private_trial.py` |
| `ainir conformance release-candidate` | `release_candidate.py` |

The suites resolve repository fixtures from the source checkout, so they give the same result from any working directory. Run them from a source checkout; the PyPI wheel carries the bundled demo and profiles, not the repository fixtures. Report fields and artifact contract identifiers keep their historical values so earlier reports and receipts stay comparable.
