# Changelog

All notable public changes are recorded here. The current release is a v1.0 release candidate; the README says [what it stops and where its limits are](README.md#limits).

## Unreleased

### Added

- A box for native Windows (Python: `ainir.shell_gate.windows_box`). `ainir shell box-setup` makes it once, with an administrator: a local account of its own, a filter in Windows' firewall engine that names it, and entries that hide your drives from it. Scripts and tests the gate cannot prove then run there instead of being refused, PowerShell commands included. Name lookups still work in it, unlike on Linux and macOS. `ainir shell box-setup --remove` undoes it, the entries in your workspaces and tools included. Receipts may name the box `windows-account`, and PowerShell requests on Windows carry `powershell_box`.
- Shell gate on Windows: a skill named the way Git Bash does (`/c/work/...`) is recognized as that skill.
- Shell gate on Windows: programs that only Git Bash adds to its path, such as `cat` and `cp` after Git's usual install, are recognized.
- The box also refuses a junction at a protected settings path on Windows, or inside a skill folder, as it does a symbolic link.

### Changed

- The README, `START_HERE.md`, `SECURITY.md`, the example guides and the package description lead with what AiNIR stops and state its limits plainly, once each.

## 1.0.0rc5

Fifth public release candidate. It fixes a hole in the shell gate's box for workspaces where `.claude` or another protected settings path is a symbolic link. **If you use `ainir shell` from 1.0.0rc4, upgrade.** Workspaces without symbolic links at those paths were not affected.

### Fixed

- Shell gate: if `.claude` or another protected settings path in the workspace is a symbolic link, a command in the box could replace the link with a folder of its own, and the agent would read its settings from there. The box now does not start and says which link to replace. Found by writing the box for Windows.
- Shell gate: a `PATH` that contains the home folder itself made the box's self-check fail; that entry is now skipped.

### Release boundary

`1.0.0rc5` is a public release candidate. It is not v1.0 final. The boundary of 1.0.0rc4 below still applies, native Windows without a box included.

## 1.0.0rc4

Fourth public release candidate. It adds a gate for the shell commands of a coding agent (`ainir shell`) and `ainir demo skill-attack`, which shows it against a harmless imitation of a malicious agent skill.

**Native Windows has no box yet.** Commands the gate can prove still pass there, but anything that would need the box, such as a script or a test run, is refused. Under WSL2 the box works as on Linux, with bubblewrap installed.

### Added

- `ainir shell` (Python: `ainir.shell_gate`): a gate for a coding agent's shell commands, connected to Claude Code or Codex hooks with `ainir shell init`. A command runs unchanged only if every program in it matches a reviewed contract; what cannot be proven runs in a box (bubblewrap on Linux and WSL2, `sandbox-exec` on macOS, none on Windows) without network, home folder or secrets; code from a skill nobody reviewed is refused, and a reviewed skill still runs only in the box, bound to the hash of its whole folder. Signed configuration with the proxy's approver keys, signed and replayable receipts (`ainir.shell-decision-receipt.v1`, `ainir.shell-run-receipt.v1`), `ainir shell check|doctor|review|receipts`. New invariant `AINIR-I018`. See `docs/shell_gate.md`, including what it cannot stop.
- `ainir demo skill-attack`: a harmless imitation of a malicious agent skill, run by the same scripted agent without and with the shell gate. Exits non-zero unless every outcome is the expected one.
- New README, docs and social-preview images in one style, for light and dark themes. `scripts/render_images.py` draws them from real runs of `ainir demo`, `ainir demo mcp-attack` and the Trust Gate and stops if an outcome changed; `tests/test_readme_images.py` checks the same facts. They replace three GIFs that no longer matched the code (the attack GIF showed 8 receipts instead of 12 and said results are not inspected; the Trust Gate GIFs showed failed capability and transaction checks that pass) and `scripts/render_mcp_attack_gif.py`.
- The PyPI page shows the README's images and its links work: `setup.py` gives them absolute addresses at build time.
- `ainir mcp desktop-config` and `ainir mcp doctor` also take `--app codex` (TOML in `~/.codex/config.toml` or `$CODEX_HOME`; only the entry's own tables are rewritten, the rest is kept line for line and checked by parsing it back), `--app windsurf` (`~/.codeium/windsurf/mcp_config.json`) and `--app gemini-cli` (`~/.gemini/settings.json`). The Codex entry waits longer than the proxy's approval wait; `doctor` names a Codex timeout that is too short and Gemini's `trust: true`.

### Release boundary

`1.0.0rc4` is a public release candidate. It is not v1.0 final. The skill in `ainir demo skill-attack` was written for the demo: AiNIR was not tested against the code of any real campaign. The shell gate judges only the commands an agent passes to its hook, was not tried with a real Codex, and has not been reviewed by anyone outside the project. See "What it cannot stop" in `docs/shell_gate.md` and `docs/v1_known_limitations.md`.

## 1.0.0rc3

Third public release candidate. It adds the MCP proxy path: `ainir mcp proxy` over stdio and Streamable HTTP (with OAuth 2.1 on the HTTP side), automatic contract drafting, Ed25519-signed and hash-chained receipts, signed proxy configuration, human approval, inspection of what tools return, desktop-app setup (`ainir mcp desktop-config`, `ainir mcp doctor`) and the `ainir demo mcp-attack` walkthrough. The release boundary below still applies.

### Added

- `ainir demo mcp-attack` (Python: `ainir.mcp_attack_demo`): a scripted agent that obeys injected instructions runs twice against a real stdio notes MCP server, once directly and once through `ainir mcp proxy`. A hidden instruction in a note asks it to read `../home/.ssh/id_rsa` and `secrets.md`, email them out and delete the note; then the server rewrites a tool description (a "rug pull"). Without the proxy the files are emailed and deleted; through it the path escape, the email, the delete and the rewritten tool are refused, and the signed receipts verify. Exits non-zero unless every outcome is the expected one; writes `summary.json`. Packaged, so it runs outside a checkout; the distribution check runs it from the built wheel. `scripts/render_mcp_attack_gif.py` renders `assets/ainir-mcp-attack-demo.gif` from a real run.
- Result inspection in `ainir mcp proxy` (Python: `ainir.mcp_results`): every `tools/call` result, `resources/read` and `prompts/get` answer is checked for shape, the reviewed `outputSchema`, size (`max_result_bytes`), allowed content types (`result_content_types`) and text that looks like a credential (redacted, or withheld with `policies.results.credentials: withhold`) before the client sees it. Each gets a signed result receipt (`ainir.mcp-result-receipt.v1`, hashes and check names only) in the same chain as the call receipts; `ainir mcp receipts verify` checks it answers one earlier forwarded call. Profiles gain optional `result_trust` per tool and `policies.results`; after the session has read untrusted content, calls that are not read-only need a person's approval. That state is recorded in the host context (`provenance`) and the assessment (`escalation`), so it replays, and survives a restart within `untrusted_window_seconds`. `ainir mcp draft` proposes `result_trust`; marking an untrusted tool trusted is a risk reduction.
- OAuth 2.1 for the proxy's HTTP side (Python: `ainir.mcp_oauth`): `--oauth-issuer` makes the listener require JWT access tokens as the MCP authorization spec describes (Protected Resource Metadata, RFC 9728; `401` with `resource_metadata`; RFC 9068 tokens checked against the issuer's JWKS for signature, issuer, audience per RFC 8707, lifetime and `--oauth-scope`, `403 insufficient_scope`). Sessions belong to the token's subject and client; receipts record the caller under `request.principal`; the client's token is never passed upstream. `--upstream-oauth-*` gets the proxy's own token for an HTTP upstream with the client-credentials grant. Signed configuration contract `ainir.mcp-proxy-config.v3` when OAuth is set; a pinned JWKS file is hashed and watched.
- `ainir mcp desktop-config` and `ainir mcp doctor` (Python: `ainir.mcp_desktop`): write the proxy's entry into Claude Desktop, Cursor, VS Code or Claude Code's configuration (absolute interpreter, `-I`, signed configuration, or the separate-user `sudo` line; other servers kept), and start an entry exactly as the app would to check it speaks MCP.
- The separate-user check (`scripts/check_separate_os_user.py`) also runs on macOS (`dscl` users) in CI (`separate-os-user-setup-macos`), and checks that the agent cannot read the proxy's environment.
- `load_mcp_call_decisions` and `load_mcp_result_receipts` read one kind of receipt from a log.

- Streamable HTTP for `ainir mcp proxy` (Python: `ainir.mcp_proxy_http`, `ainir.mcp_wire`): `--upstream-url` puts the proxy in front of an HTTP MCP server (headers from environment variables with `--upstream-header NAME=ENV_VAR`; plain `http` only to loopback; the profile's `server_origin` must match the URL), and `--listen [HOST:]PORT` serves Streamable HTTP to the client, in both the session style of the handshake revisions and the stateless `2026-07-28` style. Loopback by default; any other address needs `--http-token-file` and TLS. Every request is checked for path, `Host`, `Origin` and token before its body is read, and `2026-07-28` routing headers must match the body (a mismatch is refused with a receipt). Same gate, approvals, signed configuration (new contract `ainir.mcp-proxy-config.v2` when HTTP settings are present) and receipts as stdio; receipts record the transport.
- Windows access-list checks (Python: `ainir.winacl`, ctypes only): on Windows the proxy now refuses a trust file, configuration, store or folder that anyone other than its own account, `SYSTEM` or `Administrators` can change, and a key or token that others can read, instead of skipping the check. Files the proxy creates get a private access list. Tested on the Windows CI runner.
- Real MCP client tests (`tests/test_mcp_real_clients.py`, CI job `real-mcp-client-sdks`): the official Python and TypeScript MCP SDK clients drive the proxy against the reference filesystem server and an SDK-built HTTP server, covering tool listing, allowed and refused calls, the approval wait, approval and retry, and signed receipts. Pinned in `requirements-mcp-clients.lock.txt` and `package-lock.json`.
- `scripts/check_separate_os_user.py` (CI job `separate-os-user-setup`) builds the documented proxy-user setup with three real OS users and checks, as the agent, that keys, configuration, stores and workspace are out of reach and that only the one sudo rule works; then runs the approval flow end to end.

- Signed proxy configuration (Python: `ainir.mcp_proxy_config`): `ainir mcp approvers trust` lists who may sign configurations; `ainir mcp proxy-config create|verify` writes and checks a configuration signed by an approver key; `ainir mcp proxy --config` runs only from such a configuration. The proxy refuses to start, with a signed refusal receipt next to the trust file, if the configuration is unsigned, changed, signed by an untrusted key, if a profile file changed since signing, if the receipt key is not the pinned one, or if the trust file, configuration or stores are writable by others. It re-checks before every call and refuses all later calls after a change. Receipts gain optional `proxy_config`; `ainir mcp receipts verify --require-signed-config`. Approvers can no longer be named on the command line: without `--config` the proxy runs in unsigned trial mode, which refuses `--approver`. Docs cover running the proxy as a separate OS user and the boundary that an agent with an unrestricted shell can bypass any tool-call gateway.
- Open approval requests survive a proxy restart: requests are signed with the proxy's receipt key, and on start the proxy resumes the intact, unused, unexpired ones it signed; damaged or planted requests are ignored and never honoured.
- Human approval in `ainir mcp proxy` (Python: `ainir.mcp_approvals`, `ainir.mcp_transactions`): with approvers named in a signed configuration, a `review_required` call waits (up to `--approval-wait`, default 50 s, with progress notifications) while the proxy writes an approval request to a local store. A person answers with `ainir mcp approvals list|show|approve|deny`, signing with a passphrase-protected key from `ainir mcp approvers init`. Approvals are bound to the exact call (tool, argument and resource hashes, pinned descriptor, profile, server binding, workspace), used once, and expire after `--approval-ttl` (default 600 s); a call that timed out can be repeated once approved. For contracts that require a transaction, the proxy now snapshots the workspace files a call changes (`ainir mcp transactions list|rollback`) or stages a one-time record for outbound effects; `--no-transactions` turns this off. Receipts gain optional `human_review` and `proxy_transaction` fields, and `ainir mcp receipts verify --trusted-approver` checks every forwarded `review_required` call against a trusted approver's signed decision. Without approvers, `review_required` calls are still refused.
- `ainir mcp proxy` (Python: `ainir.mcp_proxy`): a stdio MCP proxy that runs AiNIR's `tools/call` preflight under an approved profile in front of an unchanged MCP server. Passed calls are forwarded byte-for-byte; other calls get a JSON-RPC error (`-32001`) or, with `--refusal-format tool-result`, an `isError` tool result. The proxy supplies only host observations it actually has, so `review_required` and `transaction_required` tools are refused. It fails closed when a receipt cannot be written. Example server and scripted session in `examples/mcp_proxy/`.
- MCP call receipts (`ainir.mcp-call-receipt.v1`, Python: `ainir.mcp_call_receipts`): one signed, hash-chained receipt per proxy decision, checked with `ainir mcp receipts verify` and re-decided with `ainir mcp receipts replay`.
- Ed25519 receipt signatures (Python: `ainir.signing`): `ainir keys generate`, `ainir receipt issue --signing-key`, `ainir receipt sign`, and `ainir receipt verify --trusted-key/--require-signature`. TrustReceipt signatures are detached `*.sig.json` files (`ainir.receipt-signature.v1`), so existing receipts, projection hashes and manifests are unchanged and unsigned receipts still verify, marked `unsigned`. New runtime dependency: `cryptography>=42`.
- `ainir mcp draft`, `ainir mcp approve` and `ainir mcp verify-approval` (Python: `ainir.mcp_drafting`): propose MCP contracts from a server's `tools/list` result, approve them per tool as a named reviewer, and replay the approval. Drafts are never usable for assessment; descriptions are never read; missing annotations take the most restrictive MCP defaults; lowering risk needs a recorded justification; approval generates and runs a conformance pack. New artifact contracts `ainir.mcp-tool-call-profile-draft.v1` and `ainir.mcp-profile-approval-record.v1` with public schemas.

### Changed

- MCP proxy logs now hold result receipts next to call receipts; code that reads a log and expects only call receipts should use `load_mcp_call_decisions`.
- Listening beyond loopback accepts OAuth instead of `--http-token-file` (TLS is still required).

- reconciled current-state documentation after the public GitHub/PyPI launch so pre-publication private-trial instructions are no longer presented as the active release state;
- rebuilt `docs/README.md` / `docs/index.md` around the current PyPI onboarding, five-minute integration path, RC boundary, and maintained release docs;
- synchronized GitHub-settings and public-launch documentation with the live repository description/topics while keeping social-preview rendering explicitly separate from the committed asset;
- clarified that AiNIR now includes bounded non-executing host-integration examples without claiming a production downstream execution runtime;
- production PyPI publishing now carries the exact source release version into a separate post-upload runner that re-installs that version from the public PyPI index, verifies installed metadata, and runs both module and console demos outside a source checkout;
- historical phase prose, superseded RC patch notes, and the completed public-launch candidate record are grouped under `docs/archive/` so maintained documentation has a smaller front-stage surface while provenance remains available.
- repository conformance suites moved from `src/ainir/phase18_*.py` … `phase30_*.py` into `src/ainir/conformance_suites/`, one module per `ainir conformance <suite>` command with a uniform `run_<suite>_suite()` entry point. These modules were never part of the stable Python contract surface; the stable CLI, hidden legacy CLI aliases, report fields, and artifact contract identifiers are unchanged;
- the thin `scripts/run_phase*.py` wrappers are removed in favour of `python -m ainir conformance <suite>`; CI, `AGENTS.md`, and `CONTRIBUTING.md` call the CLI directly. The one-off Phase 17 review script and its recorded report moved to `docs/archive/phases/phase17_review/`;
- test files are named by subject (`tests/test_trust_gate.py`, `tests/test_golden_traces.py`, …) instead of by development phase or patch number;
- maintainer-only guides (PyPI publishing, distribution contracts, CI supply-chain pins, GitHub settings, release checks, output paths) moved to `docs/maintainers/`; the docs index now reaches every maintained document and maintained doc titles no longer carry phase numbers.

### Fixed

- Credentials assigned to a named setting (`AWS_SECRET_ACCESS_KEY=…`, `STRIPE_KEY=…`, `db.password: …`, `"api_key": "…"`) were not recognised, so `.env`-style text passed result inspection and argument checks unredacted. A name is now matched when one of its `_`/`.`/`-` parts is a credential word, or when it ends in a `key` part after another part.
- MCP clients that speak the stateless revision `2026-07-28` had every call refused, because the proxy read the protocol version only from `initialize`; it now reads it from each request's `_meta`.
- Clients that negotiate the handshake revisions `2024-11-05`, `2025-03-26` or `2025-06-18` (common in desktop apps) had every call refused as an invalid envelope. These revisions are now supported (new drafts cover them); a profile that leaves the negotiated revision out makes the proxy refuse at `initialize` with the reason, and an invalid envelope names the failed check.
- Two proxy processes writing to the same receipt directory could fork the hash chain; appends now take a cross-process file lock and continue from the log's real end.
- A waiting call now sends its first progress notification before the proxy first looks for a decision, so a client hears that it is waiting even when a person approves at once.
- The private-trial packaging scan skips the untracked `node_modules` install (its packages ship `dist/` folders); a tracked `node_modules` is still refused.
- The proxy aborted with a Python fatal error, instead of exiting with the upstream's code, when the upstream server exited while the client was still connected.

- conformance suites and tests no longer depend on the process working directory: fixtures resolve from the source checkout, so the full suite passes when launched from outside the repository root (28 tests previously failed there);
- removed links to the deleted `docs/public_launch_kit.md` from `README.md`, the docs index, and the GitHub settings guide;
- `scripts/run_release_candidate_review.py` looked for the Phase 13 reassessment at its pre-archive path.
- packaged public-demo fixtures are kept byte-for-byte aligned with their repository example sources and guarded by a regression check.

### Release boundary

`1.0.0rc3` is a public release candidate. It is not v1.0 final. AiNIR itself executes no tool: the MCP proxy forwards calls that pass to an unchanged upstream server, which performs them. It does not verify arbitrary AI-generated code and does not replace host authorization, sandboxing, or time-of-use enforcement. See `docs/v1_known_limitations.md` and the Limits section of `docs/mcp_proxy.md` for what the proxy does not do yet.

## 1.0.0rc2

### Added

- fixed-semantics read-only external MCP profile scaffolding with file-bound, root-confined fixtures;
- generic bundled-or-external MCP conformance runner while keeping internal scenario shortcuts private to the bundled profile;
- stable OpenAI function-call binding and function-tool preflight contracts with packaged schemas;
- host-owned adapter for completed Responses function-call JSON with exact reviewed schema binding and no SDK/API/execution surface;
- cross-artifact substitution checks binding OpenAI source identity, MCP envelope, host context, and assessment;
- deterministic P7 readiness, CLI examples, Phase 30, and installed-wheel coverage;
- full Python test-suite gate in GitHub Actions before the Phase 30 quick-integrity check;
- robust CI static recognition of locked editable installs;
- public scope, protected invariants, security reporting, support, maintainer, agent, and pull-request guidance;
- reproducible baseline report for the 2026-08-09 uploaded source snapshot;
- single-source Python release identity for `1.0.0rc2`;
- public Python distribution identity aligned as `ainir`, with the Python package and console command also named `ainir`;
- packaged public schema resources and supported `ainir.resources` accessors;
- deterministic public-resource manifests with SHA-256 metadata;
- wheel/sdist build, clean-wheel install, Trust Gate, and TrustReceipt replay contract checks;
- Python 3.10–3.13 compatibility and Windows/macOS distribution smoke workflows;
- manual-only PyPI/TestPyPI publishing workflow with GitHub OIDC Trusted Publishing and a safe default `build-only` target;
- packaged `ainir demo` resources that run outside a repository checkout;
- PyPI-first onboarding through `python -m pip install ainir` and the bundled `ainir demo` path;
- a bounded five-minute host-integration quick start using the existing reviewed non-executing OpenAI/MCP adapter;
- phase-independent `trust`, `receipt`, `profile`, `conformance`, and `registry` CLI groups;
- stable Trust Gate decision, TrustReceipt, replay-report, profile-manifest, conformance-pack, and conformance-report identifiers;
- supported canonical JSON, artifact validation, stable/legacy receipt conversion, and receipt verification APIs;
- hidden one-RC compatibility routing for historical flat and phase-tagged commands;
- read-only bundled profile and registry inspection commands;
- Profile Manifest v1, Conformance Pack v1, and Conformance Report v1 schemas and runtime contracts;
- bundled `ainir.public-demo.v1` workflow profile over the existing public registries and corpora;
- additive `profile init`, `validate`, `inspect`, and workflow-profile listing commands;
- context-local profile registry compilation with protected-base collision refusal;
- standalone `conformance run` with console, JSON, JSONL, JUnit, and YAML output;
- portable RegistrySnapshot v1 artifacts cross-bound to receipt runtime hashes and emitted as receipt sidecars;
- conservative RegistryDiff v1 classification as `tightening`, `compatible`, `behavioral`, `relaxation`, `breaking`, or `unknown`;
- explicit RegistryMigrationRecord v1 artifacts binding source, target, diff, reviewer, evidence, and self-hash;
- exact, current-registry, and migrated TrustReceipt replay modes that preserve historical receipt bytes and report historical/evaluated statuses separately;
- fail-closed unsigned migration handling with an explicit bounded local opt-in and `production_runtime_ready: false`;
- installed-wheel and cross-platform distribution checks for registry evolution and replay modes;
- six stable offline EvidenceProvider artifact contracts and packaged JSON Schemas;
- fixture, root-confined file, and local HMAC-signed bundle provider adapters;
- host-key-based independent signature recomputation, exact bundle-record binding, and policy-bounded revocation freshness;
- independent issuer, claim, subject, validity, revocation, reliability, policy, and integrity validation;
- `evidence bundle`, `evidence policy`, and `evidence resolve` CLI commands;
- installed-wheel and Phase 30 readiness checks that keep provider candidates out of the Trust Gate ledger;
- six stable MCP tool-call preflight artifact contracts and packaged schemas;
- bundled `ainir.mcp.reference.workspace.v1` profile with exact descriptor/schema/effect/capability bindings;
- consumer-neutral reviewed workspace-tool profile with a host-owned, non-executing adapter;
- exact descriptor/schema/effect/capability, audience, resource, consent, transaction, and rollback bindings;
- destructive-call `review_required` ceiling and explicit refusal of MCP Task/multi-round input in P6;
- 26-case deterministic MCP conformance pack covering authorization audience, consent, capabilities, resource paths, credentials, transactions, rollback, annotations, Tasks, and multi-round input refusal;
- Phase 30 and installed-wheel verification preserving the P5 registry hash and no-execution boundary.

### Fixed

- P7 host-source artifacts enforce the public canonical JSON byte and depth bounds before normalization;
- external MCP conformance no longer masks unexpected programming exceptions as an expected `invalid` case;
- Phase 26 CI scanning no longer rejects a valid constrained pip install because of option ordering;
- README expected output matches the current payment-refusal finding count;
- wheel metadata no longer reports the unrelated `0.1.0` version;
- public schemas are no longer omitted from built distributions;
- private npm metadata is clearly separated from the Python release identity;
- current documentation and private-trial commands no longer require historical phase names;
- stable and legacy receipts both preserve exact replay and receipt identity;
- the installed-wheel profile/conformance distribution check no longer collides with its own `passed` argument;
- packaging metadata uses an SPDX license expression and explicit license files without the deprecated license table;
- the manual PyPI `build-only` release check installs the runtime dependency required by distribution-contract probes before importing AiNIR modules.

### Known follow-up work

- add cryptographic registry-migration authorization and externally reviewed governance;
- add public-key evidence issuer identity and a separately reviewed ledger-promotion/governance contract;
- externally review the bounded MCP profile and add separately governed profiles without introducing an execution runtime;
- add externally reviewed MCP server identity/provenance, complete schema evaluation, and production host authorization adapters without moving execution into AiNIR core.

### Release boundary

`1.0.0rc2` is a public release candidate and bounded demo. It is not v1.0 final, does not execute external effects, does not verify arbitrary AI-generated code, and does not replace host authorization, sandboxing, or time-of-use enforcement.
