# Security policy

AiNIR decides what an AI agent may do, so a way around it matters. If you find one, tell us.

## Reporting a vulnerability

Use GitHub private vulnerability reporting or a private security advisory for this repository when available. Do not open a public issue containing exploit details, credentials, private data, or a working bypass.

If no private channel is available, open a minimal public issue asking the maintainer to establish a private contact channel. Include no exploit details in that issue.

A useful private report includes:

- affected commit or release;
- the violated invariant from `PROTECTED_INVARIANTS.md`;
- minimal reproduction input;
- expected and actual Trust Gate result;
- impact on lowering, handoff, receipt, replay, registry, or evidence handling;
- whether the issue is deterministic;
- a proposed regression test, when possible.

## Supported security scope

Security fixes target the current `main` branch and the latest published release candidate. Older snapshots may receive documentation-only guidance rather than patches.

## Limits

AiNIR is a v1.0 RC candidate, not a production runtime. Keep your operating-system, application, authorization, and runtime security controls in place: a passing AiNIR decision does not replace them. This repository does not provide production deployment support, credential storage, or a hosted service, and AiNIR core does not sandbox what your host executes. The box that `ainir shell` uses, and [what it cannot stop](docs/shell_gate.md#what-it-cannot-stop), are described in its own guide.
