from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any, Mapping, Sequence

import yaml

from ._version import __version__
from .canonical import sha256_bytes, sha256_json
from .contract_validation import validate_replay_report, validate_trust_gate_decision
from .contracts import (
    LEGACY_TRUST_RECEIPT_VERSION,
    TRUST_RECEIPT_CONTRACT,
    artifact_contract_manifest,
)
from .core import dump_yaml, iter_example_drafts, load_draft, load_yaml_no_duplicate_keys
from .execution_context import TrustedExecutionContext, allowed_environments
from .evidence_provider import (
    EvidenceProviderError,
    FileEvidenceProvider,
    FixtureEvidenceProvider,
    SignedBundleEvidenceProvider,
    build_evidence_request_from_draft,
    load_evidence_bundle,
    load_evidence_provider_policy,
    validate_evidence_bundle,
    validate_evidence_provider_policy,
    validate_evidence_resolution,
    validate_evidence_validation_report,
    write_evidence_artifact,
)
from .golden_trace_harness import run_golden_traces
from .lowering import lower_to_typescript
from .negative_conformance_harness import run_negative_conformance_corpus
from .mcp_conformance import (
    MCPConformanceError,
    load_bundled_mcp_conformance_pack,
    load_mcp_conformance_pack,
    run_mcp_conformance,
    run_bundled_mcp_conformance,
    validate_mcp_conformance_pack,
)
from .mcp_authoring import MCPProfileAuthoringError, initialize_mcp_profile
from .mcp_drafting import (
    MCPProfileDraftError,
    approve_mcp_profile_draft,
    draft_mcp_profile,
    load_mcp_profile_draft,
    load_mcp_tools_list,
    verify_mcp_profile_approval,
)
from .mcp_tool_call import (
    BUILTIN_MCP_PROFILE_ID,
    MCPToolCallError,
    assess_mcp_tool_call,
    build_mcp_host_context,
    build_mcp_tool_call_envelope,
    load_json_mapping as load_mcp_json_mapping,
    materialized_mcp_profile_source,
    validate_mcp_host_context,
    validate_mcp_tool_call_assessment,
    validate_mcp_tool_call_envelope,
    validate_mcp_tool_call_profile,
    write_mcp_artifact,
)
from .openai_function_tool_adapter import (
    OpenAIFunctionToolError,
    build_openai_function_call_binding,
    build_openai_function_tool_preflight,
    validate_openai_function_call_binding,
    validate_openai_function_tool_preflight,
    write_openai_function_artifact,
)
from .conformance_runner import (
    ConformancePackError,
    render_conformance_report,
    run_profile_conformance,
)
from .profile_manifest import (
    BUILTIN_PROFILE_ID,
    ProfileManifestError,
    initialize_profile,
    inspect_profile_manifest,
    list_workflow_profile_manifests,
    materialized_profile_source,
    validate_profile_manifest,
)
from .profiles import UnknownConsumerProfileError, consumer_profile_registry, get_consumer_profile, list_consumer_profiles
from .profile_runtime import compile_profile, profile_registry_context
from .registry_provenance import registry_snapshot, registry_snapshot_failures
from .registry_evolution import (
    RegistryEvolutionError,
    capture_registry_snapshot,
    create_registry_migration_record,
    diff_registry_snapshots,
    load_registry_migration_record,
    validate_registry_migration_record,
    write_registry_diff,
    write_registry_migration_record,
    write_registry_snapshot,
)
from .registry_replay import (
    EXACT_SNAPSHOT_REPLAY,
    REPLAY_MODES,
    replay_trust_receipt_mode,
)
from .resources import (
    PUBLIC_REGISTRY_NAMES,
    UnknownPublicResourceError,
    read_registry_text,
    registry_info,
)
from .temp_paths import ainir_temp_str
from .trust_gate import evaluate_trust_gate
from .trust_receipt_store import (
    issue_trust_receipt,
    replay_trust_receipt,
    verify_trust_receipt_artifact,
)
from .verifier import verify_draft


_LEGACY_COMMAND_REPLACEMENTS: dict[str, tuple[str, ...]] = {
    "trust-gate": ("trust", "evaluate"),
    "trust-receipt-issue": ("receipt", "issue"),
    "trust-receipt-replay": ("receipt", "replay"),
    "negative-conformance-eval": ("conformance", "negative"),
    "golden-trace-eval": ("conformance", "golden"),
    "verified-intent-export": ("profile", "export-intent"),
    "phase18-trust-gate-eval": ("conformance", "trust-gate"),
    "phase19-trust-receipt-eval": ("conformance", "receipt"),
    "phase20-receipt-conformance-eval": ("conformance", "receipt-integration"),
    "phase21-launch-readiness-eval": ("conformance", "release-readiness"),
    "phase22-verified-intent-eval": ("conformance", "intent-export"),
    "phase23-verified-intent-hardening-eval": ("conformance", "intent-hardening"),
    "phase24-verified-intent-semantic-eval": ("conformance", "intent-semantics"),
    "phase25-verified-intent-contract-eval": ("conformance", "intent-contract"),
    "phase26-private-trial-eval": ("conformance", "private-trial"),
    "phase30-v1-rc-candidate-check": ("conformance", "release-candidate"),
}


def _rewrite_legacy_argv(argv: list[str]) -> tuple[list[str], str | None]:
    if not argv or argv[0] not in _LEGACY_COMMAND_REPLACEMENTS:
        return argv, None
    legacy_name = argv[0]
    replacement = _LEGACY_COMMAND_REPLACEMENTS[legacy_name]
    replacement_text = "ainir " + " ".join(replacement)
    print(
        f"warning: 'ainir {legacy_name}' is deprecated; use '{replacement_text}'.",
        file=sys.stderr,
    )
    return [*replacement, *argv[1:]], legacy_name


def _add_env_argument(parser: argparse.ArgumentParser, *, default: str | None = "public_demo") -> None:
    parser.add_argument(
        "--env",
        choices=list(allowed_environments()),
        default=default,
        help="trusted runtime environment; draft.environment is ignored",
    )


def _add_http_proxy_args(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--upstream-url", default=None, help="reach the MCP server over Streamable HTTP at this URL instead of starting a command (plain http only for localhost)")
    parser.add_argument("--upstream-header", action="append", default=None, metavar="NAME=ENV_VAR", help="send this header to the HTTP upstream, its value read from the environment variable (repeatable); the value is never written to a file")
    parser.add_argument("--listen", default=None, metavar="[HOST:]PORT", help="serve MCP clients over Streamable HTTP instead of stdio (host defaults to 127.0.0.1)")
    parser.add_argument("--listen-path", default=None, help="HTTP path for MCP requests (default: /mcp)")
    parser.add_argument("--http-token-file", default=None, help="private file holding the bearer token clients must send; required when listening on anything but this machine")
    parser.add_argument("--tls-cert", default=None, help="TLS certificate (PEM); required with --tls-key when listening on anything but this machine")
    parser.add_argument("--tls-key", default=None, help="TLS private key (PEM, private file)")
    parser.add_argument("--allowed-origin", action="append", default=None, help="browser Origin allowed to call the proxy (repeatable; default: the proxy's own address)")
    parser.add_argument("--allowed-host", action="append", default=None, help="Host header the proxy answers to (repeatable; default: the address it listens on)")
    parser.add_argument("--oauth-issuer", default=None, help="require OAuth access tokens (JWT, RFC 9068) from this authorization server on the listener (MCP authorization spec)")
    parser.add_argument("--oauth-resource", default=None, help="this proxy's public URL, the audience tokens must name (default: the listen URL)")
    parser.add_argument("--oauth-jwks-uri", default=None, help="the authorization server's JWKS URL (default: from its metadata)")
    parser.add_argument("--oauth-jwks-file", default=None, help="a pinned JWKS file instead of fetching keys")
    parser.add_argument("--oauth-scope", action="append", default=None, help="scope every token must carry (repeatable)")
    parser.add_argument("--oauth-accept-jwt-typ", action="store_true", help="also accept tokens with typ JWT instead of at+jwt (for authorization servers that do not set it)")
    parser.add_argument("--upstream-oauth-issuer", default=None, help="get the proxy's own token for the HTTP upstream from this authorization server (client-credentials grant)")
    parser.add_argument("--upstream-oauth-token-endpoint", default=None, help="the token endpoint (default: from the issuer's metadata)")
    parser.add_argument("--upstream-oauth-client-id", default=None, help="the proxy's OAuth client id at the upstream's authorization server")
    parser.add_argument("--upstream-oauth-client-secret-file", default=None, help="private file holding the proxy's client secret")
    parser.add_argument("--upstream-oauth-scope", action="append", default=None, help="scope to ask for (repeatable)")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="ainir",
        description="AiNIR semantic trust and conformance CLI",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    verify = sub.add_parser("verify", help="verify one draft without lowering or execution")
    verify.add_argument("draft")
    verify.add_argument("--json", action="store_true")
    _add_env_argument(verify)

    trust = sub.add_parser("trust", help="evaluate the AiNIR Trust Gate")
    trust_sub = trust.add_subparsers(dest="trust_command", required=True)
    trust_evaluate = trust_sub.add_parser("evaluate", help="evaluate a draft and optionally persist decision artifacts")
    trust_evaluate.add_argument("draft")
    trust_evaluate.add_argument("--json", action="store_true")
    trust_evaluate.add_argument("--out-dir", default=None)
    _add_env_argument(trust_evaluate)

    receipt = sub.add_parser("receipt", help="issue, validate, or replay TrustReceipts")
    receipt_sub = receipt.add_subparsers(dest="receipt_command", required=True)
    receipt_issue = receipt_sub.add_parser("issue", help="issue a TrustReceipt using the stable public contract")
    receipt_issue.add_argument("draft")
    receipt_issue.add_argument("--out-dir", default="trust_receipts")
    receipt_issue.add_argument("--json", action="store_true")
    receipt_issue.add_argument(
        "--registry-snapshot-out",
        default=None,
        help="optional RegistrySnapshot output path; defaults to a content-addressed sidecar in --out-dir",
    )
    receipt_issue.add_argument("--signing-key", default=None, help="Ed25519 private key (from 'ainir keys generate'); writes a detached *.sig.json signature")
    _add_env_argument(receipt_issue)
    receipt_sign = receipt_sub.add_parser("sign", help="sign an existing receipt file with a detached Ed25519 signature")
    receipt_sign.add_argument("receipt")
    receipt_sign.add_argument("--signing-key", required=True)
    receipt_sign.add_argument("--json", action="store_true")
    receipt_verify = receipt_sub.add_parser("verify", help="validate receipt JSON, contract fields, self-hash and signature")
    receipt_verify.add_argument("receipt")
    receipt_verify.add_argument("--trusted-key", action="append", default=None, help="public key (file or base64) the signature must come from; repeatable")
    receipt_verify.add_argument("--require-signature", action="store_true", help="fail unsigned receipts")
    receipt_verify.add_argument("--json", action="store_true")
    receipt_replay = receipt_sub.add_parser("replay", help="re-evaluate a receipt against its draft and registry")
    receipt_replay.add_argument("receipt")
    receipt_replay.add_argument("--draft", default=None)
    receipt_replay.add_argument("--out-dir", default=None)
    receipt_replay.add_argument("--json", action="store_true")
    receipt_replay.add_argument(
        "--mode",
        choices=REPLAY_MODES,
        default=EXACT_SNAPSHOT_REPLAY,
        help="exact historical replay, current-registry evaluation, or explicit migrated replay",
    )
    receipt_replay.add_argument("--source-snapshot", default=None, help="historical P4 RegistrySnapshot artifact")
    receipt_replay.add_argument("--target-snapshot", default=None, help="target P4 RegistrySnapshot for migrated replay")
    receipt_replay.add_argument("--migration-record", default=None, help="approved RegistryMigrationRecord for migrated replay")
    receipt_replay.add_argument(
        "--accept-unsigned-local-approval",
        action="store_true",
        help="explicitly accept an approved local migration record even though cryptographic signatures are not implemented",
    )
    _add_env_argument(receipt_replay, default=None)

    profile = sub.add_parser("profile", help="inspect consumer profiles and author workflow semantic profiles")
    profile_sub = profile.add_subparsers(dest="profile_command", required=True)
    profile_list = profile_sub.add_parser("list", help="list bundled consumer profiles or workflow profile manifests")
    profile_list.add_argument("--json", action="store_true")
    profile_list.add_argument(
        "--kind",
        choices=("consumer", "workflow", "all"),
        default="consumer",
        help="profile surface to list; consumer preserves the RC2 compatibility view",
    )
    profile_list.add_argument("--root", default=None, help="optional directory to scan for workflow profile.yaml files")
    profile_show = profile_sub.add_parser("show", help="show one bundled consumer profile")
    profile_show.add_argument("profile_id")
    profile_show.add_argument("--json", action="store_true")
    profile_init = profile_sub.add_parser("init", help="create a safe additive workflow profile scaffold")
    profile_init.add_argument("target")
    profile_init.add_argument("--profile-id", required=True)
    profile_init.add_argument("--workflow-id", required=True)
    profile_init.add_argument("--force", action="store_true")
    profile_validate = profile_sub.add_parser("validate", help="validate a Profile Manifest and its conformance pack")
    profile_validate.add_argument("source", help=f"manifest path or bundled id {BUILTIN_PROFILE_ID}")
    profile_validate.add_argument("--json", action="store_true")
    profile_inspect = profile_sub.add_parser("inspect", help="inspect one workflow profile manifest")
    profile_inspect.add_argument("source", help=f"manifest path or bundled id {BUILTIN_PROFILE_ID}")
    profile_inspect.add_argument("--json", action="store_true")
    profile_export = profile_sub.add_parser("export-intent", help="export the bounded VerifiedIntentPacket compatibility surface")
    profile_export.add_argument("draft")
    profile_export.add_argument("--profile", default="AIVL")
    profile_export.add_argument("--out-dir", default=ainir_temp_str("ainir_verified_intent_results"))
    profile_export.add_argument("--json", action="store_true")
    _add_env_argument(profile_export)

    conformance = sub.add_parser("conformance", help="run public conformance and release-review checks")
    conf_sub = conformance.add_subparsers(dest="conformance_command", required=True)
    conf_negative = conf_sub.add_parser("negative", help="run defensive negative conformance cases")
    conf_negative.add_argument("--corpus", default="negative_conformance_corpus.yaml")
    conf_negative.add_argument("--out-dir", default=ainir_temp_str("ainir_negative_conformance"))
    _add_env_argument(conf_negative)
    conf_golden = conf_sub.add_parser("golden", help="run fixed golden traces")
    conf_golden.add_argument("--traces", default="golden_traces.yaml")
    conf_golden.add_argument("--out-dir", default=ainir_temp_str("ainir_golden_traces"))
    _add_env_argument(conf_golden)
    conf_run = conf_sub.add_parser("run", help="run a workflow profile conformance pack")
    conf_run.add_argument("source", help=f"manifest path or bundled id {BUILTIN_PROFILE_ID}")
    conf_run.add_argument("--out-dir", default=ainir_temp_str("ainir_profile_conformance"))
    conf_run.add_argument("--format", choices=("console", "json", "jsonl", "junit"), default="console")
    _add_env_argument(conf_run)

    conformance_specs = {
        "trust-gate": ("run Trust Gate conformance checks", "ainir_phase18_trust_gate"),
        "receipt": ("run TrustReceipt issue/replay checks", "ainir_phase19_trust_receipt"),
        "receipt-integration": ("run TrustReceipt integration checks", "ainir_phase20_receipt_conformance"),
        "release-readiness": ("run launch-readiness checks", "ainir_phase21_launch_readiness"),
        "intent-export": ("run verified-intent export checks", "ainir_phase22_verified_intent"),
        "intent-hardening": ("run verified-intent hardening checks", "ainir_phase23_verified_intent_hardening"),
        "intent-semantics": ("run verified-intent semantic checks", "ainir_phase24_verified_intent_semantic"),
        "intent-contract": ("run strict verified-intent contract checks", "ainir_phase25_verified_intent_contract"),
        "private-trial": ("run local private-repository simulation", "ainir_phase26_private_trial"),
    }
    for name, (help_text, default_dir) in conformance_specs.items():
        item = conf_sub.add_parser(name, help=help_text)
        item.add_argument("--out-dir", default=ainir_temp_str(default_dir))
    conf_release = conf_sub.add_parser("release-candidate", help="run the RC scope and package check")
    conf_release.add_argument("--out-dir", default=ainir_temp_str("ainir_phase30_v1_rc_candidate"))
    conf_release.add_argument("--mode", choices=["quick-integrity", "full"], default="full")


    mcp = sub.add_parser("mcp", help="inspect and assess bounded MCP tool calls without executing them")
    mcp_sub = mcp.add_subparsers(dest="mcp_command", required=True)
    mcp_profile = mcp_sub.add_parser("profile", help="validate or show the bundled MCP tool-call profile")
    mcp_profile.add_argument("source", nargs="?", default=BUILTIN_MCP_PROFILE_ID)
    mcp_profile.add_argument("--json", action="store_true")
    mcp_init = mcp_sub.add_parser("init", help="create a fixed-semantics read-only MCP profile scaffold")
    mcp_init.add_argument("directory")
    mcp_init.add_argument("--profile-id", required=True)
    mcp_init.add_argument("--tool-name", required=True)
    mcp_init.add_argument("--server-id", default=None)
    mcp_init.add_argument("--server-origin", default=None)
    mcp_init.add_argument("--authorization-audience", default=None)
    mcp_draft = mcp_sub.add_parser("draft", help="draft a profile from an MCP tools/list result for human review (not usable until approved)")
    mcp_draft.add_argument("tools_list", help="tools/list result or JSON-RPC response JSON")
    mcp_draft.add_argument("--out", required=True, help="empty directory for the draft")
    mcp_draft.add_argument("--profile-id", required=True)
    mcp_draft.add_argument("--server-id", required=True)
    mcp_draft.add_argument("--server-origin", required=True)
    mcp_draft.add_argument("--authorization-audience", default=None)
    mcp_draft.add_argument("--profile-version", default="1.0")
    mcp_draft.add_argument("--protocol-version", action="append", default=None, dest="protocol_versions")
    mcp_draft.add_argument("--baseline", default=None, help="previously approved profile.yaml; unchanged tools carry forward")
    mcp_draft.add_argument("--json", action="store_true")
    mcp_approve = mcp_sub.add_parser("approve", help="approve a draft as a named reviewer and emit a reviewed profile")
    mcp_approve.add_argument("draft")
    mcp_approve.add_argument("--reviewer", required=True)
    mcp_approve.add_argument("--out", required=True, help="empty directory for the approved profile")
    mcp_approve.add_argument("--decisions", default=None, help="YAML/JSON file with per-tool accept/override/exclude decisions")
    mcp_approve.add_argument("--exclude", action="append", default=[], help="exclude a tool (repeatable)")
    mcp_approve.add_argument("--approved-at", default=None)
    mcp_approve.add_argument("--json", action="store_true")
    mcp_verify_approval = mcp_sub.add_parser("verify-approval", help="replay an approval from its draft and recorded decisions")
    mcp_verify_approval.add_argument("approved")
    mcp_verify_approval.add_argument("--draft", required=True)
    mcp_verify_approval.add_argument("--json", action="store_true")
    mcp_normalize = mcp_sub.add_parser("normalize", help="bind a descriptor and proposed tools/call into a deterministic envelope")
    mcp_normalize.add_argument("descriptor")
    mcp_normalize.add_argument("call")
    mcp_normalize.add_argument("transport")
    mcp_normalize.add_argument("--profile", default=BUILTIN_MCP_PROFILE_ID)
    mcp_normalize.add_argument("--out", default=None)
    mcp_normalize.add_argument("--json", action="store_true")
    mcp_assess = mcp_sub.add_parser("assess", help="run host-owned preflight without contacting or executing an MCP server")
    mcp_assess.add_argument("descriptor")
    mcp_assess.add_argument("call")
    mcp_assess.add_argument("transport")
    mcp_assess.add_argument("host_input", help="host-owned JSON arguments for build_mcp_host_context")
    mcp_assess.add_argument("--profile", default=BUILTIN_MCP_PROFILE_ID)
    mcp_assess.add_argument("--out-dir", default=None)
    mcp_assess.add_argument("--json", action="store_true")
    mcp_proxy = mcp_sub.add_parser(
        "proxy",
        help="stdio MCP proxy: put AiNIR preflight and signed receipts in front of an MCP server",
        description=(
            "Run as: ainir mcp proxy --config <signed proxy config> (from 'ainir mcp proxy-config create'), "
            "or, for trying it out without human approval: ainir mcp proxy --profile <approved profile dir> -- <upstream server command>"
        ),
    )
    mcp_proxy.add_argument("--config", default=None, help="signed proxy configuration; every other setting comes from it, and the proxy refuses to start if it is not signed by a trusted signer")
    mcp_proxy.add_argument("--trust", default=None, help="trust file listing who may sign configurations (default: ~/.ainir/trusted_config_signers.json)")
    mcp_proxy.add_argument("--profile", default=None, help="unsigned trial mode: approved profile directory (from 'ainir mcp approve') or profile.yaml")
    mcp_proxy.add_argument("--receipts", default=None, help="receipt directory (default: ~/.ainir/receipts/<profile_id>)")
    mcp_proxy.add_argument("--signing-key", default=None, help="Ed25519 private key; created on first use (default: ~/.ainir/keys/ainir_signing_key.pem)")
    mcp_proxy.add_argument("--workspace-root", default=None, help="directory that workspace-path arguments must resolve inside")
    mcp_proxy.add_argument("--server-id", default=None)
    mcp_proxy.add_argument("--server-origin", default=None)
    mcp_proxy.add_argument("--authorization-audience", default=None)
    mcp_proxy.add_argument("--actor", default="ainir.proxy.operator")
    mcp_proxy.add_argument("--refusal-format", choices=["jsonrpc-error", "tool-result"], default="jsonrpc-error")
    mcp_proxy.add_argument(
        "--approver",
        action="append",
        default=None,
        metavar="ID=PUBLIC_KEY",
        help=argparse.SUPPRESS,
    )
    mcp_proxy.add_argument("--approvals-dir", default=None, help="approval request store (default: ~/.ainir/approvals)")
    mcp_proxy.add_argument("--approval-wait", type=float, default=50.0, help="seconds to hold a call open while waiting for a person (default: 50; most MCP clients give up at 60)")
    mcp_proxy.add_argument("--approval-ttl", type=int, default=600, help="seconds an approval request stays open for a repeated call (default: 600)")
    mcp_proxy.add_argument("--transactions-dir", default=None, help="where file snapshots for transaction-required tools go (default: ~/.ainir/transactions)")
    mcp_proxy.add_argument("--no-transactions", action="store_true", help="never prepare transactions; refuse tools whose contract requires one")
    _add_http_proxy_args(mcp_proxy)
    mcp_proxy.add_argument("upstream", nargs=argparse.REMAINDER, help="-- followed by the upstream MCP server command")
    mcp_proxy_config = mcp_sub.add_parser("proxy-config", help="create or check a signed MCP proxy configuration")
    mcp_proxy_config_sub = mcp_proxy_config.add_subparsers(dest="mcp_proxy_config_command", required=True)
    pc_create = mcp_proxy_config_sub.add_parser(
        "create",
        help="write the proxy's settings as one document and sign it with your approver key",
        description="ainir mcp proxy-config create --out proxy.json --signer alice --profile DIR --approver alice=PUB ... -- <upstream server command>",
    )
    pc_create.add_argument("--out", required=True, help="where to write the signed configuration (mode 0600)")
    pc_create.add_argument("--signer", required=True, help="approver id that signs the configuration")
    pc_create.add_argument("--signer-key", default=None, help="signer's approver private key (default: ~/.ainir/approvers/<signer>.key.pem)")
    pc_create.add_argument("--profile", required=True, help="approved profile directory")
    pc_create.add_argument("--approver", action="append", default=None, metavar="ID=PUBLIC_KEY", help="who may approve review_required calls (repeatable); none means those calls are refused")
    pc_create.add_argument("--receipts", default=None, help="receipt directory (default: ~/.ainir/receipts/<profile_id>)")
    pc_create.add_argument("--signing-key", default=None, help="receipt signing key; created if missing (default: ~/.ainir/keys/ainir_signing_key.pem)")
    pc_create.add_argument("--workspace-root", default=None)
    pc_create.add_argument("--server-id", default=None)
    pc_create.add_argument("--server-origin", default=None)
    pc_create.add_argument("--authorization-audience", default=None)
    pc_create.add_argument("--actor", default="ainir.proxy.operator")
    pc_create.add_argument("--refusal-format", choices=["jsonrpc-error", "tool-result"], default="jsonrpc-error")
    pc_create.add_argument("--approvals-dir", default=None, help="approval request store (default: ~/.ainir/approvals)")
    pc_create.add_argument("--approval-wait", type=float, default=50.0)
    pc_create.add_argument("--approval-ttl", type=int, default=600)
    pc_create.add_argument("--transactions-dir", default=None, help="default: ~/.ainir/transactions")
    pc_create.add_argument("--no-transactions", action="store_true")
    _add_http_proxy_args(pc_create)
    pc_create.add_argument("upstream", nargs=argparse.REMAINDER, help="-- followed by the upstream MCP server command")
    pc_verify = mcp_proxy_config_sub.add_parser("verify", help="run the proxy's start-up checks on a configuration without starting it")
    pc_verify.add_argument("config")
    pc_verify.add_argument("--trust", default=None, help="trust file (default: ~/.ainir/trusted_config_signers.json)")
    mcp_approvers = mcp_sub.add_parser("approvers", help="manage the keys people use to approve proxied calls")
    mcp_approvers_sub = mcp_approvers.add_subparsers(dest="mcp_approvers_command", required=True)
    mcp_approvers_init = mcp_approvers_sub.add_parser("init", help="create a passphrase-protected approver key")
    mcp_approvers_init.add_argument("--id", required=True, help="approver id recorded in receipts, e.g. your name or handle")
    mcp_approvers_init.add_argument("--dir", default=None, help="key directory (default: ~/.ainir/approvers)")
    mcp_approvers_trust = mcp_approvers_sub.add_parser("trust", help="let this approver's key sign proxy configurations")
    mcp_approvers_trust.add_argument("spec", metavar="ID=PUBLIC_KEY")
    mcp_approvers_trust.add_argument("--trust-file", default=None, help="default: ~/.ainir/trusted_config_signers.json")
    mcp_approvals = mcp_sub.add_parser("approvals", help="list, inspect, approve or deny calls waiting in the MCP proxy")
    mcp_approvals.add_argument("--approvals-dir", default=None, help="approval request store (default: ~/.ainir/approvals)")
    mcp_approvals_sub = mcp_approvals.add_subparsers(dest="mcp_approvals_command", required=True)
    mcp_approvals_list = mcp_approvals_sub.add_parser("list", help="show approval requests")
    mcp_approvals_list.add_argument("--all", action="store_true", help="include decided, used and expired requests")
    mcp_approvals_list.add_argument("--json", action="store_true")
    mcp_approvals_show = mcp_approvals_sub.add_parser("show", help="show exactly what a request would allow")
    mcp_approvals_show.add_argument("request_id")
    mcp_approvals_show.add_argument("--json", action="store_true")
    for verb in ("approve", "deny"):
        decide = mcp_approvals_sub.add_parser(verb, help=f"{verb} one request, signed with your approver key")
        decide.add_argument("request_id")
        decide.add_argument("--approver", required=True, help="your approver id")
        decide.add_argument("--key", default=None, help="approver private key (default: ~/.ainir/approvers/<id>.key.pem)")
        decide.add_argument("--note", default=None)
        decide.add_argument("--yes", action="store_true", help="skip the on-screen summary confirmation (the passphrase is still asked)")
    mcp_transactions = mcp_sub.add_parser("transactions", help="list or roll back file snapshots the MCP proxy prepared")
    mcp_transactions.add_argument("--transactions-dir", default=None, help="snapshot store (default: ~/.ainir/transactions)")
    mcp_transactions_sub = mcp_transactions.add_subparsers(dest="mcp_transactions_command", required=True)
    mcp_transactions_list = mcp_transactions_sub.add_parser("list")
    mcp_transactions_list.add_argument("--json", action="store_true")
    mcp_transactions_rollback = mcp_transactions_sub.add_parser("rollback", help="restore the files a call changed")
    mcp_transactions_rollback.add_argument("snapshot_id")
    mcp_transactions_rollback.add_argument("--workspace-root", required=True)
    from .mcp_desktop import APP_NAMES as DESKTOP_APPS

    mcp_desktop_config = mcp_sub.add_parser("desktop-config", help="add the proxy to an MCP app's configuration (Claude Desktop, Cursor, VS Code, Claude Code, Codex, Windsurf, Gemini CLI)")
    mcp_desktop_config.add_argument("--app", required=True, choices=DESKTOP_APPS)
    mcp_desktop_config.add_argument("--name", required=True, help="the server's name in the app")
    mcp_desktop_config.add_argument("--config", default=None, help="signed proxy configuration the app should start the proxy with")
    mcp_desktop_config.add_argument("--trust", default=None, help="trust file (default: ~/.ainir/trusted_config_signers.json)")
    mcp_desktop_config.add_argument("--run-as", default=None, help="separate-user setup: the proxy user the app starts the wrapper as (with --wrapper)")
    mcp_desktop_config.add_argument("--wrapper", default=None, help="separate-user setup: the root-owned wrapper script from the docs")
    mcp_desktop_config.add_argument("--app-config", default=None, help="the app's configuration file (default: where the app keeps it)")
    mcp_desktop_config.add_argument("--write", action="store_true", help="write the entry into the app's file (other servers are kept; the old file is saved as .bak)")
    mcp_doctor = mcp_sub.add_parser("doctor", help="start a desktop app's server entry exactly as the app would and check it speaks MCP")
    mcp_doctor.add_argument("--app", required=True, choices=DESKTOP_APPS)
    mcp_doctor.add_argument("--name", required=True, help="the server's name in the app")
    mcp_doctor.add_argument("--app-config", default=None, help="the app's configuration file (default: where the app keeps it)")
    mcp_doctor.add_argument("--call", default=None, metavar="TOOL", help="also make one tools/call (it goes through the proxy's gate like any other)")
    mcp_doctor.add_argument("--arguments", default="{}", help="JSON arguments for --call")
    mcp_doctor.add_argument("--json", action="store_true")
    mcp_receipts = mcp_sub.add_parser("receipts", help="verify or replay MCP proxy decision receipts")
    mcp_receipts_sub = mcp_receipts.add_subparsers(dest="mcp_receipts_command", required=True)
    mcp_receipts_verify = mcp_receipts_sub.add_parser("verify", help="check signatures, self-hashes and the hash chain of a receipt log")
    mcp_receipts_verify.add_argument("log", help="receipt directory or mcp_call_receipts.jsonl")
    mcp_receipts_verify.add_argument("--trusted-key", action="append", default=None)
    mcp_receipts_verify.add_argument("--allow-unsigned", action="store_true")
    mcp_receipts_verify.add_argument(
        "--trusted-approver",
        action="append",
        default=None,
        metavar="ID=PUBLIC_KEY",
        help="approver keys whose signed approvals may justify forwarded review_required calls",
    )
    mcp_receipts_verify.add_argument("--require-signed-config", action="store_true", help="fail forwarded calls made without a signed proxy configuration")
    mcp_receipts_verify.add_argument("--json", action="store_true")
    mcp_receipts_replay = mcp_receipts_sub.add_parser("replay", help="re-run every recorded decision against a profile")
    mcp_receipts_replay.add_argument("log")
    mcp_receipts_replay.add_argument("--profile", required=True)
    mcp_receipts_replay.add_argument("--json", action="store_true")
    mcp_conf = mcp_sub.add_parser("conformance", help="run a bundled or file-bound MCP preflight conformance pack")
    mcp_conf.add_argument("--profile", default=BUILTIN_MCP_PROFILE_ID)
    mcp_conf.add_argument("--cases", default=None)
    mcp_conf.add_argument("--out-dir", default=ainir_temp_str("ainir_mcp_tool_call_conformance"))
    mcp_conf.add_argument("--json", action="store_true")

    from .shell_gate.cli import add_parser as add_shell_parser

    add_shell_parser(sub)

    openai_cmd = sub.add_parser("openai", help="normalize finalized OpenAI function calls without calling the API or executing tools")
    openai_sub = openai_cmd.add_subparsers(dest="openai_command", required=True)
    openai_function = openai_sub.add_parser("function-tool", help="host-owned adapter for Responses function_call items")
    openai_function_sub = openai_function.add_subparsers(dest="openai_function_command", required=True)
    openai_normalize = openai_function_sub.add_parser("normalize", help="bind a completed function_call item to a reviewed AiNIR profile")
    openai_normalize.add_argument("tool_definition")
    openai_normalize.add_argument("function_call")
    openai_normalize.add_argument("host_binding")
    openai_normalize.add_argument("--profile", default=BUILTIN_MCP_PROFILE_ID)
    openai_normalize.add_argument("--out-dir", default=None)
    openai_normalize.add_argument("--json", action="store_true")
    openai_assess = openai_function_sub.add_parser("assess", help="run non-executing host preflight for a completed function_call item")
    openai_assess.add_argument("tool_definition")
    openai_assess.add_argument("function_call")
    openai_assess.add_argument("host_binding")
    openai_assess.add_argument("host_input")
    openai_assess.add_argument("--profile", default=BUILTIN_MCP_PROFILE_ID)
    openai_assess.add_argument("--out-dir", default=None)
    openai_assess.add_argument("--json", action="store_true")

    evidence = sub.add_parser("evidence", help="validate deterministic offline evidence-provider artifacts")
    evidence_sub = evidence.add_subparsers(dest="evidence_command", required=True)

    evidence_bundle = evidence_sub.add_parser("bundle", help="validate an offline EvidenceBundle")
    evidence_bundle.add_argument("bundle")
    evidence_bundle.add_argument("--verification-key-file", default=None, help="local HMAC verification key file for signed_bundle artifacts")
    evidence_bundle.add_argument("--require-signature", action="store_true", help="require a verified HMAC signature")
    evidence_bundle.add_argument("--json", action="store_true")

    evidence_policy = evidence_sub.add_parser("policy", help="validate an EvidenceProviderPolicy")
    evidence_policy.add_argument("policy")
    evidence_policy.add_argument("--json", action="store_true")

    evidence_resolve = evidence_sub.add_parser("resolve", help="resolve one candidate record and independently validate it")
    evidence_resolve.add_argument("bundle")
    evidence_resolve.add_argument("policy")
    evidence_resolve.add_argument("draft")
    evidence_resolve.add_argument("--claim-id", required=True)
    evidence_resolve.add_argument("--evidence-id", required=True)
    evidence_resolve.add_argument("--expected-kind", default=None)
    evidence_resolve.add_argument("--evaluation-time", required=True, help="host-supplied ISO-8601 timestamp with timezone")
    evidence_resolve.add_argument("--verification-key-file", default=None, help="local HMAC verification key file for signed_bundle artifacts")
    evidence_resolve.add_argument("--out-dir", default=None, help="optional directory for request, resolution, and validation report JSON")
    evidence_resolve.add_argument("--json", action="store_true")

    registry = sub.add_parser("registry", help="inspect packaged public registries")
    registry_sub = registry.add_subparsers(dest="registry_command", required=True)
    registry_list = registry_sub.add_parser("list", help="list allowlisted registry resources and hashes")
    registry_list.add_argument("--json", action="store_true")
    registry_show = registry_sub.add_parser("show", help="show one packaged registry")
    registry_show.add_argument("name", choices=list(PUBLIC_REGISTRY_NAMES))
    registry_show.add_argument("--json", action="store_true", help="parse YAML and emit JSON")
    registry_snapshot_parser = registry_sub.add_parser("snapshot", help="show the current content-bound registry snapshot")
    registry_snapshot_parser.add_argument("--json", action="store_true")
    registry_snapshot_parser.add_argument(
        "--evolution",
        action="store_true",
        help="emit the portable ainir.registry-snapshot.v1 artifact instead of the legacy provenance view",
    )
    registry_snapshot_parser.add_argument(
        "--profile",
        default=None,
        help=f"optional workflow Profile Manifest path or bundled id {BUILTIN_PROFILE_ID}; requires --evolution",
    )
    registry_snapshot_parser.add_argument("--out", default=None, help="optional output JSON path")
    registry_snapshot_parser.add_argument("--parent-snapshot-hash", default=None, help="optional parent artifact sha256 binding; requires --evolution")

    registry_diff_parser = registry_sub.add_parser("diff", help="classify semantic changes between two RegistrySnapshot artifacts")
    registry_diff_parser.add_argument("source")
    registry_diff_parser.add_argument("target")
    registry_diff_parser.add_argument("--json", action="store_true")
    registry_diff_parser.add_argument("--out", default=None, help="optional output JSON path")

    registry_migration = registry_sub.add_parser("migration", help="create or validate explicit registry migration records")
    registry_migration_sub = registry_migration.add_subparsers(dest="registry_migration_command", required=True)
    registry_migration_create = registry_migration_sub.add_parser("create", help="bind a source/target diff to explicit review metadata")
    registry_migration_create.add_argument("source")
    registry_migration_create.add_argument("target")
    registry_migration_create.add_argument("--authorized-by", required=True)
    registry_migration_create.add_argument("--reason", required=True)
    registry_migration_create.add_argument("--evidence-ref", default=None)
    registry_migration_create.add_argument("--approve", action="store_true", help="mark explicit local review as approved; this is not a cryptographic signature")
    registry_migration_create.add_argument("--out", required=True)
    registry_migration_create.add_argument("--json", action="store_true")
    registry_migration_validate = registry_migration_sub.add_parser("validate", help="validate migration bindings against source and target snapshots")
    registry_migration_validate.add_argument("record")
    registry_migration_validate.add_argument("source")
    registry_migration_validate.add_argument("target")
    registry_migration_validate.add_argument("--require-approved", action="store_true")
    registry_migration_validate.add_argument("--json", action="store_true")

    contracts = sub.add_parser("contracts", help="show stable artifact contract identifiers")
    contracts.add_argument("--json", action="store_true")

    keys = sub.add_parser("keys", help="create Ed25519 keys for signing receipts")
    keys_sub = keys.add_subparsers(dest="keys_command", required=True)
    keys_generate = keys_sub.add_parser("generate", help="write a private key (owner-only) and its public key")
    keys_generate.add_argument("--out", required=True, help="directory for the key pair")
    keys_generate.add_argument("--force", action="store_true", help="overwrite an existing key pair")
    keys_generate.add_argument("--json", action="store_true")

    lower = sub.add_parser("lower", help="verify then lower a safe draft into a TypeScript skeleton")
    lower.add_argument("draft")
    lower.add_argument("--out-dir", default="out")
    _add_env_argument(lower)

    demo = sub.add_parser(
        "demo",
        help="run the public demo examples, or 'ainir demo mcp-attack' or 'skill-attack' for an agent tricked through MCP or by a skill",
    )
    demo.add_argument(
        "scenario",
        nargs="?",
        choices=["workflows", "mcp-attack", "skill-attack"],
        default="workflows",
        help="workflows (default): the bundled workflow drafts; mcp-attack: the same tricked agent without and with 'ainir mcp proxy'; skill-attack: a malicious skill without and with the shell gate",
    )
    demo.add_argument("--examples-dir", default="examples")
    demo.add_argument("--out-dir", default=None, help="where results go (default: a folder in the system temp directory)")
    demo.add_argument("--color", choices=["auto", "always", "never"], default="auto", help="attack demo output colour")
    _add_env_argument(demo)
    return parser


def _write_trust_gate_bundle(out: Path, decision: dict[str, Any]) -> None:
    out.mkdir(parents=True, exist_ok=True)
    decision_path = out / "trust_gate_decision.json"
    receipt_path = out / "trust_receipt.json"
    manifest_path = out / "trust_receipt_manifest.jsonl"
    decision_path.write_text(json.dumps(decision, indent=2, ensure_ascii=False), encoding="utf-8")
    receipt = dict(decision.get("receipt", {})) if isinstance(decision.get("receipt"), dict) else {}
    receipt_path.write_text(json.dumps(receipt, indent=2, ensure_ascii=False), encoding="utf-8")
    record = {
        "receipt_id": receipt.get("receipt_id"),
        "manifest_record_status": "active",
        "artifact_family": "trust_gate_out_dir_bundle",
        "trust_status": decision.get("status"),
        "stable_receipt_projection_hash": receipt.get("stable_receipt_projection_hash"),
        "registry_snapshot_hash": receipt.get("registry_snapshot_hash"),
        "module_id": decision.get("module_id"),
        "workflow": decision.get("workflow"),
        "receipt_raw_file_sha256": sha256_bytes(receipt_path.read_bytes()),
        "receipt_canonical_sha256": sha256_json(receipt),
        "decision_raw_file_sha256": sha256_bytes(decision_path.read_bytes()),
        "decision_canonical_sha256": sha256_json(decision),
        "receipt_path": str(receipt_path),
        "decision_path": str(decision_path),
    }
    manifest_path.write_text(json.dumps(record, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")


def _write_verified_intent_bundle(out: Path, result: dict[str, Any]) -> None:
    from .verified_intent_export import canonical_verified_intent_packet_hash

    out.mkdir(parents=True, exist_ok=True)
    (out / "verified_intent_export_result.json").write_text(json.dumps(result, indent=2, ensure_ascii=False), encoding="utf-8")
    packet = result.get("packet")
    receipt = result.get("receipt")
    decision = result.get("decision")
    if isinstance(packet, dict):
        (out / "verified_intent_packet.json").write_text(json.dumps(packet, indent=2, ensure_ascii=False), encoding="utf-8")
    if isinstance(receipt, dict):
        (out / "verified_intent_trust_receipt.json").write_text(json.dumps(receipt, indent=2, ensure_ascii=False), encoding="utf-8")
    if isinstance(decision, dict):
        (out / "verified_intent_trust_gate_decision.json").write_text(json.dumps(decision, indent=2, ensure_ascii=False), encoding="utf-8")
    if isinstance(receipt, dict) and isinstance(decision, dict):
        receipt_path = out / "verified_intent_trust_receipt.json"
        decision_path = out / "verified_intent_trust_gate_decision.json"
        packet_path = out / "verified_intent_packet.json"
        record = {
            "artifact_family": "verified_intent_export_bundle",
            "manifest_record_status": "active",
            "receipt_id": receipt.get("receipt_id"),
            "trust_status": decision.get("status"),
            "stable_receipt_projection_hash": receipt.get("stable_receipt_projection_hash"),
            "registry_snapshot_hash": receipt.get("registry_snapshot_hash"),
            "module_id": decision.get("module_id"),
            "workflow": decision.get("workflow"),
            "receipt_raw_file_sha256": sha256_bytes(receipt_path.read_bytes()),
            "receipt_canonical_sha256": sha256_json(receipt),
            "decision_raw_file_sha256": sha256_bytes(decision_path.read_bytes()),
            "decision_canonical_sha256": sha256_json(decision),
            "packet_raw_file_sha256": sha256_bytes(packet_path.read_bytes()) if packet_path.exists() else None,
            "packet_canonical_sha256": canonical_verified_intent_packet_hash(packet) if isinstance(packet, dict) else None,
            "receipt_path": str(receipt_path),
            "decision_path": str(decision_path),
            "packet_path": str(packet_path) if packet_path.exists() else None,
        }
        (out / "trust_receipt_manifest.jsonl").write_text(json.dumps(record, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")


def _print_trust_decision(decision: dict[str, Any]) -> None:
    print(f"trust_gate_status: {decision['status']}")
    print(f"module: {decision['module_id']}")
    print(f"workflow: {decision['workflow']}")
    print(f"lowering_allowed: {decision['lowering_allowed']}")
    print(f"receipt_id: {decision['receipt'].get('receipt_id')}")
    for finding in decision.get("findings", []):
        if finding.get("severity") == "critical":
            print(f"[critical] {finding.get('rule')} :: {finding.get('target')}")


def _run_conformance(args: argparse.Namespace, legacy_name: str | None) -> int:
    name = args.conformance_command
    if name == "run":
        try:
            with materialized_profile_source(args.source) as manifest:
                report = run_profile_conformance(
                    manifest,
                    out_dir=args.out_dir,
                    environment=args.env,
                )
        except (ProfileManifestError, ConformancePackError, OSError, ValueError) as exc:
            print(f"profile conformance failed: {exc}", file=sys.stderr)
            return 2
        print(render_conformance_report(report, args.format), end="")
        return 0 if report.overall_status == "passed" else 2
    if name == "negative":
        summary = run_negative_conformance_corpus(args.corpus, args.out_dir, args.env)
        print(f"AiNIR negative conformance: {summary['overall_status']}")
        print(f"cases: {summary['case_count']} passed={summary['passed']} failed={summary['failed']}")
    elif name == "golden":
        summary = run_golden_traces(args.traces, args.out_dir, args.env)
        print(f"AiNIR golden traces: {summary['overall_status']}")
        print(f"traces: {summary['trace_count']} passed={summary['passed']} failed={summary['failed']}")
    elif name == "trust-gate":
        from .conformance_suites.trust_gate import run_trust_gate_suite
        summary = run_trust_gate_suite(args.out_dir)
        label = "AiNIR Phase 18 trust gate eval" if legacy_name else "AiNIR trust-gate conformance"
        print(f"{label}: {summary['overall_status']}")
        print(f"cases: {summary['case_count']} passed={summary['passed']} failed={summary['failed']}")
    elif name == "receipt":
        from .conformance_suites.receipt import run_receipt_suite
        summary = run_receipt_suite(args.out_dir)
        label = "AiNIR Phase 19 trust receipt eval" if legacy_name else "AiNIR receipt conformance"
        print(f"{label}: {summary['overall_status']}")
        print(f"cases: {summary['case_count']} passed={summary['passed']} failed={summary['failed']}")
    elif name == "receipt-integration":
        from .conformance_suites.receipt_integration import run_receipt_integration_suite
        summary = run_receipt_integration_suite(args.out_dir)
        label = "AiNIR Phase 20 receipt conformance eval" if legacy_name else "AiNIR receipt integration conformance"
        print(f"{label}: {summary['overall_status']}")
        print(f"cases: {summary['case_count']} passed={summary['passed']} failed={summary['failed']}")
    elif name == "release-readiness":
        from .conformance_suites.release_readiness import run_release_readiness_suite
        summary = run_release_readiness_suite(args.out_dir)
        label = "AiNIR Phase 21 launch readiness" if legacy_name else "AiNIR release readiness"
        print(f"{label}: {summary['overall_status']}")
        print(f"decision: {summary['decision']}")
    elif name == "intent-export":
        from .conformance_suites.intent_export import run_intent_export_suite
        summary = run_intent_export_suite(args.out_dir)
        label = "AiNIR Phase 22 verified intent export eval" if legacy_name else "AiNIR verified-intent export conformance"
        print(f"{label}: {summary['overall_status']}")
        print(f"cases: {summary['case_count']} passed={summary['passed']} failed={summary['failed']}")
    elif name == "intent-hardening":
        from .conformance_suites.intent_hardening import run_intent_hardening_suite
        summary = run_intent_hardening_suite(args.out_dir)
        label = "AiNIR Phase 23 verified intent export hardening eval" if legacy_name else "AiNIR verified-intent hardening conformance"
        print(f"{label}: {summary['overall_status']}")
        print(f"cases: {summary['case_count']} passed={summary['passed']} failed={summary['failed']}")
    elif name == "intent-semantics":
        from .conformance_suites.intent_semantics import run_intent_semantics_suite
        summary = run_intent_semantics_suite(args.out_dir)
        label = "AiNIR Phase 24 verified intent semantic eval" if legacy_name else "AiNIR verified-intent semantic conformance"
        print(f"{label}: {summary['overall_status']}")
        print(f"cases: {summary['case_count']} passed={summary['passed']} failed={summary['failed']}")
    elif name == "intent-contract":
        from .conformance_suites.intent_contract import run_intent_contract_suite
        summary = run_intent_contract_suite(args.out_dir)
        label = "AiNIR Phase 25 verified intent contract eval" if legacy_name else "AiNIR verified-intent contract conformance"
        print(f"{label}: {summary['overall_status']}")
        print(f"cases: {summary['case_count']} passed={summary['passed']} failed={summary['failed']}")
    elif name == "private-trial":
        from .conformance_suites.private_trial import run_private_trial_suite
        summary = run_private_trial_suite(args.out_dir)
        label = "AiNIR Phase 26 private-trial simulation" if legacy_name else "AiNIR private-repository simulation"
        print(f"{label}: {summary['overall_status']}")
        print(f"decision: {summary['decision']}")
    elif name == "release-candidate":
        from .conformance_suites.release_candidate import run_release_candidate_suite
        summary = run_release_candidate_suite(args.out_dir, mode=args.mode)
        label = "AiNIR Phase 30 v1.0 RC candidate check" if legacy_name else "AiNIR release-candidate check"
        print(f"{label}: {summary['overall_status']}")
        print(f"decision: {summary['decision']}")
    else:  # pragma: no cover - argparse prevents this
        raise ValueError(f"unknown conformance command: {name}")
    print(f"reports: {args.out_dir}")
    return 0 if summary["overall_status"] == "passed" else 2



def _verification_keys_for_bundle(bundle: Mapping[str, Any], key_file: str | None) -> dict[str, bytes]:
    if key_file is None:
        return {}
    signature = bundle.get("signature")
    key_id = signature.get("key_id") if isinstance(signature, Mapping) else None
    if not isinstance(key_id, str) or not key_id:
        raise EvidenceProviderError("verification key was supplied but the bundle has no valid signature key_id")
    key = Path(key_file).read_bytes().strip()
    if len(key) < 16:
        raise EvidenceProviderError("verification key file must contain at least 16 bytes")
    return {key_id: key}


def _find_claim(draft: Any, claim_id: str) -> Mapping[str, Any]:
    for claim in draft.claims:
        if isinstance(claim, Mapping) and claim.get("id") == claim_id:
            return claim
    raise EvidenceProviderError(f"claim id {claim_id!r} was not found in the draft")


def _print_artifact_validation(payload: Mapping[str, Any], *, label: str) -> None:
    print(f"{label}: {payload.get('overall_status')}")
    for check in payload.get("checks", []):
        if isinstance(check, Mapping) and check.get("status") != "passed":
            print(f"[failed] {check.get('check')} expected={check.get('expected')} actual={check.get('actual')}")


def _default_ainir_home() -> Path:
    return Path.home() / ".ainir"


_PROXY_FLAG_DEFAULTS = {
    "profile": None, "receipts": None, "signing_key": None, "workspace_root": None, "server_id": None,
    "server_origin": None, "authorization_audience": None, "actor": "ainir.proxy.operator",
    "refusal_format": "jsonrpc-error", "approver": None, "approvals_dir": None, "approval_wait": 50.0,
    "approval_ttl": 600, "transactions_dir": None, "no_transactions": False,
    "upstream_url": None, "upstream_header": None, "listen": None, "listen_path": None, "http_token_file": None,
    "tls_cert": None, "tls_key": None, "allowed_origin": None, "allowed_host": None,
    "oauth_issuer": None, "oauth_resource": None, "oauth_jwks_uri": None, "oauth_jwks_file": None, "oauth_scope": None,
    "oauth_accept_jwt_typ": False, "upstream_oauth_issuer": None, "upstream_oauth_token_endpoint": None,
    "upstream_oauth_client_id": None, "upstream_oauth_client_secret_file": None, "upstream_oauth_scope": None,
}


def _header_env_specs(specs: Any) -> dict[str, str]:
    out: dict[str, str] = {}
    for spec in specs or []:
        name, sep, variable = str(spec).partition("=")
        if not sep or not name or not variable:
            raise ValueError(f"--upstream-header must look like NAME=ENV_VAR (got {spec!r})")
        out[name] = variable
    return out


def _http_listen_from_args(args: argparse.Namespace) -> dict[str, Any] | None:
    from .mcp_proxy_http import parse_listen

    extras = [args.listen_path, args.http_token_file, args.tls_cert, args.tls_key, args.allowed_origin, args.allowed_host]
    if args.listen is None:
        if any(item for item in extras):
            raise ValueError("--listen-path, --http-token-file, --tls-cert, --tls-key, --allowed-origin and --allowed-host need --listen")
        return None
    host, port = parse_listen(args.listen)
    return {
        "host": host,
        "port": port,
        "path": args.listen_path or "/mcp",
        "token_file": args.http_token_file,
        "tls_cert_file": args.tls_cert,
        "tls_key_file": args.tls_key,
        "allowed_origins": list(args.allowed_origin or []),
        "allowed_hosts": list(args.allowed_host or []),
    }


def _http_oauth_from_args(args: argparse.Namespace) -> dict[str, Any] | None:
    named = [args.oauth_resource, args.oauth_jwks_uri, args.oauth_jwks_file, args.oauth_scope, args.oauth_accept_jwt_typ]
    if args.oauth_issuer is None:
        if any(named):
            raise ValueError("--oauth-resource, --oauth-jwks-uri, --oauth-jwks-file, --oauth-scope and --oauth-accept-jwt-typ need --oauth-issuer")
        return None
    if args.listen is None:
        raise ValueError("--oauth-issuer needs --listen (OAuth protects the proxy's HTTP listener)")
    return {
        "issuer": args.oauth_issuer,
        "resource": args.oauth_resource,
        "jwks_uri": args.oauth_jwks_uri,
        "jwks_file": args.oauth_jwks_file,
        "required_scopes": list(args.oauth_scope or []),
        "accept_jwt_typ": bool(args.oauth_accept_jwt_typ),
    }


def _upstream_oauth_from_args(args: argparse.Namespace) -> dict[str, Any] | None:
    named = [args.upstream_oauth_issuer, args.upstream_oauth_token_endpoint, args.upstream_oauth_client_id, args.upstream_oauth_client_secret_file, args.upstream_oauth_scope]
    if not any(named):
        return None
    if not args.upstream_url:
        raise ValueError("the --upstream-oauth-* settings need --upstream-url")
    return {
        "issuer": args.upstream_oauth_issuer,
        "token_endpoint": args.upstream_oauth_token_endpoint,
        "client_id": args.upstream_oauth_client_id,
        "client_secret_file": args.upstream_oauth_client_secret_file,
        "scopes": list(args.upstream_oauth_scope or []),
    }


def _exit_past_blocked_stdin(code: int) -> None:
    """Leave now if a thread is still blocked reading the client's stdin.

    When the upstream server goes away first, the thread reading the client
    is stuck in a read that no signal ends; letting the interpreter shut down
    around it aborts the process.  Everything the proxy writes (replies,
    receipts) is already flushed by the time ``run`` returns.
    """

    import os
    import threading

    if threading.active_count() > 1:
        sys.stdout.flush()
        sys.stderr.flush()
        os._exit(code)


def _serve_proxy(
    policy: Any,
    *,
    upstream_command: list[str],
    upstream_url: str | None,
    upstream_headers_env: Mapping[str, str],
    http_listen: Mapping[str, Any] | None,
    refusal_format: str,
    http_oauth: Mapping[str, Any] | None = None,
    upstream_oauth: Mapping[str, Any] | None = None,
) -> int:
    """Run the proxy over stdio or HTTP once the policy is built."""

    from .mcp_oauth import ClientCredentialsToken, MCPOAuthError, build_resource_server
    from .mcp_proxy import MCPProxyError, StdioMCPProxy, StdioUpstream
    from .mcp_proxy_config import private_path_problems
    from .mcp_proxy_http import HTTPListenSettings, HTTPUpstream, MCPProxyHTTPServer, load_token_file, read_header_env

    try:
        token_source = None
        if upstream_oauth is not None:
            problems = private_path_problems(str(upstream_oauth["client_secret_file"]), label="upstream OAuth client secret", secret=True)
            if problems:
                raise ValueError("; ".join(problems))
            secret = Path(str(upstream_oauth["client_secret_file"])).read_text(encoding="utf-8").strip()
            if not secret:
                raise ValueError("the upstream OAuth client secret file is empty")
            token_source = ClientCredentialsToken(
                issuer=upstream_oauth.get("issuer"),
                token_endpoint=upstream_oauth.get("token_endpoint"),
                client_id=str(upstream_oauth["client_id"]),
                client_secret=secret,
                resource=str(upstream_oauth.get("resource") or upstream_url),
                scopes=list(upstream_oauth.get("scopes") or []),
            )
        if upstream_url:
            headers = read_header_env(upstream_headers_env)

            def factory() -> Any:
                return HTTPUpstream(upstream_url, headers=headers, token_source=token_source)
        else:
            def factory() -> Any:
                return StdioUpstream(upstream_command)
        if http_listen is None:
            code = StdioMCPProxy(policy, upstream=factory(), refusal_format=refusal_format).run()
            _exit_past_blocked_stdin(code)
            return code
        token = load_token_file(str(http_listen["token_file"])) if http_listen.get("token_file") else None
        oauth = build_resource_server(http_oauth) if http_oauth is not None else None
        settings = HTTPListenSettings(
            host=str(http_listen["host"]),
            port=int(http_listen["port"]),
            path=str(http_listen.get("path") or "/mcp"),
            token=token,
            tls_cert=http_listen.get("tls_cert_file"),
            tls_key=http_listen.get("tls_key_file"),
            allowed_origins=tuple(http_listen.get("allowed_origins") or ()),
            allowed_hosts=tuple(http_listen.get("allowed_hosts") or ()),
            oauth=oauth,
        )
        server = MCPProxyHTTPServer(policy, factory, settings, refusal_format=refusal_format)
        if oauth is not None:
            how = f" (OAuth access tokens from {oauth.issuer} for {oauth.resource} required; metadata at {oauth.metadata_url()})"
        elif token:
            how = " (bearer token required)"
        else:
            how = " (this machine only, no token)"
        print(f"[ainir proxy] serving MCP over HTTP at {server.url}{how}", file=sys.stderr)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        return 0
    except (MCPProxyError, MCPOAuthError, OSError, ValueError) as exc:
        print(f"[ainir proxy] stopped: {exc}", file=sys.stderr)
        return 2


def _announce_policy(policy: Any, signing_key: Any) -> None:
    print(
        f"[ainir proxy] profile {policy.profile.profile_id}; receipts {policy.receipts.path}; key {signing_key.key_id}",
        file=sys.stderr,
    )
    if policy.approvals is not None:
        names = ", ".join(sorted(set(policy.approvals.trusted_approvers.values())))
        print(
            f"[ainir proxy] review_required calls wait up to {policy.approvals.wait_seconds:g}s for approval by {names}; "
            f"approve with 'ainir mcp approvals list' (store {policy.approvals.store.directory})",
            file=sys.stderr,
        )
        report = policy.resume_report
        if report["resumed"]:
            print(f"[ainir proxy] resumed {len(report['resumed'])} open approval request(s) from the last run", file=sys.stderr)
        for item in report["ignored"]:
            print(f"[ainir proxy] ignored a request in the store (it will not be honoured): {item}", file=sys.stderr)
    else:
        print("[ainir proxy] no approvers configured: review_required calls are refused", file=sys.stderr)


def _run_mcp_proxy_signed(args: argparse.Namespace) -> int:
    from .mcp_call_receipts import MCPCallReceiptError
    from .mcp_proxy import MCPProxyError, build_proxy_policy_from_config, record_start_refusal
    from .mcp_proxy_config import MCPProxyConfigError, default_trust_file, load_trusted_proxy_config
    from .signing import SigningError, load_signing_key

    explicit = [name for name, default in _PROXY_FLAG_DEFAULTS.items() if getattr(args, name) != default]
    upstream = [part for part in (args.upstream or []) if part != "--"]
    if explicit or upstream:
        shown = ", ".join("--" + name.replace("_", "-") for name in explicit) + (" and an upstream command" if upstream else "")
        print(f"[ainir proxy] cannot start: with --config every setting comes from the signed configuration; remove {shown}", file=sys.stderr)
        return 2
    trust_file = Path(args.trust) if args.trust else default_trust_file()
    signing_key = None
    try:
        trusted = load_trusted_proxy_config(args.config, trust_file)
        signing_key = load_signing_key(str(trusted.config["signing_key_path"]))
        policy = build_proxy_policy_from_config(trusted, signing_key)
    except (MCPProxyConfigError, MCPProxyError, MCPCallReceiptError, SigningError, OSError, ValueError) as exc:
        receipt = record_start_refusal(trust_file, str(exc), config_path=args.config)
        where = f"; refusal recorded in {trust_file.parent / 'proxy_start_refusals'}" if receipt else ""
        print(f"[ainir proxy] cannot start: {exc}{where}", file=sys.stderr)
        return 2
    print(
        f"[ainir proxy] signed configuration {trusted.config.get('config_id')} by {trusted.signer_id} ({trusted.signer_key_id})",
        file=sys.stderr,
    )
    _announce_policy(policy, signing_key)
    return _serve_proxy(
        policy,
        upstream_command=list(trusted.config["upstream_command"]),
        upstream_url=trusted.config.get("upstream_url"),
        upstream_headers_env=dict(trusted.config.get("upstream_headers_env") or {}),
        http_listen=trusted.config.get("http_listen"),
        refusal_format=str(trusted.config["refusal_format"]),
        http_oauth=trusted.config.get("http_oauth"),
        upstream_oauth=trusted.config.get("upstream_oauth"),
    )


def _run_mcp_proxy(args: argparse.Namespace) -> int:
    from .mcp_call_receipts import MCPCallReceiptError
    from .mcp_proxy import MCPProxyError, build_proxy_policy, resolve_profile_path
    from .mcp_tool_call import load_mcp_tool_call_profile
    from .signing import SigningError, load_or_create_signing_key

    if args.config:
        return _run_mcp_proxy_signed(args)
    upstream = list(args.upstream or [])
    if upstream and upstream[0] == "--":
        upstream = upstream[1:]
    if not args.profile or bool(upstream) == bool(args.upstream_url):
        print(
            "usage: ainir mcp proxy --config <signed proxy config>\n"
            "   or: ainir mcp proxy --profile <approved profile> -- <upstream MCP server command>   (unsigned trial mode)\n"
            "   or: ainir mcp proxy --profile <approved profile> --upstream-url <http(s) MCP server URL>   (unsigned trial mode)",
            file=sys.stderr,
        )
        return 2
    if args.approver:
        # An approver list on the command line could be rewritten by the very
        # agent it is meant to hold back (it would name its own key).
        print(
            "[ainir proxy] cannot start: approvers can only be named in a signed configuration, "
            "so that whoever can edit the command line cannot approve their own calls. "
            "Create one with 'ainir mcp proxy-config create' and start with --config",
            file=sys.stderr,
        )
        return 2
    try:
        key_path = Path(args.signing_key) if args.signing_key else _default_ainir_home() / "keys" / "ainir_signing_key.pem"
        signing_key, created = load_or_create_signing_key(key_path)
        if args.receipts:
            receipts_dir = Path(args.receipts)
        else:
            profile_id = load_mcp_tool_call_profile(resolve_profile_path(args.profile)).profile_id or "profile"
            receipts_dir = _default_ainir_home() / "receipts" / profile_id
        policy = build_proxy_policy(
            profile_source=args.profile,
            receipts_dir=receipts_dir,
            signing_key=signing_key,
            upstream_command=upstream,
            upstream_url=args.upstream_url,
            server_id=args.server_id,
            server_origin=args.server_origin,
            authorization_audience=args.authorization_audience,
            actor_id=args.actor,
            workspace_root=args.workspace_root,
            transactions_dir=Path(args.transactions_dir) if args.transactions_dir else _default_ainir_home() / "transactions",
            transactions_enabled=not args.no_transactions,
            client_transport="streamable-http" if args.listen else "stdio",
        )
        header_specs = _header_env_specs(args.upstream_header)
        http_listen = _http_listen_from_args(args)
        http_oauth = _http_oauth_from_args(args)
        upstream_oauth = _upstream_oauth_from_args(args)
        if http_oauth is not None or upstream_oauth is not None:
            # The same normalisation and checks as a signed configuration.
            from .mcp_proxy_config import _normalized_http_oauth, _normalized_listen, _normalized_upstream_oauth

            if http_oauth is not None:
                assert http_listen is not None
                http_listen = _normalized_listen(http_listen, oauth=True)
                http_oauth = _normalized_http_oauth(http_oauth, http_listen)
            if upstream_oauth is not None:
                upstream_oauth = _normalized_upstream_oauth(upstream_oauth, str(args.upstream_url))
    except (MCPProxyError, MCPCallReceiptError, SigningError, OSError, ValueError) as exc:
        print(f"[ainir proxy] cannot start: {exc}", file=sys.stderr)
        return 2
    if created:
        print(f"[ainir proxy] created signing key {key_path} ({signing_key.key_id})", file=sys.stderr)
    print(
        "[ainir proxy] unsigned trial mode: settings come from the command line, which an agent that can edit it could change; "
        "use a signed configuration (--config) to protect them",
        file=sys.stderr,
    )
    _announce_policy(policy, signing_key)
    return _serve_proxy(
        policy,
        upstream_command=upstream,
        upstream_url=args.upstream_url,
        upstream_headers_env=header_specs,
        http_listen=http_listen,
        refusal_format=args.refusal_format,
        http_oauth=http_oauth,
        upstream_oauth=upstream_oauth,
    )


def _run_mcp_desktop(args: argparse.Namespace) -> int:
    from .mcp_desktop import APPS, MCPDesktopError, default_config_path, doctor, render_entry, server_entry, write_entry

    try:
        if args.mcp_command == "desktop-config":
            trust = args.trust
            if args.config and trust is None:
                from .mcp_proxy_config import default_trust_file

                trust = str(default_trust_file())
            entry = server_entry(args.app, config=args.config, trust=trust, run_as=args.run_as, wrapper=args.wrapper)
            if args.write:
                target = write_entry(args.app, args.name, entry, args.app_config)
                print(f"wrote {args.name!r} into {target}; restart {APPS[args.app]['label']} and check it with:")
                print(f"  ainir mcp doctor --app {args.app} --name {args.name}" + (f" --app-config {target}" if args.app_config else ""))
            else:
                target = Path(args.app_config) if args.app_config else default_config_path(args.app)
                print(f"# add this to {target} (or run again with --write):")
                print(render_entry(args.app, args.name, entry), end="")
            return 0
        call = None
        if args.call:
            call = (args.call, json.loads(args.arguments))
        report = doctor(args.app, args.name, path=args.app_config, call=call)
    except (MCPDesktopError, json.JSONDecodeError, OSError) as exc:
        print(f"[failed] {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report.as_dict(), indent=2, ensure_ascii=False))
    else:
        print(f"mcp_doctor: {'passed' if report.ok else 'failed'}")
        print(f"entry:    {report.config_path}")
        print(f"command:  {' '.join(report.command)}")
        if report.server_info:
            print(f"server:   {report.server_info.get('name')} {report.server_info.get('version', '')} (MCP {report.protocol_version})")
        if report.tools:
            print(f"tools:    {len(report.tools)}: {', '.join(report.tools)}")
        if report.call is not None:
            print(f"call:     {json.dumps(report.call, ensure_ascii=False)[:400]}")
        for finding in report.findings:
            print(f"[note] {finding}")
        for line in report.proxy_log:
            print(f"  | {line}")
    return 0 if report.ok else 1


def _run_mcp_proxy_config(args: argparse.Namespace) -> int:
    import getpass

    from .mcp_approvals import MCPApprovalError, approver_key_paths, load_approver_key
    from .mcp_proxy_config import (
        MCPProxyConfigError,
        build_proxy_config,
        default_trust_file,
        load_trusted_proxy_config,
        sign_proxy_config,
        write_proxy_config,
    )
    from .mcp_tool_call import MCPToolCallError, load_mcp_tool_call_profile
    from .mcp_proxy import resolve_profile_path
    from .signing import SigningError, load_or_create_signing_key

    if args.mcp_proxy_config_command == "verify":
        trust_file = Path(args.trust) if args.trust else default_trust_file()
        try:
            trusted = load_trusted_proxy_config(args.config, trust_file)
        except (MCPProxyConfigError, OSError) as exc:
            print(f"proxy_config_verify: failed\n[failed] {exc}")
            return 2
        print("proxy_config_verify: passed")
        print(f"config {trusted.config.get('config_id')} signed by {trusted.signer_id} ({trusted.signer_key_id})")
        print(f"approvers: {', '.join(sorted(trusted.config.get('approvers') or {})) or 'none (review_required calls are refused)'}")
        return 0
    upstream = list(args.upstream or [])
    if upstream and upstream[0] == "--":
        upstream = upstream[1:]
    if bool(upstream) == bool(args.upstream_url):
        print("proxy-config create needs exactly one upstream: the server command after --, or --upstream-url", file=sys.stderr)
        return 2
    try:
        approvers: dict[str, str] = {}
        for spec in args.approver or []:
            approver_id, sep, key = str(spec).partition("=")
            if not sep or not key:
                raise MCPApprovalError(f"--approver must look like ID=PUBLIC_KEY_FILE (got {spec!r})")
            approvers[approver_id] = key
        key_path = Path(args.signing_key) if args.signing_key else _default_ainir_home() / "keys" / "ainir_signing_key.pem"
        receipt_key, created = load_or_create_signing_key(key_path)
        if args.receipts:
            receipts_dir = Path(args.receipts)
        else:
            profile_id = load_mcp_tool_call_profile(resolve_profile_path(args.profile)).profile_id or "profile"
            receipts_dir = _default_ainir_home() / "receipts" / profile_id
        config = build_proxy_config(
            profile_dir=args.profile,
            upstream_command=upstream,
            receipts_dir=receipts_dir,
            signing_key=receipt_key,
            approvers=approvers,
            approvals_dir=Path(args.approvals_dir) if args.approvals_dir else _default_ainir_home() / "approvals",
            transactions_dir=Path(args.transactions_dir) if args.transactions_dir else _default_ainir_home() / "transactions",
            server_id=args.server_id,
            server_origin=args.server_origin,
            authorization_audience=args.authorization_audience,
            actor_id=args.actor,
            workspace_root=args.workspace_root,
            refusal_format=args.refusal_format,
            approval_wait=args.approval_wait,
            approval_ttl=args.approval_ttl,
            transactions_enabled=not args.no_transactions,
            upstream_url=args.upstream_url,
            upstream_headers_env=_header_env_specs(args.upstream_header),
            http_listen=_http_listen_from_args(args),
            http_oauth=_http_oauth_from_args(args),
            upstream_oauth=_upstream_oauth_from_args(args),
        )
        if config["approvers"] and not 0 <= config["approval_wait"] < config["approval_ttl"]:
            raise MCPProxyConfigError("--approval-wait must be >= 0 and shorter than --approval-ttl")
        signer_key_path = Path(args.signer_key) if args.signer_key else approver_key_paths(_default_ainir_home() / "approvers", args.signer)[0]
        passphrase = getpass.getpass(f"Passphrase for approver {args.signer}: ").encode("utf-8")
        signer_key = load_approver_key(signer_key_path, passphrase)
        document = sign_proxy_config(config, approver_id=args.signer, key=signer_key)
        target = write_proxy_config(args.out, document)
    except (MCPProxyConfigError, MCPApprovalError, MCPToolCallError, SigningError, OSError, ValueError) as exc:
        print(f"proxy-config create failed: {exc}", file=sys.stderr)
        return 2
    if created:
        print(f"created receipt signing key {key_path} ({receipt_key.key_id})")
    print(f"signed configuration {config['config_id']} by {args.signer}: {target}")
    print(f"start the proxy with: ainir mcp proxy --config {target}")
    return 0


def _run_mcp_receipts(args: argparse.Namespace) -> int:
    from .mcp_call_receipts import MCPCallReceiptError, replay_mcp_call_receipts, verify_mcp_call_receipt_log
    from .mcp_proxy import resolve_profile_path
    from .mcp_tool_call import MCPToolCallError, load_mcp_tool_call_profile
    from .signing import SigningError, trusted_key_ids

    try:
        if args.mcp_receipts_command == "verify":
            from .mcp_approvals import MCPApprovalError, parse_trusted_approvers

            trusted = trusted_key_ids(args.trusted_key) if args.trusted_key else None
            try:
                approvers = parse_trusted_approvers(args.trusted_approver) if args.trusted_approver else None
            except MCPApprovalError as exc:
                raise SigningError(str(exc)) from exc
            report = verify_mcp_call_receipt_log(
                args.log, trusted_keys=trusted, require_signature=not args.allow_unsigned, trusted_approvers=approvers,
                require_signed_config=args.require_signed_config,
            ).as_dict()
            if args.json:
                print(json.dumps(report, indent=2, ensure_ascii=False))
            else:
                print(f"mcp_receipts_verify: {report['overall_status']}")
                print(f"receipts: {report['receipt_count']}  decisions: " + (", ".join(f"{k}={v}" for k, v in sorted(report['decisions'].items())) or "none"))
                if report.get("result_actions"):
                    print("results: " + ", ".join(f"{k}={v}" for k, v in sorted(report["result_actions"].items())))
                print(f"signed_by: {', '.join(report['signer_key_ids']) or 'none'}{' (trusted)' if trusted and report['overall_status'] == 'passed' else ''}")
                for failure in report["failures"]:
                    print(f"[failed] #{failure.get('index')} {failure.get('check')}: {failure.get('detail')}")
            return 0 if report["overall_status"] == "passed" else 2
        profile = load_mcp_tool_call_profile(resolve_profile_path(args.profile))
        report = replay_mcp_call_receipts(args.log, profile)
    except (MCPCallReceiptError, MCPToolCallError, SigningError, OSError) as exc:
        print(f"MCP receipts {args.mcp_receipts_command} failed: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(f"mcp_receipts_replay: {report['overall_status']}")
        for item in report["results"]:
            print(f"  #{item.get('sequence')} {item.get('tool_name')}: {item.get('historical_decision')} -> {item.get('replayed_decision')} [{item.get('status')}]")
    return 0 if report["overall_status"] == "passed" else 2


def _approval_lines(request: Mapping[str, Any], status: str | None = None) -> list[str]:
    display = request.get("display") if isinstance(request.get("display"), Mapping) else {}
    lines = [
        f"request:   {request.get('request_id')}" + (f"  [{status}]" if status else ""),
        f"tool:      {display.get('tool_name')}  (server {display.get('server_id')}, profile {display.get('profile_id')})",
        f"risk:      {display.get('risk_class')}; effects: {', '.join(display.get('effects') or []) or '-'}",
        "arguments: " + json.dumps(display.get("arguments"), ensure_ascii=False, sort_keys=True),
    ]
    for item in display.get("resources") or []:
        if isinstance(item, Mapping):
            lines.append(f"resource:  {item.get('permission')} {item.get('resource_type')} {item.get('value')}")
    lines.append(f"undo:      {display.get('undo')}")
    if display.get("why_review"):
        lines.append(f"why:       {display.get('why_review')}")
    lines.append(f"open:      {request.get('created_at')} -> {request.get('expires_at')}")
    return lines


def _run_mcp_approvers(args: argparse.Namespace) -> int:
    import getpass

    from .mcp_approvals import MCPApprovalError, generate_approver_key

    if args.mcp_approvers_command == "trust":
        from .mcp_proxy_config import MCPProxyConfigError, add_trusted_signer, default_trust_file
        from .signing import SigningError

        approver_id, sep, key = args.spec.partition("=")
        if not sep or not key:
            print("approvers trust needs ID=PUBLIC_KEY", file=sys.stderr)
            return 2
        try:
            info = add_trusted_signer(Path(args.trust_file) if args.trust_file else default_trust_file(), approver_id, key)
        except (MCPProxyConfigError, MCPApprovalError, SigningError, OSError) as exc:
            print(f"approvers trust failed: {exc}", file=sys.stderr)
            return 2
        print(f"{info['approver_id']} ({info['key_id']}) may now sign proxy configurations; trust file {info['trust_file']}")
        return 0
    directory = Path(args.dir) if args.dir else _default_ainir_home() / "approvers"
    try:
        first = getpass.getpass(f"New passphrase for approver {args.id}: ")
        second = getpass.getpass("Repeat passphrase: ")
        if first != second:
            print("the passphrases do not match", file=sys.stderr)
            return 2
        info = generate_approver_key(directory, args.id, first.encode("utf-8"))
    except (MCPApprovalError, OSError) as exc:
        print(f"approvers init failed: {exc}", file=sys.stderr)
        return 2
    print(f"approver {info['approver_id']} key {info['key_id']}")
    print(f"private key (keep it away from agents): {info['private_key_path']}")
    print(f"public key: {info['public_key_path']}")
    print(f"trust it to sign proxy configurations: ainir mcp approvers trust {info['approver_id']}={info['public_key_path']}")
    print(f"name it as an approver: ainir mcp proxy-config create ... --approver {info['approver_id']}={info['public_key_path']}")
    return 0


def _run_mcp_approvals(args: argparse.Namespace) -> int:
    import getpass

    from .mcp_approvals import (
        ApprovalStore,
        MCPApprovalError,
        approval_status,
        approver_key_paths,
        build_approval_decision,
        check_approval_request,
        load_approver_key,
    )

    store = ApprovalStore(Path(args.approvals_dir) if args.approvals_dir else _default_ainir_home() / "approvals")
    try:
        if args.mcp_approvals_command == "list":
            rows = []
            for request_id in store.request_ids():
                # The CLI holds no trusted-key list; it shows what is on disk.
                state = approval_status(store, request_id, trusted_approvers=None)
                recorded = store.read_decision(request_id)
                label = state.status
                if state.status == "pending" and isinstance(recorded, Mapping):
                    label = f"{recorded.get('decision')} by {recorded.get('approver_id')} (signature checked by the proxy)"
                if not args.all and state.status not in {"pending"}:
                    continue
                request = state.request or {}
                display = request.get("display") if isinstance(request.get("display"), Mapping) else {}
                rows.append({"request_id": request_id, "status": label, "tool_name": display.get("tool_name"), "expires_at": request.get("expires_at")})
            if args.json:
                print(json.dumps(rows, indent=2, ensure_ascii=False))
            elif not rows:
                print("no approval requests waiting")
            else:
                for row in rows:
                    print(f"{row['request_id']}  {row['tool_name']}  until {row['expires_at']}  [{row['status']}]")
            return 0
        request = store.read_request(args.request_id)
        if request is None:
            print(f"no such approval request: {args.request_id}", file=sys.stderr)
            return 2
        problems = check_approval_request(request)
        if problems:
            print("this request is damaged and must not be approved: " + "; ".join(problems), file=sys.stderr)
            return 2
        state = approval_status(store, args.request_id, trusted_approvers=None)
        if args.mcp_approvals_command == "show":
            if args.json:
                print(json.dumps({"status": state.status, "request": request}, indent=2, ensure_ascii=False))
            else:
                print("\n".join(_approval_lines(request, state.status)))
            return 0
        decision = "approved" if args.mcp_approvals_command == "approve" else "denied"
        if state.status in {"used", "expired"}:
            print(f"request {args.request_id} is {state.status}; nothing to decide", file=sys.stderr)
            return 2
        print("\n".join(_approval_lines(request, state.status)))
        if not args.yes:
            answer = input(f"{'Approve' if decision == 'approved' else 'Deny'} exactly this call once? [y/N] ")
            if answer.strip().lower() not in {"y", "yes"}:
                print("nothing recorded")
                return 1
        key_path = Path(args.key) if args.key else approver_key_paths(_default_ainir_home() / "approvers", args.approver)[0]
        passphrase = getpass.getpass(f"Passphrase for approver {args.approver}: ")
        key = load_approver_key(key_path, passphrase.encode("utf-8"))
        record = build_approval_decision(request, decision=decision, approver_id=args.approver, key=key, note=args.note)
        store.write_decision(record)
    except (MCPApprovalError, OSError) as exc:
        print(f"approvals {args.mcp_approvals_command} failed: {exc}", file=sys.stderr)
        return 2
    print(f"{decision}: {args.request_id} by {args.approver} (key {key.key_id})")
    if decision == "approved":
        print("the waiting call goes through once; if the client already gave up, repeat exactly the same call before the request expires")
    return 0


def _run_mcp_transactions(args: argparse.Namespace) -> int:
    from .mcp_transactions import MCPTransactionError, TransactionStore

    store = TransactionStore(Path(args.transactions_dir) if args.transactions_dir else _default_ainir_home() / "transactions")
    try:
        if args.mcp_transactions_command == "list":
            items = store.list()
            if args.json:
                print(json.dumps(items, indent=2, ensure_ascii=False))
            elif not items:
                print("no transactions")
            else:
                for item in items:
                    if "error" in item:
                        print(f"{item['snapshot_id']}  [damaged: {item['error']}]")
                        continue
                    files = ", ".join(str(entry.get("path")) for entry in item.get("entries", [])) or "-"
                    undo = "rollback available" if item.get("rollback_available") else "no rollback"
                    print(f"{item['snapshot_id']}  {item.get('tool_name')}  {item.get('prepared_at')}  {undo}  files: {files}")
            return 0
        result = store.rollback(args.snapshot_id, args.workspace_root)
    except (MCPTransactionError, OSError) as exc:
        print(f"transactions {args.mcp_transactions_command} failed: {exc}", file=sys.stderr)
        return 2
    for entry in result["files"]:
        print(f"{entry['action']}: {entry['path']}")
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    raw_argv = list(argv) if argv is not None else sys.argv[1:]
    rewritten, legacy_name = _rewrite_legacy_argv(raw_argv)
    args = _build_parser().parse_args(rewritten)
    legacy_contract = legacy_name is not None

    if args.command == "verify":
        context = TrustedExecutionContext.from_environment(args.env, source="cli", purpose="verification")
        report = verify_draft(load_draft(args.draft), context)
        if args.json:
            print(json.dumps(report.as_dict(), indent=2, ensure_ascii=False))
        else:
            _print_report(report.as_dict())
        return 0 if report.status == "passed" else 2

    if args.command == "trust" and args.trust_command == "evaluate":
        context = TrustedExecutionContext.from_environment(args.env, source="cli", purpose="trust_gate")
        decision_object = evaluate_trust_gate(load_draft(args.draft), context)
        decision = decision_object.as_dict() if legacy_contract else decision_object.as_public_dict()
        validation_failures = validate_trust_gate_decision(decision)
        if validation_failures:
            print(json.dumps({"error": "generated_decision_contract_invalid", "checks": validation_failures}, indent=2), file=sys.stderr)
            return 3
        if args.out_dir:
            _write_trust_gate_bundle(Path(args.out_dir), decision)
        if args.json:
            print(json.dumps(decision, indent=2, ensure_ascii=False))
        else:
            _print_trust_decision(decision)
        return 0 if decision["status"] == "passed" else 2

    if args.command == "keys" and args.keys_command == "generate":
        from .signing import SigningError, generate_signing_key

        try:
            created = generate_signing_key(args.out, overwrite=args.force)
        except SigningError as exc:
            print(f"key generation refused: {exc}", file=sys.stderr)
            return 2
        if args.json:
            print(json.dumps(created, indent=2))
        else:
            print(f"private_key: {created['private_key_path']}  (keep this secret)")
            print(f"public_key: {created['public_key_path']}  (share this to let others verify)")
            print(f"key_id: {created['key_id']}")
        return 0

    if args.command == "receipt" and args.receipt_command == "sign":
        from .signing import SigningError, load_signing_key
        from .trust_receipt_store import sign_trust_receipt_file

        try:
            signature_path = sign_trust_receipt_file(args.receipt, load_signing_key(args.signing_key))
        except (SigningError, ValueError, OSError) as exc:
            print(f"receipt signing failed: {exc}", file=sys.stderr)
            return 2
        payload = {"receipt": args.receipt, "signature_path": str(signature_path)}
        print(json.dumps(payload, indent=2) if args.json else f"signature: {signature_path}")
        return 0

    if args.command == "receipt" and args.receipt_command == "issue":
        context = TrustedExecutionContext.from_environment(args.env, source="cli", purpose="trust_receipt_issue")
        version = LEGACY_TRUST_RECEIPT_VERSION if legacy_contract else TRUST_RECEIPT_CONTRACT
        signing_key = None
        if getattr(args, "signing_key", None):
            from .signing import SigningError, load_signing_key

            try:
                signing_key = load_signing_key(args.signing_key)
            except SigningError as exc:
                print(f"receipt signing key refused: {exc}", file=sys.stderr)
                return 2
        issued = issue_trust_receipt(args.draft, args.out_dir, context, contract_version=version, signing_key=signing_key)
        summary = issued.as_dict()
        if not legacy_contract:
            try:
                snapshot = capture_registry_snapshot()
                expected_runtime_hash = issued.receipt.get("registry_snapshot_hash")
                actual_runtime_hash = snapshot.get("runtime_registry_snapshot_hash")
                if actual_runtime_hash != expected_runtime_hash:
                    print(
                        json.dumps(
                            {
                                "error": "issued_receipt_registry_snapshot_mismatch",
                                "expected": expected_runtime_hash,
                                "actual": actual_runtime_hash,
                            },
                            indent=2,
                        ),
                        file=sys.stderr,
                    )
                    return 3
                snapshot_path = (
                    Path(args.registry_snapshot_out)
                    if args.registry_snapshot_out
                    else Path(args.out_dir) / f"{snapshot['snapshot_id']}.json"
                )
                write_registry_snapshot(snapshot_path, snapshot)
                summary["registry_snapshot_path"] = str(snapshot_path)
                summary["registry_snapshot_id"] = snapshot.get("snapshot_id")
                summary["registry_snapshot_artifact_sha256"] = snapshot.get("snapshot_sha256")
            except (RegistryEvolutionError, OSError, ValueError) as exc:
                print(f"registry snapshot sidecar creation failed: {exc}", file=sys.stderr)
                return 3
        if args.json:
            print(json.dumps(summary, indent=2, ensure_ascii=False))
        else:
            print(f"trust_receipt_issued: {summary['receipt_id']}")
            print(f"trust_status: {summary['trust_status']}")
            if not legacy_contract:
                print(f"receipt_version: {summary['receipt_version']}")
                print(f"registry_snapshot: {summary['registry_snapshot_path']}")
            print(f"receipt: {summary['receipt_path']}")
            print(f"decision: {summary['decision_path']}")
            if summary.get("signature_path"):
                print(f"signature: {summary['signature_path']}")
        return 0

    if args.command == "receipt" and args.receipt_command == "verify":
        trusted = None
        if args.trusted_key:
            from .signing import SigningError, trusted_key_ids

            try:
                trusted = trusted_key_ids(args.trusted_key)
            except (SigningError, OSError) as exc:
                print(f"trusted key refused: {exc}", file=sys.stderr)
                return 2
        report = verify_trust_receipt_artifact(
            args.receipt, trusted_keys=trusted, require_signature=args.require_signature
        ).as_dict()
        if args.json:
            print(json.dumps(report, indent=2, ensure_ascii=False))
        else:
            print(f"trust_receipt_verify: {report['overall_status']}")
            print(f"receipt_id: {report.get('receipt_id')}")
            print(f"receipt_version: {report.get('receipt_version')}")
            signature = report.get("signature") or {}
            label = signature.get("status")
            if label == "valid":
                label += f" (key {signature.get('key_id')}{', trusted' if signature.get('key_trusted') else ', not pinned: pass --trusted-key to check who signed'})"
            elif label == "unsigned":
                label += " (integrity rests on the self-hash only)"
            print(f"signature: {label}")
            for check in report.get("checks", []):
                if check.get("status") != "passed":
                    print(f"[failed] {check.get('check')} expected={check.get('expected')} actual={check.get('actual')}")
        return 0 if report["overall_status"] == "passed" else 2

    if args.command == "receipt" and args.receipt_command == "replay":
        context = None
        if args.env:
            context = TrustedExecutionContext.from_environment(args.env, source="cli", purpose="trust_receipt_replay")
        if legacy_contract:
            if (
                args.mode != EXACT_SNAPSHOT_REPLAY
                or args.source_snapshot is not None
                or args.target_snapshot is not None
                or args.migration_record is not None
                or args.accept_unsigned_local_approval
            ):
                print(
                    "legacy 'trust-receipt-replay' supports exact replay only; "
                    "use 'ainir receipt replay' for explicit current or migrated replay",
                    file=sys.stderr,
                )
                return 2
            replay = replay_trust_receipt(args.receipt, args.draft, context)
            report = replay.as_dict()
            require_public_contract = False
        else:
            try:
                replay = replay_trust_receipt_mode(
                    args.receipt,
                    args.draft,
                    context,
                    mode=args.mode,
                    source_snapshot=args.source_snapshot,
                    target_snapshot=args.target_snapshot,
                    migration_record=args.migration_record,
                    allow_unsigned_local_approval=args.accept_unsigned_local_approval,
                )
            except (RegistryEvolutionError, ValueError) as exc:
                print(f"receipt replay arguments refused: {exc}", file=sys.stderr)
                return 2
            report = replay.as_dict()
            require_public_contract = True
        validation_failures = validate_replay_report(
            report,
            require_public_contract=require_public_contract,
        )
        if validation_failures:
            print(json.dumps({"error": "generated_replay_report_invalid", "checks": validation_failures}, indent=2), file=sys.stderr)
            return 3
        if args.out_dir:
            out = Path(args.out_dir)
            out.mkdir(parents=True, exist_ok=True)
            (out / "trust_receipt_replay_report.json").write_text(
                json.dumps(report, indent=2, ensure_ascii=False) + "\n",
                encoding="utf-8",
            )
        if args.json:
            print(json.dumps(report, indent=2, ensure_ascii=False))
        else:
            print(f"trust_receipt_replay: {report['overall_status']}")
            if not legacy_contract:
                print(f"replay_mode: {report.get('replay_mode')}")
                print(f"historical_status: {report.get('historical_status')}")
                print(f"evaluated_status: {report.get('evaluated_status')}")
                print(f"decision_changed: {report.get('decision_changed')}")
                print(f"historical_receipt_unchanged: {report.get('historical_receipt_unchanged')}")
                print(f"registry_diff_status: {report.get('registry_diff_status')}")
                diff = report.get("registry_diff")
                if isinstance(diff, dict):
                    print(f"registry_change_classification: {diff.get('overall_classification')}")
            print(f"receipt_id: {report.get('receipt_id')}")
            for check in report.get("checks", []):
                if check.get("status") != "passed":
                    print(f"[failed] {check.get('check')} expected={check.get('expected')} actual={check.get('actual')}")
        return 0 if report["overall_status"] == "passed" else 2


    if args.command == "mcp" and args.mcp_command == "init":
        try:
            profile_path, cases_path = initialize_mcp_profile(
                args.directory,
                profile_id=args.profile_id,
                tool_name=args.tool_name,
                server_id=args.server_id,
                server_origin=args.server_origin,
                authorization_audience=args.authorization_audience,
            )
        except (MCPProfileAuthoringError, OSError, ValueError) as exc:
            print(f"MCP profile initialization failed: {exc}", file=sys.stderr)
            return 2
        print(f"profile: {profile_path}")
        print(f"cases: {cases_path}")
        print("execution_performed: false")
        return 0

    if args.command == "mcp" and args.mcp_command == "draft":
        try:
            tools = load_mcp_tools_list(args.tools_list)
            draft_path = draft_mcp_profile(
                tools,
                args.out,
                profile_id=args.profile_id,
                server_id=args.server_id,
                server_origin=args.server_origin,
                authorization_audience=args.authorization_audience,
                profile_version=args.profile_version,
                protocol_versions=args.protocol_versions,
                baseline_profile=args.baseline,
            )
            _root, draft = load_mcp_profile_draft(Path(args.out))
        except (MCPProfileDraftError, MCPToolCallError, OSError, ValueError) as exc:
            print(f"MCP profile draft failed: {exc}", file=sys.stderr)
            return 2
        if args.json:
            print(json.dumps(draft, indent=2, ensure_ascii=False))
        else:
            print(f"draft: {draft_path}")
            print(f"review_sheet: {Path(args.out) / 'REVIEW.md'}")
            print(f"draft_id: {draft['draft_id']}")
            print("usable_for_assessment: false")
            for entry in draft["tools"]:
                proposed = entry["proposed"]
                blocking = [item["code"] for item in entry["findings"] if item["severity"] == "blocking"]
                notes = sum(1 for item in entry["findings"] if item["severity"] != "blocking")
                status = "BLOCKED " + ",".join(blocking) if blocking else "ready"
                print(f"  {entry['name']}: {proposed['risk_class']} / {proposed['decision_mode']} / {entry['origin']} / {status} / notes={notes}")
            for item in draft["unsupported_tools"]:
                print(f"  {item['name']}: unsupported (excluded automatically)")
            for name in draft["removed_since_baseline"]:
                print(f"  {name}: removed since baseline")
            print("execution_performed: false")
        return 0

    if args.command == "mcp" and args.mcp_command == "approve":
        try:
            decisions = None
            if args.decisions:
                decisions = yaml.safe_load(Path(args.decisions).read_text(encoding="utf-8"))
            paths = approve_mcp_profile_draft(
                args.draft,
                args.out,
                reviewer_id=args.reviewer,
                approved_at=args.approved_at,
                decisions=decisions,
                exclude=args.exclude,
            )
            approval = load_mcp_json_mapping(paths["approval"], label="MCP profile approval record")
        except (MCPProfileDraftError, MCPToolCallError, OSError, ValueError) as exc:
            print(f"MCP profile approval failed: {exc}", file=sys.stderr)
            return 2
        if args.json:
            print(json.dumps({"paths": {key: str(value) for key, value in paths.items()}, "approval": approval}, indent=2, ensure_ascii=False))
        else:
            print(f"profile: {paths['profile']}")
            print(f"cases: {paths['cases']}")
            print(f"approval: {paths['approval']}")
            print(f"approval_id: {approval['approval_id']}")
            print(f"reviewer: {approval['reviewer_id']}")
            for item in approval["decisions"]:
                extra = f" ({'; '.join(item['risk_reductions'])})" if item["risk_reductions"] else ""
                print(f"  {item['name']}: {item['action']}{extra}")
            print("execution_performed: false")
        return 0

    if args.command == "mcp" and args.mcp_command == "verify-approval":
        report = verify_mcp_profile_approval(args.approved, args.draft)
        if args.json:
            print(json.dumps(report, indent=2, ensure_ascii=False))
        else:
            print(f"approval_replay_valid: {report['valid']}")
            print(f"approval_id: {report['approval_id']}")
            for item in report["checks"]:
                if item["status"] != "passed":
                    print(f"[failed] {item['check']} expected={item['expected']} actual={item['actual']}")
            print("execution_performed: false")
        return 0 if report["valid"] else 2

    if args.command == "mcp" and args.mcp_command == "profile":
        try:
            with materialized_mcp_profile_source(args.source) as profile:
                validation = validate_mcp_tool_call_profile(profile).as_dict()
                payload = {
                    "profile": dict(profile.data),
                    "validation": validation,
                    "execution_performed": False,
                    "production_runtime_ready": False,
                }
        except (MCPToolCallError, OSError, ValueError) as exc:
            print(f"MCP profile validation failed: {exc}", file=sys.stderr)
            return 2
        if args.json:
            print(json.dumps(payload, indent=2, ensure_ascii=False))
        else:
            print(f"mcp_profile_valid: {validation.get('overall_status') == 'passed'}")
            print(f"profile_id: {payload['profile'].get('profile_id')}")
            print(f"profile_sha256: {payload['profile'].get('profile_sha256')}")
            print("execution_performed: false")
            print("production_runtime_ready: false")
        return 0 if validation.get("overall_status") == "passed" else 2

    if args.command == "mcp" and args.mcp_command in {"normalize", "assess"}:
        try:
            descriptor = load_mcp_json_mapping(args.descriptor, label="MCP tool descriptor")
            call = load_mcp_json_mapping(args.call, label="MCP tools/call request")
            transport = load_mcp_json_mapping(args.transport, label="MCP transport binding")
            with materialized_mcp_profile_source(args.profile) as profile:
                envelope = build_mcp_tool_call_envelope(profile, descriptor, call, transport)
                envelope_validation = validate_mcp_tool_call_envelope(envelope)
                if not envelope_validation.valid:
                    raise MCPToolCallError("generated MCP envelope failed public contract validation")
                if args.mcp_command == "normalize":
                    payload = envelope
                else:
                    host_values = load_mcp_json_mapping(args.host_input, label="MCP host input")
                    context = build_mcp_host_context(envelope=envelope, **host_values)
                    if not validate_mcp_host_context(context).valid:
                        raise MCPToolCallError("generated MCP host context failed public contract validation")
                    assessment = assess_mcp_tool_call(profile, envelope, context)
                    if not validate_mcp_tool_call_assessment(assessment).valid:
                        raise MCPToolCallError("generated MCP assessment failed public contract validation")
                    payload = assessment
                    if args.out_dir:
                        output = Path(args.out_dir)
                        write_mcp_artifact(output / "mcp_tool_call_envelope.json", envelope)
                        write_mcp_artifact(output / "mcp_host_context.json", context)
                        write_mcp_artifact(output / "mcp_tool_call_assessment.json", assessment)
        except (MCPToolCallError, OSError, TypeError, ValueError) as exc:
            print(f"MCP {args.mcp_command} failed: {exc}", file=sys.stderr)
            return 2
        target = args.out if args.mcp_command == "normalize" else None
        if target:
            write_mcp_artifact(target, payload)
        if args.json:
            print(json.dumps(payload, indent=2, ensure_ascii=False))
        elif args.mcp_command == "normalize":
            print(f"mcp_envelope: {payload.get('envelope_id')}")
            print(f"envelope_sha256: {payload.get('envelope_sha256')}")
            print("execution_performed: false")
            if target:
                print(f"envelope: {target}")
        else:
            print(f"mcp_assessment: {payload.get('overall_status')}")
            print(f"host_handoff_allowed: {str(payload.get('host_handoff_allowed')).lower()}")
            print(f"assessment_id: {payload.get('assessment_id')}")
            print("execution_performed: false")
            print("production_runtime_ready: false")
            if args.out_dir:
                print(f"reports: {args.out_dir}")
        return 0 if payload.get("overall_status", "passed") == "passed" else 2

    if args.command == "mcp" and args.mcp_command == "proxy":
        return _run_mcp_proxy(args)

    if args.command == "mcp" and args.mcp_command == "proxy-config":
        return _run_mcp_proxy_config(args)

    if args.command == "mcp" and args.mcp_command == "approvers":
        return _run_mcp_approvers(args)

    if args.command == "mcp" and args.mcp_command == "approvals":
        return _run_mcp_approvals(args)

    if args.command == "mcp" and args.mcp_command == "transactions":
        return _run_mcp_transactions(args)

    if args.command == "mcp" and args.mcp_command in {"desktop-config", "doctor"}:
        return _run_mcp_desktop(args)
    if args.command == "mcp" and args.mcp_command == "receipts":
        return _run_mcp_receipts(args)

    if args.command == "mcp" and args.mcp_command == "conformance":
        try:
            report = run_mcp_conformance(
                args.profile,
                pack_source=args.cases,
                out_dir=args.out_dir,
            )
        except (MCPConformanceError, MCPToolCallError, OSError, ValueError) as exc:
            print(f"MCP conformance failed: {exc}", file=sys.stderr)
            return 2
        if args.json:
            print(json.dumps(report, indent=2, ensure_ascii=False))
        else:
            print(f"AiNIR MCP tool-call conformance: {report.get('overall_status')}")
            print(f"cases: {report.get('case_count')} passed={report.get('passed')} failed={report.get('failed')}")
            print("execution_performed: false")
            print(f"reports: {args.out_dir}")
        return 0 if report.get("overall_status") == "passed" else 2

    if args.command == "openai" and args.openai_command == "function-tool":
        try:
            tool_definition = load_mcp_json_mapping(args.tool_definition, label="OpenAI function tool definition")
            function_call = load_mcp_json_mapping(args.function_call, label="OpenAI function_call item")
            host_binding = load_mcp_json_mapping(args.host_binding, label="OpenAI host binding")
            with materialized_mcp_profile_source(args.profile) as profile:
                if args.openai_function_command == "normalize":
                    binding, envelope = build_openai_function_call_binding(
                        profile,
                        tool_definition,
                        function_call,
                        host_binding,
                    )
                    if not validate_openai_function_call_binding(binding).valid:
                        raise OpenAIFunctionToolError("generated OpenAI binding failed validation")
                    if not validate_mcp_tool_call_envelope(envelope).valid:
                        raise OpenAIFunctionToolError("generated MCP envelope failed validation")
                    payload: Mapping[str, Any] = binding
                    if args.out_dir:
                        output = Path(args.out_dir)
                        write_openai_function_artifact(output / "openai_function_call_binding.json", binding)
                        write_mcp_artifact(output / "mcp_tool_call_envelope.json", envelope)
                else:
                    host_input = load_mcp_json_mapping(args.host_input, label="OpenAI host-owned preflight input")
                    preflight = build_openai_function_tool_preflight(
                        profile,
                        tool_definition,
                        function_call,
                        host_binding,
                        host_input,
                    )
                    if not validate_openai_function_tool_preflight(preflight).valid:
                        raise OpenAIFunctionToolError("generated OpenAI preflight failed validation")
                    payload = preflight
                    if args.out_dir:
                        output = Path(args.out_dir)
                        write_openai_function_artifact(output / "openai_function_tool_preflight.json", preflight)
                        write_openai_function_artifact(output / "openai_function_call_binding.json", preflight["binding"])
                        write_mcp_artifact(output / "mcp_tool_call_envelope.json", preflight["mcp_envelope"])
                        write_mcp_artifact(output / "mcp_host_context.json", preflight["mcp_host_context"])
                        write_mcp_artifact(output / "mcp_tool_call_assessment.json", preflight["mcp_assessment"])
        except (OpenAIFunctionToolError, MCPToolCallError, OSError, TypeError, ValueError) as exc:
            print(f"OpenAI function-tool {args.openai_function_command} failed: {exc}", file=sys.stderr)
            return 2
        if args.json:
            print(json.dumps(payload, indent=2, ensure_ascii=False))
        elif args.openai_function_command == "normalize":
            print(f"openai_binding: {payload.get('binding_id')}")
            print("openai_api_called: false")
            print("execution_performed: false")
        else:
            print(f"openai_preflight: {payload.get('overall_status')}")
            print(f"host_handoff_allowed: {str(payload.get('host_handoff_allowed')).lower()}")
            print("openai_api_called: false")
            print("tool_output_submitted: false")
            print("execution_performed: false")
        return 0 if payload.get("overall_status", "passed") == "passed" else 2

    if args.command == "evidence" and args.evidence_command == "bundle":
        try:
            bundle = load_evidence_bundle(args.bundle)
            keys = _verification_keys_for_bundle(bundle, args.verification_key_file)
            require_signature = bool(args.require_signature or bundle.get("source_kind") == "signed_bundle")
            report = validate_evidence_bundle(
                bundle,
                verification_keys=keys,
                require_signature=require_signature,
            ).as_dict()
        except (EvidenceProviderError, OSError, ValueError) as exc:
            print(f"evidence bundle validation failed: {exc}", file=sys.stderr)
            return 2
        if args.json:
            print(json.dumps(report, indent=2, ensure_ascii=False))
        else:
            _print_artifact_validation(report, label="evidence_bundle_validation")
        return 0 if report.get("overall_status") == "passed" else 2

    if args.command == "evidence" and args.evidence_command == "policy":
        try:
            policy = load_evidence_provider_policy(args.policy)
            report = validate_evidence_provider_policy(policy).as_dict()
        except (EvidenceProviderError, OSError, ValueError) as exc:
            print(f"evidence policy validation failed: {exc}", file=sys.stderr)
            return 2
        if args.json:
            print(json.dumps(report, indent=2, ensure_ascii=False))
        else:
            _print_artifact_validation(report, label="evidence_provider_policy_validation")
        return 0 if report.get("overall_status") == "passed" else 2

    if args.command == "evidence" and args.evidence_command == "resolve":
        try:
            bundle = load_evidence_bundle(args.bundle)
            policy = load_evidence_provider_policy(args.policy)
            policy_validation = validate_evidence_provider_policy(policy)
            if not policy_validation.valid:
                raise EvidenceProviderError("provider policy failed validation")
            keys = _verification_keys_for_bundle(bundle, args.verification_key_file)
            source_kind = bundle.get("source_kind")
            if source_kind == "fixture":
                provider = FixtureEvidenceProvider(bundle)
            elif source_kind == "file":
                provider = FileEvidenceProvider(args.bundle)
            elif source_kind == "signed_bundle":
                if not keys:
                    raise EvidenceProviderError("signed_bundle resolution requires --verification-key-file")
                provider = SignedBundleEvidenceProvider(args.bundle, verification_keys=keys)
            else:
                raise EvidenceProviderError(f"unsupported provider source_kind: {source_kind!r}")
            draft = load_draft(args.draft)
            claim = _find_claim(draft, args.claim_id)
            evidence_ref = {"id": args.evidence_id, "kind": args.expected_kind}
            request = build_evidence_request_from_draft(
                draft,
                claim,
                evidence_ref,
                provider_id=provider.provider_id,
                evaluation_time=args.evaluation_time,
            )
            resolution = provider.resolve(request)
            report = validate_evidence_resolution(
                request,
                resolution,
                policy,
                provider=provider,
                verification_keys=keys,
            ).as_dict()
            generated_validation = validate_evidence_validation_report(report)
            if not generated_validation.valid:
                print(
                    json.dumps({"error": "generated_evidence_validation_report_invalid", "checks": generated_validation.as_dict()["checks"]}, indent=2),
                    file=sys.stderr,
                )
                return 3
            if args.out_dir:
                out = Path(args.out_dir)
                write_evidence_artifact(out / "evidence_request.json", request)
                write_evidence_artifact(out / "evidence_resolution.json", resolution)
                write_evidence_artifact(out / "evidence_validation_report.json", report)
        except (EvidenceProviderError, OSError, ValueError) as exc:
            print(f"evidence resolution failed: {exc}", file=sys.stderr)
            return 2
        if args.json:
            print(json.dumps(report, indent=2, ensure_ascii=False))
        else:
            print(f"evidence_validation: {report.get('overall_status')}")
            print(f"candidate_evidence_status: {report.get('candidate_evidence_status')}")
            print(f"evidence_id: {report.get('evidence_id')}")
            print(f"signature_status: {report.get('signature_status')}")
            print("trust_gate_promotion_allowed: false")
            for check in report.get("checks", []):
                if isinstance(check, Mapping) and check.get("status") != "passed":
                    print(f"[failed] {check.get('check')} expected={check.get('expected')} actual={check.get('actual')}")
            if args.out_dir:
                print(f"reports: {args.out_dir}")
        return 0 if report.get("accepted") is True else 2

    if args.command == "profile" and args.profile_command == "list":
        consumer_result: dict[str, Any] | None = None
        workflow_result: dict[str, Any] | None = None
        if args.kind in {"consumer", "all"}:
            registry = consumer_profile_registry()
            profiles = list_consumer_profiles()
            consumer_result = {
                "kind": "AiNIRConsumerProfileList",
                "version": "ainir.consumer-profile-list.v1",
                "registry_version": registry.get("version"),
                "profiles": list(profiles),
                "profile_manifest_contract": artifact_contract_manifest()["contracts"]["profile_manifest"]["identifier"],
            }
        if args.kind in {"workflow", "all"}:
            workflow_result = {
                "kind": "AiNIRWorkflowProfileList",
                "version": "ainir.workflow-profile-list.v1",
                "profiles": list(list_workflow_profile_manifests(args.root)),
                "bundled_profile_id": BUILTIN_PROFILE_ID,
                "production_runtime_ready": False,
            }
        result: dict[str, Any]
        if args.kind == "consumer":
            result = consumer_result or {}
        elif args.kind == "workflow":
            result = workflow_result or {}
        else:
            result = {
                "kind": "AiNIRProfileSurfaceList",
                "version": "ainir.profile-surface-list.v1",
                "consumer": consumer_result,
                "workflow": workflow_result,
                "production_runtime_ready": False,
            }
        if args.json:
            print(json.dumps(result, indent=2, ensure_ascii=False))
        elif args.kind == "consumer":
            for item in (consumer_result or {}).get("profiles", []):
                workflows = ", ".join(item.get("supported_workflows") or [])
                print(f"{item.get('id')} status={item.get('status')} workflows={workflows}")
        elif args.kind == "workflow":
            for item in (workflow_result or {}).get("profiles", []):
                print(f"{item.get('profile_id')} valid={item.get('valid')} manifest={item.get('manifest_path')}")
        else:
            for item in (consumer_result or {}).get("profiles", []):
                print(f"consumer {item.get('id')} status={item.get('status')}")
            for item in (workflow_result or {}).get("profiles", []):
                print(f"workflow {item.get('profile_id')} valid={item.get('valid')}")
        return 0

    if args.command == "profile" and args.profile_command == "init":
        try:
            created = initialize_profile(
                args.target,
                profile_id=args.profile_id,
                workflow_id=args.workflow_id,
                force=args.force,
            )
        except (ProfileManifestError, OSError) as exc:
            print(f"profile initialization failed: {exc}", file=sys.stderr)
            return 2
        print(f"profile_initialized: {Path(args.target).resolve()}")
        for path in created:
            print(f"created: {path}")
        print(f"next: ainir profile validate {created[0]}")
        print(f"next: ainir conformance run {created[0]}")
        return 0

    if args.command == "profile" and args.profile_command in {"validate", "inspect"}:
        try:
            with materialized_profile_source(args.source) as manifest:
                payload = (
                    validate_profile_manifest(manifest).as_dict()
                    if args.profile_command == "validate"
                    else inspect_profile_manifest(manifest)
                )
        except (ProfileManifestError, OSError, ValueError) as exc:
            print(f"profile {args.profile_command} failed: {exc}", file=sys.stderr)
            return 2
        if args.json:
            print(json.dumps(payload, indent=2, ensure_ascii=False))
        elif args.profile_command == "validate":
            print(f"profile_valid: {payload.get('valid')}")
            print(f"profile_id: {payload.get('profile_id')}")
            print(f"manifest: {payload.get('manifest_path')}")
            print(f"conformance_categories: {', '.join(payload.get('conformance_categories') or [])}")
            for issue in payload.get("issues", []):
                print(f"[{issue.get('severity')}] {issue.get('code')} :: {issue.get('path')} :: {issue.get('message')}")
        else:
            print(f"profile_id: {payload.get('profile_id')}")
            print(f"profile_version: {payload.get('profile_version')}")
            print(f"valid: {payload.get('valid')}")
            print(f"registry_mode: {payload.get('registry_mode')}")
            print(f"manifest_sha256: {payload.get('manifest_canonical_sha256')}")
            print(f"production_runtime_ready: {payload.get('production_runtime_ready')}")
        return 0 if payload.get("valid") else 2

    if args.command == "profile" and args.profile_command == "show":
        try:
            item = get_consumer_profile(args.profile_id)
        except UnknownConsumerProfileError as exc:
            print(str(exc), file=sys.stderr)
            return 2
        if args.json:
            print(json.dumps(item, indent=2, ensure_ascii=False))
        else:
            print(f"profile_id: {item.get('id')}")
            print(f"display_name: {item.get('display_name')}")
            print(f"status: {item.get('status')}")
            print(f"supported_workflows: {', '.join(item.get('supported_workflows') or [])}")
            print(f"description: {str(item.get('description') or '').strip()}")
        return 0

    if args.command == "profile" and args.profile_command == "export-intent":
        from .verified_intent_export import export_verified_intent_packet
        context = TrustedExecutionContext.from_environment(args.env, source="cli", purpose="verified_intent_export")
        result = export_verified_intent_packet(load_draft(args.draft), context, args.profile).as_dict()
        _write_verified_intent_bundle(Path(args.out_dir), result)
        if args.json:
            print(json.dumps(result, indent=2, ensure_ascii=False))
        else:
            print(f"verified_intent_export: {result['status']}")
            print(f"reports: {args.out_dir}")
            for reason in result.get("reasons", []):
                print(f"reason: {reason}")
        return 0 if result["status"] == "exported" else 2

    if args.command == "conformance":
        return _run_conformance(args, legacy_name)

    if args.command == "registry" and args.registry_command == "list":
        items = [registry_info(name).as_dict() for name in PUBLIC_REGISTRY_NAMES]
        result = {"kind": "AiNIRRegistryResourceList", "version": "1", "registries": items}
        if args.json:
            print(json.dumps(result, indent=2, ensure_ascii=False))
        else:
            for item in items:
                print(f"{item['name']} size={item['size']} sha256={item['sha256']}")
        return 0

    if args.command == "registry" and args.registry_command == "show":
        try:
            text = read_registry_text(args.name)
        except UnknownPublicResourceError as exc:
            print(str(exc), file=sys.stderr)
            return 2
        if args.json:
            data = load_yaml_no_duplicate_keys(text)
            print(json.dumps(data, indent=2, ensure_ascii=False))
        else:
            print(text, end="" if text.endswith("\n") else "\n")
        return 0

    if args.command == "registry" and args.registry_command == "snapshot":
        if args.profile is not None and not args.evolution:
            print("--profile requires --evolution", file=sys.stderr)
            return 2
        if args.parent_snapshot_hash is not None and not args.evolution:
            print("--parent-snapshot-hash requires --evolution", file=sys.stderr)
            return 2
        try:
            if args.evolution and args.profile is not None:
                with materialized_profile_source(args.profile) as manifest:
                    compiled = compile_profile(manifest)
                    with profile_registry_context(compiled):
                        snapshot = capture_registry_snapshot(
                            parent_snapshot_hash=args.parent_snapshot_hash,
                            profile_id=compiled.profile_id,
                        )
                failures: list[dict[str, Any]] = []
            elif args.evolution:
                snapshot = capture_registry_snapshot(
                    parent_snapshot_hash=args.parent_snapshot_hash,
                )
                failures = []
            else:
                snapshot = registry_snapshot()
                failures = registry_snapshot_failures(snapshot)
        except (RegistryEvolutionError, ProfileManifestError, OSError, ValueError) as exc:
            print(f"registry snapshot failed: {exc}", file=sys.stderr)
            return 2
        if args.out:
            target = Path(args.out)
            target.parent.mkdir(parents=True, exist_ok=True)
            if args.evolution:
                write_registry_snapshot(target, snapshot)
            else:
                target.write_text(json.dumps(snapshot, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        if args.json:
            print(json.dumps(snapshot, indent=2, ensure_ascii=False))
        elif args.evolution:
            print("registry_snapshot_valid: true")
            print(f"registry_snapshot_id: {snapshot.get('snapshot_id')}")
            print(f"registry_snapshot_sha256: {snapshot.get('snapshot_sha256')}")
            print(f"runtime_registry_snapshot_hash: {snapshot.get('runtime_registry_snapshot_hash')}")
            print(f"profile_id: {snapshot.get('profile_id')}")
            print("production_runtime_ready: false")
            if args.out:
                print(f"snapshot: {args.out}")
        else:
            print(f"registry_snapshot_valid: {not failures}")
            print(f"registry_snapshot_hash: {snapshot.get('combined_sha256')}")
            for failure in failures:
                print(f"[failed] {failure.get('name')} reason={failure.get('reason')}")
        return 0 if not failures else 2

    if args.command == "registry" and args.registry_command == "diff":
        try:
            report = diff_registry_snapshots(args.source, args.target).as_dict()
        except (RegistryEvolutionError, OSError, ValueError) as exc:
            print(f"registry diff failed: {exc}", file=sys.stderr)
            return 2
        if args.out:
            write_registry_diff(args.out, report)
        if args.json:
            print(json.dumps(report, indent=2, ensure_ascii=False))
        else:
            print(f"registry_diff: {report['overall_classification']}")
            print(f"changed: {report['changed']}")
            print(f"change_count: {report['change_count']}")
            print(f"diff_id: {report['diff_id']}")
            print(f"requires_explicit_migration: {report['requires_explicit_migration']}")
            if args.out:
                print(f"diff: {args.out}")
        return 0

    if args.command == "registry" and args.registry_command == "migration":
        if args.registry_migration_command == "create":
            try:
                record = create_registry_migration_record(
                    args.source,
                    args.target,
                    authorized_by=args.authorized_by,
                    reason=args.reason,
                    approve=args.approve,
                    evidence_ref=args.evidence_ref,
                )
                write_registry_migration_record(args.out, record)
            except (RegistryEvolutionError, OSError, ValueError) as exc:
                print(f"registry migration creation failed: {exc}", file=sys.stderr)
                return 2
            if args.json:
                print(json.dumps(record, indent=2, ensure_ascii=False))
            else:
                print(f"registry_migration_created: {record['migration_id']}")
                print(f"authorization_status: {record['authorization']['status']}")
                print(f"overall_classification: {record['overall_classification']}")
                print(f"cryptographic_signature_status: {record['cryptographic_signature_status']}")
                print("production_runtime_ready: false")
                print(f"record: {args.out}")
            return 0
        if args.registry_migration_command == "validate":
            try:
                record = load_registry_migration_record(args.record)
                validation = validate_registry_migration_record(
                    record,
                    args.source,
                    args.target,
                    require_approved=args.require_approved,
                ).as_dict()
                validation["migration_id"] = record.get("migration_id")
                validation["authorization_status"] = (
                    record.get("authorization", {}).get("status")
                    if isinstance(record.get("authorization"), dict)
                    else None
                )
                validation["cryptographic_signature_status"] = record.get("cryptographic_signature_status")
            except (RegistryEvolutionError, OSError, ValueError) as exc:
                print(f"registry migration validation failed: {exc}", file=sys.stderr)
                return 2
            if args.json:
                print(json.dumps(validation, indent=2, ensure_ascii=False))
            else:
                print(f"registry_migration_valid: {validation['overall_status'] == 'passed'}")
                print(f"overall_status: {validation['overall_status']}")
                for check in validation.get("checks", []):
                    if check.get("status") != "passed":
                        print(f"[failed] {check.get('check')} expected={check.get('expected')} actual={check.get('actual')}")
            return 0 if validation["overall_status"] == "passed" else 2

    if args.command == "contracts":
        manifest = artifact_contract_manifest()
        if args.json:
            print(json.dumps(manifest, indent=2, ensure_ascii=False))
        else:
            for name, item in manifest["contracts"].items():
                legacy = ",".join(item.get("legacy_versions") or []) or "none"
                print(f"{name}: {item['identifier']} status={item['status']} legacy={legacy}")
        return 0

    if args.command == "lower":
        context = TrustedExecutionContext.from_environment(args.env, source="cli", purpose="lowering")
        draft = load_draft(args.draft)
        decision = evaluate_trust_gate(draft, context)
        if not decision.lowering_allowed:
            print(f"lowering refused by trust gate: status={decision.status}")
            if decision.failed_gates:
                print("failed_gates: " + ", ".join(decision.failed_gates))
            for finding in decision.findings:
                if finding.get("severity") == "critical":
                    print(f"[critical] {finding.get('rule')} :: {finding.get('target')}")
            return 2
        try:
            target = lower_to_typescript(draft, verify_draft(draft, context), args.out_dir, context)
        except RuntimeError as exc:
            print(f"lowering refused: {exc}")
            return 2
        print(f"lowered: {target}")
        return 0

    if args.command == "shell":
        from .shell_gate.cli import run_shell

        return run_shell(args)

    if args.command == "demo":
        if args.scenario == "skill-attack":
            from .skill_attack_demo import run_skill_attack_demo

            return run_skill_attack_demo(Path(args.out_dir or ainir_temp_str("ainir_skill_attack_demo")), color=args.color)
        if args.scenario == "mcp-attack":
            from .mcp_attack_demo import run_mcp_attack_demo

            return run_mcp_attack_demo(Path(args.out_dir or ainir_temp_str("ainir_mcp_attack_demo")), color=args.color)
        if args.out_dir is None:
            args.out_dir = ainir_temp_str("ainir_demo_results")
        context = TrustedExecutionContext.from_environment(args.env, source="cli", purpose="demo")
        return _run_demo(Path(args.examples_dir), Path(args.out_dir), context)

    return 1


def _run_demo(examples_dir: Path, out_dir: Path, context: TrustedExecutionContext) -> int:
    out_dir.mkdir(parents=True, exist_ok=True)
    results: list[dict[str, Any]] = []
    draft_paths = list(iter_example_drafts(examples_dir))
    if not draft_paths:
        summary = {
            "overall_status": "failed",
            "reason": "No example draft files were found.",
            "examples_dir": str(examples_dir),
            "examples": [],
        }
        dump_yaml(summary, out_dir / "summary.yaml")
        print("AiNIR public demo: failed")
        print(f"reason: no example draft files found in {examples_dir}")
        print(f"reports: {out_dir}")
        return 2
    manifest = _load_demo_manifest(examples_dir)
    for path in draft_paths:
        draft = load_draft(path)
        report = verify_draft(draft, context)
        decision = evaluate_trust_gate(draft, context)
        example_name = path.parent.name
        expected_status = (manifest.get(example_name) or {}).get("expected_status") if manifest else None
        result = {"example": example_name, "expected_status": expected_status, **report.as_dict()}
        result["trust_gate"] = {
            "status": decision.status,
            "lowering_allowed": decision.lowering_allowed,
            "handoff_allowed": decision.handoff_allowed,
            "failed_gates": list(decision.failed_gates),
        }
        results.append(result)
        dump_yaml(report.as_dict(), out_dir / f"{example_name}.report.yaml")
        if report.status == "passed":
            if not decision.lowering_allowed:
                results[-1]["lowering_error"] = "trust_gate_lowering_not_allowed"
                results[-1]["status"] = "failed"
                results[-1]["critical_count"] = int(results[-1].get("critical_count", 0)) + 1
                results[-1]["findings"].append({
                    "rule": "T011.trust_gate_lowering_not_allowed",
                    "severity": "critical",
                    "target": "trust_gate.lowering_allowed",
                    "message": "Demo lowering is refused unless TrustGateDecision.lowering_allowed is true.",
                })
            else:
                try:
                    lower_to_typescript(draft, report, out_dir / "lowered", context)
                except RuntimeError as exc:
                    results[-1]["lowering_error"] = str(exc)
                    results[-1]["status"] = "failed"
                    results[-1]["critical_count"] = int(results[-1].get("critical_count", 0)) + 1
                    results[-1]["findings"].append({
                        "rule": "L001.lowering_refused",
                        "severity": "critical",
                        "target": "lowerer",
                        "message": str(exc),
                    })

    summary = {
        "overall_status": "passed" if all(_expected_ok(r) for r in results) else "failed",
        "trusted_context": {"environment": context.environment, "source": context.source, "purpose": context.purpose},
        "expected_status_source": "examples/demo_manifest.json" if manifest else "legacy_name_fallback",
        "examples": results,
    }
    dump_yaml(summary, out_dir / "summary.yaml")
    print(f"AiNIR public demo: {summary['overall_status']}")
    for r in results:
        print(f"- {r['example']}: {r['status']} ({r['critical_count']} critical)")
    print(f"reports: {out_dir}")
    return 0 if summary["overall_status"] == "passed" else 2


def _load_demo_manifest(examples_dir: Path) -> dict[str, dict[str, Any]]:
    manifest_path = examples_dir / "demo_manifest.json"
    if not manifest_path.exists():
        return {}
    try:
        data = json.loads(manifest_path.read_text(encoding="utf-8"))
    except Exception:
        return {}
    examples = data.get("examples", {}) if isinstance(data, dict) else {}
    return examples if isinstance(examples, dict) else {}


def _expected_ok(result: dict[str, Any]) -> bool:
    expected = result.get("expected_status")
    if expected == "passed":
        return result["status"] == "passed"
    if expected == "blocked":
        return result["status"] == "blocked" and result["critical_count"] > 0
    # Legacy fallback for older extracted demos without a manifest.
    example = result["example"]
    if example.endswith("_safe"):
        return result["status"] == "passed"
    return result["status"] == "blocked" and result["critical_count"] > 0


def _print_report(report: dict[str, Any]) -> None:
    print(f"status: {report['status']}")
    print(f"module: {report['module_id']}")
    print(f"workflow: {report['workflow']}")
    for finding in report["findings"]:
        print(f"[{finding['severity']}] {finding['rule']} :: {finding['target']}")
        print(f"  {finding['message']}")
        if finding.get("suggestion"):
            print(f"  suggestion: {finding['suggestion']}")


if __name__ == "__main__":
    raise SystemExit(main())
