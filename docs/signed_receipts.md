# Signed receipts

A receipt that is only self-hashed proves that nobody changed it by accident. It does not prove that nobody changed it on purpose: whoever edits a receipt can recompute its hashes. A signature binds the receipt to a key the editor does not hold, so an edited or forged receipt fails verification.

AiNIR signs two kinds of receipt with Ed25519 (RFC 8032):

- `TrustReceipt` files from `ainir receipt issue`, with a detached signature next to the receipt;
- MCP call receipts from `ainir mcp proxy`, signed inline and chained.

## Keys

```bash
ainir keys generate --out ~/.ainir/keys
# private_key: ~/.ainir/keys/ainir_signing_key.pem  (keep this secret)
# public_key: ~/.ainir/keys/ainir_signing_key.pub.pem  (share this to let others verify)
# key_id: ed25519:…
```

The private key is written owner-only (`0600` where the platform supports it) and is never overwritten unless you pass `--force`. Anyone who holds it can sign receipts in your name, so treat it like any other credential.

## TrustReceipts

```bash
ainir receipt issue examples/create_user_outbox_safe/draft.yaml --out-dir /tmp/r --signing-key ~/.ainir/keys/ainir_signing_key.pem
ainir receipt verify /tmp/r/*.receipt.json --trusted-key ~/.ainir/keys/ainir_signing_key.pub.pem
# trust_receipt_verify: passed
# signature: valid (key ed25519:…, trusted)
```

An existing receipt can be signed later with `ainir receipt sign RECEIPT --signing-key KEY`.

The signature is a separate file, `<receipt>.sig.json` (contract `ainir.receipt-signature.v1`), so the receipt's own bytes, its stable projection hash and the receipt manifest stay exactly as they were. It signs the SHA-256 of the receipt's canonical JSON: every field, including fields such as `generated_at` that the stable projection leaves out. Editing any byte of the receipt, or pairing the signature with another receipt, fails `receipt_signature`.

Receipts issued without a key, and every receipt issued before this change, still verify. They are reported as `signature: unsigned`, and `--require-signature` turns that into a failure.

## MCP call receipts

Each line of the proxy's `mcp_call_receipts.jsonl` (contract `ainir.mcp-call-receipt.v1`) carries:

- `receipt_sha256`: the SHA-256 of the receipt without its hash and signature;
- `signature`: an Ed25519 signature over that hash;
- `sequence` and `previous_receipt_sha256`: a hash chain from the first receipt.

`ainir mcp receipts verify` fails if any receipt was edited (even with its hashes recomputed), removed from the middle, reordered, or left unsigned. The chain continues across proxy restarts; a log whose last line is damaged makes the proxy refuse to start rather than start a new chain silently.

### Human approvals in the log

When a `review_required` call goes to a person (see [`mcp_proxy.md#human-approval`](mcp_proxy.md#human-approval)), its receipts carry `human_review`: the approval request id and hash, the hash of the call it is bound to, the outcome (`pending`, `approved`, `denied`, `wait_timed_out`, `cancelled`, `expired`, `used` or `invalid`), and for an approval the approver's own signed decision record (`ainir.mcp-approval-decision.v1`). When the proxy prepared a transaction, `proxy_transaction` names the snapshot and its rollback-plan hash, which must match the host context the call was assessed with.

For every forwarded call that was not allowed by the profile alone, `verify` recomputes the call binding from the receipt's own envelope, profile and server binding and checks it against the approved hash, checks the decision record's self-hash and signature, and checks that no approval appears twice. With `--trusted-approver ID=PUBLIC_KEY` it also requires that the signature comes from that person's key. So the proxy's signing key alone cannot produce a forwarded `review_required` call that verifies: that needs an approver's key too.

These fields are optional, so receipts written before them still verify.

### Result receipts in the log

The same file also holds one result receipt (contract `ainir.mcp-result-receipt.v1`, kind `AiNIRMCPResultReceipt`) for every tool result, resource or prompt the proxy inspected (see [`mcp_proxy.md#what-comes-back-result-inspection`](mcp_proxy.md#what-comes-back-result-inspection)). It sits in the same hash chain, is signed with the same key, and records the call receipt it answers, the hash and size of the result and of what was delivered, the checks and their outcome (`delivered`, `redacted` or `withheld`) and the trust label. It never holds the content. `verify` checks that each tool result answers an earlier forwarded call, only once, and that its outcome matches its checks; `replay` skips result receipts, which carry no decision to re-run. Code that expects only call receipts should read a log with `load_mcp_call_decisions`.

## What a signature proves, and what it does not

- **Integrity, always.** A valid signature means the receipt is exactly what the key's holder signed.
- **Who signed, only with a pinned key.** The public key travels with every signature so that integrity can be checked anywhere. That also means a forger can sign a forged receipt with their own key. Pass `--trusted-key` (repeatable) to require that the signature comes from a key you expected; any other key fails with "signing key is not trusted".
- **Domain separation.** The signed message names the signature scheme and the artifact kind, so a signature made for one kind of artifact can never be replayed as a signature for another.
- **Not the newest receipts being present.** A chain shows that nothing was removed from the middle. It cannot show, from the log alone, that nobody cut off the last few lines. If that matters, copy the latest `receipt_sha256` somewhere the log's owner cannot rewrite, and compare.
- **Not a production attestation.** There is no key rotation, revocation list, timestamping authority or hardware-backed key yet. Receipts stay `production_runtime_ready: false`.

## Implementation

Signing uses the PyCA [`cryptography`](https://cryptography.io/) package. Python's standard library has no public-key signatures, and AiNIR does not ship its own cryptography. `cryptography` publishes wheels for every platform AiNIR's CI covers, so installing it needs no compiler.

## Proxy configuration

Receipts written by `ainir mcp proxy` carry `proxy_config`: `mode` (`signed`, `unsigned`, or `refused` for a proxy that refused to start), and for a signed configuration its `config_id`, `config_sha256`, `signed_by` and `signer_key_id`. `ainir mcp receipts verify --require-signed-config` fails any receipt whose mode is not `signed`. A start refusal (`proxy_start_refusals/` next to the trust file) has no assessment, because no call was made; verify accepts that only when every failed check is a `proxy.` check. See [`mcp_proxy.md#the-configuration-is-signed`](mcp_proxy.md#the-configuration-is-signed).
