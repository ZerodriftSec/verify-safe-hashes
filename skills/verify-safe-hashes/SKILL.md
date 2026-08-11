---
name: verify-safe-hashes
description: Independently compare approved Safe intent with wallet EIP-712 signing data, or compute Safe transaction and message hashes, with structured JSON output. Use when a human needs evidence for a Safe signing decision; when an agent must detect a frontend/API substitution by comparing independent artifacts; when inspecting a transaction by network, Safe address, and nonce; or when explicitly simulating a Safe transaction before signing. Never use this skill to authorize or perform signing.
---

# Verify Safe Hashes

Use the bundled read-only utility through `scripts/safe_tx_hashes.py`. The wrapper validates inputs, prevents accidental interactive prompts, adds resource limits, and returns machine-readable JSON. Do not invoke a user's wallet signing, approval, proposal, broadcast, or state-changing execution APIs.

## Best use

Use this skill after a Safe transaction has been prepared but before any signer confirms the wallet prompt. The strongest v1 workflow compares an expected intent approved through an independent channel with the exact EIP-712 payload observed at the wallet/provider boundary. This can reveal substituted destination, value, operation, calldata, gas/refund fields, nonce, Safe address, or chain.

Also use it to independently recompute a proposed Safe transaction hash, inspect a nested Safe flow, or calculate a Safe message hash. Do not use it as a replacement for a Safe Guard, transaction simulation, owner/threshold discovery, a treasury policy, or a hardware-wallet display.

## Requirements

- Python 3.10 or later for `verify-intent`, `watch-intent`, and the wrapper.
- Chrome or a Chromium browser only when using the optional Safe Signing Observer in `runtime/browser-extension`.
- Bash 4+, `curl`, `jq`, and Foundry `cast` and `chisel` 1.3.5+ for `networks`, `transaction`, and `message`.
- Network access to the relevant Safe Transaction Service for transaction lookup. An RPC URL is needed only when the user explicitly asks for simulation.

The main `verify-intent` comparison is local and does not require Safe API, RPC, Foundry, or simulation access.

## Gather inputs

For a transaction, require:

- network identifier
- Safe address
- nonce

For an off-chain message, require:

- network identifier
- Safe address
- path to the exact message file, no larger than 1,048,576 raw bytes

For independent intent verification, require:

- path to an independently approved `safe-verify-intent/v1` JSON file
- either the installed Safe Signing Observer for automatic capture, or the path to the exact EIP-712 typed data or `eth_signTypedData_v4` request captured at the wallet/provider boundary

Ask for any missing required value. Never guess a Safe address, network, nonce, nested Safe, message, or RPC URL.

## Run the wrapper

Resolve the script relative to this `SKILL.md`; never assume a global installation or a fixed home-directory path. Then invoke one operation:

```bash
python3 scripts/safe_tx_hashes.py networks
python3 scripts/safe_tx_hashes.py version
python3 scripts/safe_tx_hashes.py transaction --network ethereum --address 0x0000000000000000000000000000000000000000 --nonce 42
python3 scripts/safe_tx_hashes.py message --network sepolia --address 0x0000000000000000000000000000000000000000 --file /absolute/path/message.txt
python3 scripts/safe_tx_hashes.py verify-intent --expected /absolute/path/approved-intent.json --actual /absolute/path/wallet-typed-data.json
python3 scripts/safe_tx_hashes.py --timeout 120 watch-intent --expected /absolute/path/approved-intent.json --wait-seconds 90
```

Prefer `watch-intent` for a signing user: start it before the user opens the wallet prompt, then ask the user to click Safe's signing button but not confirm in the wallet. The browser observer saves the next provider request locally and the CLI runs `verify-intent` automatically. Prefer manual `verify-intent` only when an exact wallet/provider artifact already exists. Both paths are local and require no Safe API, RPC, or simulation service.

If the observer is not installed, tell the user to load `runtime/browser-extension` as an unpacked Chrome/Chromium extension. The extension is limited to `https://app.safe.global/*` and stores captures locally. Do not upload captures; they may contain sensitive treasury metadata.

The approved intent and observed request must come from independent trust paths. If the same Safe frontend produced both, stop and explain that the comparison cannot detect frontend substitution. The observer only removes manual export; because it runs at the browser page boundary, a compromised page can interfere with or forge the observation. Treat timeout, multiple captures, `MISMATCH`, `UNVERIFIABLE`, and `ERROR` as stop conditions. Never describe `MATCH` as tamper-proof or as permission to sign.

`verify-intent` v1 supports the chain-aware EIP-712 domain used by Safe v1.3.0 and later. It does not discover owners or thresholds, enforce team policy, or simulate execution. Treat those as separate checks.

Add `--nested-safe-address` and `--nested-safe-nonce` only when the user identifies a nested Safe flow. For message hashes, omit the nested nonce.

Use `--simulate-rpc-url` only when the user explicitly requests simulation. Do not put credentials or API tokens in the URL; process arguments can be visible locally. Prefer a local node or a public endpoint. Simulation uses the latest block and does not prove future execution. The upstream simulation path creates a temporary random key and a synthetic signature only for a non-broadcast `eth_call`; it overrides the Safe owner, threshold, and nonce and disables transaction and module guards for that call. Never present its result as evidence that real signatures, authorization, threshold, or Guard policy will pass.

The wrapper rejects message files larger than 1,048,576 raw bytes before execution, and the underlying utility independently enforces the same limit while opening the source once as a regular, non-symlink file. It hashes an unlinked private snapshot through one fixed descriptor, so primary and nested calculations cannot be redirected by changing the original or temporary pathname. Oversized input is never truncated and hashed. The wrapper also limits combined child stdout and stderr capture to 1,048,576 bytes and terminates the child process group on timeout or overflow.

Do not automate the upstream interactive mode. It can silently use zero defaults or select the first of multiple transactions with the same nonce. If custom transaction fields are required, keep a human present and explain the ambiguity before using the native CLI.

## Interpret output

Read these JSON fields:

- `ok`: whether the underlying utility succeeded
- `hashes`: labeled 32-byte values, preserving repeated hashes for nested Safe flows
- `warnings`: upstream warning lines that require review
- `networks`: parsed network and chain ID pairs for the `networks` operation
- `stdout` and `stderr`: bounded, redacted upstream output for inspection; together they never exceed 1,048,576 captured bytes

For `verify-intent`, read:

- `verdict`: `MATCH`, `MISMATCH`, `UNVERIFIABLE`, or `ERROR`
- `differences`: exact domain or SafeTx fields that changed
- `hashes.expected`, `hashes.actual`, and `hashes.match`: independently computed EIP-712 Safe hashes
- `decoded`: recognized native transfer, ERC-20 transfer, MultiSend framing, or Safe administration call
- `risks`: fail-closed reasons requiring human review
- `signing_authorized`: always `false`

For `watch-intent`, read the same fields plus:

- `capture.file`: the preserved local evidence file
- `capture.size_bytes`: bounded capture size
- `capture.preserved`: must be `true`
- `stderr`: the local wait status when invoked through the agent wrapper

Treat exit `0` as equality evidence only. Exit `1` means mismatch, exit `2` means invalid input/runtime error, and exit `3` means the bytes match but the call cannot be safely verified by v1.

On failure, report `error`, `error_code` when present, `exit_code`, and the relevant stderr without inventing a result. `MESSAGE_TOO_LARGE` means the input exceeded the raw-byte limit; `OUTPUT_TOO_LARGE` means the child exceeded the bounded output budget and was terminated. Preserve every hash exactly as returned.

## Apply signing safeguards

Treat this as evidence for a human decision, not signing authorization.

1. Confirm the chain, Safe address, nonce, destination, value, operation, and calldata independently.
2. Treat Safe Transaction Service data and RPC simulation data as external inputs, not ground truth.
3. Stop on an untrusted delegate call, custom gas token, custom refund receiver, unexpected target, unexplained calldata, duplicate-nonce ambiguity, or hash mismatch.
4. Compare hardware-wallet or Safe-interface hashes by exact hex equality.
5. Never sign, approve, propose, or submit a transaction unless the user separately and explicitly requests that action.
6. For `verify-intent`, stop on `MISMATCH`, `UNVERIFIABLE`, or `ERROR`. A `MATCH` still requires the human/team's own signing policy.

The utility only reads service or RPC data and computes hashes; this skill must preserve that read-only boundary.
