# Verify Safe Hashes

A public, read-only agent skill and CLI for independently checking what a Safe signer is being asked to sign.

It compares an approved transaction intent with the exact EIP-712 payload presented to a wallet, or independently recomputes Safe transaction and message hashes. It never requests user signing keys, drives a wallet approval, proposes a transaction, or broadcasts one.

> `MATCH` is byte-for-byte evidence, not signing authorization. Team policy, simulation, signer review, hardware-wallet verification, and onchain Safe Guards remain separate controls.

## Best scenario to use it

The best time is **after a transaction has been prepared in Safe, but before any signer confirms the wallet prompt**.

Use it when:

- a treasury co-signer wants an independent check of destination, value, calldata, operation, nonce, Safe address, and chain;
- a team is concerned that a frontend, browser session, API response, or transaction proposal may have been substituted;
- an incident responder needs to recompute the Safe transaction hash without trusting the UI;
- a nested Safe or off-chain Safe message needs independent hash verification;
- an agent should prepare evidence for a human signing decision without receiving signing authority.

The approved intent and wallet payload must come from independent trust paths. If the same potentially compromised frontend produced both, the comparison does not establish independence.

```mermaid
flowchart LR
    A["Approved intent<br/>treasury ticket / second device"] --> V["Read-only verification"]
    B["Wallet EIP-712 payload<br/>provider boundary"] --> V
    V -->|"MATCH"| H["Human policy + simulation review"]
    V -->|"MISMATCH / UNVERIFIABLE / ERROR"| S["Stop and investigate"]
    H --> D["Separate sign or reject decision"]
```

## Install as an agent skill

Install with the open `skills` CLI:

```bash
npx skills add ZeroDriftSec/verify-safe-hashes --skill verify-safe-hashes -g -a codex -y
```

Then ask your agent:

```text
Use $verify-safe-hashes to compare my independently approved Safe intent with
the wallet EIP-712 payload. Keep the workflow read-only and do not authorize signing.
```

The repository uses the standard `skills/verify-safe-hashes/SKILL.md` layout and bundles its own portable launcher and runtime. It does not depend on a fixed Desktop or home-directory path.

## Requirements

| Capability | Requirements | Network access |
|---|---|---|
| `verify-intent` | Python 3.10+ | None |
| `watch-intent` | Python 3.10+; optional Chrome/Chromium observer | None |
| `transaction`, `message`, `networks` | Python 3.10+, Bash 4+, `curl`, `jq`, Foundry `cast` and `chisel` 1.3.5+ | Safe Transaction Service; message calculation is otherwise local |
| `--simulate-rpc-url` | Above plus an explicitly supplied RPC URL | RPC endpoint |

Node.js 18+ is only needed when installing through `npx skills`. macOS ships an older Bash by default, so hash calculation normally requires a newer Bash such as the Homebrew package. Intent comparison does not require Foundry, a Safe API, an RPC endpoint, or a simulation provider.

## Human/CLI quick start

Clone the repository, then point to the bundled wrapper:

```bash
git clone https://github.com/ZeroDriftSec/verify-safe-hashes.git
cd verify-safe-hashes
CLI="skills/verify-safe-hashes/scripts/safe_tx_hashes.py"
python3 "$CLI" version
```

### 1. Prepare an independently approved intent

Create a `safe-verify-intent/v1` JSON file from an independent source such as an approved treasury ticket, payment system, or second device. Do not copy the values from the same Safe page you are trying to verify.

```json
{
  "schemaVersion": "safe-verify-intent/v1",
  "chainId": 1,
  "safeAddress": "0x1111111111111111111111111111111111111111",
  "transaction": {
    "to": "0x2222222222222222222222222222222222222222",
    "value": "1000000000000000000",
    "data": "0x",
    "operation": 0,
    "safeTxGas": "0",
    "baseGas": "0",
    "gasPrice": "0",
    "gasToken": "0x0000000000000000000000000000000000000000",
    "refundReceiver": "0x0000000000000000000000000000000000000000",
    "nonce": "42"
  }
}
```

An editable example is available at [`examples/approved-intent.json`](examples/approved-intent.json).

### 2. Compare an exact wallet/provider artifact

If you already have the EIP-712 typed-data JSON or the exact `eth_signTypedData_v4` request:

```bash
python3 "$CLI" verify-intent \
  --expected /absolute/path/approved-intent.json \
  --actual /absolute/path/wallet-typed-data.json
```

For a browser-assisted flow, first load `skills/verify-safe-hashes/runtime/browser-extension` as an unpacked Chrome/Chromium extension. Then start the observer **before** opening the wallet prompt:

```bash
python3 "$CLI" --timeout 120 watch-intent \
  --expected /absolute/path/approved-intent.json \
  --wait-seconds 90
```

Click Safe's signing button, but do not confirm in the wallet. The observer saves the next request locally and the CLI verifies it automatically. Captures default to `~/Downloads/SafeSigningCaptures` and can expose sensitive treasury metadata; do not upload them.

The browser observer is a convenience sensor at the page boundary, not a tamper-proof source. A compromised page can interfere with or forge what an in-page observer sees. A wallet- or signer-device display outside the page is a stronger second boundary.

### 3. Act on the verdict

| Verdict | Meaning | Action |
|---|---|---|
| `MATCH` | Supported fields and independently computed Safe hash match | Continue with separate team-policy, simulation, signer, and hardware-display checks |
| `MISMATCH` | One or more exact fields or hashes differ | Stop and investigate |
| `UNVERIFIABLE` | Bytes may match, but v1 cannot safely interpret the call | Stop and obtain expert review |
| `ERROR` | Input, capture, or runtime failed | Stop; no verification result exists |

Every intent result includes `signing_authorized: false` by design.

## Other read-only commands

```bash
# List supported Safe service networks
python3 "$CLI" networks

# Recompute a proposed transaction hash by network, Safe, and nonce
python3 "$CLI" transaction \
  --network ethereum \
  --address 0x1111111111111111111111111111111111111111 \
  --nonce 42

# Hash an exact off-chain Safe message (maximum 1 MiB raw bytes)
python3 "$CLI" message \
  --network sepolia \
  --address 0x1111111111111111111111111111111111111111 \
  --file /absolute/path/message.txt

# Optional latest-block simulation; use only when explicitly requested
python3 "$CLI" transaction \
  --network ethereum \
  --address 0x1111111111111111111111111111111111111111 \
  --nonce 42 \
  --simulate-rpc-url https://your-public-or-local-rpc.example
```

Do not put RPC credentials in the command line because process arguments may be visible locally. Simulation is a secondary signal at a particular block; it does not prove future execution. The upstream simulation path creates a temporary random key, signs only a synthetic hash used by `eth_call`, overrides the Safe owner/threshold/nonce state, and disables transaction and module guards for the call. It never broadcasts, but it therefore cannot validate real signatures, authorization, threshold, or Guard behavior.

## What v1 checks

- EIP-712 domain: chain ID and verifying Safe address.
- All SafeTx fields: target, value, calldata, operation, gas/refund fields, and nonce.
- Independently computed expected and actual Safe transaction hashes.
- Recognized native transfers, ERC-20 `transfer`, MultiSend framing, and common Safe administration calls.
- Risk flags for unknown selectors, delegate calls, malformed batches, and non-default gas/refund fields.

Current intent verification targets the chain-aware EIP-712 domain used by Safe v1.3.0 and later. Unsupported or ambiguous calls fail closed as `UNVERIFIABLE`.

## What it does not replace

- **Safe Guard:** onchain, real-time policy enforcement that can reject execution.
- **Watcher/monitor:** continuous alerting for proposals, signatures, configuration changes, and executions.
- **Simulation:** state-dependent execution analysis.
- **Treasury policy:** destination allowlists, amount limits, approval rules, and separation of duties.
- **Hardware-wallet verification:** an independent signer-device display.
- **Safe owner/threshold discovery:** v1 does not determine who should sign or whether enough owners have approved.

A good production design uses all of them at different layers: this skill provides pre-signing evidence; policy decides whether signing is allowed; a Guard enforces selected rules onchain; a watcher alerts the team.

## Security properties

- Read-only with respect to the user's Safe: no user signing keys, wallet automation, proposal submission, broadcast, or state-changing transaction execution. Explicit simulation may create an ephemeral local key solely for a non-broadcast `eth_call` state override.
- Structured JSON and stable exit codes; agents do not need to scrape prose.
- Fail-closed verdicts and explicit `signing_authorized: false`.
- One MiB raw-message limit with a single-open, private, unlinked snapshot before hashing.
- One MiB combined child-output limit, bounded timeouts, and child process-group cleanup.
- RPC URLs are redacted from wrapper output.

Please report vulnerabilities privately according to [`SECURITY.md`](SECURITY.md). Do not include real treasury payloads or secrets in a public issue.

## Development

Run the wrapper tests and the bundled runtime integration suite:

```bash
python3 -m unittest discover -s skills/verify-safe-hashes/tests -p 'test_*.py'
python3 -m unittest discover -s skills/verify-safe-hashes/runtime/tests -p 'test_*.py'
```

Package layout:

```text
skills/verify-safe-hashes/
├── SKILL.md
├── agents/openai.yaml
├── scripts/                 # agent-facing wrapper and portable launcher
└── runtime/                 # hash core, intent verifier, observer, and tests
```

## Origin and license

The hash-calculation core is derived from [pcaversaccio/safe-tx-hashes-util](https://github.com/pcaversaccio/safe-tx-hashes-util) at commit `31b664c97f343d12b0a773fe3773d921555f380f`. ZeroDrift added the agent wrapper, intent comparison, signing observer, structured results, fail-closed limits, packaging, and tests. See [`NOTICE.md`](NOTICE.md) for provenance.

Licensed under [GNU AGPL-3.0-only](LICENSE). This project is independent and is not an official Safe product.
