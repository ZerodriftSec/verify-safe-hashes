# `verify-intent` v1

This local extension compares an independently approved Safe transaction with the exact EIP-712 payload presented at the wallet signing boundary. It is read-only, uses no Safe API or RPC, and never signs or submits anything.

```sh
safe-tx-hashes verify-intent \
  --expected approved-intent.json \
  --actual wallet-typed-data.json
```

The `actual` file can be either the EIP-712 typed-data object or a complete `eth_signTypedData_v4` JSON-RPC request. Capture it from the wallet/provider boundary, not from the same frontend or API that produced the approved intent.

## Expected intent schema

Every field is required. Unknown fields, duplicate JSON keys, invalid integer/address encodings, bare JSON integers longer than 78 decimal digits, integer encodings wider than their declared unsigned type, and non-canonical EIP-712 types are rejected. Each JSON file is limited to 2 MiB and calldata is limited to 256 KiB. Invalid or oversized input returns a structured `ERROR` verdict with exit code 2; it never produces a Python traceback.

```json
{
  "schemaVersion": "safe-verify-intent/v1",
  "chainId": 1,
  "safeAddress": "0x1234567890abcdef1234567890abcdef12345678",
  "transaction": {
    "to": "0x1111111111111111111111111111111111111111",
    "value": "0",
    "data": "0x",
    "operation": 0,
    "safeTxGas": "0",
    "baseGas": "0",
    "gasPrice": "0",
    "gasToken": "0x0000000000000000000000000000000000000000",
    "refundReceiver": "0x0000000000000000000000000000000000000000",
    "nonce": "7"
  }
}
```

## Verdicts and exit codes

| Exit | Verdict | Meaning |
| ---: | --- | --- |
| 0 | `MATCH` | All 12 domain/transaction values and both locally computed Safe hashes match, and v1 recognizes the call without a fail-closed risk. |
| 1 | `MISMATCH` | One or more values or hashes differ. Do not sign. |
| 2 | `ERROR` | Input or runtime validation failed. Do not sign. |
| 3 | `UNVERIFIABLE` | Bytes match, but v1 cannot safely interpret or trust the operation. Do not sign without separate review. |

v1 decodes native transfers, ERC-20 `transfer`, MultiSend framing, and common Safe configuration selectors. It deliberately returns `UNVERIFIABLE` for unknown selectors, delegatecalls, MultiSend targets whose deployed code is not independently proven, malformed calldata, and custom gas/refund settings.

v1 supports the chain-aware EIP-712 domain used by Safe v1.3.0 and later. It rejects legacy Safe domains. It does not query owners or thresholds, apply a team whitelist/amount policy, or simulate execution; those are separate policy and simulation layers.

`MATCH` proves equality between the two supplied artifacts. It is never signing authorization, and it provides no protection if both artifacts came through the same compromised trust path.
