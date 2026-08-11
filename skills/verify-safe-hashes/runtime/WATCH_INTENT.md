# Safe Signing Observer v1

`watch-intent` removes the manual “export wallet JSON” step from a Safe signing review. A minimal Chrome/Chromium extension observes the next `eth_signTypedData*` request made by `https://app.safe.global`, saves the exact JSON-RPC request locally, and the CLI compares it with an independently approved intent.

The observer is read-only. It does not ask a wallet to sign, change the request, approve a proposal, or broadcast a transaction.

## Customer workflow

One-time setup:

1. Open `chrome://extensions` in Chrome or Chromium.
2. Enable **Developer mode**, choose **Load unpacked**, and select `browser-extension/` from this installed utility.
3. Pin **Safe Signing Observer**. It only has access to `https://app.safe.global/*` and the browser downloads API.

For each signing request:

1. Obtain `approved-intent.json` through a path independent of the Safe webpage. A team agent or reviewer can create it from the approved payment ticket, address book, and amount.
2. Before opening the wallet prompt, run:

   ```bash
   safe-tx-hashes watch-intent --expected /absolute/path/approved-intent.json
   ```

3. In Safe, review the transaction and click the button that opens the wallet signing request. Do not confirm in the wallet yet.
4. Read the terminal result:

   - `MATCH`: the EIP-712 request observed at the provider boundary equals the approved intent. Apply the team's signer policy before deciding whether to sign.
   - `STOP — MISMATCH`, `UNVERIFIABLE`, or `ERROR`: cancel the wallet prompt and investigate.

The exact capture remains under `~/Downloads/SafeSigningCaptures/` as local audit evidence. The CLI ignores captures that existed before it started and fails closed if no new request or more than one new request appears.

## Approved intent format

The expected file uses `safe-verify-intent/v1`; see [`VERIFY_INTENT.md`](./VERIFY_INTENT.md). The signing user should not have to hand-author this JSON. It is intended to be generated from an already approved payment request by a team system or agent, then delivered through an independent channel.

## Security boundary

This v1 observer improves usability and reduces manual export mistakes, but it is not a tamper-proof trust root. Chrome MAIN-world code shares the Safe page's JavaScript environment, so a compromised page can interfere with the hook or forge an observation. A timeout therefore means “stop,” but a `MATCH` is evidence rather than signing authorization.

For stronger protection, independently verify the final hash on a trusted wallet/hardware display. Use a Safe Guard when a policy must be enforced onchain. Keep destination allowlists, amount limits, delegatecall restrictions, and approval policy independent of the Safe frontend.

Captured requests can contain sensitive payment metadata. Files are bounded, must be owned by the current user, may not be group/world-writable, and are never uploaded by this tool. Apply the team's retention policy to the local capture directory.

## Machine-readable use

Agents can request JSON without changing the read-only behavior:

```bash
safe-tx-hashes watch-intent \
  --expected /absolute/path/approved-intent.json \
  --wait-seconds 90 \
  --format json
```

Exit codes remain fail-closed: `0` for exact equality evidence, `1` for mismatch, `2` for capture/input/runtime error, and `3` for an equal but unsupported or unsafe-to-interpret call. `signing_authorized` is always `false`.
