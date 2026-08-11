# Contributing

Contributions are welcome when they preserve the project's read-only,
fail-closed security model.

Before opening a pull request:

1. Use synthetic Safe addresses and transaction data in tests and examples.
2. Add regression tests for every behavior change.
3. Run both test suites documented in `README.md`.
4. Keep `MATCH` defined as equality evidence, never signing authorization.
5. Do not add private keys, wallet automation, proposal submission, approval,
   signing, or transaction execution.
6. Document any new network, API, RPC, browser, or filesystem trust boundary.

For suspected vulnerabilities, follow `SECURITY.md` instead of filing a public
issue.
