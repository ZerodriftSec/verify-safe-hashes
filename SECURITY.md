# Security Policy

## Reporting a vulnerability

Please report suspected vulnerabilities privately through GitHub's **Security
Advisories → Report a vulnerability** feature for this repository.

Do not open a public issue containing wallet addresses that are not already
public, transaction payloads, signing captures, RPC credentials, API tokens,
private keys, seed phrases, or other treasury data.

Include the affected version or commit, platform, reproduction steps using
synthetic data, expected impact, and any suggested mitigation. We will
acknowledge a valid report as soon as practical and coordinate disclosure after
a fix is available.

## Supported version

Security fixes target the latest release and the default branch. Users should
pin a reviewed commit for production workflows and review changes before
upgrading.

## Scope boundary

This project is read-only and must never be given signing keys. A `MATCH`
result is comparison evidence only and must not be treated as authorization to
sign or execute a Safe transaction.
