# Security Policy

## Supported versions

Only the latest tagged release receives security fixes. Users of older releases
should upgrade before reporting an issue.

## Reporting a vulnerability

Report vulnerabilities through [GitHub's private vulnerability reporting
form](https://github.com/tannerryan/roughtime/security/advisories/new). Do not
open a public issue or discussion for an undisclosed vulnerability.

Include the affected release, component, and protocol version. Describe the
impact and prerequisites, and provide a minimal reproducer or test vector when
possible. Test only systems you own or have permission to use. Do not test
availability against public servers or submit real private keys.

## Scope

- Authentication or trust bypasses in signatures, certificates, nonces, Merkle
  proofs, version negotiation, chains, or timestamp proofs.
- Untrusted inputs that cause a panic, hang, excessive resource use, or unsafe
  amplification.
- Flaws in root-key handling, delegation, or key-file operations.

Callers choose trust roots and witnesses. A trusted server signing an inaccurate
time alone is outside this scope. Reports about the experimental ML-DSA-44
extension should identify an implementation flaw beyond its known
interoperability limits.

This policy covers this repository's code. Third-party servers listed in
`ecosystem.json` are operated by their respective owners.
