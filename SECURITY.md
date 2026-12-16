# Security policy

CryptoShift includes an offline dependency scanner and a synthetic migration lab. Run a verified installation or trusted checkout from a trusted working directory and pass the authorized scan target as an argument. Use synthetic inputs for the lab exercises. The scanner accepts hostile repository content, including filenames, ignore patterns, configuration, certificates and public keys.

The scanner bounds discovery and parsing, rejects filesystem redirections and creates report files exclusively. Reports retain relative paths, cryptographic metadata and public certificate fingerprints. These can identify infrastructure, so review the destination and intended recipients. Use an isolated read-only copy for repositories that can change during analysis. Details of coverage, parser limits and filesystem assumptions appear in the [scanner threat model](docs/threat-model.md).

For suspected defects, prefer GitHub private vulnerability reporting if enabled by the repository owner. Otherwise request a private reporting channel without including exploit details, credentials, or personal information in a public issue. Include the version, backend, affected exercise, expected behavior and a minimal synthetic reproduction. Do not publish secret data.

For scanner reports, include the OS, filesystem type, profile, rule ID or sanitized coverage reason, and whether the input changed during the scan. Traversal outside scope, target code execution, secret disclosure, resource-limit bypass and unsafe report creation belong in the private reporting channel. Use invented paths and public test material.

Before production adaptation: obtain independent security review, use approved KMS/HSM and trust distribution, test rollback and emergency recovery, configure real revocation, review dependencies and advisories, protect CI, and assess compatibility and regulatory requirements. A successful test suite is not a security audit.
