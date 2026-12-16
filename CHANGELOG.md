# Changelog

## 0.2.1 — Open Source Distribution & Community (unreleased)

- Added Python wheel and source distributions, a `cryptoshift` console command and development and release extras. Module execution and the six migration exercises remain available.
- Added archive inventory, installed-wheel and metadata checks, cross-platform packaging CI, and a manually approved PyPI Trusted Publishing workflow.
- Added contributor, disclosure, citation and roadmap guidance, issue forms, a pull request template and Dependabot configuration.

## 0.2.0 — Cryptographic Dependency Scanner

- Added 25 rules for recursive offline scanning of local source, configuration, dependency declarations and public cryptographic artifacts.
- Added baseline, hypothetical RSA emergency and PQC readiness policies, contextual recommendations, stable rule IDs and finding fingerprints.
- Added terminal, versioned JSON, Markdown and SARIF 2.1.0 reports, display filters, CI thresholds and incomplete-scan exit status.
- Extended public artifact inspection with DER, multi-certificate evidence, separate subject and signature algorithms, size, validity, public fingerprints and CA constraints.
- Added synthetic fixtures, security regression tests, offline schema validation and a Windows/Linux scanner CI matrix. All six v0.1 migration lab commands remain available.
- Updated the runtime pins to cryptography 50.0.2 and PyJWT 2.15.1, and the development pin to pytest 9.0.3. Added coverage.py and jsonschema for development verification. The [security review](docs/security-review-v0.2.md) records the upstream advisories, fixes and local validation results.

## 0.1 — Migration lab

- Introduced synthetic RSA-to-Ed25519 rotation, JWT verification and retirement, and AES-GCM record rotation.
- Added loopback hybrid TLS 1.3 and ML-DSA-65 exercises using OpenSSL, public PEM and OpenSSH inspection, declarative inventory policies and automated lab tests.
