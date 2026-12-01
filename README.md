# CryptoShift PQC — Cryptographic Dependency Scanner

CryptoShift v0.2.0 uses 25 static analysis rules to inventory cryptographic dependencies in authorized local repositories. It identifies key-generation and verification calls, protocol settings and public certificates that depend on an RSA issuer. Its migration lab lets you exercise selected alternatives with synthetic keys.

## Install and scan

Use Python 3.11 or later and start in a trusted CryptoShift checkout. Supply the target directory as an argument. The scanner works offline after the Python dependencies are installed. Only the lab's `tls` and `sign` exercises require the OpenSSL 3.5+ executable.

**Windows PowerShell**

```powershell
py -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m cryptoshift scan .\examples\vulnerable-project
```

**POSIX shell** (tested on Ubuntu WSL, pending validation on macOS)

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m cryptoshift scan ./examples/modern-project --profile pqc-readiness
```

With the virtual environment active, use these commands on any platform.

```sh
python -m cryptoshift --version
python -m cryptoshift rules
python -m cryptoshift scan . --format json
python -m cryptoshift scan . --format sarif --output cryptoshift.sarif
python -m cryptoshift scan . --format markdown --output crypto-report.md
python -m cryptoshift scan examples/modern-project --fail-on high
```

The baseline vulnerable fixture produces this terminal summary excerpt.

```text
Files scanned: 5 | Files skipped: 1 | Directories skipped: 0 | Scan errors: 0
Findings: 23 total, 23 displayed
By severity: CRITICAL 1, HIGH 8, MEDIUM 1, LOW 2, INFO 11
```

The critical finding is a JWT decode call that explicitly disables signature verification. The EC leaf and RSA CA in the same fixture demonstrate why a certificate's subject key and issuer signature need separate findings.

## Scanner architecture and scope

```mermaid
flowchart LR
    A[Authorized directory] --> B[Guarded discovery and bounded reads]
    B --> C[Python AST and source patterns]
    B --> D[Configuration and manifests]
    B --> E[Public artifact inspection]
    C --> F[Rules and profile]
    D --> F
    E --> F
    B --> G[Coverage diagnostics]
    F --> H[Ordered findings and fingerprints]
    G --> I[Terminal, JSON, Markdown, SARIF]
    H --> I
```

Python analysis resolves imports and simple local bindings. Bounded API patterns cover JavaScript, TypeScript, Java, Go, C/C++, C#, Rust, PHP, shell and PowerShell. The scanner also examines Dockerfiles, JSON, YAML, TOML, XML, INI, OpenSSL, Apache, Nginx, OpenSSH, Compose, Kubernetes and Terraform settings. Public PEM/DER certificates and keys, OpenSSH public keys and eight manifest families have dedicated handling.

| Profile | Interpretation |
| --- | --- |
| `baseline` (default) | Identifies conventional risks such as RSA below 2048 bits, enabled TLS 1.0, legacy ciphers and disabled JWT verification. RSA-2048 is a migration inventory item. |
| `rsa-emergency` | Models **hypothetical loss of trust in RSA**. RSA-dependent operations, enabled authentication settings and decoded RSA artifacts receive greater priority. |
| `pqc-readiness` | Identifies classical public-key dependencies, standardized PQ schemes, hybrid exchange and historical implementations. Review items call for independent deployment and rollout evidence. |

Use the rule ID, evidence type, confidence and local code context to triage a finding. A disabled SSH selector, a manifest declaration and a decoded public key support different conclusions. Review skip reasons before treating a clean result as sufficient coverage. In CI, exit code 2 takes precedence over a policy failure. The included workflow gates the modern fixture and checks the intentionally vulnerable fixture through explicit test expectations.

Read the [scanner guide and CI examples](docs/scanner.md), [rule catalog](docs/rules.md), [threat model](docs/threat-model.md) and [release history](CHANGELOG.md).

## Migration lab quick start

Python 3.11+ is the intended range. Local v0.2.0 validation used Python 3.14.5 on Windows and Python 3.12.3 on Ubuntu WSL. OpenSSL **3.5+** on PATH is required for the TLS and ML-DSA exercises. Run from the repository root in an isolated development environment. The TLS exercise opens only an ephemeral loopback port.

```bash
python -m venv .venv
# Linux/macOS:
source .venv/bin/activate
# Windows PowerShell: .venv\Scripts\Activate.ps1
python -m pip install -r requirements-dev.txt
python -m cryptoshift audit examples/legacy.json
python -m cryptoshift rotate
python -m cryptoshift tls
python -m cryptoshift sign
python -m pytest -q
```

The TLS and signature commands fail if their backend is unavailable; they never silently fall back to classical crypto. Tests skip those two integrations if the OpenSSL hybrid group is unavailable. A skipped test is not a security pass. Use a trusted, supported OpenSSL installation and review dependency advisories before running. The requirements pin direct dependencies for this prototype only; they are not a complete hash-locked dependency graph.

## Exercises

| Command | Actual behavior | Limits |
| --- | --- | --- |
| `rotate` | Generates RSA-2048 and Ed25519, signs PS256 and EdDSA JWTs, simulates overlap and strict cutover, rejects retired key, reciphers a synthetic RSA-OAEP-wrapped AES-256-GCM record under a fresh AES key | In-memory only; no persistent storage, distributed revocation, KMS or actual SSH changes |
| `tls` | Creates ephemeral ECDSA root and leaf, validates hostname and trust, requires TLS 1.3 and X25519MLKEM768 on both endpoints, checks actual negotiated group | Local demonstration, classical authentication, no external CA, no production network scan |
| `sign` | Generates ML-DSA-65 keys, verifies synthetic release manifest, rejects changed manifest | Not a secure update distribution protocol or root-of-trust migration |
| `audit examples/legacy.json` | Evaluates declared inventory against an illustrative emergency/readiness policy | Not automatic discovery or security attestation; unknown remains unknown |
| `certs chain.pem` | Reads provided public PEM certificates and flags RSA public keys and RSA signature OIDs | No path building or verification; include root explicitly; inspect all deployed paths |
| `ssh-key identity.pub` | Reads one OpenSSH public key and identifies its algorithm | No authorized_keys/known_hosts edits; not a server configuration audit |

Do not provide private keys or sensitive inventory. Public certificates may still reveal infrastructure names; review output before sharing.

### Example evidence (actual local run)

```text
Protocol version: TLSv1.3
Ciphersuite: TLS_AES_256_GCM_SHA384
Signature type: ecdsa_secp256r1_sha256
Verification: OK
Verified peername: localhost
Negotiated TLS1.3 group: X25519MLKEM768
```

The hybrid TLS group is implemented by OpenSSL. The lab does not combine X25519 and ML-KEM secrets manually. Hybrid exchange does not make the ECDSA certificate quantum resistant. Ed25519 and ECDSA are classical algorithms, not substitutes for post-quantum signatures. AES-GCM confidentiality depends on key management, nonce uniqueness and authentication; AES alone cannot protect an already exposed data key.

## Migration playbook

1. Inventory algorithms, key IDs, owners, trust anchors, data lifetime, clients, certificates, update verifiers and dependencies. Distinguish key agreement from signatures and bulk encryption.
2. **Planned rotation:** provision independently trusted new keys; stage verifiers; test clients; switch signers; expire or revoke old credentials; remove the old key; test failure paths. The overlap in `rotate` is deliberately a planned-rotation example only.
3. **Suspected compromise:** initiate incident response. Do not trust a new key solely because a potentially compromised RSA key signed it. Establish a separate trusted distribution path; remove compromised trust, revoke sessions/tokens, rotate exposed secrets, and investigate historical traffic. Availability trade-offs require an incident owner. Do not roll back to a compromised algorithm.
4. SSH: replace both user and host RSA credentials after verifying independent host fingerprints and authorization. Example for a new, unused path on an authorized lab host: `ssh-keygen -t ed25519 -a 64 -f ./lab_ed25519`. Use a strong passphrase; never overwrite a real key. OpenSSH hybrid KEX `mlkem768x25519-sha256` is separate from the signature algorithm. Validate actual client/server configuration, authentication and recovery access before retirement. No SSH executable or daemon is invoked by this repo.
5. TLS: prefer TLS 1.3 and a validated non-RSA chain under this emergency profile; use actual negotiated hybrid groups where supported. Inspect intermediate and trust anchor keys, not just the leaf. Avoid 0-RTT for replay-sensitive operations. Production must use appropriate trusted CAs and hostname validation.
6. JWT: locally allowlist algorithm, key and issuer; validate audience, expiry and not-before; reject unknown `kid`; never trust a URL or key in the token. Use short TTLs, independent key distribution and revocation. EdDSA remains classical. This demo is not a general-purpose JWT service or a replay defense.
7. Software updates: adopt a reviewed framework with offline trust roots, threshold/independent authorization as appropriate, signed metadata, freshness and rollback protection. ML-DSA-65 exercise demonstrates a signature only; do not trust an RSA-only update to establish new trust after compromise.
8. Secrets and encrypted mail: rotate passwords/API keys and other exposed secrets, revoke sessions, re-encrypt affected records with fresh data keys and approved KMS/HSM wrapping. Historical captures are not erased by re-encryption. Avoid sensitive RSA-encrypted email under emergency policy; assess approved E2EE channels such as Signal, identity verification and endpoints. The repo does not send mail or messages.

## Threat model and tests

Synthetic RSA-compromise policy scenario; no factoring, attack code, live credential acquisition or claim to detect compromise. Test cases cover retired and unknown key IDs, wrong algorithms, unsigned tokens, modified signatures, incorrect JWT claims, ciphertext/context/key tampering, SSH key classification, ECC leaf with RSA issuer signature, actual hybrid TLS and tampered PQ signature.

The lab does not prove all production use cases are safe, test every trust-chain arrangement, implement distributed atomic cutover, guarantee secure memory erasure, or independently validate library implementations. Python cannot guarantee secret zeroization. OpenSSL uses synthetic temporary private files removed on normal exit, not secure deletion. See [SECURITY.md](SECURITY.md).

## Standards and references

- [NIST CSWP 39 upd1 — Crypto Agility](https://csrc.nist.gov/pubs/cswp/39/upd1/considerations-for-achieving-crypto-agility/final)
- [NIST FIPS 203 — ML-KEM](https://csrc.nist.gov/pubs/fips/203/final)
- [NIST FIPS 204 — ML-DSA](https://csrc.nist.gov/pubs/fips/204/final)
- [RFC 8446 — TLS 1.3](https://www.rfc-editor.org/rfc/rfc8446.html)
- [RFC 10024 — Hybrid TLS key agreement](https://www.rfc-editor.org/rfc/rfc10024.html)
- [RFC 8725 — JWT best practices](https://www.rfc-editor.org/rfc/rfc8725.html)
- [OpenSSH post-quantum cryptography](https://www.openssh.org/pq.html)
- [OpenSSL 3.5 SSL configuration](https://docs.openssl.org/3.5/man3/SSL_CONF_cmd/)
- [OpenSSL 3.5 pkeyutl](https://docs.openssl.org/3.5/man1/openssl-pkeyutl/)
- [Signal PQXDH](https://signal.org/docs/specifications/pqxdh/) and [ML-KEM Braid](https://signal.org/docs/specifications/mlkembraid/)

## Contributions and roadmap

For scanner changes, include a minimal synthetic positive case and a nearby negative case. Run `python -m pytest -q` and the two fixture scans before submitting a pull request. Report sensitive defects through the channel in SECURITY.md. Candidate v0.3 work includes stronger cross-file evidence, reviewed finding baselines and a purpose-aware CBOM export.

Security-oriented contributions include reproducible tests, a stricter policy schema, CBOM/CycloneDX export, isolated SSH integration, versioned crypto providers, independently trusted update verification, KMS test adapters and CI across classical/PQ-capable backends. Submit synthetic fixtures. See the [v0.2 security review](docs/security-review-v0.2.md) and [MIT license](LICENSE).
