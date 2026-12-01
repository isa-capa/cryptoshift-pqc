# Detection rules

Rule IDs and finding fingerprints serve different purposes. A rule identifies a class of observations across projects. A fingerprint identifies one observation in a file. The table gives default baseline severity and confidence. Literal sizes, cryptographic purpose, configuration state, detection method and profile can change a finding's classification. Run `python -m cryptoshift rules` for the installed catalog.

| ID | Signal and file context | Severity / confidence |
| --- | --- | --- |
| CS-001 | RSA module import, language dependency reference or JCA key factory selection | INFO / HIGH |
| CS-002 | RSA key generation API or OpenSSL command, with literal key length when recognized | LOW / HIGH |
| CS-003 | RSA encryption, decryption, key transport or OAEP selection in source | LOW / HIGH |
| CS-004 | RSA signing, verification or signature scheme selection in source | LOW / HIGH |
| CS-005 | Explicit JWT signing, verification or configured JOSE algorithm | INFO / HIGH |
| CS-006 | Recognized Python JWT decode call with literal signature verification bypass | CRITICAL / HIGH |
| CS-007 | Decode-only API or verifier without a locally visible literal algorithm allowlist | MEDIUM / LOW |
| CS-008 | Verification selects an algorithm from an unverified header or mixes HMAC and public-key families | HIGH / HIGH |
| CS-009 | Recognized verification call disables expiration checks | HIGH / HIGH |
| CS-010 | MD5 or SHA-1 hash API, explicit signature context or certificate signature digest | MEDIUM / MEDIUM |
| CS-011 | DES, 3DES, RC4 or DSA API or explicit selection | HIGH / HIGH |
| CS-012 | AES-ECB mode in a recognized cipher call or setting | HIGH / HIGH |
| CS-013 | A recognized AES constructor receives literal key bytes of a valid length | HIGH / HIGH |
| CS-014 | A recognized IV/nonce argument receives literal bytes, directly or through a local binding | HIGH / HIGH |
| CS-015 | SSH host/user authentication algorithm directive or conventional RSA key filename | INFO / HIGH |
| CS-016 | Parsed OpenSSH public key, or separately labeled legacy DSA format metadata | INFO / HIGH |
| CS-017 | Local TLS protocol directive, minimum or maximum version | INFO / HIGH |
| CS-018 | Cipher setting explicitly selects static RSA transport, RSA authentication or ECDSA authentication | INFO / HIGH |
| CS-019 | Decoded standalone public key or certificate subject key with available size and public fingerprint | INFO / HIGH |
| CS-020 | Signature on a supplied certificate, classified independently of its public key using the algorithm OID | INFO / HIGH |
| CS-021 | Private PEM envelope, opaque key container filename or unrecognized binary key artifact | MEDIUM / MEDIUM |
| CS-022 | A recognized direct cryptographic library declaration in a dependency manifest | INFO / HIGH |
| CS-023 | Classical, symmetric, hybrid, historical or standardized PQ identifier in a recognized selection context | INFO / MEDIUM |
| CS-024 | Readiness profile requires independent evidence of migration and trust rollover for observed public-key components | LOW / LOW |
| CS-025 | RSA PKCS#1 v1.5 padding constructor whose consuming operation is unresolved | LOW / MEDIUM |

### RSA, certificate and SSH dependencies

Known sub-2048-bit RSA keys are high priority. Ordinary RSA-2048/3072/4096, OAEP and PSS are inventory or planning findings at baseline. PKCS#1 v1.5 encryption warrants separate review from signatures. The scanner uses directly visible consumer calls where available. An RSA subject and an RSA issuer signature are independent observations. For a CA, examine the entire supplied chain, distribute independently trusted replacement anchors and test rollover. SSH key format and negotiated signature are independent. OpenSSH list prefixes `+`, `-` and `^` indicate append, removal and prepend. A removed SHA-1 option stays informational. Review wildcard and host-specific policy manually. [PKCS #1](https://www.rfc-editor.org/rfc/rfc8017) · [RSA SHA-2 in SSH](https://www.rfc-editor.org/rfc/rfc8332) · [OpenSSH server configuration](https://man.openbsd.org/sshd_config).

### Verification, hashes and symmetric encryption

JWT rules recognize RS, PS, ES and HS with 256/384/512 identifiers, EdDSA, Ed25519, Ed448 and `none`. A local allowlist can come from trusted code elsewhere. Review low-confidence findings against that code. Keep issuer, key type, algorithm, audience and expiry bound to the verifier policy. Check library support for fully specified identifiers before transition. MD5 or SHA-1 in signatures receives high priority. Explicit Python non-security checksums receive informational priority. AES-CBC alone produces no weak-mode conclusion. A literal nonce establishes static input at that call site. Demonstrating repeated runtime encryption requires additional evidence. [JWT best practices](https://www.rfc-editor.org/rfc/rfc8725) · [JSON Web Algorithms](https://www.rfc-editor.org/rfc/rfc7518) · [Fully specified JOSE algorithms](https://www.rfc-editor.org/rfc/rfc9864.html) · [OWASP cryptographic storage](https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html).

### TLS and post-quantum migration

Enabled TLS 1.0/1.1 and static RSA transport receive high priority. TLS 1.2 is inventoried with its cipher context. ECDHE-RSA selects ephemeral key establishment with RSA authentication. A TLS 1.3 protocol setting alone says nothing about which certificate was used. Evaluate hybrid X25519MLKEM768 for supported key establishment. Evaluate ML-DSA or SLH-DSA for signatures, including verifier compatibility and independently trusted software update roots. Classical Ed25519 or ECDSA may support an interim authentication migration. Historical Kyber and Dilithium names retain a separate classification. [TLS 1.3](https://www.rfc-editor.org/rfc/rfc8446) · [OpenSSL cipher selectors](https://docs.openssl.org/3.5/man1/openssl-ciphers/) · [EdDSA](https://www.rfc-editor.org/rfc/rfc8032) · [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) · [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) · [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final).

### Applying recommendations

Risk levels, confidence and migration suggestions are CryptoShift policy decisions. The cited sources define algorithms, protocol behavior or key management guidance. Apply the requirements of the actual environment, including client compatibility, data lifetime, verifier rollout and trusted key distribution. A library declaration identifies a consumer to investigate. It carries no inferred CVE or resolved version. [NIST transition guidance](https://csrc.nist.gov/pubs/sp/800/131/a/r2/final) · [NIST key management](https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final) · [OWASP key management](https://cheatsheetseries.owasp.org/cheatsheets/Key_Management_Cheat_Sheet.html).
