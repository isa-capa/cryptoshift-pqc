# CryptoShift v0.2.0 security and release review

**Decision — CONDITIONAL GO for release preparation, 2026-11-30.** The Windows directory containment defect and the affected dependency pins have been fixed. The maintainer confirmed the copyright attribution and the license publication blocker is closed. Complete the hosted Windows/Linux CI matrix on the reviewed revision before publishing. macOS remains unverified.

This is an **AI-assisted code and security review** of the local working tree. Independent professional cryptographic auditing and security certification were outside its scope.

## Scope and evidence

The starting point was branch `feature/v0.2-cryptographic-dependency-scanner` at `2732aa2`, with eight tracked files modified and 35 new files. The index had no unresolved merge entries. The baseline commit itself contained conflict markers in its license text. The review covered the tracked diff, untracked scanner and tests, fixtures, schemas, dependencies, documentation, CLI and Actions workflow. The six legacy commands remained in scope for compatibility.

Before changing detector behavior, the review reran the complete original suite on Windows and Ubuntu WSL, measured scanner branches, and ran the three fixture/profile combinations through the CLI. Subsequent checks used 32 separately labeled discovery questions, temporary local files, native filesystem behavior on each OS, schema validation and inspection of the 25 rules. A combined fixture exercises every rule and compares ordering and fingerprints across runs and profiles. [Independent regression suite](../tests/test_security_review.py)

The candidate release files were checked by enumerating tracked and non-ignored untracked files, inspecting public fixtures and searching for actual private-key envelopes, common credential/JWT shapes and conflict markers. No such secrets or generated scan reports were identified among the candidate files. The synthetic certificate bundle contains two public certificates. Ignored local state included the virtual environment, bytecode, test cache and coverage data. Pattern and manual review cannot establish the absence of every possible credential.

## Findings and remedies

Locations below refer to the remediated working tree. Severity describes the pre-fix impact. The dependency finding records upstream exposure separately from reachability in this project.

| ID / severity | Evidence, impact and applied remedy | Source and regression |
| --- | --- | --- |
| FS-01 **HIGH** | On Windows an ordinary rename of an empty synthetic directory succeeded while the scanner held its original attribute-only handle. Windows traversal uses paths beneath pinned ancestors, so changing a parent name undermined the guarantee for reads and exclusive output creation. Directory opens now request list-directory access and deny write/delete sharing. In the repeat test both the ancestor and leaf resisted renaming until the handles closed. | `safeio.py:44–57` and `tests/test_security_review.py:83` |
| DEP-01 **HIGH** | Both runtime pins had published security advisories. One example is the upstream high-severity PyJWT key/algorithm confusion advisory. The scanner parses source without running its JWT verifiers. The legacy lab binds algorithms to trusted keys. A successful attack on either entry point was not established. Updated PyJWT 2.13.0 → 2.15.1, cryptography 46.0.4 → 50.0.2, and pytest 9.0.2 → 9.0.3 for its temporary-directory advisory. Both suites passed with the replacements. | `requirements.txt:2–3`, `requirements-dev.txt:2`; upstream sources below |
| FS-02 **MEDIUM** | Lexical normalization could silently discard an interior component before checking it. A synthetic destination containing an absent directory followed by a parent step previously resolved to an existing parent. Interior parent steps, ambiguous Windows drive-relative names and multi-component child inputs are now refused. Normal leading parent steps remain supported. Discovery checks the opened file's identity against the inspected entry. A benign replacement is rejected at the OS boundary or recorded as incomplete. | `safeio.py:70–101,125–141`, `filesystem.py:85–103`, tests at lines 95, 105 and 119 |
| FS-03 **MEDIUM** | Ignore-file contents previously escaped the total-byte budget, and the aggregate limit was applied after the target file was read. A small synthetic budget confirms ignore and target bytes now share one reservation before each read. Unsuccessful reads consume their reservation. A trailing double-star ignore rule also pruned its parent too early, hiding an explicitly included child. Matching now preserves that child. | `filesystem.py:46–65,78–103`, tests at lines 139 and 256 |
| DET-01 **MEDIUM** | A local Python module, a loop variable or a destructured assignment could be reported as a known JWT implementation, including false critical verification-bypass findings. Node matching could mistake payload or nested fields for algorithm policy, miss multiline options, or ignore a later override. The detectors now account for these bindings and parse bounded top-level call options. Explicitly disabled Python verification no longer contributes a confirmed RSA verification operation. | `python_source.py:78,177`, `source.py:93,111`, `reporting.py:15`, labeled cases and test at line 246 |
| DET-02 **MEDIUM** | An OpenSSL cipher list explicitly removing static RSA could still trip the high gate. Common exact-suite and group removals now account for order, permanent exclusions and explicit re-addition. Protocol bounds retain their own evidence type. The revised inventory also recognizes both MD5 and RSA in a Java signature factory, restricts standardized SLH-DSA variant names and separates SSH CA signing from user authentication. | `settings.py:24,43,71`, `source.py:17`, `identifiers.py:16`, labeled cases |
| ART-01 **MEDIUM** | Ordinary identity public-key filenames were classified as opaque private containers. A DER subject or SSH comment containing PEM-like text could select the wrong decoder. Public identity files now take the public path, empty public-key files are incomplete, and binary DER and textual envelopes have separate dispatch. Certificate signature families use recognized OIDs. Safe evidence retains public algorithm information when names are sensitive. | `artifacts.py:65,98`, `cryptoshift/inspect.py:19`, tests at lines 167, 198, 267 |
| OUT-01 **MEDIUM** | The common fine-grained GitHub token prefix was absent from filename redaction. A token-shaped synthetic filename could disclose its value even though source evidence was sanitized. More recognized filename families are redacted. Legacy public-input commands now return a generic error for unreadable or malformed input. Recursive scan reports retain public fingerprints and ordinary relative filenames. | `models.py:18–32`, `cryptoshift/__main__.py` public-input error handling, test at line 179 |
| REP-01 **LOW** | A full diagnostic sample could omit every material failure. SARIF also embedded filenames in notification message text. Material failures now displace an ordinary skip in the sample and SARIF stores the path in an encoded physical location. A late depth failure after 205 ordinary skips retains an actionable notification. | `models.py:89`, `reporting.py:50`, test at line 149 |
| PARSE-01 **LOW** | Quote matching was line-local and could rescan unterminated string suffixes. Text inside a multiline tutorial could produce a false operation. A forward lexer maintains quote/comment state. JWT expression inspection has a bounded window and work budget. Configuration directive splitting now bounds the value explicitly. A near-limit inert template and malformed nested inputs exercise these paths. | `source.py:40,111`, `settings.py` directive parser, test at line 207 |
| LIC-01 **Publication blocker, closed** | `LICENSE` contained competing 2026 notices for “CryptoShift contributors” and “Isa” from the two parents of the baseline merge. The maintainer explicitly confirmed **Isa** during this review. The resulting license has Git blob `a44b06c9764a89269de544f01d2e5961584ed28c`, exactly matching `982a52d:LICENSE`. | `LICENSE:3`; Git object comparison |

The upstream advisories cover several distinct APIs and conditions. In particular, certificate path verification and PKCS#7 decryption are outside the static scanner's data path. The replacement pins had zero non-withdrawn advisory records in the PyPI version metadata checked on the review date. Advisory records can change. [PyJWT maintainer advisory](https://github.com/jpadilla/pyjwt/security/advisories/GHSA-r6x4-923q-g947) · [pyca verifier advisory](https://github.com/pyca/cryptography/security/advisories/GHSA-m2h6-j472-rp4c) · [pyca decryption advisory](https://github.com/pyca/cryptography/security/advisories/GHSA-g6cj-pr64-35w5) · [pytest advisory](https://github.com/advisories/GHSA-6w46-j5rx-g56g)

## Detection accuracy and cryptographic review

Each of the 32 cases asks whether the scanner emits one preassigned observation. A label can include a rule ID, algorithm and severity. Incidental findings outside that question do not contribute to the score. There are 13 positive and 19 negative labels. The same cases were scored before and after detector remediation.

| Detector revision | True positives | False positives | False negatives | True negatives | Precision | Recall |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| Submitted implementation | 9 | 10 | 4 | 9 | 47.37% | 69.23% |
| Reviewed implementation | 13 | 0 | 0 | 19 | 100% | 100% |

Precision is TP/(TP+FP). Recall is TP/(TP+FN). The corpus targets suspected failure modes and was reused during repair. Its final score is a regression result. It cannot estimate accuracy on arbitrary repositories or capture every incidental false positive. Certificates, SSH key decoding, filesystem behavior and confidentiality were evaluated separately.

| Rules reviewed | Interpretation checked |
| --- | --- |
| CS-001–004, CS-025 | RSA imports and factories are declarations or selections. Key size, encryption, transport, signing and verification are distinct. RSA-2048 generation remains low under baseline. The emergency profile models a hypothetical loss of trust. Unresolved PKCS#1 v1.5 padding does not establish its use. |
| CS-005–009 | Explicit JWT algorithms, bypasses, expiration controls, mixed families and unverifiable local allowlists have distinct evidence. HMAC is an inventory family. An unresolved allowlist is a review item. |
| CS-010–014 | A security-sensitive MD5 signature and an explicitly non-security checksum have different priorities. Legacy ciphers, ECB, embedded key bytes and locally static IVs have separate observations. Static IV evidence cannot establish how many times a runtime key was used. |
| CS-015–018 | SSH key format and negotiated signature are independent. Local additions, removals and prepends were checked. ECDHE-RSA indicates RSA authentication with ephemeral exchange. TLS 1.3 configuration establishes neither the peer certificate algorithm nor the negotiated session. |
| CS-019–021 | Public subject key and issuer signature are decoded independently, including an ECC leaf signed by RSA. Duplicate certificates are deduplicated within a file. Private envelopes are classified by metadata. |
| CS-022–024 | Package declarations stay outside confirmed usage. Classical Ed25519, ECDSA and X25519 retain classical status. Hybrid exchange, standardized PQ identifiers, historical names and insufficient rollout evidence are distinct. Recommendations use ML-KEM for key establishment and ML-DSA for signing. |

The standards were checked against the issuing sources. FIPS 203/204/205 describe different primitives. The TLS and SSH RFCs identify protocol semantics, and the JOSE RFCs explain identifiers and verifier policy. Severity assignments and rollout priorities are local policy decisions. [FIPS 203](https://csrc.nist.gov/pubs/fips/203/final) · [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) · [FIPS 205](https://csrc.nist.gov/pubs/fips/205/final) · [RFC 8017](https://www.rfc-editor.org/rfc/rfc8017) · [RFC 8032](https://www.rfc-editor.org/rfc/rfc8032) · [RFC 8332](https://www.rfc-editor.org/rfc/rfc8332) · [RFC 8446](https://www.rfc-editor.org/rfc/rfc8446) · [RFC 10024](https://www.rfc-editor.org/rfc/rfc10024.html) · [RFC 7518](https://www.rfc-editor.org/rfc/rfc7518) · [RFC 8725](https://www.rfc-editor.org/rfc/rfc8725) · [RFC 9864](https://www.rfc-editor.org/rfc/rfc9864)

Transition and storage references provide guidance on key lifetimes, algorithms and storage. The actual OpenSSH and OpenSSL directive semantics matter when interpreting selections. [NIST SP 800-131A Rev. 2](https://csrc.nist.gov/pubs/sp/800/131/a/r2/final) · [NIST SP 800-57 Part 1 Rev. 5](https://csrc.nist.gov/pubs/sp/800/57/pt1/r5/final) · [OpenSSH directives](https://man.openbsd.org/sshd_config) · [OpenSSL cipher selectors](https://docs.openssl.org/3.5/man1/openssl-ciphers/) · [OWASP storage](https://cheatsheetseries.owasp.org/cheatsheets/Cryptographic_Storage_Cheat_Sheet.html) · [OWASP key management](https://cheatsheetseries.owasp.org/cheatsheets/Key_Management_Cheat_Sheet.html)

## Measured results

| Environment | Submitted suite | Submitted branch coverage | Final suite | Final scanner branch coverage |
| --- | --- | ---: | --- | ---: |
| Windows 11 build 26200, Python 3.14.5, OpenSSL CLI 3.5.4 | 97 passed, 3 skipped | 537/568 (94.54%) | **143 passed, 3 skipped** | **623/662 (94.11%)** |
| Ubuntu WSL2, Linux 6.6.87.2, Python 3.12.3, OpenSSL CLI 3.0.13 | 97 passed, 3 skipped | 535/568 (94.19%) | **141 passed, 5 skipped** | **620/662 (93.66%)** |

Both final runs used pytest 9.0.3, coverage.py 7.13.1, jsonschema 4.25.1, cryptography 50.0.2 and PyJWT 2.15.1. Both cryptography wheels reported OpenSSL 4.0.3 internally. The legacy PQ demonstrations use the separately installed OpenSSL CLI. All 13 v0.1 tests passed on Windows. The final suite contains 146 collected cases. One existing Java expectation now requires the additional RSA observation while preserving its original MD5 and AES-ECB assertions.

**Exact skip reasons.** Windows skipped `symlink creation unavailable for this account`, `POSIX descriptor-relative traversal` and `POSIX special files`. Ubuntu skipped `OpenSSL hybrid group not available`, `OpenSSL 3.5+ backend required`, `Windows junction`, `Windows directory sharing semantics` and `Windows path namespace`. Linux exercised symlinks, file substitution and FIFOs. Windows exercised junctions, directory sharing and local path checks. Neither hosted Actions nor macOS was executed during this review.

| Fixture and policy | Files scanned | Findings | Critical | High | Medium | Low | Info |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| vulnerable-project, baseline | 5 | 23 | 1 | 8 | 1 | 2 | 11 |
| vulnerable-project, rsa-emergency | 5 | 23 | 1 | 14 | 1 | 1 | 6 |
| modern-project, pqc-readiness | 4 | 11 | 0 | 0 | 4 | 1 | 6 |

Both OSes reproduced all three distributions before and after remediation, with zero scan errors. The expanded Windows working tree produced 65 findings across 41 supported files. Native JSON and SARIF had identical ordered fingerprints, empty stderr and successful schema validation. The count includes 19 findings under tests. These working-tree totals depend on which files are present.

The modern high gate returned 0. The vulnerable fixture returned 1 with a high gate and a critical-only display. Missing input returned 2 with machine-readable incomplete coverage. Creating a report returned 0 and a second write to that destination returned 2. The official SARIF schema download matched the vendored bytes, SHA-256 `c3b4bb2d6093897483348925aaa73af03b3e3f4bd4ca38cef26dcb4212a2682e`. [OASIS SARIF schema](https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json) · [Native report schema](scan-report.schema.json)

To repeat the measurements, install `requirements-dev.txt` into an isolated environment and run from a trusted checkout.

```sh
python -m coverage run --branch --source=cryptoshift.scanner -m pytest -q -rs -p no:cacheprovider
python -m coverage json -o .coverage.review.json
python -m pytest -q tests/test_security_review.py
python -m cryptoshift scan examples/vulnerable-project --profile baseline
python -m cryptoshift scan examples/vulnerable-project --profile rsa-emergency
python -m cryptoshift scan examples/modern-project --profile pqc-readiness
```

## CI, residual risks and release conditions

- The workflow uses `push` and unprivileged `pull_request`, read-only contents permission, and checkout with credential persistence disabled. It uploads no reports. The checkout and setup-python pins match the upstream release commits. The scanner matrix now discovers future scanner test modules and prints skip reasons. Python 3.11 and 3.14 on the actual hosted images still require a run. [Workflow](../.github/workflows/tests.yml) · [Checkout commit](https://github.com/actions/checkout/commit/11bd71901bbe5b1630ceea73d27597364c9af683) · [Setup Python commit](https://github.com/actions/setup-python/commit/a26af69be951a213d495a4c3e4e4022e16d87065)
- Development-only coverage and JSON Schema validation justify the two additions. All five direct requirements are pinned. Windows `pip check` passed and 1,365 recorded file hashes across 17 installed distributions matched local installation metadata. Transitive versions and wheel hashes remain unlocked in CI. Matching a locally installed RECORD cannot establish upstream provenance.
- Synthetic tests checked private envelopes, an encrypted private key, token-shaped filenames, JWT-like values, certificate names, unsafe path characters, exception text and all four output formats. Existing guards intercepted Python network/process/private-key-decoder entry points and compared target content and modification times. These tests cover ordinary scanner operation. They are not a kernel-level network trace. Public fingerprints, ordinary filenames and manually embedded secrets without recognizable filename shapes remain sensitive report metadata.
- Filesystem evidence applies to the tested NTFS and Linux paths and ordinary OS access controls. Hard-link checks observe current link counts. Metadata sampling cannot establish an atomic snapshot or detect every in-place rewrite. Remote mounts, unusual filesystems, privileged mutation and stalled I/O need separate controls. Use an authorized read-only snapshot for concurrently hostile input. A failed output write can leave a partial new file.
- Resource guards and bounded parser tests cover specific failure modes. There is no universal CPU or memory bound for native decoders, filesystem drivers or all future parser versions. A malformed record can interrupt the rest of that file and makes coverage incomplete.
- Detection remains heuristic. Unresolved wrappers, dynamically assembled options, multiline syntax outside supported windows, target-specific cipher aliases and effective server settings require human review. Neither trust-chain validation nor live TLS/SSH negotiation is part of a repository scan.

**Outstanding release condition:** record the hosted matrix results on the revision selected for publication. macOS support remains an explicit validation gap. The local review has no open HIGH or CRITICAL finding and the confirmed license attribution is present in the working tree.
