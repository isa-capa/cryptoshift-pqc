# Using the dependency scanner

Run the installed `cryptoshift` console command from a trusted working directory, or use `python -m cryptoshift` from a trusted checkout. Pass a local directory you are authorized to inspect. Invoke a trusted interpreter with `-B` if its own checkout must also stay free of Python bytecode caches. The scanner reads inputs locally. Reporting to a file requires an explicit new destination.

```sh
python -m cryptoshift scan .
python -m cryptoshift scan ../service --profile baseline
python -m cryptoshift scan ../service --profile rsa-emergency --severity high
python -m cryptoshift scan ../service --profile pqc-readiness --confidence medium
python -m cryptoshift scan ../service --exclude tests --exclude 'fixtures/**'
python -m cryptoshift scan ../service --max-file-size 5242880 --max-files 20000 --max-depth 40 --verbose
python -m cryptoshift scan ../service --format json
python -m cryptoshift scan ../service --format markdown --output crypto-report.md
python -m cryptoshift scan ../service --format sarif --output cryptoshift.sarif
python -m cryptoshift rules
python -m cryptoshift --version
```

PowerShell accepts the same switches. Use `.\.venv\Scripts\python.exe` without activation. For machine-readable files use `--output` so the scanner controls UTF-8 encoding and exclusive creation. Output parents must exist. An existing report or source file is refused. Choose a fresh filename for each run.

## Interpreting results

| Question | Evidence to inspect |
| --- | --- |
| Where is RSA actually required? | Follow a key-generation or operation finding to its local consumer. A manifest declaration only establishes that the project declares a library. A decoded certificate establishes both a subject key and an issuer signature in that artifact. |
| Is this configuration active? | Inspect the local directive, modifiers, version bounds and deployment overrides. An SSH RSA public key can authenticate using RSA SHA-2. A TLS cipher selector with ECDHE and RSA indicates ephemeral exchange and RSA authentication. TLS 1.3 leaves certificate authentication choices open. |
| Does an alert warrant a gate failure? | Review conventional risks under baseline and identify whether the source is production, a negative test or a demonstration. Match a policy to your purpose and choose a failure threshold. |
| What can migrate to PQC? | Separate signatures, key establishment and bulk encryption. Inventory owners and independently trusted rollout mechanisms. Classical Ed25519, ECDSA and X25519 remain in the readiness inventory. A hybrid or standardized identifier is evidence to investigate. |

Baseline gives low priority to ordinary RSA generation at 2048 bits and above and high priority to shorter keys. The hypothetical emergency profile raises RSA-dependent operations and public artifacts while keeping declarations and locally disabled selectors distinct. Readiness raises the priority of active classical public-key evidence and adds a low-confidence review item for independent deployment and rollover evidence. AES-CBC, RSA-OAEP, RSA-PSS and HMAC JWT identifiers each require context.

Severity expresses policy priority. Confidence describes how firmly the syntax or decoder establishes the reported observation. Evidence types include declaration, algorithm selection, operation, public artifact, format metadata, configuration and review. Enabled and disabled configuration refer to the local entry. Language patterns can have medium confidence even when they resemble an operation.

## Discovery and coverage

Inputs include Python, JS/TS and their common variants, Java, Go, C/C++, C#, Rust, PHP, shell and PowerShell. Declarative inputs include JSON, YAML, TOML, XML, INI, OpenSSL, Apache, Nginx, SSH, Docker, Compose, Kubernetes and Terraform. Text uses UTF-8, optionally with a BOM. Python uses an AST with simple local binding resolution. Other source languages use bounded API patterns. JSON, TOML and XML get structural analysis. YAML, Docker and several configuration formats get line-local analysis.

Artifact inputs include `.pem`, `.der`, `.cer`, `.crt`, `.pub`, `.spki`, `authorized_keys`, and common private container filenames. A supplied PEM bundle is processed envelope by envelope. Public keys, signer OIDs, sizes, validity status, basic constraints and public fingerprints are inventoried when available. Certificate validity uses the scan date. Ed25519, Ed448 and X25519 standalone key sizes describe encoded public key bits. Subjects and issuers are available through the explicit `certs` command and omitted from recursive reports. A DER file that fails both public decoders requires review. The direct dependency families are requirements, pyproject, npm, Go modules, Cargo, Maven, Gradle and .NET.

| Limit | Default | Maximum or behavior |
| --- | ---: | --- |
| File bytes | 1 MiB | 16 MiB via `--max-file-size` |
| Eligible files | 10,000 | 100,000 via `--max-files` |
| Directory depth | 32 | 64 via `--max-depth`. Zero scans the root level. |
| Directory entries | Greater of 1,024 or four times the file limit | A directory exceeding the remaining budget is pruned as a unit to keep results deterministic. |
| Total read budget / distinct findings | 256 MiB / 20,000 | Reserves the advertised size before reading, including ignore files and unsuccessful reads. Empty files reserve one byte. Exhaustion stops the scan with incomplete coverage. |
| Text and parser budgets | 16,384 characters per line, 128 JSON nesting levels, 256 PEM envelopes per file | Python has a 120,000-token limit and a 600-token expression-segment guard. SSH records are capped at 16,384 characters. |
| Ignore rules | 32 KiB per ignore file, 256 inherited rules, 256 characters per pattern | An unreadable or over-budget ignore file leaves the directory incomplete. |

Git metadata, virtual environments, dependency trees, caches, build output, `.cryptoshift-reports/` and SARIF files are excluded. Native JSON reports with the generated envelope are recognized within the read limit. Markdown and plain text report extensions are outside the supported inputs. Prefer `.cryptoshift-reports/` for large reports. User exclusions and ignored directories are pruned before descent.

Nested UTF-8 `.gitignore` files are interpreted in order. Supported constructs include comments, basename patterns, leading-slash anchors, directory-only trailing slashes, component globs, `**` components and last-match `!` negation. Patterns use case-sensitive matching on every OS. An excluded parent must first be re-included. Git index state, global excludes, `.git/info/exclude`, escaped metacharacters, Git-specific trailing-space rules and platform-specific case folding are outside this subset. Tracked files matching a pattern are skipped too. Use the same syntax for root-relative `--exclude` arguments.

Counts distinguish skipped files from pruned directories. Descendants of pruned directories have unknown counts. Unsupported types, redirections and deliberate exclusions narrow the declared scope. Read errors, parser failures and exhausted resource budgets make coverage incomplete. A partially parsed bundle can still contribute findings. Counts include all recorded skip reasons, with a sample of up to 200 diagnostic paths. `--verbose` writes the sample to stderr.

## Reports, fingerprints and CI

The native JSON schema identifier is `cryptoshift.scan/1`. The top level contains the scanner version, project basename, profile, display filters, unfiltered summary, diagnostics, recommended actions and selected findings. Locations use relative paths and optional one-based lines and columns. Unknown positions are null. Control characters and literal percent signs in display paths use percent encoding. Stable SHA-256 fingerprints describe a rule, relative path, source location and static evidence. Reordering independent files, filtering the view and switching policy preserve fingerprints. Moving source lines can change them. See the [JSON Schema](scan-report.schema.json).

Summary counts describe observations. High-confidence cryptographic operations, enabled configurations and public artifacts count as confirmed static dependencies. Verification bypasses, key-management controls and review items have their own findings. Declarations, selections and uncertain observations identify potential dependencies. Migration counts describe candidate findings by purpose and algorithm.

Leading parent steps such as `../service` are supported. Choose an unambiguous path for the target and report. Interior parent steps such as `component/../other` and Windows drive-relative paths are rejected before normalization. If a discovered entry changes identity before opening, the scan records a coverage error. Material errors receive priority in the bounded diagnostic sample.

Node JWT analysis inspects the third argument of a recognized call, across line breaks within a 1,024-character argument window. Computed or partially dynamic allowlists can require review. TLS cipher analysis handles explicit suites and common RSA/ECDSA group selectors with local exclusion and re-addition. Library defaults, intersections and complete OpenSSL selector expansion require separate verification.

SARIF 2.1.0 uses relative percent-encoded artifact URIs, rule descriptions, result levels, region information when known, invocation status and `partialFingerprints`. The test suite validates both complete and incomplete reports against an offline copy of the OASIS schema. High and critical map to error, medium to warning, and low and informational to note. See the [OASIS schema](https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json).

| Exit | Meaning |
| ---: | --- |
| 0 | Complete within the selected scope, with no matching failure threshold. Findings by themselves allow success. |
| 1 | At least one finding meets or exceeds `--fail-on`. |
| 2 | Invalid input, a failed report write, a scanner error or material coverage loss. This takes precedence over exit 1. |

Display filters apply minimum severity and confidence to visible findings. The gate evaluates every finding before display filters. A CI gate for an authorized service checkout can run from a separate trusted scanner checkout.

```sh
python -m cryptoshift scan ../service --profile baseline --fail-on high --format sarif --output service.sarif
```

The project CI uses read-only repository permissions. It validates intentionally vulnerable examples with known expectations and applies the high-severity gate to the modern fixture. Reports stay on the runner.

**Optional GitHub code scanning.** A maintainer can explicitly enable a separate upload job for reviewed output. Check repository eligibility and Code Security settings, verify the report paths relative to the repository being analyzed, grant that job `security-events: write` and only the read permissions required by the chosen action and repository visibility. Pin the official CodeQL upload action to a verified full commit SHA and supply the SARIF path. Keep privileged upload jobs away from untrusted PR execution. See [GitHub's SARIF upload prerequisites and examples](https://docs.github.com/en/code-security/how-tos/find-and-fix-code-vulnerabilities/integrate-with-existing-tools/upload-sarif-file).
