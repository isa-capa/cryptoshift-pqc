# Scanner threat model

## Assets and boundaries

The operator authorizes one local directory. Its filenames, ignore rules, code, manifests, public keys, certificates, embedded strings and configuration may be adversarial. The trusted computing base includes the scanner checkout, interpreter, dependencies, operating system, filesystem driver and the operator's choice of report destination. Install and launch from trusted code. Python module lookup and startup customization occur before a target can be inspected.

Protect target integrity, the confidentiality of embedded material, report integrity and the availability of the scanning host. A report can reveal relative filenames, algorithms, certificate fingerprints and migration priorities. Its audience and retention are operator decisions.

## Input and filesystem controls

- Discovery pins directory identities. POSIX opens entries relative to directory descriptors with no-follow flags, checks the opened file type and link count and uses nonblocking input opens. Device boundaries are checked inside the scan root. Linux also compares mount IDs when procfs supplies them.
- Windows opens each directory ancestor with list-directory access so write/delete sharing restrictions apply. Handles are opened with the reparse-point flag and checked for the expected type. Ordinary rename attempts against pinned ancestors are covered by a Windows regression test. Junctions, UNC paths, mapped network drives, device names and alternate data streams are excluded. Ancestors must allow guarded opens. Restrictive sandbox ACLs or incompatible sharing modes can produce an incomplete scan.
- Symlinks, special files, multiply linked regular files and unsafe destinations receive explicit handling. Reports are created exclusively, under guarded parent directories. An I/O failure can leave a partial new report. Treat a nonzero write status as invalid output.
- Input reads compare discovery and handle identity, size, modification time and final link count where applicable. These checks detect common changes. They cannot reconstruct a file's former hard-link names or guarantee an atomic snapshot against concurrent in-place writers.
- Discovery, reads, expression analysis, certificate bundles, accumulated findings and diagnostics have explicit budgets. Parser errors produce bounded reason codes. A malformed artifact can stop analysis of subsequent records in that file. See [resource limits](scanner.md).
- Python inputs go through tokenization and AST inspection. Other source formats use lexical analysis. XML parsing rejects DTD and entity declarations. YAML uses bounded directive matching. Archives, package managers, repositories' build scripts and remote includes are outside the analysis path.

## Protecting secrets

Findings contain allowlisted algorithm names, sizes, rule descriptions and derived public metadata. Source lines, PEM bodies, SSH comments, private keys, JWT strings, signing secrets, credentials and exception text are excluded from evidence. Private PEM envelopes are classified by their labels. Ambiguous binary containers are examined only through public-object decoders or filename metadata. No private key decoder, external cryptographic command, telemetry or network client is part of static scanning.

Control characters, bidirectional controls and line separators in paths are encoded for display. Common token-shaped filename components are redacted. Markdown escapes untrusted fields and SARIF uses encoded relative URIs. Arbitrary sensitive words in normal filenames cannot be reliably distinguished from ordinary path names. Review reports before sharing. Bounded file buffers can contain sensitive bytes in process memory. Python and the OS provide no secure-zeroization guarantee.

## Residual risk and non-goals

- Authorization, trustworthy mount configuration and reasonably stable input are external assumptions. Use a read-only local snapshot for a hostile or changing tree. Unix network or user-space mounts can have side effects on read. On platforms lacking mount identity information, same-device bind mounts may be indistinguishable. The scanner cannot constrain a malicious kernel, filesystem driver or native parser defect.
- A repository can omit, rename, ignore or obfuscate a dependency. Unsupported encodings, templates, generated code, includes, comments, variable interpolation and multiline declarations can reduce coverage. Non-Python matching is syntactic. Python has limited straight-line binding inference, with no whole-program reachability or interprocedural analysis. Findings in unused functions and tests require human interpretation.
- Local SSH/TLS settings can be overridden, reordered or scoped by hosts, includes and other directives. Review wildcard and conditional configurations against effective configuration. Certificate inspection covers supplied public objects. Issuer signatures describe their encoding. Establishing a valid chain, trusted root, revocation status, peer identity or live handshake requires independent evidence.
- Resource limits bound work on an ordinary filesystem. They do not guarantee wall-clock completion on stalled storage, a fixed peak process size or protection against every backend bug. The scanner does not resolve transitive dependencies, fetch vulnerability advisories, assign CVEs or attest compliance.
- The emergency profile is a hypothetical trust decision. CryptoShift does not attempt cryptanalysis, exploit development, private key recovery, target execution, remote probing, production rotation or remediation. Key rotation cannot restore confidentiality to previously intercepted plaintext or compromised traffic keys.
