# Contributing to CryptoShift PQC

Use a trusted checkout, Python 3.11+ and an isolated virtual environment. Install development dependencies with `python -m pip install -e ".[dev,release]"`. The hybrid TLS and ML-DSA integrations require the OpenSSL 3.5+ executable and hybrid group support.

Run `python -m pytest -q -rs`. Record the OS, Python and OpenSSL versions and each skipped integration. For scanner changes, scan both example projects and validate the native JSON and SARIF outputs with the existing reporting tests. Include a minimal synthetic positive case, a nearby negative case and the expected rule ID, evidence and severity. Preserve the offline, read-only analysis boundary and the meaning of exit codes 0, 1 and 2.

Cryptographic correctness reviews should identify the primitive, protocol role and relevant primary reference. For accuracy studies, describe how examples were selected and labeled, how errors were counted and what was held out. Research contributions can cite the software using the repository citation metadata. Cross-platform reports should include filesystem type and whether symlinks were available.

Keep direct dependency pins in the requirement files and package metadata aligned. Rebuild and check both archives for changes affecting installation. Submit a focused pull request against `main` with validation results and remaining limitations. [Distribution checks](docs/releases/v0.2.1.md) · [Conduct](CODE_OF_CONDUCT.md) · [Security reporting](SECURITY.md)
