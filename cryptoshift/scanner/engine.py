"""Orchestrate offline detectors and preserve coverage failures in the report."""
from pathlib import Path
import tokenize
import warnings
from xml.etree.ElementTree import ParseError

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm

from .artifacts import inspect_artifact
from .filesystem import discover
from .manifests import inspect_manifest
from .models import CoverageGap, Options, Scan, display_path
from .parsing import load_json
from .python_source import inspect_python
from .rules import finding
from .safeio import local_path
from .settings import inspect_settings
from .source import inspect_source


def scan(root: Path, options: Options = Options()) -> Scan:
    root = local_path(Path(root))
    result = Scan(display_path(Path(root.name)), options.profile)
    unique = {}
    for path, kind, data in discover(root, options, result):
        label = display_path(path)

        def emit(code, **kwargs):
            f = finding(code, label, options.profile, **kwargs)
            if len(unique) >= 20000 and f.fingerprint not in unique:
                raise CoverageGap("finding limit")
            unique[f.fingerprint] = f

        try:
            if kind == "artifact":
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")
                    inspect_artifact(path, data, emit)
            else:
                if b"\0" in data:
                    raise CoverageGap("binary text input")
                text = data.decode("utf-8-sig")
                if path.suffix.lower() == ".json" and text.startswith('{\n  "schema_version": "cryptoshift.scan/1",'):
                    report = load_json(text)
                    if set(report) == {"schema_version", "scanner_version", "project", "profile", "filters",
                                       "summary", "diagnostics", "next_actions", "findings"}:
                        result.skip(label, "generated report")
                        continue
                if any(len(line) > 16384 for line in text.splitlines()):
                    raise CoverageGap("line length limit")
                if kind == "python":
                    inspect_python(text, emit)
                elif kind == "manifest":
                    inspect_manifest(path, text, emit)
                elif kind == "configuration":
                    inspect_settings(path, text, emit)
                else:
                    inspect_source(path, text, emit)
            result.files_scanned += 1
        except CoverageGap as gap:
            reason = str(gap)
            result.skip(label, reason, material=True)
            if reason == "finding limit":
                break
        except (ValueError, SyntaxError, RecursionError, OverflowError, tokenize.TokenError, ParseError,
                UnsupportedAlgorithm, x509.InvalidVersion, x509.DuplicateExtension, x509.UnsupportedGeneralNameType):
            result.skip(label, "malformed or unsupported input", material=True)
    if len(unique) < 20000 and options.profile == "pqc-readiness" and any(f.quantum_status in (
            "classical-public-key", "hybrid", "standardized-pqc") for f in unique.values()):
        f = finding("024", ".", options.profile, kind="review")
        unique[f.fingerprint] = f
    result.findings = sorted(unique.values(), key=lambda f: (
        f.file, f.line or 0, f.column or 0, f.rule_id, f.algorithm, f.fingerprint))
    return result
