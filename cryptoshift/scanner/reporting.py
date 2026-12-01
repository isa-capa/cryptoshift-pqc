"""Serialize the same ordered findings to terminal, JSON, Markdown and SARIF."""
from collections import Counter
from dataclasses import asdict
import json
from urllib.parse import quote_from_bytes, unquote_to_bytes

from .. import __version__
from .models import CONFIDENCE, LEVELS, Scan
from .rules import CATALOG

SCHEMA = "cryptoshift.scan/1"
SARIF_SCHEMA = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"


def summary(result):
    findings = result.findings
    controls = {"CS-006", "CS-007", "CS-008", "CS-009", "CS-013", "CS-014", "CS-021", "CS-024"}
    confirmed = [f for f in findings if f.rule_id not in controls and f.confidence == "HIGH" and f.detection_type in
                 {"public artifact", "operation", "enabled configuration"}]
    potential = [f for f in findings if f.detection_type in {"declaration", "configuration",
                 "algorithm selection", "unknown configuration"} or f.confidence != "HIGH"
                 and f.detection_type == "operation"]
    return {
        "complete": result.errors == 0, "files_scanned": result.files_scanned,
        "files_skipped": result.files_skipped, "directories_skipped": result.directories_skipped,
        "errors": result.errors, "skip_reasons": dict(sorted(result.skips.items())),
        "total_findings": len(findings),
        "by_severity": {key: sum(f.severity == key for f in findings) for key in reversed(LEVELS)},
        "by_confidence": {key: sum(f.confidence == key for f in findings) for key in reversed(CONFIDENCE)},
        "by_algorithm": dict(sorted(Counter(f.algorithm for f in findings).items())),
        "confirmed_dependencies": len(confirmed), "potential_dependencies": len(potential),
        "classical_migration_opportunities": sum(f.rule_id in {"CS-003", "CS-004", "CS-005",
            "CS-015", "CS-016", "CS-018", "CS-019", "CS-020"} and
            f.algorithm.startswith(("RSA", "RS2", "RS3", "RS5", "PS2", "PS3", "PS5"))
            and f.detection_type != "disabled configuration" for f in findings),
        "pqc_migration_opportunities": sum(f.quantum_status == "classical-public-key" and
            f.detection_type not in {"disabled configuration", "declaration"} for f in findings),
    }


def selected(findings, severity, confidence):
    return [f for f in findings if LEVELS.index(f.severity) >= LEVELS.index(severity)
            and CONFIDENCE.index(f.confidence) >= CONFIDENCE.index(confidence)]


def uri(path):
    return quote_from_bytes(unquote_to_bytes(path), safe="/")


def sarif(result, findings, stats):
    rules = [{"id": r.id, "shortDescription": {"text": r.title},
              "fullDescription": {"text": r.description}, "helpUri": r.references[0],
              "help": {"text": r.recommendation}} for r in CATALOG.values()]
    rows = []
    for f in findings:
        loc = {"artifactLocation": {"uri": uri(f.file)}}
        if f.line is not None:
            loc["region"] = {"startLine": f.line}
            if f.column is not None:
                loc["region"]["startColumn"] = f.column
        rows.append({"ruleId": f.rule_id, "level": {"LOW": "note", "INFO": "note",
                     "MEDIUM": "warning", "HIGH": "error", "CRITICAL": "error"}[f.severity],
                     "message": {"text": f"{f.title}. {f.algorithm}. {f.evidence}. {f.recommendation}"},
                     "locations": [{"physicalLocation": loc}] if f.file != "." else [],
                     "partialFingerprints": {"cryptoshift/v1": f.fingerprint},
                     "properties": {"severity": f.severity, "confidence": f.confidence,
                                    "detectionType": f.detection_type, "purpose": f.cryptographic_purpose}})
    return {"version": "2.1.0", "$schema": SARIF_SCHEMA, "runs": [{
        "tool": {"driver": {"name": "CryptoShift", "version": __version__, "rules": rules,
                           "informationUri": "https://github.com/isa-capa/cryptoshift-pqc"}},
        "invocations": [{"executionSuccessful": not result.errors,
                         "toolExecutionNotifications": [{"level": "error", "message": {"text": d["reason"]},
                             "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri(d["file"])}}}]
                             } for d in result.diagnostics if d["material"]]}],
        "columnKind": "unicodeCodePoints",
        "properties": {"profile": result.profile, "summary": stats}, "results": rows}]}


def markdown_text(text):
    # Character references survive Markdown tables, links, HTML and code delimiters.
    return "".join(c if c.isalnum() or c in " /-" else f"&#{ord(c)};" for c in text)


def render(result: Scan, fmt: str = "terminal", severity: str = "INFO", confidence: str = "LOW") -> str:
    findings = selected(result.findings, severity, confidence)
    stats = summary(result)
    actions = list(dict.fromkeys(f.recommendation for f in sorted(
        findings, key=lambda f: -LEVELS.index(f.severity))))[:5]
    if result.errors:
        actions.insert(0, "Review coverage diagnostics and rescan omitted inputs.")
    if fmt == "json":
        obj = {"schema_version": SCHEMA, "scanner_version": __version__, "project": result.project,
               "profile": result.profile, "filters": {"severity": severity, "confidence": confidence},
               "summary": stats, "diagnostics": result.diagnostics, "next_actions": actions,
               "findings": [asdict(f) for f in findings]}
    elif fmt == "sarif":
        obj = sarif(result, findings, stats)
    else:
        md = fmt == "markdown"
        safe = markdown_text if md else str
        title = f"CryptoShift {__version__} | {safe(result.project)}"
        lines = [("# " if md else "") + title, "", "Profile: " + result.profile +
                 (" (hypothetical RSA trust emergency)" if result.profile == "rsa-emergency" else ""),
                 "Coverage: " + ("INCOMPLETE" if result.errors else "complete within configured scope"),
                 f"Files scanned: {result.files_scanned} | Files skipped: {result.files_skipped} | "
                 f"Directories skipped: {result.directories_skipped} | Scan errors: {result.errors}",
                 f"Findings: {len(result.findings)} total, {len(findings)} displayed"]
        for key in ("by_severity", "by_confidence", "by_algorithm", "skip_reasons"):
            lines.append(key.replace("_", " ").capitalize() + ": " + ", ".join(
                f"{k} {v}" for k, v in stats[key].items()))
        lines += [f"Confirmed dependencies (static evidence): {stats['confirmed_dependencies']}",
                  f"Potential dependencies: {stats['potential_dependencies']}",
                  f"Classical migration opportunities: {stats['classical_migration_opportunities']}",
                  f"Post-quantum migration opportunities: {stats['pqc_migration_opportunities']}", ""]
        for f in findings:
            loc = safe(f.file) + (f":{f.line}" if f.line else "")
            bits = f" ({f.key_size} bits)" if f.key_size is not None else ""
            lines.append(f"- {f.severity} {f.rule_id} {loc} | {f.algorithm}{bits} | {f.cryptographic_purpose} | "
                         f"{f.detection_type} | confidence {f.confidence} | {safe(f.evidence)}")
            lines.append("  " + f.recommendation)
        if actions:
            lines.extend(["", "Recommended next actions", "", *["- " + a for a in actions]])
        return "\n".join(lines) + "\n"
    return json.dumps(obj, indent=2, ensure_ascii=True, allow_nan=False) + "\n"
