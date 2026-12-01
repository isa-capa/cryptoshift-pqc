"""Versioned scan data and bounded, report-safe identifiers."""
from __future__ import annotations

from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass, field
from hashlib import sha256
from pathlib import PurePath
import os
import re
import unicodedata
from urllib.parse import quote_from_bytes

LEVELS = ("INFO", "LOW", "MEDIUM", "HIGH", "CRITICAL")
CONFIDENCE = ("LOW", "MEDIUM", "HIGH")
PROFILES = ("baseline", "rsa-emergency", "pqc-readiness")
Emit = Callable[..., None]
SENSITIVE_NAME = re.compile(r"eyJ[\w-]+\.[\w-]+\.|(?:gh[pousr]_|github_pat_|sk-|sk_(?:test|live)_|"
                            r"glpat-|xox[baprs]-|AKIA|ASIA)[\w-]{12,}")


def display_path(path: PurePath) -> str:
    parts = []
    for part in path.parts:
        if SENSITIVE_NAME.search(part):
            part = "redacted-" + sha256(part.encode("utf-8", "surrogatepass")).hexdigest()[:16]
        parts.append("".join(
            quote_from_bytes(c.encode("utf-8", "surrogatepass" if os.name == "nt" else "surrogateescape"), safe="")
            if unicodedata.category(c)[0] == "C" or c in "%\u2028\u2029" else c
            for c in part
        ))
    return "/".join(parts) or "."


class CoverageGap(ValueError):
    """A bounded parser or reader could not cover the selected input."""


@dataclass(frozen=True)
class Options:
    profile: str = "baseline"
    max_file_size: int = 1024 * 1024
    max_files: int = 10_000
    max_depth: int = 32
    exclude: tuple[str, ...] = ()

    def __post_init__(self):
        if self.profile not in PROFILES or not (1 <= self.max_file_size <= 16 << 20
                and 1 <= self.max_files <= 100_000 and 0 <= self.max_depth <= 64):
            raise ValueError("invalid policy or resource limit")
        if len(self.exclude) > 128 or any(len(p) > 256 for p in self.exclude):
            raise ValueError("exclusion limit")


@dataclass(frozen=True)
class Finding:
    rule_id: str
    title: str
    category: str
    severity: str
    confidence: str
    file: str
    line: int | None
    column: int | None
    algorithm: str
    key_size: int | None
    cryptographic_purpose: str
    quantum_status: str
    detection_type: str
    evidence: str
    description: str
    recommendation: str
    references: tuple[str, ...]
    fingerprint: str


@dataclass
class Scan:
    project: str
    profile: str
    files_scanned: int = 0
    files_skipped: int = 0
    directories_skipped: int = 0
    errors: int = 0
    skips: Counter = field(default_factory=Counter)
    diagnostics: list[dict] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)

    def skip(self, file: str, reason: str, *, material=False, directory=False):
        self.directories_skipped += int(directory)
        self.files_skipped += int(not directory)
        self.errors += int(material)
        self.skips[reason] += 1
        if len(self.diagnostics) == 200 and material and self.errors <= 200:
            # Keep a reason for incomplete coverage even after many ordinary skips.
            index = next(i for i in reversed(range(200)) if not self.diagnostics[i]["material"])
            del self.diagnostics[index]
        if len(self.diagnostics) < 200:
            self.diagnostics.append({"file": file, "reason": reason, "material": material})
