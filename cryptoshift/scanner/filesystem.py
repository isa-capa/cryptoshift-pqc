"""Bounded, deterministic discovery. Gitignore subset is documented in docs/scanner.md."""
from __future__ import annotations

from fnmatch import fnmatchcase
from collections.abc import Iterator
from itertools import islice
from pathlib import Path
import os
import stat

from .models import CoverageGap, Options, Scan, display_path
from .safeio import Directory, directory_at, local_path, redirected

EXCLUDED = frozenset((".git", ".venv", "venv", "node_modules", "__pycache__", ".pytest_cache",
                      "dist", "build", "target", "vendor", ".cache", ".mypy_cache", ".ruff_cache",
                      ".tox", ".nox", ".terraform", ".gradle", "htmlcov", ".cryptoshift-reports"))
SOURCES = set("js jsx ts tsx mjs cjs java go c h cc cpp cxx hpp cs rs php sh bash zsh ps1 psm1".split())
CONFIGS = set("json yaml yml toml xml ini cfg cnf conf tf tfvars properties".split())
MANIFESTS = {"pyproject.toml", "package.json", "go.mod", "cargo.toml", "pom.xml",
             "build.gradle", "build.gradle.kts", "packages.config", "directory.packages.props"}
TOTAL_BYTES = 256 << 20


class TotalLimit(Exception):
    """Stop the entire traversal before reading beyond the shared budget."""


def kind_of(path: Path) -> str | None:
    name = path.name.lower()
    suffix = path.suffix.lower()[1:]
    if (name in MANIFESTS or name.startswith("requirements") and suffix == "txt"
            or suffix in {"csproj", "fsproj", "vbproj"}):
        return "manifest"
    if suffix == "py":
        return "python"
    if suffix in SOURCES or name == "dockerfile" or name.startswith("dockerfile."):
        return "source"
    if name in {"authorized_keys", "authorized_keys2"} or suffix in {"pub", "pem", "der", "cer",
            "crt", "key", "p12", "pfx", "spki"} or name in {"id_rsa", "id_ed25519", "id_dsa", "id_ecdsa"}:
        return "artifact"
    if suffix in CONFIGS or name in {"ssh_config", "sshd_config", ".htaccess", "config"}:
        return "configuration"
    return None


def matches(pattern: str, parts: tuple) -> bool:
    """Match pathname components; ** consumes zero or more components."""
    anchored = "/" in pattern
    pieces = pattern.strip("/").split("/")
    if not anchored:
        return fnmatchcase(parts[-1], pieces[0])
    positions = {0}
    for index, piece in enumerate(pieces):
        if not positions:
            return False
        if piece == "**":
            # A trailing "dir/**" names descendants. Git still visits dir
            # itself, which permits an explicitly included direct child.
            start = min(positions) + int(index == len(pieces) - 1 and index > 0)
            positions = set(range(start, len(parts) + 1))
        else:
            positions = {i + 1 for i in positions if i < len(parts) and fnmatchcase(parts[i], piece)}
    return len(parts) in positions


def ignored(path: Path, is_dir: bool, rules: tuple) -> bool:
    result = False
    for start, pattern in rules:
        negate = pattern.startswith("!")
        pattern = pattern.removeprefix("!")
        if pattern.endswith("/") and not is_dir:
            continue
        if matches(pattern.rstrip("/"), path.parts[start:]):
            result = not negate
    return result


def discover(root: Path, opts: Options, result: Scan) -> Iterator[tuple[Path, str, bytes]]:
    visited = 0
    remaining = TOTAL_BYTES
    # Charge unsupported files and directory entries as well as supported files.
    entry_budget = max(1024, opts.max_files * 4)
    exclusions = tuple((0, p) for p in opts.exclude)

    def read(parent, path, limit, expected=None):
        nonlocal remaining
        with parent.open_file(path.name) as stream:
            before = os.fstat(stream.fileno())
            if expected is not None and not os.path.samestat(expected, before):
                raise CoverageGap("entry replaced")
            if before.st_size > limit:
                raise CoverageGap("size limit")
            amount = max(1, before.st_size)
            if amount > remaining:
                raise TotalLimit(display_path(path))
            remaining -= amount  # A failed or changing read consumes its reservation too.
            data = stream.read(amount)
            after = os.fstat(stream.fileno())
            if (len(data) != before.st_size or after.st_size != before.st_size or
                    before.st_mtime_ns != after.st_mtime_ns or after.st_nlink != 1):
                raise CoverageGap("file changed during read")
        return data

    def visit(parent, rel, inherited):
        nonlocal visited, entry_budget
        with parent.entries() as entries:
            names = sorted(e.name for e in islice(entries, entry_budget + 1))
        if len(names) > entry_budget:
            result.skip(display_path(rel), "entry limit", material=True, directory=True)
            entry_budget = 0
            return
        entry_budget -= len(names)
        if ".gitignore" in names:
            try:
                lines = read(parent, rel / ".gitignore", 32768).decode("utf-8-sig").splitlines()
                patterns = tuple((len(rel.parts), p.rstrip()) for p in lines
                                 if p.strip() and not p.startswith("#"))
                inherited += patterns
                if len(inherited) > 256 or any(len(p) > 256 for _, p in patterns):
                    raise CoverageGap("ignore limit")
            except (ValueError, OSError):
                result.skip(display_path(rel), "unusable ignore file", material=True, directory=True)
                return
        for name in names:
            path = rel / name
            label = display_path(path)
            directory = False
            try:
                if os.name == "nt":
                    try:
                        local_path(parent.path / name)
                    except ValueError:
                        result.skip(label, "unsafe name", material=True)
                        continue
                info = parent.stat(name)
                directory = stat.S_ISDIR(info.st_mode)
                if redirected(info):
                    result.skip(label, "redirection", directory=directory)
                elif (name.lower() in EXCLUDED or name.endswith(".sarif") or
                      ignored(path, directory, exclusions) or ignored(path, directory, inherited)):
                    result.skip(label, "excluded", directory=directory)
                elif directory:
                    if len(path.parts) > opts.max_depth:
                        result.skip(label, "depth limit", material=True, directory=True)
                    else:
                        with parent.child(name) as child:
                            opened = parent.stat(name) if child.fd is None else os.fstat(child.fd)
                            if not os.path.samestat(info, opened):
                                raise CoverageGap("entry replaced")
                            yield from visit(child, path, inherited)
                elif not stat.S_ISREG(info.st_mode):
                    result.skip(label, "special file")
                elif kind := kind_of(path):
                    if visited >= opts.max_files:
                        result.skip(label, "file limit", material=True)
                        continue
                    visited += 1
                    yield path, kind, read(parent, path, opts.max_file_size, info)
                else:
                    result.skip(label, "unsupported")
            except CoverageGap as gap:
                result.skip(label, str(gap), material=True, directory=directory)
            except OSError:
                result.skip(label, "unreadable or changed", material=True, directory=directory)

    with directory_at(root) as parent:
        try:
            yield from visit(parent, Path(), ())
        except TotalLimit as limit:
            result.skip(str(limit), "total byte limit", material=True)
