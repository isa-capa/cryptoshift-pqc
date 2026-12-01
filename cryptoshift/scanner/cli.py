"""Argparse integration and independent scan/gate exit statuses."""
from pathlib import Path
import sys

from .engine import scan
from .models import CONFIDENCE, LEVELS, PROFILES, Options, Scan, display_path
from .reporting import render
from .rules import CATALOG
from .safeio import write_report


def add_commands(sub):
    sub.add_parser("rules", help="list stable scanner rules and default policy metadata")
    cmd = sub.add_parser("scan", help="inventory cryptography in an authorized local directory")
    cmd.add_argument("root", type=Path, help="directory to inspect recursively")
    cmd.add_argument("--profile", choices=PROFILES, default="baseline", help="classification policy")
    cmd.add_argument("--format", choices=("terminal", "json", "markdown", "sarif"), default="terminal")
    cmd.add_argument("--output", type=Path, help="create a new report file exclusively")
    cmd.add_argument("--exclude", action="append", default=[], help="additional root-relative ignore glob (repeatable)")
    cmd.add_argument("--severity", choices=LEVELS, type=str.upper, default="INFO", help="minimum displayed severity")
    cmd.add_argument("--confidence", choices=CONFIDENCE, type=str.upper, default="LOW", help="minimum displayed confidence")
    cmd.add_argument("--fail-on", choices=LEVELS, type=str.upper, help="fail on any finding at this severity or above")
    cmd.add_argument("--max-file-size", type=int, default=Options.max_file_size, help="maximum bytes per input")
    cmd.add_argument("--max-files", type=int, default=Options.max_files, help="maximum eligible files read")
    cmd.add_argument("--max-depth", type=int, default=Options.max_depth, help="directory depth below the root")
    cmd.add_argument("--verbose", action="store_true", help="write bounded coverage diagnostics to stderr")


def run(args):
    if args.command == "rules":
        for r in CATALOG.values():
            print(f"{r.id}  {r.severity:8} {r.confidence:6} {r.title} ({r.types})")
        return 0
    try:
        opts = Options(args.profile, args.max_file_size, args.max_files, args.max_depth, tuple(args.exclude))
        result = scan(args.root, opts)
    except (OSError, ValueError):
        result = Scan(display_path(Path(args.root.name)), args.profile)
        result.skip(".", "invalid limits or inaccessible scan root", material=True, directory=True)
    except Exception:
        # Last boundary for backend failures. Exception text can contain target data.
        result = Scan(display_path(Path(args.root.name)), args.profile)
        result.skip(".", "scanner failed", material=True, directory=True)
    try:
        body = render(result, args.format, args.severity, args.confidence)
        if args.output:
            write_report(args.output, body)
        else:
            encoding = sys.stdout.encoding or "utf-8"
            sys.stdout.write(body.encode(encoding, "backslashreplace").decode(encoding))
    except (OSError, ValueError):
        print("Unable to write the requested report destination.", file=sys.stderr)
        return 2
    if args.verbose:
        for d in result.diagnostics:
            print(f"{d['file']} | {d['reason']}", file=sys.stderr)
    if result.errors:
        print(f"Incomplete scan ({result.errors} coverage errors).", file=sys.stderr)
        return 2
    return int(bool(args.fail_on) and any(
        LEVELS.index(f.severity) >= LEVELS.index(args.fail_on) for f in result.findings))
