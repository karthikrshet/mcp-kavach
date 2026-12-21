"""Command-line entry point: ``kavach scan``, ``kavach rules``, ``kavach explain``."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__, baseline, plugins
from .models import Severity
from .reporters import render
from .rules import RULES
from .scanner import scan

EXIT_OK, EXIT_FINDINGS, EXIT_ERROR = 0, 1, 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="kavach",
        description="Security scanner for MCP servers, agent configs and skills.",
    )
    parser.add_argument("--version", action="version", version=f"mcp-kavach {__version__}")
    sub = parser.add_subparsers(dest="command")

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--no-plugins", action="store_true",
                        help="do not load installed rule packs (same as KAVACH_NO_PLUGINS=1)")

    s = sub.add_parser("scan", parents=[common], help="scan config files, skill folders or a whole repository")
    s.add_argument("paths", nargs="*", type=Path, help="files or directories (default: known config locations)")
    s.add_argument("-f", "--format", choices=["text", "json", "sarif", "markdown"], default="text")
    s.add_argument("-o", "--output", type=Path, help="write the report to a file instead of stdout")
    s.add_argument("--fail-on", default="high", metavar="SEVERITY",
                   help="exit 1 if any finding is at or above this severity (default: high; 'none' to never fail)")
    s.add_argument("--min-severity", default="info", metavar="SEVERITY", help="hide findings below this severity")
    s.add_argument("--ignore", action="append", default=[], metavar="RULE",
                   help="skip a rule id, repeatable or comma separated (e.g. --ignore KV101,KV202)")
    s.add_argument("--baseline", type=Path, metavar="FILE",
                   help="hide findings recorded in this baseline file, so only new ones are reported")
    s.add_argument("--write-baseline", type=Path, metavar="FILE",
                   help="record every current finding in FILE and exit 0 (commit the file to accept them)")
    s.add_argument("--no-defaults", action="store_true",
                   help="do not add the known per-user config locations when no path is given")

    d = sub.add_parser("diff", parents=[common], help="compare two snapshots of a server's tools and flag risky changes")
    d.add_argument("old", type=Path, help="tool list before the upgrade (manifest or tools/list response)")
    d.add_argument("new", type=Path, help="tool list after the upgrade")
    d.add_argument("-f", "--format", choices=["text", "json", "sarif", "markdown"], default="text")
    d.add_argument("-o", "--output", type=Path, metavar="FILE", help="write the report to a file")
    d.add_argument("--fail-on", default="high", metavar="SEVERITY",
                   help="exit 1 if any change is at or above this severity (default: high; 'none' to never fail)")

    sub.add_parser("rules", parents=[common], help="list every rule, including rules from installed rule packs")
    sub.add_parser("plugins", help="list installed rule packs and whether they loaded")
    e = sub.add_parser("explain", parents=[common], help="describe one rule")
    e.add_argument("rule_id")
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    raw = list(sys.argv[1:] if argv is None else argv)
    if not raw or raw[0] not in {"scan", "diff", "rules", "plugins", "explain", "-h", "--help", "--version"}:
        raw = ["scan", *raw]  # "kavach ./repo" is shorthand for "kavach scan ./repo"
    args = parser.parse_args(raw)

    if args.command == "plugins":
        return _list_plugins()
    if not getattr(args, "no_plugins", False) and not plugins.disabled_by_env():
        for plugin in plugins.load_plugins():
            if plugin.error:
                print(f"kavach: rule pack '{plugin.name}' ({plugin.package}) was not loaded: {plugin.error}",
                      file=sys.stderr)

    if args.command == "diff":
        return _run_diff(args)

    if args.command == "rules":
        for r in sorted(RULES.values(), key=lambda r: (r.source != "mcp-kavach", r.id)):
            origin = "" if r.source == "mcp-kavach" else f"  [rule pack: {r.source}]"
            print(f"{r.id:<9} {r.severity.label():<8}  {r.title}{origin}")
        return EXIT_OK

    if args.command == "explain":
        rule = RULES.get(args.rule_id.upper())
        if not rule:
            print(f"unknown rule '{args.rule_id}'. Run 'kavach rules' for the list.", file=sys.stderr)
            return EXIT_ERROR
        print(f"{rule.id}: {rule.title} ({rule.severity.label()})\n\n{rule.description}\n\nFix: {rule.remediation}")
        return EXIT_OK

    try:
        min_sev = Severity.parse(args.min_severity)
        fail_on = None if args.fail_on.lower() == "none" else Severity.parse(args.fail_on)
    except ValueError as exc:
        print(f"kavach: {exc}", file=sys.stderr)
        return EXIT_ERROR

    ignore = [i.strip() for chunk in args.ignore for i in chunk.split(",") if i.strip()]
    unknown = [i for i in ignore if i.upper() not in RULES]
    if unknown:
        print(f"kavach: unknown rule id(s): {', '.join(unknown)}", file=sys.stderr)
        return EXIT_ERROR

    missing = [p for p in args.paths if not p.expanduser().exists()]
    if missing:
        print(f"kavach: path not found: {', '.join(map(str, missing))}", file=sys.stderr)
        return EXIT_ERROR

    result = scan(
        args.paths,
        include_defaults=not args.paths and not args.no_defaults,
        ignore=ignore,
        min_severity=min_sev,
    )

    if args.write_baseline:
        count = baseline.write(args.write_baseline, result)
        print(f"baseline written to {args.write_baseline} ({count} finding(s) accepted)", file=sys.stderr)
        return EXIT_OK
    if args.baseline:
        try:
            baseline.apply(result, baseline.load(args.baseline))
        except baseline.BaselineError as exc:
            print(f"kavach: {exc}", file=sys.stderr)
            return EXIT_ERROR

    stream = sys.stdout
    report = render(result, args.format, stream)
    if args.output:
        args.output.write_text(report, encoding="utf-8")
        print(f"report written to {args.output} ({len(result.findings)} finding(s))", file=sys.stderr)
    else:
        stream.write(report)

    if fail_on is not None and any(f.effective_severity >= fail_on for f in result.findings):
        return EXIT_FINDINGS
    return EXIT_OK


def _list_plugins() -> int:
    if plugins.disabled_by_env():
        print("Rule packs are disabled by KAVACH_NO_PLUGINS.")
        return EXIT_OK
    loaded = plugins.load_plugins()
    if not loaded:
        print("No rule packs installed. See docs/plugins.md to write one.")
        return EXIT_OK
    for p in loaded:
        status = f"{len(p.rules)} rule(s): {', '.join(p.rules)}" if not p.error else f"NOT LOADED: {p.error}"
        print(f"{p.name}  ({p.package} {p.version})  {status}")
    return EXIT_ERROR if any(p.error for p in loaded) else EXIT_OK


def _run_diff(args: argparse.Namespace) -> int:
    from .diff import SnapshotError, compare

    try:
        fail_on = None if args.fail_on.lower() == "none" else Severity.parse(args.fail_on)
        result = compare(args.old, args.new)
    except (ValueError, SnapshotError) as exc:
        print(f"kavach: {exc}", file=sys.stderr)
        return EXIT_ERROR
    _emit(render(result, args.format, sys.stdout), args.output, len(result.findings))
    if fail_on is not None and any(f.effective_severity >= fail_on for f in result.findings):
        return EXIT_FINDINGS
    return EXIT_OK


def _emit(report: str, output: Path | None, count: int) -> None:
    if output:
        output.write_text(report, encoding="utf-8")
        print(f"report written to {output} ({count} finding(s))", file=sys.stderr)
    else:
        sys.stdout.write(report)


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
