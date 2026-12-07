"""CLI entry point for sig-scope."""

from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__
from .attck import AttackMap
from .gate import evaluate
from .hygiene import check_paths
from .out import (
    STYLES,
    backlog,
    badge,
    csv_summary,
    gap_workbook,
    html_report,
    json_summary,
    navigator_layer,
    terminal,
)
from .queries import query_pack
from .scanner import scan_rules
from .validate import validate_fixtures


def _split_tokens(values: list[str] | None) -> set[str]:
    """Split --include/--ignore values on commas so both
    '--include execution persistence' and '--include execution,persistence' work.
    """
    out: set[str] = set()
    for value in values or []:
        for token in value.split(","):
            token = token.strip()
            if token:
                out.add(token)
    return out


def _load_overrides(path: str) -> dict:
    """Load and validate the optional --db ATT&CK override file."""
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data, dict) or any(not isinstance(v, dict) for v in data.values()):
        raise ValueError('expected {"T1234": {"name": "...", "tactic": "..."}}')
    return data


def _write(path: str, content: str, label: str) -> bool:
    """Write one artifact. A bad path is an error, never a traceback."""
    try:
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(content)
    except OSError as exc:
        print(f"error: cannot write {path}: {exc}", file=sys.stderr)
        return False
    print(f"{label} written to: {os.path.abspath(path)}")
    return True


def _baseline_gate(report, path: str, max_drop: int) -> list[str]:
    """Compare this run with a previous --json summary.

    If PATH does not exist it is created from this run (bootstrap) and no
    comparison is made. Returns the list of drops that exceed --max-drop.
    """
    current = json.loads(json_summary(report))
    if not os.path.exists(path):
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(json_summary(report) + "\n")
        print(f"Baseline written to: {os.path.abspath(path)}")
        return []
    with open(path, encoding="utf-8") as fh:
        previous = json.load(fh)
    if not isinstance(previous, dict):
        raise TypeError("baseline is not a JSON object")
    drops: list[str] = []
    old_pct = previous.get("coverage_pct")
    if isinstance(old_pct, int) and current["coverage_pct"] < old_pct - max_drop:
        drops.append(f"overall coverage {old_pct}% -> {current['coverage_pct']}%")
    old_tactics = previous.get("per_tactic")
    if isinstance(old_tactics, dict):
        for tactic, old in sorted(old_tactics.items()):
            new = current["per_tactic"].get(tactic)
            if isinstance(old, int) and isinstance(new, int) and new < old - max_drop:
                drops.append(f"{tactic} {old}% -> {new}%")
    return drops


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="sig-scope",
        description="Map your Sigma detection rules onto the MITRE ATT&CK matrix "
        "and find coverage gaps.",
    )
    p.add_argument("rules", nargs="+", help="Sigma rule file(s), directory(ies), or glob pattern(s).")
    p.add_argument("--db", default=None, help="Path to an optional ATT&CK JSON override.")
    p.add_argument("--html", metavar="PATH", default=None, help="Write a standalone HTML report to PATH.")
    p.add_argument("--style", choices=STYLES, default="matrix", help="HTML layout: matrix, rows, heat or report.")
    p.add_argument("--include", nargs="*", default=None, metavar="TOKEN", help="Only count techniques/tactics matching these tokens.")
    p.add_argument("--ignore", nargs="*", default=None, metavar="TOKEN", help="Exclude these techniques/tactics from scope.")
    p.add_argument("--json", metavar="PATH", default=None, help="Also write a JSON summary to PATH.")
    p.add_argument("--badge", metavar="PATH", default=None, help="Also write an SVG coverage badge to PATH.")
    p.add_argument("--csv", metavar="PATH", default=None, help="Also write a CSV of covered techniques to PATH.")
    p.add_argument("--min-coverage", type=int, default=0, metavar="PCT", help="Fail (exit 2) when coverage is below this percentage.")
    p.add_argument("--gaps", metavar="PATH", default=None, help="Write a Markdown workbook of uncovered techniques to PATH.")
    p.add_argument("--backlog", metavar="PATH", default=None, help="Write a prioritised gap backlog with Sigma rule stubs to PATH.")
    p.add_argument("--queries", metavar="PATH", default=None, help="Write starter SPL/KQL queries derived from the rule logic to PATH.")
    p.add_argument("--navigator", metavar="PATH", default=None, help="Write an ATT&CK Navigator layer JSON to PATH.")
    p.add_argument("--baseline", metavar="PATH", default=None, help="Compare with a previous --json summary (created if missing) and fail on coverage drops.")
    p.add_argument("--max-drop", type=int, default=0, metavar="PCT", help="Allowed coverage drop in points before --baseline fails (default 0).")
    p.add_argument("--check", action="store_true", help="Lint rule hygiene (required keys, ids, dates, tags, condition references).")
    p.add_argument("--validate", metavar="DIR", default=None, help="Validate rules against JSON event fixtures in DIR.")
    p.add_argument("--strict", action="store_true", help="Fail (exit 1) when any rule document cannot be parsed.")
    p.add_argument("--min-tactic-coverage", type=int, default=0, metavar="PCT", help="Fail (exit 2) when any tactic's coverage is below this percentage.")
    p.add_argument("--quiet", action="store_true", help="Suppress the terminal table.")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    overrides = None
    if args.db:
        try:
            overrides = _load_overrides(args.db)
        except (OSError, ValueError) as exc:
            print(f"error: cannot load --db {args.db}: {exc}", file=sys.stderr)
            return 2
    mapping = AttackMap.build(overrides)
    rules, errors = scan_rules(args.rules)
    for path, exc in errors:
        print(f"warning: skipping rule file {path}: {exc}", file=sys.stderr)
    if errors and args.strict:
        print(f"error: {len(errors)} rule document(s) could not be parsed (--strict)", file=sys.stderr)
        return 1
    if not rules:
        print("No Sigma rules found at the given path(s).", file=sys.stderr)
        return 1
    if args.check:
        issues = check_paths(args.rules)
        print(f"Rule hygiene: {len(issues)} issue(s)")
        for where, message in issues:
            print(f"  {where}: {message}")
        if issues:
            return 1
    if args.validate:
        failures, summary = validate_fixtures(args.validate, rules)
        print(summary)
        for failure in failures:
            print(f"  {failure}")
        if failures:
            return 1
    report = evaluate(rules, mapping,
                      include=_split_tokens(args.include),
                      ignore=_split_tokens(args.ignore))
    if not args.quiet:
        print(terminal(report))
    failed = False
    if args.html:
        failed |= not _write(args.html, html_report(report, args.style), "HTML report")
    if args.json:
        failed |= not _write(args.json, json_summary(report), "JSON summary")
    if args.gaps:
        failed |= not _write(args.gaps, gap_workbook(report), "Gap workbook")
    if args.backlog:
        failed |= not _write(args.backlog, backlog(report), "Backlog workbook")
    if args.queries:
        rule_paths = sorted({rule.path for rule in rules})
        failed |= not _write(args.queries, query_pack(rule_paths), "Starter queries")
    if args.csv:
        failed |= not _write(args.csv, csv_summary(report), "CSV")
    if args.navigator:
        failed |= not _write(args.navigator, navigator_layer(report), "Navigator layer")
    if args.badge:
        failed |= not _write(args.badge, badge(report), "Badge")
    if failed:
        return 2
    if args.baseline:
        try:
            drops = _baseline_gate(report, args.baseline, args.max_drop)
        except (OSError, TypeError, ValueError) as exc:
            print(f"error: cannot use --baseline {args.baseline}: {exc}", file=sys.stderr)
            return 2
        if drops:
            print(f"Gate failed: coverage dropped beyond --max-drop {args.max_drop}", file=sys.stderr)
            for drop in drops:
                print(f"  {drop}", file=sys.stderr)
            return 2
    if not report.covered_count:
        return 1
    if args.min_coverage:
        total = report.scoped_total
        pct = round(report.covered_count / total * 100) if total else 0
        if pct < args.min_coverage:
            print(f"Gate failed: {pct}% covered, threshold is {args.min_coverage}%", file=sys.stderr)
            return 2
    if args.min_tactic_coverage:
        weak = [
            f"{tactic} ({pct}%)"
            for tactic, pct in sorted(report.tactic_coverage.items())
            if pct < args.min_tactic_coverage
        ]
        if weak:
            print(
                f"Gate failed: tactics below {args.min_tactic_coverage}%: " + ", ".join(weak),
                file=sys.stderr,
            )
            return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
