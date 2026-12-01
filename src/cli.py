"""Command line entry point (used by CI).

    python -m src.cli scan juice-shop --engines zap nuclei
    python -m src.cli scan self --engines semgrep --fail-on high
"""
from __future__ import annotations

import argparse
import asyncio
import sys

from config.settings import get_settings
from src.engines import ENGINES
from src.orchestrator import run_scan
from src.reporting.report_builder import write_all
from src.utils.permission_guard import PermissionDenied


def main(argv: list[str] | None = None) -> int:
    settings = get_settings()
    parser = argparse.ArgumentParser(prog="sentinel")
    sub = parser.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("scan", help="scan an authorized target from targets.yaml")
    s.add_argument("target")
    s.add_argument("--engines", nargs="+", choices=list(ENGINES), default=None)
    s.add_argument("--no-ai", action="store_true")
    s.add_argument("--no-crawl", action="store_true")
    s.add_argument("--out", default=None, help="report directory")
    s.add_argument("--fail-on", default=settings.fail_on,
                   choices=["critical", "high", "medium", "low", "info", "never"])
    args = parser.parse_args(argv)

    try:
        report = asyncio.run(run_scan(args.target, args.engines, use_ai=not args.no_ai, crawl_site=not args.no_crawl))
    except PermissionDenied as exc:
        print(f"REFUSED: {exc}", file=sys.stderr)
        return 3

    paths = write_all(report, args.out)
    print(f"\nTarget: {report.target}   engines: {', '.join(report.engines_run) or 'none'}")
    print("Findings: " + ", ".join(f"{k}={v}" for k, v in report.stats.items()))
    for name, err in report.engine_errors.items():
        print(f"  ! {name}: {err}", file=sys.stderr)
    print("Reports:  " + ", ".join(str(p) for p in paths.values()))

    if not report.engines_run:
        print("No engine ran successfully.", file=sys.stderr)
        return 2
    if args.fail_on != "never" and report.exceeds(args.fail_on):
        print(f"FAIL: findings at or above '{args.fail_on}'", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
