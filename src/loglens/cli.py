"""Command-line interface for LogLens."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

from .detector import analyze_events
from .parser import load_events
from .report import render_html_report


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="loglens",
        description="Log ingestion, security anomaly detection, and HTML incident reporting.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_an = sub.add_parser("analyze", help="Analyze log files or directories")
    p_an.add_argument("paths", nargs="+", help="Log files or directories")
    p_an.add_argument("--brute-force-threshold", type=int, default=5, help="401/403 count per IP (default: 5)")
    p_an.add_argument("--fail-on", choices=["high", "medium", "low"], default=None, help="Exit 1 on matching severity")
    p_an.add_argument("--html", default=None, help="Write standalone HTML dashboard to path")
    p_an.add_argument("--json", action="store_true", help="Emit JSON output")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "analyze":
        try:
            events = load_events(args.paths)
        except FileNotFoundError as exc:
            print(f"Error: {exc}", file=sys.stderr)
            return 2

        summary = analyze_events(events, brute_force_threshold=args.brute_force_threshold)
        if args.html:
            Path(args.html).write_text(render_html_report(summary), encoding="utf-8")

        if args.json:
            print(
                json.dumps(
                    {
                        "total_events": summary.total_events,
                        "counts": summary.count_by_severity(),
                        "status_counts": summary.status_counts,
                        "top_ips": summary.top_ips,
                        "alerts": [
                            {
                                "rule_id": a.rule_id,
                                "severity": a.severity,
                                "ip": a.ip,
                                "location": a.location,
                                "message": a.message,
                            }
                            for a in summary.alerts
                        ],
                    },
                    indent=2,
                )
            )
        else:
            counts = summary.count_by_severity()
            print(
                f"Analyzed {summary.total_events} event(s): "
                f"{counts['HIGH']} HIGH, {counts['MEDIUM']} MEDIUM, {counts['LOW']} LOW"
            )
            for a in summary.alerts:
                print(f"[{a.severity}] {a.rule_id} ({a.ip}) {a.location} - {a.message}")

        if args.fail_on and summary.should_fail(args.fail_on):
            return 1
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
