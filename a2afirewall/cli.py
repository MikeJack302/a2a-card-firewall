"""Command-line interface."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

from .audit import audit_card
from .model import load_json, load_policy
from .report import write_html
from .sarif import write_sarif


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="a2a-card-firewall", description="Audit an A2A Agent Card and optional baseline drift.")
    parser.add_argument("card", type=Path)
    parser.add_argument("--policy", type=Path, required=True)
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("-o", "--output", type=Path, default=Path("a2a-card-report.html"))
    parser.add_argument("--json-output", type=Path)
    parser.add_argument("--sarif-output", type=Path)
    parser.add_argument("--no-fail", action="store_true")
    parser.add_argument("--version", action="version", version="a2a-card-firewall 0.1.0")
    args = parser.parse_args(argv)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="backslashreplace")
    try:
        baseline = load_json(args.baseline) if args.baseline else None
        result = audit_card(load_json(args.card), load_policy(args.policy), baseline=baseline)
        report = write_html(result, args.output).resolve()
        if args.json_output:
            args.json_output.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
        if args.sarif_output:
            write_sarif(result, args.sarif_output, args.card.as_posix())
        summary = result["summary"]
        print(f"{result['verdict']} | risk={summary['risk_score']}/100 | blocking={summary['blocking_findings']} | report={report}")
        return 0 if args.no_fail or result["verdict"] == "PASS" else 2
    except (OSError, ValueError, TypeError, json.JSONDecodeError) as exc:
        parser.error(str(exc))
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
