"""CLI for one-location freshness probes. Not an SLA."""
import argparse
import json
import sys
from pathlib import Path

from .config import load_config
from .probe import check_targets
from .redact import scrub_text
from .report import render_markdown
from .store import default_db_path, latest_status, list_drift


def main(argv=None):
    parser = argparse.ArgumentParser(description="Probe HTTP and MCP endpoints from one location. Not an SLA.")
    sub = parser.add_subparsers(dest="command", required=True)

    check = sub.add_parser("check", help="Run probes and print a JSON report")
    check.add_argument("--config", required=True, help="JSON config with a targets array")
    check.add_argument("--db", help=f"SQLite history path. Omit to skip history. Supported location: {default_db_path()} (not a file in the repository).")
    check.add_argument("--allow-private", action="store_true", help="Permit loopback and private IPs. Not read from the config file.")
    check.add_argument("--json", dest="json_path", help="Also write the JSON report here")
    check.add_argument("--markdown", dest="markdown_path", help="Also write the human report here")
    check.add_argument("--rate-limit", type=float, default=0.25, help="Seconds between outbound connections")
    check.add_argument("--timeout", type=float, default=5.0)
    check.add_argument("--accept-snapshot", action="store_true", help="Replace the saved shape baseline with this observation")

    status = sub.add_parser("status", help="Print the latest stored status")
    status.add_argument("--db", required=True)

    drift = sub.add_parser("drift", help="Print stored drift and schema changes")
    drift.add_argument("--db", required=True)

    args = parser.parse_args(argv)
    try:
        if args.command == "check":
            return _check(args)
        if args.command == "status":
            print(json.dumps(latest_status(args.db), indent=2))
            return 0
        print(json.dumps({"drifts": list_drift(args.db)}, indent=2))
        return 0
    except Exception as exc:
        print(json.dumps({"error": scrub_text(str(exc))}), file=sys.stderr)
        return 2


def _check(args):
    config = load_config(args.config)
    report = check_targets(
        config["targets"],
        allow_private=args.allow_private,
        timeout=args.timeout,
        rate_limit_seconds=args.rate_limit,
        db_path=args.db,
        accept_snapshot=args.accept_snapshot,
    )
    text = json.dumps(report, indent=2)
    print(text)
    if args.json_path:
        Path(args.json_path).write_text(text + "\n", encoding="utf-8")
    if args.markdown_path:
        Path(args.markdown_path).write_text(render_markdown(report), encoding="utf-8")
    if any(row.get("status") != "up" for row in report["targets"]):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
