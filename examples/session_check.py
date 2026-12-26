#!/usr/bin/env python3
"""Inspect local readiness, optionally checking the session online.

Report mode exits 0 after producing a report, even when setup is incomplete.
Use --strict for automation: incomplete readiness or an invalid requested online
check exits 1; configuration and filesystem errors exit 2. The online HTTP client
is closed on both success and failure.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from hiro.doctor import build_doctor_report, doctor_report_ok
from hiro.errors import HiroError
from hiro.net import HttpClient
from hiro.session import check_session_online, resolve_session_target, summarize_session_file


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Inspect local Hiro state and session.json metadata.")
    parser.add_argument("--state", default="state", help="Account state directory (default: state).")
    parser.add_argument("--session", default=None, help="Explicit path to session.json.")
    parser.add_argument("--store-state", default=None, help="Optional store profile directory for online check.")
    parser.add_argument("--online", action="store_true", help="Also verify session validity online.")
    parser.add_argument("--selftest", action="store_true", help="Run offline kotone SPC/GUID self-test.")
    parser.add_argument("--strict", action="store_true", help="Exit 1 if local readiness or a requested online check fails.")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        report: dict = {
            "doctor": build_doctor_report(state_dir=args.state, selftest=args.selftest),
        }
        target = resolve_session_target(session=args.session, state=args.state)
        if Path(target).is_file():
            report["session"] = summarize_session_file(target)
            if args.online:
                with HttpClient(timeout=15.0) as http:
                    report["online_check"] = check_session_online(
                        target, http=http, store_state=args.store_state or args.state,
                    )
        else:
            report["session"] = {"path": str(target), "exists": False}
    except (HiroError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2, ensure_ascii=False))
    if args.strict:
        ready = doctor_report_ok(report["doctor"]) and report["session"].get("exists", False)
        online_ok = not args.online or report.get("online_check", {}).get("valid", False)
        return 0 if ready and online_ok else 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
