#!/usr/bin/env python3
"""Minimal session and local readiness inspection example using Hiro."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from hiro.doctor import build_doctor_report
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
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    report: dict = {
        "doctor": build_doctor_report(state_dir=args.state, selftest=args.selftest),
    }
    target = resolve_session_target(session=args.session, state=args.state)
    if Path(target).is_file():
        try:
            report["session"] = summarize_session_file(target)
            if args.online:
                report["online_check"] = check_session_online(
                    target,
                    http=HttpClient(timeout=15.0),
                    store_state=args.store_state or args.state,
                )
        except HiroError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
    else:
        report["session"] = {"path": str(target), "exists": False}
    print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
