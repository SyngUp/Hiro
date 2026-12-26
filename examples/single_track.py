#!/usr/bin/env python3
"""Minimal single-track download example using the public Hiro Runtime API."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from hiro.errors import HiroError
from hiro.net import HttpClient
from hiro.runtime import Runtime


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Download and decrypt a single track with Hiro.")
    parser.add_argument("url", help="Song URL to resolve and decrypt.")
    parser.add_argument("-q", "--quality", default="alac", help="Target quality (default: alac).")
    parser.add_argument("-o", "--out", default="out.m4a", help="Output .m4a path (default: out.m4a).")
    parser.add_argument("--state", default="state", help="Account state directory (default: state).")
    parser.add_argument("--store-state", default=None, help="Optional store profile directory.")
    parser.add_argument("--session", default=None, help="Optional explicit session.json path.")
    parser.add_argument("--cert", default=None, help="Optional explicit FPS certificate DER path.")
    parser.add_argument("--overwrite", action="store_true", help="Overwrite an existing output file.")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        with HttpClient() as http:
            runtime = Runtime.create(Path(args.state), store_state=args.store_state, http=http)
            result = runtime.run(
                args.url,
                quality=args.quality,
                out=args.out,
                session_path=args.session,
                cert_path=args.cert,
                overwrite=args.overwrite,
            )
    except (HiroError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
