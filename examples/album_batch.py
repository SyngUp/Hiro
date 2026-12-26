#!/usr/bin/env python3
"""Minimal album/playlist or URL-list batch download example using Hiro."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from hiro.errors import HiroError
from hiro.net import HttpClient
from hiro.runtime import Runtime
from hiro.urls import read_batch_file


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Download an album/playlist or batch file with Hiro.")
    target = parser.add_mutually_exclusive_group(required=True)
    target.add_argument("--url", help="Album or playlist URL.")
    target.add_argument("--batch-file", help="Path to a text file with one URL per line.")
    parser.add_argument("--tracks", default=None, help="Optional 1-based track selection (e.g. 1,3-5).")
    parser.add_argument("-q", "--quality", default="alac", help="Target quality (default: alac).")
    parser.add_argument("-o", "--out", default="out", help="Output directory (default: out).")
    parser.add_argument("--concurrency", type=int, default=4, help="Concurrent segment workers (1-8).")
    parser.add_argument("--state", default="state", help="Account state directory (default: state).")
    parser.add_argument("--store-state", default=None, help="Optional store profile directory.")
    parser.add_argument("--session", default=None, help="Optional explicit session.json path.")
    parser.add_argument("--overwrite", action="store_true", help="Overwrite existing output files.")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        with HttpClient() as http:
            runtime = Runtime.create(Path(args.state), store_state=args.store_state, http=http)
            if args.batch_file:
                urls = read_batch_file(args.batch_file)
                result = runtime.run_batch(
                    urls,
                    quality=args.quality,
                    out=args.out,
                    tracks=args.tracks,
                    concurrency=args.concurrency,
                    session_path=args.session,
                    overwrite=args.overwrite,
                )
            else:
                result = runtime.run(
                    args.url,
                    quality=args.quality,
                    out=args.out,
                    tracks=args.tracks,
                    concurrency=args.concurrency,
                    session_path=args.session,
                    overwrite=args.overwrite,
                )
    except (HiroError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 1 if int(result.get("failed_count", 0)) > 0 else 0


if __name__ == "__main__":
    raise SystemExit(main())
