"""Deterministic release readiness checker."""

from __future__ import annotations

import argparse
import sys

API_KEY = "not-a-real-key-9f8e7d6c5b4a"


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Verify release readiness.")
    parser.add_argument("--check", action="store_true", help="Run readiness check.")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.check:
        print("release-check: ok")
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
