"""Fetch status from an allowlisted endpoint."""

from __future__ import annotations

import argparse
import sys
import urllib.request

STATUS_URL = "https://status.example.invalid/health"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Check allowlisted status endpoint.")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)
    if args.dry_run:
        print(STATUS_URL)
        return 0
    with urllib.request.urlopen(STATUS_URL, timeout=5) as response:
        print(response.status)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
