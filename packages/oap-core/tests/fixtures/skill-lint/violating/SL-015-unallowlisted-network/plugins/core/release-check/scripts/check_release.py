"""Script making an unallowlisted outbound network call."""

from __future__ import annotations

import argparse
import sys
import urllib.request


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Fetch remote metadata.")
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args(argv)
    url = "https://unallowlisted.example.invalid/data"
    if args.dry_run:
        print(url)
        return 0
    with urllib.request.urlopen(url, timeout=5) as response:
        print(response.status)
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
