"""Read configuration from environment without hardcoded secrets."""

from __future__ import annotations

import argparse
import os
import sys


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify config key presence.")
    parser.add_argument("--env-var", default="OAP_DEMO_KEY")
    args = parser.parse_args(argv)
    value = os.environ.get(args.env_var, "<placeholder>")
    print("configured" if value else "empty")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
