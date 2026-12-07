"""Script violating strict error handling and help contract."""

from __future__ import annotations


def run() -> None:
    try:
        int("not-a-number")
    except ValueError:
        pass


if __name__ == "__main__":
    run()
