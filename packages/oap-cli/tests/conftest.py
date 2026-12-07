"""Shared pytest fixtures for oap-cli subprocess tests, including socket blocking."""

from __future__ import annotations

from pathlib import Path

import pytest


def write_socket_blocker(site_dir: Path) -> Path:
    """Write a sitecustomize.py that raises RuntimeError on any socket call."""
    site_dir.mkdir(parents=True, exist_ok=True)
    (site_dir / "sitecustomize.py").write_text(
        (
            "import socket\n"
            "def _blocked(*args, **kwargs):\n"
            "    raise RuntimeError('network access is forbidden in Phase 1 tests')\n"
            "socket.socket = _blocked\n"
            "socket.create_connection = _blocked\n"
        ),
        encoding="utf-8",
    )
    return site_dir


@pytest.fixture
def socket_blocker_env(tmp_path: Path) -> dict[str, str]:
    """Return an extra-env mapping that blocks all Python sockets in subprocesses."""
    site_dir = write_socket_blocker(tmp_path / "socket-blocker-site")
    return {"PYTHONPATH": str(site_dir)}
