"""Phase 1 local runtime translators and launchers for OAP."""

from __future__ import annotations

from oap_cli.runtime_protocol import RuntimeAdapter

from .claude import ClaudeRuntimeAdapter
from .codex import CodexRuntimeAdapter
from .copilot import CopilotRuntimeAdapter
from .opencode import OpenCodeRuntimeAdapter
from .pi import PiRuntimeAdapter

LOCAL_RUNTIME_ADAPTERS: tuple[RuntimeAdapter, ...] = (
    ClaudeRuntimeAdapter(),
    CodexRuntimeAdapter(),
    CopilotRuntimeAdapter(),
    OpenCodeRuntimeAdapter(),
    PiRuntimeAdapter(),
)


def get_runtime_adapters() -> tuple[RuntimeAdapter, ...]:
    """Entry-point provider returning all Phase 1 local runtime adapters."""
    return LOCAL_RUNTIME_ADAPTERS


__all__ = [
    "LOCAL_RUNTIME_ADAPTERS",
    "ClaudeRuntimeAdapter",
    "CodexRuntimeAdapter",
    "CopilotRuntimeAdapter",
    "OpenCodeRuntimeAdapter",
    "PiRuntimeAdapter",
    "get_runtime_adapters",
]
