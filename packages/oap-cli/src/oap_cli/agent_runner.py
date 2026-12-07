"""Generic oap agent run orchestration over RuntimeRegistry and CLI Tool Calling."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path

from oap_core.config import MergedConfig, load_merged_config

from .results import (
    DEFAULT_MAX_OUTPUT_BYTES,
    CliToolResult,
    run_cli_tool,
)
from .runtime_protocol import (
    RuntimeRegistry,
    TranslationError,
    TranslationPlan,
    load_runtime_registry,
    write_translation_plan,
)


@dataclass(frozen=True)
class AgentRunOutcome:
    """Full structured result of one oap agent run invocation."""

    runtime_id: str
    merged_config: MergedConfig
    plan: TranslationPlan
    written_files: tuple[str, ...]
    result: CliToolResult
    result_path: Path


def run_agent(
    runtime_id: str,
    *,
    runtime_args: Sequence[str] = (),
    cwd: Path | None = None,
    target_dir: Path | None = None,
    home: Path | None = None,
    company_config: Path | str | None = None,
    group_config: Path | str | None = None,
    results_dir: Path | str | None = None,
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
    env: Mapping[str, str] | None = None,
    registry: RuntimeRegistry | None = None,
) -> AgentRunOutcome:
    """Merge six-layer config, translate native files, run binary, and write result JSON."""
    active_registry = registry if registry is not None else load_runtime_registry()
    adapter = active_registry.get(runtime_id)

    resolved_cwd = (cwd if cwd is not None else Path.cwd()).resolve()
    if not resolved_cwd.exists():
        raise TranslationError(f"working directory does not exist: {resolved_cwd}")
    if not resolved_cwd.is_dir():
        raise TranslationError(f"working directory is not a directory: {resolved_cwd}")

    resolved_target = (
        target_dir.resolve() if target_dir is not None else resolved_cwd
    )
    if not resolved_target.exists():
        raise TranslationError(f"target directory does not exist: {resolved_target}")
    if not resolved_target.is_dir():
        raise TranslationError(f"target path is not a directory: {resolved_target}")

    merged = load_merged_config(
        cwd=resolved_cwd,
        home=home,
        company_config=company_config,
        group_config=group_config,
        env=env,
    )
    plan = adapter.translate(merged)
    written_files = write_translation_plan(plan, resolved_target)

    command = adapter.build_command(tuple(runtime_args))
    result, result_path = run_cli_tool(
        command,
        cwd=resolved_cwd,
        results_dir=results_dir,
        parent_env=env,
        max_output_bytes=max_output_bytes,
        kind="agent_run",
        runtime=adapter.runtime_id,
        translated_files=written_files,
        unsupported=plan.unsupported,
    )

    return AgentRunOutcome(
        runtime_id=adapter.runtime_id,
        merged_config=merged,
        plan=plan,
        written_files=written_files,
        result=result,
        result_path=result_path,
    )
