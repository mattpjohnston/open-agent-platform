"""Bundled Eval V1 DuckDB DDL loader and apply helper."""

from __future__ import annotations

from importlib import resources
from typing import Protocol

EVAL_V1_DUCKDB_DDL_FILENAME = "eval-v1-duckdb.sql"


class _ExecutableConnection(Protocol):
    def execute(self, query: str) -> object: ...


def load_eval_v1_duckdb_ddl() -> str:
    """Return the bundled Eval V1 DuckDB DDL SQL text."""
    return (
        resources.files("oap_contracts.sql")
        .joinpath(EVAL_V1_DUCKDB_DDL_FILENAME)
        .read_text(encoding="utf-8")
    )


def apply_eval_v1_duckdb_ddl(connection: _ExecutableConnection) -> None:
    """Apply the Eval V1 DuckDB DDL idempotently to a DuckDB connection."""
    connection.execute(load_eval_v1_duckdb_ddl())
