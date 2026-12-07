"""Content-addressed immutable Fact store backed by append-only JSONL and SQLite."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
from typing import TYPE_CHECKING, Self

from oap.evidence.redaction import (
    DEFAULT_SECRET_REDACTOR,
    UnredactedWriteError,
    check_fact_redacted,
    contains_unredacted_secret,
)
from oap.models import Fact, FactId, FactRole, Redactor, SignalLayer

if TYPE_CHECKING:
    from pathlib import Path


class FactImmutabilityError(ValueError):
    """Raised when a write conflicts with an existing content-addressed fact."""


class FactIntegrityError(ValueError):
    """Raised when stored JSONL, SQLite index, or artifacts fail integrity checks."""


_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS facts (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    fact_id TEXT NOT NULL UNIQUE,
    role TEXT NOT NULL CHECK (role IN ('control', 'variable', 'repro')),
    target TEXT NOT NULL CHECK (length(target) > 0),
    layer INTEGER NOT NULL CHECK (layer IN (1, 2, 3, 4)),
    instance_id TEXT NOT NULL CHECK (length(instance_id) > 0),
    collector TEXT NOT NULL CHECK (length(collector) > 0),
    redaction_applied INTEGER NOT NULL CHECK (redaction_applied = 1),
    fact_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_facts_target_layer ON facts (target, layer, seq);
CREATE INDEX IF NOT EXISTS idx_facts_role_target ON facts (role, target, seq);
CREATE TRIGGER IF NOT EXISTS trg_facts_no_update BEFORE UPDATE ON facts
BEGIN SELECT RAISE(ABORT, 'facts are immutable'); END;
CREATE TRIGGER IF NOT EXISTS trg_facts_no_delete BEFORE DELETE ON facts
BEGIN SELECT RAISE(ABORT, 'facts are immutable'); END;
"""
_INSERT_SQL = (
    "INSERT OR IGNORE INTO facts "
    "(fact_id, role, target, layer, instance_id, collector, redaction_applied, fact_json) "
    "VALUES (?, ?, ?, ?, ?, ?, 1, ?)"
)
_QUERY_SQL = (
    "SELECT fact_json FROM facts WHERE (:role IS NULL OR role = :role) "
    "AND (:target IS NULL OR target = :target) AND (:layer IS NULL OR layer = :layer) "
    "AND (:instance_id IS NULL OR instance_id = :instance_id) "
    "AND (:collector IS NULL OR collector = :collector) ORDER BY seq ASC LIMIT :limit"
)


def _serialize(fact: Fact) -> str:
    return json.dumps(fact.to_dict(), sort_keys=True, separators=(",", ":"), allow_nan=False)


def _params(fact: Fact, payload: str) -> tuple[object, ...]:
    p = fact.provenance
    return (
        str(fact.fact_id),
        fact.role,
        p.target,
        int(p.layer),
        fact.instance_id,
        p.collector,
        payload,
    )


class FactStore:
    """Append-only, content-addressed Fact store (JSONL + SQLite index + scrubbed artifacts)."""

    def __init__(self, root: Path, *, redactor: Redactor = DEFAULT_SECRET_REDACTOR) -> None:
        self.root = root.resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.jsonl_path, self.db_path = self.root / "facts.jsonl", self.root / "facts.sqlite3"
        self._artifacts_dir, self._redactor = self.root / "artifacts", redactor
        self._conn = sqlite3.connect(self.db_path, isolation_level=None)
        self._conn.execute("PRAGMA journal_mode = WAL")
        self._conn.execute("PRAGMA busy_timeout = 5000")
        self._conn.executescript(_SCHEMA_SQL)
        self._sync_index_from_jsonl_if_empty()

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _resolve_artifact(self, ref: str) -> Path:
        root, cand = self._artifacts_dir.resolve(), (self.root / ref).resolve()
        if not cand.is_relative_to(root) or cand == root:
            raise FactIntegrityError(f"Artifact reference escapes artifacts directory: {ref!r}")
        return cand

    def _load_jsonl(self) -> list[Fact]:
        if not self.jsonl_path.is_file():
            return []
        facts: list[Fact] = []
        for idx, line in enumerate(self.jsonl_path.read_text(encoding="utf-8").splitlines(), 1):
            if not line.strip():
                continue
            try:
                fact = Fact.from_dict(json.loads(line))
            except (ValueError, json.JSONDecodeError) as err:
                raise FactIntegrityError(f"Corrupt JSONL at line {idx}: {err}") from err
            check_fact_redacted(fact, self._redactor)
            facts.append(fact)
        return facts

    def _sync_index_from_jsonl_if_empty(self) -> None:
        row = self._conn.execute("SELECT COUNT(*) FROM facts").fetchone()
        if (
            (row and int(row[0]) > 0)
            or not self.jsonl_path.is_file()
            or not (facts := self._load_jsonl())
        ):
            return
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            for fact in facts:
                self._conn.execute(_INSERT_SQL, _params(fact, _serialize(fact)))
            self._conn.execute("COMMIT")
        except Exception:
            self._conn.execute("ROLLBACK")
            raise

    def write_raw_artifact(self, scrubbed_text: str) -> str:
        """Write an immutable scrubbed raw capture and return its relative ref."""
        if contains_unredacted_secret(scrubbed_text, self._redactor):
            raise UnredactedWriteError("Refusing to store unredacted secret in raw artifact.")
        data = scrubbed_text.encode("utf-8")
        name = f"sha256_{hashlib.sha256(data).hexdigest()[:24]}.txt"
        self._artifacts_dir.mkdir(parents=True, exist_ok=True)
        target = self._artifacts_dir / name
        if target.exists():
            if target.read_bytes() != data:
                raise FactImmutabilityError(f"Artifact conflict for {name}.")
            return f"artifacts/{name}"
        tmp = self._artifacts_dir / f".{name}.{os.getpid()}.tmp"
        try:
            with tmp.open("wb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, target)
        finally:
            tmp.unlink(missing_ok=True)
        return f"artifacts/{name}"

    def read_raw_artifact(self, ref: str) -> str:
        """Read a stored scrubbed raw artifact by its relative reference."""
        cand = self._resolve_artifact(ref)
        if not cand.is_file():
            raise FileNotFoundError(f"Raw artifact not found: {ref}")
        return cand.read_text(encoding="utf-8")

    def append(self, fact: Fact) -> bool:
        """Persist an immutable Fact to SQLite and JSONL. Returns False if already stored."""
        check_fact_redacted(fact, self._redactor)
        if fact.raw_artifact_ref is not None:
            self._resolve_artifact(fact.raw_artifact_ref)
        payload = _serialize(fact)
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            existing = self._conn.execute(
                "SELECT fact_json FROM facts WHERE fact_id = ?", (str(fact.fact_id),)
            ).fetchone()
            if existing is not None:
                self._conn.execute("ROLLBACK")
                if Fact.from_dict(json.loads(str(existing[0]))) != fact:
                    raise FactImmutabilityError(f"Fact {fact.fact_id} conflicts with stored data.")
                return False
            self._conn.execute(_INSERT_SQL, _params(fact, payload))
            with self.jsonl_path.open("a", encoding="utf-8") as fh:
                fh.write(payload + "\n")
                fh.flush()
                os.fsync(fh.fileno())
            self._conn.execute("COMMIT")
            return True
        except Exception:
            if self._conn.in_transaction:
                self._conn.execute("ROLLBACK")
            raise

    def get(self, fact_id: FactId) -> Fact | None:
        row = self._conn.execute(
            "SELECT fact_json FROM facts WHERE fact_id = ?", (str(fact_id),)
        ).fetchone()
        return Fact.from_dict(json.loads(str(row[0]))) if row is not None else None

    def query(
        self,
        *,
        role: FactRole | None = None,
        target: str | None = None,
        layer: SignalLayer | None = None,
        instance_id: str | None = None,
        collector: str | None = None,
        limit: int | None = None,
    ) -> tuple[Fact, ...]:
        if limit is not None and (isinstance(limit, bool) or limit <= 0):
            raise ValueError("limit must be a positive integer.")
        params = {
            "role": role,
            "target": target,
            "layer": int(layer) if layer is not None else None,
            "instance_id": instance_id,
            "collector": collector,
            "limit": -1 if limit is None else limit,
        }
        rows = self._conn.execute(_QUERY_SQL, params).fetchall()
        return tuple(Fact.from_dict(json.loads(str(r[0]))) for r in rows)

    def all_facts(self) -> tuple[Fact, ...]:
        return self.query()

    def verify_integrity(self) -> int:
        """Verify JSONL and SQLite parity, redaction invariants, and artifact containment."""
        jsonl_facts, sqlite_facts = self._load_jsonl(), list(self.all_facts())
        if jsonl_facts != sqlite_facts:
            raise FactIntegrityError("JSONL and SQLite store contents diverged.")
        for fact in sqlite_facts:
            if fact.raw_artifact_ref is not None and contains_unredacted_secret(
                self.read_raw_artifact(fact.raw_artifact_ref), self._redactor
            ):
                raise FactIntegrityError(f"Artifact {fact.raw_artifact_ref} has unredacted secret.")
        return len(sqlite_facts)
