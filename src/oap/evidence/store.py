"""Content-addressed immutable Fact store backed by append-only JSONL and SQLite."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
from typing import TYPE_CHECKING, Self

from oap.evidence.backstop import (
    DEFAULT_SECRET_BACKSTOP,
    UnredactedWriteError,
    assert_fact_safe,
    contains_detected_secret,
)
from oap.models import Fact, FactId, FactRole, SecretBackstop, SignalLayer

if TYPE_CHECKING:
    from pathlib import Path


class FactImmutabilityError(ValueError):
    """Raised when a write conflicts with an existing content-addressed fact."""


class FactIntegrityError(ValueError):
    """Raised when stored JSONL, SQLite index, or artifacts fail integrity checks."""


_SCHEMA = (
    "CREATE TABLE IF NOT EXISTS facts (seq INTEGER PRIMARY KEY AUTOINCREMENT,"
    " fact_id TEXT NOT NULL UNIQUE,"
    " role TEXT NOT NULL CHECK (role IN ('control','variable','repro')),"
    " target TEXT NOT NULL CHECK (length(target)>0),"
    " layer INTEGER NOT NULL CHECK (layer IN (1,2,3,4)),"
    " instance_id TEXT NOT NULL CHECK (length(instance_id)>0),"
    " collector TEXT NOT NULL CHECK (length(collector)>0),"
    " redaction_applied INTEGER NOT NULL CHECK (redaction_applied=1), fact_json TEXT NOT NULL);"
    "CREATE INDEX IF NOT EXISTS idx_tl ON facts (target, layer, seq);"
    "CREATE INDEX IF NOT EXISTS idx_rt ON facts (role, target, seq);"
    "CREATE TRIGGER IF NOT EXISTS trg_no_upd BEFORE UPDATE ON facts"
    " BEGIN SELECT RAISE(ABORT,'facts are immutable'); END;"
    "CREATE TRIGGER IF NOT EXISTS trg_no_del BEFORE DELETE ON facts"
    " BEGIN SELECT RAISE(ABORT,'facts are immutable'); END;"
)
_INS = (
    "INSERT OR IGNORE INTO facts"
    " (fact_id,role,target,layer,instance_id,collector,redaction_applied,fact_json)"
    " VALUES (?,?,?,?,?,?,1,?)"
)
_QRY = (
    "SELECT fact_json FROM facts WHERE (:role IS NULL OR role=:role)"
    " AND (:target IS NULL OR target=:target) AND (:layer IS NULL OR layer=:layer)"
    " AND (:instance_id IS NULL OR instance_id=:instance_id)"
    " AND (:collector IS NULL OR collector=:collector) ORDER BY seq ASC LIMIT :limit"
)


def _dump(f: Fact) -> str:
    return json.dumps(f.to_dict(), sort_keys=True, separators=(",", ":"), allow_nan=False)


def _row(f: Fact, js: str) -> tuple[object, ...]:
    p = f.provenance
    return (str(f.fact_id), f.role, p.target, int(p.layer), f.instance_id, p.collector, js)


class FactStore:
    """Append-only, content-addressed Fact store (JSONL + SQLite index + backstop guard)."""

    def __init__(self, root: Path, *, backstop: SecretBackstop = DEFAULT_SECRET_BACKSTOP) -> None:
        self.root = root.resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        self.jsonl_path, self.db_path = self.root / "facts.jsonl", self.root / "facts.sqlite3"
        self._artifacts_dir, self._backstop = self.root / "artifacts", backstop
        self._conn = sqlite3.connect(self.db_path, isolation_level=None)
        try:
            self._conn.execute("PRAGMA journal_mode = WAL")
            self._conn.execute("PRAGMA busy_timeout = 5000")
            self._conn.executescript(_SCHEMA)
            row = self._conn.execute("SELECT COUNT(*) FROM facts").fetchone()
            if row and int(row[0]) > 0:
                for db_row in self._conn.execute("SELECT fact_json FROM facts").fetchall():
                    self._decode_checked(str(db_row[0]))
                if self.jsonl_path.is_file():
                    self._load_jsonl()
            elif facts := self._load_jsonl():
                self._conn.execute("BEGIN IMMEDIATE")
                try:
                    for fact in facts:
                        self._conn.execute(_INS, _row(fact, _dump(fact)))
                    self._conn.execute("COMMIT")
                except Exception:
                    self._conn.execute("ROLLBACK")
                    raise
        except Exception:
            self._conn.close()
            raise

    def close(self) -> None:
        self._conn.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    def _resolve_artifact(self, ref: str) -> Path:
        if not isinstance(ref, str) or "\x00" in ref:
            raise FactIntegrityError("Invalid artifact reference.")
        try:
            root, cand = self._artifacts_dir.resolve(), (self.root / ref).resolve()
        except (ValueError, OSError):
            raise FactIntegrityError("Invalid artifact reference.") from None
        if not cand.is_relative_to(root) or cand == root:
            raise FactIntegrityError("Artifact reference escapes artifacts directory.")
        return cand

    def _decode_checked(self, raw_json: str) -> Fact:
        try:
            loaded = json.loads(raw_json)
        except json.JSONDecodeError:
            raise FactIntegrityError("Corrupt stored Fact JSON.") from None
        try:
            fact = Fact.from_dict(loaded)
        except ValueError as err:
            raise FactIntegrityError(f"Corrupt stored Fact: {err}") from None
        assert_fact_safe(fact, self._backstop)
        return fact

    def _load_jsonl(self) -> list[Fact]:
        if not self.jsonl_path.is_file():
            return []
        try:
            content = self.jsonl_path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            raise FactIntegrityError("Stored JSONL is not valid UTF-8.") from None
        facts: list[Fact] = []
        for idx, line in enumerate(content.splitlines(), 1):
            if not line.strip():
                continue
            try:
                loaded = json.loads(line)
            except json.JSONDecodeError:
                raise FactIntegrityError(f"Corrupt JSONL at line {idx}.") from None
            try:
                fact = Fact.from_dict(loaded)
            except ValueError as err:
                raise FactIntegrityError(f"Corrupt JSONL at line {idx}: {err}") from None
            assert_fact_safe(fact, self._backstop)
            facts.append(fact)
        return facts

    def write_raw_artifact(self, content: str) -> str:
        """Write an immutable artifact after backstop verification and return its relative ref."""
        if contains_detected_secret(content, self._backstop):
            raise UnredactedWriteError("Refusing to store detected secret in raw artifact.")
        data = content.encode("utf-8")
        name = f"sha256_{hashlib.sha256(data).hexdigest()[:24]}.txt"
        self._artifacts_dir.mkdir(parents=True, exist_ok=True)
        target = self._artifacts_dir / name
        if target.exists():
            if target.read_bytes() != data:
                raise FactImmutabilityError("Artifact content conflicts with stored hash.")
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
        cand = self._resolve_artifact(ref)
        try:
            exists = cand.is_file()
        except OSError:
            raise FactIntegrityError("Invalid artifact reference.") from None
        if not exists:
            raise FileNotFoundError("Raw artifact not found.")
        try:
            text = cand.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            raise FactIntegrityError("Stored artifact is not valid UTF-8.") from None
        except OSError:
            raise FactIntegrityError("Unable to read stored artifact.") from None
        if contains_detected_secret(text, self._backstop):
            raise UnredactedWriteError("Artifact contains a detected secret.")
        return text

    def append(self, fact: Fact) -> bool:
        """Persist an immutable Fact to SQLite and JSONL. Returns False if already stored."""
        assert_fact_safe(fact, self._backstop)
        if fact.raw_artifact_ref is not None:
            self._resolve_artifact(fact.raw_artifact_ref)
        payload = _dump(fact)
        self._conn.execute("BEGIN IMMEDIATE")
        try:
            existing = self._conn.execute(
                "SELECT fact_json FROM facts WHERE fact_id = ?", (str(fact.fact_id),)
            ).fetchone()
            if existing is not None:
                self._conn.execute("ROLLBACK")
                if self._decode_checked(str(existing[0])) != fact:
                    raise FactImmutabilityError("Fact conflicts with stored data.")
                return False
            self._conn.execute(_INS, _row(fact, payload))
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
        return self._decode_checked(str(row[0])) if row is not None else None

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
        if layer is not None and not isinstance(layer, SignalLayer):
            raise ValueError("layer must be a valid SignalLayer.")
        params = {
            "role": role,
            "target": target,
            "layer": int(layer) if layer is not None else None,
            "instance_id": instance_id,
            "collector": collector,
            "limit": -1 if limit is None else limit,
        }
        rows = self._conn.execute(_QRY, params).fetchall()
        return tuple(self._decode_checked(str(r[0])) for r in rows)

    def all_facts(self) -> tuple[Fact, ...]:
        return self.query()

    def verify_integrity(self) -> int:
        """Verify JSONL and SQLite parity, backstop invariants, and artifact containment."""
        jsonl_facts, sqlite_facts = self._load_jsonl(), list(self.all_facts())
        if jsonl_facts != sqlite_facts:
            raise FactIntegrityError("JSONL and SQLite store contents diverged.")
        for fact in sqlite_facts:
            if fact.raw_artifact_ref is not None:
                self.read_raw_artifact(fact.raw_artifact_ref)
        return len(sqlite_facts)
