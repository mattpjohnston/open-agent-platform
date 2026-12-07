"""Local CLI Tool Calling result-file helpers (/tmp/oap-results/<id>.json)."""

from __future__ import annotations

import functools
import json
import os
import re
import secrets
import shutil
import signal as signal_module
import stat
import subprocess
import tempfile
import threading
import time
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from importlib import resources
from pathlib import Path
from typing import IO, Any, Literal

from jsonschema import Draft202012Validator

from .runtime_protocol import UnsupportedItem

RESULT_SCHEMA_VERSION: Literal["oap/cli-tool-result/v1"] = "oap/cli-tool-result/v1"
DEFAULT_RESULTS_DIR = Path("/tmp/oap-results")
ENV_RESULTS_DIR = "OAP_RESULTS_DIR"
DEFAULT_MAX_OUTPUT_BYTES = 65_536

RESULT_ID_PATTERN = r"\A[a-z0-9][a-z0-9._-]{0,127}\Z"
_RESULT_ID_RE = re.compile(RESULT_ID_PATTERN)

# Explicit allowlist for child runtime environments. Never copy os.environ verbatim.
CHILD_ENV_ALLOWLIST: tuple[str, ...] = (
    "PATH",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TERM",
    "COLORTERM",
    "NO_COLOR",
    "TMPDIR",
    "TEMP",
    "TMP",
    "TZ",
)

ResultKind = Literal["agent_run", "tool_call"]
ResultStatus = Literal["ok", "failed", "signaled", "missing_binary", "error"]


class ResultError(Exception):
    """Base error for CLI Tool Calling result-file operations."""


class ResultValidationError(ResultError):
    """Raised when a result ID or result JSON document fails validation."""


@dataclass(frozen=True)
class CliToolResult:
    """Typed representation of one oap/cli-tool-result/v1 JSON record."""

    id: str
    kind: ResultKind
    runtime: str | None
    status: ResultStatus
    command: tuple[str, ...]
    cwd: str
    started_at: str
    finished_at: str
    duration_ms: int
    exit_code: int
    signal: int | None
    signal_name: str | None
    stdout: str
    stderr: str
    stdout_bytes: int
    stderr_bytes: int
    stdout_truncated: bool
    stderr_truncated: bool
    max_output_bytes: int
    error: str | None
    translated_files: tuple[str, ...] = ()
    unsupported: tuple[UnsupportedItem, ...] = ()
    metadata: dict[str, Any] | None = None
    schema_version: str = RESULT_SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "schemaVersion": self.schema_version,
            "id": self.id,
            "kind": self.kind,
            "runtime": self.runtime,
            "status": self.status,
            "command": list(self.command),
            "cwd": self.cwd,
            "startedAt": self.started_at,
            "finishedAt": self.finished_at,
            "durationMs": self.duration_ms,
            "exitCode": self.exit_code,
            "signal": self.signal,
            "signalName": self.signal_name,
            "stdout": self.stdout,
            "stderr": self.stderr,
            "stdoutBytes": self.stdout_bytes,
            "stderrBytes": self.stderr_bytes,
            "stdoutTruncated": self.stdout_truncated,
            "stderrTruncated": self.stderr_truncated,
            "maxOutputBytes": self.max_output_bytes,
            "error": self.error,
            "translatedFiles": list(self.translated_files),
            "unsupported": [item.to_dict() for item in self.unsupported],
        }
        if self.metadata is not None:
            payload["metadata"] = dict(self.metadata)
        return payload

    @classmethod
    def from_dict(cls, payload: Mapping[str, Any]) -> CliToolResult:
        validate_result_payload(payload)
        unsupported = tuple(
            UnsupportedItem(
                kind=item["kind"],
                path=item["path"],
                reason=item["reason"],
            )
            for item in payload["unsupported"]
        )
        raw_metadata = payload.get("metadata")
        return cls(
            schema_version=payload["schemaVersion"],
            id=payload["id"],
            kind=payload["kind"],
            runtime=payload["runtime"],
            status=payload["status"],
            command=tuple(payload["command"]),
            cwd=payload["cwd"],
            started_at=payload["startedAt"],
            finished_at=payload["finishedAt"],
            duration_ms=payload["durationMs"],
            exit_code=payload["exitCode"],
            signal=payload["signal"],
            signal_name=payload["signalName"],
            stdout=payload["stdout"],
            stderr=payload["stderr"],
            stdout_bytes=payload["stdoutBytes"],
            stderr_bytes=payload["stderrBytes"],
            stdout_truncated=payload["stdoutTruncated"],
            stderr_truncated=payload["stderrTruncated"],
            max_output_bytes=payload["maxOutputBytes"],
            error=payload["error"],
            translated_files=tuple(payload["translatedFiles"]),
            unsupported=unsupported,
            metadata=dict(raw_metadata) if isinstance(raw_metadata, dict) else None,
        )


@functools.lru_cache(maxsize=1)
def _load_bundled_result_schema() -> dict[str, Any]:
    schema_file = resources.files("oap_cli.schemas").joinpath(
        "cli-tool-result-v1.schema.json"
    )
    return json.loads(schema_file.read_text(encoding="utf-8"))


def load_result_schema() -> dict[str, Any]:
    """Return a copy of the bundled cli-tool-result-v1 JSON Schema."""
    return dict(_load_bundled_result_schema())


@functools.lru_cache(maxsize=1)
def _result_validator() -> Draft202012Validator:
    schema = _load_bundled_result_schema()
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


def validate_result_id(result_id: str) -> str:
    """Validate a collision-safe, filesystem-safe result identifier."""
    if not isinstance(result_id, str) or not _RESULT_ID_RE.match(result_id):
        raise ResultValidationError(
            f"invalid result id {result_id!r}: must match {RESULT_ID_PATTERN}"
        )
    if ".." in result_id:
        raise ResultValidationError(
            f"invalid result id {result_id!r}: path traversal segments are forbidden"
        )
    return result_id


def generate_result_id(*, now: datetime | None = None) -> str:
    """Generate a collision-safe, UTC-ordered result identifier."""
    instant = now.astimezone(UTC) if now is not None else datetime.now(UTC)
    stamp = instant.strftime("%Y%m%dt%H%M%Sz").lower()
    suffix = secrets.token_hex(8)
    return validate_result_id(f"oap-{stamp}-{suffix}")


def format_utc_timestamp(instant: datetime) -> str:
    """Format a timezone-aware datetime as RFC 3339 UTC with millisecond precision."""
    utc_instant = instant.astimezone(UTC)
    return utc_instant.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def resolve_results_dir(
    results_dir: Path | str | None = None,
    *,
    env: Mapping[str, str] | None = None,
) -> Path:
    """Resolve the results root directory from explicit option, env var, or default."""
    if results_dir is not None:
        raw = str(results_dir).strip()
        if not raw:
            raise ResultValidationError("results_dir must not be empty")
        return Path(raw).expanduser()
    environ = env if env is not None else os.environ
    env_val = environ.get(ENV_RESULTS_DIR, "").strip()
    if env_val:
        return Path(env_val).expanduser()
    return DEFAULT_RESULTS_DIR


def validate_result_payload(payload: Mapping[str, Any]) -> None:
    """Validate a result dictionary against cli-tool-result-v1.schema.json."""
    validator = _result_validator()
    errors = sorted(
        validator.iter_errors(dict(payload)),
        key=lambda err: (list(err.absolute_path), err.message),
    )
    if errors:
        formatted = "; ".join(
            f"{'.'.join(str(part) for part in err.absolute_path) or '<root>'}: {err.message}"
            for err in errors
        )
        raise ResultValidationError(f"invalid cli-tool-result/v1 payload: {formatted}")


def _ensure_secure_results_root(root: Path) -> Path:
    """Ensure results root exists as a non-symlink directory with mode 0700."""
    if root.is_symlink():
        raise ResultError(f"refusing to use symlink as results directory: {root}")
    if root.exists():
        if not root.is_dir():
            raise ResultError(f"results path exists and is not a directory: {root}")
        os.chmod(root, 0o700)
    else:
        root.mkdir(parents=True, mode=0o700, exist_ok=True)
        os.chmod(root, 0o700)

    mode = stat.S_IMODE(root.stat().st_mode)
    if mode != 0o700:
        raise ResultError(
            f"failed to enforce 0700 permissions on results directory {root} (got {oct(mode)})"
        )
    return root.resolve()


def write_result_file(
    record: CliToolResult | Mapping[str, Any],
    *,
    results_dir: Path | str | None = None,
    env: Mapping[str, str] | None = None,
) -> Path:
    """Validate and atomically write one result JSON file with 0600 permissions."""
    payload = record.to_dict() if isinstance(record, CliToolResult) else dict(record)
    validate_result_payload(payload)
    result_id = validate_result_id(payload["id"])

    root = _ensure_secure_results_root(resolve_results_dir(results_dir, env=env))
    target = (root / f"{result_id}.json").resolve(strict=False)
    if target.parent != root:
        raise ResultValidationError(
            f"result path escapes results directory: {result_id!r}"
        )

    serialized = (
        json.dumps(payload, indent=2, sort_keys=False, ensure_ascii=True) + "\n"
    ).encode("utf-8")

    tmp_name = f".{result_id}.{secrets.token_hex(6)}.tmp"
    tmp_path = root / tmp_name
    fd: int | None = None
    try:
        fd = os.open(
            tmp_path,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL,
            0o600,
        )
        os.chmod(tmp_path, 0o600)
        with os.fdopen(fd, "wb") as handle:
            fd = None
            handle.write(serialized)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, target)
    except BaseException:
        if fd is not None:
            os.close(fd)
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise

    return target


def read_result_file(path: Path | str) -> CliToolResult:
    """Read and schema-validate a result JSON file."""
    file_path = Path(path)
    if not file_path.is_file():
        raise ResultError(f"result file not found: {file_path}")
    try:
        raw_text = file_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise ResultError(f"could not read result file {file_path}: {exc}") from exc
    try:
        parsed = json.loads(raw_text)
    except json.JSONDecodeError as exc:
        raise ResultValidationError(
            f"invalid JSON in result file {file_path}: {exc}"
        ) from exc
    if not isinstance(parsed, dict):
        raise ResultValidationError(
            f"result file {file_path} must contain a JSON object"
        )
    return CliToolResult.from_dict(parsed)


def build_child_env(
    *,
    parent_env: Mapping[str, str] | None = None,
    isolated_home: Path,
    results_dir: Path,
    runtime_id: str | None = None,
    allowlist: Sequence[str] = CHILD_ENV_ALLOWLIST,
) -> dict[str, str]:
    """Construct an allowlisted child environment with an isolated HOME and XDG paths.

    No provider API keys, tokens, or caller HOME credential paths are inherited.
    """
    source_env = parent_env if parent_env is not None else os.environ
    child_env: dict[str, str] = {}
    for key in allowlist:
        value = source_env.get(key)
        if value is not None:
            child_env[key] = value

    resolved_home = isolated_home.resolve()
    xdg_config = resolved_home / ".config"
    xdg_data = resolved_home / ".local" / "share"
    xdg_cache = resolved_home / ".cache"
    for directory in (xdg_config, xdg_data, xdg_cache):
        directory.mkdir(parents=True, mode=0o700, exist_ok=True)
        os.chmod(directory, 0o700)

    child_env["HOME"] = str(resolved_home)
    child_env["XDG_CONFIG_HOME"] = str(xdg_config)
    child_env["XDG_DATA_HOME"] = str(xdg_data)
    child_env["XDG_CACHE_HOME"] = str(xdg_cache)
    child_env[ENV_RESULTS_DIR] = str(results_dir)
    if runtime_id is not None:
        child_env["OAP_RUNTIME"] = runtime_id
    return child_env


def _decode_utf8_bounded(raw: bytes) -> str:
    """Decode raw bytes as UTF-8, trimming an incomplete trailing multi-byte sequence."""
    if not raw:
        return ""
    for trim in range(min(4, len(raw))):
        candidate = raw[: len(raw) - trim] if trim else raw
        try:
            return candidate.decode("utf-8")
        except UnicodeDecodeError:
            continue
    return raw.decode("utf-8", errors="replace")


def _drain_stream_bounded(
    stream: IO[bytes] | None,
    max_bytes: int,
    collector: dict[str, Any],
) -> None:
    """Drain a subprocess pipe, retaining at most max_bytes while counting total bytes."""
    buf = bytearray()
    total = 0
    if stream is not None:
        try:
            while True:
                chunk = stream.read(8192)
                if not chunk:
                    break
                total += len(chunk)
                remaining = max_bytes - len(buf)
                if remaining > 0:
                    buf.extend(chunk[:remaining])
        finally:
            stream.close()
    collector["bytes"] = bytes(buf)
    collector["total"] = total
    collector["truncated"] = total > max_bytes


def _signal_name_for_number(sig_num: int) -> str | None:
    try:
        return signal_module.Signals(sig_num).name
    except ValueError:
        return None


def run_cli_tool(
    command: Sequence[str],
    *,
    cwd: Path,
    results_dir: Path | str | None = None,
    env: Mapping[str, str] | None = None,
    parent_env: Mapping[str, str] | None = None,
    max_output_bytes: int = DEFAULT_MAX_OUTPUT_BYTES,
    kind: ResultKind = "tool_call",
    runtime: str | None = None,
    translated_files: Sequence[str] = (),
    unsupported: Sequence[UnsupportedItem] = (),
    metadata: Mapping[str, Any] | None = None,
) -> tuple[CliToolResult, Path]:
    """Execute a CLI command with bounded output and write a validated result file."""
    cmd_tuple = tuple(command)
    if not cmd_tuple:
        raise ResultValidationError("command must contain at least one argument")
    if max_output_bytes < 1:
        raise ResultValidationError("max_output_bytes must be at least 1")

    resolved_cwd = cwd.resolve()
    resolved_results_dir = _ensure_secure_results_root(
        resolve_results_dir(results_dir, env=parent_env)
    )
    result_id = generate_result_id()
    started_at = datetime.now(UTC)
    start_monotonic = time.monotonic()

    stdout_text = ""
    stderr_text = ""
    stdout_bytes = 0
    stderr_bytes = 0
    stdout_truncated = False
    stderr_truncated = False
    exit_code: int
    sig_num: int | None = None
    sig_name: str | None = None
    status: ResultStatus
    error_message: str | None = None

    with tempfile.TemporaryDirectory(prefix="oap-agent-home-") as temp_home_str:
        temp_home = Path(temp_home_str)
        os.chmod(temp_home, 0o700)
        child_env = (
            dict(env)
            if env is not None
            else build_child_env(
                parent_env=parent_env,
                isolated_home=temp_home,
                results_dir=resolved_results_dir,
                runtime_id=runtime,
            )
        )

        executable = cmd_tuple[0]
        resolved_binary = shutil.which(executable, path=child_env.get("PATH", ""))
        if resolved_binary is None:
            status = "missing_binary"
            exit_code = 127
            runtime_label = f" for runtime '{runtime}'" if runtime else ""
            error_message = (
                f"runtime binary {executable!r}{runtime_label} not found on PATH"
            )
        else:
            launch_argv = [resolved_binary, *cmd_tuple[1:]]
            try:
                proc = subprocess.Popen(
                    launch_argv,
                    cwd=str(resolved_cwd),
                    env=child_env,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                )
            except FileNotFoundError:
                status = "missing_binary"
                exit_code = 127
                runtime_label = f" for runtime '{runtime}'" if runtime else ""
                error_message = (
                    f"runtime binary {executable!r}{runtime_label} not found on PATH"
                )
            except OSError as exc:
                status = "error"
                exit_code = 126
                error_message = f"failed to execute {executable!r}: {exc}"
            else:
                out_box: dict[str, Any] = {}
                err_box: dict[str, Any] = {}
                t_out = threading.Thread(
                    target=_drain_stream_bounded,
                    args=(proc.stdout, max_output_bytes, out_box),
                    daemon=True,
                )
                t_err = threading.Thread(
                    target=_drain_stream_bounded,
                    args=(proc.stderr, max_output_bytes, err_box),
                    daemon=True,
                )
                t_out.start()
                t_err.start()
                raw_code = proc.wait()
                t_out.join()
                t_err.join()

                stdout_text = _decode_utf8_bounded(out_box["bytes"])
                stderr_text = _decode_utf8_bounded(err_box["bytes"])
                stdout_bytes = out_box["total"]
                stderr_bytes = err_box["total"]
                stdout_truncated = out_box["truncated"]
                stderr_truncated = err_box["truncated"]

                if raw_code < 0:
                    sig_num = -raw_code
                    sig_name = _signal_name_for_number(sig_num)
                    exit_code = min(255, 128 + sig_num)
                    status = "signaled"
                elif raw_code == 0:
                    exit_code = 0
                    status = "ok"
                else:
                    exit_code = raw_code & 0xFF
                    status = "failed"

    finished_at = datetime.now(UTC)
    duration_ms = max(0, int((time.monotonic() - start_monotonic) * 1000))

    record = CliToolResult(
        id=result_id,
        kind=kind,
        runtime=runtime,
        status=status,
        command=cmd_tuple,
        cwd=str(resolved_cwd),
        started_at=format_utc_timestamp(started_at),
        finished_at=format_utc_timestamp(finished_at),
        duration_ms=duration_ms,
        exit_code=exit_code,
        signal=sig_num,
        signal_name=sig_name,
        stdout=stdout_text,
        stderr=stderr_text,
        stdout_bytes=stdout_bytes,
        stderr_bytes=stderr_bytes,
        stdout_truncated=stdout_truncated,
        stderr_truncated=stderr_truncated,
        max_output_bytes=max_output_bytes,
        error=error_message,
        translated_files=tuple(translated_files),
        unsupported=tuple(unsupported),
        metadata=dict(metadata) if metadata is not None else None,
    )
    result_path = write_result_file(record, results_dir=resolved_results_dir)
    return record, result_path
