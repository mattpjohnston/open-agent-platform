"""Tests for the /tmp/oap-results/<id>.json CLI Tool Calling helpers and schema."""

from __future__ import annotations

import json
import os
import stat
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator
from oap_cli.results import (
    DEFAULT_RESULTS_DIR,
    ENV_RESULTS_DIR,
    RESULT_SCHEMA_VERSION,
    CliToolResult,
    ResultError,
    ResultValidationError,
    format_utc_timestamp,
    generate_result_id,
    load_result_schema,
    read_result_file,
    resolve_results_dir,
    run_cli_tool,
    validate_result_id,
    validate_result_payload,
    write_result_file,
)


def _sample_result(result_id: str | None = None) -> CliToolResult:
    now = format_utc_timestamp(datetime(2026, 12, 7, 16, 30, 0, tzinfo=UTC))
    return CliToolResult(
        id=result_id or generate_result_id(),
        kind="tool_call",
        runtime=None,
        status="ok",
        command=("echo", "hello"),
        cwd="/tmp/work",
        started_at=now,
        finished_at=now,
        duration_ms=5,
        exit_code=0,
        signal=None,
        signal_name=None,
        stdout="hello\n",
        stderr="",
        stdout_bytes=6,
        stderr_bytes=0,
        stdout_truncated=False,
        stderr_truncated=False,
        max_output_bytes=65536,
        error=None,
    )


class TestResultSchemaAndIds:
    def test_bundled_schema_is_valid_draft_2020_12(self) -> None:
        schema = load_result_schema()
        Draft202012Validator.check_schema(schema)
        assert schema["properties"]["schemaVersion"]["const"] == RESULT_SCHEMA_VERSION

    def test_generate_result_id_is_unique_and_filesystem_safe(self) -> None:
        ids = {generate_result_id() for _ in range(100)}
        assert len(ids) == 100
        for item in ids:
            assert item.startswith("oap-")
            assert validate_result_id(item) == item

    @pytest.mark.parametrize(
        "bad_id",
        [
            "",
            "../escape",
            "a/b",
            "a\\b",
            "foo..bar",
            ".leading-dot",
            "has space",
            "UPPERCASE",
            "a" * 129,
        ],
    )
    def test_validate_result_id_rejects_unsafe_or_traversal_ids(
        self, bad_id: str
    ) -> None:
        with pytest.raises(ResultValidationError):
            validate_result_id(bad_id)

    def test_resolve_results_dir_precedence(self, tmp_path: Path) -> None:
        explicit = tmp_path / "explicit"
        env_dir = tmp_path / "from-env"
        assert (
            resolve_results_dir(explicit, env={ENV_RESULTS_DIR: str(env_dir)})
            == explicit
        )
        assert (
            resolve_results_dir(None, env={ENV_RESULTS_DIR: str(env_dir)}) == env_dir
        )
        assert resolve_results_dir(None, env={}) == DEFAULT_RESULTS_DIR


class TestResultFileStorageAndValidation:
    def test_write_and_read_enforce_permissions_atomicity_and_schema(
        self, tmp_path: Path
    ) -> None:
        results_root = tmp_path / "oap-results"
        record = _sample_result()
        written = write_result_file(record, results_dir=results_root)

        assert written == results_root / f"{record.id}.json"
        assert stat.S_IMODE(results_root.stat().st_mode) == 0o700
        assert stat.S_IMODE(written.stat().st_mode) == 0o600
        assert [p.name for p in results_root.iterdir()] == [f"{record.id}.json"]

        loaded = read_result_file(written)
        assert loaded == record

    def test_write_rejects_symlink_results_root(self, tmp_path: Path) -> None:
        real_dir = tmp_path / "real"
        real_dir.mkdir()
        link_dir = tmp_path / "link"
        link_dir.symlink_to(real_dir)
        with pytest.raises(ResultError, match="symlink"):
            write_result_file(_sample_result(), results_dir=link_dir)

    def test_read_rejects_invalid_schema_and_malformed_json(
        self, tmp_path: Path
    ) -> None:
        bad_json = tmp_path / "bad.json"
        bad_json.write_text("{not-json", encoding="utf-8")
        with pytest.raises(ResultValidationError, match="invalid JSON"):
            read_result_file(bad_json)

        missing_field = tmp_path / "missing.json"
        payload = _sample_result().to_dict()
        del payload["exitCode"]
        missing_field.write_text(json.dumps(payload), encoding="utf-8")
        with pytest.raises(ResultValidationError, match="exitCode"):
            read_result_file(missing_field)

        extra_field = _sample_result().to_dict()
        extra_field["unexpected"] = True
        with pytest.raises(ResultValidationError, match="Additional properties"):
            validate_result_payload(extra_field)


class TestRunCliToolExecution:
    def _make_script(self, directory: Path, name: str, body: str) -> Path:
        script = directory / name
        script.write_text(f"#!{sys.executable}\n{body}", encoding="utf-8")
        os.chmod(script, 0o755)
        return script

    def test_run_cli_tool_bounds_stdout_and_stderr_safely_on_utf8_boundary(
        self, tmp_path: Path
    ) -> None:
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        results_dir = tmp_path / "results"
        # Emit multi-byte UTF-8 characters (3 bytes each) so byte limit cuts mid-codepoint.
        self._make_script(
            bin_dir,
            "noisy-tool",
            (
                "import sys\n"
                "sys.stdout.buffer.write('€'.encode('utf-8') * 40)\n"
                "sys.stderr.buffer.write(b'E' * 100)\n"
            ),
        )
        parent_env = {"PATH": f"{bin_dir}{os.pathsep}{os.environ.get('PATH', '')}"}
        result, result_path = run_cli_tool(
            ("noisy-tool",),
            cwd=tmp_path,
            results_dir=results_dir,
            parent_env=parent_env,
            max_output_bytes=20,
        )
        assert result.status == "ok"
        assert result.exit_code == 0
        assert result.stdout_bytes == 120
        assert result.stderr_bytes == 100
        assert result.stdout_truncated is True
        assert result.stderr_truncated is True
        assert "\ufffd" not in result.stdout
        assert len(result.stdout.encode("utf-8")) <= 20
        assert len(result.stderr.encode("utf-8")) == 20
        assert read_result_file(result_path) == result

    def test_run_cli_tool_handles_exit_0_exit_3_signal_and_missing_binary(
        self, tmp_path: Path
    ) -> None:
        bin_dir = tmp_path / "bin"
        bin_dir.mkdir()
        results_dir = tmp_path / "results"
        self._make_script(bin_dir, "ok-tool", "print('done')\n")
        self._make_script(bin_dir, "fail-tool", "import sys; sys.exit(3)\n")
        self._make_script(
            bin_dir,
            "kill-tool",
            "import os, signal; os.kill(os.getpid(), signal.SIGKILL)\n",
        )
        parent_env = {"PATH": str(bin_dir)}

        res_ok, path_ok = run_cli_tool(
            ("ok-tool",), cwd=tmp_path, results_dir=results_dir, parent_env=parent_env
        )
        assert res_ok.status == "ok"
        assert res_ok.exit_code == 0
        assert res_ok.signal is None
        assert read_result_file(path_ok).stdout == "done\n"

        res_fail, path_fail = run_cli_tool(
            ("fail-tool",), cwd=tmp_path, results_dir=results_dir, parent_env=parent_env
        )
        assert res_fail.status == "failed"
        assert res_fail.exit_code == 3
        assert res_fail.signal is None
        assert read_result_file(path_fail).exit_code == 3

        res_sig, path_sig = run_cli_tool(
            ("kill-tool",), cwd=tmp_path, results_dir=results_dir, parent_env=parent_env
        )
        assert res_sig.status == "signaled"
        assert res_sig.signal == 9
        assert res_sig.signal_name == "SIGKILL"
        assert res_sig.exit_code == 137
        assert read_result_file(path_sig).exit_code == 137

        res_missing, path_missing = run_cli_tool(
            ("no-such-binary",),
            cwd=tmp_path,
            results_dir=results_dir,
            parent_env=parent_env,
        )
        assert res_missing.status == "missing_binary"
        assert res_missing.exit_code == 127
        assert res_missing.error is not None
        assert "no-such-binary" in res_missing.error
        assert read_result_file(path_missing).status == "missing_binary"
