"""Real subprocess tests for oap agent run, credential isolation, and vendor neutrality."""

from __future__ import annotations

import json
import os
import re
import stat
import subprocess
import sys
from pathlib import Path

import pytest
import yaml
from oap_cli.results import CHILD_ENV_ALLOWLIST, ENV_RESULTS_DIR, read_result_file

REPO_ROOT = Path(__file__).resolve().parents[3]
OAP_BIN = Path(sys.executable).parent / "oap"
EXPECTED_RUNTIMES = ("claude", "codex", "copilot", "opencode", "pi")
EXPECTED_PRIMARY_FILES = {
    "claude": ".claude/settings.json",
    "codex": ".codex/config.toml",
    "copilot": ".github/copilot-instructions.md",
    "opencode": "opencode.json",
    "pi": ".pi/settings.json",
}


def _make_fake_runtime_binary(bin_dir: Path, name: str, script_body: str) -> Path:
    bin_dir.mkdir(parents=True, exist_ok=True)
    binary = bin_dir / name
    binary.write_text(f"#!{sys.executable}\n{script_body}", encoding="utf-8")
    os.chmod(binary, 0o755)
    return binary


def _write_sample_repo_config(work_dir: Path) -> None:
    oap_dir = work_dir / ".oap"
    oap_dir.mkdir(parents=True, exist_ok=True)
    (oap_dir / "config.yaml").write_text(
        yaml.safe_dump(
            {
                "schemaVersion": "oap/config/v1",
                "plugins": [{"id": "sample-plugin"}],
                "skills": [{"id": "release-check", "tier": "core"}],
                "settings": {
                    "model": "claude-sonnet-4-5",
                    "provider": "anthropic",
                    "instructions": ["Run ./scripts/test before committing."],
                    "logLevel": "debug",
                },
            },
            sort_keys=False,
        ),
        encoding="utf-8",
    )


def _run_oap(
    *args: str,
    cwd: Path,
    home: Path,
    extra_env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    assert OAP_BIN.is_file(), f"oap console script not installed at {OAP_BIN}"
    env = {
        key: val
        for key, val in os.environ.items()
        if key not in ("OAP_COMPANY_CONFIG", "OAP_GROUP_CONFIG", ENV_RESULTS_DIR)
    }
    env["HOME"] = str(home)
    if extra_env:
        env.update(extra_env)
    return subprocess.run(
        [str(OAP_BIN), *args],
        cwd=str(cwd),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )


def _extract_result_path(stdout: str) -> Path:
    for line in stdout.splitlines():
        if line.startswith("result_file: "):
            return Path(line.removeprefix("result_file: ").strip())
    raise AssertionError(f"missing 'result_file:' line in stdout:\n{stdout}")


class TestAgentRunSubprocess:
    @pytest.mark.parametrize("runtime_id", EXPECTED_RUNTIMES)
    def test_agent_run_all_five_runtimes_real_subprocess_with_sockets_blocked(
        self,
        runtime_id: str,
        tmp_path: Path,
        socket_blocker_env: dict[str, str],
    ) -> None:
        home = tmp_path / "home"
        home.mkdir()
        work = tmp_path / "work"
        work.mkdir()
        results_dir = tmp_path / "results"
        bin_dir = tmp_path / "bin"
        trace_file = tmp_path / f"trace-{runtime_id}.json"

        _write_sample_repo_config(work)
        _make_fake_runtime_binary(
            bin_dir,
            runtime_id,
            (
                "import json, os, sys\n"
                "from pathlib import Path\n"
                "args = sys.argv[1:]\n"
                "trace_idx = args.index('--trace')\n"
                "trace_path = Path(args[trace_idx + 1])\n"
                "trace_path.write_text(json.dumps({\n"
                "    'argv': args,\n"
                "    'cwd': os.getcwd(),\n"
                "    'runtime_env': os.environ.get('OAP_RUNTIME'),\n"
                "}), encoding='utf-8')\n"
                "print(f'ran {os.environ.get(\"OAP_RUNTIME\")} ok')\n"
            ),
        )

        extra_env = {
            **socket_blocker_env,
            "PATH": str(bin_dir),
            ENV_RESULTS_DIR: str(results_dir),
        }
        proc = _run_oap(
            "agent",
            "run",
            runtime_id,
            "--",
            "--trace",
            str(trace_file),
            "--task",
            "check",
            cwd=work,
            home=home,
            extra_env=extra_env,
        )
        assert proc.returncode == 0, proc.stderr
        assert f"runtime: {runtime_id}" in proc.stdout
        assert "status: ok" in proc.stdout
        # settings.logLevel is unsupported by every runtime and must be reported visibly.
        assert "warning: unsupported" in proc.stderr
        assert "settings.logLevel" in proc.stderr

        # Native translated files exist in working dir (never in HOME).
        primary = work / EXPECTED_PRIMARY_FILES[runtime_id]
        assert primary.is_file()
        assert not (home / EXPECTED_PRIMARY_FILES[runtime_id]).exists()

        # Fake binary executed in work dir with forwarded arguments.
        trace = json.loads(trace_file.read_text(encoding="utf-8"))
        assert Path(trace["cwd"]).resolve() == work.resolve()
        assert trace["argv"] == ["--trace", str(trace_file), "--task", "check"]
        assert trace["runtime_env"] == runtime_id

        # Result JSON validates against schema and enforces 0700/0600 permissions.
        result_path = _extract_result_path(proc.stdout)
        assert result_path.parent.resolve() == results_dir.resolve()
        assert stat.S_IMODE(results_dir.stat().st_mode) == 0o700
        assert stat.S_IMODE(result_path.stat().st_mode) == 0o600

        record = read_result_file(result_path)
        assert record.kind == "agent_run"
        assert record.runtime == runtime_id
        assert record.status == "ok"
        assert record.exit_code == 0
        assert record.stdout == f"ran {runtime_id} ok\n"
        assert EXPECTED_PRIMARY_FILES[runtime_id] in record.translated_files
        assert any(item.path == "settings.logLevel" for item in record.unsupported)

    def test_agent_run_exit_0_exit_3_signal_and_missing_binary(
        self,
        tmp_path: Path,
        socket_blocker_env: dict[str, str],
    ) -> None:
        home = tmp_path / "home"
        home.mkdir()
        work = tmp_path / "work"
        work.mkdir()
        results_dir = tmp_path / "results"
        bin_dir = tmp_path / "bin"
        _write_sample_repo_config(work)

        _make_fake_runtime_binary(
            bin_dir,
            "claude",
            (
                "import os, signal, sys\n"
                "mode = sys.argv[1] if len(sys.argv) > 1 else 'ok'\n"
                "if mode == 'ok':\n"
                "    print('exit-zero')\n"
                "    sys.exit(0)\n"
                "if mode == 'fail3':\n"
                "    print('failing-3', file=sys.stderr)\n"
                "    sys.exit(3)\n"
                "if mode == 'kill':\n"
                "    os.kill(os.getpid(), signal.SIGKILL)\n"
            ),
        )
        base_env = {**socket_blocker_env, "PATH": str(bin_dir)}

        # Exit 0
        p0 = _run_oap(
            "agent",
            "run",
            "claude",
            "--results-dir",
            str(results_dir),
            "--",
            "ok",
            cwd=work,
            home=home,
            extra_env=base_env,
        )
        assert p0.returncode == 0
        r0 = read_result_file(_extract_result_path(p0.stdout))
        assert r0.status == "ok"
        assert r0.exit_code == 0
        assert r0.signal is None

        # Exit 3
        p3 = _run_oap(
            "agent",
            "run",
            "claude",
            "--results-dir",
            str(results_dir),
            "--",
            "fail3",
            cwd=work,
            home=home,
            extra_env=base_env,
        )
        assert p3.returncode == 3
        r3 = read_result_file(_extract_result_path(p3.stdout))
        assert r3.status == "failed"
        assert r3.exit_code == 3
        assert r3.stderr == "failing-3\n"

        # Killed by signal (SIGKILL -> 128 + 9 = 137)
        psig = _run_oap(
            "agent",
            "run",
            "claude",
            "--results-dir",
            str(results_dir),
            "--",
            "kill",
            cwd=work,
            home=home,
            extra_env=base_env,
        )
        assert psig.returncode == 137
        rsig = read_result_file(_extract_result_path(psig.stdout))
        assert rsig.status == "signaled"
        assert rsig.signal == 9
        assert rsig.signal_name == "SIGKILL"
        assert rsig.exit_code == 137

        # Missing binary -> exit 127, clear stderr, result file still written
        empty_bin = tmp_path / "empty-bin"
        empty_bin.mkdir()
        pmiss = _run_oap(
            "agent",
            "run",
            "codex",
            "--results-dir",
            str(results_dir),
            cwd=work,
            home=home,
            extra_env={**socket_blocker_env, "PATH": str(empty_bin)},
        )
        assert pmiss.returncode == 127
        assert "not found on PATH" in pmiss.stderr
        assert "codex" in pmiss.stderr
        rmiss = read_result_file(_extract_result_path(pmiss.stdout))
        assert rmiss.status == "missing_binary"
        assert rmiss.exit_code == 127
        assert rmiss.error is not None
        assert "codex" in rmiss.error

    def test_unknown_runtime_exits_2_and_names_all_five_valid_choices(
        self,
        tmp_path: Path,
        socket_blocker_env: dict[str, str],
    ) -> None:
        home = tmp_path / "home"
        home.mkdir()
        work = tmp_path / "work"
        work.mkdir()

        proc = _run_oap(
            "agent",
            "run",
            "nonsense",
            cwd=work,
            home=home,
            extra_env=socket_blocker_env,
        )
        assert proc.returncode == 2
        assert "nonsense" in proc.stderr
        for choice in EXPECTED_RUNTIMES:
            assert choice in proc.stderr

    def test_agent_run_supports_target_dir_layer_overrides_and_max_output_bytes(
        self,
        tmp_path: Path,
        socket_blocker_env: dict[str, str],
    ) -> None:
        home = tmp_path / "home"
        home.mkdir()
        work = tmp_path / "work"
        work.mkdir()
        target_dir = tmp_path / "translated-out"
        target_dir.mkdir()
        results_dir = tmp_path / "results"
        bin_dir = tmp_path / "bin"

        company_cfg = tmp_path / "company.yaml"
        company_cfg.write_text(
            yaml.safe_dump(
                {
                    "schemaVersion": "oap/config/v1",
                    "plugins": [],
                    "skills": [{"id": "org-lint", "tier": "always-on"}],
                    "settings": {"model": "company-model"},
                },
                sort_keys=False,
            ),
            encoding="utf-8",
        )
        group_cfg = tmp_path / "group.yaml"
        group_cfg.write_text(
            yaml.safe_dump(
                {
                    "schemaVersion": "oap/config/v1",
                    "plugins": [],
                    "skills": [],
                    "settings": {"model": "group-model", "reasoningEffort": "high"},
                },
                sort_keys=False,
            ),
            encoding="utf-8",
        )

        _make_fake_runtime_binary(
            bin_dir,
            "pi",
            "print('X' * 200)\n",
        )
        proc = _run_oap(
            "agent",
            "run",
            "pi",
            "--target-dir",
            str(target_dir),
            "--company-config",
            str(company_cfg),
            "--group-config",
            str(group_cfg),
            "--results-dir",
            str(results_dir),
            "--max-output-bytes",
            "32",
            cwd=work,
            home=home,
            extra_env={**socket_blocker_env, "PATH": str(bin_dir)},
        )
        assert proc.returncode == 0, proc.stderr
        assert (target_dir / ".pi" / "settings.json").is_file()
        assert not (work / ".pi").exists()
        pi_settings = json.loads(
            (target_dir / ".pi" / "settings.json").read_text(encoding="utf-8")
        )
        assert pi_settings["defaultModel"] == "group-model"
        assert pi_settings["defaultThinkingLevel"] == "high"

        record = read_result_file(_extract_result_path(proc.stdout))
        assert record.stdout_truncated is True
        assert record.stdout_bytes == 201
        assert len(record.stdout.encode("utf-8")) == 32


class TestCredentialIsolationAndVendorNeutrality:
    def test_planted_credentials_and_home_secret_files_never_reach_child_or_outputs(
        self,
        tmp_path: Path,
        socket_blocker_env: dict[str, str],
    ) -> None:
        home = tmp_path / "home"
        home.mkdir()
        work = tmp_path / "work"
        work.mkdir()
        results_dir = tmp_path / "results"
        bin_dir = tmp_path / "bin"
        trace_file = tmp_path / "cred-trace.json"

        _write_sample_repo_config(work)

        planted_env_secrets = {
            "ANTHROPIC_API_KEY": "sk-ant-planted-secret-001",
            "OPENAI_API_KEY": "sk-openai-planted-secret-002",
            "GEMINI_API_KEY": "aiza-planted-secret-003",
            "GITHUB_TOKEN": "ghp-planted-secret-004",
            "AWS_SECRET_ACCESS_KEY": "aws-planted-secret-005",
        }
        planted_home_files = {
            ".netrc": "machine api.example.com password planted-netrc-secret-006\n",
            ".claude/.credentials.json": '{"token": "planted-claude-file-secret-007"}\n',
            ".codex/auth.json": '{"api_key": "planted-codex-file-secret-008"}\n',
            ".config/gh/hosts.yml": "github.com:\n  oauth_token: planted-gh-secret-009\n",
        }
        for rel, content in planted_home_files.items():
            file_path = home / rel
            file_path.parent.mkdir(parents=True, exist_ok=True)
            file_path.write_text(content, encoding="utf-8")

        _make_fake_runtime_binary(
            bin_dir,
            "claude",
            (
                "import json, os, sys\n"
                "from pathlib import Path\n"
                "trace_path = Path(sys.argv[2])\n"
                "child_home = Path(os.environ.get('HOME', ''))\n"
                "probes = [\n"
                "    '.netrc',\n"
                "    '.claude/.credentials.json',\n"
                "    '.codex/auth.json',\n"
                "    '.config/gh/hosts.yml',\n"
                "]\n"
                "visible_files = [p for p in probes if (child_home / p).exists()]\n"
                "trace_path.write_text(json.dumps({\n"
                "    'env': dict(os.environ),\n"
                "    'home': str(child_home),\n"
                "    'visible_credential_files': visible_files,\n"
                "}), encoding='utf-8')\n"
                "print('child-ok')\n"
            ),
        )

        extra_env = {
            **socket_blocker_env,
            **planted_env_secrets,
            "PATH": str(bin_dir),
            ENV_RESULTS_DIR: str(results_dir),
        }
        proc = _run_oap(
            "agent",
            "run",
            "claude",
            "--",
            "--trace",
            str(trace_file),
            cwd=work,
            home=home,
            extra_env=extra_env,
        )
        assert proc.returncode == 0, proc.stderr

        trace = json.loads(trace_file.read_text(encoding="utf-8"))
        child_env: dict[str, str] = trace["env"]

        # Child env contains ONLY allowlisted parent vars plus OAP's isolated paths.
        allowed_keys = set(CHILD_ENV_ALLOWLIST) | {
            "HOME",
            "XDG_CONFIG_HOME",
            "XDG_DATA_HOME",
            "XDG_CACHE_HOME",
            ENV_RESULTS_DIR,
            "OAP_RUNTIME",
            # Python startup internals on some platforms (none are credentials)
            "__PYVENV_LAUNCHER__",
            "LC_CTYPE",
        }
        unexpected = set(child_env) - allowed_keys
        assert not unexpected, f"Unexpected env vars passed to child: {unexpected}"

        for secret_key, secret_val in planted_env_secrets.items():
            assert secret_key not in child_env
            assert secret_val not in json.dumps(child_env)

        # Child HOME is isolated; none of the planted HOME credential files are visible.
        assert Path(trace["home"]).resolve() != home.resolve()
        assert trace["visible_credential_files"] == []

        # None of the planted secret values appear in result JSON, translated files, or logs.
        all_secret_values = [
            *planted_env_secrets.values(),
            "planted-netrc-secret-006",
            "planted-claude-file-secret-007",
            "planted-codex-file-secret-008",
            "planted-gh-secret-009",
        ]
        result_path = _extract_result_path(proc.stdout)
        result_text = result_path.read_text(encoding="utf-8")
        combined_outputs = [proc.stdout, proc.stderr, result_text]
        for file_path in work.rglob("*"):
            if file_path.is_file():
                combined_outputs.append(file_path.read_text(encoding="utf-8"))
        corpus = "\n".join(combined_outputs)
        for secret_val in all_secret_values:
            assert secret_val not in corpus, f"Leaked secret {secret_val!r} in outputs"

    def test_oap_cli_source_stays_strictly_vendor_neutral(self) -> None:
        cli_src = REPO_ROOT / "packages" / "oap-cli" / "src"
        vendor_pattern = re.compile(
            r"\b(claude|copilot|opencode|codex|anthropic|openai)\b",
            re.IGNORECASE,
        )
        hits: list[str] = []
        for path in sorted(cli_src.rglob("*")):
            if not path.is_file() or "__pycache__" in path.parts or path.suffix == ".pyc":
                continue
            text = path.read_text(encoding="utf-8")
            for lineno, line in enumerate(text.splitlines(), start=1):
                match = vendor_pattern.search(line)
                if match:
                    rel = path.relative_to(REPO_ROOT).as_posix()
                    hits.append(f"{rel}:{lineno}: {match.group(0)}")
        assert not hits, f"Vendor runtime names leaked into oap-cli/src: {hits}"
