"""Real subprocess CLI tests for oap init, oap plugin add, oap skill add, and oap config show."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[3]
CONFIG_FIXTURES = REPO_ROOT / "packages" / "oap-core" / "tests" / "fixtures" / "config"
OAP_BIN = Path(sys.executable).parent / "oap"


def _isolated_env(
    home: Path,
    extra: dict[str, str] | None = None,
) -> dict[str, str]:
    env = {
        key: val
        for key, val in os.environ.items()
        if key not in ("OAP_COMPANY_CONFIG", "OAP_GROUP_CONFIG")
    }
    env["HOME"] = str(home)
    if extra:
        env.update(extra)
    return env


def _run_oap(
    *args: str,
    cwd: Path,
    home: Path,
    extra_env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    assert OAP_BIN.is_file(), f"oap console script not installed at {OAP_BIN}"
    return subprocess.run(
        [str(OAP_BIN), *args],
        cwd=str(cwd),
        env=_isolated_env(home, extra_env),
        capture_output=True,
        text=True,
        check=False,
    )


def _init_git_repo(repo_dir: Path) -> None:
    repo_dir.mkdir(parents=True, exist_ok=True)
    proc = subprocess.run(
        ["git", "init", "-q"],
        cwd=str(repo_dir),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr


def _write_socket_blocker(site_dir: Path) -> None:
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


class TestOapInitCli:
    def test_init_creates_repo_config_is_idempotent_and_refuses_silent_overwrite(
        self, tmp_path: Path
    ) -> None:
        home = tmp_path / "home"
        home.mkdir()
        repo = tmp_path / "empty-repo"
        _init_git_repo(repo)

        first = _run_oap("init", cwd=repo, home=home)
        assert first.returncode == 0, first.stderr
        assert "created:" in first.stdout

        config_path = repo / ".oap" / "config.yaml"
        assert config_path.is_file()
        first_bytes = config_path.read_bytes()

        validate_proc = _run_oap(
            "validate", "config", str(config_path), cwd=repo, home=home
        )
        assert validate_proc.returncode == 0, validate_proc.stderr

        # Stage and commit nothing; verify git status before/after second run
        status_before = subprocess.run(
            ["git", "status", "--porcelain"],
            cwd=str(repo),
            capture_output=True,
            text=True,
            check=True,
        ).stdout

        second = _run_oap("init", cwd=repo, home=home)
        assert second.returncode == 0, second.stderr
        assert "unchanged:" in second.stdout
        assert config_path.read_bytes() == first_bytes

        status_after = subprocess.run(
            ["git", "status", "--porcelain"],
            cwd=str(repo),
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        assert status_after == status_before

        # Modify existing file; init must refuse to overwrite silently
        custom_text = (
            "schemaVersion: oap/config/v1\n"
            "plugins: []\n"
            "skills: []\n"
            "settings:\n"
            "  team: custom\n"
        )
        config_path.write_text(custom_text, encoding="utf-8")

        refused = _run_oap("init", cwd=repo, home=home)
        assert refused.returncode == 1
        assert str(config_path) in refused.stderr
        assert "refusing to overwrite" in refused.stderr
        assert config_path.read_text(encoding="utf-8") == custom_text

        # Explicit --force replaces the file cleanly
        forced = _run_oap("init", "--force", cwd=repo, home=home)
        assert forced.returncode == 0, forced.stderr
        assert "overwritten:" in forced.stdout
        assert config_path.read_bytes() == first_bytes

        # --working-dir initializes a subproject config without overwriting repo root
        subproject = repo / "packages" / "sub"
        subproject.mkdir(parents=True)
        sub_init = _run_oap("init", "--working-dir", cwd=subproject, home=home)
        assert sub_init.returncode == 0, sub_init.stderr
        assert (subproject / ".oap" / "config.yaml").is_file()


class TestOapPluginAddCli:
    @pytest.mark.parametrize(
        ("fixture_name", "plugin_id", "contract_kind", "contract_file"),
        [
            (
                "valid-coding-plugin",
                "sample-coding-plugin",
                "coding-agent",
                "coding-agent.yaml",
            ),
            (
                "valid-domain-plugin",
                "sample-domain-plugin",
                "domain-pack",
                "domain-pack.yaml",
            ),
        ],
    )
    def test_plugin_add_installs_passes_validate_and_skill_lint_and_is_idempotent(
        self,
        tmp_path: Path,
        fixture_name: str,
        plugin_id: str,
        contract_kind: str,
        contract_file: str,
    ) -> None:
        home = tmp_path / "home"
        home.mkdir()
        repo = tmp_path / "repo"
        _init_git_repo(repo)
        fixture = CONFIG_FIXTURES / "plugins" / fixture_name

        first = _run_oap("plugin", "add", str(fixture), cwd=repo, home=home)
        assert first.returncode == 0, first.stderr
        assert f"installed: plugin {plugin_id}" in first.stdout

        installed_dir = home / ".oap" / "plugins" / plugin_id
        user_config = home / ".oap.yaml"
        assert installed_dir.is_dir()
        assert user_config.is_file()

        # Installed result passes oap validate AND oap skill-lint
        val_contract = _run_oap(
            "validate",
            contract_kind,
            str(installed_dir / contract_file),
            cwd=repo,
            home=home,
        )
        assert val_contract.returncode == 0, val_contract.stderr

        lint_proc = _run_oap("skill-lint", str(installed_dir), cwd=repo, home=home)
        assert lint_proc.returncode == 0, lint_proc.stderr

        val_cfg = _run_oap("validate", "config", str(user_config), cwd=repo, home=home)
        assert val_cfg.returncode == 0, val_cfg.stderr

        # Second add is idempotent
        before_bytes = user_config.read_bytes()
        second = _run_oap("plugin", "add", str(fixture), cwd=repo, home=home)
        assert second.returncode == 0, second.stderr
        assert f"unchanged: plugin {plugin_id}" in second.stdout
        assert user_config.read_bytes() == before_bytes

    def test_plugin_add_rejects_invalid_contract_and_leaves_nothing_installed(
        self, tmp_path: Path
    ) -> None:
        home = tmp_path / "home"
        home.mkdir()
        repo = tmp_path / "repo"
        _init_git_repo(repo)
        bad_fixture = CONFIG_FIXTURES / "plugins" / "invalid-contract-plugin"

        proc = _run_oap("plugin", "add", str(bad_fixture), cwd=repo, home=home)
        assert proc.returncode == 1
        assert "coding-agent.yaml" in proc.stderr
        assert "publish.workerHoldsForgeCredentials" in proc.stderr
        assert "const" in proc.stderr
        assert not (home / ".oap").exists()
        assert not (home / ".oap.yaml").exists()

    def test_plugin_add_rejects_invalid_skill_and_leaves_nothing_installed(
        self, tmp_path: Path
    ) -> None:
        home = tmp_path / "home"
        home.mkdir()
        repo = tmp_path / "repo"
        _init_git_repo(repo)
        bad_fixture = CONFIG_FIXTURES / "plugins" / "invalid-skill-plugin"

        proc = _run_oap("plugin", "add", str(bad_fixture), cwd=repo, home=home)
        assert proc.returncode == 1
        assert "rule=SL-001" in proc.stderr
        assert "SKILL.md" in proc.stderr
        assert not (home / ".oap").exists()
        assert not (home / ".oap.yaml").exists()

    def test_plugin_add_rejects_mcp_json_and_remote_url(self, tmp_path: Path) -> None:
        home = tmp_path / "home"
        home.mkdir()
        repo = tmp_path / "repo"
        _init_git_repo(repo)

        # Materialize .mcp.json only inside tmp_path (never tracked in git)
        staged_bad = tmp_path / "plugin-with-mcp"
        shutil.copytree(CONFIG_FIXTURES / "plugins" / "valid-coding-plugin", staged_bad)
        (staged_bad / ".mcp.json").write_text('{"mcpServers": {}}\n', encoding="utf-8")

        mcp_proc = _run_oap("plugin", "add", str(staged_bad), cwd=repo, home=home)
        assert mcp_proc.returncode == 1
        assert "rule=SL-G02" in mcp_proc.stderr
        assert not (home / ".oap").exists()
        assert not (home / ".oap.yaml").exists()

        url_proc = _run_oap(
            "plugin", "add", "https://example.com/plugin.git", cwd=repo, home=home
        )
        assert url_proc.returncode == 2
        assert "local directory path" in url_proc.stderr

    def test_plugin_add_rejects_malformed_existing_user_config_without_partial_install(
        self, tmp_path: Path
    ) -> None:
        home = tmp_path / "home"
        home.mkdir()
        repo = tmp_path / "repo"
        _init_git_repo(repo)
        bad_user_cfg = home / ".oap.yaml"
        bad_user_cfg.write_text("schemaVersion: [broken\n", encoding="utf-8")

        proc = _run_oap(
            "plugin",
            "add",
            str(CONFIG_FIXTURES / "plugins" / "valid-coding-plugin"),
            cwd=repo,
            home=home,
        )
        assert proc.returncode == 2
        assert str(bad_user_cfg) in proc.stderr
        assert not (home / ".oap").exists()

    def test_plugin_add_rejects_escaping_symlink_and_supports_repo_scope(
        self, tmp_path: Path
    ) -> None:
        home = tmp_path / "home"
        home.mkdir()
        repo = tmp_path / "repo"
        _init_git_repo(repo)

        outside_secret = tmp_path / "outside.txt"
        outside_secret.write_text("do-not-follow\n", encoding="utf-8")
        symlink_plugin = tmp_path / "symlink-plugin"
        shutil.copytree(
            CONFIG_FIXTURES / "plugins" / "valid-coding-plugin", symlink_plugin
        )
        (symlink_plugin / "escape.txt").symlink_to(outside_secret)

        bad_proc = _run_oap("plugin", "add", str(symlink_plugin), cwd=repo, home=home)
        assert bad_proc.returncode == 1
        assert "symlink" in bad_proc.stderr
        assert not (home / ".oap").exists()

        # Repository scope installs into <git-root>/.oap/
        repo_proc = _run_oap(
            "plugin",
            "add",
            "--scope",
            "repository",
            str(CONFIG_FIXTURES / "plugins" / "valid-coding-plugin"),
            cwd=repo,
            home=home,
        )
        assert repo_proc.returncode == 0, repo_proc.stderr
        assert (repo / ".oap" / "plugins" / "sample-coding-plugin").is_dir()
        assert (repo / ".oap" / "config.yaml").is_file()

        # Repository scope outside a git repo exits 2
        non_git = tmp_path / "non-git"
        non_git.mkdir()
        outside_proc = _run_oap(
            "plugin",
            "add",
            "--scope",
            "repository",
            str(CONFIG_FIXTURES / "plugins" / "valid-coding-plugin"),
            cwd=non_git,
            home=home,
        )
        assert outside_proc.returncode == 2
        assert "git repository" in outside_proc.stderr


class TestOapSkillAddCli:
    def test_skill_add_installs_passes_skill_lint_and_validate_and_is_idempotent(
        self, tmp_path: Path
    ) -> None:
        home = tmp_path / "home"
        home.mkdir()
        repo = tmp_path / "repo"
        _init_git_repo(repo)
        fixture = (
            CONFIG_FIXTURES / "skills" / "valid-standalone-skill" / "release-check"
        )

        first = _run_oap("skill", "add", str(fixture), cwd=repo, home=home)
        assert first.returncode == 0, first.stderr
        assert "installed: skill release-check" in first.stdout

        installed_dir = home / ".oap" / "skills" / "release-check"
        user_config = home / ".oap.yaml"
        assert installed_dir.is_dir()
        assert user_config.is_file()

        lint_proc = _run_oap("skill-lint", str(installed_dir), cwd=repo, home=home)
        assert lint_proc.returncode == 0, lint_proc.stderr

        val_cfg = _run_oap("validate", "config", str(user_config), cwd=repo, home=home)
        assert val_cfg.returncode == 0, val_cfg.stderr

        before_bytes = user_config.read_bytes()
        second = _run_oap("skill", "add", str(fixture), cwd=repo, home=home)
        assert second.returncode == 0, second.stderr
        assert "unchanged: skill release-check" in second.stdout
        assert user_config.read_bytes() == before_bytes

    def test_skill_add_rejects_lint_and_manifest_failures_with_zero_partial_state(
        self, tmp_path: Path
    ) -> None:
        home = tmp_path / "home"
        home.mkdir()
        repo = tmp_path / "repo"
        _init_git_repo(repo)

        bad_rule = (
            CONFIG_FIXTURES / "skills" / "invalid-standalone-skill" / "missing-trigger"
        )
        proc_rule = _run_oap("skill", "add", str(bad_rule), cwd=repo, home=home)
        assert proc_rule.returncode == 1
        assert "rule=SL-001" in proc_rule.stderr
        assert "SKILL.md" in proc_rule.stderr
        assert not (home / ".oap").exists()
        assert not (home / ".oap.yaml").exists()

        bad_manifest = (
            CONFIG_FIXTURES / "skills" / "invalid-manifest-skill" / "drifted-skill"
        )
        proc_manifest = _run_oap("skill", "add", str(bad_manifest), cwd=repo, home=home)
        assert proc_manifest.returncode == 1
        assert "rule=SL-G01" in proc_manifest.stderr
        assert not (home / ".oap").exists()
        assert not (home / ".oap.yaml").exists()

        # Optional invalid contract inside a skill directory is also rejected via oap validate
        skill_with_bad_contract = tmp_path / "release-check"
        shutil.copytree(
            CONFIG_FIXTURES / "skills" / "valid-standalone-skill" / "release-check",
            skill_with_bad_contract,
        )
        shutil.copy2(
            CONFIG_FIXTURES
            / "plugins"
            / "invalid-contract-plugin"
            / "coding-agent.yaml",
            skill_with_bad_contract / "coding-agent.yaml",
        )
        proc_contract = _run_oap(
            "skill", "add", str(skill_with_bad_contract), cwd=repo, home=home
        )
        assert proc_contract.returncode == 1
        assert "publish.workerHoldsForgeCredentials" in proc_contract.stderr
        assert not (home / ".oap").exists()
        assert not (home / ".oap.yaml").exists()

        url_proc = _run_oap(
            "skill", "add", "git@example.com:org/skill.git", cwd=repo, home=home
        )
        assert url_proc.returncode == 2
        assert "local directory path" in url_proc.stderr

        # Passing a multi-skill plugin root to skill add exits 1 with guidance
        plugin_root = CONFIG_FIXTURES / "plugins" / "valid-coding-plugin"
        wrong_kind = _run_oap("skill", "add", str(plugin_root), cwd=repo, home=home)
        assert wrong_kind.returncode == 1
        assert "oap plugin add" in wrong_kind.stderr

        # validate config rejects malformed YAML (exit 2) and unknown schemaVersion (exit 1)
        bad_syntax = tmp_path / "broken.yaml"
        bad_syntax.write_text("schemaVersion: [broken\n", encoding="utf-8")
        assert (
            _run_oap(
                "validate", "config", str(bad_syntax), cwd=repo, home=home
            ).returncode
            == 2
        )
        bad_schema = tmp_path / "wrong-version.yaml"
        bad_schema.write_text("schemaVersion: oap/config/v99\n", encoding="utf-8")
        assert (
            _run_oap(
                "validate", "config", str(bad_schema), cwd=repo, home=home
            ).returncode
            == 1
        )


class TestOapConfigShowCli:
    def test_config_show_displays_merged_six_layers_provenance_and_conflicts(
        self, tmp_path: Path
    ) -> None:
        home = tmp_path / "home"
        home.mkdir()
        repo = tmp_path / "repo"
        _init_git_repo(repo)
        subproject = repo / "services" / "api"
        subproject.mkdir(parents=True)

        company_file = tmp_path / "company.yaml"
        company_file.write_text(
            yaml.safe_dump(
                {
                    "schemaVersion": "oap/config/v1",
                    "plugins": [{"id": "company-guard"}],
                    "settings": {"logLevel": "warn", "companyOnly": True},
                },
                sort_keys=False,
            ),
            encoding="utf-8",
        )
        group_file = tmp_path / "group.yaml"
        group_file.write_text(
            yaml.safe_dump(
                {
                    "schemaVersion": "oap/config/v1",
                    "settings": {"groupOnly": True},
                },
                sort_keys=False,
            ),
            encoding="utf-8",
        )
        (repo / ".oap").mkdir()
        (repo / ".oap" / "config.yaml").write_text(
            yaml.safe_dump(
                {
                    "schemaVersion": "oap/config/v1",
                    "plugins": [{"id": "repo-plugin"}],
                    "settings": {"logLevel": "info", "repoOnly": True},
                },
                sort_keys=False,
            ),
            encoding="utf-8",
        )
        (subproject / ".oap").mkdir()
        (subproject / ".oap" / "config.yaml").write_text(
            yaml.safe_dump(
                {
                    "schemaVersion": "oap/config/v1",
                    "skills": [{"id": "api-skill"}],
                    "settings": {"subprojectOnly": True},
                },
                sort_keys=False,
            ),
            encoding="utf-8",
        )
        (home / ".oap.yaml").write_text(
            yaml.safe_dump(
                {
                    "schemaVersion": "oap/config/v1",
                    "skills": [{"id": "user-skill"}],
                    "settings": {"userOnly": True},
                },
                sort_keys=False,
            ),
            encoding="utf-8",
        )
        (subproject / ".oap.local.yaml").write_text(
            yaml.safe_dump(
                {
                    "schemaVersion": "oap/config/v1",
                    "settings": {"logLevel": "debug", "localOnly": True},
                },
                sort_keys=False,
            ),
            encoding="utf-8",
        )

        json_proc = _run_oap(
            "config",
            "show",
            "--format",
            "json",
            "--company-config",
            str(company_file),
            "--group-config",
            str(group_file),
            cwd=subproject,
            home=home,
        )
        assert json_proc.returncode == 0, json_proc.stderr
        payload = json.loads(json_proc.stdout)
        assert [p["id"] for p in payload["config"]["plugins"]] == [
            "company-guard",
            "repo-plugin",
        ]
        assert [s["id"] for s in payload["config"]["skills"]] == [
            "api-skill",
            "user-skill",
        ]
        assert payload["config"]["settings"] == {
            "logLevel": "debug",
            "companyOnly": True,
            "groupOnly": True,
            "repoOnly": True,
            "subprojectOnly": True,
            "userOnly": True,
            "localOnly": True,
        }
        assert payload["provenance"]["settings.logLevel"] == [
            "company",
            "repository",
            "local_override",
        ]
        assert len(payload["conflicts"]) == 2
        assert payload["conflicts"][-1]["winningLayer"] == "local_override"
        assert payload["conflicts"][-1]["overriddenLayer"] == "repository"

        text_proc = _run_oap(
            "config",
            "show",
            "--company-config",
            str(company_file),
            "--group-config",
            str(group_file),
            cwd=subproject,
            home=home,
        )
        assert text_proc.returncode == 0, text_proc.stderr
        assert "# Provenance" in text_proc.stdout
        assert "local_override='debug' overrode repository='info'" in text_proc.stdout

        yaml_proc = _run_oap(
            "config",
            "show",
            "--format",
            "yaml",
            "--company-config",
            str(company_file),
            "--group-config",
            str(group_file),
            cwd=subproject,
            home=home,
        )
        assert yaml_proc.returncode == 0, yaml_proc.stderr
        yaml_payload = yaml.safe_load(yaml_proc.stdout)
        assert yaml_payload["config"]["settings"]["logLevel"] == "debug"

    def test_config_show_exits_nonzero_and_names_malformed_file(
        self, tmp_path: Path
    ) -> None:
        home = tmp_path / "home"
        home.mkdir()
        work = tmp_path / "work"
        work.mkdir()
        bad_file = work / ".oap.local.yaml"
        bad_file.write_text("schemaVersion: oap/config/v99\n", encoding="utf-8")

        proc = _run_oap("config", "show", cwd=work, home=home)
        assert proc.returncode == 1
        assert str(bad_file) in proc.stderr


class TestNoNetworkSubprocessGuard:
    def test_socket_blocker_catches_real_socket_attempt(self, tmp_path: Path) -> None:
        site_dir = tmp_path / "site"
        _write_socket_blocker(site_dir)
        env = dict(os.environ)
        env["PYTHONPATH"] = str(site_dir)
        proc = subprocess.run(
            [sys.executable, "-c", "import socket; socket.socket()"],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode != 0
        assert "network access is forbidden" in proc.stderr

    def test_all_cli_commands_succeed_with_sockets_blocked(
        self, tmp_path: Path
    ) -> None:
        site_dir = tmp_path / "site"
        _write_socket_blocker(site_dir)
        home = tmp_path / "home"
        home.mkdir()
        repo = tmp_path / "repo"
        _init_git_repo(repo)
        extra = {"PYTHONPATH": str(site_dir)}

        init_proc = _run_oap("init", cwd=repo, home=home, extra_env=extra)
        assert init_proc.returncode == 0, init_proc.stderr

        plugin_proc = _run_oap(
            "plugin",
            "add",
            str(CONFIG_FIXTURES / "plugins" / "valid-coding-plugin"),
            cwd=repo,
            home=home,
            extra_env=extra,
        )
        assert plugin_proc.returncode == 0, plugin_proc.stderr

        skill_proc = _run_oap(
            "skill",
            "add",
            str(
                CONFIG_FIXTURES / "skills" / "valid-standalone-skill" / "release-check"
            ),
            cwd=repo,
            home=home,
            extra_env=extra,
        )
        assert skill_proc.returncode == 0, skill_proc.stderr

        show_proc = _run_oap(
            "config", "show", "--format", "json", cwd=repo, home=home, extra_env=extra
        )
        assert show_proc.returncode == 0, show_proc.stderr

        val_proc = _run_oap(
            "validate",
            "coding-agent",
            str(
                home / ".oap" / "plugins" / "sample-coding-plugin" / "coding-agent.yaml"
            ),
            cwd=repo,
            home=home,
            extra_env=extra,
        )
        assert val_proc.returncode == 0, val_proc.stderr

        lint_proc = _run_oap(
            "skill-lint",
            str(home / ".oap" / "skills" / "release-check"),
            cwd=repo,
            home=home,
            extra_env=extra,
        )
        assert lint_proc.returncode == 0, lint_proc.stderr
