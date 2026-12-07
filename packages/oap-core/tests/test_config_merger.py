"""Unit and integration tests for the six-layer additive YAML config merger."""

from __future__ import annotations

import itertools
from pathlib import Path

import pytest
import yaml
from oap_core.config import (
    CONFIG_SCHEMA_VERSION,
    ENV_COMPANY_CONFIG,
    ENV_GROUP_CONFIG,
    LAYER_ORDER,
    ConfigMergeError,
    ConfigParseError,
    ConfigValidationError,
    LayerName,
    load_merged_config,
)


def _write_yaml(path: Path, payload: object) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(yaml.safe_dump(payload, sort_keys=False), encoding="utf-8")
    return path


def _make_git_repo(path: Path, *, worktree_file: bool = False) -> Path:
    path.mkdir(parents=True, exist_ok=True)
    if worktree_file:
        (path / ".git").write_text("gitdir: /tmp/example-gitdir\n", encoding="utf-8")
    else:
        (path / ".git").mkdir()
    return path


def _layer_env(
    home: Path,
    *,
    company: Path | None = None,
    group: Path | None = None,
) -> dict[str, str]:
    env = {"HOME": str(home)}
    if company is not None:
        env[ENV_COMPANY_CONFIG] = str(company)
    if group is not None:
        env[ENV_GROUP_CONFIG] = str(group)
    return env


class TestCompanyLayer:
    def test_company_layer_loaded_alone_via_option_and_env(
        self, tmp_path: Path
    ) -> None:
        home = tmp_path / "home"
        home.mkdir()
        work = tmp_path / "work"
        work.mkdir()
        company_file = _write_yaml(
            tmp_path / "managed" / "company.yaml",
            {
                "schemaVersion": CONFIG_SCHEMA_VERSION,
                "plugins": [{"id": "company-audit"}],
                "skills": [{"id": "security-check"}],
                "settings": {"org": {"region": "eu-west"}, "logLevel": "warn"},
            },
        )

        merged_opt = load_merged_config(
            cwd=work,
            home=home,
            company_config=company_file,
            env={"HOME": str(home)},
        )
        assert [p["id"] for p in merged_opt.config["plugins"]] == ["company-audit"]
        assert [s["id"] for s in merged_opt.config["skills"]] == ["security-check"]
        assert merged_opt.config["settings"] == {
            "org": {"region": "eu-west"},
            "logLevel": "warn",
        }
        assert merged_opt.provenance["plugins.company-audit"] == (LayerName.COMPANY,)
        assert merged_opt.provenance["settings.logLevel"] == (LayerName.COMPANY,)
        assert merged_opt.layers[0].status == "loaded"

        merged_env = load_merged_config(
            cwd=work,
            home=home,
            env=_layer_env(home, company=company_file),
        )
        assert merged_env.config == merged_opt.config
        assert merged_env.provenance == merged_opt.provenance


class TestGroupLayer:
    def test_group_layer_loaded_alone_via_option_env_and_default_home_path(
        self, tmp_path: Path
    ) -> None:
        home = tmp_path / "home"
        work = tmp_path / "work"
        work.mkdir()
        default_group = _write_yaml(
            home / ".config" / "oap" / "group.yaml",
            {
                "schemaVersion": CONFIG_SCHEMA_VERSION,
                "plugins": [{"id": "group-payments"}],
                "settings": {"team": {"name": "payments"}},
            },
        )

        merged_default = load_merged_config(
            cwd=work, home=home, env={"HOME": str(home)}
        )
        assert [p["id"] for p in merged_default.config["plugins"]] == ["group-payments"]
        assert merged_default.config["settings"] == {"team": {"name": "payments"}}
        assert merged_default.provenance["plugins.group-payments"] == (LayerName.GROUP,)
        assert merged_default.layers[1].source == str(default_group.resolve())
        assert merged_default.layers[1].status == "loaded"

        explicit_group = _write_yaml(
            tmp_path / "custom-group.yaml",
            {
                "schemaVersion": CONFIG_SCHEMA_VERSION,
                "skills": [{"id": "domain-review"}],
            },
        )
        merged_env = load_merged_config(
            cwd=work,
            home=home,
            env=_layer_env(home, group=explicit_group),
        )
        assert [s["id"] for s in merged_env.config["skills"]] == ["domain-review"]
        assert merged_env.provenance["skills.domain-review"] == (LayerName.GROUP,)


class TestRepositoryLayer:
    def test_repository_layer_discovered_by_walking_up_to_git_root(
        self, tmp_path: Path
    ) -> None:
        home = tmp_path / "home"
        home.mkdir()
        repo = _make_git_repo(tmp_path / "repo")
        nested_dir = repo / "services" / "billing"
        nested_dir.mkdir(parents=True)
        _write_yaml(
            repo / ".oap" / "config.yaml",
            {
                "schemaVersion": CONFIG_SCHEMA_VERSION,
                "plugins": [{"id": "repo-standard"}],
                "settings": {"repo": {"strict": True}},
            },
        )

        merged = load_merged_config(cwd=nested_dir, home=home, env={"HOME": str(home)})
        assert [p["id"] for p in merged.config["plugins"]] == ["repo-standard"]
        assert merged.config["settings"] == {"repo": {"strict": True}}
        assert merged.provenance["plugins.repo-standard"] == (LayerName.REPOSITORY,)
        assert merged.layers[2].status == "loaded"
        assert merged.layers[3].status == "absent"

    def test_repository_layer_supports_git_worktree_file_and_deduplicates_cwd(
        self, tmp_path: Path
    ) -> None:
        home = tmp_path / "home"
        home.mkdir()
        repo = _make_git_repo(tmp_path / "worktree-repo", worktree_file=True)
        _write_yaml(
            repo / ".oap" / "config.yaml",
            {
                "schemaVersion": CONFIG_SCHEMA_VERSION,
                "settings": {"worktree": True},
            },
        )

        merged = load_merged_config(cwd=repo, home=home, env={"HOME": str(home)})
        assert merged.config["settings"] == {"worktree": True}
        assert merged.layers[2].status == "loaded"
        assert merged.layers[3].status == "deduplicated"
        assert merged.conflicts == ()


class TestWorkingDirLayer:
    def test_working_dir_layer_loaded_alone_in_subproject_and_non_git_dir(
        self, tmp_path: Path
    ) -> None:
        home = tmp_path / "home"
        home.mkdir()
        repo = _make_git_repo(tmp_path / "repo")
        subproject = repo / "packages" / "web"
        _write_yaml(
            subproject / ".oap" / "config.yaml",
            {
                "schemaVersion": CONFIG_SCHEMA_VERSION,
                "skills": [{"id": "web-a11y"}],
                "settings": {"subproject": "web"},
            },
        )

        merged_sub = load_merged_config(
            cwd=subproject, home=home, env={"HOME": str(home)}
        )
        assert [s["id"] for s in merged_sub.config["skills"]] == ["web-a11y"]
        assert merged_sub.config["settings"] == {"subproject": "web"}
        assert merged_sub.provenance["skills.web-a11y"] == (LayerName.WORKING_DIR,)
        assert merged_sub.layers[2].status == "absent"
        assert merged_sub.layers[3].status == "loaded"

        non_git = tmp_path / "standalone-dir"
        _write_yaml(
            non_git / ".oap" / "config.yaml",
            {
                "schemaVersion": CONFIG_SCHEMA_VERSION,
                "settings": {"mode": "standalone"},
            },
        )
        merged_non_git = load_merged_config(
            cwd=non_git, home=home, env={"HOME": str(home)}
        )
        assert merged_non_git.config["settings"] == {"mode": "standalone"}
        assert merged_non_git.provenance["settings.mode"] == (LayerName.WORKING_DIR,)


class TestUserLayer:
    def test_user_layer_loaded_alone_from_home_env(self, tmp_path: Path) -> None:
        home = tmp_path / "isolated-home"
        work = tmp_path / "work"
        work.mkdir()
        _write_yaml(
            home / ".oap.yaml",
            {
                "schemaVersion": CONFIG_SCHEMA_VERSION,
                "plugins": [{"id": "user-devtools"}],
                "skills": [{"id": "personal-notes"}],
                "settings": {"editor": "nvim"},
            },
        )

        merged = load_merged_config(cwd=work, env={"HOME": str(home)})
        assert [p["id"] for p in merged.config["plugins"]] == ["user-devtools"]
        assert [s["id"] for s in merged.config["skills"]] == ["personal-notes"]
        assert merged.config["settings"] == {"editor": "nvim"}
        assert merged.provenance["plugins.user-devtools"] == (LayerName.USER,)
        assert merged.layers[4].status == "loaded"


class TestLocalOverrideLayer:
    def test_local_override_layer_loaded_alone(self, tmp_path: Path) -> None:
        home = tmp_path / "home"
        home.mkdir()
        work = tmp_path / "work"
        _write_yaml(
            work / ".oap.local.yaml",
            {
                "schemaVersion": CONFIG_SCHEMA_VERSION,
                "skills": [{"id": "local-experiment"}],
                "settings": {"debug": True},
            },
        )

        merged = load_merged_config(cwd=work, home=home, env={"HOME": str(home)})
        assert [s["id"] for s in merged.config["skills"]] == ["local-experiment"]
        assert merged.config["settings"] == {"debug": True}
        assert merged.provenance["settings.debug"] == (LayerName.LOCAL_OVERRIDE,)
        assert merged.layers[5].status == "loaded"


def _setup_six_layer_workspace(
    tmp_path: Path,
) -> tuple[Path, Path, dict[LayerName, Path]]:
    home = tmp_path / "home"
    home.mkdir()
    repo = _make_git_repo(tmp_path / "repo")
    subproject = repo / "services" / "api"
    subproject.mkdir(parents=True)
    paths = {
        LayerName.COMPANY: tmp_path / "company.yaml",
        LayerName.GROUP: tmp_path / "group.yaml",
        LayerName.REPOSITORY: repo / ".oap" / "config.yaml",
        LayerName.WORKING_DIR: subproject / ".oap" / "config.yaml",
        LayerName.USER: home / ".oap.yaml",
        LayerName.LOCAL_OVERRIDE: subproject / ".oap.local.yaml",
    }
    return subproject, home, paths


class TestAdditiveMerging:
    def test_all_absent_layers_yield_clean_empty_config(self, tmp_path: Path) -> None:
        home = tmp_path / "empty-home"
        home.mkdir()
        work = tmp_path / "empty-work"
        work.mkdir()

        merged = load_merged_config(cwd=work, home=home, env={"HOME": str(home)})
        assert merged.config == {
            "schemaVersion": CONFIG_SCHEMA_VERSION,
            "plugins": [],
            "skills": [],
            "settings": {},
        }
        assert merged.conflicts == ()
        assert merged.layers[0].status == "builtin"
        assert all(status.status == "absent" for status in merged.layers[1:])

    def test_sibling_keys_and_list_entries_survive_across_all_six_layers(
        self, tmp_path: Path
    ) -> None:
        subproject, home, paths = _setup_six_layer_workspace(tmp_path)

        _write_yaml(
            paths[LayerName.COMPANY],
            {
                "schemaVersion": CONFIG_SCHEMA_VERSION,
                "plugins": [{"id": "p-company"}],
                "skills": [{"id": "s-company"}],
                "settings": {
                    "runtime": {"companyFlag": True, "tags": ["company", "shared"]},
                    "typedList": [1, True],
                },
            },
        )
        _write_yaml(
            paths[LayerName.GROUP],
            {
                "schemaVersion": CONFIG_SCHEMA_VERSION,
                "plugins": [{"id": "p-group"}],
                "skills": [{"id": "s-group"}],
                "settings": {
                    "runtime": {"groupFlag": True, "tags": ["group", "shared"]}
                },
            },
        )
        _write_yaml(
            paths[LayerName.REPOSITORY],
            {
                "schemaVersion": CONFIG_SCHEMA_VERSION,
                "plugins": [{"id": "p-repo"}],
                "skills": [{"id": "s-repo"}],
                "settings": {"runtime": {"repoFlag": True, "tags": ["repo"]}},
            },
        )
        _write_yaml(
            paths[LayerName.WORKING_DIR],
            {
                "schemaVersion": CONFIG_SCHEMA_VERSION,
                "plugins": [{"id": "p-workdir"}],
                "skills": [{"id": "s-workdir"}],
                "settings": {"runtime": {"workdirFlag": True}},
            },
        )
        _write_yaml(
            paths[LayerName.USER],
            {
                "schemaVersion": CONFIG_SCHEMA_VERSION,
                "plugins": [{"id": "p-user"}],
                "skills": [{"id": "s-user"}],
                "settings": {
                    "runtime": {"userFlag": True, "tags": ["user"]},
                    "typedList": [1, False],
                },
            },
        )
        _write_yaml(
            paths[LayerName.LOCAL_OVERRIDE],
            {
                "schemaVersion": CONFIG_SCHEMA_VERSION,
                "plugins": [{"id": "p-local"}],
                "skills": [{"id": "s-local"}],
                "settings": {"runtime": {"localFlag": True, "tags": ["local"]}},
            },
        )

        merged = load_merged_config(
            cwd=subproject,
            home=home,
            company_config=paths[LayerName.COMPANY],
            group_config=paths[LayerName.GROUP],
            env={"HOME": str(home)},
        )

        assert [p["id"] for p in merged.config["plugins"]] == [
            "p-company",
            "p-group",
            "p-repo",
            "p-workdir",
            "p-user",
            "p-local",
        ]
        assert [s["id"] for s in merged.config["skills"]] == [
            "s-company",
            "s-group",
            "s-repo",
            "s-workdir",
            "s-user",
            "s-local",
        ]
        assert merged.config["settings"]["runtime"] == {
            "companyFlag": True,
            "groupFlag": True,
            "repoFlag": True,
            "workdirFlag": True,
            "userFlag": True,
            "localFlag": True,
            "tags": ["company", "shared", "group", "repo", "user", "local"],
        }
        # int 1 and bool True/False stay distinct in list union
        typed_list = merged.config["settings"]["typedList"]
        assert [(type(item).__name__, item) for item in typed_list] == [
            ("int", 1),
            ("bool", True),
            ("bool", False),
        ]
        assert merged.conflicts == ()

    def test_higher_precedence_empty_containers_never_strip_lower_layers(
        self, tmp_path: Path
    ) -> None:
        subproject, home, paths = _setup_six_layer_workspace(tmp_path)
        _write_yaml(
            paths[LayerName.REPOSITORY],
            {
                "schemaVersion": CONFIG_SCHEMA_VERSION,
                "plugins": [{"id": "mandatory-plugin"}],
                "skills": [{"id": "mandatory-skill"}],
                "settings": {
                    "nested": {"keepMe": "yes"},
                    "items": ["alpha", "beta"],
                },
            },
        )
        _write_yaml(
            paths[LayerName.LOCAL_OVERRIDE],
            {
                "schemaVersion": CONFIG_SCHEMA_VERSION,
                "plugins": [],
                "skills": [],
                "settings": {
                    "nested": {},
                    "items": [],
                },
            },
        )

        merged = load_merged_config(cwd=subproject, home=home, env={"HOME": str(home)})
        assert [p["id"] for p in merged.config["plugins"]] == ["mandatory-plugin"]
        assert [s["id"] for s in merged.config["skills"]] == ["mandatory-skill"]
        assert merged.config["settings"]["nested"] == {"keepMe": "yes"}
        assert merged.config["settings"]["items"] == ["alpha", "beta"]

    def test_cross_type_replacement_is_rejected_to_prevent_stripping(
        self, tmp_path: Path
    ) -> None:
        subproject, home, paths = _setup_six_layer_workspace(tmp_path)
        _write_yaml(
            paths[LayerName.COMPANY],
            {
                "schemaVersion": CONFIG_SCHEMA_VERSION,
                "settings": {"guards": {"strict": True}},
            },
        )
        _write_yaml(
            paths[LayerName.LOCAL_OVERRIDE],
            {
                "schemaVersion": CONFIG_SCHEMA_VERSION,
                "settings": {"guards": "disabled"},
            },
        )

        with pytest.raises(ConfigMergeError) as exc_info:
            load_merged_config(
                cwd=subproject,
                home=home,
                company_config=paths[LayerName.COMPANY],
                env={"HOME": str(home)},
            )
        msg = str(exc_info.value)
        assert "settings.guards" in msg
        assert "local_override" in msg
        assert "company" in msg
        assert str(paths[LayerName.LOCAL_OVERRIDE]) in msg

    def test_same_plugin_id_across_layers_merges_additively_and_records_scalar_conflict(
        self, tmp_path: Path
    ) -> None:
        subproject, home, paths = _setup_six_layer_workspace(tmp_path)
        _write_yaml(
            paths[LayerName.COMPANY],
            {
                "schemaVersion": CONFIG_SCHEMA_VERSION,
                "plugins": [
                    {
                        "id": "shared-plugin",
                        "source": "/org/shared-plugin",
                        "skills": ["base-skill"],
                    }
                ],
                "settings": {
                    "profiles": [{"id": "default", "retries": 1, "mode": "safe"}]
                },
            },
        )
        _write_yaml(
            paths[LayerName.USER],
            {
                "schemaVersion": CONFIG_SCHEMA_VERSION,
                "plugins": [
                    {
                        "id": "shared-plugin",
                        "source": "/home/user/shared-plugin",
                        "skills": ["extra-skill"],
                    }
                ],
                "settings": {
                    "profiles": [
                        {"id": "default", "retries": 3},
                        {"id": "fast", "retries": 0},
                    ]
                },
            },
        )

        merged = load_merged_config(
            cwd=subproject,
            home=home,
            company_config=paths[LayerName.COMPANY],
            env={"HOME": str(home)},
        )
        assert len(merged.config["plugins"]) == 1
        plugin = merged.config["plugins"][0]
        assert plugin["id"] == "shared-plugin"
        assert plugin["source"] == "/home/user/shared-plugin"
        assert plugin["skills"] == ["base-skill", "extra-skill"]
        assert merged.config["settings"]["profiles"] == [
            {"id": "default", "retries": 3, "mode": "safe"},
            {"id": "fast", "retries": 0},
        ]
        conflict_paths = {c.path for c in merged.conflicts}
        assert conflict_paths == {
            "plugins.shared-plugin.source",
            "settings.profiles.default.retries",
        }


class TestConflictingScalarPrecedence:
    @pytest.mark.parametrize(
        ("lower_layer", "higher_layer"),
        list(itertools.pairwise(LAYER_ORDER)),
        ids=[
            f"{low.value}_vs_{high.value}"
            for low, high in itertools.pairwise(LAYER_ORDER)
        ],
    )
    def test_adjacent_pair_higher_rank_wins_and_records_conflict(
        self,
        tmp_path: Path,
        lower_layer: LayerName,
        higher_layer: LayerName,
    ) -> None:
        subproject, home, paths = _setup_six_layer_workspace(tmp_path)

        _write_yaml(
            paths[lower_layer],
            {
                "schemaVersion": CONFIG_SCHEMA_VERSION,
                "settings": {
                    "logLevel": f"from-{lower_layer.value}",
                    "keepFromLower": True,
                },
            },
        )
        _write_yaml(
            paths[higher_layer],
            {
                "schemaVersion": CONFIG_SCHEMA_VERSION,
                "settings": {
                    "logLevel": f"from-{higher_layer.value}",
                    "addedByHigher": True,
                },
            },
        )

        merged = load_merged_config(
            cwd=subproject,
            home=home,
            company_config=paths[LayerName.COMPANY]
            if LayerName.COMPANY in (lower_layer, higher_layer)
            else None,
            group_config=paths[LayerName.GROUP]
            if LayerName.GROUP in (lower_layer, higher_layer)
            else None,
            env={"HOME": str(home)},
        )

        assert merged.config["settings"]["logLevel"] == f"from-{higher_layer.value}"
        assert merged.config["settings"]["keepFromLower"] is True
        assert merged.config["settings"]["addedByHigher"] is True
        assert merged.provenance["settings.logLevel"] == (lower_layer, higher_layer)

        assert len(merged.conflicts) == 1
        conflict = merged.conflicts[0]
        assert conflict.path == "settings.logLevel"
        assert conflict.winning_layer == higher_layer
        assert conflict.winning_value == f"from-{higher_layer.value}"
        assert conflict.overridden_layer == lower_layer
        assert conflict.overridden_value == f"from-{lower_layer.value}"

    def test_six_layer_scalar_cascade_records_every_override(
        self, tmp_path: Path
    ) -> None:
        subproject, home, paths = _setup_six_layer_workspace(tmp_path)
        for layer in LAYER_ORDER:
            _write_yaml(
                paths[layer],
                {
                    "schemaVersion": CONFIG_SCHEMA_VERSION,
                    "settings": {"timeoutSeconds": layer.rank * 10},
                },
            )

        merged = load_merged_config(
            cwd=subproject,
            home=home,
            company_config=paths[LayerName.COMPANY],
            group_config=paths[LayerName.GROUP],
            env={"HOME": str(home)},
        )
        assert merged.config["settings"]["timeoutSeconds"] == 60
        assert merged.provenance["settings.timeoutSeconds"] == LAYER_ORDER
        assert len(merged.conflicts) == 5
        assert [c.winning_layer for c in merged.conflicts] == list(LAYER_ORDER[1:])


class TestMalformedLayers:
    def test_invalid_yaml_syntax_names_file(self, tmp_path: Path) -> None:
        home = tmp_path / "home"
        home.mkdir()
        work = tmp_path / "work"
        bad_file = work / ".oap.local.yaml"
        bad_file.parent.mkdir(parents=True)
        bad_file.write_text("schemaVersion: [unterminated\n", encoding="utf-8")

        with pytest.raises(ConfigParseError) as exc_info:
            load_merged_config(cwd=work, home=home, env={"HOME": str(home)})
        assert str(bad_file) in str(exc_info.value)

    @pytest.mark.parametrize(
        ("case_name", "raw_text", "expected_snippet"),
        [
            ("empty_file", "   \n", "empty YAML file"),
            (
                "top_level_list",
                "- item1\n- item2\n",
                "top-level YAML value must be a mapping",
            ),
            (
                "top_level_scalar",
                "just-a-string\n",
                "top-level YAML value must be a mapping",
            ),
            (
                "missing_schema_version",
                "settings:\n  a: 1\n",
                "missing required field 'schemaVersion'",
            ),
            (
                "unknown_schema_version",
                "schemaVersion: oap/config/v99\n",
                "unknown schemaVersion",
            ),
            (
                "unknown_top_level_key",
                "schemaVersion: oap/config/v1\nextraKey: true\n",
                "extraKey",
            ),
            (
                "null_setting_disallowed",
                "schemaVersion: oap/config/v1\nsettings:\n  timeout: null\n",
                "null",
            ),
            (
                "duplicate_plugin_id",
                "schemaVersion: oap/config/v1\nplugins:\n  - id: dup\n  - id: dup\n",
                "duplicate plugin ids",
            ),
        ],
    )
    def test_malformed_layer_raises_validation_error_naming_file(
        self,
        tmp_path: Path,
        case_name: str,
        raw_text: str,
        expected_snippet: str,
    ) -> None:
        home = tmp_path / "home"
        home.mkdir()
        work = tmp_path / case_name
        bad_file = work / ".oap.local.yaml"
        bad_file.parent.mkdir(parents=True)
        bad_file.write_text(raw_text, encoding="utf-8")

        with pytest.raises(ConfigValidationError) as exc_info:
            load_merged_config(cwd=work, home=home, env={"HOME": str(home)})
        msg = str(exc_info.value)
        assert str(bad_file) in msg
        assert expected_snippet in msg


def test_atomic_install_rolls_back_directory_when_config_replace_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import os

    from oap_core.config import add_plugin

    fixture = (
        Path(__file__).resolve().parent
        / "fixtures"
        / "config"
        / "plugins"
        / "valid-coding-plugin"
    )
    home = tmp_path / "home"
    home.mkdir()
    work = tmp_path / "work"
    work.mkdir()

    real_replace = os.replace

    def fail_on_config_replace(src: object, dst: object) -> None:
        if str(dst).endswith(".oap.yaml"):
            raise OSError("simulated disk failure during config replace")
        real_replace(src, dst)  # type: ignore[arg-type]

    monkeypatch.setattr(os, "replace", fail_on_config_replace)

    with pytest.raises(OSError, match="simulated disk failure"):
        add_plugin(fixture, scope="user", cwd=work, home=home, env={"HOME": str(home)})

    assert not (home / ".oap" / "plugins" / "sample-coding-plugin").exists()
    assert not (home / ".oap.yaml").exists()
    plugins_dir = home / ".oap" / "plugins"
    if plugins_dir.exists():
        assert list(plugins_dir.iterdir()) == []
