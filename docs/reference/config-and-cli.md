# Configuration and CLI reference

This page specifies the six-layer additive YAML configuration format (`oap/config/v1`), merge rules, and the `oap init`, `oap plugin add`, `oap skill add`, `oap config show`, and `oap validate config` commands.

## Configuration layers and precedence

The merger loads six layers in rank order from 1 (broadest) to 6 (most specific). Every layer file is optional; an absent file contributes no entries.

| Rank | Layer | Default location | Notes |
| :--- | :--- | :--- | :--- |
| 1 | `company` | `--company-config`, then `OAP_COMPANY_CONFIG`, else built-in empty `oap/config/v1` defaults | No host `/etc` lookup and no network call. |
| 2 | `group` | `--group-config`, then `OAP_GROUP_CONFIG`, else `$HOME/.config/oap/group.yaml` | Team or domain defaults. |
| 3 | `repository` | `<git-root>/.oap/config.yaml` | Found by walking up from the working directory to the nearest ancestor containing `.git`. Absent outside a git repository. |
| 4 | `working_dir` | `<cwd>/.oap/config.yaml` | Subproject layer. Deduplicated when `<cwd>` is the git root. |
| 5 | `user` | `$HOME/.oap.yaml` | Resolved from the `HOME` environment variable. Updated by `oap plugin add` and `oap skill add` by default. |
| 6 | `local_override` | `<cwd>/.oap.local.yaml` | Local experiments and scalar overrides. |

### Precedence direction

A higher-precedence layer has a larger rank number (more specific scope). A lower-precedence layer has a smaller rank number (broader scope).

For conflicting scalar values, higher precedence wins:

`local_override > user > working_dir > repository > group > company`

Every scalar override is recorded in the merge result as a `ScalarConflict` naming the path, winning layer, winning value, overridden layer, and overridden value. No scalar override is silent.

## Schema (`oap/config/v1`)

All layer files are UTF-8 YAML documents parsed safely with `yaml.safe_load`.

```yaml
schemaVersion: oap/config/v1
plugins:
  - id: sample-coding-plugin
    source: /path/to/plugin
    installPath: /path/to/.oap/plugins/sample-coding-plugin
    contractKind: coding-agent
    contractPath: coding-agent.yaml
    skills:
      - release-check
    sha256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
skills:
  - id: release-check
    source: /path/to/skill
    installPath: /path/to/.oap/skills/release-check
    tier: standalone
    sha256: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
settings:
  logLevel: info
```

Validation rules:

- Top-level value must be a YAML mapping.
- `schemaVersion` is required and must equal `oap/config/v1`.
- Only `schemaVersion`, `plugins`, `skills`, and `settings` are permitted at top level.
- Each entry in `plugins` and `skills` requires a unique `id` matching `^[a-z0-9][a-z0-9._-]{0,63}$`.
- `null` values are disallowed anywhere in a layer document so no layer can clear an entry from another layer.
- Malformed layers fail with an error naming the file path.

## Additive merge rules

Merging is additive across all six layers. No layer may remove or clear entries contributed by another layer.

| Value type | Merge behaviour | Conflict handling |
| :--- | :--- | :--- |
| Mapping (`dict`) | Deep recursive key-wise union. Sibling keys from every layer survive. Empty `{}` strips nothing. | Checked recursively per key. |
| `plugins` and `skills` lists | Additive union keyed by `id` in first-seen order (rank 1 to 6). Matching `id` entries merge field by field. | Recorded in `conflicts` if a scalar field differs. |
| Scalar list in `settings` | Additive ordered set-union deduplicated by `(type, value)`, keeping `bool` distinct from `int`. Empty `[]` strips nothing. | No conflict. |
| Mapping list in `settings` | Additive union keyed by string `id` when every item has a string `id`; otherwise deduplicated append. | Recorded if a keyed item has a conflicting scalar field. |
| Scalar (`str`, `int`, `float`, `bool`) | Higher-precedence layer wins. | Recorded in `conflicts` when values or types differ. |
| Cross-type mismatch (mapping vs scalar, list vs scalar, mapping vs list) | Rejected with `ConfigMergeError` naming both layers, both sources, and the key path. | Fails non-zero to prevent silent stripping. |

## Commands

### `oap init`

```bash
oap init [path] [--working-dir] [--force]
```

Creates `<git-root>/.oap/config.yaml` (or `<cwd>/.oap/config.yaml` when `--working-dir` is set or outside a git repository) atomically via a sibling temporary file and `os.replace`.

- If `.oap/config.yaml` is absent, creates it and exits `0`.
- If `.oap/config.yaml` exists with identical canonical content, makes zero writes and exits `0`.
- If `.oap/config.yaml` exists with different content, refuses to overwrite, prints an error naming the file, leaves the file untouched, and exits `1`. Pass `--force` to replace it.

### `oap plugin add`

```bash
oap plugin add <local-dir> [--scope user|repository|local] [--cwd PATH]
```

Installs a local plugin directory containing one Layer 4 contract (`coding-agent.{yaml,yml,json}` or `domain-pack.{yaml,yml,json}`), one or more skills, and `skills-manifest.sha256.json`.

- Rejects remote or URL sources (`http://`, `https://`, `git://`, `ssh://`, `file://`, `git@...`) with exit `2`.
- Calls `oap_contracts.validators` (`validate_coding_agent` or `validate_domain_pack`) and `oap_core.skill_lint.lint_path(..., check_manifest=True)` before touching disk.
- Rejects symlinks that escape the source directory.
- Stages files in a sibling temporary directory, swaps atomically into `<scope-root>/plugins/<plugin-id>`, and atomically updates the target config (`$HOME/.oap.yaml` by default). Rolls back on failure so nothing partial remains installed.
- Re-adding an unchanged plugin fixture makes zero writes and exits `0`.

### `oap skill add`

```bash
oap skill add <local-dir> [--scope user|repository|local] [--tier always-on|core|domain|standalone] [--cwd PATH]
```

Installs a local single-skill directory containing `SKILL.md` and `skills-manifest.sha256.json`.

- Rejects remote or URL sources with exit `2`.
- Calls `oap_core.skill_lint.lint_path(..., check_manifest=True)` (and `validate_coding_agent` or `validate_domain_pack` if an optional contract file is present) before touching disk.
- Atomically installs into `<scope-root>/skills/<skill-id>` and updates the target config (`$HOME/.oap.yaml` by default).
- Re-adding an unchanged skill fixture makes zero writes and exits `0`.

### `oap config show`

```bash
oap config show [--format text|yaml|json] [--company-config PATH] [--group-config PATH] [--cwd PATH]
```

Loads all six layers, merges them additively, and prints the layer statuses, merged configuration, per-path layer provenance, and any resolved scalar conflicts.

### `oap validate config`

```bash
oap validate config <path>
```

Validates a single YAML file against `oap/config/v1`. Exits `0` when valid, `1` on schema or value errors, and `2` on missing files or YAML syntax errors.

## Exit codes

- `0`: success (valid, created, installed, unchanged, or merged).
- `1`: validation failure, `skill-lint` failure, additive merge conflict, or `oap init` refusal on an existing modified file.
- `2`: usage error, missing path, rejected URL source, YAML or JSON parse error, I/O error, or malformed existing target config.
