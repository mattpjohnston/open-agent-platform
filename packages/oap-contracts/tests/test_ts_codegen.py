"""Generated TypeScript declaration drift, strict tsc, and fixture assignability tests."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from oap_contracts.ts_codegen import (
    DEFAULT_OUT_DIR,
    check_generated_files,
    generate_typescript_files,
    schema_name_to_type_name,
    write_generated_files,
)
from oap_contracts.ts_codegen import (
    main as ts_codegen_main,
)
from oap_contracts.validators import CONTRACT_SCHEMA_NAMES

PACKAGE_ROOT = Path(__file__).resolve().parents[1]
FIXTURES_ROOT = PACKAGE_ROOT / "tests" / "fixtures"


def test_checked_in_typescript_declarations_have_zero_drift() -> None:
    assert check_generated_files(DEFAULT_OUT_DIR) == []
    assert ts_codegen_main(["--out-dir", str(DEFAULT_OUT_DIR), "--check"]) == 0


def test_generated_typescript_declarations_pass_strict_tsc() -> None:
    dts_files = sorted(DEFAULT_OUT_DIR.glob("*.d.ts"))
    assert len(dts_files) == len(CONTRACT_SCHEMA_NAMES) + 2

    res = subprocess.run(
        [
            "tsc",
            "--strict",
            "--noEmit",
            "--target",
            "ES2022",
            "--module",
            "ES2022",
            *(str(path) for path in dts_files),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, f"tsc failed:\n{res.stdout}\n{res.stderr}"


def test_generated_types_accept_all_valid_fixtures_under_strict_tsc(
    tmp_path: Path,
) -> None:
    import_names = sorted(
        {
            "AuthMode",
            *(schema_name_to_type_name(name) for name in CONTRACT_SCHEMA_NAMES),
        }
    )
    index_import = (DEFAULT_OUT_DIR / "index.js").resolve().as_posix()
    lines = [
        f'import type {{ {", ".join(import_names)} }} from "{index_import}";',
        'const modeGateway: AuthMode = "gateway_api";',
        'const modeSeat: AuthMode = "vendor_seat";',
        "void modeGateway; void modeSeat;",
    ]

    for idx, schema_name in enumerate(CONTRACT_SCHEMA_NAMES):
        type_name = schema_name_to_type_name(schema_name)
        valid_files = sorted((FIXTURES_ROOT / schema_name / "valid").glob("*.json"))
        for f_idx, fixture_path in enumerate(valid_files):
            payload = json.loads(fixture_path.read_text(encoding="utf-8"))
            encoded = json.dumps(payload, ensure_ascii=False)
            var_name = f"fixture_{idx}_{f_idx}"
            lines.append(f"const {var_name}: {type_name} = {encoded};")
            lines.append(f"void {var_name};")

    check_ts = tmp_path / "check_fixtures.ts"
    check_ts.write_text("\n".join(lines) + "\n", encoding="utf-8")

    res = subprocess.run(
        [
            "tsc",
            "--strict",
            "--noEmit",
            "--target",
            "ES2022",
            "--module",
            "ES2022",
            str(check_ts),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, (
        f"Valid fixtures failed generated TS type check:\n{res.stdout}\n{res.stderr}"
    )


def test_ts_codegen_check_detects_modified_missing_and_extra_files(
    tmp_path: Path,
) -> None:
    write_generated_files(tmp_path)
    assert ts_codegen_main(["--out-dir", str(tmp_path), "--check"]) == 0

    common_dts = tmp_path / "common.d.ts"
    original = common_dts.read_text(encoding="utf-8")
    common_dts.write_text(original + "\n// drift\n", encoding="utf-8")
    assert ts_codegen_main(["--out-dir", str(tmp_path), "--check"]) == 1

    common_dts.write_text(original, encoding="utf-8")
    extra_dts = tmp_path / "stale-extra.d.ts"
    extra_dts.write_text("export type Stale = string;\n", encoding="utf-8")
    assert ts_codegen_main(["--out-dir", str(tmp_path), "--check"]) == 1

    write_generated_files(tmp_path)
    assert not extra_dts.exists()
    assert len(generate_typescript_files()) == len(CONTRACT_SCHEMA_NAMES) + 2
    assert ts_codegen_main(["--out-dir", str(tmp_path), "--check"]) == 0
