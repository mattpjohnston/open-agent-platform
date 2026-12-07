"""Regenerate RFC 8785 JCS test vectors and recompute embedded fixture digests.

Usage:
    python -m oap_contracts.generate_vectors [--check] [--sync-fixtures]
"""

from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import sys
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from oap_contracts.canonical_json import (
    compute_canonical_config_id,
    compute_canonical_trial_id,
    compute_eval_config_id,
    compute_run_config_id,
    jcs_serialize,
    project_eval_config,
    project_run_config,
)

PACKAGE_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_VECTORS_PATH = (
    PACKAGE_ROOT / "tests" / "testdata" / "canonical-json" / "vectors.json"
)
DEFAULT_FIXTURES_ROOT = PACKAGE_ROOT / "tests" / "fixtures"

SEMANTIC_CONFIG_MISMATCH_FIXTURES = frozenset(
    {
        "eval-configs-row-v1/semantic-invalid/activation-mode-changed-same-config-id.json",
        "eval-configs-row-v1/semantic-invalid/max-iterations-changed-same-config-id.json",
        "eval-configs-row-v1/semantic-invalid/max-output-tokens-changed-same-config-id.json",
        "eval-configs-row-v1/semantic-invalid/mismatched-config-id-hash.json",
        "run-record-v1/semantic-invalid/activation-mode-changed-same-config-id.json",
        "run-record-v1/semantic-invalid/cpu-limit-changed-same-config-id.json",
        "run-record-v1/semantic-invalid/max-iterations-changed-same-config-id.json",
        "run-record-v1/semantic-invalid/mismatched-config-id-hash.json",
    }
)
SEMANTIC_TRIAL_MISMATCH_FIXTURES = frozenset(
    {
        "eval-trials-row-v1/semantic-invalid/mismatched-trial-id-hash.json",
    }
)


def render_vectors_document(doc: dict[str, Any]) -> str:
    """Recompute all canonical strings and SHA-256 digests in a vectors document."""
    jcs_out: list[dict[str, Any]] = []
    for case in doc["jcs_vectors"]:
        canon = jcs_serialize(case["value"])
        digest = hashlib.sha256(canon.encode("utf-8")).hexdigest()
        jcs_out.append(
            {
                "id": case["id"],
                "value": case["value"],
                "expected_canonical": canon,
                "expected_sha256": digest,
            }
        )

    configs_out: list[dict[str, Any]] = []
    for case in doc["config_vectors"]:
        fmt = case["format"]
        if fmt == "eval_configs":
            projected = project_eval_config(case["payload"])
        elif fmt == "run_config":
            projected = project_run_config(case["payload"])
        else:
            raise ValueError(f"Unknown config vector format: {fmt!r}")
        canon, digest = compute_canonical_config_id(projected)
        configs_out.append(
            {
                "id": case["id"],
                "format": fmt,
                "payload": case["payload"],
                "expected_canonical": canon,
                "expected_config_id": digest,
            }
        )

    rendered = {"jcs_vectors": jcs_out, "config_vectors": configs_out}
    return json.dumps(rendered, ensure_ascii=False, indent=2) + "\n"


def _write_json_if_changed(path: Path, data: dict[str, Any]) -> bool:
    rendered = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
    existing = path.read_text(encoding="utf-8")
    if existing == rendered:
        return False
    path.write_text(rendered, encoding="utf-8")
    return True


def sync_fixture_digests(fixtures_root: Path) -> list[Path]:
    """Recompute all embedded config_id and trial_id digests across contract fixtures."""
    changed: list[Path] = []
    config_id_map: dict[str, str] = {}

    eval_configs_valid = sorted(
        (fixtures_root / "eval-configs-row-v1" / "valid").glob("*.json")
    )
    for path in eval_configs_valid:
        doc = json.loads(path.read_text(encoding="utf-8"))
        old_id = doc["config_id"]
        new_id = compute_eval_config_id(doc)
        config_id_map[old_id] = new_id
        doc["config_id"] = new_id
        if _write_json_if_changed(path, doc):
            changed.append(path)

    run_records_valid = sorted(
        (fixtures_root / "run-record-v1" / "valid").glob("*.json")
    )
    for path in run_records_valid:
        doc = json.loads(path.read_text(encoding="utf-8"))
        old_id = doc["config"]["configId"]
        new_id = compute_run_config_id(doc["config"])
        config_id_map[old_id] = new_id
        doc["config"]["configId"] = new_id
        if _write_json_if_changed(path, doc):
            changed.append(path)

    passive_config_id = json.loads(
        (
            fixtures_root
            / "eval-configs-row-v1"
            / "valid"
            / "passive-arm-local-docker.json"
        ).read_text(encoding="utf-8")
    )["config_id"]

    trial_id_map: dict[str, str] = {}
    for path in sorted((fixtures_root / "eval-trials-row-v1").rglob("*.json")):
        rel = path.relative_to(fixtures_root).as_posix()
        doc = json.loads(path.read_text(encoding="utf-8"))
        old_cid = doc["config_id"]
        if old_cid in config_id_map:
            doc["config_id"] = config_id_map[old_cid]
        if rel not in SEMANTIC_TRIAL_MISMATCH_FIXTURES:
            old_tid = doc["trial_id"]
            new_tid = compute_canonical_trial_id(
                doc["run_id"], doc["config_id"], doc["task_id"], doc["trial_index"]
            )
            trial_id_map[old_tid] = new_tid
            doc["trial_id"] = new_tid
        if _write_json_if_changed(path, doc):
            changed.append(path)

    for path in sorted(fixtures_root.rglob("*.json")):
        rel = path.relative_to(fixtures_root).as_posix()
        if path.parent.name == "valid" and path.parents[1].name in {
            "eval-configs-row-v1",
            "run-record-v1",
            "eval-trials-row-v1",
        }:
            continue
        if path.parents[1].name == "eval-trials-row-v1":
            continue

        doc = json.loads(path.read_text(encoding="utf-8"))
        updated = False

        if rel in SEMANTIC_CONFIG_MISMATCH_FIXTURES:
            if "config_id" in doc and doc["config_id"] != passive_config_id:
                doc["config_id"] = passive_config_id
                updated = True
            if (
                isinstance(doc.get("config"), dict)
                and "configId" in doc["config"]
                and doc["config"]["configId"] != passive_config_id
            ):
                doc["config"]["configId"] = passive_config_id
                updated = True
        else:
            if "config_id" in doc and doc["config_id"] in config_id_map:
                new_val = config_id_map[doc["config_id"]]
                if doc["config_id"] != new_val:
                    doc["config_id"] = new_val
                    updated = True
            if "configId" in doc and doc["configId"] in config_id_map:
                new_val = config_id_map[doc["configId"]]
                if doc["configId"] != new_val:
                    doc["configId"] = new_val
                    updated = True
            if (
                isinstance(doc.get("config"), dict)
                and doc["config"].get("configId") in config_id_map
            ):
                new_val = config_id_map[doc["config"]["configId"]]
                if doc["config"]["configId"] != new_val:
                    doc["config"]["configId"] = new_val
                    updated = True
            if "oap.config_id" in doc and doc["oap.config_id"] in config_id_map:
                new_val = config_id_map[doc["oap.config_id"]]
                if doc["oap.config_id"] != new_val:
                    doc["oap.config_id"] = new_val
                    updated = True

        if "trial_id" in doc and doc["trial_id"] in trial_id_map:
            new_tid = trial_id_map[doc["trial_id"]]
            if doc["trial_id"] != new_tid:
                doc["trial_id"] = new_tid
                updated = True
        if "oap.trial_id" in doc and doc["oap.trial_id"] in trial_id_map:
            new_tid = trial_id_map[doc["oap.trial_id"]]
            if doc["oap.trial_id"] != new_tid:
                doc["oap.trial_id"] = new_tid
                updated = True

        if updated and _write_json_if_changed(path, doc):
            changed.append(path)

    return changed


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Regenerate RFC 8785 vectors.json and optionally sync fixture digests."
    )
    parser.add_argument(
        "--vectors",
        type=Path,
        default=DEFAULT_VECTORS_PATH,
        help="Path to vectors.json",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        help="Exit non-zero if regenerating vectors.json produces a diff.",
    )
    parser.add_argument(
        "--sync-fixtures",
        action="store_true",
        help="Recompute embedded config_id and trial_id values across fixtures.",
    )
    parser.add_argument(
        "--fixtures",
        type=Path,
        default=DEFAULT_FIXTURES_ROOT,
        help="Path to fixtures directory (used with --sync-fixtures).",
    )
    args = parser.parse_args(argv)

    existing = args.vectors.read_text(encoding="utf-8")
    doc = json.loads(existing)
    rendered = render_vectors_document(doc)

    if args.check:
        if existing != rendered:
            diff = "".join(
                difflib.unified_diff(
                    existing.splitlines(keepends=True),
                    rendered.splitlines(keepends=True),
                    fromfile=str(args.vectors),
                    tofile=f"{args.vectors} (regenerated)",
                )
            )
            print(diff, file=sys.stderr)
            return 1
        print(f"vectors-check: ok ({args.vectors})")
        return 0

    if existing != rendered:
        args.vectors.write_text(rendered, encoding="utf-8")
        print(f"Updated {args.vectors}")
    else:
        print(f"Unchanged {args.vectors}")

    if args.sync_fixtures:
        changed = sync_fixture_digests(args.fixtures)
        print(f"Synced fixtures: {len(changed)} file(s) updated")
        for path in changed:
            print(f"  {path.relative_to(args.fixtures).as_posix()}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
