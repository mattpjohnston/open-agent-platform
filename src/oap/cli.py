"""Plain Unix JSON CLI for OAP evidence collection and control-vs-variable diffing."""

from __future__ import annotations

import argparse
import json
import sqlite3
import sys
import time
from contextlib import ExitStack
from pathlib import Path
from typing import TYPE_CHECKING, cast

from oap.evidence import (
    AuditLog,
    CollectionRequest,
    CollectorKind,
    FactStore,
    check_fact_redacted,
    collect_evidence,
)
from oap.models import AccessLease, Fact, FactRole, LeaseId, SignalLayer
from oap.verify import diff_control_vs_variable

if TYPE_CHECKING:
    from collections.abc import Sequence

_COLLECTORS = ("local-log", "otel-jsonl", "dns-capture", "heaptrack", "sysdiagnose")
_ROLES = ("control", "variable", "repro")


def _dump(payload: object) -> str:
    return json.dumps(payload, indent=2, sort_keys=True, allow_nan=False)


def _load_jsonl(path: Path) -> tuple[Fact, ...]:
    facts: list[Fact] = []
    for idx, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            raw = json.loads(line)
        except json.JSONDecodeError as err:
            raise ValueError(f"Malformed JSONL in {path} at line {idx}: {err}") from err
        if not isinstance(raw, dict):
            raise ValueError(f"Expected JSON object in {path} at line {idx}.")
        fact = Fact.from_dict(raw)
        check_fact_redacted(fact)
        facts.append(fact)
    return tuple(facts)


def _load_bundle(path: Path) -> tuple[Fact, ...]:
    if path.is_file():
        return _load_jsonl(path)
    if path.is_dir():
        if (path / "facts.sqlite3").is_file():
            with FactStore(path) as store:
                store.verify_integrity()
                return store.all_facts()
        if (jsonl := path / "facts.jsonl").is_file():
            return _load_jsonl(jsonl)
        raise FileNotFoundError(f"No facts.sqlite3 or facts.jsonl found in bundle: {path}")
    raise FileNotFoundError(f"Fact bundle not found: {path}")


def _require_role(facts: tuple[Fact, ...], role: FactRole, flag: str) -> tuple[Fact, ...]:
    if bad := [f"{f.fact_id}({f.role})" for f in facts if f.role != role]:
        raise ValueError(f"{flag} requires role={role!r}, found: {', '.join(bad)}")
    return facts


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="oap", description="Open Agent Platform CLI.")
    sub = parser.add_subparsers(dest="command", required=True)
    c = sub.add_parser("collect", help="Collect a lease-governed, secret-scrubbed Fact.")
    c.add_argument("--lease", required=True, help="Read-only lease ID (bounds built from flags).")
    for flag in ("--target", "--instance"):
        c.add_argument(flag, required=True)
    c.add_argument("--role", required=True, choices=_ROLES)
    c.add_argument("--collector", required=True, choices=_COLLECTORS)
    c.add_argument("--input", required=True, type=Path)
    c.add_argument("--bundle", type=Path)
    for flag in ("--lease-target", "--window-start", "--window-end"):
        c.add_argument(flag)
    for flag in ("--now-epoch", "--expires-at"):
        c.add_argument(flag, type=int)
    c.add_argument("--max-layer", type=int, choices=(1, 2, 3, 4), default=4)
    c.add_argument("--max-bytes", type=int, default=1_048_576)

    d = sub.add_parser("diff", help="Compare control and variable Fact bundles.")
    for flag in ("--control", "--variable"):
        d.add_argument(flag, required=True, type=Path)
    for flag in ("--tolerance", "--window-tolerance"):
        d.add_argument(flag, type=float, default=0.10)
    return parser


def _run_collect(args: argparse.Namespace) -> int:
    now = int(time.time()) if args.now_epoch is None else args.now_epoch
    expires = now + 3600 if args.expires_at is None else args.expires_at
    lease = AccessLease(
        LeaseId(args.lease),
        "oap-cli",
        args.lease_target or args.target,
        SignalLayer(args.max_layer),
        True,
        args.max_bytes,
        10.0,
        expires,
    )
    audit_log = AuditLog(args.bundle / "audit.jsonl") if args.bundle else None
    with ExitStack() as stack:
        store = stack.enter_context(FactStore(args.bundle)) if args.bundle else None
        req = CollectionRequest(
            lease,
            cast("FactRole", args.role),
            args.instance,
            args.target,
            now,
            window_start=args.window_start,
            window_end=args.window_end,
            audit_log=audit_log,
            store=store,
        )
        res = collect_evidence(cast("CollectorKind", args.collector), args.input, req)
    out = {
        "allowed": res.audit.allowed,
        "audit": res.audit.to_dict(),
        "bundle": str(args.bundle) if args.bundle else None,
        "fact": res.fact.to_dict() if res.fact else None,
    }
    print(_dump(out))
    return 0 if res.fact is not None else 1


def _run_diff(args: argparse.Namespace) -> int:
    c_facts, v_facts = _load_bundle(args.control), _load_bundle(args.variable)
    if args.control.resolve() == args.variable.resolve():
        c_facts = tuple(f for f in c_facts if f.role == "control")
        v_facts = tuple(f for f in v_facts if f.role == "variable")
    else:
        c_facts = _require_role(c_facts, "control", "--control")
        v_facts = _require_role(v_facts, "variable", "--variable")
    if not c_facts or not v_facts:
        raise ValueError("Both --control and --variable require at least one matching Fact.")
    report = diff_control_vs_variable(
        c_facts,
        v_facts,
        numeric_relative_tolerance=args.tolerance,
        window_duration_tolerance=args.window_tolerance,
    )
    print(_dump(report.to_dict()))
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    """Run the oap CLI and return a Unix exit status."""
    args = _build_parser().parse_args(list(argv) if argv is not None else None)
    try:
        return _run_collect(args) if args.command == "collect" else _run_diff(args)
    except (OSError, OverflowError, ValueError, sqlite3.Error) as err:
        print(json.dumps({"error": str(err)}, sort_keys=True), file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
