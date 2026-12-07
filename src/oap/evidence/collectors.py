"""Local and offline Phase 1 evidence collectors (zero SSH, zero cloud SDKs)."""

from __future__ import annotations

import json
import re
import tarfile
import zipfile
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import IO, TYPE_CHECKING, Literal

from oap import models as m
from oap.evidence.leases import AuditLog, check_lease_preconditions, collect_fact, record_denial
from oap.evidence.redaction import DEFAULT_SECRET_REDACTOR

if TYPE_CHECKING:
    from collections.abc import Callable

    from oap.evidence.store import FactStore

TOOL_VERSION = "oap-0.1.0"
CollectorKind = Literal["local-log", "otel-jsonl", "dns-capture", "heaptrack", "sysdiagnose"]

_ISO_TS_RE = re.compile(r"\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})\b")
_DNS_ST_RE = re.compile(r"status:\s*([A-Z]+)")
_DNS_MS_RE = re.compile(r"Query time:\s*([0-9]+(?:\.[0-9]+)?)\s*msec", re.I)
_DNS_ANS_RE = re.compile(r"^\S+\s+\d+\s+IN\s+(?:A|AAAA|CNAME|SRV|TXT|PTR)\s+\S+", re.M)
_HEAP_SZ_RE = re.compile(r"([0-9]+(?:\.[0-9]+)?)\s*(GiB|MiB|KiB|GB|MB|KB|G|M|K|B)\b", re.I)
_MACH_RE = re.compile(r"(?:^\s*0x[0-9a-fA-F]+\b|\b(?:send-once|send|receive)\s+port\b)", re.I)
_UNANS_RE = re.compile(r"\b(?:unanswered|no-receiver|reply[-_ ]?pending|dead-name)\b", re.I)
_TEXT_EXT = frozenset({"", ".txt", ".log", ".out", ".jsonl", ".json"})
_MULT = {
    "b": 1,
    "k": 1 << 10,
    "kb": 10**3,
    "kib": 1 << 10,
    "m": 1 << 20,
    "mb": 10**6,
    "mib": 1 << 20,
    "g": 1 << 30,
    "gb": 10**9,
    "gib": 1 << 30,
}

type _TextParser = Callable[[str, str], tuple[dict[str, m.MetricValue], str, list[str]]]


@dataclass(frozen=True, slots=True)
class CollectionRequest:
    """Parameters shared across all lease-governed offline evidence collectors."""

    lease: m.AccessLease
    role: m.FactRole
    instance_id: str
    target: str
    now_epoch: int
    current_qps: float = 1.0
    window_start: str | None = None
    window_end: str | None = None
    redactor: m.Redactor = DEFAULT_SECRET_REDACTOR
    audit_log: AuditLog | None = None
    store: FactStore | None = None
    include_raw_artifact: bool = True


def _iso(epoch: int) -> str:
    return datetime.fromtimestamp(epoch, tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _window(ts: list[str], now: int, start: str | None, end: str | None) -> tuple[str, str]:
    if start is not None and end is not None:
        return start, end
    ordered = sorted(ts, key=lambda t: datetime.fromisoformat(t).astimezone(UTC))
    fb = _iso(now)
    return start or (ordered[0] if ordered else fb), end or (ordered[-1] if ordered else fb)


def _read_file(path: Path, cap: int) -> str | None:
    if not path.is_file():
        raise FileNotFoundError(f"Collector input file not found: {path}")
    if path.stat().st_size > cap:
        return None
    with path.open("rb") as fh:
        raw = fh.read(cap + 1)
    return None if len(raw) > cap else raw.decode("utf-8", "replace")


def _safe_rel(name: str) -> PurePosixPath:
    rel = PurePosixPath(name)
    if "\\" in name or rel.is_absolute() or ".." in rel.parts:
        raise ValueError(f"Unsafe archive member path: {name!r}")
    return rel


def _read_bundle(path: Path, cap: int) -> dict[str, str] | None:
    if not path.exists():
        raise FileNotFoundError(f"Sysdiagnose input not found: {path}")
    out: dict[str, str] = {}
    total = 0

    def take(key: str, fh: IO[bytes]) -> bool:
        nonlocal total
        if len(raw := fh.read(cap - total + 1)) > cap - total:
            return False
        out[key], total = raw.decode("utf-8", "replace"), total + len(raw)
        return True

    if path.is_file():
        low = path.name.lower()
        if low.endswith((".tar.gz", ".tgz", ".tar")):
            with tarfile.open(path, "r:*") as tf:
                for mem in sorted(tf.getmembers(), key=lambda x: x.name):
                    rel = _safe_rel(mem.name)
                    if mem.issym() or mem.islnk() or mem.isdev():
                        raise ValueError(f"Unsafe non-regular archive entry: {mem.name!r}")
                    if not mem.isfile() or rel.suffix.lower() not in _TEXT_EXT:
                        continue
                    if mem.size > cap - total:
                        return None
                    if (fh := tf.extractfile(mem)) is not None and not take(rel.as_posix(), fh):
                        return None
            return out
        if low.endswith(".zip"):
            with zipfile.ZipFile(path, "r") as zf:
                for info in sorted(zf.infolist(), key=lambda x: x.filename):
                    rel = _safe_rel(info.filename)
                    if info.is_dir():
                        continue
                    if ((info.external_attr >> 16) & 0o170000) == 0o120000:
                        raise ValueError(f"Symlink inside zip bundle: {info.filename!r}")
                    if rel.suffix.lower() not in _TEXT_EXT:
                        continue
                    if info.file_size > cap - total:
                        return None
                    with zf.open(info, "r") as zfh:
                        if not take(rel.as_posix(), zfh):
                            return None
            return out
        return None if (txt := _read_file(path, cap)) is None else {path.name: txt}
    if not path.is_dir():
        raise ValueError(f"Unsupported sysdiagnose input: {path}")
    root = path.resolve()
    for item in sorted(root.rglob("*")):
        if item.is_symlink():
            raise ValueError(f"Symlink inside diagnostic bundle: {item}")
        if not item.is_file() or item.suffix.lower() not in _TEXT_EXT:
            continue
        res = item.resolve()
        if not res.is_relative_to(root):
            raise ValueError(f"Path escapes bundle root: {item}")
        if item.stat().st_size > cap - total:
            return None
        with item.open("rb") as dfh:
            if not take(res.relative_to(root).as_posix(), dfh):
                return None
    return out


def _parse_local_log(name: str, raw: str) -> tuple[dict[str, m.MetricValue], str, list[str]]:
    lines = [ln for ln in raw.splitlines() if ln.strip()]
    err = warn = info = 0
    for ln in lines:
        if re.search(r"\b(?:ERROR|CRITICAL|FATAL)\b", ln):
            err += 1
        elif re.search(r"\b(?:WARN|WARNING)\b", ln):
            warn += 1
        elif re.search(r"\bINFO\b", ln):
            info += 1
    ms: dict[str, m.MetricValue] = {
        "line_count": len(lines),
        "error_count": err,
        "warn_count": warn,
        "info_count": info,
    }
    return (
        ms,
        f"local log {name}: {len(lines)} lines, {err} errors, {warn} warnings",
        _ISO_TS_RE.findall(raw),
    )


def _parse_otel_jsonl(name: str, raw: str) -> tuple[dict[str, m.MetricValue], str, list[str]]:
    durs: list[float] = []
    ops: set[str] = set()
    ts: list[str] = []
    errors = 0
    for ln, line in enumerate(raw.splitlines(), 1):
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError as err:
            raise ValueError(f"Malformed OTel JSONL at line {ln}: {err}") from err
        if not isinstance(rec, dict):
            raise ValueError(f"OTel JSONL line {ln} must be a JSON object.")
        spans = (
            [
                sp
                for r in rec["resourceSpans"]
                if isinstance(r, dict)
                for sc in (r.get("scopeSpans") or [])
                if isinstance(sc, dict)
                for sp in (sc.get("spans") or [])
                if isinstance(sp, dict)
            ]
            if isinstance(rec.get("resourceSpans"), list)
            else [rec]
        )
        for sp in spans:
            st = sp.get("status", "OK")
            code = st.get("code") if isinstance(st, dict) else st
            errors += int(code == 2 or str(code).upper() in {"STATUS_CODE_ERROR", "ERROR"})
            ops.add(str(sp.get("name") or sp.get("operation") or "unknown"))
            if "startTimeUnixNano" in sp:
                s = int(str(sp["startTimeUnixNano"]))
                e = int(str(sp.get("endTimeUnixNano") or s))
                durs.append(max(0.0, (e - s) / 1e6))
                ts.extend(_iso(n // 1_000_000_000) for n in (s, e) if n > 0)
            else:
                d = sp.get("duration_ms", 0.0)
                durs.append(
                    float(d) if isinstance(d, (int, float)) and not isinstance(d, bool) else 0.0
                )
                ts.extend(
                    v
                    for k in ("start_time", "end_time", "timestamp")
                    if isinstance(v := sp.get(k), str) and _ISO_TS_RE.fullmatch(v)
                )
    if not durs:
        raise ValueError(f"No OTel spans found in {name}")
    max_ms = round(max(durs), 3)
    ms: dict[str, m.MetricValue] = {
        "span_count": len(durs),
        "error_span_count": errors,
        "unique_operations": len(ops),
        "max_duration_ms": max_ms,
        "mean_duration_ms": round(sum(durs) / len(durs), 3),
    }
    return ms, f"otel jsonl {name}: {len(durs)} spans, {errors} errors, max {max_ms}ms", ts


def _parse_dns_capture(name: str, raw: str) -> tuple[dict[str, m.MetricValue], str, list[str]]:
    queries = total_ans = max_ans = errors = 0
    max_ms = 0.0
    for block in re.split(r"(?=;;\s+Got answer:|;\s+<<>>\s+DiG\b)", raw):
        st, ans = _DNS_ST_RE.findall(block), _DNS_ANS_RE.findall(block)
        times = [float(t) for t in _DNS_MS_RE.findall(block)]
        if st or ans or times:
            queries, total_ans = queries + max(1, len(st)), total_ans + len(ans)
            max_ans, errors = max(max_ans, len(ans)), errors + sum(s != "NOERROR" for s in st)
            max_ms = max(max_ms, max(times, default=0.0))
    if queries == 0:
        raise ValueError(f"No DNS records found in {name}")
    ms: dict[str, m.MetricValue] = {
        "dns_query_count": queries,
        "dns_addresses_returned": total_ans,
        "dns_max_addresses_per_query": max_ans,
        "dns_error_count": errors,
        "dns_max_query_ms": round(max_ms, 3),
    }
    return (
        ms,
        f"dns capture {name}: {queries} queries, {total_ans} addresses, {errors} errors",
        _ISO_TS_RE.findall(raw),
    )


def _parse_heaptrack(name: str, raw: str) -> tuple[dict[str, m.MetricValue], str, list[str]]:
    ms: dict[str, m.MetricValue] = {}
    for line in raw.splitlines():
        low = line.lower()
        if "total runtime:" in low and (mt := re.search(r"([0-9]+(?:\.[0-9]+)?)\s*s\b", low)):
            ms["total_runtime_seconds"] = round(float(mt.group(1)), 3)
        elif "calls to allocation functions:" in low and (mt := re.search(r":\s*([0-9]+)", low)):
            ms["allocation_calls"] = int(mt.group(1))
        elif "temporary memory allocations:" in low and (mt := re.search(r":\s*([0-9]+)", low)):
            ms["temporary_allocations"] = int(mt.group(1))
        elif ":" in line and (mt := _HEAP_SZ_RE.search(line.split(":", 1)[1])):
            sz = round(float(mt.group(1)) * _MULT[mt.group(2).lower()])
            for needle, key in (
                ("peak heap memory consumption", "peak_heap_bytes"),
                ("peak rss", "peak_rss_bytes"),
                ("total memory leaked", "leaked_bytes"),
            ):
                if needle in low:
                    ms[key] = sz
    if not ms:
        raise ValueError(f"No heaptrack metrics found in {name}")
    summary = (
        f"heaptrack {name}: peak_heap_bytes={ms.get('peak_heap_bytes', 0)}, "
        f"leaked_bytes={ms.get('leaked_bytes', 0)}"
    )
    return ms, summary, _ISO_TS_RE.findall(raw)


def _parse_sysdiagnose(
    name: str, bundle: dict[str, str]
) -> tuple[dict[str, m.MetricValue], str, str, list[str]]:
    if not bundle:
        raise ValueError(f"No text diagnostic files found in sysdiagnose bundle: {name}")
    mach = unans = vfs = sock = 0
    for text in bundle.values():
        for line in text.splitlines():
            low = line.lower()
            mach += bool(_MACH_RE.search(line))
            unans += bool(_UNANS_RE.search(line))
            vfs += "vfs" in low and ("timeout" in low or "timed out" in low)
            sock += any(tok in low for tok in ("econnreset", "etimedout", "socket error"))
    joined = "\n".join(f"=== {rel} ===\n{text}" for rel, text in sorted(bundle.items()))
    ms: dict[str, m.MetricValue] = {
        "bundle_file_count": len(bundle),
        "total_mach_ports": mach,
        "unanswered_mach_reply_tickets": unans,
        "vfs_timeout_events": vfs,
        "socket_error_events": sock,
    }
    summary = (
        f"sysdiagnose {name}: {len(bundle)} files, "
        f"{mach} mach ports, {unans} unanswered reply tickets"
    )
    return ms, summary, joined, _ISO_TS_RE.findall(joined)


_FILE_PARSERS: dict[str, tuple[m.SignalLayer, _TextParser]] = {
    "local-log": (m.SignalLayer.L1_DEFAULT, _parse_local_log),
    "otel-jsonl": (m.SignalLayer.L1_DEFAULT, _parse_otel_jsonl),
    "dns-capture": (m.SignalLayer.L2_BOUNDARY, _parse_dns_capture),
    "heaptrack": (m.SignalLayer.L3_PROCESS, _parse_heaptrack),
}


def collect_evidence(
    kind: CollectorKind, path: Path, request: CollectionRequest
) -> m.CollectionResult:
    """Collect a secret-scrubbed, lease-governed Fact from a local file or offline bundle."""
    r = request
    layer = m.SignalLayer.L4_KERNEL if kind == "sysdiagnose" else _FILE_PARSERS[kind][0]
    denial = check_lease_preconditions(
        lease=r.lease,
        target=r.target,
        layer=layer,
        now_epoch=r.now_epoch,
        current_qps=r.current_qps,
    )
    if denial is not None:
        return record_denial(r.lease, r.now_epoch, r.target, layer, denial, r.audit_log)
    cap = max(r.lease.max_bytes * 4, 65_536)
    if kind == "sysdiagnose":
        if (bundle := _read_bundle(path, cap)) is None:
            return record_denial(
                r.lease, r.now_epoch, r.target, layer, m.AuditReason.BYTE_CAP_EXCEEDED, r.audit_log
            )
        metrics, summary, raw_text, ts = _parse_sysdiagnose(path.name, bundle)
    else:
        if (raw_file := _read_file(path, cap)) is None:
            return record_denial(
                r.lease, r.now_epoch, r.target, layer, m.AuditReason.BYTE_CAP_EXCEEDED, r.audit_log
            )
        raw_text = raw_file
        metrics, summary, ts = _FILE_PARSERS[kind][1](path.name, raw_text)
    start, end = _window(ts, r.now_epoch, r.window_start, r.window_end)
    prov = m.Provenance(path.name, layer, r.target, start, end, TOOL_VERSION, kind, True)
    return collect_fact(
        lease=r.lease,
        now_epoch=r.now_epoch,
        current_qps=r.current_qps,
        role=r.role,
        instance_id=r.instance_id,
        provenance=prov,
        metrics=metrics,
        summary=summary,
        raw_text=raw_text,
        store_raw_artifact=r.include_raw_artifact,
        redactor=r.redactor,
        audit_log=r.audit_log,
        store=r.store,
        _prechecked=True,
    )
