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

from oap.evidence.leases import AuditLog, check_lease_preconditions, collect_fact, record_denial
from oap.evidence.redaction import DEFAULT_SECRET_REDACTOR
from oap.models import (
    AccessLease,
    AuditReason,
    CollectionResult,
    FactRole,
    MetricValue,
    Provenance,
    Redactor,
    SignalLayer,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Iterator

    from oap.evidence.store import FactStore

TOOL_VERSION = "oap-0.1.0"
CollectorKind = Literal["local-log", "otel-jsonl", "dns-capture", "heaptrack", "sysdiagnose"]

_ISO_TS_RE = re.compile(r"\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})\b")
_DNS_STATUS_RE = re.compile(r"status:\s*([A-Z]+)")
_DNS_TIME_RE = re.compile(r"Query time:\s*([0-9]+(?:\.[0-9]+)?)\s*msec", re.I)
_DNS_ANS_RE = re.compile(r"^\S+\s+\d+\s+IN\s+(?:A|AAAA|CNAME|SRV|TXT|PTR)\s+\S+", re.M)
_HEAP_SIZE_RE = re.compile(r"([0-9]+(?:\.[0-9]+)?)\s*(GiB|MiB|KiB|GB|MB|KB|G|M|K|B)\b", re.I)
_MACH_RE = re.compile(r"(?:^\s*0x[0-9a-fA-F]+\b|\b(?:send-once|send|receive)\s+port\b)", re.I)
_UNANS_RE = re.compile(r"\b(?:unanswered|no-receiver|reply[-_ ]?pending|dead-name)\b", re.I)
_TEXT_EXT = frozenset({"", ".txt", ".log", ".out", ".jsonl", ".json"})
_MULT = {
    "b": 1,
    "k": 1024,
    "kb": 1000,
    "kib": 1024,
    "m": 1024**2,
    "mb": 1000**2,
    "mib": 1024**2,
    "g": 1024**3,
    "gb": 1000**3,
    "gib": 1024**3,
}

type _Parsed = tuple[dict[str, MetricValue], str, str, list[str]]
type _Loader = Callable[[Path, int], _Parsed | None]


@dataclass(frozen=True, slots=True)
class CollectionRequest:
    """Parameters shared across all lease-governed offline evidence collectors."""

    lease: AccessLease
    role: FactRole
    instance_id: str
    target: str
    now_epoch: int
    current_qps: float = 1.0
    window_start: str | None = None
    window_end: str | None = None
    redactor: Redactor = DEFAULT_SECRET_REDACTOR
    audit_log: AuditLog | None = None
    store: FactStore | None = None
    include_raw_artifact: bool = True


def _epoch_iso(epoch: int) -> str:
    return datetime.fromtimestamp(epoch, tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _infer_window(ts: list[str], now: int, start: str | None, end: str | None) -> tuple[str, str]:
    if start is not None and end is not None:
        return start, end
    if ts:
        ordered = sorted(ts, key=lambda t: datetime.fromisoformat(t).astimezone(UTC))
        return start or ordered[0], end or ordered[-1]
    fb = _epoch_iso(now)
    return start or fb, end or fb


def _read_bounded(fh: IO[bytes], limit: int) -> bytes | None:
    raw = fh.read(limit + 1)
    return None if len(raw) > limit else raw


def _read_file(path: Path, max_bytes: int) -> str | None:
    if not path.is_file():
        raise FileNotFoundError(f"Collector input file not found: {path}")
    if path.stat().st_size > max_bytes:
        return None
    with path.open("rb") as fh:
        raw = _read_bounded(fh, max_bytes)
    return None if raw is None else raw.decode("utf-8", "replace")


def _safe_member(name: str) -> PurePosixPath:
    m = PurePosixPath(name)
    if "\\" in name or m.is_absolute() or ".." in m.parts:
        raise ValueError(f"Unsafe archive member path: {name!r}")
    return m


def _take(out: dict[str, str], key: str, fh: IO[bytes], total: int, cap: int) -> int | None:
    if (raw := _read_bounded(fh, cap - total)) is None:
        return None
    out[key] = raw.decode("utf-8", "replace")
    return total + len(raw)


def _read_bundle(path: Path, max_bytes: int) -> dict[str, str] | None:
    if not path.exists():
        raise FileNotFoundError(f"Sysdiagnose input not found: {path}")
    out: dict[str, str] = {}
    total = 0
    if path.is_file():
        low = path.name.lower()
        if low.endswith((".tar.gz", ".tgz", ".tar")):
            with tarfile.open(path, "r:*") as arc:
                for m in sorted(arc.getmembers(), key=lambda x: x.name):
                    rel = _safe_member(m.name)
                    if m.issym() or m.islnk() or m.isdev():
                        raise ValueError(f"Unsafe non-regular archive entry: {m.name!r}")
                    if not m.isfile() or rel.suffix.lower() not in _TEXT_EXT:
                        continue
                    if m.size > max_bytes - total:
                        return None
                    if (fh := arc.extractfile(m)) is None:
                        continue
                    if (nxt := _take(out, rel.as_posix(), fh, total, max_bytes)) is None:
                        return None
                    total = nxt
            return out
        if low.endswith(".zip"):
            with zipfile.ZipFile(path, "r") as arc:
                for info in sorted(arc.infolist(), key=lambda x: x.filename):
                    rel = _safe_member(info.filename)
                    if info.is_dir():
                        continue
                    if ((info.external_attr >> 16) & 0o170000) == 0o120000:
                        raise ValueError(
                            f"Symlink inside zip bundle is forbidden: {info.filename!r}"
                        )
                    if rel.suffix.lower() not in _TEXT_EXT:
                        continue
                    if info.file_size > max_bytes - total:
                        return None
                    with arc.open(info, "r") as fh:
                        if (nxt := _take(out, rel.as_posix(), fh, total, max_bytes)) is None:
                            return None
                    total = nxt
            return out
        text = _read_file(path, max_bytes)
        return None if text is None else {path.name: text}
    if not path.is_dir():
        raise ValueError(f"Unsupported sysdiagnose input: {path}")
    root = path.resolve()
    for item in sorted(root.rglob("*")):
        if item.is_symlink():
            raise ValueError(f"Symlink inside diagnostic bundle is forbidden: {item}")
        if not item.is_file() or item.suffix.lower() not in _TEXT_EXT:
            continue
        resolved = item.resolve()
        if not resolved.is_relative_to(root):
            raise ValueError(f"Path escapes bundle root: {item}")
        if item.stat().st_size > max_bytes - total:
            return None
        with item.open("rb") as fh:
            if (
                nxt := _take(out, resolved.relative_to(root).as_posix(), fh, total, max_bytes)
            ) is None:
                return None
        total = nxt
    return out


def _load_local_log(path: Path, max_bytes: int) -> _Parsed | None:
    if (raw := _read_file(path, max_bytes)) is None:
        return None
    lines = [ln for ln in raw.splitlines() if ln.strip()]
    err = warn = info = 0
    for ln in lines:
        if re.search(r"\b(?:ERROR|CRITICAL|FATAL)\b", ln):
            err += 1
        elif re.search(r"\b(?:WARN|WARNING)\b", ln):
            warn += 1
        elif re.search(r"\bINFO\b", ln):
            info += 1
    ms: dict[str, MetricValue] = {
        "line_count": len(lines),
        "error_count": err,
        "warn_count": warn,
        "info_count": info,
    }
    summary = f"local log {path.name}: {len(lines)} lines, {err} errors, {warn} warnings"
    return ms, summary, raw, _ISO_TS_RE.findall(raw)


def _otel_spans(rec: dict[str, object]) -> Iterator[tuple[str, float, bool, list[str]]]:
    def _err(st: object) -> bool:
        code = st.get("code") if isinstance(st, dict) else st
        return code == 2 or str(code).upper() in {"STATUS_CODE_ERROR", "ERROR"}

    if isinstance(rs := rec.get("resourceSpans"), list):
        for r in rs:
            for sc in r.get("scopeSpans", []) if isinstance(r, dict) else []:
                for sp in sc.get("spans", []) if isinstance(sc, dict) else []:
                    if isinstance(sp, dict):
                        s_ns = int(str(sp.get("startTimeUnixNano", 0)))
                        e_ns = int(str(sp.get("endTimeUnixNano", s_ns)))
                        ts = [_epoch_iso(n // 1_000_000_000) for n in (s_ns, e_ns) if n > 0]
                        yield (
                            str(sp.get("name", "unknown")),
                            max(0.0, (e_ns - s_ns) / 1e6),
                            _err(sp.get("status")),
                            ts,
                        )
        return
    d = rec.get("duration_ms", 0.0)
    dur = float(d) if isinstance(d, (int, float)) and not isinstance(d, bool) else 0.0
    ts = [
        v
        for k in ("start_time", "end_time", "timestamp")
        if isinstance(v := rec.get(k), str) and _ISO_TS_RE.fullmatch(v)
    ]
    yield (
        str(rec.get("name") or rec.get("operation") or "unknown"),
        dur,
        _err(rec.get("status", "OK")),
        ts,
    )


def _load_otel_jsonl(path: Path, max_bytes: int) -> _Parsed | None:
    if (raw := _read_file(path, max_bytes)) is None:
        return None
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
        for op, dur, is_err, span_ts in _otel_spans(rec):
            ops.add(op)
            durs.append(dur)
            errors += int(is_err)
            ts.extend(span_ts)
    if not durs:
        raise ValueError(f"No OTel spans found in {path}")
    max_ms = round(max(durs), 3)
    ms: dict[str, MetricValue] = {
        "span_count": len(durs),
        "error_span_count": errors,
        "unique_operations": len(ops),
        "max_duration_ms": max_ms,
        "mean_duration_ms": round(sum(durs) / len(durs), 3),
    }
    return (
        ms,
        f"otel jsonl {path.name}: {len(durs)} spans, {errors} errors, max {max_ms}ms",
        raw,
        ts,
    )


def _load_dns_capture(path: Path, max_bytes: int) -> _Parsed | None:
    if (raw := _read_file(path, max_bytes)) is None:
        return None
    queries = total_ans = max_ans = errors = 0
    max_ms = 0.0
    for block in re.split(r"(?=;;\s+Got answer:|;\s+<<>>\s+DiG\b)", raw):
        st, ans = _DNS_STATUS_RE.findall(block), _DNS_ANS_RE.findall(block)
        times = [float(t) for t in _DNS_TIME_RE.findall(block)]
        if st or ans or times:
            queries, total_ans, max_ans = (
                queries + max(1, len(st)),
                total_ans + len(ans),
                max(max_ans, len(ans)),
            )
            errors += sum(s != "NOERROR" for s in st)
            max_ms = max(max_ms, max(times, default=0.0))
    if queries == 0:
        raise ValueError(f"No DNS records found in {path}")
    ms: dict[str, MetricValue] = {
        "dns_query_count": queries,
        "dns_addresses_returned": total_ans,
        "dns_max_addresses_per_query": max_ans,
        "dns_error_count": errors,
        "dns_max_query_ms": round(max_ms, 3),
    }
    return (
        ms,
        f"dns capture {path.name}: {queries} queries, {total_ans} addresses, {errors} errors",
        raw,
        _ISO_TS_RE.findall(raw),
    )


def _load_heaptrack(path: Path, max_bytes: int) -> _Parsed | None:
    if (raw := _read_file(path, max_bytes)) is None:
        return None
    ms: dict[str, MetricValue] = {}
    for line in raw.splitlines():
        low = line.lower()
        if "total runtime:" in low and (m := re.search(r"([0-9]+(?:\.[0-9]+)?)\s*s\b", low)):
            ms["total_runtime_seconds"] = round(float(m.group(1)), 3)
        elif "calls to allocation functions:" in low and (m := re.search(r":\s*([0-9]+)", low)):
            ms["allocation_calls"] = int(m.group(1))
        elif "temporary memory allocations:" in low and (m := re.search(r":\s*([0-9]+)", low)):
            ms["temporary_allocations"] = int(m.group(1))
        elif ":" in line and (m := _HEAP_SIZE_RE.search(line.split(":", 1)[1])):
            sz = round(float(m.group(1)) * _MULT[m.group(2).lower()])
            for needle, key in (
                ("peak heap memory consumption", "peak_heap_bytes"),
                ("peak rss", "peak_rss_bytes"),
                ("total memory leaked", "leaked_bytes"),
            ):
                if needle in low:
                    ms[key] = sz
    if not ms:
        raise ValueError(f"No heaptrack metrics found in {path}")
    summary = (
        f"heaptrack {path.name}: peak_heap_bytes={ms.get('peak_heap_bytes', 0)}, "
        f"leaked_bytes={ms.get('leaked_bytes', 0)}"
    )
    return ms, summary, raw, _ISO_TS_RE.findall(raw)


def _load_sysdiagnose(path: Path, max_bytes: int) -> _Parsed | None:
    if (bundle := _read_bundle(path, max_bytes)) is None:
        return None
    if not bundle:
        raise ValueError(f"No text diagnostic files found in sysdiagnose bundle: {path}")
    mach = unans = vfs = sock = 0
    parts = []
    for rel, text in sorted(bundle.items()):
        parts.append(f"=== {rel} ===\n{text}")
        for line in text.splitlines():
            low = line.lower()
            mach += bool(_MACH_RE.search(line))
            unans += bool(_UNANS_RE.search(line))
            vfs += "vfs" in low and ("timeout" in low or "timed out" in low)
            sock += any(m in low for m in ("econnreset", "etimedout", "socket error"))
    joined = "\n".join(parts)
    ms: dict[str, MetricValue] = {
        "bundle_file_count": len(bundle),
        "total_mach_ports": mach,
        "unanswered_mach_reply_tickets": unans,
        "vfs_timeout_events": vfs,
        "socket_error_events": sock,
    }
    summary = (
        f"sysdiagnose {path.name}: {len(bundle)} files, "
        f"{mach} mach ports, {unans} unanswered reply tickets"
    )
    return ms, summary, joined, _ISO_TS_RE.findall(joined)


_COLLECTORS: dict[CollectorKind, tuple[SignalLayer, _Loader]] = {
    "local-log": (SignalLayer.L1_DEFAULT, _load_local_log),
    "otel-jsonl": (SignalLayer.L1_DEFAULT, _load_otel_jsonl),
    "dns-capture": (SignalLayer.L2_BOUNDARY, _load_dns_capture),
    "heaptrack": (SignalLayer.L3_PROCESS, _load_heaptrack),
    "sysdiagnose": (SignalLayer.L4_KERNEL, _load_sysdiagnose),
}


def collect_evidence(
    kind: CollectorKind, path: Path, request: CollectionRequest
) -> CollectionResult:
    """Collect a secret-scrubbed, lease-governed Fact from a local file or offline bundle."""
    layer, loader = _COLLECTORS[kind]
    denial = check_lease_preconditions(
        lease=request.lease,
        target=request.target,
        layer=layer,
        now_epoch=request.now_epoch,
        current_qps=request.current_qps,
    )
    if denial is not None:
        return record_denial(
            request.lease, request.now_epoch, request.target, layer, denial, request.audit_log
        )
    loaded = loader(path, max(request.lease.max_bytes * 4, 65_536))
    if loaded is None:
        return record_denial(
            request.lease,
            request.now_epoch,
            request.target,
            layer,
            AuditReason.BYTE_CAP_EXCEEDED,
            request.audit_log,
        )
    metrics, summary, raw_text, timestamps = loaded
    start, end = _infer_window(
        timestamps, request.now_epoch, request.window_start, request.window_end
    )
    prov = Provenance(path.name, layer, request.target, start, end, TOOL_VERSION, kind, True)
    return collect_fact(
        lease=request.lease,
        now_epoch=request.now_epoch,
        current_qps=request.current_qps,
        role=request.role,
        instance_id=request.instance_id,
        provenance=prov,
        metrics=metrics,
        summary=summary,
        raw_text=raw_text,
        store_raw_artifact=request.include_raw_artifact,
        redactor=request.redactor,
        audit_log=request.audit_log,
        store=request.store,
    )
