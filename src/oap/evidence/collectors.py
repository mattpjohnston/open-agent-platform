"""Local and offline Phase 1 evidence collectors (zero SSH, zero cloud SDKs)."""

from __future__ import annotations

import json
import re
import tarfile
import zipfile
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import TYPE_CHECKING, Literal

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
    from collections.abc import Callable

    from oap.evidence.store import FactStore

TOOL_VERSION = "oap-0.1.0"
CollectorKind = Literal["local-log", "otel-jsonl", "dns-capture", "heaptrack", "sysdiagnose"]

_ISO_TS_RE = re.compile(r"\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})\b")
_ERROR_RE = re.compile(r"\b(?:ERROR|CRITICAL|FATAL)\b")
_WARN_RE = re.compile(r"\b(?:WARN|WARNING)\b")
_INFO_RE = re.compile(r"\bINFO\b")
_DNS_STATUS_RE = re.compile(r"status:\s*([A-Z]+)")
_DNS_TIME_RE = re.compile(r"Query time:\s*([0-9]+(?:\.[0-9]+)?)\s*msec", re.IGNORECASE)
_DNS_ANS_RE = re.compile(r"^\S+\s+\d+\s+IN\s+(?:A|AAAA|CNAME|SRV|TXT|PTR)\s+\S+", re.MULTILINE)
_HEAP_SIZE_RE = re.compile(r"([0-9]+(?:\.[0-9]+)?)\s*(GiB|MiB|KiB|GB|MB|KB|G|M|K|B)\b", re.I)
_MACH_PORT_RE = re.compile(r"(?:^\s*0x[0-9a-fA-F]+\b|\b(?:send-once|send|receive)\s+port\b)", re.I)
_UNANSWERED_RE = re.compile(r"\b(?:unanswered|no-receiver|reply[-_ ]?pending|dead-name)\b", re.I)
_TEXT_SUFFIXES: frozenset[str] = frozenset({"", ".txt", ".log", ".out", ".jsonl", ".json"})
_SIZE_MULT: dict[str, int] = {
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

type _ParsedPayload = tuple[dict[str, MetricValue], str, str, list[str]]
type _SourceLoader = Callable[[Path, int], _ParsedPayload | None]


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


def _epoch_to_iso(epoch: int) -> str:
    return datetime.fromtimestamp(epoch, tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _infer_window(
    timestamps: list[str], *, now_epoch: int, start: str | None, end: str | None
) -> tuple[str, str]:
    if start is not None and end is not None:
        return start, end
    if timestamps:
        ordered = sorted(timestamps, key=lambda ts: datetime.fromisoformat(ts).astimezone(UTC))
        return start or ordered[0], end or ordered[-1]
    fallback = _epoch_to_iso(now_epoch)
    return start or fallback, end or fallback


def _read_bounded_file(path: Path, max_raw_bytes: int) -> str | None:
    if not path.is_file():
        raise FileNotFoundError(f"Collector input file not found: {path}")
    if path.stat().st_size > max_raw_bytes:
        return None
    return path.read_text(encoding="utf-8", errors="replace")


def _safe_member(name: str) -> PurePosixPath:
    if "\\" in name:
        raise ValueError(f"Unsafe archive member path: {name!r}")
    member = PurePosixPath(name)
    if member.is_absolute() or ".." in member.parts:
        raise ValueError(f"Unsafe archive member path: {name!r}")
    return member


def _read_bundle_texts(path: Path, max_bytes: int) -> dict[str, str] | None:
    if not path.exists():
        raise FileNotFoundError(f"Sysdiagnose input not found: {path}")
    if path.is_file():
        lower = path.name.lower()
        if lower.endswith((".tar.gz", ".tgz", ".tar")):
            return _read_tar(path, max_bytes)
        if lower.endswith(".zip"):
            return _read_zip(path, max_bytes)
        text = _read_bounded_file(path, max_bytes)
        return None if text is None else {path.name: text}
    if not path.is_dir():
        raise ValueError(f"Unsupported sysdiagnose input: {path}")
    root = path.resolve()
    out: dict[str, str] = {}
    total = 0
    for item in sorted(root.rglob("*")):
        if item.is_symlink():
            raise ValueError(f"Symlink inside diagnostic bundle is forbidden: {item}")
        if not item.is_file() or item.suffix.lower() not in _TEXT_SUFFIXES:
            continue
        resolved = item.resolve()
        if not resolved.is_relative_to(root):
            raise ValueError(f"Path escapes bundle root: {item}")
        raw = item.read_bytes()
        total += len(raw)
        if total > max_bytes:
            return None
        out[resolved.relative_to(root).as_posix()] = raw.decode("utf-8", errors="replace")
    return out


def _read_tar(path: Path, max_bytes: int) -> dict[str, str] | None:
    out: dict[str, str] = {}
    total = 0
    with tarfile.open(path, "r:*") as arc:
        for m in sorted(arc.getmembers(), key=lambda x: x.name):
            rel = _safe_member(m.name)
            if m.issym() or m.islnk() or m.isdev():
                raise ValueError(f"Unsafe non-regular archive entry: {m.name!r}")
            if not m.isfile() or rel.suffix.lower() not in _TEXT_SUFFIXES:
                continue
            if m.size > max_bytes or total + m.size > max_bytes:
                return None
            fh = arc.extractfile(m)
            if fh is None:
                continue
            raw = fh.read(max_bytes - total + 1)
            total += len(raw)
            if total > max_bytes:
                return None
            out[rel.as_posix()] = raw.decode("utf-8", errors="replace")
    return out


def _read_zip(path: Path, max_bytes: int) -> dict[str, str] | None:
    out: dict[str, str] = {}
    total = 0
    with zipfile.ZipFile(path, "r") as arc:
        for info in sorted(arc.infolist(), key=lambda x: x.filename):
            rel = _safe_member(info.filename)
            if info.is_dir():
                continue
            if ((info.external_attr >> 16) & 0o170000) == 0o120000:
                raise ValueError(f"Symlink inside zip bundle is forbidden: {info.filename!r}")
            if rel.suffix.lower() not in _TEXT_SUFFIXES:
                continue
            if info.file_size > max_bytes or total + info.file_size > max_bytes:
                return None
            with arc.open(info, "r") as fh:
                raw = fh.read(max_bytes - total + 1)
            total += len(raw)
            if total > max_bytes:
                return None
            out[rel.as_posix()] = raw.decode("utf-8", errors="replace")
    return out


def _load_local_log(path: Path, max_bytes: int) -> _ParsedPayload | None:
    raw = _read_bounded_file(path, max_bytes)
    if raw is None:
        return None
    lines = [line for line in raw.splitlines() if line.strip()]
    errors = warns = infos = 0
    timestamps: list[str] = []
    for line in lines:
        timestamps.extend(_ISO_TS_RE.findall(line))
        level = line
        if line.lstrip().startswith("{"):
            try:
                parsed = json.loads(line)
                if isinstance(parsed, dict) and isinstance(
                    val := parsed.get("level") or parsed.get("severity"), str
                ):
                    level = val.upper()
            except json.JSONDecodeError:
                pass
        if _ERROR_RE.search(level):
            errors += 1
        elif _WARN_RE.search(level):
            warns += 1
        elif _INFO_RE.search(level):
            infos += 1
    metrics: dict[str, MetricValue] = {
        "line_count": len(lines),
        "error_count": errors,
        "warn_count": warns,
        "info_count": infos,
    }
    summary = f"local log {path.name}: {len(lines)} lines, {errors} errors, {warns} warnings"
    return metrics, summary, raw, timestamps


def _extract_otel_spans(rec: dict[str, object]) -> list[tuple[str, float, bool, list[str]]]:
    out: list[tuple[str, float, bool, list[str]]] = []
    if isinstance(res_spans := rec.get("resourceSpans"), list):
        for res in res_spans:
            if not isinstance(res, dict) or not isinstance(scopes := res.get("scopeSpans"), list):
                continue
            for scope in scopes:
                if not isinstance(scope, dict) or not isinstance(spans := scope.get("spans"), list):
                    continue
                for sp in spans:
                    if not isinstance(sp, dict):
                        continue
                    s_ns = int(str(sp.get("startTimeUnixNano", 0)))
                    e_ns = int(str(sp.get("endTimeUnixNano", s_ns)))
                    st = sp.get("status")
                    code = st.get("code") if isinstance(st, dict) else None
                    err = code == 2 or str(code).upper() in {"STATUS_CODE_ERROR", "ERROR"}
                    ts = [_epoch_to_iso(ns // 1_000_000_000) for ns in (s_ns, e_ns) if ns > 0]
                    out.append(
                        (str(sp.get("name", "unknown")), max(0.0, (e_ns - s_ns) / 1e6), err, ts)
                    )
        return out
    raw_d = rec.get("duration_ms", 0.0)
    dur = float(raw_d) if isinstance(raw_d, (int, float)) and not isinstance(raw_d, bool) else 0.0
    st = rec.get("status", "OK")
    code = st.get("code", "OK") if isinstance(st, dict) else st
    err = code == 2 or str(code).upper() in {"ERROR", "STATUS_CODE_ERROR"}
    ts = [
        v
        for k in ("start_time", "end_time", "timestamp")
        if isinstance(v := rec.get(k), str) and _ISO_TS_RE.fullmatch(v)
    ]
    return [(str(rec.get("name") or rec.get("operation") or "unknown"), dur, err, ts)]


def _load_otel_jsonl(path: Path, max_bytes: int) -> _ParsedPayload | None:
    raw = _read_bounded_file(path, max_bytes)
    if raw is None:
        return None
    durations: list[float] = []
    ops: set[str] = set()
    errors = 0
    timestamps: list[str] = []
    for line_no, line in enumerate(raw.splitlines(), start=1):
        if not line.strip():
            continue
        try:
            parsed = json.loads(line)
        except json.JSONDecodeError as err:
            raise ValueError(f"Malformed OTel JSONL at line {line_no}: {err}") from err
        if not isinstance(parsed, dict):
            raise ValueError(f"OTel JSONL line {line_no} must be a JSON object.")
        for op, dur_ms, is_err, ts in _extract_otel_spans(parsed):
            ops.add(op)
            durations.append(dur_ms)
            errors += int(is_err)
            timestamps.extend(ts)
    if not durations:
        raise ValueError(f"No OTel spans found in {path}")
    max_ms = round(max(durations), 3)
    metrics: dict[str, MetricValue] = {
        "span_count": len(durations),
        "error_span_count": errors,
        "unique_operations": len(ops),
        "max_duration_ms": max_ms,
        "mean_duration_ms": round(sum(durations) / len(durations), 3),
    }
    return (
        metrics,
        f"otel jsonl {path.name}: {len(durations)} spans, {errors} errors, max {max_ms}ms",
        raw,
        timestamps,
    )


def _load_dns_capture(path: Path, max_bytes: int) -> _ParsedPayload | None:
    raw = _read_bounded_file(path, max_bytes)
    if raw is None:
        return None
    lines = [line for line in raw.splitlines() if line.strip()]
    queries = total_ans = max_ans = errors = 0
    max_ms = 0.0
    if lines and lines[0].lstrip().startswith("{"):
        for line_no, line in enumerate(lines, start=1):
            try:
                rec = json.loads(line)
            except json.JSONDecodeError as err:
                raise ValueError(f"Malformed DNS JSONL at line {line_no}: {err}") from err
            if not isinstance(rec, dict):
                raise ValueError(f"DNS JSONL line {line_no} must be a JSON object.")
            queries += 1
            ans = rec.get("answers", [])
            n = len(ans) if isinstance(ans, list) else int(str(ans))
            total_ans += n
            max_ans = max(max_ans, n)
            errors += int(str(rec.get("status", "NOERROR")).upper() != "NOERROR")
            lat = rec.get("latency_ms", 0.0)
            if isinstance(lat, (int, float)) and not isinstance(lat, bool):
                max_ms = max(max_ms, float(lat))
    else:
        for block in re.split(r"(?=;;\s+Got answer:|;\s+<<>>\s+DiG\b)", raw):
            statuses = _DNS_STATUS_RE.findall(block)
            answers = _DNS_ANS_RE.findall(block)
            times = [float(t) for t in _DNS_TIME_RE.findall(block)]
            if statuses or answers or times:
                queries += max(1, len(statuses))
                total_ans += len(answers)
                max_ans = max(max_ans, len(answers))
                errors += sum(1 for s in statuses if s != "NOERROR")
                if times:
                    max_ms = max(max_ms, max(times))
    if queries == 0:
        raise ValueError(f"No DNS records found in {path}")
    metrics: dict[str, MetricValue] = {
        "dns_query_count": queries,
        "dns_addresses_returned": total_ans,
        "dns_max_addresses_per_query": max_ans,
        "dns_error_count": errors,
        "dns_max_query_ms": round(max_ms, 3),
    }
    return (
        metrics,
        f"dns capture {path.name}: {queries} queries, {total_ans} addresses, {errors} errors",
        raw,
        _ISO_TS_RE.findall(raw),
    )


def _parse_size_bytes(text: str) -> int | None:
    match = _HEAP_SIZE_RE.search(text)
    return (
        None if match is None else round(float(match.group(1)) * _SIZE_MULT[match.group(2).lower()])
    )


def _load_heaptrack(path: Path, max_bytes: int) -> _ParsedPayload | None:
    raw = _read_bounded_file(path, max_bytes)
    if raw is None:
        return None
    metrics: dict[str, MetricValue] = {}
    for line in raw.splitlines():
        lower = line.lower()
        if "total runtime:" in lower and (m := re.search(r"([0-9]+(?:\.[0-9]+)?)\s*s\b", lower)):
            metrics["total_runtime_seconds"] = round(float(m.group(1)), 3)
        elif "calls to allocation functions:" in lower and (m := re.search(r":\s*([0-9]+)", lower)):
            metrics["allocation_calls"] = int(m.group(1))
        elif "temporary memory allocations:" in lower and (m := re.search(r":\s*([0-9]+)", lower)):
            metrics["temporary_allocations"] = int(m.group(1))
        elif (
            "peak heap memory consumption:" in lower
            and (sz := _parse_size_bytes(line.split(":", 1)[1])) is not None
        ):
            metrics["peak_heap_bytes"] = sz
        elif (
            "peak rss" in lower
            and ":" in lower
            and (sz := _parse_size_bytes(line.split(":", 1)[1])) is not None
        ):
            metrics["peak_rss_bytes"] = sz
        elif (
            "total memory leaked:" in lower
            and (sz := _parse_size_bytes(line.split(":", 1)[1])) is not None
        ):
            metrics["leaked_bytes"] = sz
    if not metrics:
        raise ValueError(f"No heaptrack metrics found in {path}")
    summary = (
        f"heaptrack {path.name}: peak_heap_bytes={metrics.get('peak_heap_bytes', 0)}, "
        f"leaked_bytes={metrics.get('leaked_bytes', 0)}"
    )
    return metrics, summary, raw, _ISO_TS_RE.findall(raw)


def _load_sysdiagnose(path: Path, max_bytes: int) -> _ParsedPayload | None:
    bundle = _read_bundle_texts(path, max_bytes)
    if bundle is None:
        return None
    if not bundle:
        raise ValueError(f"No text diagnostic files found in sysdiagnose bundle: {path}")
    mach = unanswered = vfs = sock = 0
    timestamps: list[str] = []
    parts: list[str] = []
    for rel, text in sorted(bundle.items()):
        parts.append(f"=== {rel} ===\n{text}")
        timestamps.extend(_ISO_TS_RE.findall(text))
        for line in text.splitlines():
            lower = line.lower()
            mach += int(_MACH_PORT_RE.search(line) is not None)
            unanswered += int(_UNANSWERED_RE.search(line) is not None)
            vfs += int("vfs" in lower and ("timeout" in lower or "timed out" in lower))
            sock += int(any(m in lower for m in ("econnreset", "etimedout", "socket error")))
    metrics: dict[str, MetricValue] = {
        "bundle_file_count": len(bundle),
        "total_mach_ports": mach,
        "unanswered_mach_reply_tickets": unanswered,
        "vfs_timeout_events": vfs,
        "socket_error_events": sock,
    }
    summary = (
        f"sysdiagnose {path.name}: {len(bundle)} files, "
        f"{mach} mach ports, {unanswered} unanswered reply tickets"
    )
    return metrics, summary, "\n".join(parts), timestamps


_COLLECTOR_REGISTRY: dict[CollectorKind, tuple[SignalLayer, _SourceLoader]] = {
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
    layer, loader = _COLLECTOR_REGISTRY[kind]
    denial = check_lease_preconditions(
        lease=request.lease,
        target=request.target,
        layer=layer,
        now_epoch=request.now_epoch,
        current_qps=request.current_qps,
    )
    if denial is not None:
        return record_denial(
            lease=request.lease,
            now_epoch=request.now_epoch,
            target=request.target,
            layer=layer,
            reason=denial,
            audit_log=request.audit_log,
        )
    loaded = loader(path, max(request.lease.max_bytes * 4, 65_536))
    if loaded is None:
        return record_denial(
            lease=request.lease,
            now_epoch=request.now_epoch,
            target=request.target,
            layer=layer,
            reason=AuditReason.BYTE_CAP_EXCEEDED,
            audit_log=request.audit_log,
        )
    metrics, summary, raw_text, timestamps = loaded
    start, end = _infer_window(
        timestamps, now_epoch=request.now_epoch, start=request.window_start, end=request.window_end
    )
    provenance = Provenance(
        source=path.name,
        layer=layer,
        target=request.target,
        window_start=start,
        window_end=end,
        tool_version=TOOL_VERSION,
        collector=kind,
        redaction_applied=True,
    )
    return collect_fact(
        lease=request.lease,
        now_epoch=request.now_epoch,
        current_qps=request.current_qps,
        role=request.role,
        instance_id=request.instance_id,
        provenance=provenance,
        metrics=metrics,
        summary=summary,
        raw_text=raw_text,
        store_raw_artifact=request.include_raw_artifact,
        redactor=request.redactor,
        audit_log=request.audit_log,
        store=request.store,
    )


def collect_local_log(path: Path, request: CollectionRequest) -> CollectionResult:
    """Collect Layer-1 metrics and scrubbed evidence from a local log file."""
    return collect_evidence("local-log", path, request)


def collect_otel_jsonl(path: Path, request: CollectionRequest) -> CollectionResult:
    """Collect Layer-1 span metrics and scrubbed evidence from an OTel JSONL file."""
    return collect_evidence("otel-jsonl", path, request)


def collect_dns_capture(path: Path, request: CollectionRequest) -> CollectionResult:
    """Collect Layer-2 DNS resolution metrics from an offline dig or JSONL capture."""
    return collect_evidence("dns-capture", path, request)


def collect_heaptrack(path: Path, request: CollectionRequest) -> CollectionResult:
    """Collect Layer-3 memory allocation metrics from an offline heaptrack capture."""
    return collect_evidence("heaptrack", path, request)


def collect_sysdiagnose(path: Path, request: CollectionRequest) -> CollectionResult:
    """Collect Layer-4 kernel signals from an offline sysdiagnose bundle or file."""
    return collect_evidence("sysdiagnose", path, request)
