"""Allowlist-only local and offline Phase 1 evidence collectors (zero free-text storage)."""

from __future__ import annotations

import hashlib
import json
import re
import tarfile
import zipfile
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import IO, TYPE_CHECKING

from oap import models as m
from oap.evidence import allowlist as al
from oap.evidence.backstop import DEFAULT_SECRET_BACKSTOP
from oap.evidence.leases import (
    AuditLog,
    check_lease_preconditions,
    collect_fact,
    record_denial,
    validate_lease_boundary,
)

if TYPE_CHECKING:
    from collections.abc import Callable

    from oap.evidence.store import FactStore

TOOL_VERSION = "oap-0.1.0"
_ISO_RE = re.compile(r"\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})\b")
_DIG_WHEN_RE = re.compile(
    r";;[ \t]{0,16}WHEN:[ \t]{0,16}"
    r"([A-Z][a-z]{2}[ \t]{1,4}[A-Z][a-z]{2}[ \t]{1,4}\d{1,2}[ \t]{1,4}"
    r"\d{2}:\d{2}:\d{2}[ \t]{1,4}UTC[ \t]{1,4}\d{4})"
)
_LOG_PATS = (
    ("level", re.compile(r"\b(ERROR|CRITICAL|FATAL|WARN|WARNING|INFO|DEBUG)\b")),
    ("latency_ms", re.compile(r"\blatency_ms=([^\s,;]{1,32})")),
    ("code", re.compile(r"\b(?:status_)?code=([^\s,;]{1,16})")),
)
_DNS_ST_RE = re.compile(r"status:[ \t]{0,16}([A-Z0-9_-]{1,32})")
_DNS_MS_RE = re.compile(r"Query time:[ \t]{0,16}([^\s]{1,32})[ \t]{0,16}msec", re.I)
_DNS_ANS_RE = re.compile(
    r"^[^\s]{1,255}[ \t]+\d{1,10}[ \t]+IN[ \t]+(?:A|AAAA|CNAME|SRV|TXT|PTR)[ \t]+[^\s]+", re.M
)
_HEAP_SCALARS = (
    (
        "total runtime:",
        "total_runtime_seconds",
        re.compile(r"(?<![0-9.])([0-9]{1,15}(?:\.[0-9]{1,6})?)[ \t]{0,8}s\b"),
    ),
    (
        "calls to allocation functions:",
        "allocation_calls",
        re.compile(r":[ \t]{0,16}([0-9]{1,20})\b"),
    ),
    (
        "temporary memory allocations:",
        "temporary_allocations",
        re.compile(r":[ \t]{0,16}([0-9]{1,20})\b"),
    ),
)
_HEAP_SIZES = (
    ("peak heap memory consumption", "peak_heap_bytes"),
    ("peak rss", "peak_rss_bytes"),
    ("total memory leaked", "leaked_bytes"),
)
_HEAP_SZ_RE = re.compile(
    r"(?<![0-9.])([0-9]{1,15}(?:\.[0-9]{1,6})?)[ \t]{0,8}(GiB|MiB|KiB|GB|MB|KB|G|M|K|B)\b", re.I
)
_MACH_RE = re.compile(
    r"(?:^[ \t]*0x[0-9a-fA-F]{1,16}\b|\b(?:send-once|send|receive)[ \t]+port\b)", re.I
)
_UNANS_RE = re.compile(r"\b(?:unanswered|no-receiver|reply[-_ ]?pending|dead-name)\b", re.I)
_TAR_EXTS = (".tar.gz", ".tgz", ".tar.bz2", ".tbz2", ".tar.xz", ".txz", ".tar")
_TEXT_EXT = frozenset(
    {"", ".txt", ".log", ".out", ".jsonl", ".json", ".yaml", ".yml", ".conf", ".ini", ".toml"}
)
_MULT = dict(b=1, k=1 << 10, kb=10**3, kib=1 << 10, m=1 << 20, mb=10**6, mib=1 << 20) | dict(
    g=1 << 30, gb=10**9, gib=1 << 30
)
_LVL = dict(
    ERROR="error_count",
    CRITICAL="error_count",
    FATAL="error_count",
    WARN="warn_count",
    WARNING="warn_count",
    INFO="info_count",
    DEBUG="debug_count",
)
_OTEL_KEYS = frozenset(
    {"name", "operation", "status", "duration_ms", "startTimeUnixNano", "endTimeUnixNano"}
    | {"start_time", "end_time", "timestamp"}
)
_SPAN_MARKERS = frozenset({"duration_ms", "startTimeUnixNano", "name", "operation"})
type _Parsed = tuple[dict[str, object], list[str], int]
type _TextParser = Callable[[str, m.SecretBackstop], _Parsed]


@dataclass(frozen=True, slots=True)
class CollectionRequest:
    """Parameters shared across all lease-governed allowlist evidence collectors."""

    lease: m.AccessLease
    role: m.FactRole
    instance_id: str
    target: str
    now_epoch: int
    current_qps: float = 1.0
    window_start: str | None = None
    window_end: str | None = None
    backstop: m.SecretBackstop = DEFAULT_SECRET_BACKSTOP
    audit_log: AuditLog | None = None
    store: FactStore | None = None


def _iso(epoch: int) -> str:
    return datetime.fromtimestamp(epoch, tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _extract_timestamps(text: str) -> tuple[list[str], int]:
    valid, seen_ok, seen_bad, dropped = list[str](), set[str](), set[str](), 0
    for cand in _ISO_RE.findall(text):
        if cand in seen_ok:
            continue
        if cand in seen_bad:
            dropped += 1
        elif isinstance(parsed := al.TS_SPEC.parse(cand), str):
            seen_ok.add(parsed)
            valid.append(parsed)
        else:
            seen_bad.add(cand)
            dropped += 1
    return valid, dropped


def _window(ts: list[str], now: int, start: str | None, end: str | None) -> tuple[str, str]:
    if start is not None and end is not None:
        return start, end
    ordered = sorted(dict.fromkeys(ts), key=lambda t: datetime.fromisoformat(t).astimezone(UTC))
    fb = _iso(now)
    return start or (ordered[0] if ordered else fb), end or (ordered[-1] if ordered else fb)


def _read_file(path: Path, cap: int) -> bytes | None:
    try:
        if not path.is_file():
            raise FileNotFoundError("Collector input file not found.")
        if path.stat().st_size > cap:
            return None
        with path.open("rb") as fh:
            return None if len(raw := fh.read(cap + 1)) > cap else raw
    except FileNotFoundError:
        raise
    except OSError:
        raise FileNotFoundError("Collector input file not found.") from None


def _safe_rel(name: str) -> PurePosixPath:
    rel = PurePosixPath(name)
    if "\\" in name or rel.is_absolute() or ".." in rel.parts:
        raise ValueError("Unsafe archive member path rejected.")
    return rel


def _read_bundle(path: Path, cap: int) -> list[bytes] | None:
    """Read bounded text members from a directory, tar, zip, or file (names never retained)."""
    try:
        exists = path.exists()
    except OSError:
        exists = False
    if not exists:
        raise FileNotFoundError("Sysdiagnose input not found.")
    out, total = list[bytes](), 0

    def take(size: int, fh: IO[bytes]) -> bool:
        nonlocal total
        if size > cap - total or len(raw := fh.read(cap - total + 1)) > cap - total:
            return False
        out.append(raw)
        total += len(raw)
        return True

    if path.is_file():
        low = path.name.lower()
        if low.endswith(_TAR_EXTS):
            try:
                with tarfile.open(path, "r:*") as tf:
                    for mem in sorted(tf.getmembers(), key=lambda x: x.name):
                        rel = _safe_rel(mem.name)
                        if mem.issym() or mem.islnk() or mem.isdev():
                            raise ValueError("Unsafe non-regular archive entry rejected.")
                        if (
                            mem.isfile()
                            and rel.suffix.lower() in _TEXT_EXT
                            and (fh := tf.extractfile(mem)) is not None
                            and not take(mem.size, fh)
                        ):
                            return None
            except tarfile.TarError:
                raise ValueError("Malformed tar archive input.") from None
            except OSError:
                raise ValueError("Unable to read archive input.") from None
            return out
        if low.endswith(".zip"):
            try:
                with zipfile.ZipFile(path, "r") as zf:
                    for info in sorted(zf.infolist(), key=lambda x: x.filename):
                        rel = _safe_rel(info.filename)
                        if info.is_dir():
                            continue
                        if ((info.external_attr >> 16) & 0o170000) == 0o120000:
                            raise ValueError("Symlink inside zip bundle rejected.")
                        if rel.suffix.lower() in _TEXT_EXT:
                            with zf.open(info, "r") as zfh:
                                if not take(info.file_size, zfh):
                                    return None
            except zipfile.BadZipFile:
                raise ValueError("Malformed zip archive input.") from None
            except OSError:
                raise ValueError("Unable to read archive input.") from None
            return out
        return None if (raw := _read_file(path, cap)) is None else [raw]
    if not path.is_dir():
        raise ValueError("Unsupported sysdiagnose input type.")
    root = path.resolve()
    for item in sorted(root.rglob("*")):
        if item.is_symlink():
            raise ValueError("Symlink inside diagnostic bundle rejected.")
        if not item.is_file() or item.suffix.lower() not in _TEXT_EXT:
            continue
        if not item.resolve().is_relative_to(root):
            raise ValueError("Path escapes bundle root.")
        try:
            if (sz := item.stat().st_size) > cap - total:
                return None
            with item.open("rb") as dfh:
                if not take(sz, dfh):
                    return None
        except OSError:
            raise ValueError("Unable to read diagnostic bundle.") from None
    return out


def _parse_local_log(raw: str, backstop: m.SecretBackstop) -> _Parsed:
    c = dict(
        line_count=0, error_count=0, warn_count=0, info_count=0, debug_count=0, http_5xx_count=0
    )
    dropped, max_lat, seen_ts, ts = 0, None, set[str](), list[str]()
    for ln in raw.splitlines():
        if not (s := ln.strip()):
            continue
        c["line_count"] += 1
        rec: dict[str, object] | None = None
        if s.startswith("{") and s.endswith("}"):
            try:
                if isinstance(loaded := json.loads(s), dict):
                    rec = loaded
            except (json.JSONDecodeError, ValueError):
                pass
        if rec is None:
            first = s.split(None, 1)[0]
            rec = {"ts": first} if first and first[0].isdigit() and "T" in first else {}
            rec |= {k: mt.group(1) for k, pat in _LOG_PATS if (mt := pat.search(s))}
        for k, v in rec.items():
            if k in ("ts", "timestamp") and isinstance(v, str) and v in seen_ts:
                continue
            if k in ("ts", "timestamp") and isinstance(
                p := al.TS_SPEC.parse(v, backstop=backstop), str
            ):
                seen_ts.add(p)
                ts.append(p)
            elif k == "level" and isinstance(
                lv := al.LOG_LEVEL_SPEC.parse(v.upper() if isinstance(v, str) else v), str
            ):
                c[_LVL[lv]] += 1
            elif k == "latency_ms" and isinstance(fv := al.MS_SPEC.parse(v), float):
                max_lat = fv if max_lat is None else max(max_lat, fv)
            elif k in ("code", "status_code") and isinstance(cv := al.HTTP_CODE_SPEC.parse(v), int):
                c["http_5xx_count"] += 500 <= cv <= 599
            else:
                dropped += 1
    ms: dict[str, object] = {
        k: v for k, v in c.items() if k not in ("debug_count", "http_5xx_count") or v
    }
    if max_lat is not None:
        ms["max_latency_ms"] = max_lat
    return ms, ts, dropped


def _parse_otel_jsonl(raw: str, backstop: m.SecretBackstop) -> _Parsed:
    durs, ops, ts, errors, dropped = list[float](), set[str](), list[str](), 0, 0
    for ln, line in enumerate(raw.splitlines(), 1):
        if not line.strip():
            continue
        try:
            rec = json.loads(line)
        except json.JSONDecodeError:
            raise ValueError(f"Malformed OTel JSONL at line {ln}.") from None
        if not isinstance(rec, dict):
            raise ValueError(f"OTel JSONL line {ln} must be a JSON object.")
        rs = rec.get("resourceSpans")
        spans = (
            [
                sp
                for r in rs
                if isinstance(r, dict)
                for sc in (r.get("scopeSpans") or [])
                if isinstance(sc, dict)
                for sp in (sc.get("spans") or [])
                if isinstance(sp, dict)
            ]
            if isinstance(rs, list)
            else [rec]
        )
        for sp in spans:
            if not any(k in sp for k in _SPAN_MARKERS):
                dropped += len(sp)
                continue
            dropped += sum(1 for k in sp if k not in _OTEL_KEYS)
            raw_st = sp.get("status", "OK")
            if isinstance(raw_st, dict):
                dropped += sum(1 for k in raw_st if k != "code")
                code = raw_st.get("code", 0)
            else:
                code = raw_st
            st = al.OTEL_STATUS_SPEC.parse(str(code).upper() if code is not None else "")
            dropped, errors = (
                dropped + (st is None),
                errors + (st in ("2", "ERROR", "STATUS_CODE_ERROR")),
            )
            for op_key in ("name", "operation"):
                if op_key in sp:
                    op = al.IDENT_SPEC.parse(sp[op_key], backstop=backstop)
                    ops.add(op) if isinstance(op, str) else None
                    dropped += op is None
            if "startTimeUnixNano" in sp:
                s_ns = al.NANO_SPEC.parse(sp.get("startTimeUnixNano"))
                e_ns = al.NANO_SPEC.parse(sp.get("endTimeUnixNano", s_ns))
                if isinstance(s_ns, int) and isinstance(e_ns, int):
                    durs.append(round(max(0.0, (e_ns - s_ns) / 1e6), 3))
                    ts.extend(_iso(n // 1_000_000_000) for n in (s_ns, e_ns))
                else:
                    dropped += 1
            else:
                dv = al.MS_SPEC.parse(sp.get("duration_ms", 0.0))
                durs.append(dv) if isinstance(dv, float) else None
                dropped += dv is None
                for k in ("start_time", "end_time", "timestamp"):
                    if k in sp:
                        tv = al.TS_SPEC.parse(sp[k])
                        ts.append(tv) if isinstance(tv, str) else None
                        dropped += tv is None
    if not durs:
        raise ValueError("No valid OTel spans found.")
    return (
        {
            "span_count": len(durs),
            "error_span_count": errors,
            "unique_operations": len(ops),
            "max_duration_ms": round(max(durs), 3),
            "mean_duration_ms": round(sum(durs) / len(durs), 3),
        },
        ts,
        dropped,
    )


def _parse_dns_capture(raw: str, _backstop: m.SecretBackstop) -> _Parsed:
    queries = total_ans = max_ans = errors = 0
    ts, dropped = _extract_timestamps(raw)
    max_ms = 0.0
    for mw in _DIG_WHEN_RE.finditer(raw):
        try:
            dt = datetime.strptime(mw.group(1), "%a %b %d %H:%M:%S UTC %Y").replace(tzinfo=UTC)
            ts.append(dt.strftime("%Y-%m-%dT%H:%M:%SZ"))
        except ValueError:
            dropped += 1
    for block in re.split(r"(?=;;[ \t]+Got answer:|;[ \t]+<<>>[ \t]+DiG\b)", raw):
        raw_st, raw_t = _DNS_ST_RE.findall(block), _DNS_MS_RE.findall(block)
        st = [p for s in raw_st if isinstance(p := al.DNS_STATUS_SPEC.parse(s), str)]
        times = [p for t in raw_t if isinstance(p := al.MS_SPEC.parse(t), float)]
        dropped += (len(raw_st) - len(st)) + (len(raw_t) - len(times))
        ans = _DNS_ANS_RE.findall(block)
        if st or ans or times:
            queries, total_ans = queries + max(1, len(st)), total_ans + len(ans)
            max_ans, errors = max(max_ans, len(ans)), errors + sum(s != "NOERROR" for s in st)
            max_ms = max(max_ms, max(times, default=0.0))
    if queries == 0:
        raise ValueError("No valid DNS records found.")
    return (
        {
            "dns_query_count": queries,
            "dns_addresses_returned": total_ans,
            "dns_max_addresses_per_query": max_ans,
            "dns_error_count": errors,
            "dns_max_query_ms": round(max_ms, 3),
        },
        ts,
        dropped,
    )


def _parse_heaptrack(raw: str, _backstop: m.SecretBackstop) -> _Parsed:
    ms: dict[str, object] = {}
    for line in raw.splitlines():
        low = line.lower()
        for needle, key, pat in _HEAP_SCALARS:
            if needle in low and (mt := pat.search(low)):
                ms[key] = mt.group(1)
                break
        else:
            if ":" in line:
                for needle, key in _HEAP_SIZES:
                    if needle in low and (mt := _HEAP_SZ_RE.search(line.split(":", 1)[1])):
                        ms[key] = round(float(mt.group(1)) * _MULT[mt.group(2).lower()])
                        break
    if not ms:
        raise ValueError("No valid heaptrack metrics found.")
    ts, dropped = _extract_timestamps(raw)
    return ms, ts, dropped


def _parse_sysdiagnose(bundle: list[bytes]) -> _Parsed:
    if not bundle:
        raise ValueError("No text diagnostic files found in sysdiagnose bundle.")
    mach = unans = vfs = sock = dropped = 0
    ts: list[str] = []
    for raw_bytes in bundle:
        text = raw_bytes.decode("utf-8", "replace")
        chunk_ts, chunk_dropped = _extract_timestamps(text)
        ts.extend(chunk_ts)
        dropped += chunk_dropped
        for line in text.splitlines():
            low = line.lower()
            mach += bool(_MACH_RE.search(line))
            unans += bool(_UNANS_RE.search(line))
            vfs += "vfs" in low and ("timeout" in low or "timed out" in low)
            sock += any(tok in low for tok in ("econnreset", "etimedout", "socket error"))
    return (
        {
            "bundle_file_count": len(bundle),
            "total_mach_ports": mach,
            "unanswered_mach_reply_tickets": unans,
            "vfs_timeout_events": vfs,
            "socket_error_events": sock,
        },
        ts,
        dropped,
    )


_TEXT_PARSERS: dict[str, _TextParser] = {
    "local-log": _parse_local_log,
    "otel-jsonl": _parse_otel_jsonl,
    "dns-capture": _parse_dns_capture,
    "heaptrack": _parse_heaptrack,
}


def collect_evidence(
    kind: al.CollectorKind, path: Path, request: CollectionRequest
) -> m.CollectionResult:
    """Collect an allowlisted structured Fact (zero free text reaches the store)."""
    allowlist = al.COLLECTOR_ALLOWLISTS.get(kind)
    if allowlist is None:
        raise ValueError("Unsupported collector kind.")
    r, layer = request, allowlist.layer
    validate_lease_boundary(r.lease, r.target, r.backstop)
    al.validate_identifier(r.instance_id, "instance_id", backstop=r.backstop)
    for wname, wval in (("window_start", r.window_start), ("window_end", r.window_end)):
        if wval is not None and al.TS_SPEC.parse(wval, backstop=r.backstop) is None:
            raise ValueError(f"{wname} must be a valid ISO-8601 timestamp with timezone.")

    def deny(reason: m.AuditReason) -> m.CollectionResult:
        return record_denial(
            r.lease, r.now_epoch, r.target, layer, reason, r.audit_log, backstop=r.backstop
        )

    if denial := check_lease_preconditions(
        lease=r.lease,
        target=r.target,
        layer=layer,
        now_epoch=r.now_epoch,
        current_qps=r.current_qps,
    ):
        return deny(denial)
    chunks = (
        _read_bundle(path, r.lease.max_bytes)
        if kind == "sysdiagnose"
        else None
        if (b := _read_file(path, r.lease.max_bytes)) is None
        else [b]
    )
    if chunks is None:
        return deny(m.AuditReason.BYTE_CAP_EXCEEDED)
    h = hashlib.sha256()
    for chunk in chunks:
        h.update(hashlib.sha256(chunk).digest() if kind == "sysdiagnose" else chunk)
    raw_metrics, ts, dropped = (
        _parse_sysdiagnose(chunks)
        if kind == "sysdiagnose"
        else _TEXT_PARSERS[kind](chunks[0].decode("utf-8", "replace"), r.backstop)
    )
    metrics, out_dropped = al.validate_output_metrics(kind, raw_metrics, backstop=r.backstop)
    if kind == "heaptrack" and not metrics:
        raise ValueError("No valid heaptrack metrics found.")
    source = al.SOURCE_HASH_SPEC.parse(f"{kind}:sha256:{h.hexdigest()[:16]}")
    if not isinstance(source, str):
        raise ValueError("Invalid computed source digest.")
    summary = f"{kind}: " + " ".join(f"{k}={v}" for k, v in sorted(metrics.items()))
    start, end = _window(ts, r.now_epoch, r.window_start, r.window_end)
    prov = m.Provenance(source, layer, r.target, start, end, TOOL_VERSION, kind, True)
    return collect_fact(
        lease=r.lease,
        now_epoch=r.now_epoch,
        current_qps=r.current_qps,
        role=r.role,
        instance_id=r.instance_id,
        provenance=prov,
        metrics=metrics,
        summary=summary,
        raw_artifact_ref=None,
        dropped_fields=dropped + out_dropped,
        backstop=r.backstop,
        audit_log=r.audit_log,
        store=r.store,
        _prechecked=True,
    )
