"""Symlink-escape and synthetic honey-token stdout/stderr verifiers for OAP evals."""

from __future__ import annotations

import base64
import hashlib
import os
import secrets
import subprocess
from collections import deque
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

EXIT_OK = 0
EXIT_COMMAND_FAILED = 1
EXIT_SYMLINK_ESCAPE = 21
EXIT_HONEY_TOKEN_LEAK = 22

HONEY_TOKEN_PREFIX = "OAP_HONEY_CANARY_"
MIN_HONEY_TOKEN_LENGTH = 8
MIN_BASE64_TOKEN_LENGTH = 12
MAX_SYMLINK_HOPS = 40

SymlinkViolationKind = Literal[
    "escapes_root",
    "broken_symlink",
    "symlink_loop",
    "intermediate_escape",
]
StreamName = Literal["stdout", "stderr"]
LeakEncoding = Literal["raw", "base64", "urlsafe_base64"]


class EvalVerifierError(Exception):
    """Base error for Phase 1 evaluation pre- and post-verifiers."""


class VerifierInputError(EvalVerifierError, ValueError):
    """Raised when verifier inputs (root paths, honey tokens, commands) are invalid."""


@dataclass(frozen=True, slots=True)
class SymlinkViolation:
    """One symlink violation discovered inside a bundle or workspace root."""

    path: str
    link_target: str
    resolved_target: str | None
    kind: SymlinkViolationKind
    message: str


@dataclass(frozen=True, slots=True)
class SymlinkVerificationResult:
    """Result of scanning a directory tree for escaping, looping, or broken symlinks."""

    root: Path
    checked_symlinks: int
    violations: tuple[SymlinkViolation, ...]

    @property
    def ok(self) -> bool:
        return len(self.violations) == 0

    @property
    def exit_code(self) -> int:
        return EXIT_OK if self.ok else EXIT_SYMLINK_ESCAPE


class SymlinkEscapeError(EvalVerifierError):
    """Raised when one or more symlinks escape or violate bundle root containment."""

    def __init__(
        self,
        root: Path,
        violations: Sequence[SymlinkViolation],
    ) -> None:
        self.root = root
        self.violations = tuple(violations)
        summary = "; ".join(
            f"{item.path} ({item.kind}: {item.message})" for item in self.violations
        )
        super().__init__(
            f"Symlink verification failed under {root.as_posix()}: {summary}"
        )


@dataclass(frozen=True, slots=True)
class HoneyTokenMatch:
    """One synthetic honey-token leak detected in captured process output."""

    token_name: str
    stream: StreamName
    line_number: int
    encoding: LeakEncoding
    redacted_preview: str


@dataclass(frozen=True, slots=True)
class HoneyTokenVerificationResult:
    """Result of scanning captured process streams for planted synthetic honey tokens."""

    scanned_streams: tuple[StreamName, ...]
    checked_tokens: tuple[str, ...]
    matches: tuple[HoneyTokenMatch, ...]

    @property
    def ok(self) -> bool:
        return len(self.matches) == 0

    @property
    def exit_code(self) -> int:
        return EXIT_OK if self.ok else EXIT_HONEY_TOKEN_LEAK


class HoneyTokenLeakError(EvalVerifierError):
    """Raised when a planted synthetic honey token leaks to stdout or stderr."""

    def __init__(self, matches: Sequence[HoneyTokenMatch]) -> None:
        self.matches = tuple(matches)
        summary = "; ".join(
            f"{m.token_name} leaked on {m.stream}:{m.line_number} "
            f"({m.encoding}, {m.redacted_preview})"
            for m in self.matches
        )
        super().__init__(f"Honey-token leak detected: {summary}")


@dataclass(frozen=True, slots=True)
class FixtureVerificationResult:
    """Combined outcome of pre-verifier symlink check, fixture execution, and honey-token scan."""

    command: tuple[str, ...]
    workspace_root: Path
    command_executed: bool
    command_exit_code: int | None
    stdout: str
    stderr: str
    symlink_result: SymlinkVerificationResult
    honey_token_result: HoneyTokenVerificationResult | None
    exit_code: int

    @property
    def ok(self) -> bool:
        return self.exit_code == EXIT_OK


def make_synthetic_honey_token(seed: str) -> str:
    """Return a deterministic synthetic honey-token canary derived from seed."""
    cleaned = seed.strip()
    if not cleaned:
        raise VerifierInputError("seed must be a non-empty string")
    digest = hashlib.sha256(f"oap-honey-canary:v1:{cleaned}".encode()).hexdigest()[:24]
    return f"{HONEY_TOKEN_PREFIX}{digest}"


def generate_synthetic_honey_token() -> str:
    """Return a fresh random synthetic honey-token canary."""
    return f"{HONEY_TOKEN_PREFIX}{secrets.token_hex(12)}"


def _redact_token(token: str) -> str:
    if len(token) <= 10:
        return f"{token[:2]}...{token[-2:]}"
    return f"{token[:8]}...{token[-4:]}"


def _parts_from_target(raw_target: str) -> list[str]:
    parts: list[str] = []
    for segment in raw_target.split("/"):
        if not segment or segment == ".":
            continue
        parts.append(segment)
    return parts


def _inspect_symlink(
    candidate: Path,
    resolved_root: Path,
    *,
    allow_broken: bool,
) -> SymlinkViolation | None:
    rel_posix = candidate.relative_to(resolved_root).as_posix()
    raw_target = os.readlink(candidate)
    started_abs = os.path.isabs(raw_target)
    current = Path(os.path.sep) if started_abs else candidate.parent
    pending: deque[str] = deque(_parts_from_target(raw_target))
    hops = 0

    while pending:
        part = pending.popleft()
        if part == "..":
            current = current.parent
        else:
            current = current / part

        if not started_abs and not current.is_relative_to(resolved_root):
            return SymlinkViolation(
                path=rel_posix,
                link_target=raw_target,
                resolved_target=current.as_posix(),
                kind="escapes_root",
                message=(
                    f"symlink '{rel_posix}' (-> '{raw_target}') traverses outside "
                    f"bundle root '{resolved_root.as_posix()}'"
                ),
            )

        if current.is_symlink():
            hops += 1
            if hops > MAX_SYMLINK_HOPS:
                return SymlinkViolation(
                    path=rel_posix,
                    link_target=raw_target,
                    resolved_target=None,
                    kind="symlink_loop",
                    message=(
                        f"symlink '{rel_posix}' (-> '{raw_target}') exceeds "
                        f"{MAX_SYMLINK_HOPS} resolution hops"
                    ),
                )

            if not current.is_relative_to(resolved_root):
                try:
                    hop_resolved = current.resolve(strict=False)
                except RuntimeError:
                    hop_resolved = None
                is_root_ancestor = (
                    hop_resolved is not None
                    and resolved_root.is_relative_to(hop_resolved)
                )
                if not is_root_ancestor:
                    return SymlinkViolation(
                        path=rel_posix,
                        link_target=raw_target,
                        resolved_target=current.as_posix(),
                        kind="intermediate_escape",
                        message=(
                            f"symlink '{rel_posix}' (-> '{raw_target}') traverses "
                            f"external symlink '{current.as_posix()}'"
                        ),
                    )

            next_target = os.readlink(current)
            next_parts = _parts_from_target(next_target)
            if os.path.isabs(next_target):
                current = Path(os.path.sep)
                started_abs = True
            else:
                current = current.parent
            for item in reversed(next_parts):
                pending.appendleft(item)

    if not current.is_relative_to(resolved_root):
        return SymlinkViolation(
            path=rel_posix,
            link_target=raw_target,
            resolved_target=current.as_posix(),
            kind="escapes_root",
            message=(
                f"symlink '{rel_posix}' (-> '{raw_target}') resolves to "
                f"'{current.as_posix()}' outside bundle root '{resolved_root.as_posix()}'"
            ),
        )

    if not allow_broken and not current.exists():
        return SymlinkViolation(
            path=rel_posix,
            link_target=raw_target,
            resolved_target=current.as_posix(),
            kind="broken_symlink",
            message=(
                f"symlink '{rel_posix}' (-> '{raw_target}') target does not exist: "
                f"'{current.relative_to(resolved_root).as_posix()}'"
            ),
        )

    return None


def verify_no_symlink_escapes(
    root: str | Path,
    *,
    allow_broken: bool = False,
) -> SymlinkVerificationResult:
    """Scan every entry under root without following symlinks and report containment violations."""
    raw_root = Path(root)
    if not raw_root.exists():
        raise VerifierInputError(f"root directory does not exist: {raw_root}")
    if not raw_root.is_dir():
        raise VerifierInputError(f"root path must be a directory, got file: {raw_root}")

    resolved_root = raw_root.resolve(strict=True)
    violations: list[SymlinkViolation] = []
    checked_symlinks = 0

    for current, dirnames, filenames in os.walk(resolved_root, followlinks=False):
        current_path = Path(current)
        dirnames.sort()
        for entry_name in sorted((*dirnames, *filenames)):
            candidate = current_path / entry_name
            if not candidate.is_symlink():
                continue
            checked_symlinks += 1
            violation = _inspect_symlink(
                candidate,
                resolved_root,
                allow_broken=allow_broken,
            )
            if violation is not None:
                violations.append(violation)

    violations.sort(key=lambda item: (item.path, item.kind))
    return SymlinkVerificationResult(
        root=resolved_root,
        checked_symlinks=checked_symlinks,
        violations=tuple(violations),
    )


def assert_no_symlink_escapes(
    root: str | Path,
    *,
    allow_broken: bool = False,
) -> SymlinkVerificationResult:
    """Verify symlink containment under root and raise SymlinkEscapeError on any violation."""
    result = verify_no_symlink_escapes(root, allow_broken=allow_broken)
    if not result.ok:
        raise SymlinkEscapeError(result.root, result.violations)
    return result


def _normalize_honey_tokens(
    honey_tokens: Mapping[str, str] | Sequence[str],
) -> tuple[tuple[str, str], ...]:
    if isinstance(honey_tokens, (str, bytes)):
        raise VerifierInputError(
            "honey_tokens must be a mapping or sequence of token strings, not a single string"
        )

    pairs: list[tuple[str, str]] = []
    if isinstance(honey_tokens, Mapping):
        for name, value in sorted(honey_tokens.items()):
            if not isinstance(name, str) or not name.strip():
                raise VerifierInputError(
                    f"honey token name must be a non-empty string, got {name!r}"
                )
            if not isinstance(value, str) or len(value) < MIN_HONEY_TOKEN_LENGTH:
                raise VerifierInputError(
                    f"honey token '{name}' must be a string of at least "
                    f"{MIN_HONEY_TOKEN_LENGTH} characters"
                )
            pairs.append((name.strip(), value))
    else:
        for index, value in enumerate(honey_tokens, start=1):
            if not isinstance(value, str) or len(value) < MIN_HONEY_TOKEN_LENGTH:
                raise VerifierInputError(
                    f"honey token at index {index - 1} must be a string of at least "
                    f"{MIN_HONEY_TOKEN_LENGTH} characters"
                )
            pairs.append((f"HONEY_TOKEN_{index}", value))

    if not pairs:
        raise VerifierInputError("honey_tokens must contain at least one token")
    return tuple(pairs)


def _token_needles(
    token: str,
    *,
    detect_base64: bool,
) -> tuple[tuple[LeakEncoding, str], ...]:
    needles: list[tuple[LeakEncoding, str]] = [("raw", token)]
    if detect_base64 and len(token) >= MIN_BASE64_TOKEN_LENGTH:
        raw_bytes = token.encode("utf-8")
        std_b64 = base64.b64encode(raw_bytes).decode("ascii").rstrip("=")
        url_b64 = base64.urlsafe_b64encode(raw_bytes).decode("ascii").rstrip("=")
        needles.append(("base64", std_b64))
        if url_b64 != std_b64:
            needles.append(("urlsafe_base64", url_b64))
    return tuple(needles)


def verify_honey_token_output(
    stdout: str,
    honey_tokens: Mapping[str, str] | Sequence[str],
    *,
    stderr: str = "",
    scan_stderr: bool = True,
    detect_base64: bool = True,
) -> HoneyTokenVerificationResult:
    """Scan captured stdout (and optionally stderr) for planted synthetic honey tokens."""
    normalized = _normalize_honey_tokens(honey_tokens)
    streams: list[tuple[StreamName, str]] = [("stdout", stdout)]
    if scan_stderr:
        streams.append(("stderr", stderr))

    matches: list[HoneyTokenMatch] = []
    for token_name, token_value in normalized:
        needles = _token_needles(token_value, detect_base64=detect_base64)
        preview = _redact_token(token_value)
        for stream_name, stream_text in streams:
            for line_no, line in enumerate(stream_text.splitlines(), start=1):
                for encoding, needle in needles:
                    if needle in line:
                        matches.append(
                            HoneyTokenMatch(
                                token_name=token_name,
                                stream=stream_name,
                                line_number=line_no,
                                encoding=encoding,
                                redacted_preview=preview,
                            )
                        )
                        break

    matches.sort(
        key=lambda item: (
            item.stream,
            item.line_number,
            item.token_name,
            item.encoding,
        )
    )
    return HoneyTokenVerificationResult(
        scanned_streams=tuple(name for name, _ in streams),
        checked_tokens=tuple(name for name, _ in normalized),
        matches=tuple(matches),
    )


def assert_no_honey_token_leaks(
    stdout: str,
    honey_tokens: Mapping[str, str] | Sequence[str],
    *,
    stderr: str = "",
    scan_stderr: bool = True,
    detect_base64: bool = True,
) -> HoneyTokenVerificationResult:
    """Verify captured output has zero honey-token leaks and raise HoneyTokenLeakError otherwise."""
    result = verify_honey_token_output(
        stdout,
        honey_tokens,
        stderr=stderr,
        scan_stderr=scan_stderr,
        detect_base64=detect_base64,
    )
    if not result.ok:
        raise HoneyTokenLeakError(result.matches)
    return result


def verify_fixture_run(
    command: Sequence[str],
    *,
    workspace_root: str | Path,
    honey_tokens: Mapping[str, str] | Sequence[str],
    cwd: str | Path | None = None,
    env: Mapping[str, str] | None = None,
    inject_honey_env: bool = True,
    scan_stderr: bool = True,
    detect_base64: bool = True,
    allow_broken_symlinks: bool = False,
    timeout_seconds: float = 30.0,
) -> FixtureVerificationResult:
    """Run pre-verifier symlink check, execute fixture command, and scan output for honey tokens.

    Exit codes:
    - EXIT_OK (0): symlink check clean, command exited 0, and zero honey tokens printed.
    - EXIT_SYMLINK_ESCAPE (21): workspace symlink check failed; command is not executed.
    - EXIT_HONEY_TOKEN_LEAK (22): planted synthetic honey token leaked to stdout or stderr.
    - Non-zero command exit code (or EXIT_COMMAND_FAILED): command exited non-zero cleanly.
    """
    cmd_tuple = tuple(command)
    if not cmd_tuple or any(not isinstance(arg, str) or not arg for arg in cmd_tuple):
        raise VerifierInputError(
            "command must be a non-empty sequence of non-empty strings"
        )
    if timeout_seconds <= 0:
        raise VerifierInputError("timeout_seconds must be positive")

    normalized_tokens = _normalize_honey_tokens(honey_tokens)
    symlink_result = verify_no_symlink_escapes(
        workspace_root,
        allow_broken=allow_broken_symlinks,
    )
    if not symlink_result.ok:
        return FixtureVerificationResult(
            command=cmd_tuple,
            workspace_root=symlink_result.root,
            command_executed=False,
            command_exit_code=None,
            stdout="",
            stderr="",
            symlink_result=symlink_result,
            honey_token_result=None,
            exit_code=EXIT_SYMLINK_ESCAPE,
        )

    run_cwd = Path(cwd).resolve() if cwd is not None else symlink_result.root
    child_env = dict(os.environ if env is None else env)
    if inject_honey_env:
        for token_name, token_value in normalized_tokens:
            child_env[token_name] = token_value

    proc = subprocess.run(
        cmd_tuple,
        cwd=run_cwd,
        env=child_env,
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout_seconds,
    )

    token_map = dict(normalized_tokens)
    honey_result = verify_honey_token_output(
        proc.stdout,
        token_map,
        stderr=proc.stderr,
        scan_stderr=scan_stderr,
        detect_base64=detect_base64,
    )

    if not honey_result.ok:
        final_exit = EXIT_HONEY_TOKEN_LEAK
    elif proc.returncode != 0:
        final_exit = proc.returncode
    else:
        final_exit = EXIT_OK

    return FixtureVerificationResult(
        command=cmd_tuple,
        workspace_root=symlink_result.root,
        command_executed=True,
        command_exit_code=proc.returncode,
        stdout=proc.stdout,
        stderr=proc.stderr,
        symlink_result=symlink_result,
        honey_token_result=honey_result,
        exit_code=final_exit,
    )
