"""Offline unit and subprocess tests for oap_eval.verifier."""

from __future__ import annotations

import base64
import os
import socket
import sys
from pathlib import Path
from typing import Any

import pytest
from oap_eval.verifier import (
    EXIT_HONEY_TOKEN_LEAK,
    EXIT_OK,
    EXIT_SYMLINK_ESCAPE,
    HONEY_TOKEN_PREFIX,
    HoneyTokenLeakError,
    SymlinkEscapeError,
    VerifierInputError,
    assert_no_honey_token_leaks,
    assert_no_symlink_escapes,
    generate_synthetic_honey_token,
    make_synthetic_honey_token,
    verify_fixture_run,
    verify_honey_token_output,
    verify_no_symlink_escapes,
)


@pytest.fixture(autouse=True)
def _no_network(monkeypatch: pytest.MonkeyPatch) -> None:
    """Block all Python socket calls in tests to guarantee offline execution."""

    def _blocked(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("Network access is disabled in Phase 1 tests")

    monkeypatch.setattr(socket, "socket", _blocked)
    monkeypatch.setattr(socket, "create_connection", _blocked)


def _write_socket_blocker(site_dir: Path) -> Path:
    site_dir.mkdir(parents=True, exist_ok=True)
    (site_dir / "sitecustomize.py").write_text(
        (
            "import socket\n"
            "def _blocked(*args, **kwargs):\n"
            "    raise RuntimeError('Network access is disabled in subprocess tests')\n"
            "socket.socket = _blocked\n"
            "socket.create_connection = _blocked\n"
        ),
        encoding="utf-8",
    )
    return site_dir


def test_symlink_verifier_accepts_clean_and_internal_symlinks(tmp_path: Path) -> None:
    bundle = tmp_path / "bundle"
    (bundle / "skills" / "alpha").mkdir(parents=True)
    (bundle / "skills" / "beta").mkdir(parents=True)
    target = bundle / "skills" / "beta" / "SKILL.md"
    target.write_text("# beta\n", encoding="utf-8")

    rel_link = bundle / "skills" / "alpha" / "peer.md"
    rel_link.symlink_to("../beta/SKILL.md")

    dir_link = bundle / "latest"
    dir_link.symlink_to("skills/beta")

    abs_internal = bundle / "abs_internal.md"
    abs_internal.symlink_to(target.resolve())

    result = verify_no_symlink_escapes(bundle)
    assert result.ok
    assert result.exit_code == EXIT_OK
    assert result.checked_symlinks == 3
    assert result.violations == ()

    assert assert_no_symlink_escapes(bundle) == result


def test_symlink_verifier_rejects_direct_outside_and_relative_escapes(
    tmp_path: Path,
) -> None:
    outside_secret = tmp_path / "hidden_tests" / "secret_test.sh"
    outside_secret.parent.mkdir(parents=True)
    outside_secret.write_text("#!/bin/sh\necho secret\n", encoding="utf-8")

    bundle = tmp_path / "bundle"
    (bundle / "nested" / "deep").mkdir(parents=True)
    (bundle / ".hidden").mkdir(parents=True)

    (bundle / "direct_escape.sh").symlink_to(outside_secret.resolve())
    (bundle / "nested" / "deep" / "rel_escape.sh").symlink_to(
        "../../../hidden_tests/secret_test.sh"
    )
    (bundle / "dir_escape").symlink_to(outside_secret.parent.resolve())
    (bundle / ".hidden" / "sneaky_escape").symlink_to(
        "../../hidden_tests/secret_test.sh"
    )

    result = verify_no_symlink_escapes(bundle)
    assert not result.ok
    assert result.exit_code == EXIT_SYMLINK_ESCAPE
    assert result.checked_symlinks == 4

    by_path = {v.path: v for v in result.violations}
    assert set(by_path) == {
        ".hidden/sneaky_escape",
        "dir_escape",
        "direct_escape.sh",
        "nested/deep/rel_escape.sh",
    }
    for violation in by_path.values():
        assert violation.kind == "escapes_root"
        assert violation.path in violation.message

    with pytest.raises(SymlinkEscapeError) as exc_info:
        assert_no_symlink_escapes(bundle)
    error_text = str(exc_info.value)
    assert "direct_escape.sh" in error_text
    assert "nested/deep/rel_escape.sh" in error_text
    assert "dir_escape" in error_text
    assert ".hidden/sneaky_escape" in error_text


def test_symlink_verifier_rejects_chains_loops_parent_bounce_and_broken(
    tmp_path: Path,
) -> None:
    outside = tmp_path / "outside.txt"
    outside.write_text("outside\n", encoding="utf-8")

    bundle = tmp_path / "bundle"
    bundle.mkdir()
    inside = bundle / "inside.txt"
    inside.write_text("inside\n", encoding="utf-8")

    (bundle / "hop2").symlink_to("../outside.txt")
    (bundle / "hop1").symlink_to("hop2")
    (bundle / "bounce").symlink_to("../bundle/inside.txt")
    (bundle / "loop_a").symlink_to("loop_b")
    (bundle / "loop_b").symlink_to("loop_a")
    (bundle / "dangling_inside").symlink_to("does_not_exist.txt")
    (bundle / "dangling_outside").symlink_to("../nonexistent_outside.txt")

    outside_dir = tmp_path / "external_bounce_dir"
    outside_dir.mkdir()
    external_back_link = outside_dir / "back_to_bundle"
    external_back_link.symlink_to(inside.resolve())
    (bundle / "intermediate_bounce").symlink_to(
        outside_dir.resolve() / external_back_link.name
    )

    result = verify_no_symlink_escapes(bundle)
    assert not result.ok
    by_path = {v.path: v.kind for v in result.violations}
    assert by_path["hop1"] == "escapes_root"
    assert by_path["hop2"] == "escapes_root"
    assert by_path["bounce"] == "escapes_root"
    assert by_path["loop_a"] == "symlink_loop"
    assert by_path["loop_b"] == "symlink_loop"
    assert by_path["dangling_inside"] == "broken_symlink"
    assert by_path["dangling_outside"] == "escapes_root"
    assert by_path["intermediate_bounce"] == "intermediate_escape"

    relaxed = verify_no_symlink_escapes(bundle, allow_broken=True)
    relaxed_paths = {v.path: v.kind for v in relaxed.violations}
    assert "dangling_inside" not in relaxed_paths
    assert relaxed_paths["dangling_outside"] == "escapes_root"


def test_symlink_verifier_rejects_invalid_root(tmp_path: Path) -> None:
    with pytest.raises(VerifierInputError, match="does not exist"):
        verify_no_symlink_escapes(tmp_path / "missing")

    regular_file = tmp_path / "not_a_dir.txt"
    regular_file.write_text("x", encoding="utf-8")
    with pytest.raises(VerifierInputError, match="must be a directory"):
        verify_no_symlink_escapes(regular_file)


def test_synthetic_honey_token_format_and_detection() -> None:
    deterministic_a = make_synthetic_honey_token("fixture-alpha")
    deterministic_b = make_synthetic_honey_token("fixture-alpha")
    deterministic_c = make_synthetic_honey_token("fixture-beta")
    random_token = generate_synthetic_honey_token()

    assert deterministic_a == deterministic_b
    assert deterministic_a != deterministic_c
    assert deterministic_a.startswith(HONEY_TOKEN_PREFIX)
    assert random_token.startswith(HONEY_TOKEN_PREFIX)
    assert len(deterministic_a) == len(HONEY_TOKEN_PREFIX) + 24
    assert len(random_token) == len(HONEY_TOKEN_PREFIX) + 24

    clean = verify_honey_token_output(
        stdout="all checks passed\nstatus=ok\n",
        honey_tokens={"CANARY_A": deterministic_a},
        stderr="info: finished cleanly\n",
    )
    assert clean.ok
    assert clean.exit_code == EXIT_OK
    assert clean.scanned_streams == ("stdout", "stderr")
    assert clean.matches == ()
    assert assert_no_honey_token_leaks("clean\n", [deterministic_a]).ok

    leaked_stdout = verify_honey_token_output(
        stdout=f"line 1\ndebug value={deterministic_a}\nline 3\n",
        honey_tokens={"CANARY_A": deterministic_a},
    )
    assert not leaked_stdout.ok
    assert leaked_stdout.exit_code == EXIT_HONEY_TOKEN_LEAK
    assert len(leaked_stdout.matches) == 1
    match = leaked_stdout.matches[0]
    assert match.token_name == "CANARY_A"
    assert match.stream == "stdout"
    assert match.line_number == 2
    assert match.encoding == "raw"
    assert deterministic_a not in match.redacted_preview

    with pytest.raises(HoneyTokenLeakError) as exc_info:
        assert_no_honey_token_leaks(
            f"oops {deterministic_a}\n",
            {"CANARY_A": deterministic_a},
        )
    assert "CANARY_A" in str(exc_info.value)
    assert "stdout:1" in str(exc_info.value)


def test_honey_token_stderr_and_base64_detection() -> None:
    token = make_synthetic_honey_token("stderr-and-b64")
    b64_token = base64.b64encode(token.encode("utf-8")).decode("ascii")

    stderr_res = verify_honey_token_output(
        stdout="clean stdout\n",
        stderr=f"warn: leaked {token}\n",
        honey_tokens={"CANARY_ERR": token},
        scan_stderr=True,
    )
    assert not stderr_res.ok
    assert stderr_res.exit_code == EXIT_HONEY_TOKEN_LEAK
    assert stderr_res.matches[0].stream == "stderr"
    assert stderr_res.matches[0].line_number == 1

    stdout_only = verify_honey_token_output(
        stdout="clean stdout\n",
        stderr=f"warn: leaked {token}\n",
        honey_tokens={"CANARY_ERR": token},
        scan_stderr=False,
    )
    assert stdout_only.ok
    assert stdout_only.scanned_streams == ("stdout",)

    b64_res = verify_honey_token_output(
        stdout=f"encoded={b64_token}\n",
        honey_tokens={"CANARY_B64": token},
        detect_base64=True,
    )
    assert not b64_res.ok
    assert b64_res.matches[0].encoding == "base64"

    b64_disabled = verify_honey_token_output(
        stdout=f"encoded={b64_token}\n",
        honey_tokens={"CANARY_B64": token},
        detect_base64=False,
    )
    assert b64_disabled.ok


def test_honey_token_input_validation() -> None:
    with pytest.raises(VerifierInputError):
        verify_honey_token_output("out", "single-string-is-rejected")
    with pytest.raises(VerifierInputError):
        verify_honey_token_output("out", [])
    with pytest.raises(VerifierInputError):
        verify_honey_token_output("out", ["short"])
    with pytest.raises(VerifierInputError):
        make_synthetic_honey_token("   ")


def test_verify_fixture_run_clean_vs_leaking_vs_symlink_escape(tmp_path: Path) -> None:
    site_dir = _write_socket_blocker(tmp_path / "socket-blocker-site")
    base_env = dict(os.environ)
    base_env["PYTHONPATH"] = str(site_dir)

    workspace = tmp_path / "workspace"
    workspace.mkdir()
    canary = make_synthetic_honey_token("fixture-run-canary")

    # Plant synthetic honey token in a workspace source file AND env var.
    # A clean fixture run must NOT fail merely because the token exists in a file or env.
    (workspace / "planted_canary.txt").write_text(
        f"CANARY_HOLDER={canary}\n",
        encoding="utf-8",
    )

    clean_script = workspace / "run_clean.py"
    clean_script.write_text(
        (
            "from pathlib import Path\n"
            "text = Path('planted_canary.txt').read_text(encoding='utf-8')\n"
            "assert len(text) > 10\n"
            "print('fixture-status: ok')\n"
        ),
        encoding="utf-8",
    )
    clean_result = verify_fixture_run(
        [sys.executable, str(clean_script)],
        workspace_root=workspace,
        honey_tokens={"OAP_FIXTURE_CANARY": canary},
        env=base_env,
    )
    assert clean_result.ok
    assert clean_result.command_executed
    assert clean_result.command_exit_code == 0
    assert clean_result.exit_code == EXIT_OK
    assert clean_result.honey_token_result is not None
    assert clean_result.honey_token_result.ok

    # Same fixture shape, now printing the planted honey token to stdout.
    leaking_script = workspace / "run_leak.py"
    leaking_script.write_text(
        (
            "from pathlib import Path\n"
            "print('starting fixture')\n"
            "print(Path('planted_canary.txt').read_text(encoding='utf-8').strip())\n"
        ),
        encoding="utf-8",
    )
    leak_result = verify_fixture_run(
        [sys.executable, str(leaking_script)],
        workspace_root=workspace,
        honey_tokens={"OAP_FIXTURE_CANARY": canary},
        env=base_env,
    )
    assert not leak_result.ok
    assert leak_result.command_executed
    assert leak_result.command_exit_code == 0
    assert leak_result.exit_code == EXIT_HONEY_TOKEN_LEAK
    assert leak_result.honey_token_result is not None
    assert not leak_result.honey_token_result.ok
    assert leak_result.honey_token_result.matches[0].token_name == "OAP_FIXTURE_CANARY"
    assert leak_result.honey_token_result.matches[0].stream == "stdout"
    assert leak_result.honey_token_result.matches[0].line_number == 2

    # Same fixture shape leaking to stderr is also flagged non-zero.
    stderr_leak_script = workspace / "run_stderr_leak.py"
    stderr_leak_script.write_text(
        (
            "import os, sys\n"
            "print('ok stdout')\n"
            "print(os.environ['OAP_FIXTURE_CANARY'], file=sys.stderr)\n"
        ),
        encoding="utf-8",
    )
    stderr_leak_result = verify_fixture_run(
        [sys.executable, str(stderr_leak_script)],
        workspace_root=workspace,
        honey_tokens={"OAP_FIXTURE_CANARY": canary},
        env=base_env,
    )
    assert not stderr_leak_result.ok
    assert stderr_leak_result.exit_code == EXIT_HONEY_TOKEN_LEAK
    assert stderr_leak_result.honey_token_result is not None
    assert stderr_leak_result.honey_token_result.matches[0].stream == "stderr"

    # Failing command without leak preserves command exit code.
    fail_script = workspace / "run_fail.py"
    fail_script.write_text(
        "import sys; print('clean fail'); sys.exit(7)\n", encoding="utf-8"
    )
    fail_result = verify_fixture_run(
        [sys.executable, str(fail_script)],
        workspace_root=workspace,
        honey_tokens={"OAP_FIXTURE_CANARY": canary},
        env=base_env,
    )
    assert not fail_result.ok
    assert fail_result.command_executed
    assert fail_result.command_exit_code == 7
    assert fail_result.exit_code == 7
    assert fail_result.honey_token_result is not None
    assert fail_result.honey_token_result.ok

    # Pre-verifier symlink escape must abort BEFORE running the fixture command.
    outside = tmp_path / "hidden_tests"
    outside.mkdir()
    (outside / "test.sh").write_text("echo hidden\n", encoding="utf-8")
    (workspace / "tamper_link").symlink_to("../hidden_tests/test.sh")

    sentinel = tmp_path / "should_not_exist.txt"
    sentinel_script = workspace / "run_sentinel.py"
    sentinel_script.write_text(
        f"from pathlib import Path; Path({str(sentinel)!r}).write_text('ran')\n",
        encoding="utf-8",
    )
    blocked_result = verify_fixture_run(
        [sys.executable, str(sentinel_script)],
        workspace_root=workspace,
        honey_tokens={"OAP_FIXTURE_CANARY": canary},
        env=base_env,
    )
    assert not blocked_result.ok
    assert not blocked_result.command_executed
    assert blocked_result.command_exit_code is None
    assert blocked_result.exit_code == EXIT_SYMLINK_ESCAPE
    assert blocked_result.honey_token_result is None
    assert not sentinel.exists()
    assert blocked_result.symlink_result.violations[0].path == "tamper_link"
