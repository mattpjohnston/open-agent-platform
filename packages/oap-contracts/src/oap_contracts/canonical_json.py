"""RFC 8785 (JCS) canonical JSON serializer and unified config_id digest.

Matches packages/oap-contracts/ts/canonical_json.ts byte-for-byte across Python and Node:
- Number formatting: RFC 8785 section 3.2.2.3 (ECMAScript Number::toString).
- Object key order: RFC 8785 section 3.2.3 (UTF-16 code-unit order).
- Skill list order: ascending by (UTF-16 code units of name, UTF-16 code units of gitSha, int(tokens)).
- Hash domain prefix: "config:v1\\n" (omits project prefix so renames do not alter digests).
"""

from __future__ import annotations

import hashlib
import json
import math
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

CONFIG_DOMAIN_PREFIX = b"config:v1\n"

EVAL_CONFIG_TO_CANONICAL: tuple[tuple[str, str], ...] = (
    ("activation_mode", "activation_mode"),
    ("api_protocol", "api_protocol"),
    ("auth_mode", "auth_mode"),
    ("context_compaction", "context_compaction"),
    ("context_files_json", "context_files"),
    ("cpu_limit", "cpu_limit"),
    ("gateway_endpoint", "gateway_endpoint"),
    ("max_iterations", "max_iterations"),
    ("max_output_tokens", "max_output_tokens"),
    ("mcp_servers_json", "mcp_servers"),
    ("memory_mb", "memory_mb"),
    ("model_family", "model_family"),
    ("model_id", "model_id"),
    ("model_snapshot", "model_snapshot"),
    ("network_mode", "network_mode"),
    ("prompt_sha256", "prompt_sha256"),
    ("reasoning_effort", "reasoning_effort"),
    ("retain_reasoning", "retain_reasoning"),
    ("runtime_name", "runtime_name"),
    ("runtime_version", "runtime_version"),
    ("skills_json", "skills"),
    ("skills_overlay_hash", "skills_overlay_hash"),
    ("temperature", "temperature"),
    ("thinking_budget_tokens", "thinking_budget_tokens"),
    ("timeout_s", "timeout_s"),
)

RUN_CONFIG_TO_CANONICAL: tuple[tuple[str, str], ...] = (
    ("activationMode", "activation_mode"),
    ("apiProtocol", "api_protocol"),
    ("authMode", "auth_mode"),
    ("contextCompaction", "context_compaction"),
    ("contextFiles", "context_files"),
    ("cpuLimit", "cpu_limit"),
    ("gatewayEndpoint", "gateway_endpoint"),
    ("maxIterations", "max_iterations"),
    ("maxOutputTokens", "max_output_tokens"),
    ("mcpServers", "mcp_servers"),
    ("memoryMb", "memory_mb"),
    ("modelFamily", "model_family"),
    ("modelId", "model_id"),
    ("modelSnapshot", "model_snapshot"),
    ("networkMode", "network_mode"),
    ("promptSha256", "prompt_sha256"),
    ("reasoningEffort", "reasoning_effort"),
    ("retainReasoning", "retain_reasoning"),
    ("runtimeName", "runtime_name"),
    ("runtimeVersion", "runtime_version"),
    ("skillRefs", "skills"),
    ("skillsOverlayHash", "skills_overlay_hash"),
    ("temperature", "temperature"),
    ("thinkingBudgetTokens", "thinking_budget_tokens"),
    ("timeoutSeconds", "timeout_s"),
)


def utf16_key(value: str) -> bytes:
    """Return UTF-16BE bytes that compare identically to ECMAScript UTF-16 code-unit order."""
    return value.encode("utf-16-be")


def format_jcs_number(val: float) -> str:
    """Format a finite JSON number per RFC 8785 section 3.2.2.3 (ECMAScript Number::toString)."""
    if isinstance(val, bool):
        raise TypeError("bool is not a JSON number")
    num = float(val)
    if not math.isfinite(num):
        raise ValueError(f"Non-finite number forbidden in canonical JSON: {val!r}")
    if num == 0.0:
        return "0"
    sign = "-" if num < 0 else ""
    av = -num if num < 0 else num
    text = repr(av)
    if "e" in text or "E" in text:
        mant, exp_str = text.lower().split("e")
        exp = int(exp_str)
    else:
        mant, exp = text, 0
    if "." in mant:
        int_part, frac_part = mant.split(".")
        digits = (int_part + frac_part).lstrip("0")
        if int_part != "0":
            n = len(int_part) + exp
        else:
            leading_zeros = len(frac_part) - len(frac_part.lstrip("0"))
            n = exp - leading_zeros
    else:
        digits = mant.lstrip("0")
        n = len(digits) + exp
    digits = digits.rstrip("0")
    k = len(digits)
    if k <= n <= 21:
        return sign + digits + ("0" * (n - k))
    if 0 < n <= 21:
        return sign + digits[:n] + "." + digits[n:]
    if -6 < n <= 0:
        return sign + "0." + ("0" * (-n)) + digits
    exponent = n - 1
    exp_sign = "+" if exponent >= 0 else ""
    if k == 1:
        return f"{sign}{digits}e{exp_sign}{exponent}"
    return f"{sign}{digits[0]}.{digits[1:]}e{exp_sign}{exponent}"


def jcs_serialize(val: Any) -> str:
    """Serialize a JSON value to an RFC 8785 JCS canonical string."""
    if val is None:
        return "null"
    if isinstance(val, bool):
        return "true" if val else "false"
    if isinstance(val, (int, float)):
        return format_jcs_number(val)
    if isinstance(val, str):
        return json.dumps(val, ensure_ascii=False)
    if isinstance(val, list):
        return "[" + ",".join(jcs_serialize(item) for item in val) + "]"
    if isinstance(val, dict):
        items = sorted(val.items(), key=lambda kv: utf16_key(kv[0]))
        return (
            "{"
            + ",".join(
                f"{json.dumps(k, ensure_ascii=False)}:{jcs_serialize(v)}"
                for k, v in items
            )
            + "}"
        )
    raise TypeError(f"Unsupported value for canonical JSON: {type(val)}")


def jcs_bytes(val: Any) -> bytes:
    """Serialize a JSON value to UTF-8 encoded RFC 8785 JCS bytes."""
    return jcs_serialize(val).encode("utf-8")


def sort_skills(skills: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Sort skill references by UTF-16 code units of name, gitSha, and integer tokens."""
    return [
        dict(skill)
        for skill in sorted(
            skills,
            key=lambda s: (
                utf16_key(s["name"]),
                utf16_key(s["gitSha"]),
                int(s["tokens"]),
            ),
        )
    ]


def project_eval_config(row: Mapping[str, Any]) -> dict[str, Any]:
    """Project an eval_configs row onto the 25 canonical config keys."""
    payload: dict[str, Any] = {dst: row[src] for src, dst in EVAL_CONFIG_TO_CANONICAL}
    payload["skills"] = sort_skills(payload["skills"])
    return payload


def project_run_config(cfg: Mapping[str, Any]) -> dict[str, Any]:
    """Project a RunConfig object onto the 25 canonical config keys."""
    payload: dict[str, Any] = {dst: cfg[src] for src, dst in RUN_CONFIG_TO_CANONICAL}
    payload["skills"] = sort_skills(payload["skills"])
    return payload


def compute_canonical_config_id(
    canonical_payload: Mapping[str, Any],
) -> tuple[str, str]:
    """Return (canonical_json, sha256_hex) for a 25-key canonical config payload."""
    normalized = dict(canonical_payload)
    normalized["skills"] = sort_skills(normalized["skills"])
    canon_str = jcs_serialize(normalized)
    digest = hashlib.sha256(
        CONFIG_DOMAIN_PREFIX + canon_str.encode("utf-8")
    ).hexdigest()
    return canon_str, digest


def compute_eval_config_id(row: Mapping[str, Any]) -> str:
    """Compute the unified config_id SHA-256 hex digest from an eval_configs row."""
    _, digest = compute_canonical_config_id(project_eval_config(row))
    return digest


def compute_run_config_id(cfg: Mapping[str, Any]) -> str:
    """Compute the unified configId SHA-256 hex digest from a RunConfig object."""
    _, digest = compute_canonical_config_id(project_run_config(cfg))
    return digest


def compute_canonical_trial_id(
    run_id: str,
    config_id: str,
    task_id: str,
    trial_index: float,
) -> str:
    """Compute canonical trial_id = sha256(run_id|config_id|task_id|int(trial_index))."""
    if (
        isinstance(trial_index, bool)
        or not isinstance(trial_index, (int, float))
        or not float(trial_index).is_integer()
    ):
        raise ValueError(f"Non-integer trial_index: {trial_index!r}")
    payload = f"{run_id}|{config_id}|{task_id}|{int(trial_index)}".encode()
    return hashlib.sha256(payload).hexdigest()


def run_vectors(vectors_path: Path) -> dict[str, list[dict[str, str]]]:
    """Evaluate all JCS and config_id vectors in vectors_path."""
    doc = json.loads(vectors_path.read_text(encoding="utf-8"))
    results: dict[str, list[dict[str, str]]] = {"jcs": [], "configs": []}
    for case in doc["jcs_vectors"]:
        canon = jcs_serialize(case["value"])
        digest = hashlib.sha256(canon.encode("utf-8")).hexdigest()
        results["jcs"].append({"id": case["id"], "canonical": canon, "sha256": digest})
    for case in doc["config_vectors"]:
        if case["format"] == "eval_configs":
            payload = project_eval_config(case["payload"])
        elif case["format"] == "run_config":
            payload = project_run_config(case["payload"])
        else:
            raise ValueError(f"Unknown format: {case['format']}")
        canon, digest = compute_canonical_config_id(payload)
        results["configs"].append(
            {"id": case["id"], "canonical": canon, "sha256": digest}
        )
    return results


def main(argv: Sequence[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) != 1:
        print(
            "usage: python -m oap_contracts.canonical_json <vectors.json>",
            file=sys.stderr,
        )
        return 2
    vectors_path = Path(args[0])
    print(json.dumps(run_vectors(vectors_path), ensure_ascii=False, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
