/**
 * RFC 8785 (JCS) canonical JSON serializer and unified config_id digest (TypeScript).
 *
 * Matches oap_contracts.canonical_json byte-for-byte across TypeScript/Node and Python:
 * - Number formatting: RFC 8785 section 3.2.2.3 (ECMAScript Number::toString via JSON.stringify).
 * - Object key order: RFC 8785 section 3.2.3 (UTF-16 code-unit order).
 * - Skill list order: ascending by (UTF-16 code units of name, UTF-16 code units of gitSha, tokens).
 * - Hash domain prefix: "config:v1\n" (omits project prefix so renames do not alter digests).
 */
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const CONFIG_DOMAIN_PREFIX = "config:v1\n";

export interface SkillRef {
  readonly name: string;
  readonly gitSha: string;
  readonly tokens: number;
}

const EVAL_CONFIG_TO_CANONICAL: ReadonlyArray<readonly [string, string]> = [
  ["activation_mode", "activation_mode"],
  ["api_protocol", "api_protocol"],
  ["auth_mode", "auth_mode"],
  ["context_compaction", "context_compaction"],
  ["context_files_json", "context_files"],
  ["cpu_limit", "cpu_limit"],
  ["gateway_endpoint", "gateway_endpoint"],
  ["max_iterations", "max_iterations"],
  ["max_output_tokens", "max_output_tokens"],
  ["mcp_servers_json", "mcp_servers"],
  ["memory_mb", "memory_mb"],
  ["model_family", "model_family"],
  ["model_id", "model_id"],
  ["model_snapshot", "model_snapshot"],
  ["network_mode", "network_mode"],
  ["prompt_sha256", "prompt_sha256"],
  ["reasoning_effort", "reasoning_effort"],
  ["retain_reasoning", "retain_reasoning"],
  ["runtime_name", "runtime_name"],
  ["runtime_version", "runtime_version"],
  ["skills_json", "skills"],
  ["skills_overlay_hash", "skills_overlay_hash"],
  ["temperature", "temperature"],
  ["thinking_budget_tokens", "thinking_budget_tokens"],
  ["timeout_s", "timeout_s"],
];

const RUN_CONFIG_TO_CANONICAL: ReadonlyArray<readonly [string, string]> = [
  ["activationMode", "activation_mode"],
  ["apiProtocol", "api_protocol"],
  ["authMode", "auth_mode"],
  ["contextCompaction", "context_compaction"],
  ["contextFiles", "context_files"],
  ["cpuLimit", "cpu_limit"],
  ["gatewayEndpoint", "gateway_endpoint"],
  ["maxIterations", "max_iterations"],
  ["maxOutputTokens", "max_output_tokens"],
  ["mcpServers", "mcp_servers"],
  ["memoryMb", "memory_mb"],
  ["modelFamily", "model_family"],
  ["modelId", "model_id"],
  ["modelSnapshot", "model_snapshot"],
  ["networkMode", "network_mode"],
  ["promptSha256", "prompt_sha256"],
  ["reasoningEffort", "reasoning_effort"],
  ["retainReasoning", "retain_reasoning"],
  ["runtimeName", "runtime_name"],
  ["runtimeVersion", "runtime_version"],
  ["skillRefs", "skills"],
  ["skillsOverlayHash", "skills_overlay_hash"],
  ["temperature", "temperature"],
  ["thinkingBudgetTokens", "thinking_budget_tokens"],
  ["timeoutSeconds", "timeout_s"],
];

function compareUtf16(a: string, b: string): number {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

export function jcsSerialize(val: unknown): string {
  if (val === null) return "null";
  if (typeof val === "boolean") return val ? "true" : "false";
  if (typeof val === "number") {
    if (!Number.isFinite(val)) {
      throw new Error(`Non-finite number forbidden in canonical JSON: ${String(val)}`);
    }
    return Object.is(val, -0) ? "0" : JSON.stringify(val);
  }
  if (typeof val === "string") {
    return JSON.stringify(val);
  }
  if (Array.isArray(val)) {
    return `[${val.map((item) => jcsSerialize(item)).join(",")}]`;
  }
  if (typeof val === "object") {
    const record = val as Record<string, unknown>;
    const keys = Object.keys(record).sort(compareUtf16);
    const parts = keys.map((k) => `${JSON.stringify(k)}:${jcsSerialize(record[k])}`);
    return `{${parts.join(",")}}`;
  }
  throw new Error(`Unsupported value for canonical JSON: ${typeof val}`);
}

export function sortSkills(skills: readonly SkillRef[]): SkillRef[] {
  return [...skills].sort((a, b) => {
    const byName = compareUtf16(a.name, b.name);
    if (byName !== 0) return byName;
    const bySha = compareUtf16(a.gitSha, b.gitSha);
    if (bySha !== 0) return bySha;
    return Math.trunc(a.tokens) - Math.trunc(b.tokens);
  });
}

function projectConfig(
  source: Readonly<Record<string, unknown>>,
  mapping: ReadonlyArray<readonly [string, string]>,
): Record<string, unknown> {
  const payload: Record<string, unknown> = {};
  for (const [src, dst] of mapping) {
    payload[dst] = source[src];
  }
  payload["skills"] = sortSkills(payload["skills"] as readonly SkillRef[]);
  return payload;
}

export function computeCanonicalConfigId(
  canonicalPayload: Readonly<Record<string, unknown>>,
): { readonly canonical: string; readonly sha256: string } {
  const normalized: Record<string, unknown> = {
    ...canonicalPayload,
    skills: sortSkills(canonicalPayload["skills"] as readonly SkillRef[]),
  };
  const canonical = jcsSerialize(normalized);
  const sha256 = createHash("sha256")
    .update(CONFIG_DOMAIN_PREFIX, "utf8")
    .update(canonical, "utf8")
    .digest("hex");
  return { canonical, sha256 };
}

interface VectorFile {
  readonly jcs_vectors: ReadonlyArray<{ readonly id: string; readonly value: unknown }>;
  readonly config_vectors: ReadonlyArray<{
    readonly id: string;
    readonly format: "eval_configs" | "run_config";
    readonly payload: Readonly<Record<string, unknown>>;
  }>;
}

function main(): void {
  const here = dirname(fileURLToPath(import.meta.url));
  const vpath = process.argv[2] ?? join(here, "..", "tests", "testdata", "canonical-json", "vectors.json");
  const doc = JSON.parse(readFileSync(vpath, "utf8")) as VectorFile;

  const jcs = doc.jcs_vectors.map((c) => {
    const canonical = jcsSerialize(c.value);
    const sha256 = createHash("sha256").update(canonical, "utf8").digest("hex");
    return { id: c.id, canonical, sha256 };
  });

  const configs = doc.config_vectors.map((c) => {
    const mapping = c.format === "eval_configs" ? EVAL_CONFIG_TO_CANONICAL : RUN_CONFIG_TO_CANONICAL;
    const payload = projectConfig(c.payload, mapping);
    const { canonical, sha256 } = computeCanonicalConfigId(payload);
    return { id: c.id, canonical, sha256 };
  });

  process.stdout.write(`${JSON.stringify({ jcs, configs }, null, 2)}\n`);
}

main();
