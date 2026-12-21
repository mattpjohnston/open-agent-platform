export interface UsageSummaryRecord {
  requests?: number;
  input_tokens?: number;
  output_tokens?: number;
  estimated_usd?: number;
  providers?: string[];
  last_model?: string;
}

export interface RunRecord {
  id: string;
  parent_run_id?: string;
  depth?: number;
  worker_id?: string;
  mode: "craft" | "chore";
  status: "pending" | "running" | "succeeded" | "failed" | "cancelled" | "blocked";
  repo: string;
  harness: string;
  runner?: string;
  exit_code?: number;
  summary?: string;
  usage?: UsageSummaryRecord;
  created_at: string;
  updated_at: string;
  labels?: Record<string, string>;
}

export interface RunEventRecord {
  id: string;
  run_id: string;
  seq: number;
  type: string;
  timestamp: string;
  summary?: string;
  metadata?: Record<string, string>;
}

export interface GateRecord {
  id: string;
  run_id: string;
  kind: "taste" | "accountability" | "meat_proxy";
  decision: "pending" | "approved" | "rejected";
  assignee?: string;
  channel?: string;
  reason?: string;
  resolution_note?: string;
  metadata?: Record<string, string>;
  created_at: string;
  resolved_at?: string;
  resolved_by?: string;
}

export interface GateStatsRecord {
  total: number;
  pending: number;
  approved: number;
  rejected: number;
  by_kind: Record<string, number>;
  meat_proxy_count: number;
  meat_proxy_ratio: number;
}

export interface WorkerRecord {
  id: string;
  labels?: Record<string, string>;
  status: string;
  active_runs: number;
  max_concurrent: number;
  connected_at: string;
  last_heartbeat_at: string;
}

export interface QueueStatsRecord {
  craft_queued: number;
  chore_queued: number;
}

export interface HealthRecord {
  status: string;
  queue: QueueStatsRecord;
  workers_online: number;
}

export interface ScorerResultRecord {
  scorer: string;
  verdict: "PASS" | "AMBIGUOUS" | "FAIL";
  score: number;
  summary?: string;
  needs_human_gate?: boolean;
  metadata?: Record<string, string>;
}

export interface BenchVariantResultRecord {
  variant: string;
  run_id: string;
  harness: string;
  provider?: string;
  model?: string;
  status: string;
  exit_code: number;
  duration_ms: number;
  diff_bytes: number;
  usage?: UsageSummaryRecord;
  verdict: "PASS" | "AMBIGUOUS" | "FAIL";
  gate_id?: string;
  scorers?: ScorerResultRecord[];
  summary?: string;
}

export interface BenchReportRecord {
  id: string;
  source_run_id: string;
  repo: string;
  base_commit: string;
  created_at: string;
  variants: BenchVariantResultRecord[];
  overall_verdict: "PASS" | "AMBIGUOUS" | "FAIL";
  summary?: string;
}

export interface PublicationRecord {
  id: string;
  origin_publication_id?: string;
  run_id: string;
  mode: "craft" | "chore";
  publisher: string;
  repo: string;
  remote: string;
  head_branch: string;
  base_branch: string;
  base_commit: string;
  commit_sha?: string;
  intent_digest: string;
  state:
    | "prepared"
    | "reserved"
    | "push_pending"
    | "pushed"
    | "pr_pending"
    | "published"
    | "reconciliation_required"
    | "failed";
  pr_id?: string;
  pr_number?: number;
  pr_url?: string;
  pr_draft?: boolean;
  draft?: boolean;
  verify_runner?: string;
  last_error?: string;
  created_at: string;
  updated_at: string;
}

export interface ScheduleRecord {
  id: string;
  cron: string;
  repos: string[];
  mode: "chore";
  harness: string;
  command: string[];
  labels?: Record<string, string>;
  enabled: boolean;
  last_run_at?: string;
  created_at: string;
}

export interface AuthMeRecord {
  authenticated: boolean;
  auth_method: "none" | "bearer" | "session";
  oidc_login_enabled: boolean;
  role?: "operator" | "viewer";
  subject?: string;
  groups?: string[];
  csrf_token?: string;
}

async function apiFetch<T>(path: string, init?: RequestInit, authToken?: string, csrfToken?: string): Promise<T> {
  const headers = new Headers(init?.headers ?? {});
  if (authToken) {
    headers.set("Authorization", `Bearer ${authToken}`);
  }
  if (csrfToken) {
    headers.set("X-OAP-CSRF", csrfToken);
  }
  if (init?.body && !headers.has("Content-Type")) {
    headers.set("Content-Type", "application/json");
  }
  const resp = await fetch(path, { ...init, credentials: "same-origin", headers });
  if (!resp.ok) {
    throw new Error(`HTTP ${resp.status}`);
  }
  return (await resp.json()) as T;
}

export function getAuthMe(token?: string): Promise<AuthMeRecord> {
  return apiFetch<AuthMeRecord>("/api/v1/auth/me", undefined, token);
}

export function logoutSession(csrfToken?: string, token?: string): Promise<{ ok: boolean }> {
  return apiFetch<{ ok: boolean }>(
    "/auth/logout",
    {
      method: "POST",
    },
    token,
    csrfToken,
  );
}

export function fetchHealth(token?: string): Promise<HealthRecord> {
  return apiFetch<HealthRecord>("/api/v1/health", undefined, token);
}

export function listRuns(limit = 50, token?: string): Promise<RunRecord[]> {
  return apiFetch<RunRecord[]>(`/api/v1/runs?limit=${encodeURIComponent(String(limit))}`, undefined, token);
}

export function getRun(runId: string, token?: string): Promise<RunRecord> {
  return apiFetch<RunRecord>(`/api/v1/runs/${encodeURIComponent(runId)}`, undefined, token);
}

export function listRunEvents(runId: string, afterSeq = 0, token?: string): Promise<RunEventRecord[]> {
  return apiFetch<RunEventRecord[]>(
    `/api/v1/runs/${encodeURIComponent(runId)}/events?after_seq=${encodeURIComponent(String(afterSeq))}`,
    undefined,
    token,
  );
}

export async function getRunDiff(runId: string, token?: string): Promise<string> {
  const headers = new Headers();
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }
  const resp = await fetch(`/api/v1/runs/${encodeURIComponent(runId)}/diff`, { credentials: "same-origin", headers });
  if (resp.status === 404) {
    return "";
  }
  if (!resp.ok) {
    throw new Error(`HTTP ${resp.status}`);
  }
  return resp.text();
}

export function sendSteer(runId: string, author: string, content: string, token?: string, csrfToken?: string): Promise<unknown> {
  return apiFetch(
    `/api/v1/runs/${encodeURIComponent(runId)}/steer`,
    {
      method: "POST",
      body: JSON.stringify({ author, content }),
    },
    token,
    csrfToken,
  );
}

export type CancelRunResponse = Partial<RunRecord> & {
  run?: RunRecord;
  cancel_requested?: boolean;
  http_status?: number;
};

export async function cancelRun(runId: string, token?: string, csrfToken?: string): Promise<CancelRunResponse> {
  const headers = new Headers();
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }
  if (csrfToken) {
    headers.set("X-OAP-CSRF", csrfToken);
  }
  const resp = await fetch(`/api/v1/runs/${encodeURIComponent(runId)}/cancel`, {
    method: "POST",
    credentials: "same-origin",
    headers,
  });
  if (!resp.ok) {
    throw new Error(`HTTP ${resp.status}`);
  }
  const body = (await resp.json()) as CancelRunResponse;
  return {
    ...body,
    http_status: resp.status,
    cancel_requested: resp.status === 202,
  };
}

export async function listRunPublications(runId: string, token?: string): Promise<PublicationRecord[]> {
  const headers = new Headers();
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }
  const resp = await fetch(`/api/v1/runs/${encodeURIComponent(runId)}/publications`, {
    credentials: "same-origin",
    headers,
  });
  if (resp.status === 404) {
    return [];
  }
  if (!resp.ok) {
    throw new Error(`HTTP ${resp.status}`);
  }
  return (await resp.json()) as PublicationRecord[];
}

export function listGates(runId?: string, token?: string): Promise<GateRecord[]> {
  const query = runId ? `?run_id=${encodeURIComponent(runId)}` : "";
  return apiFetch<GateRecord[]>(`/api/v1/gates${query}`, undefined, token);
}

export function getGateStats(token?: string): Promise<GateStatsRecord> {
  return apiFetch<GateStatsRecord>("/api/v1/gates/stats", undefined, token);
}

export function resolveGate(
  gateId: string,
  action: "approve" | "reject",
  actor: string,
  note: string,
  token?: string,
  csrfToken?: string,
): Promise<GateRecord> {
  return apiFetch<GateRecord>(
    `/api/v1/gates/${encodeURIComponent(gateId)}/${action}`,
    {
      method: "POST",
      body: JSON.stringify({ actor, note }),
    },
    token,
    csrfToken,
  );
}

export function listAllPublications(token?: string): Promise<PublicationRecord[]> {
  return apiFetch<PublicationRecord[]>("/api/v1/publications", undefined, token);
}

export function listSchedules(token?: string): Promise<ScheduleRecord[]> {
  return apiFetch<ScheduleRecord[]>("/api/v1/schedules", undefined, token);
}

export function listWorkers(token?: string): Promise<WorkerRecord[]> {
  return apiFetch<WorkerRecord[]>("/api/v1/workers", undefined, token);
}

export function listBenchmarks(runId?: string, limit = 50, token?: string): Promise<BenchReportRecord[]> {
  const params = new URLSearchParams();
  params.set("limit", String(limit));
  if (runId) {
    params.set("run_id", runId);
  }
  return apiFetch<BenchReportRecord[]>(`/api/v1/benchmarks?${params.toString()}`, undefined, token);
}

export function getBenchmark(benchId: string, token?: string): Promise<BenchReportRecord> {
  return apiFetch<BenchReportRecord>(`/api/v1/benchmarks/${encodeURIComponent(benchId)}`, undefined, token);
}

export async function getBenchVariantDiff(benchId: string, variant: string, token?: string): Promise<string> {
  const headers = new Headers();
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }
  const resp = await fetch(
    `/api/v1/benchmarks/${encodeURIComponent(benchId)}/variants/${encodeURIComponent(variant)}/diff`,
    { credentials: "same-origin", headers },
  );
  if (resp.status === 404) {
    return "";
  }
  if (!resp.ok) {
    throw new Error(`HTTP ${resp.status}`);
  }
  return resp.text();
}

export async function streamRunEvents(
  runId: string,
  afterSeq: number,
  token: string | undefined,
  onEvent: (ev: RunEventRecord) => void,
  signal: AbortSignal,
  baseUrl = "",
  onOpen?: () => void,
): Promise<void> {
  const headers = new Headers();
  headers.set("Accept", "text/event-stream");
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }
  const url = `${baseUrl}/api/v1/runs/${encodeURIComponent(runId)}/events?stream=1&after_seq=${encodeURIComponent(String(afterSeq))}`;
  const resp = await fetch(url, { credentials: "same-origin", headers, signal });
  if (!resp.ok) {
    throw new Error(`HTTP ${resp.status}`);
  }
  if (!resp.body) {
    throw new Error("missing response body for event stream");
  }
  onOpen?.();

  const reader = resp.body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";

  const processBlock = (rawBlock: string): void => {
    const lines = rawBlock.split(/\r?\n/);
    let eventName = "message";
    const dataLines: string[] = [];
    for (const line of lines) {
      if (line === "" || line.startsWith(":")) {
        continue;
      }
      if (line.startsWith("event:")) {
        eventName = line.slice("event:".length).trim();
      } else if (line.startsWith("data:")) {
        dataLines.push(line.slice("data:".length).trimStart());
      }
    }
    if (eventName !== "oap-event" || dataLines.length === 0) {
      return;
    }
    const parsed = JSON.parse(dataLines.join("\n")) as RunEventRecord;
    onEvent(parsed);
  };

  let chunk = await reader.read();
  while (!chunk.done) {
    buffer += decoder.decode(chunk.value, { stream: true });
    let splitMatch = /\r?\n\r?\n/.exec(buffer);
    while (splitMatch !== null) {
      const block = buffer.slice(0, splitMatch.index);
      buffer = buffer.slice(splitMatch.index + splitMatch[0].length);
      if (block.trim() !== "") {
        processBlock(block);
      }
      splitMatch = /\r?\n\r?\n/.exec(buffer);
    }
    chunk = await reader.read();
  }

  buffer += decoder.decode();
  if (buffer.trim() !== "") {
    processBlock(buffer);
  }
}
