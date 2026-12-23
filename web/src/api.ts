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
  draining?: boolean;
  active_runs: number;
  max_concurrent: number;
  connected_at: string;
  last_heartbeat_at: string;
}

export interface RunsPageQuery {
  limit?: number;
  cursor?: string;
  status?: string;
  mode?: string;
  repo?: string;
}

export interface RunsPageRecord {
  runs: RunRecord[];
  next_cursor: string;
  has_more: boolean;
}

export interface PublicationsPageQuery {
  limit?: number;
  cursor?: string;
}

export interface PublicationsPageRecord {
  publications: PublicationRecord[];
  next_cursor: string;
  has_more: boolean;
}

export interface CreateRunsRequest {
  repos: string[];
  mode: "craft" | "chore";
  harness: string;
  command: string[];
  prompt?: string;
  required_labels?: Record<string, string>;
  labels?: Record<string, string>;
  trigger_source?: string;
}

export interface CreateRunsResponse {
  run?: RunRecord;
  batch_id?: string;
  runs: RunRecord[];
}

export interface UpsertScheduleRequest {
  id: string;
  cron: string;
  repos: string[];
  mode: "chore";
  harness: string;
  command: string[];
  labels?: Record<string, string>;
  enabled: boolean;
}

export interface QueueStatsRecord {
  craft_queued: number;
  chore_queued: number;
}

export interface HealthRecord {
  status: string;
  queue: QueueStatsRecord;
  workers_online: number;
  workers_draining?: number;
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

const API_READ_TIMEOUT_MS = 7000;

async function fetchReadWithIdleTimeout<T>(
  path: string,
  init: RequestInit,
  outerSignal: AbortSignal | undefined,
  parse: "json" | "text",
  notFoundFallback?: { value: T },
  timeoutMs = API_READ_TIMEOUT_MS,
): Promise<T> {
  const ctrl = new AbortController();
  const onOuterAbort = (): void => {
    ctrl.abort();
  };
  if (outerSignal) {
    if (outerSignal.aborted) {
      ctrl.abort();
    } else {
      outerSignal.addEventListener("abort", onOuterAbort, { once: true });
    }
  }
  let timedOut = false;
  let timer: ReturnType<typeof setTimeout> | undefined;
  let rejectTimeout: ((err: Error) => void) | undefined;
  const timeoutPromise = new Promise<never>((_resolve, reject) => {
    rejectTimeout = reject;
  });
  timeoutPromise.catch(() => {});
  const resetTimer = (): void => {
    if (timer !== undefined) {
      clearTimeout(timer);
    }
    timer = setTimeout(() => {
      timedOut = true;
      ctrl.abort();
      rejectTimeout?.(new Error(`request timed out after ${timeoutMs}ms`));
    }, timeoutMs);
  };
  const raceTimeout = <R>(p: Promise<R>): Promise<R> => {
    // Prevent unhandled rejections if the underlying fetch/read rejects after timeout wins.
    p.catch(() => {});
    return Promise.race([p, timeoutPromise]);
  };
  try {
    resetTimer();
    const resp = await raceTimeout(fetch(path, { ...init, signal: ctrl.signal }));
    if (notFoundFallback !== undefined && resp.status === 404) {
      void resp.body?.cancel?.().catch(() => {});
      return notFoundFallback.value;
    }
    if (!resp.ok) {
      void resp.body?.cancel?.().catch(() => {});
      throw new Error(`HTTP ${resp.status}`);
    }
    if (resp.body && typeof resp.body.getReader === "function") {
      const reader = resp.body.getReader();
      const decoder = new TextDecoder();
      let text = "";
      try {
        resetTimer();
        let chunk = await raceTimeout(reader.read());
        while (!chunk.done) {
          if (chunk.value && chunk.value.byteLength > 0) {
            resetTimer();
            text += decoder.decode(chunk.value, { stream: true });
          }
          chunk = await raceTimeout(reader.read());
        }
        text += decoder.decode();
      } catch (readErr) {
        void reader.cancel().catch(() => {});
        throw readErr;
      } finally {
        reader.releaseLock();
      }
      return (parse === "json" ? JSON.parse(text) : text) as T;
    }
    resetTimer();
    return (await raceTimeout(parse === "json" ? resp.json() : resp.text())) as T;
  } catch (err) {
    if (timedOut) {
      throw new Error(`request timed out after ${timeoutMs}ms`);
    }
    throw err;
  } finally {
    if (timer !== undefined) {
      clearTimeout(timer);
    }
    outerSignal?.removeEventListener("abort", onOuterAbort);
  }
}

async function apiFetch<T>(path: string, init?: RequestInit, authToken?: string, csrfToken?: string, signal?: AbortSignal): Promise<T> {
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
  const isRead = !init?.method || init.method.toUpperCase() === "GET";
  if (!isRead) {
    const resp = await fetch(path, { ...init, credentials: "same-origin", headers, signal });
    if (!resp.ok) {
      throw new Error(`HTTP ${resp.status}`);
    }
    return (await resp.json()) as T;
  }
  return fetchReadWithIdleTimeout<T>(path, { ...init, credentials: "same-origin", headers }, signal, "json");
}

export function getAuthMe(token?: string, signal?: AbortSignal): Promise<AuthMeRecord> {
  return apiFetch<AuthMeRecord>("/api/v1/auth/me", undefined, token, undefined, signal);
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

export function fetchHealth(token?: string, signal?: AbortSignal): Promise<HealthRecord> {
  return apiFetch<HealthRecord>("/api/v1/health", undefined, token, undefined, signal);
}

export function listRuns(limit = 50, token?: string, signal?: AbortSignal): Promise<RunRecord[]> {
  return apiFetch<RunRecord[]>(`/api/v1/runs?limit=${encodeURIComponent(String(limit))}`, undefined, token, undefined, signal);
}

export async function listRunsPage(query: RunsPageQuery = {}, token?: string, signal?: AbortSignal): Promise<RunsPageRecord> {
  const params = new URLSearchParams();
  params.set("limit", String(query.limit ?? 50));
  params.set("paginated", "1");
  if (query.status) {
    params.set("status", query.status);
  }
  if (query.mode) {
    params.set("mode", query.mode);
  }
  if (query.repo) {
    params.set("repo", query.repo);
  }
  if (query.cursor) {
    params.set("cursor", query.cursor);
  }
  const raw = await apiFetch<RunRecord[] | Partial<RunsPageRecord>>(`/api/v1/runs?${params.toString()}`, undefined, token, undefined, signal);
  if (Array.isArray(raw)) {
    if (query.status || query.mode || query.repo || query.cursor) {
      throw new Error("control server does not support run filtering or keyset pagination");
    }
    return { runs: raw, next_cursor: "", has_more: false };
  }
  return {
    runs: Array.isArray(raw?.runs) ? raw.runs : [],
    next_cursor: typeof raw?.next_cursor === "string" ? raw.next_cursor : "",
    has_more: Boolean(raw?.has_more),
  };
}

export function createRuns(req: CreateRunsRequest, token?: string, csrfToken?: string): Promise<CreateRunsResponse> {
  return apiFetch<CreateRunsResponse>(
    "/api/v1/runs",
    {
      method: "POST",
      body: JSON.stringify(req),
    },
    token,
    csrfToken,
  );
}

export function getRun(runId: string, token?: string, signal?: AbortSignal): Promise<RunRecord> {
  return apiFetch<RunRecord>(`/api/v1/runs/${encodeURIComponent(runId)}`, undefined, token, undefined, signal);
}

export function listRunEvents(runId: string, afterSeq = 0, token?: string, signal?: AbortSignal): Promise<RunEventRecord[]> {
  return apiFetch<RunEventRecord[]>(
    `/api/v1/runs/${encodeURIComponent(runId)}/events?after_seq=${encodeURIComponent(String(afterSeq))}`,
    undefined,
    token,
    undefined,
    signal,
  );
}

export async function getRunDiff(runId: string, token?: string, signal?: AbortSignal): Promise<string> {
  const headers = new Headers();
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }
  return fetchReadWithIdleTimeout<string>(
    `/api/v1/runs/${encodeURIComponent(runId)}/diff`,
    { credentials: "same-origin", headers },
    signal,
    "text",
    { value: "" },
  );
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

export async function listRunPublications(runId: string, token?: string, signal?: AbortSignal): Promise<PublicationRecord[]> {
  const page = await listRunPublicationsPage(runId, {}, token, signal);
  return page.publications;
}

export async function listRunPublicationsPage(
  runId: string,
  query: PublicationsPageQuery = {},
  token?: string,
  signal?: AbortSignal,
): Promise<PublicationsPageRecord> {
  const headers = new Headers();
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }
  const params = new URLSearchParams();
  params.set("limit", String(query.limit ?? 20));
  params.set("paginated", "1");
  if (query.cursor) {
    params.set("cursor", query.cursor);
  }
  const raw = await fetchReadWithIdleTimeout<PublicationRecord[] | Partial<PublicationsPageRecord>>(
    `/api/v1/runs/${encodeURIComponent(runId)}/publications?${params.toString()}`,
    { credentials: "same-origin", headers },
    signal,
    "json",
    { value: [] },
  );
  if (Array.isArray(raw)) {
    if (query.cursor) {
      throw new Error("control server does not support keyset publication pagination");
    }
    return { publications: raw, next_cursor: "", has_more: false };
  }
  return {
    publications: Array.isArray(raw?.publications) ? raw.publications : [],
    next_cursor: typeof raw?.next_cursor === "string" ? raw.next_cursor : "",
    has_more: Boolean(raw?.has_more),
  };
}

export function listGates(runId?: string, token?: string, signal?: AbortSignal): Promise<GateRecord[]> {
  const query = runId ? `?run_id=${encodeURIComponent(runId)}` : "";
  return apiFetch<GateRecord[]>(`/api/v1/gates${query}`, undefined, token, undefined, signal);
}

export function getGateStats(token?: string, signal?: AbortSignal): Promise<GateStatsRecord> {
  return apiFetch<GateStatsRecord>("/api/v1/gates/stats", undefined, token, undefined, signal);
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

export async function listAllPublications(token?: string, signal?: AbortSignal): Promise<PublicationRecord[]> {
  const page = await listAllPublicationsPage({}, token, signal);
  return page.publications;
}

export async function listAllPublicationsPage(
  query: PublicationsPageQuery = {},
  token?: string,
  signal?: AbortSignal,
): Promise<PublicationsPageRecord> {
  const params = new URLSearchParams();
  params.set("limit", String(query.limit ?? 20));
  params.set("paginated", "1");
  if (query.cursor) {
    params.set("cursor", query.cursor);
  }
  const raw = await apiFetch<PublicationRecord[] | Partial<PublicationsPageRecord>>(
    `/api/v1/publications?${params.toString()}`,
    undefined,
    token,
    undefined,
    signal,
  );
  if (Array.isArray(raw)) {
    if (query.cursor) {
      throw new Error("control server does not support keyset publication pagination");
    }
    return { publications: raw, next_cursor: "", has_more: false };
  }
  return {
    publications: Array.isArray(raw?.publications) ? raw.publications : [],
    next_cursor: typeof raw?.next_cursor === "string" ? raw.next_cursor : "",
    has_more: Boolean(raw?.has_more),
  };
}

export function listSchedules(token?: string, signal?: AbortSignal): Promise<ScheduleRecord[]> {
  return apiFetch<ScheduleRecord[]>("/api/v1/schedules", undefined, token, undefined, signal);
}

export function upsertSchedule(sched: UpsertScheduleRequest, token?: string, csrfToken?: string): Promise<ScheduleRecord> {
  return apiFetch<ScheduleRecord>(
    "/api/v1/schedules",
    {
      method: "POST",
      body: JSON.stringify(sched),
    },
    token,
    csrfToken,
  );
}

export function deleteSchedule(scheduleId: string, token?: string, csrfToken?: string): Promise<{ deleted: string }> {
  return apiFetch<{ deleted: string }>(
    `/api/v1/schedules/${encodeURIComponent(scheduleId)}`,
    {
      method: "DELETE",
    },
    token,
    csrfToken,
  );
}

export function setScheduleEnabled(
  scheduleId: string,
  enabled: boolean,
  token?: string,
  csrfToken?: string,
): Promise<ScheduleRecord> {
  return apiFetch<ScheduleRecord>(
    `/api/v1/schedules/${encodeURIComponent(scheduleId)}/enabled`,
    {
      method: "POST",
      body: JSON.stringify({ enabled }),
    },
    token,
    csrfToken,
  );
}

export function listWorkers(token?: string, signal?: AbortSignal): Promise<WorkerRecord[]> {
  return apiFetch<WorkerRecord[]>("/api/v1/workers", undefined, token, undefined, signal);
}

export function setWorkerDraining(workerId: string, draining: boolean, token?: string, csrfToken?: string): Promise<WorkerRecord> {
  const action = draining ? "drain" : "undrain";
  return apiFetch<WorkerRecord>(
    `/api/v1/workers/${encodeURIComponent(workerId)}/${action}`,
    {
      method: "POST",
    },
    token,
    csrfToken,
  );
}

export function listBenchmarks(runId?: string, limit = 50, token?: string, signal?: AbortSignal): Promise<BenchReportRecord[]> {
  const params = new URLSearchParams();
  params.set("limit", String(limit));
  if (runId) {
    params.set("run_id", runId);
  }
  return apiFetch<BenchReportRecord[]>(`/api/v1/benchmarks?${params.toString()}`, undefined, token, undefined, signal);
}

export function getBenchmark(benchId: string, token?: string, signal?: AbortSignal): Promise<BenchReportRecord> {
  return apiFetch<BenchReportRecord>(`/api/v1/benchmarks/${encodeURIComponent(benchId)}`, undefined, token, undefined, signal);
}

export async function getBenchVariantDiff(benchId: string, variant: string, token?: string, signal?: AbortSignal): Promise<string> {
  const headers = new Headers();
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }
  return fetchReadWithIdleTimeout<string>(
    `/api/v1/benchmarks/${encodeURIComponent(benchId)}/variants/${encodeURIComponent(variant)}/diff`,
    { credentials: "same-origin", headers },
    signal,
    "text",
    { value: "" },
  );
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
  const connectCtrl = new AbortController();
  const onOuterAbort = (): void => {
    connectCtrl.abort();
  };
  if (signal.aborted) {
    connectCtrl.abort();
  } else {
    signal.addEventListener("abort", onOuterAbort, { once: true });
  }
  let connectTimedOut = false;
  let connectTimer: ReturnType<typeof setTimeout> | undefined = setTimeout(() => {
    connectTimedOut = true;
    connectCtrl.abort();
  }, API_READ_TIMEOUT_MS);
  try {
    let resp: Response;
    try {
      resp = await fetch(url, { credentials: "same-origin", headers, signal: connectCtrl.signal });
    } catch (err) {
      if (connectTimedOut) {
        throw new Error(`request timed out after ${API_READ_TIMEOUT_MS}ms`);
      }
      throw err;
    } finally {
      if (connectTimer !== undefined) {
        clearTimeout(connectTimer);
        connectTimer = undefined;
      }
    }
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
  } finally {
    if (connectTimer !== undefined) {
      clearTimeout(connectTimer);
    }
    signal.removeEventListener("abort", onOuterAbort);
  }
}
