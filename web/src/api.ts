export interface UsageSummaryRecord {
  requests?: number;
  input_tokens?: number;
  output_tokens?: number;
  estimated_usd?: number;
  providers?: string[];
  last_model?: string;
}

export interface RoleChoiceRecord {
  id: string;
  harness: string;
  model?: string;
  model_family?: string;
  provider?: string;
  pace_provider_id?: string;
  trust_mode?: string;
  billing_source?: string;
}

export interface SkippedChoiceRecord {
  choice_id: string;
  harness: string;
  model?: string;
  model_family?: string;
  pace_provider_id?: string;
  reason: string;
}

export interface RoutingDecisionRecord {
  role: string;
  mode: "craft" | "chore";
  selected: RoleChoiceRecord;
  skipped?: SkippedChoiceRecord[];
  manual_override?: boolean;
  excluded_family?: string;
  pace_status: "healthy" | "exhausted" | "unknown" | "not_applicable";
  pace_observed_at?: string;
  note?: string;
  claim_id?: string;
  decided_at: string;
}

export type TriageBucket = "needs_approval" | "working" | "verified" | "snoozed" | "archived";
export type DiffScope = "turn" | "uncommitted" | "branch";
export type CraftTrustMode = "native_local" | "vault_sandbox";
export type InteractionMode = "build" | "plan";
export type EffortLevel = "low" | "medium" | "high" | "xhigh";

export interface QueuedTurnSummaryRecord {
  id: string;
  content: string;
  created_at: string;
}

export interface RestackResultRecord {
  session_id: string;
  status: "restacked" | "no_multi_commit_history" | string;
  tree_verified: boolean;
  before_tree?: string;
  after_tree?: string;
  commits_before: number;
  commits_after: number;
  message: string;
}

export interface RoutingHarnessOptionRecord {
  id: string;
  label: string;
  adapter: string;
  available: boolean;
  models: string[];
  default_model: string;
  efforts: EffortLevel[];
  default_effort: EffortLevel;
  trust_modes: CraftTrustMode[];
  billing_source: string;
  pace_provider_id?: string;
  pace?: PaceProviderReadingRecord;
}

export interface RoutingTrustModeOptionRecord {
  id: CraftTrustMode;
  label: string;
  billing_source: string;
}

export interface RoutingOptionsResponse {
  checked_at: string;
  effort_levels: EffortLevel[];
  trust_modes: RoutingTrustModeOptionRecord[];
  harnesses: RoutingHarnessOptionRecord[];
  roles: string[];
  pace: PaceAllowanceSnapshotRecord;
  cache_invalidation_warning: string;
}

export interface GlobalSSEEvent {
  type:
    | "server.connected"
    | "session/updated"
    | "serverRequest/resolved"
    | "artifact/updated"
    | string;
  session_id?: string;
  artifact_id?: string;
  revision?: number;
  reason?: string;
  request_kind?: "permission" | "secret" | "gate" | "human_prompt" | string;
  request_id?: string;
  decision?: string;
  actor?: string;
  connected_at?: string;
  updated_at?: string;
  resolved_at?: string;
  counts?: Record<TriageBucket, number>;
}

export interface BaroIncidentSummaryRecord {
  schema: "baro.incident_report.v1";
  incident_id?: string;
  host?: string;
  workload?: string;
  summary: string;
  observed_at?: string;
  metrics?: Record<string, string>;
}

export interface UnifiedSessionRecord {
  id: string;
  kind: "craft" | "run";
  triage_bucket: TriageBucket;
  manual_triage?: TriageBucket;
  snooze_until?: string;
  status: string;
  mode: "craft" | "chore";
  interaction_mode?: InteractionMode;
  effort?: EffortLevel | string;
  trust_mode: CraftTrustMode;
  billing_source: string;
  repo: string;
  branch?: string;
  worktree_path?: string;
  harness: string;
  harness_alias?: string;
  model?: string;
  provider?: string;
  routing_decision?: RoutingDecisionRecord;
  summary?: string;
  pinned_skills?: string[];
  queued_turns?: QueuedTurnSummaryRecord[];
  pending_approvals: number;
  pending_secrets: number;
  pending_gates: number;
  turn_count: number;
  usage?: UsageSummaryRecord;
  baro_report_summary?: BaroIncidentSummaryRecord;
  source_session_id?: string;
  head_entry_id?: string;
  created_at: string;
  updated_at: string;
}

export interface SessionsListResponse {
  sessions: UnifiedSessionRecord[];
  counts: Record<TriageBucket, number>;
}

export interface CraftEntryRecord {
  id: string;
  session_id: string;
  parent_id?: string;
  seq: number;
  kind: string;
  payload_json: string;
  context_edit_target_id?: string;
  created_at: string;
}

export interface CraftCheckpointRecord {
  id: string;
  session_id: string;
  entry_id: string;
  base_commit: string;
  diff_sha256: string;
  diff_bytes: number;
  verify_status: string;
  stagnation_fp?: string;
  created_at: string;
}

export interface SessionReviewCommentRecord {
  id: string;
  session_id: string;
  diff_scope: DiffScope;
  file_path: string;
  line_start: number;
  line_end: number;
  hunk_header?: string;
  body: string;
  consumed_by_entry_id?: string;
  created_at: string;
}

export interface ToolPermissionRequestRecord {
  id: string;
  session_id: string;
  tool_name: string;
  summary: string;
  arguments_redacted?: string;
  decision: "pending" | "approved" | "rejected";
  decided_by?: string;
  decided_at?: string;
  created_at: string;
}

export interface SecretPromptRequestRecord {
  id: string;
  session_id: string;
  key_name: string;
  purpose: string;
  status: "pending" | "provided" | "cancelled";
  created_at: string;
  resolved_at?: string;
}

export interface HumanPromptOptionRecord {
  id: string;
  label: string;
  description?: string;
}

export interface HumanPromptFieldRecord {
  id: string;
  label: string;
  type: "text" | "select" | "boolean" | "number";
  required?: boolean;
  description?: string;
  options?: string[];
  default_value?: string;
}

export interface HumanPromptRequestRecord {
  id: string;
  session_id: string;
  kind: "ask_user_choice" | "confirm_form" | "mcp_elicitation";
  title: string;
  description?: string;
  source?: string;
  multi_select?: boolean;
  allow_other?: boolean;
  options?: HumanPromptOptionRecord[];
  fields?: HumanPromptFieldRecord[];
  status: "pending" | "resolved" | "cancelled";
  response_json?: string;
  responded_by?: string;
  responded_at?: string;
  created_at: string;
}

export type ArtifactKind = "markdown" | "html_prototype" | "mermaid";

export interface SessionArtifactRecord {
  id: string;
  session_id: string;
  title: string;
  kind: ArtifactKind;
  content: string;
  revision: number;
  updated_by?: string;
  created_at: string;
  updated_at: string;
}

export interface ArtifactCommentRecord {
  id: string;
  artifact_id: string;
  session_id: string;
  start_line: number;
  end_line: number;
  quote?: string;
  body: string;
  author?: string;
  resolved: boolean;
  created_at: string;
}

export interface ArtifactConflictResponse {
  error: string;
  artifact_id: string;
  expected_revision: number;
  server_revision: number;
  server_content: string;
  base_content: string;
  merged_content: string;
  has_conflict: boolean;
  conflict_blocks: number;
}

export interface PortalServiceViewRecord {
  name: string;
  target_url: string;
  proxy_path: string;
  health_path?: string;
  description?: string;
}

export interface PortalsListResponse {
  session_id: string;
  config_file: boolean;
  services: PortalServiceViewRecord[];
}

export interface ComposerContextChip {
  id: string;
  kind: "visual_feedback" | "artifact_comment" | "mermaid";
  label: string;
  detail: string;
}

export interface HandoffDraftResponse {
  source_session_id?: string;
  goal?: string;
  summary?: string;
  touched_files?: string[];
  open_questions?: string[];
  pinned_skills?: string[];
  recommended_harness?: string;
  recommended_model?: string;
  target_harness?: string;
  target_model?: string;
  effort?: string;
  draft_markdown: string;
  fallback?: boolean;
}

export interface SessionDetailResponse {
  session: UnifiedSessionRecord;
  entries: CraftEntryRecord[];
  checkpoints: CraftCheckpointRecord[];
  comments: SessionReviewCommentRecord[];
  permissions: ToolPermissionRequestRecord[];
  secret_prompts: SecretPromptRequestRecord[];
  human_prompts?: HumanPromptRequestRecord[];
  artifacts?: SessionArtifactRecord[];
  gates: GateRecord[];
  publications: PublicationRecord[];
  ephemeral_secrets_present?: number;
}

export interface ReviewGuideItemRecord {
  file_path: string;
  added: number;
  removed: number;
  hunks: number;
  category: string;
  priority?: number;
  muted?: boolean;
}

export interface SessionDiffResponse {
  session_id: string;
  scope: DiffScope;
  base_commit: string;
  verify_status: string;
  patch: string;
  excluded_base_drift_files: string[];
  review_guide: ReviewGuideItemRecord[];
}

export interface CreateSessionRequest {
  kind?: "craft" | "run";
  repo: string;
  branch?: string;
  prompt?: string;
  harness?: string;
  model?: string;
  effort?: EffortLevel;
  interaction_mode?: InteractionMode;
  role?: string;
  trust_mode?: CraftTrustMode;
  worktree_isolate?: boolean;
  pinned_skills?: string[];
  mode?: "craft" | "chore";
  command?: string[];
}

export interface SessionConfigUpdateRequest {
  interaction_mode?: InteractionMode;
  harness?: string;
  model?: string;
  effort?: EffortLevel | "";
  trust_mode?: CraftTrustMode;
}

export interface FanOutSessionArmRequest {
  harness: string;
  model?: string;
  effort?: EffortLevel;
}

export interface FanOutSessionRequest {
  repo: string;
  branch?: string;
  base_commit?: string;
  prompt: string;
  interaction_mode?: InteractionMode;
  trust_mode?: CraftTrustMode;
  worktree_isolate?: boolean;
  pinned_skills?: string[];
  source_session_id?: string;
  arms: FanOutSessionArmRequest[];
}

export interface FanOutSessionResponse {
  fanout_id: string;
  benchmark_id: string;
  benchmark: BenchReportRecord;
  sessions: UnifiedSessionRecord[];
}

export interface SendTurnRequest {
  delivery: "steer" | "queue";
  content: string;
  attach_comment_ids?: string[];
}

export interface CreateReviewCommentRequest {
  diff_scope: DiffScope;
  file_path: string;
  line_start: number;
  line_end: number;
  hunk_header?: string;
  body: string;
}

export interface HandoffRequest {
  harness: string;
  model?: string;
  trust_mode?: CraftTrustMode;
  summary?: string;
}

export interface PublishSessionRequest {
  base_branch?: string;
  head_branch?: string;
  title?: string;
  draft?: boolean;
  publisher?: string;
}

export interface SecretResolveResponse {
  id: string;
  status: "provided" | "cancelled";
  stored_in_transcript: false;
}

export interface PushSubscriptionSummary {
  id: string;
  endpoint_hash: string;
  created_at: string;
}

export interface PushSubscriptionsResponse {
  count: number;
  subscriptions: PushSubscriptionSummary[];
}

export interface CompanionToolStatusRecord {
  name: string;
  status: "available" | "unavailable" | "degraded" | string;
  version?: string;
  detail?: string;
}

export interface PaceProviderReadingRecord {
  provider_id: string;
  display_name?: string;
  short_code?: string;
  source_health: string;
  state_status: string;
  status: "healthy" | "exhausted" | "unknown" | "not_applicable";
  reason?: string;
  plan_label?: string;
  exhausted: boolean;
  min_remaining?: number;
  min_headroom?: number;
  observed_at?: string;
  stale?: boolean;
}

export interface PaceAllowanceSnapshotRecord {
  available: boolean;
  checked_at: string;
  max_age_sec: number;
  reason?: string;
  providers?: Record<string, PaceProviderReadingRecord>;
}

export interface SystemCompanionStatusRecord {
  checked_at: string;
  pace: CompanionToolStatusRecord;
  pace_allowance?: PaceAllowanceSnapshotRecord;
  baro: CompanionToolStatusRecord;
  cede: CompanionToolStatusRecord;
}

export interface RoutingStatusResponse {
  checked_at: string;
  pace: PaceAllowanceSnapshotRecord;
  active_claims: Array<{
    claim_id: string;
    provider_key: string;
    run_id?: string;
    role: string;
    expires_at: string;
    created_at: string;
  }>;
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
  auth_method: "none" | "bearer" | "session" | "pair";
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

async function apiFetch<T>(
  path: string,
  init?: RequestInit,
  authToken?: string,
  csrfToken?: string,
  signal?: AbortSignal,
): Promise<T> {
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
      let detail = `HTTP ${resp.status}`;
      try {
        const errBody = (await resp.json()) as { error?: { message?: string } };
        if (errBody?.error?.message) {
          detail = `${detail}: ${errBody.error.message}`;
        }
      } catch {
        // Keep HTTP status fallback.
      }
      throw new Error(detail);
    }
    return (await resp.json()) as T;
  }
  return fetchReadWithIdleTimeout<T>(
    path,
    { ...init, credentials: "same-origin", headers },
    signal,
    "json",
  );
}

export function getAuthMe(token?: string, signal?: AbortSignal): Promise<AuthMeRecord> {
  return apiFetch<AuthMeRecord>("/api/v1/auth/me", undefined, token, undefined, signal);
}

export function logoutSession(csrfToken?: string, token?: string): Promise<{ ok: boolean }> {
  return apiFetch<{ ok: boolean }>("/auth/logout", { method: "POST" }, token, csrfToken);
}

export function fetchHealth(token?: string, signal?: AbortSignal): Promise<HealthRecord> {
  return apiFetch<HealthRecord>("/api/v1/health", undefined, token, undefined, signal);
}

export function fetchSystemStatus(
  token?: string,
  signal?: AbortSignal,
): Promise<SystemCompanionStatusRecord> {
  return apiFetch<SystemCompanionStatusRecord>(
    "/api/v1/system/status",
    undefined,
    token,
    undefined,
    signal,
  );
}

export function fetchRoutingStatus(
  token?: string,
  signal?: AbortSignal,
): Promise<RoutingStatusResponse> {
  return apiFetch<RoutingStatusResponse>(
    "/api/v1/routing/status",
    undefined,
    token,
    undefined,
    signal,
  );
}

export function fetchRoutingOptions(
  token?: string,
  signal?: AbortSignal,
): Promise<RoutingOptionsResponse> {
  return apiFetch<RoutingOptionsResponse>(
    "/api/v1/routing/options",
    undefined,
    token,
    undefined,
    signal,
  );
}

export function listSessions(
  params?: { bucket?: TriageBucket; q?: string },
  token?: string,
  signal?: AbortSignal,
): Promise<SessionsListResponse> {
  const qs = new URLSearchParams();
  if (params?.bucket) {
    qs.set("bucket", params.bucket);
  }
  if (params?.q) {
    qs.set("q", params.q);
  }
  const suffix = qs.toString() ? `?${qs.toString()}` : "";
  return apiFetch<SessionsListResponse>(
    `/api/v1/sessions${suffix}`,
    undefined,
    token,
    undefined,
    signal,
  );
}

export function createSession(
  req: CreateSessionRequest,
  token?: string,
  csrfToken?: string,
): Promise<UnifiedSessionRecord> {
  return apiFetch<UnifiedSessionRecord>(
    "/api/v1/sessions",
    { method: "POST", body: JSON.stringify(req) },
    token,
    csrfToken,
  );
}

export function getSessionDetail(
  sessionId: string,
  token?: string,
  signal?: AbortSignal,
): Promise<SessionDetailResponse> {
  return apiFetch<SessionDetailResponse>(
    `/api/v1/sessions/${encodeURIComponent(sessionId)}`,
    undefined,
    token,
    undefined,
    signal,
  );
}

export function listSessionEvents(
  sessionId: string,
  afterSeq = 0,
  token?: string,
  signal?: AbortSignal,
): Promise<RunEventRecord[]> {
  return apiFetch<RunEventRecord[]>(
    `/api/v1/sessions/${encodeURIComponent(sessionId)}/events?after_seq=${encodeURIComponent(String(afterSeq))}`,
    undefined,
    token,
    undefined,
    signal,
  );
}

export function getSessionDiff(
  sessionId: string,
  scope: DiffScope = "turn",
  token?: string,
  signal?: AbortSignal,
): Promise<SessionDiffResponse> {
  return apiFetch<SessionDiffResponse>(
    `/api/v1/sessions/${encodeURIComponent(sessionId)}/diff?scope=${encodeURIComponent(scope)}`,
    undefined,
    token,
    undefined,
    signal,
  );
}

export function sendSessionTurn(
  sessionId: string,
  req: SendTurnRequest,
  token?: string,
  csrfToken?: string,
): Promise<unknown> {
  return apiFetch(
    `/api/v1/sessions/${encodeURIComponent(sessionId)}/turns`,
    { method: "POST", body: JSON.stringify(req) },
    token,
    csrfToken,
  );
}

export function updateSessionTriage(
  sessionId: string,
  req: {
    bucket?: "auto" | "snoozed" | "archived";
    pinned_skills?: string[];
    snooze_until?: string;
  },
  token?: string,
  csrfToken?: string,
): Promise<UnifiedSessionRecord> {
  return apiFetch<UnifiedSessionRecord>(
    `/api/v1/sessions/${encodeURIComponent(sessionId)}/triage`,
    { method: "POST", body: JSON.stringify(req) },
    token,
    csrfToken,
  );
}

export function updateSessionConfig(
  sessionId: string,
  req: SessionConfigUpdateRequest,
  token?: string,
  csrfToken?: string,
): Promise<UnifiedSessionRecord> {
  return apiFetch<UnifiedSessionRecord>(
    `/api/v1/sessions/${encodeURIComponent(sessionId)}/config`,
    { method: "POST", body: JSON.stringify(req) },
    token,
    csrfToken,
  );
}

export function interruptSession(
  sessionId: string,
  token?: string,
  csrfToken?: string,
): Promise<{ session_id: string; status: string }> {
  return apiFetch<{ session_id: string; status: string }>(
    `/api/v1/sessions/${encodeURIComponent(sessionId)}/interrupt`,
    { method: "POST" },
    token,
    csrfToken,
  );
}

export function mutateQueuedTurn(
  sessionId: string,
  queueId: string,
  req: { action: "steer" | "edit" | "cancel"; content?: string },
  token?: string,
  csrfToken?: string,
): Promise<UnifiedSessionRecord> {
  return apiFetch<UnifiedSessionRecord>(
    `/api/v1/sessions/${encodeURIComponent(sessionId)}/queue/${encodeURIComponent(queueId)}`,
    { method: "POST", body: JSON.stringify(req) },
    token,
    csrfToken,
  );
}

export function restackSession(
  sessionId: string,
  req?: { base_commit?: string; message?: string },
  token?: string,
  csrfToken?: string,
): Promise<RestackResultRecord> {
  return apiFetch<RestackResultRecord>(
    `/api/v1/sessions/${encodeURIComponent(sessionId)}/restack`,
    { method: "POST", body: req ? JSON.stringify(req) : undefined },
    token,
    csrfToken,
  );
}

export function fanOutSessions(
  req: FanOutSessionRequest,
  token?: string,
  csrfToken?: string,
): Promise<FanOutSessionResponse> {
  return apiFetch<FanOutSessionResponse>(
    "/api/v1/sessions/fanout",
    { method: "POST", body: JSON.stringify(req) },
    token,
    csrfToken,
  );
}

export function createSessionComment(
  sessionId: string,
  req: CreateReviewCommentRequest,
  token?: string,
  csrfToken?: string,
): Promise<SessionReviewCommentRecord> {
  return apiFetch<SessionReviewCommentRecord>(
    `/api/v1/sessions/${encodeURIComponent(sessionId)}/comments`,
    { method: "POST", body: JSON.stringify(req) },
    token,
    csrfToken,
  );
}

export function deleteSessionComment(
  sessionId: string,
  commentId: string,
  token?: string,
  csrfToken?: string,
): Promise<{ deleted: string }> {
  return apiFetch<{ deleted: string }>(
    `/api/v1/sessions/${encodeURIComponent(sessionId)}/comments/${encodeURIComponent(commentId)}`,
    { method: "DELETE" },
    token,
    csrfToken,
  );
}

export function resolveSessionPermission(
  sessionId: string,
  permId: string,
  action: "approve" | "reject",
  token?: string,
  csrfToken?: string,
): Promise<ToolPermissionRequestRecord> {
  return apiFetch<ToolPermissionRequestRecord>(
    `/api/v1/sessions/${encodeURIComponent(sessionId)}/permissions/${encodeURIComponent(permId)}/${action}`,
    { method: "POST" },
    token,
    csrfToken,
  );
}

export function resolveSessionSecret(
  sessionId: string,
  secretId: string,
  payload: { value?: string; action?: "cancel" },
  token?: string,
  csrfToken?: string,
): Promise<SecretResolveResponse> {
  return apiFetch<SecretResolveResponse>(
    `/api/v1/sessions/${encodeURIComponent(sessionId)}/secrets/${encodeURIComponent(secretId)}`,
    { method: "POST", body: JSON.stringify(payload) },
    token,
    csrfToken,
  );
}

export function handoffSession(
  sessionId: string,
  req: HandoffRequest,
  token?: string,
  csrfToken?: string,
): Promise<UnifiedSessionRecord> {
  return apiFetch<UnifiedSessionRecord>(
    `/api/v1/sessions/${encodeURIComponent(sessionId)}/handoff`,
    { method: "POST", body: JSON.stringify(req) },
    token,
    csrfToken,
  );
}

export function publishSession(
  sessionId: string,
  req: PublishSessionRequest,
  token?: string,
  csrfToken?: string,
): Promise<PublicationRecord> {
  return apiFetch<PublicationRecord>(
    `/api/v1/sessions/${encodeURIComponent(sessionId)}/publish`,
    { method: "POST", body: JSON.stringify(req) },
    token,
    csrfToken,
  );
}

export function attachBaroReport(
  sessionId: string,
  report: BaroIncidentSummaryRecord,
  token?: string,
  csrfToken?: string,
): Promise<UnifiedSessionRecord> {
  return apiFetch<UnifiedSessionRecord>(
    `/api/v1/sessions/${encodeURIComponent(sessionId)}/attachments/baro`,
    { method: "POST", body: JSON.stringify(report) },
    token,
    csrfToken,
  );
}

export function listPushSubscriptions(
  token?: string,
  signal?: AbortSignal,
): Promise<PushSubscriptionsResponse> {
  return apiFetch<PushSubscriptionsResponse>(
    "/api/v1/push/subscriptions",
    undefined,
    token,
    undefined,
    signal,
  );
}

export function subscribePush(
  payload: { endpoint: string; keys: { p256dh: string; auth: string } },
  token?: string,
  csrfToken?: string,
): Promise<{ id: string; endpoint_hash: string; subscribed: boolean }> {
  return apiFetch(
    "/api/v1/push/subscribe",
    { method: "POST", body: JSON.stringify(payload) },
    token,
    csrfToken,
  );
}

export function unsubscribePush(
  endpointHash: string,
  token?: string,
  csrfToken?: string,
): Promise<{ endpoint_hash: string; deleted: boolean }> {
  return apiFetch(
    `/api/v1/push/subscribe?endpoint_hash=${encodeURIComponent(endpointHash)}`,
    { method: "DELETE" },
    token,
    csrfToken,
  );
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
    { method: "POST", body: JSON.stringify({ actor, note }) },
    token,
    csrfToken,
  );
}

export async function listRunsPage(
  query: RunsPageQuery = {},
  token?: string,
  signal?: AbortSignal,
): Promise<RunsPageRecord> {
  const params = new URLSearchParams();
  params.set("limit", String(query.limit ?? 25));
  params.set("paginated", "1");
  if (query.status) params.set("status", query.status);
  if (query.mode) params.set("mode", query.mode);
  if (query.repo) params.set("repo", query.repo);
  if (query.cursor) params.set("cursor", query.cursor);
  const raw = await apiFetch<RunRecord[] | Partial<RunsPageRecord>>(
    `/api/v1/runs?${params.toString()}`,
    undefined,
    token,
    undefined,
    signal,
  );
  if (Array.isArray(raw)) {
    return { runs: raw, next_cursor: "", has_more: false };
  }
  return {
    runs: Array.isArray(raw?.runs) ? raw.runs : [],
    next_cursor: typeof raw?.next_cursor === "string" ? raw.next_cursor : "",
    has_more: Boolean(raw?.has_more),
  };
}

export function listWorkers(token?: string, signal?: AbortSignal): Promise<WorkerRecord[]> {
  return apiFetch<WorkerRecord[]>("/api/v1/workers", undefined, token, undefined, signal);
}

export function setWorkerDraining(
  workerId: string,
  draining: boolean,
  token?: string,
  csrfToken?: string,
): Promise<WorkerRecord> {
  const action = draining ? "drain" : "undrain";
  return apiFetch<WorkerRecord>(
    `/api/v1/workers/${encodeURIComponent(workerId)}/${action}`,
    { method: "POST" },
    token,
    csrfToken,
  );
}

export function listSchedules(token?: string, signal?: AbortSignal): Promise<ScheduleRecord[]> {
  return apiFetch<ScheduleRecord[]>("/api/v1/schedules", undefined, token, undefined, signal);
}

export function upsertSchedule(
  sched: UpsertScheduleRequest,
  token?: string,
  csrfToken?: string,
): Promise<ScheduleRecord> {
  return apiFetch<ScheduleRecord>(
    "/api/v1/schedules",
    { method: "POST", body: JSON.stringify(sched) },
    token,
    csrfToken,
  );
}

export function deleteSchedule(
  scheduleId: string,
  token?: string,
  csrfToken?: string,
): Promise<{ deleted: string }> {
  return apiFetch<{ deleted: string }>(
    `/api/v1/schedules/${encodeURIComponent(scheduleId)}`,
    { method: "DELETE" },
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
    { method: "POST", body: JSON.stringify({ enabled }) },
    token,
    csrfToken,
  );
}

export function listBenchmarks(
  runId?: string,
  limit = 50,
  token?: string,
  signal?: AbortSignal,
): Promise<BenchReportRecord[]> {
  const params = new URLSearchParams();
  params.set("limit", String(limit));
  if (runId) params.set("run_id", runId);
  return apiFetch<BenchReportRecord[]>(
    `/api/v1/benchmarks?${params.toString()}`,
    undefined,
    token,
    undefined,
    signal,
  );
}

export async function getBenchVariantDiff(
  benchId: string,
  variant: string,
  token?: string,
  signal?: AbortSignal,
): Promise<string> {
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

const SSE_WATCHDOG_TIMEOUT_MS = 45_000;

async function readSSEStream(
  url: string,
  token: string | undefined,
  onPayload: (payload: unknown) => void,
  signal: AbortSignal,
  onOpen?: () => void,
  onActivity?: () => void,
  watchdogMs = SSE_WATCHDOG_TIMEOUT_MS,
): Promise<void> {
  const headers = new Headers();
  headers.set("Accept", "text/event-stream");
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  }
  const streamCtrl = new AbortController();
  const onOuterAbort = (): void => {
    streamCtrl.abort();
  };
  if (signal.aborted) {
    streamCtrl.abort();
  } else {
    signal.addEventListener("abort", onOuterAbort, { once: true });
  }
  let connectTimedOut = false;
  let watchdogTimedOut = false;
  let connectTimer: ReturnType<typeof setTimeout> | undefined = setTimeout(() => {
    connectTimedOut = true;
    streamCtrl.abort();
  }, API_READ_TIMEOUT_MS);
  let watchdogTimer: ReturnType<typeof setTimeout> | undefined;

  const armWatchdog = (): void => {
    onActivity?.();
    if (watchdogTimer !== undefined) {
      clearTimeout(watchdogTimer);
    }
    if (watchdogMs > 0) {
      watchdogTimer = setTimeout(() => {
        watchdogTimedOut = true;
        streamCtrl.abort();
      }, watchdogMs);
    }
  };

  try {
    let resp: Response;
    try {
      resp = await fetch(url, { credentials: "same-origin", headers, signal: streamCtrl.signal });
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
    armWatchdog();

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
      const parsed = JSON.parse(dataLines.join("\n")) as unknown;
      onPayload(parsed);
    };

    try {
      let chunk = await reader.read();
      while (!chunk.done) {
        if (chunk.value && chunk.value.byteLength > 0) {
          armWatchdog();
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
        }
        chunk = await reader.read();
      }
      buffer += decoder.decode();
      if (buffer.trim() !== "") {
        processBlock(buffer);
      }
    } catch (err) {
      void reader.cancel().catch(() => {});
      if (watchdogTimedOut) {
        throw new Error(`SSE keepalive watchdog expired after ${watchdogMs}ms`);
      }
      throw err;
    } finally {
      reader.releaseLock();
    }
  } finally {
    if (connectTimer !== undefined) {
      clearTimeout(connectTimer);
    }
    if (watchdogTimer !== undefined) {
      clearTimeout(watchdogTimer);
    }
    signal.removeEventListener("abort", onOuterAbort);
  }
}

export async function streamGlobalEvents(
  token: string | undefined,
  onEvent: (ev: GlobalSSEEvent) => void,
  signal: AbortSignal,
  onOpen?: () => void,
  onActivity?: () => void,
): Promise<void> {
  return readSSEStream(
    "/api/v1/events/stream",
    token,
    (payload) => {
      if (payload && typeof payload === "object" && "type" in payload) {
        onEvent(payload as GlobalSSEEvent);
      }
    },
    signal,
    onOpen,
    onActivity,
  );
}

export async function streamSessionEvents(
  sessionId: string,
  afterSeq: number,
  token: string | undefined,
  onEvent: (ev: RunEventRecord) => void,
  signal: AbortSignal,
  onOpen?: () => void,
  onControlEvent?: (ev: GlobalSSEEvent) => void,
  onActivity?: () => void,
): Promise<void> {
  const url = `/api/v1/sessions/${encodeURIComponent(sessionId)}/events?stream=1&after_seq=${encodeURIComponent(String(afterSeq))}`;
  return readSSEStream(
    url,
    token,
    (payload) => {
      if (!payload || typeof payload !== "object") {
        return;
      }
      const obj = payload as Record<string, unknown>;
      if (
        obj.type === "serverRequest/resolved" ||
        obj.type === "session/updated" ||
        obj.type === "artifact/updated"
      ) {
        onControlEvent?.(obj as unknown as GlobalSSEEvent);
        return;
      }
      onEvent(obj as unknown as RunEventRecord);
    },
    signal,
    onOpen,
    onActivity,
  );
}

export async function respondSessionPrompt(
  sessionId: string,
  promptId: string,
  payload: {
    action?: "respond" | "cancel";
    selected?: string[];
    other_text?: string;
    values?: Record<string, string>;
  },
  token?: string,
  csrf?: string,
): Promise<HumanPromptRequestRecord> {
  return apiFetch<HumanPromptRequestRecord>(
    `/api/v1/sessions/${encodeURIComponent(sessionId)}/prompts/${encodeURIComponent(promptId)}/respond`,
    { method: "POST", body: JSON.stringify(payload) },
    token,
    csrf,
  );
}

export async function listSessionArtifacts(
  sessionId: string,
  token?: string,
  signal?: AbortSignal,
): Promise<SessionArtifactRecord[]> {
  const res = await apiFetch<{ artifacts: SessionArtifactRecord[] }>(
    `/api/v1/sessions/${encodeURIComponent(sessionId)}/artifacts`,
    undefined,
    token,
    undefined,
    signal,
  );
  return res.artifacts ?? [];
}

export async function createSessionArtifact(
  sessionId: string,
  payload: { title: string; kind: ArtifactKind; content: string },
  token?: string,
  csrf?: string,
): Promise<SessionArtifactRecord> {
  return apiFetch<SessionArtifactRecord>(
    `/api/v1/sessions/${encodeURIComponent(sessionId)}/artifacts`,
    { method: "POST", body: JSON.stringify(payload) },
    token,
    csrf,
  );
}

export async function getSessionArtifact(
  sessionId: string,
  artifactId: string,
  token?: string,
  signal?: AbortSignal,
): Promise<{ artifact: SessionArtifactRecord; comments: ArtifactCommentRecord[] }> {
  return apiFetch<{ artifact: SessionArtifactRecord; comments: ArtifactCommentRecord[] }>(
    `/api/v1/sessions/${encodeURIComponent(sessionId)}/artifacts/${encodeURIComponent(artifactId)}`,
    undefined,
    token,
    undefined,
    signal,
  );
}

export async function updateSessionArtifactCAS(
  sessionId: string,
  artifactId: string,
  payload: { title?: string; content: string; expected_revision: number },
  token?: string,
  csrf?: string,
): Promise<
  { ok: true; artifact: SessionArtifactRecord } | { ok: false; conflict: ArtifactConflictResponse }
> {
  const headers = new Headers({ "Content-Type": "application/json" });
  if (token) headers.set("Authorization", `Bearer ${token}`);
  if (csrf) headers.set("X-OAP-CSRF", csrf);
  const resp = await fetch(
    `/api/v1/sessions/${encodeURIComponent(sessionId)}/artifacts/${encodeURIComponent(artifactId)}`,
    {
      method: "PUT",
      credentials: "same-origin",
      headers,
      body: JSON.stringify(payload),
    },
  );
  const raw = await resp.text();
  if (resp.status === 409) {
    return { ok: false, conflict: JSON.parse(raw) as ArtifactConflictResponse };
  }
  if (!resp.ok) {
    throw new Error(`HTTP ${resp.status}: ${raw}`);
  }
  return { ok: true, artifact: JSON.parse(raw) as SessionArtifactRecord };
}

export async function createArtifactComment(
  sessionId: string,
  artifactId: string,
  payload: { start_line: number; end_line: number; quote?: string; body: string },
  token?: string,
  csrf?: string,
): Promise<ArtifactCommentRecord> {
  return apiFetch<ArtifactCommentRecord>(
    `/api/v1/sessions/${encodeURIComponent(sessionId)}/artifacts/${encodeURIComponent(artifactId)}/comments`,
    { method: "POST", body: JSON.stringify(payload) },
    token,
    csrf,
  );
}

export async function initArtifactPreviewSession(
  sessionId: string,
  artifactId: string,
  token?: string,
): Promise<{ preview_url: string; csp: string }> {
  return apiFetch<{ preview_url: string; csp: string }>(
    `/api/v1/sessions/${encodeURIComponent(sessionId)}/artifacts/${encodeURIComponent(artifactId)}/preview-session`,
    undefined,
    token,
  );
}

export async function listSessionPortals(
  sessionId: string,
  token?: string,
  signal?: AbortSignal,
): Promise<PortalsListResponse> {
  return apiFetch<PortalsListResponse>(
    `/api/v1/sessions/${encodeURIComponent(sessionId)}/portals`,
    undefined,
    token,
    undefined,
    signal,
  );
}

export async function initPortalSessionCookie(
  sessionId: string,
  service: string,
  token?: string,
): Promise<{ service: string; proxy_path: string }> {
  return apiFetch<{ service: string; proxy_path: string }>(
    `/api/v1/sessions/${encodeURIComponent(sessionId)}/portals/${encodeURIComponent(service)}/session`,
    undefined,
    token,
  );
}

export async function draftSessionHandoff(
  sessionId: string,
  payload: { harness?: string; model?: string; goal?: string },
  token?: string,
  csrf?: string,
): Promise<HandoffDraftResponse | null> {
  const headers = new Headers({ "Content-Type": "application/json" });
  if (token) headers.set("Authorization", `Bearer ${token}`);
  if (csrf) headers.set("X-OAP-CSRF", csrf);
  const resp = await fetch(`/api/v1/sessions/${encodeURIComponent(sessionId)}/handoff/draft`, {
    method: "POST",
    credentials: "same-origin",
    headers,
    body: JSON.stringify(payload),
  });
  if (resp.status === 404 || resp.status === 405) {
    return null;
  }
  const raw = await resp.text();
  if (!resp.ok) {
    throw new Error(`HTTP ${resp.status}: ${raw}`);
  }
  return JSON.parse(raw) as HandoffDraftResponse;
}

export async function launchSessionHandoff(
  sessionId: string,
  payload: HandoffRequest & {
    goal?: string;
    draft_markdown?: string;
    effort?: string;
    pinned_skills?: string[];
    touched_files?: string[];
    open_questions?: string[];
  },
  token?: string,
  csrf?: string,
): Promise<UnifiedSessionRecord> {
  const headers = new Headers({ "Content-Type": "application/json" });
  if (token) headers.set("Authorization", `Bearer ${token}`);
  if (csrf) headers.set("X-OAP-CSRF", csrf);
  const goal = (payload.goal || payload.summary || "Continue session").trim();
  const draftMD = (payload.draft_markdown || payload.summary || goal).trim();
  const resp = await fetch(`/api/v1/sessions/${encodeURIComponent(sessionId)}/handoff/launch`, {
    method: "POST",
    credentials: "same-origin",
    headers,
    body: JSON.stringify({
      goal,
      summary: payload.summary,
      draft_markdown: draftMD,
      harness: payload.harness,
      model: payload.model,
      effort: payload.effort,
      trust_mode: payload.trust_mode,
      pinned_skills: payload.pinned_skills,
      touched_files: payload.touched_files,
      open_questions: payload.open_questions,
    }),
  });
  if (resp.status === 404 || resp.status === 405) {
    return handoffSession(sessionId, payload, token, csrf);
  }
  const raw = await resp.text();
  if (!resp.ok) {
    throw new Error(`HTTP ${resp.status}: ${raw}`);
  }
  const parsed = JSON.parse(raw) as
    | UnifiedSessionRecord
    | { session?: UnifiedSessionRecord; session_id?: string };
  if ("session" in parsed && parsed.session && parsed.session.id) {
    return parsed.session;
  }
  return parsed as UnifiedSessionRecord;
}
