import { Show, createEffect, createMemo, createSignal, flush, onSettled, untrack } from "solid-js";
import {
  emptyApprovalKeyMap,
  lookupApprovalShortcut,
  reconcileApprovalKeyMap,
  type ApprovalKeyMapState,
} from "./approvalBindings";
import {
  attachBaroReport,
  createArtifactComment,
  createSession,
  createSessionArtifact,
  createSessionComment,
  deleteSchedule,
  deleteSessionComment,
  draftSessionHandoff,
  fanOutSessions,
  fetchHealth,
  fetchRoutingOptions,
  fetchRoutingStatus,
  fetchSystemStatus,
  getAuthMe,
  getBenchVariantDiff,
  getSessionArtifact,
  getSessionDetail,
  getSessionDiff,
  interruptSession,
  launchSessionHandoff,
  listBenchmarks,
  listPushSubscriptions,
  listRunsPage,
  listSchedules,
  listSessionArtifacts,
  listSessionEvents,
  listSessionPortals,
  listSessions,
  listWorkers,
  logoutSession,
  mutateQueuedTurn,
  publishSession,
  resolveGate,
  resolveSessionPermission,
  resolveSessionSecret,
  respondSessionPrompt,
  restackSession,
  sendSessionTurn,
  setScheduleEnabled,
  setWorkerDraining,
  streamGlobalEvents,
  streamSessionEvents,
  subscribePush,
  unsubscribePush,
  updateSessionArtifactCAS,
  updateSessionConfig,
  updateSessionTriage,
  upsertSchedule,
  type ArtifactCommentRecord,
  type ArtifactConflictResponse,
  type ArtifactKind,
  type AuthMeRecord,
  type BaroIncidentSummaryRecord,
  type BenchReportRecord,
  type ComposerContextChip,
  type CreateSessionRequest,
  type DiffScope,
  type FanOutSessionArmRequest,
  type GlobalSSEEvent,
  type HandoffDraftResponse,
  type HandoffRequest,
  type HealthRecord,
  type PortalServiceViewRecord,
  type PushSubscriptionsResponse,
  type RestackResultRecord,
  type RoutingOptionsResponse,
  type RoutingStatusResponse,
  type RunEventRecord,
  type RunRecord,
  type ScheduleRecord,
  type SessionArtifactRecord,
  type SessionConfigUpdateRequest,
  type SessionDetailResponse,
  type SessionDiffResponse,
  type SystemCompanionStatusRecord,
  type TriageBucket,
  type UnifiedSessionRecord,
  type UpsertScheduleRequest,
  type WorkerRecord,
} from "./api";
import { ArtifactsWorkspace } from "./components/ArtifactsWorkspace";
import { CommandPalette, type PaletteActionItem } from "./components/CommandPalette";
import { DiffWorkspace } from "./components/DiffWorkspace";
import { MobileTabBar, type MobilePane } from "./components/MobileTabBar";
import { BaroAttachModal, HandoffModal, NewSessionModal } from "./components/Modals";
import { PortalsWorkspace } from "./components/PortalsWorkspace";
import {
  AuthSection,
  BenchmarksSection,
  FleetSection,
  PairingSection,
} from "./components/SecondaryViews";
import { SessionHeader } from "./components/SessionHeader";
import { SessionRail } from "./components/SessionRail";
import { ThreadPane } from "./components/ThreadPane";
import {
  TopBar,
  type PrimarySection,
  type TabletMainPane,
  type ThemeChoice,
} from "./components/TopBar";
import {
  extractAndStripPairInviteFromLocation,
  loadPairWasm,
  type FragmentExtractResult,
  type PairWasmLoadResult,
} from "./pair";
import { computeSnoozeUntilISO, readVisitedMap, writeVisitedMap } from "./store/attention";
import { CockpitDraftStore, EMPTY_DRAFT, type SessionDraftState } from "./store/drafts";
import { SessionLRUCache } from "./store/sessionCache";

const TOKEN_STORAGE_KEY = "oap_control_token";
const THEME_STORAGE_KEY = "oap_cockpit_theme";
const LAYOUT_STORAGE_KEY = "oap_cockpit_layout";
const SSE_BATCH_MS = 10;
const FOREGROUND_RESYNC_THRESHOLD_MS = 15_000;

type RailSizePreset = "compact" | "default" | "wide";

const EMPTY_COUNTS: Record<TriageBucket, number> = {
  needs_approval: 0,
  working: 0,
  verified: 0,
  snoozed: 0,
  archived: 0,
};

function readInitialToken(): string {
  try {
    return window.sessionStorage.getItem(TOKEN_STORAGE_KEY) ?? "";
  } catch {
    return "";
  }
}

function readInitialTheme(): ThemeChoice {
  try {
    const raw = window.localStorage.getItem(THEME_STORAGE_KEY);
    if (raw === "light" || raw === "dark" || raw === "system") {
      return raw;
    }
  } catch {
    // Ignore storage restriction.
  }
  return "system";
}

function readInitialRailSize(): RailSizePreset {
  try {
    const raw = window.localStorage.getItem(LAYOUT_STORAGE_KEY);
    if (raw === "compact" || raw === "default" || raw === "wide") {
      return raw;
    }
  } catch {
    // Ignore storage restriction.
  }
  return "default";
}

function parseInitialRouteSessionId(): string {
  try {
    const path = window.location.pathname;
    if (path.startsWith("/sessions/")) {
      return decodeURIComponent(path.slice("/sessions/".length));
    }
    if (path.startsWith("/runs/")) {
      return decodeURIComponent(path.slice("/runs/".length));
    }
  } catch {
    // Ignore malformed pathname.
  }
  return "";
}

function reconcileByKey<T>(prev: T[], next: T[], keyOf: (item: T) => string): T[] {
  if (prev.length === 0) {
    return next;
  }
  const prevByKey = new Map<string, { item: T; raw: string }>();
  for (const p of prev) {
    prevByKey.set(keyOf(p), { item: p, raw: JSON.stringify(p) });
  }
  let changed = prev.length !== next.length;
  const out = next.map((item, idx) => {
    const key = keyOf(item);
    const hit = prevByKey.get(key);
    if (hit && hit.raw === JSON.stringify(item)) {
      if (prev[idx] !== hit.item) {
        changed = true;
      }
      return hit.item;
    }
    changed = true;
    return item;
  });
  return changed ? out : prev;
}

function reconcileSessionDetail(
  prev: SessionDetailResponse | null,
  next: SessionDetailResponse,
): SessionDetailResponse {
  if (!prev || prev.session.id !== next.session.id) {
    return next;
  }
  return {
    ...next,
    permissions: reconcileByKey(prev.permissions, next.permissions, (p) => p.id),
    secret_prompts: reconcileByKey(prev.secret_prompts, next.secret_prompts, (s) => s.id),
    human_prompts: reconcileByKey(prev.human_prompts ?? [], next.human_prompts ?? [], (p) => p.id),
    gates: reconcileByKey(prev.gates, next.gates, (g) => g.id),
    comments: reconcileByKey(prev.comments, next.comments, (c) => c.id),
    publications: reconcileByKey(prev.publications, next.publications, (p) => p.id),
  };
}

export interface AppProps {
  initialFragmentResult?: FragmentExtractResult;
}

export function App(props: AppProps) {
  // Synchronously strip any pairing #fragment BEFORE any fetch occurs.
  const fragmentResult: FragmentExtractResult =
    props.initialFragmentResult ?? extractAndStripPairInviteFromLocation();

  const draftStore = new CockpitDraftStore();
  const sessionCache = new SessionLRUCache(16);

  const [token, setToken] = createSignal(readInitialToken());
  const [theme, setTheme] = createSignal<ThemeChoice>(readInitialTheme());
  const [section, setSection] = createSignal<PrimarySection>("cockpit");
  const [mobilePane, setMobilePane] = createSignal<MobilePane>("thread");
  const [tabletRailOpen, setTabletRailOpen] = createSignal(false);
  const [tabletPane, setTabletPane] = createSignal<TabletMainPane>("split");
  const [railSize, setRailSize] = createSignal<RailSizePreset>(readInitialRailSize());
  const [diffViewMode, setDiffViewMode] = createSignal<"unified" | "split">("unified");
  const [rightTab, setRightTab] = createSignal<"diff" | "artifacts" | "portals">("diff");
  const [artifacts, setArtifacts] = createSignal<SessionArtifactRecord[]>([]);
  const [artifactCommentsById, setArtifactCommentsById] = createSignal<
    Record<string, ArtifactCommentRecord[]>
  >({});
  const [portalServices, setPortalServices] = createSignal<PortalServiceViewRecord[]>([]);
  const [portalsConfigPresent, setPortalsConfigPresent] = createSignal(false);
  const [portalsError, setPortalsError] = createSignal("");
  const [contextChipsBySession, setContextChipsBySession] = createSignal<
    Record<string, ComposerContextChip[]>
  >({});

  const [auth, setAuth] = createSignal<AuthMeRecord | null>(null);
  const [health, setHealth] = createSignal<HealthRecord | null>(null);
  const [systemStatus, setSystemStatus] = createSignal<SystemCompanionStatusRecord | null>(null);
  const [routingStatus, setRoutingStatus] = createSignal<RoutingStatusResponse | null>(null);
  const [routingOptions, setRoutingOptions] = createSignal<RoutingOptionsResponse | null>(null);

  const [sessions, setSessions] = createSignal<UnifiedSessionRecord[]>([]);
  const [counts, setCounts] = createSignal<Record<TriageBucket, number>>({ ...EMPTY_COUNTS });
  const [searchQuery, setSearchQuery] = createSignal("");
  const [selectedSessionId, setSelectedSessionId] = createSignal(parseInitialRouteSessionId());
  const [visitedMap, setVisitedMap] = createSignal<Record<string, string>>(readVisitedMap());
  const [detail, setDetail] = createSignal<SessionDetailResponse | null>(null);
  const [events, setEvents] = createSignal<RunEventRecord[]>([]);
  const [diffScope, setDiffScope] = createSignal<DiffScope>("turn");
  const [diffData, setDiffData] = createSignal<SessionDiffResponse | null>(null);
  const [diffBlocked, setDiffBlocked] = createSignal(false);
  const [draftRev, setDraftRev] = createSignal(0);
  const [gateNotes, setGateNotes] = createSignal<Record<string, string>>({});

  const approvalKeyMap = createMemo<ApprovalKeyMapState>((prev) => {
    const sid = selectedSessionId();
    const det = detail();
    const pendingPermIds = (det?.permissions ?? [])
      .filter((p) => p.decision === "pending")
      .map((p) => p.id);
    const pendingGateIds = (det?.gates ?? [])
      .filter((g) => g.decision === "pending")
      .map((g) => g.id);
    return reconcileApprovalKeyMap(
      prev ?? emptyApprovalKeyMap(),
      sid,
      pendingPermIds,
      pendingGateIds,
    );
  });

  const [workers, setWorkers] = createSignal<WorkerRecord[]>([]);
  const [schedules, setSchedules] = createSignal<ScheduleRecord[]>([]);
  const [legacyRuns, setLegacyRuns] = createSignal<RunRecord[]>([]);
  const [runsCursorStack, setRunsCursorStack] = createSignal<string[]>([""]);
  const [runsNextCursor, setRunsNextCursor] = createSignal("");
  const [runsHasMore, setRunsHasMore] = createSignal(false);
  const [benchmarks, setBenchmarks] = createSignal<BenchReportRecord[]>([]);
  const [benchDiffText, setBenchDiffText] = createSignal("");
  const [benchDiffLabel, setBenchDiffLabel] = createSignal("");
  const [pushSubs, setPushSubs] = createSignal<PushSubscriptionsResponse | null>(null);
  const [pairWasmState, setPairWasmState] = createSignal<PairWasmLoadResult | null>(null);

  const [staleOffline, setStaleOffline] = createSignal(false);
  const [globalStreamDisconnected, setGlobalStreamDisconnected] = createSignal(false);
  const [sessionStreamDisconnected, setSessionStreamDisconnected] = createSignal(false);
  const streamDisconnected = () => globalStreamDisconnected() || sessionStreamDisconnected();
  const [streamGen, setStreamGen] = createSignal(0);
  const [lastSyncedAt, setLastSyncedAt] = createSignal<string>("");
  const [notice, setNotice] = createSignal("");
  const [errorMsg, setErrorMsg] = createSignal("");
  const [busy, setBusy] = createSignal(false);

  const [newSessionOpen, setNewSessionOpen] = createSignal(false);
  const [newSessionInitialRepo, setNewSessionInitialRepo] = createSignal("");
  const [handoffOpen, setHandoffOpen] = createSignal(false);
  const [baroOpen, setBaroOpen] = createSignal(false);
  const [paletteOpen, setPaletteOpen] = createSignal(false);
  const [routingPickerOpen, setRoutingPickerOpen] = createSignal(false);
  const [showJumpHints, setShowJumpHints] = createSignal(false);
  const [sessionsLoaded, setSessionsLoaded] = createSignal(false);
  const [pendingDeepLinks, setPendingDeepLinks] = createSignal<
    Array<
      | { kind: "new-session"; dir?: string }
      | { kind: "open-session"; id: string }
      | { kind: "next-approval" }
    >
  >([]);

  let lastSSEActivityAt = Date.now();
  let globalResyncTimer: ReturnType<typeof setTimeout> | undefined;
  let pendingListRefresh = false;
  let pendingActiveRefreshSid = "";
  let refreshCtrl: AbortController | null = null;
  let listRefreshCtrl: AbortController | null = null;
  let sessionRefreshCtrl: AbortController | null = null;
  let scopeDiffCtrl: AbortController | null = null;
  let artifactsRefreshCtrl: AbortController | null = null;
  let portalsRefreshCtrl: AbortController | null = null;
  let sessionRefreshGen = 0;
  let artifactsRefreshGen = 0;
  let portalsRefreshGen = 0;
  let authGen = 0;
  let jumpHintTimer: ReturnType<typeof setTimeout> | undefined;

  const canMutate = createMemo(() => {
    const a = auth();
    if (!a?.authenticated) {
      return false;
    }
    return a.role !== "viewer";
  });

  const activeSession = createMemo<UnifiedSessionRecord | null>(() => {
    const d = detail();
    if (d && d.session.id === selectedSessionId()) {
      return d.session;
    }
    return sessions().find((s) => s.id === selectedSessionId()) ?? null;
  });

  const currentDraft = createMemo<SessionDraftState>(() => {
    // Track draftRev so external storage/tab edits reactively update the active draft.
    void draftRev();
    const sid = selectedSessionId();
    return sid ? draftStore.get(sid) : { ...EMPTY_DRAFT };
  });

  const promptHistory = createMemo<string[]>(() => {
    void draftRev();
    const sid = selectedSessionId();
    return sid ? draftStore.getHistory(sid) : [];
  });

  const orderedRailSessions = createMemo<UnifiedSessionRecord[]>(() => {
    const order: TriageBucket[] = ["needs_approval", "working", "verified", "snoozed", "archived"];
    const q = searchQuery().trim().toLowerCase();
    const out: UnifiedSessionRecord[] = [];
    for (const bucket of order) {
      for (const s of sessions()) {
        if (s.triage_bucket !== bucket) continue;
        if (q) {
          const hay =
            `${s.id} ${s.repo} ${s.harness} ${s.harness_alias ?? ""} ${s.model ?? ""} ${s.summary ?? ""} ${(s.pinned_skills ?? []).join(" ")}`.toLowerCase();
          if (!hay.includes(q)) continue;
        }
        out.push(s);
      }
    }
    return out;
  });

  const needsApprovalSessions = createMemo(() =>
    sessions().filter((s) => s.triage_bucket === "needs_approval"),
  );

  const nextApprovalSession = createMemo<UnifiedSessionRecord | null>(() => {
    const curId = selectedSessionId();
    return needsApprovalSessions().find((s) => s.id !== curId) ?? null;
  });

  const currentCsrf = (): string | undefined => auth()?.csrf_token;
  const currentBearer = (overrideToken?: string): string | undefined => {
    const raw = overrideToken !== undefined ? overrideToken : token();
    return raw.trim() || undefined;
  };

  const markSessionVisited = (sessionId: string): void => {
    if (!sessionId) return;
    setVisitedMap((prev) => {
      const next = { ...prev, [sessionId]: new Date().toISOString() };
      writeVisitedMap(next);
      return next;
    });
  };

  const applyThemeAttribute = (choice: ThemeChoice): void => {
    if (typeof document === "undefined") {
      return;
    }
    if (choice === "system") {
      document.documentElement.removeAttribute("data-theme");
    } else {
      document.documentElement.setAttribute("data-theme", choice);
    }
  };

  createEffect(
    () => theme(),
    (choice) => {
      applyThemeAttribute(choice);
      try {
        window.localStorage.setItem(THEME_STORAGE_KEY, choice);
      } catch {
        // Ignore storage error.
      }
    },
  );

  const cycleTheme = (): void => {
    setTheme((prev) => (prev === "system" ? "dark" : prev === "dark" ? "light" : "system"));
  };

  const cycleRailSize = (): void => {
    setRailSize((prev) => {
      const next: RailSizePreset =
        prev === "compact" ? "default" : prev === "default" ? "wide" : "compact";
      try {
        window.localStorage.setItem(LAYOUT_STORAGE_KEY, next);
      } catch {
        // Ignore storage error.
      }
      return next;
    });
  };

  const syncAttachedCommentsFromDetail = (sessionId: string, det: SessionDetailResponse): void => {
    const draft = draftStore.get(sessionId);
    const detached = new Set(draft.detachedCommentIds);
    const unconsumed = det.comments
      .filter((c) => !c.consumed_by_entry_id && !detached.has(c.id))
      .map((c) => c.id);
    if (JSON.stringify(unconsumed) !== JSON.stringify(draft.attachedCommentIds)) {
      draftStore.patch(sessionId, { attachedCommentIds: unconsumed });
    }
  };

  const refreshSelectedSession = async (
    sessionId: string,
    scope: DiffScope,
    overrideToken?: string,
  ): Promise<void> => {
    if (!sessionId) {
      return;
    }
    // Abort any older in-flight session or scope diff refresh and stamp a monotonic generation so
    // slow out-of-order responses can never resurrect resolved approvals or leak pre-logout data.
    sessionRefreshCtrl?.abort();
    scopeDiffCtrl?.abort();
    const ctrl = new AbortController();
    sessionRefreshCtrl = ctrl;
    const gen = ++sessionRefreshGen;
    const reqAuthGen = authGen;
    const tok = currentBearer(overrideToken);
    const cached = sessionCache.get(sessionId);
    const afterSeq = cached ? cached.lastSeq : 0;

    let det: SessionDetailResponse;
    let evList: RunEventRecord[];
    let diffOutcome: { ok: true; val: SessionDiffResponse } | { ok: false; err: unknown };
    try {
      [det, evList, diffOutcome] = await Promise.all([
        getSessionDetail(sessionId, tok, ctrl.signal),
        listSessionEvents(sessionId, afterSeq, tok, ctrl.signal),
        getSessionDiff(sessionId, scope, tok, ctrl.signal)
          .then((val) => ({ ok: true as const, val }))
          .catch((err: unknown) => ({ ok: false as const, err })),
      ]);
    } catch (err) {
      if (ctrl.signal.aborted || gen !== sessionRefreshGen) {
        return;
      }
      throw err;
    }

    if (
      ctrl.signal.aborted ||
      gen !== sessionRefreshGen ||
      reqAuthGen !== authGen ||
      selectedSessionId() !== sessionId
    ) {
      return;
    }

    const updatedCache = sessionCache.setDetail(sessionId, det);
    sessionCache.mergeEvents(sessionId, evList);

    setDetail((prev) => reconcileSessionDetail(prev, det));
    setEvents((prev) => reconcileByKey(prev, updatedCache.events, (e) => `${e.id}:${e.seq}`));
    syncAttachedCommentsFromDetail(sessionId, det);

    if (diffOutcome.ok) {
      sessionCache.setDiff(sessionId, scope, diffOutcome.val, false);
      if (diffScope() === scope) {
        setDiffBlocked(false);
        setDiffData(diffOutcome.val);
      }
    } else {
      const msg = diffOutcome.err instanceof Error ? diffOutcome.err.message : "";
      if (msg.includes("HTTP 403")) {
        sessionCache.setDiff(sessionId, scope, null, true);
        if (diffScope() === scope) {
          setDiffBlocked(true);
          setDiffData(null);
        }
      } else {
        setNotice(msg || "Diff refresh failed transiently");
      }
    }
  };

  const refreshSessionList = async (overrideToken?: string): Promise<void> => {
    const tok = currentBearer(overrideToken);
    if (!auth()?.authenticated) {
      return;
    }
    listRefreshCtrl?.abort();
    const ctrl = new AbortController();
    listRefreshCtrl = ctrl;
    const reqAuthGen = authGen;
    try {
      const sessRes = await listSessions(undefined, tok, ctrl.signal);
      if (ctrl.signal.aborted || reqAuthGen !== authGen) {
        return;
      }
      setSessions((prev) => reconcileByKey(prev, sessRes.sessions, (s) => s.id));
      setCounts(sessRes.counts);
      setStaleOffline(false);
      setLastSyncedAt(new Date().toLocaleTimeString());
    } catch {
      if (ctrl.signal.aborted || reqAuthGen !== authGen) {
        return;
      }
      setStaleOffline(true);
    }
  };

  const refreshAll = async (overrideToken?: string, overrideSessionId?: string): Promise<void> => {
    refreshCtrl?.abort();
    const ctrl = new AbortController();
    refreshCtrl = ctrl;
    const reqAuthGen = authGen;
    const tok = currentBearer(overrideToken);

    try {
      const me = await getAuthMe(tok, ctrl.signal);
      if (ctrl.signal.aborted || reqAuthGen !== authGen) {
        return;
      }
      setAuth(me);
      if (!me.authenticated) {
        setSessionsLoaded(false);
        setStaleOffline(false);
        return;
      }

      const [h, sessRes] = await Promise.all([
        fetchHealth(tok, ctrl.signal),
        listSessions(undefined, tok, ctrl.signal),
      ]);
      if (ctrl.signal.aborted || reqAuthGen !== authGen) {
        return;
      }
      setHealth(h);
      setSessions((prev) => reconcileByKey(prev, sessRes.sessions, (s) => s.id));
      setCounts(sessRes.counts);
      setSessionsLoaded(true);
      setStaleOffline(false);
      setLastSyncedAt(new Date().toLocaleTimeString());

      let targetId = overrideSessionId !== undefined ? overrideSessionId : selectedSessionId();
      if (!targetId && sessRes.sessions.length > 0) {
        targetId = sessRes.sessions[0].id;
        setSelectedSessionId(targetId);
        markSessionVisited(targetId);
      }
      if (targetId) {
        await refreshSelectedSession(targetId, diffScope(), overrideToken);
      }

      void Promise.allSettled([
        fetchSystemStatus(tok, ctrl.signal).then((st) => setSystemStatus(st)),
        fetchRoutingStatus(tok, ctrl.signal).then((rt) => setRoutingStatus(rt)),
        fetchRoutingOptions(tok, ctrl.signal).then((ro) => setRoutingOptions(ro)),
        listPushSubscriptions(tok, ctrl.signal).then((ps) => setPushSubs(ps)),
      ]);
    } catch (err) {
      if (ctrl.signal.aborted) {
        return;
      }
      setStaleOffline(true);
      setNotice(err instanceof Error ? err.message : "Control server unreachable");
    }
  };

  const refreshSecondaryData = async (
    sec: PrimarySection,
    overrideCursor?: string,
    overrideToken?: string,
  ): Promise<void> => {
    const tok = currentBearer(overrideToken);
    if (!auth()?.authenticated) {
      return;
    }
    try {
      if (sec === "fleet") {
        const curCursor =
          overrideCursor !== undefined
            ? overrideCursor
            : (runsCursorStack()[runsCursorStack().length - 1] ?? "");
        const [w, sc, rPage] = await Promise.all([
          listWorkers(tok),
          listSchedules(tok),
          listRunsPage({ limit: 20, cursor: curCursor || undefined }, tok),
        ]);
        setWorkers(w);
        setSchedules(sc);
        setLegacyRuns(rPage.runs);
        setRunsNextCursor(rPage.next_cursor);
        setRunsHasMore(rPage.has_more);
      } else if (sec === "benchmarks") {
        const list = await listBenchmarks(undefined, 50, tok);
        setBenchmarks(list);
      } else if (sec === "pairing") {
        const ps = await listPushSubscriptions(tok);
        setPushSubs(ps);
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Failed to load secondary view");
    }
  };

  const applyControlEventsBatch = (batchEvents: GlobalSSEEvent[]): void => {
    let needsListRefresh = false;
    let needsActiveRefresh = false;
    const curSid = untrack(() => selectedSessionId());

    for (const ev of batchEvents) {
      if (ev.counts) {
        setCounts(ev.counts);
      }
      if (
        ev.type === "serverRequest/resolved" &&
        ev.session_id &&
        ev.request_kind &&
        ev.request_id
      ) {
        const decision = ev.decision ?? "approved";
        const updatedCached = sessionCache.applyServerRequestResolved(
          ev.session_id,
          ev.request_kind,
          ev.request_id,
          decision,
        );
        if (ev.session_id === curSid) {
          if (updatedCached) {
            setDetail(updatedCached);
          } else {
            setDetail((prev) => {
              if (!prev || prev.session.id !== ev.session_id) return prev;
              if (ev.request_kind === "permission") {
                const nextPerms = prev.permissions.map((p) =>
                  p.id === ev.request_id
                    ? {
                        ...p,
                        decision: (decision === "rejected" ? "rejected" : "approved") as
                          | "approved"
                          | "rejected",
                      }
                    : p,
                );
                return {
                  ...prev,
                  permissions: nextPerms,
                  session: {
                    ...prev.session,
                    pending_approvals:
                      nextPerms.filter((p) => p.decision === "pending").length +
                      (prev.human_prompts ?? []).filter((hp) => hp.status === "pending").length,
                  },
                };
              }
              if (ev.request_kind === "secret") {
                const nextSec = prev.secret_prompts.map((s) =>
                  s.id === ev.request_id
                    ? {
                        ...s,
                        status: (decision === "cancelled" ? "cancelled" : "provided") as
                          | "provided"
                          | "cancelled",
                      }
                    : s,
                );
                return {
                  ...prev,
                  secret_prompts: nextSec,
                  session: {
                    ...prev.session,
                    pending_secrets: nextSec.filter((s) => s.status === "pending").length,
                  },
                };
              }
              if (ev.request_kind === "gate") {
                const nextGates = prev.gates.map((g) =>
                  g.id === ev.request_id
                    ? {
                        ...g,
                        decision: (decision === "rejected" ? "rejected" : "approved") as
                          | "approved"
                          | "rejected",
                      }
                    : g,
                );
                return {
                  ...prev,
                  gates: nextGates,
                  session: {
                    ...prev.session,
                    pending_gates: nextGates.filter((g) => g.decision === "pending").length,
                  },
                };
              }
              if (ev.request_kind === "human_prompt") {
                const nextPrompts = (prev.human_prompts ?? []).map((p) =>
                  p.id === ev.request_id
                    ? {
                        ...p,
                        status: (decision === "cancelled" ? "cancelled" : "resolved") as
                          | "resolved"
                          | "cancelled",
                      }
                    : p,
                );
                return {
                  ...prev,
                  human_prompts: nextPrompts,
                  session: {
                    ...prev.session,
                    pending_approvals:
                      prev.permissions.filter((p) => p.decision === "pending").length +
                      nextPrompts.filter((p) => p.status === "pending").length,
                  },
                };
              }
              return prev;
            });
          }
          needsActiveRefresh = true;
        }
        needsListRefresh = true;
      } else if (ev.type === "artifact/updated") {
        if (curSid && (!ev.session_id || ev.session_id === curSid)) {
          void refreshArtifactsForSession(curSid);
          if (ev.reason === "comment" && ev.artifact_id) {
            void handleSelectArtifact(ev.artifact_id);
          }
        }
      } else if (ev.type === "server.connected") {
        // Refresh both the session list and the active session detail/diff on every
        // server.connected handshake (including SSE reconnects) so missed events never stay stale.
        needsListRefresh = true;
        if (curSid) {
          needsActiveRefresh = true;
        }
      } else if (ev.type === "session/updated") {
        needsListRefresh = true;
        if (!ev.session_id || ev.session_id === curSid) {
          needsActiveRefresh = true;
        }
      }
    }

    setStaleOffline(false);
    setGlobalStreamDisconnected(false);
    setLastSyncedAt(new Date().toLocaleTimeString());
    flush();

    if (needsListRefresh) {
      pendingListRefresh = true;
    }
    if (needsActiveRefresh && curSid) {
      pendingActiveRefreshSid = curSid;
    }
    if (pendingListRefresh || pendingActiveRefreshSid) {
      if (globalResyncTimer !== undefined) {
        clearTimeout(globalResyncTimer);
      }
      globalResyncTimer = setTimeout(() => {
        globalResyncTimer = undefined;
        const doList = pendingListRefresh;
        const activeSid = pendingActiveRefreshSid;
        pendingListRefresh = false;
        pendingActiveRefreshSid = "";
        if (doList) {
          void refreshSessionList();
        }
        if (activeSid && selectedSessionId() === activeSid) {
          void refreshSelectedSession(activeSid, diffScope()).catch(() => {});
        }
      }, 60);
    }
  };

  const isAuthed = createMemo(() => auth()?.authenticated ?? false);
  const isTerminalLegacyRun = (sess: UnifiedSessionRecord | null): boolean =>
    sess !== null &&
    sess.kind === "run" &&
    (sess.status === "succeeded" ||
      sess.status === "failed" ||
      sess.status === "cancelled" ||
      sess.status === "blocked");

  const globalStreamKey = createMemo(() => {
    if (!isAuthed()) {
      return "";
    }
    return `${token()}\0${streamGen()}`;
  });

  // Global cockpit SSE stream (GET /api/v1/events/stream) with 10ms micro-batching & 45s keepalive watchdog.
  createEffect(
    () => globalStreamKey(),
    (key) => {
      if (!key) {
        return;
      }
      const curTok = untrack(() => token());
      let cancelled = false;
      let retryTimer: ReturnType<typeof setTimeout> | undefined;
      let flushTimer: ReturnType<typeof setTimeout> | undefined;
      let localCtrl: AbortController | null = null;
      let backoffMs = 1000;
      let pendingControl: GlobalSSEEvent[] = [];

      const enqueueControl = (ev: GlobalSSEEvent): void => {
        pendingControl.push(ev);
        if (flushTimer !== undefined) {
          return;
        }
        flushTimer = setTimeout(() => {
          flushTimer = undefined;
          const batch = pendingControl;
          pendingControl = [];
          if (!cancelled && batch.length > 0) {
            applyControlEventsBatch(batch);
          }
        }, SSE_BATCH_MS);
      };

      const connectGlobal = (): void => {
        if (cancelled) return;
        const ctrl = new AbortController();
        localCtrl = ctrl;
        let openedAt = 0;

        void (async () => {
          try {
            await streamGlobalEvents(
              curTok.trim() || undefined,
              (ev) => {
                if (cancelled) return;
                lastSSEActivityAt = Date.now();
                backoffMs = 1000;
                enqueueControl(ev);
              },
              ctrl.signal,
              () => {
                openedAt = Date.now();
                lastSSEActivityAt = Date.now();
                setStaleOffline(false);
                setGlobalStreamDisconnected(false);
              },
              () => {
                lastSSEActivityAt = Date.now();
              },
            );
            if (!cancelled && !ctrl.signal.aborted) {
              if (openedAt > 0 && Date.now() - openedAt >= 2000) {
                backoffMs = 1000;
              }
              setStaleOffline(true);
              setGlobalStreamDisconnected(true);
              const delay = backoffMs;
              backoffMs = Math.min(backoffMs * 2, 10_000);
              retryTimer = setTimeout(connectGlobal, delay);
            }
          } catch {
            if (!cancelled && !ctrl.signal.aborted) {
              setStaleOffline(true);
              setGlobalStreamDisconnected(true);
              const delay = backoffMs;
              backoffMs = Math.min(backoffMs * 2, 10_000);
              retryTimer = setTimeout(connectGlobal, delay);
            }
          }
        })();
      };

      connectGlobal();

      return () => {
        cancelled = true;
        if (retryTimer !== undefined) clearTimeout(retryTimer);
        if (flushTimer !== undefined) clearTimeout(flushTimer);
        localCtrl?.abort();
        localCtrl = null;
      };
    },
  );

  const streamKey = createMemo(() => {
    const sid = selectedSessionId();
    if (!sid || !isAuthed()) {
      return "";
    }
    if (isTerminalLegacyRun(activeSession())) {
      return "";
    }
    return `${sid}\0${token()}\0${streamGen()}`;
  });

  // Per-session SSE stream with 10ms micro-batching, 45s keepalive watchdog, and bounded backoff reconnect.
  createEffect(
    () => streamKey(),
    (key) => {
      if (!key) {
        setSessionStreamDisconnected(false);
        return;
      }
      const sid = untrack(() => selectedSessionId());
      const curTok = untrack(() => token());
      let cancelled = false;
      let retryTimer: ReturnType<typeof setTimeout> | undefined;
      let flushTimer: ReturnType<typeof setTimeout> | undefined;
      let localCtrl: AbortController | null = null;
      let backoffMs = 1000;
      let pendingEvents: RunEventRecord[] = [];

      const flushSessionEvents = (): void => {
        flushTimer = undefined;
        const batch = pendingEvents;
        pendingEvents = [];
        if (cancelled || batch.length === 0 || untrack(() => selectedSessionId()) !== sid) {
          return;
        }
        const entry = sessionCache.mergeEvents(sid, batch);
        setEvents(entry.events);
        setStaleOffline(false);
        setSessionStreamDisconnected(false);
        setLastSyncedAt(new Date().toLocaleTimeString());
        flush();
      };

      const connectStream = (): void => {
        if (cancelled) {
          return;
        }
        const ctrl = new AbortController();
        localCtrl = ctrl;
        const startAfter = untrack(() => {
          const cached = sessionCache.get(sid);
          if (cached && cached.lastSeq > 0) {
            return cached.lastSeq;
          }
          return events().reduce((max, e) => (e.run_id === sid && e.seq > max ? e.seq : max), 0);
        });
        let openedAt = 0;
        let receivedEvent = false;

        void (async () => {
          try {
            await streamSessionEvents(
              sid,
              startAfter,
              curTok.trim() || undefined,
              (ev) => {
                if (cancelled || untrack(() => selectedSessionId()) !== sid) {
                  return;
                }
                receivedEvent = true;
                lastSSEActivityAt = Date.now();
                backoffMs = 1000;
                pendingEvents.push(ev);
                if (flushTimer === undefined) {
                  flushTimer = setTimeout(flushSessionEvents, SSE_BATCH_MS);
                }
              },
              ctrl.signal,
              () => {
                openedAt = Date.now();
                lastSSEActivityAt = Date.now();
                setStaleOffline(false);
                setSessionStreamDisconnected(false);
              },
              (ctrlEv) => {
                if (!cancelled) {
                  applyControlEventsBatch([ctrlEv]);
                }
              },
              () => {
                lastSSEActivityAt = Date.now();
              },
            );
            if (!cancelled && !ctrl.signal.aborted) {
              if (untrack(() => isTerminalLegacyRun(activeSession()))) {
                setSessionStreamDisconnected(false);
                return;
              }
              if (receivedEvent || (openedAt > 0 && Date.now() - openedAt >= 2000)) {
                backoffMs = 1000;
              }
              setSessionStreamDisconnected(true);
              const delay = backoffMs;
              backoffMs = Math.min(backoffMs * 2, 10_000);
              retryTimer = setTimeout(connectStream, delay);
            }
          } catch {
            if (!cancelled && !ctrl.signal.aborted) {
              setStaleOffline(true);
              setSessionStreamDisconnected(true);
              const delay = backoffMs;
              backoffMs = Math.min(backoffMs * 2, 10_000);
              retryTimer = setTimeout(connectStream, delay);
            }
          }
        })();
      };

      connectStream();

      return () => {
        cancelled = true;
        if (retryTimer !== undefined) clearTimeout(retryTimer);
        if (flushTimer !== undefined) clearTimeout(flushTimer);
        localCtrl?.abort();
        localCtrl = null;
      };
    },
  );

  // Instant cached session switch (0ms hydration from 16-entry LRU, zero flicker, background after_seq sync).
  const selectSession = (id: string): void => {
    sessionRefreshCtrl?.abort();
    ++sessionRefreshGen;
    draftStore.flush();
    markSessionVisited(id);
    setTabletRailOpen(false);
    setRoutingPickerOpen(false);

    if (id !== selectedSessionId()) {
      const cached = sessionCache.get(id);
      if (cached) {
        setDetail(cached.detail);
        setEvents(cached.events);
        setDiffBlocked(cached.diffBlocked);
        setDiffData(cached.diffByScope[diffScope()] ?? null);
      } else {
        setDetail(null);
        setDiffData(null);
        setDiffBlocked(false);
        setEvents([]);
      }
    }

    setSelectedSessionId(id);
    setMobilePane("thread");
    try {
      window.history.replaceState(null, "", `/sessions/${encodeURIComponent(id)}`);
    } catch {
      // Ignore history restrictions in jsdom.
    }
    void refreshSelectedSession(id, diffScope()).catch(() => {
      setStaleOffline(true);
    });
  };

  const jumpToNeedsApproval = (direction: 1 | -1): void => {
    const list = needsApprovalSessions();
    if (list.length === 0) {
      setNotice("No sessions awaiting approval.");
      return;
    }
    const curIdx = list.findIndex((s) => s.id === selectedSessionId());
    const nextIdx =
      curIdx < 0
        ? direction > 0
          ? 0
          : list.length - 1
        : (curIdx + direction + list.length) % list.length;
    setSection("cockpit");
    selectSession(list[nextIdx].id);
  };

  const handleToggleInteractionMode = (): void => {
    const sess = activeSession();
    if (!sess || !canMutate()) return;
    const nextMode = sess.interaction_mode === "plan" ? "build" : "plan";
    void handleUpdateConfig({ interaction_mode: nextMode });
  };

  const handleScopeChange = (nextScope: DiffScope): void => {
    setDiffScope(nextScope);
    const reqSid = selectedSessionId();
    if (!reqSid) {
      return;
    }
    scopeDiffCtrl?.abort();
    const ctrl = new AbortController();
    scopeDiffCtrl = ctrl;
    const reqSessionGen = sessionRefreshGen;
    const reqAuthGen = authGen;
    const cachedDiff = sessionCache.get(reqSid)?.diffByScope[nextScope];
    if (cachedDiff) {
      setDiffBlocked(false);
      setDiffData(cachedDiff);
    }
    void getSessionDiff(reqSid, nextScope, currentBearer(), ctrl.signal)
      .then((d) => {
        if (
          ctrl.signal.aborted ||
          reqAuthGen !== authGen ||
          reqSessionGen !== sessionRefreshGen ||
          selectedSessionId() !== reqSid
        ) {
          return;
        }
        sessionCache.setDiff(reqSid, nextScope, d, false);
        if (diffScope() === nextScope) {
          setDiffBlocked(false);
          setDiffData(d);
        }
      })
      .catch((err: unknown) => {
        if (
          ctrl.signal.aborted ||
          reqAuthGen !== authGen ||
          reqSessionGen !== sessionRefreshGen ||
          selectedSessionId() !== reqSid ||
          diffScope() !== nextScope
        ) {
          return;
        }
        const msg = err instanceof Error ? err.message : "";
        if (msg.includes("HTTP 403")) {
          sessionCache.setDiff(reqSid, nextScope, null, true);
          setDiffBlocked(true);
          setDiffData(null);
        } else {
          setStaleOffline(true);
        }
      });
  };

  const withMutation = async (fn: () => Promise<void>): Promise<boolean> => {
    setBusy(true);
    setErrorMsg("");
    try {
      await fn();
      return true;
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : "Operation failed");
      return false;
    } finally {
      setBusy(false);
    }
  };

  const handleCreateSession = (req: CreateSessionRequest): Promise<boolean> =>
    withMutation(async () => {
      const created = await createSession(req, currentBearer(), currentCsrf());
      setDetail(null);
      setDiffData(null);
      setDiffBlocked(false);
      setEvents([]);
      setSelectedSessionId(created.id);
      markSessionVisited(created.id);
      setSection("cockpit");
      setMobilePane("thread");
      await refreshAll(undefined, created.id);
      setNotice(`Started session ${created.id}`);
    });

  const handleSendTurn = (
    delivery: "steer" | "queue",
    content: string,
    goNextApproval: boolean,
  ): Promise<boolean> => {
    const sid = selectedSessionId();
    if (!sid) {
      return Promise.resolve(false);
    }
    const attachedIds = draftStore.get(sid).attachedCommentIds;
    const chips = contextChipsBySession()[sid] ?? [];
    const effectiveContent =
      chips.length > 0
        ? `${chips.map((c) => `[${c.kind}] ${c.detail}`).join("\n")}\n\n${content}`
        : content;
    return withMutation(async () => {
      await sendSessionTurn(
        sid,
        {
          delivery,
          content: effectiveContent,
          attach_comment_ids: attachedIds,
        },
        currentBearer(),
        currentCsrf(),
      );
      draftStore.pushHistory(sid, content);
      draftStore.patch(sid, { text: "", attachedCommentIds: [] }, true);
      if (chips.length > 0) {
        setContextChipsBySession((prev) => ({ ...prev, [sid]: [] }));
      }
      await refreshAll(undefined, sid);
      if (goNextApproval) {
        const next = nextApprovalSession();
        if (next) {
          selectSession(next.id);
        }
      }
    });
  };

  const handleUpdateConfig = (req: SessionConfigUpdateRequest): Promise<boolean> => {
    const sid = selectedSessionId();
    if (!sid) return Promise.resolve(false);
    return withMutation(async () => {
      const updated = await updateSessionConfig(sid, req, currentBearer(), currentCsrf());
      setSessions((prev) => prev.map((s) => (s.id === updated.id ? updated : s)));
      setDetail((prev) =>
        prev && prev.session.id === updated.id ? { ...prev, session: updated } : prev,
      );
      await refreshSelectedSession(sid, diffScope());
      setNotice(
        req.interaction_mode
          ? `Switched session mode to ${req.interaction_mode === "plan" ? "Plan (Read-Only)" : "Build"}`
          : `Updated session config (${updated.harness_alias || updated.harness}${updated.model ? ` · ${updated.model}` : ""}${updated.effort ? ` · ${updated.effort}` : ""})`,
      );
    });
  };

  const handleInterrupt = (): Promise<boolean> => {
    const sid = selectedSessionId();
    if (!sid) return Promise.resolve(false);
    return withMutation(async () => {
      const res = await interruptSession(sid, currentBearer(), currentCsrf());
      setNotice(
        res.status === "interrupt_requested"
          ? "Interrupt requested — waiting for active engine acknowledgement"
          : "Interrupted active turn (Esc Esc)",
      );
      await refreshSelectedSession(sid, diffScope());
    });
  };

  const handleQueueAction = (
    queueId: string,
    action: "steer" | "edit" | "cancel",
    content?: string,
  ): Promise<boolean> => {
    const sid = selectedSessionId();
    if (!sid) return Promise.resolve(false);
    return withMutation(async () => {
      const updated = await mutateQueuedTurn(
        sid,
        queueId,
        { action, content },
        currentBearer(),
        currentCsrf(),
      );
      setSessions((prev) => prev.map((s) => (s.id === updated.id ? updated : s)));
      await refreshSelectedSession(sid, diffScope());
    });
  };

  const handleFanOut = (prompt: string, arms: FanOutSessionArmRequest[]): Promise<boolean> => {
    const sess = activeSession();
    const originSid = selectedSessionId();
    const repo = sess?.repo || "local/workspace";
    return withMutation(async () => {
      const res = await fanOutSessions(
        {
          repo,
          prompt,
          interaction_mode: sess?.interaction_mode ?? "build",
          trust_mode: sess?.trust_mode ?? "native_local",
          worktree_isolate: true,
          source_session_id: sess?.id,
          arms,
        },
        currentBearer(),
        currentCsrf(),
      );
      if (originSid) {
        draftStore.pushHistory(originSid, prompt);
        draftStore.patch(originSid, { text: "" }, true);
      }
      setNotice(
        `Launched ${res.sessions.length} parallel fan-out arms linked to benchmark ${res.benchmark_id}`,
      );
      await refreshSessionList();
      if (res.sessions.length > 0) {
        selectSession(res.sessions[0].id);
      }
    });
  };

  const handleUpdateTriage = (
    bucket: "auto" | "snoozed" | "archived",
    snoozeUntil?: string,
  ): void => {
    const sid = selectedSessionId();
    if (!sid) return;
    void withMutation(async () => {
      await updateSessionTriage(
        sid,
        { bucket, snooze_until: snoozeUntil },
        currentBearer(),
        currentCsrf(),
      );
      await refreshAll(undefined, sid);
    });
  };

  const handleUpdateSkills = (skills: string[]): void => {
    const sid = selectedSessionId();
    if (!sid) return;
    void withMutation(async () => {
      await updateSessionTriage(sid, { pinned_skills: skills }, currentBearer(), currentCsrf());
      await refreshAll(undefined, sid);
    });
  };

  const handleAddComment = (payload: {
    file_path: string;
    line_start: number;
    line_end: number;
    hunk_header: string;
    body: string;
  }): Promise<boolean> => {
    const sid = selectedSessionId();
    if (!sid) return Promise.resolve(false);
    return withMutation(async () => {
      const created = await createSessionComment(
        sid,
        { ...payload, diff_scope: diffScope() },
        currentBearer(),
        currentCsrf(),
      );
      const cur = draftStore.get(sid);
      draftStore.patch(
        sid,
        {
          detachedCommentIds: cur.detachedCommentIds.filter((id) => id !== created.id),
          attachedCommentIds: cur.attachedCommentIds.includes(created.id)
            ? cur.attachedCommentIds
            : [...cur.attachedCommentIds, created.id],
        },
        true,
      );
      await refreshSelectedSession(sid, diffScope());
    });
  };

  const handleSendCommentImmediately = (payload: {
    file_path: string;
    line_start: number;
    line_end: number;
    hunk_header: string;
    body: string;
  }): Promise<boolean> => {
    const sid = selectedSessionId();
    if (!sid) return Promise.resolve(false);
    return withMutation(async () => {
      const created = await createSessionComment(
        sid,
        { ...payload, diff_scope: diffScope() },
        currentBearer(),
        currentCsrf(),
      );
      await sendSessionTurn(
        sid,
        {
          delivery: "steer",
          content: `Address review comment on ${payload.file_path}:L${payload.line_start}`,
          attach_comment_ids: [created.id],
        },
        currentBearer(),
        currentCsrf(),
      );
      await refreshSelectedSession(sid, diffScope());
      setNotice(`Sent inline review comment on ${payload.file_path}:L${payload.line_start}`);
    });
  };

  const handleDeleteComment = (commentId: string): Promise<boolean> => {
    const sid = selectedSessionId();
    if (!sid) return Promise.resolve(false);
    return withMutation(async () => {
      await deleteSessionComment(sid, commentId, currentBearer(), currentCsrf());
      const cur = draftStore.get(sid);
      draftStore.patch(
        sid,
        {
          detachedCommentIds: cur.detachedCommentIds.filter((id) => id !== commentId),
          attachedCommentIds: cur.attachedCommentIds.filter((id) => id !== commentId),
        },
        true,
      );
      await refreshSelectedSession(sid, diffScope());
    });
  };

  const handleResolvePermission = (
    permId: string,
    action: "approve" | "reject",
  ): Promise<boolean> => {
    const sid = selectedSessionId();
    if (!sid) return Promise.resolve(false);
    return withMutation(async () => {
      await resolveSessionPermission(sid, permId, action, currentBearer(), currentCsrf());
      await refreshAll(undefined, sid);
    });
  };

  const handleResolveSecret = (secretId: string, value: string | null): Promise<boolean> => {
    const sid = selectedSessionId();
    if (!sid) return Promise.resolve(false);
    return withMutation(async () => {
      await resolveSessionSecret(
        sid,
        secretId,
        value === null ? { action: "cancel" } : { value },
        currentBearer(),
        currentCsrf(),
      );
      setNotice(
        value === null
          ? "Secret request cancelled"
          : "Secret delivered to host memory only (not stored in transcript)",
      );
      await refreshAll(undefined, sid);
    });
  };

  const handleResolveGate = (
    gateId: string,
    action: "approve" | "reject",
    note: string,
  ): Promise<boolean> =>
    withMutation(async () => {
      await resolveGate(
        gateId,
        action,
        auth()?.subject ?? "operator",
        note,
        currentBearer(),
        currentCsrf(),
      );
      setGateNotes((prev) => {
        if (!(gateId in prev)) return prev;
        const next = { ...prev };
        delete next[gateId];
        return next;
      });
      await refreshAll();
    });

  const activeContextChips = createMemo(() => contextChipsBySession()[selectedSessionId()] ?? []);

  const attachContextChip = (chip: ComposerContextChip): void => {
    const sid = selectedSessionId();
    if (!sid) return;
    setContextChipsBySession((prev) => {
      const cur = prev[sid] ?? [];
      if (cur.some((c) => c.id === chip.id)) {
        return prev;
      }
      return { ...prev, [sid]: [...cur, chip] };
    });
    setNotice(`Attached chip: ${chip.label}`);
  };

  const removeContextChip = (chipId: string): void => {
    const sid = selectedSessionId();
    if (!sid) return;
    setContextChipsBySession((prev) => ({
      ...prev,
      [sid]: (prev[sid] ?? []).filter((c) => c.id !== chipId),
    }));
  };

  const refreshArtifactsForSession = async (sid: string, bearer?: string): Promise<void> => {
    artifactsRefreshCtrl?.abort();
    const gen = ++artifactsRefreshGen;
    const reqAuthGen = authGen;
    if (!sid) {
      setArtifacts([]);
      return;
    }
    const ctrl = new AbortController();
    artifactsRefreshCtrl = ctrl;
    try {
      const tok = bearer !== undefined ? bearer : untrack(() => currentBearer());
      const list = await listSessionArtifacts(sid, tok, ctrl.signal);
      if (
        ctrl.signal.aborted ||
        gen !== artifactsRefreshGen ||
        reqAuthGen !== authGen ||
        untrack(() => selectedSessionId()) !== sid
      ) {
        return;
      }
      setArtifacts(list);
    } catch {
      // Ignore aborted or transient artifact refresh failures.
    }
  };

  const refreshPortalsForSession = async (sid: string, bearer?: string): Promise<void> => {
    portalsRefreshCtrl?.abort();
    const gen = ++portalsRefreshGen;
    const reqAuthGen = authGen;
    if (!sid) {
      setPortalServices([]);
      setPortalsConfigPresent(false);
      setPortalsError("");
      return;
    }
    const ctrl = new AbortController();
    portalsRefreshCtrl = ctrl;
    try {
      const tok = bearer !== undefined ? bearer : untrack(() => currentBearer());
      const res = await listSessionPortals(sid, tok, ctrl.signal);
      if (
        ctrl.signal.aborted ||
        gen !== portalsRefreshGen ||
        reqAuthGen !== authGen ||
        untrack(() => selectedSessionId()) !== sid
      ) {
        return;
      }
      setPortalServices(res.services ?? []);
      setPortalsConfigPresent(Boolean(res.config_file));
      setPortalsError("");
    } catch (err) {
      if (
        ctrl.signal.aborted ||
        gen !== portalsRefreshGen ||
        reqAuthGen !== authGen ||
        untrack(() => selectedSessionId()) !== sid
      ) {
        return;
      }
      setPortalServices([]);
      setPortalsError(err instanceof Error ? err.message : "Failed to load preview portals");
    }
  };

  // Primitive memo key ensures Solid 2.0 createEffect ONLY re-runs when session, auth status, or
  // bearer token actually changes — never wiping unsaved artifact drafts or portal iframes on refreshAll().
  const workspaceLoadKey = createMemo(() =>
    isAuthed() && selectedSessionId() ? `${selectedSessionId()}\0${currentBearer() ?? ""}` : "",
  );

  createEffect(
    () => workspaceLoadKey(),
    (key) => {
      artifactsRefreshCtrl?.abort();
      portalsRefreshCtrl?.abort();
      ++artifactsRefreshGen;
      ++portalsRefreshGen;
      setArtifacts([]);
      setArtifactCommentsById({});
      setPortalServices([]);
      setPortalsConfigPresent(false);
      setPortalsError("");
      if (!key) {
        return;
      }
      const sid = untrack(() => selectedSessionId());
      const bearer = untrack(() => currentBearer());
      void refreshArtifactsForSession(sid, bearer);
      void refreshPortalsForSession(sid, bearer);
      return () => {
        artifactsRefreshCtrl?.abort();
        portalsRefreshCtrl?.abort();
      };
    },
  );

  const handleRespondHumanPrompt = (
    promptId: string,
    payload: {
      action?: "respond" | "cancel";
      selected?: string[];
      other_text?: string;
      values?: Record<string, string>;
    },
  ): Promise<boolean> => {
    const sid = selectedSessionId();
    if (!sid) return Promise.resolve(false);
    return withMutation(async () => {
      await respondSessionPrompt(sid, promptId, payload, currentBearer(), currentCsrf());
      await refreshAll(undefined, sid);
      setNotice("Submitted human prompt response");
    });
  };

  const handleSelectArtifact = async (artifactId: string): Promise<void> => {
    const sid = selectedSessionId();
    if (!sid || !artifactId) return;
    const reqAuthGen = authGen;
    try {
      const res = await getSessionArtifact(sid, artifactId, currentBearer());
      if (reqAuthGen !== authGen || untrack(() => selectedSessionId()) !== sid) {
        return;
      }
      setArtifactCommentsById((prev) => ({ ...prev, [artifactId]: res.comments ?? [] }));
    } catch {
      // Ignore transient comment load error.
    }
  };

  const handleCreateArtifact = async (payload: {
    title: string;
    kind: ArtifactKind;
    content: string;
  }): Promise<SessionArtifactRecord | null> => {
    const sid = selectedSessionId();
    if (!sid) return null;
    let created: SessionArtifactRecord | null = null;
    await withMutation(async () => {
      created = await createSessionArtifact(sid, payload, currentBearer(), currentCsrf());
      await refreshArtifactsForSession(sid);
      setNotice(`Created artifact "${created.title}"`);
    });
    return created;
  };

  const handleSaveArtifactCAS = async (
    artifactId: string,
    payload: { title?: string; content: string; expected_revision: number },
  ): Promise<
    | { ok: true; artifact: SessionArtifactRecord }
    | { ok: false; conflict: ArtifactConflictResponse }
    | null
  > => {
    const sid = selectedSessionId();
    if (!sid) return null;
    let out:
      | { ok: true; artifact: SessionArtifactRecord }
      | { ok: false; conflict: ArtifactConflictResponse }
      | null = null;
    await withMutation(async () => {
      out = await updateSessionArtifactCAS(
        sid,
        artifactId,
        payload,
        currentBearer(),
        currentCsrf(),
      );
      await refreshArtifactsForSession(sid);
    });
    return out;
  };

  const handleAddArtifactComment = (
    artifactId: string,
    payload: { start_line: number; end_line: number; quote: string; body: string },
  ): Promise<boolean> => {
    const sid = selectedSessionId();
    if (!sid) return Promise.resolve(false);
    return withMutation(async () => {
      await createArtifactComment(sid, artifactId, payload, currentBearer(), currentCsrf());
      await handleSelectArtifact(artifactId);
      setNotice("Added artifact selection comment");
    });
  };

  const handleDraftHandoff = (req: {
    harness: string;
    model?: string;
    goal?: string;
  }): Promise<HandoffDraftResponse | null> => {
    const sid = selectedSessionId();
    if (!sid) return Promise.resolve(null);
    return draftSessionHandoff(sid, req, currentBearer(), currentCsrf());
  };

  const handleHandoff = (
    req: HandoffRequest & {
      goal?: string;
      draft_markdown?: string;
      pinned_skills?: string[];
    },
  ): Promise<boolean> => {
    const sid = selectedSessionId();
    if (!sid) return Promise.resolve(false);
    return withMutation(async () => {
      const child = await launchSessionHandoff(sid, req, currentBearer(), currentCsrf());
      setDetail(null);
      setDiffData(null);
      setDiffBlocked(false);
      setEvents([]);
      setSelectedSessionId(child.id);
      markSessionVisited(child.id);
      await refreshAll(undefined, child.id);
      setNotice(
        `Handed off to child session ${child.id} (${child.harness_alias || child.harness})`,
      );
    });
  };

  const handlePublish = (): Promise<boolean> => {
    const sid = selectedSessionId();
    const curDiff = diffData();
    if (!sid || diffBlocked() || !curDiff || curDiff.session_id !== sid) {
      return Promise.resolve(false);
    }
    return withMutation(async () => {
      const pub = await publishSession(
        sid,
        { base_branch: "main", draft: true },
        currentBearer(),
        currentCsrf(),
      );
      setNotice(`Prepared publication ${pub.id} (${pub.head_branch} → ${pub.base_branch})`);
      await refreshSelectedSession(sid, diffScope());
    });
  };

  const handleRestack = async (): Promise<RestackResultRecord | null> => {
    const sid = selectedSessionId();
    if (!sid) return null;
    let out: RestackResultRecord | null = null;
    await withMutation(async () => {
      out = await restackSession(sid, undefined, currentBearer(), currentCsrf());
      setNotice(out.message);
      await refreshSelectedSession(sid, diffScope());
    });
    return out;
  };

  const handleAttachBaro = (report: BaroIncidentSummaryRecord): Promise<boolean> => {
    const sid = selectedSessionId();
    if (!sid) return Promise.resolve(false);
    return withMutation(async () => {
      await attachBaroReport(sid, report, currentBearer(), currentCsrf());
      setNotice("Attached redacted Baro incident report");
      await refreshAll(undefined, sid);
    });
  };

  const clearAuthenticatedState = (): void => {
    refreshCtrl?.abort();
    listRefreshCtrl?.abort();
    sessionRefreshCtrl?.abort();
    scopeDiffCtrl?.abort();
    artifactsRefreshCtrl?.abort();
    portalsRefreshCtrl?.abort();
    if (globalResyncTimer !== undefined) {
      clearTimeout(globalResyncTimer);
      globalResyncTimer = undefined;
    }
    pendingListRefresh = false;
    pendingActiveRefreshSid = "";
    ++sessionRefreshGen;
    ++artifactsRefreshGen;
    ++portalsRefreshGen;
    ++authGen;
    sessionCache.clear();
    setAuth(null);
    setSessionsLoaded(false);
    setHealth(null);
    setSystemStatus(null);
    setRoutingStatus(null);
    setRoutingOptions(null);
    setSelectedSessionId("");
    setSessions([]);
    setCounts({ ...EMPTY_COUNTS });
    setDetail(null);
    setEvents([]);
    setDiffData(null);
    setGateNotes({});
    setDiffBlocked(false);
    setArtifacts([]);
    setArtifactCommentsById({});
    setPortalServices([]);
    setPortalsConfigPresent(false);
    setPortalsError("");
    setContextChipsBySession({});
    setWorkers([]);
    setSchedules([]);
    setLegacyRuns([]);
    setRunsCursorStack([""]);
    setRunsNextCursor("");
    setRunsHasMore(false);
    setBenchmarks([]);
    setBenchDiffText("");
    setBenchDiffLabel("");
    setPushSubs(null);
    setRoutingPickerOpen(false);
    setPaletteOpen(false);
    setNewSessionOpen(false);
    setHandoffOpen(false);
    setBaroOpen(false);
    setSection("cockpit");
  };

  const handleSaveToken = (nextToken: string): void => {
    clearAuthenticatedState();
    setToken(nextToken);
    try {
      if (nextToken) {
        window.sessionStorage.setItem(TOKEN_STORAGE_KEY, nextToken);
      } else {
        window.sessionStorage.removeItem(TOKEN_STORAGE_KEY);
      }
    } catch {
      // Ignore storage error.
    }
    void refreshAll(nextToken);
  };

  const handleLogout = (): void => {
    void withMutation(async () => {
      await logoutSession(currentCsrf(), currentBearer());
      clearAuthenticatedState();
      setToken("");
      try {
        window.sessionStorage.removeItem(TOKEN_STORAGE_KEY);
      } catch {
        // Ignore storage error.
      }
      await refreshAll("");
    });
  };

  const handleSelectSection = (next: PrimarySection): void => {
    setSection(next);
    if (next !== "cockpit") {
      void refreshSecondaryData(next);
    }
  };

  const handleMobileSelect = (pane: MobilePane): void => {
    setMobilePane(pane);
    if (pane === "more") {
      const targetSec: PrimarySection = section() === "cockpit" ? "fleet" : section();
      setSection(targetSec);
      void refreshSecondaryData(targetSec);
    } else {
      setSection("cockpit");
    }
  };

  const paletteActions = createMemo<PaletteActionItem[]>(() => {
    const hasSess = activeSession() !== null;
    return [
      {
        id: "action:new-session",
        label: "New Session",
        group: "Actions",
        shortcut: "⌘N",
        disabled: !canMutate(),
        onSelect: () => setNewSessionOpen(true),
      },
      {
        id: "action:next-approval",
        label: "Jump to Next Needs Approval",
        group: "Actions",
        shortcut: "Alt+Shift+↓",
        onSelect: () => jumpToNeedsApproval(1),
      },
      {
        id: "action:routing-picker",
        label: "Model / Harness / Effort / Pace Selector",
        group: "Actions",
        shortcut: "Ctrl+S",
        disabled: !hasSess,
        onSelect: () => {
          setSection("cockpit");
          setRoutingPickerOpen(true);
        },
      },
      {
        id: "action:toggle-mode",
        label: "Toggle Plan / Build Mode",
        group: "Actions",
        shortcut: "Shift+Tab",
        disabled: !hasSess || !canMutate(),
        onSelect: () => handleToggleInteractionMode(),
      },
      {
        id: "action:handoff",
        label: "Curated /handoff",
        group: "Actions",
        disabled: !hasSess || !canMutate(),
        onSelect: () => setHandoffOpen(true),
      },
      {
        id: "action:restack",
        label: "Restack Branch Commits (Host-Verified)",
        group: "Actions",
        disabled: !hasSess || !canMutate(),
        onSelect: () => void handleRestack(),
      },
      {
        id: "action:publish",
        label: "Publish Verified Diff",
        group: "Actions",
        disabled: !hasSess || !canMutate() || diffBlocked(),
        onSelect: () => void handlePublish(),
      },
      {
        id: "action:snooze-1h",
        label: "Snooze Session (1 hour)",
        group: "Actions",
        disabled: !hasSess || !canMutate(),
        onSelect: () => handleUpdateTriage("snoozed", computeSnoozeUntilISO("1h")),
      },
      {
        id: "action:snooze-tomorrow",
        label: "Snooze Session (Tomorrow 9:00)",
        group: "Actions",
        disabled: !hasSess || !canMutate(),
        onSelect: () => handleUpdateTriage("snoozed", computeSnoozeUntilISO("tomorrow")),
      },
      {
        id: "action:snooze-needed",
        label: "Snooze Session (Until needed)",
        group: "Actions",
        disabled: !hasSess || !canMutate(),
        onSelect: () => handleUpdateTriage("snoozed", computeSnoozeUntilISO("until_needed")),
      },
      {
        id: "action:archive",
        label: "Archive Session",
        group: "Actions",
        disabled: !hasSess || !canMutate(),
        onSelect: () => handleUpdateTriage("archived"),
      },
      {
        id: "action:toggle-diff-view",
        label: `Toggle Diff Mode (${diffViewMode() === "unified" ? "Unified → Split" : "Split → Unified"})`,
        group: "Actions",
        shortcut: "v",
        onSelect: () => setDiffViewMode((m) => (m === "unified" ? "split" : "unified")),
      },
      {
        id: "action:pair",
        label: "Pair Phone / iPad (Remote PWA)",
        group: "Actions",
        onSelect: () => handleSelectSection("pairing"),
      },
      {
        id: "action:fleet",
        label: "Fleet & Schedules",
        group: "Actions",
        onSelect: () => handleSelectSection("fleet"),
      },
      {
        id: "action:benchmarks",
        label: "Benchmarks & Fan-Out Comparisons",
        group: "Actions",
        onSelect: () => handleSelectSection("benchmarks"),
      },
    ];
  });

  const applyDesktopDeepLink = (
    item:
      | { kind: "new-session"; dir?: string }
      | { kind: "open-session"; id: string }
      | { kind: "next-approval" },
  ): void => {
    if (!untrack(() => isAuthed()) || !untrack(() => sessionsLoaded())) {
      setPendingDeepLinks((prev) => [...prev, item]);
      return;
    }
    if (item.kind === "new-session") {
      if (untrack(() => canMutate())) {
        setSection("cockpit");
        if (item.dir) {
          setNewSessionInitialRepo(item.dir);
        }
        setNewSessionOpen(true);
      }
      return;
    }
    if (item.kind === "open-session") {
      setSection("cockpit");
      selectSession(item.id);
      return;
    }
    jumpToNeedsApproval(1);
  };

  createEffect(
    () => [isAuthed(), sessionsLoaded(), canMutate(), pendingDeepLinks().length] as const,
    ([authed, loaded, _canMut, pendingLen]) => {
      if (!authed || !loaded || pendingLen === 0) {
        return;
      }
      const queued = untrack(() => pendingDeepLinks());
      setPendingDeepLinks([]);
      for (const item of queued) {
        untrack(() => applyDesktopDeepLink(item));
      }
    },
  );

  // Initial load, draft store cross-tab sync, visibilitychange/online immediate SSE resync,
  // global keyboard shortcuts, and Tauri 2 desktop shell custom event listeners.
  onSettled(() => {
    void refreshAll();
    const unsubDraft = draftStore.subscribe(() => {
      setDraftRev((n) => n + 1);
    });

    // Immediate half-open SSE resync on foreground return or network reconnect (skipping backoff!).
    const triggerImmediateResync = (): void => {
      const authed = untrack(() => isAuthed());
      const coldOffline = untrack(() => auth()) === null && untrack(() => staleOffline());
      if (!authed && !coldOffline) {
        return;
      }
      const silentMs = Date.now() - lastSSEActivityAt;
      if (
        coldOffline ||
        untrack(() => staleOffline()) ||
        untrack(() => streamDisconnected()) ||
        silentMs >= FOREGROUND_RESYNC_THRESHOLD_MS
      ) {
        lastSSEActivityAt = Date.now();
        setStreamGen((n) => n + 1);
        void refreshAll();
      }
    };

    const onVisibilityChange = (): void => {
      if (document.visibilityState === "visible") {
        triggerImmediateResync();
      }
    };
    const onOnline = (): void => {
      lastSSEActivityAt = 0;
      triggerImmediateResync();
    };
    const onBeforeUnload = (): void => {
      draftStore.flush();
    };

    const onGlobalKeyDown = (ev: KeyboardEvent): void => {
      const target = ev.target as HTMLElement | null;
      const tag = target?.tagName ?? "";
      const isTextField =
        tag === "INPUT" ||
        tag === "TEXTAREA" ||
        tag === "SELECT" ||
        Boolean(target?.isContentEditable);

      // Show Mod+1..9 jump badges when holding Cmd/Ctrl/Alt briefly.
      if (ev.key === "Meta" || ev.key === "Control" || ev.key === "Alt") {
        if (jumpHintTimer === undefined && !showJumpHints()) {
          jumpHintTimer = setTimeout(() => {
            jumpHintTimer = undefined;
            setShowJumpHints(true);
          }, 180);
        }
      }

      const anyModalOpen = newSessionOpen() || handoffOpen() || baroOpen();

      // Cmd/Ctrl+K -> Universal Command Palette (blocked while another modal dialog owns focus).
      if ((ev.metaKey || ev.ctrlKey) && ev.key.toLowerCase() === "k") {
        if (!ev.repeat && !anyModalOpen) {
          ev.preventDefault();
          setPaletteOpen((v) => !v);
        }
        return;
      }

      // Cmd/Ctrl+S -> Inline Model/Harness/Effort/Billing/Pace Selector.
      if ((ev.metaKey || ev.ctrlKey) && ev.key.toLowerCase() === "s") {
        if (!ev.repeat && !anyModalOpen && !paletteOpen() && activeSession()) {
          ev.preventDefault();
          setSection("cockpit");
          setRoutingPickerOpen((v) => !v);
        }
        return;
      }

      // Alt+Shift+ArrowUp / ArrowDown -> Next / Prev Needs Approval session!
      if (ev.altKey && ev.shiftKey && (ev.key === "ArrowDown" || ev.key === "ArrowUp")) {
        if (!ev.repeat && !anyModalOpen && !paletteOpen()) {
          ev.preventDefault();
          jumpToNeedsApproval(ev.key === "ArrowDown" ? 1 : -1);
        }
        return;
      }

      // Mod+1..9 or Alt+1..9 -> Instant session rail jump.
      if ((ev.metaKey || ev.ctrlKey || ev.altKey) && !ev.shiftKey && /^[1-9]$/.test(ev.key)) {
        if (ev.repeat || anyModalOpen || paletteOpen()) {
          return;
        }
        const idx = Number(ev.key) - 1;
        const targetSess = orderedRailSessions()[idx];
        if (targetSess) {
          ev.preventDefault();
          setShowJumpHints(false);
          setSection("cockpit");
          selectSession(targetSess.id);
        }
        return;
      }

      // Alt+M -> Toggle Plan / Build mode outside text inputs without hijacking WCAG Shift+Tab focus navigation.
      if (
        ev.altKey &&
        !ev.metaKey &&
        !ev.ctrlKey &&
        ev.key.toLowerCase() === "m" &&
        !ev.repeat &&
        !ev.isComposing &&
        !paletteOpen() &&
        !newSessionOpen() &&
        !handoffOpen() &&
        !baroOpen() &&
        !routingPickerOpen()
      ) {
        if (!isTextField && section() === "cockpit" && activeSession() && canMutate()) {
          ev.preventDefault();
          handleToggleInteractionMode();
        }
        return;
      }

      // Inline 1-9 quick-approve/reject ONLY when focus is explicitly inside an approval card
      // or approval queue container, ignoring held key repeats (never from document.body).
      const vw = window.innerWidth;
      const threadVisible =
        section() === "cockpit" &&
        !(vw <= 767 && mobilePane() !== "thread") &&
        !(vw >= 768 && vw <= 1080 && tabletPane() === "diff");
      const inApprovalContainer = Boolean(target?.closest?.('[data-approval-container="true"]'));
      if (
        threadVisible &&
        inApprovalContainer &&
        !isTextField &&
        !ev.repeat &&
        !ev.isComposing &&
        !ev.metaKey &&
        !ev.ctrlKey &&
        !ev.altKey &&
        !paletteOpen() &&
        !newSessionOpen() &&
        !handoffOpen() &&
        !baroOpen() &&
        !routingPickerOpen() &&
        /^[1-9]$/.test(ev.key) &&
        canMutate() &&
        !busy()
      ) {
        const det = detail();
        if (!det) return;
        const binding = lookupApprovalShortcut(approvalKeyMap(), ev.key);
        if (!binding) return;
        if (binding.kind === "permission") {
          const stillPending = det.permissions.some(
            (p) => p.id === binding.id && p.decision === "pending",
          );
          if (!stillPending) return;
          ev.preventDefault();
          void handleResolvePermission(binding.id, binding.action);
        } else {
          const stillPending = det.gates.some(
            (g) => g.id === binding.id && g.decision === "pending",
          );
          if (!stillPending) return;
          ev.preventDefault();
          void handleResolveGate(binding.id, binding.action, gateNotes()[binding.id] ?? "");
        }
      }
    };

    const clearJumpHints = (): void => {
      if (jumpHintTimer !== undefined) {
        clearTimeout(jumpHintTimer);
        jumpHintTimer = undefined;
      }
      setShowJumpHints(false);
    };

    const onGlobalKeyUp = (ev: KeyboardEvent): void => {
      if (ev.key === "Meta" || ev.key === "Control" || ev.key === "Alt") {
        clearJumpHints();
      }
    };

    // Bridge events emitted by the thin Tauri 2 native desktop shell menu/deep links.
    const onDesktopCommandPalette = (): void => {
      setPaletteOpen((v) => !v);
    };
    const onDesktopNewSession = (ev: Event): void => {
      const dir = (ev as CustomEvent<{ dir?: string }>).detail?.dir?.trim();
      applyDesktopDeepLink({ kind: "new-session", dir: dir || undefined });
    };
    const onDesktopNextApproval = (): void => applyDesktopDeepLink({ kind: "next-approval" });
    const onDesktopOpenSession = (ev: Event): void => {
      const id = (ev as CustomEvent<{ id?: string }>).detail?.id?.trim();
      if (id) {
        applyDesktopDeepLink({ kind: "open-session", id });
      }
    };

    document.addEventListener("visibilitychange", onVisibilityChange);
    window.addEventListener("online", onOnline);
    window.addEventListener("beforeunload", onBeforeUnload);
    window.addEventListener("keydown", onGlobalKeyDown);
    window.addEventListener("keyup", onGlobalKeyUp);
    window.addEventListener("blur", clearJumpHints);
    window.addEventListener("oap:command-palette", onDesktopCommandPalette);
    window.addEventListener("oap:new-session", onDesktopNewSession);
    window.addEventListener("oap:next-approval", onDesktopNextApproval);
    window.addEventListener("oap:open-session", onDesktopOpenSession);

    // Readiness handshake with the Tauri 2 desktop shell so cold-start oap:// deep links
    // queued before mount are drained deterministically instead of racing a fixed sleep.
    const tauriInvoke = (
      window as unknown as {
        __TAURI_INTERNALS__?: { invoke?: (cmd: string) => Promise<unknown> };
      }
    ).__TAURI_INTERNALS__?.invoke;
    if (typeof tauriInvoke === "function") {
      void tauriInvoke("cockpit_ready")
        .then((queued) => {
          if (!Array.isArray(queued)) return;
          for (const raw of queued) {
            const item = raw as { kind?: string; id?: string; dir?: string };
            if (item.kind === "new-session") {
              applyDesktopDeepLink({ kind: "new-session", dir: item.dir?.trim() || undefined });
            } else if (item.kind === "open-session" && item.id?.trim()) {
              applyDesktopDeepLink({ kind: "open-session", id: item.id.trim() });
            } else if (item.kind === "next-approval") {
              applyDesktopDeepLink({ kind: "next-approval" });
            }
          }
        })
        .catch(() => {});
    }

    // Lightweight companion/health refresh only every 60s (never polling listSessionEvents(sid, 0)!).
    const healthTimer = window.setInterval(() => {
      if (untrack(() => isAuthed()) && document.visibilityState === "visible") {
        const tok = currentBearer();
        void fetchHealth(tok)
          .then((h) => setHealth(h))
          .catch(() => setStaleOffline(true));
        void fetchRoutingOptions(tok)
          .then((ro) => setRoutingOptions(ro))
          .catch(() => {});
      }
    }, 60_000);

    return () => {
      unsubDraft();
      draftStore.flush();
      window.clearInterval(healthTimer);
      if (globalResyncTimer !== undefined) clearTimeout(globalResyncTimer);
      if (jumpHintTimer !== undefined) clearTimeout(jumpHintTimer);
      document.removeEventListener("visibilitychange", onVisibilityChange);
      window.removeEventListener("online", onOnline);
      window.removeEventListener("beforeunload", onBeforeUnload);
      window.removeEventListener("keydown", onGlobalKeyDown);
      window.removeEventListener("keyup", onGlobalKeyUp);
      window.removeEventListener("blur", clearJumpHints);
      window.removeEventListener("oap:command-palette", onDesktopCommandPalette);
      window.removeEventListener("oap:new-session", onDesktopNewSession);
      window.removeEventListener("oap:next-approval", onDesktopNextApproval);
      window.removeEventListener("oap:open-session", onDesktopOpenSession);
      refreshCtrl?.abort();
      listRefreshCtrl?.abort();
      sessionRefreshCtrl?.abort();
      scopeDiffCtrl?.abort();
      artifactsRefreshCtrl?.abort();
      portalsRefreshCtrl?.abort();
    };
  });

  return (
    <div class="cockpit-shell">
      <TopBar
        section={section()}
        onSelectSection={handleSelectSection}
        auth={auth()}
        health={health()}
        systemStatus={systemStatus()}
        routingStatus={routingStatus()}
        needsApprovalCount={counts().needs_approval}
        theme={theme()}
        onCycleTheme={cycleTheme}
        onLogout={handleLogout}
        onOpenNewSession={() => setNewSessionOpen(true)}
        onOpenCommandPalette={() => setPaletteOpen(true)}
        tabletRailOpen={tabletRailOpen()}
        onToggleTabletRail={() => setTabletRailOpen((v) => !v)}
        tabletPane={tabletPane()}
        onSelectTabletPane={setTabletPane}
        canMutate={canMutate()}
      />

      <Show when={staleOffline()}>
        <div class="banner banner-stale" role="status" data-testid="stale-offline-banner">
          <span>
            Stale — offline{lastSyncedAt() ? ` (last synced ${lastSyncedAt()})` : ""}. Retaining
            last known session evidence.
          </span>
          <button
            type="button"
            class="btn btn-compact"
            onClick={() => {
              setStreamGen((n) => n + 1);
              void refreshAll();
            }}
            data-testid="reconnect-btn"
          >
            Reconnect
          </button>
        </div>
      </Show>

      <Show when={!staleOffline() && streamDisconnected() && auth()?.authenticated}>
        <div class="banner banner-info" role="status">
          <span>Live event stream interrupted — retrying automatically…</span>
          <button type="button" class="btn btn-compact" onClick={() => setStreamGen((n) => n + 1)}>
            Reconnect stream
          </button>
        </div>
      </Show>

      <Show when={errorMsg()}>
        <div class="banner banner-error" role="alert" data-testid="error-banner">
          <span>{errorMsg()}</span>
          <button type="button" class="btn btn-compact" onClick={() => setErrorMsg("")}>
            Dismiss
          </button>
        </div>
      </Show>

      <Show when={notice() && !staleOffline()}>
        <div class="banner banner-info" role="status" data-testid="status-notice">
          <span>{notice()}</span>
          <button type="button" class="btn btn-compact" onClick={() => setNotice("")}>
            Dismiss
          </button>
        </div>
      </Show>

      <Show
        when={auth() && !auth()?.authenticated && section() !== "auth" && section() !== "pairing"}
      >
        <AuthSection
          auth={auth()}
          tokenValue={token()}
          onSaveToken={handleSaveToken}
          onClearToken={() => handleSaveToken("")}
          onLogout={handleLogout}
        />
      </Show>

      <Show when={section() === "cockpit" && (!auth() || auth()?.authenticated)}>
        <main
          class={`cockpit-main rail-size-${railSize()} tablet-view-${tabletPane()}`}
          data-testid="cockpit-main"
        >
          <SessionRail
            sessions={sessions()}
            counts={counts()}
            selectedId={selectedSessionId()}
            searchQuery={searchQuery()}
            visitedMap={visitedMap()}
            showJumpHints={showJumpHints()}
            tabletOpen={tabletRailOpen()}
            onSearchChange={setSearchQuery}
            onSelectSession={selectSession}
            onOpenNewSession={() => setNewSessionOpen(true)}
            canMutate={canMutate()}
            mobileVisible={mobilePane() === "sessions"}
          />

          <button
            type="button"
            class="pane-resize-handle"
            aria-label={`Resize session rail (currently ${railSize()})`}
            title="Cycle session rail width"
            onClick={cycleRailSize}
          />

          <section
            class={`thread-pane${mobilePane() === "thread" ? "" : " pane-mobile-hidden"}${tabletPane() === "diff" ? " tablet-pane-hidden" : ""}`}
            aria-label="Active session thread"
          >
            <Show
              when={activeSession()}
              fallback={
                <div class="secondary-shell">
                  <section class="section-box">
                    <h1 class="session-heading">Select or start a session</h1>
                    <p class="empty-note">
                      Pick a session from the triage rail, press <kbd class="kbd-hint">⌘K</kbd> for
                      the Command Palette, or launch a new isolated Craft session.
                    </p>
                    <Show when={canMutate()}>
                      <div class="topbar-group">
                        <button
                          type="button"
                          class="btn btn-primary"
                          onClick={() => setNewSessionOpen(true)}
                        >
                          + New Session
                        </button>
                      </div>
                    </Show>
                  </section>
                </div>
              }
            >
              {(sess) => (
                <>
                  <SessionHeader
                    session={sess()}
                    canMutate={canMutate()}
                    onUpdateTriage={handleUpdateTriage}
                    onUpdateSkills={handleUpdateSkills}
                    onToggleInteractionMode={handleToggleInteractionMode}
                    onOpenRoutingPicker={() => setRoutingPickerOpen(true)}
                    onOpenHandoff={() => setHandoffOpen(true)}
                    onOpenBaroModal={() => setBaroOpen(true)}
                  />
                  <ThreadPane
                    sessionId={selectedSessionId()}
                    session={activeSession() ?? undefined}
                    events={events()}
                    permissions={detail()?.permissions ?? []}
                    secretPrompts={detail()?.secret_prompts ?? []}
                    humanPrompts={detail()?.human_prompts ?? []}
                    gates={detail()?.gates ?? []}
                    checkpoints={detail()?.checkpoints ?? []}
                    diff={diffData()}
                    diffBlocked={diffBlocked()}
                    approvalKeyMap={approvalKeyMap()}
                    gateNotes={gateNotes()}
                    onGateNoteChange={(gateId, note) =>
                      setGateNotes((prev) => ({ ...prev, [gateId]: note }))
                    }
                    comments={detail()?.comments ?? []}
                    attachedCommentIds={currentDraft().attachedCommentIds}
                    contextChips={activeContextChips()}
                    onRemoveContextChip={removeContextChip}
                    onRespondHumanPrompt={handleRespondHumanPrompt}
                    queuedTurns={activeSession()?.queued_turns ?? []}
                    interactionMode={activeSession()?.interaction_mode ?? "build"}
                    routingOptions={routingOptions()}
                    routingPickerOpen={routingPickerOpen()}
                    onSetRoutingPickerOpen={setRoutingPickerOpen}
                    draftText={currentDraft().text}
                    deliveryMode={currentDraft().delivery}
                    promptHistory={promptHistory()}
                    onDraftChange={(text) => {
                      const sid = selectedSessionId();
                      if (sid) draftStore.patch(sid, { text });
                    }}
                    onDeliveryChange={(delivery) => {
                      const sid = selectedSessionId();
                      if (sid) draftStore.patch(sid, { delivery }, true);
                    }}
                    onToggleInteractionMode={handleToggleInteractionMode}
                    onUpdateConfig={handleUpdateConfig}
                    onInterrupt={handleInterrupt}
                    onQueueAction={handleQueueAction}
                    onFanOut={handleFanOut}
                    canMutate={canMutate()}
                    busy={busy()}
                    onToggleAttachedComment={(cid) => {
                      const sid = selectedSessionId();
                      if (!sid) return;
                      const cur = draftStore.get(sid);
                      const isAttached = cur.attachedCommentIds.includes(cid);
                      if (isAttached) {
                        draftStore.patch(
                          sid,
                          {
                            attachedCommentIds: cur.attachedCommentIds.filter((x) => x !== cid),
                            detachedCommentIds: cur.detachedCommentIds.includes(cid)
                              ? cur.detachedCommentIds
                              : [...cur.detachedCommentIds, cid],
                          },
                          true,
                        );
                      } else {
                        draftStore.patch(
                          sid,
                          {
                            detachedCommentIds: cur.detachedCommentIds.filter((x) => x !== cid),
                            attachedCommentIds: [...cur.attachedCommentIds, cid],
                          },
                          true,
                        );
                      }
                    }}
                    onSendTurn={handleSendTurn}
                    onResolvePermission={handleResolvePermission}
                    onResolveSecret={handleResolveSecret}
                    onResolveGate={handleResolveGate}
                    onOpenHandoff={() => setHandoffOpen(true)}
                    hasNextApproval={nextApprovalSession() !== null}
                  />
                </>
              )}
            </Show>
          </section>

          <div
            class={`right-workspace-shell${mobilePane() === "diff" ? "" : " pane-mobile-hidden"}${tabletPane() === "thread" ? " tablet-pane-hidden" : ""}`}
            data-testid="right-workspace-shell"
          >
            <div
              class="workspace-tab-strip"
              role="tablist"
              aria-label="Workspace tools"
              data-testid="right-workspace-tabs"
            >
              <button
                type="button"
                role="tab"
                class={`nav-tab${rightTab() === "diff" ? " active" : ""}`}
                aria-selected={rightTab() === "diff" ? "true" : "false"}
                onClick={() => setRightTab("diff")}
                data-testid="workspace-tab-diff"
              >
                Diff
              </button>
              <button
                type="button"
                role="tab"
                class={`nav-tab${rightTab() === "artifacts" ? " active" : ""}`}
                aria-selected={rightTab() === "artifacts" ? "true" : "false"}
                onClick={() => setRightTab("artifacts")}
                data-testid="workspace-tab-artifacts"
              >
                Artifacts{artifacts().length > 0 ? ` (${artifacts().length})` : ""}
              </button>
              <button
                type="button"
                role="tab"
                class={`nav-tab${rightTab() === "portals" ? " active" : ""}`}
                aria-selected={rightTab() === "portals" ? "true" : "false"}
                onClick={() => setRightTab("portals")}
                data-testid="workspace-tab-portals"
              >
                Portals{portalServices().length > 0 ? ` (${portalServices().length})` : ""}
              </button>
            </div>

            <div class="workspace-panel-slot" hidden={rightTab() !== "diff"}>
              <DiffWorkspace
                sessionId={selectedSessionId()}
                diff={diffData()}
                diffBlocked={diffBlocked()}
                scope={diffScope()}
                onScopeChange={handleScopeChange}
                comments={detail()?.comments ?? []}
                publications={detail()?.publications ?? []}
                canMutate={canMutate()}
                busy={busy()}
                onAddComment={handleAddComment}
                onSendCommentImmediately={handleSendCommentImmediately}
                onDeleteComment={handleDeleteComment}
                onPublish={handlePublish}
                onRestack={handleRestack}
                viewMode={diffViewMode()}
                onViewModeChange={setDiffViewMode}
                mobileVisible={true}
                tabletHidden={false}
              />
            </div>

            <div class="workspace-panel-slot" hidden={rightTab() !== "artifacts"}>
              <ArtifactsWorkspace
                sessionId={selectedSessionId()}
                active={section() === "cockpit" && rightTab() === "artifacts"}
                artifacts={artifacts()}
                commentsByArtifact={artifactCommentsById()}
                canMutate={canMutate()}
                busy={busy()}
                bearerToken={currentBearer()}
                onRefreshArtifacts={() => refreshArtifactsForSession(selectedSessionId())}
                onSelectArtifact={handleSelectArtifact}
                onCreateArtifact={handleCreateArtifact}
                onSaveArtifactCAS={handleSaveArtifactCAS}
                onAddArtifactComment={handleAddArtifactComment}
                onAttachComposerChip={attachContextChip}
              />
            </div>

            <div class="workspace-panel-slot" hidden={rightTab() !== "portals"}>
              <PortalsWorkspace
                sessionId={selectedSessionId()}
                active={section() === "cockpit" && rightTab() === "portals"}
                services={portalServices()}
                configPresent={portalsConfigPresent()}
                error={portalsError()}
                bearerToken={currentBearer()}
                onRefreshPortals={() => refreshPortalsForSession(selectedSessionId())}
                onAttachComposerChip={attachContextChip}
              />
            </div>
          </div>
        </main>
      </Show>

      <Show when={section() !== "cockpit"}>
        <nav
          class="mobile-secondary-nav"
          role="tablist"
          aria-label="Secondary views"
          data-testid="mobile-secondary-nav"
        >
          {(
            [
              ["fleet", "Fleet"],
              ["benchmarks", "Benchmarks"],
              ["pairing", "Pairing"],
              ["auth", "Auth"],
            ] as const
          ).map(([id, label]) => (
            <button
              type="button"
              role="tab"
              class={`nav-tab${section() === id ? " active" : ""}`}
              aria-selected={section() === id ? "true" : "false"}
              data-testid={`mobile-sec-${id}`}
              onClick={() => handleSelectSection(id)}
            >
              {label}
            </button>
          ))}
        </nav>
      </Show>

      <Show when={section() === "fleet" && (!auth() || auth()?.authenticated)}>
        <FleetSection
          workers={workers()}
          schedules={schedules()}
          runs={legacyRuns()}
          runsHasMore={runsHasMore()}
          runsHasPrev={runsCursorStack().length > 1}
          canMutate={canMutate()}
          onDrainWorker={(wid, draining) =>
            withMutation(async () => {
              await setWorkerDraining(wid, draining, currentBearer(), currentCsrf());
              await refreshSecondaryData("fleet");
            })
          }
          onUpsertSchedule={(req: UpsertScheduleRequest) =>
            withMutation(async () => {
              await upsertSchedule(req, currentBearer(), currentCsrf());
              await refreshSecondaryData("fleet");
            })
          }
          onToggleSchedule={(id, enabled) =>
            withMutation(async () => {
              await setScheduleEnabled(id, enabled, currentBearer(), currentCsrf());
              await refreshSecondaryData("fleet");
            })
          }
          onDeleteSchedule={(id) =>
            withMutation(async () => {
              await deleteSchedule(id, currentBearer(), currentCsrf());
              await refreshSecondaryData("fleet");
            })
          }
          onRunsNext={() => {
            const nextCur = runsNextCursor();
            if (!nextCur) return;
            setRunsCursorStack((prev) => [...prev, nextCur]);
            void refreshSecondaryData("fleet", nextCur);
          }}
          onRunsPrev={() => {
            const curStack = runsCursorStack();
            if (curStack.length <= 1) return;
            const prevStack = curStack.slice(0, -1);
            const targetCur = prevStack[prevStack.length - 1] ?? "";
            setRunsCursorStack(prevStack);
            void refreshSecondaryData("fleet", targetCur);
          }}
          onOpenSession={(id) => {
            setSection("cockpit");
            selectSession(id);
          }}
        />
      </Show>

      <Show when={section() === "benchmarks" && (!auth() || auth()?.authenticated)}>
        <BenchmarksSection
          benchmarks={benchmarks()}
          selectedVariantDiff={benchDiffText()}
          selectedVariantLabel={benchDiffLabel()}
          onInspectVariantDiff={async (benchId, variant) => {
            const raw = await getBenchVariantDiff(benchId, variant, currentBearer());
            setBenchDiffLabel(`${benchId} / ${variant}`);
            setBenchDiffText(raw);
          }}
        />
      </Show>

      <Show when={section() === "pairing"}>
        <PairingSection
          fragmentResult={fragmentResult}
          pairWasmState={pairWasmState()}
          onLoadPairWasm={async () => {
            const res = await loadPairWasm();
            setPairWasmState(res);
          }}
          pushSubscriptions={pushSubs()}
          canMutate={canMutate()}
          onRegisterPush={(payload) =>
            withMutation(async () => {
              await subscribePush(payload, currentBearer(), currentCsrf());
              await refreshSecondaryData("pairing");
            })
          }
          onDeletePush={(hash) =>
            withMutation(async () => {
              await unsubscribePush(hash, currentBearer(), currentCsrf());
              await refreshSecondaryData("pairing");
            })
          }
        />
      </Show>

      <Show when={section() === "auth"}>
        <AuthSection
          auth={auth()}
          tokenValue={token()}
          onSaveToken={handleSaveToken}
          onClearToken={() => handleSaveToken("")}
          onLogout={handleLogout}
        />
      </Show>

      <MobileTabBar
        active={mobilePane()}
        needsApprovalCount={counts().needs_approval}
        onSelect={handleMobileSelect}
      />

      <CommandPalette
        open={paletteOpen()}
        sessions={orderedRailSessions()}
        actions={paletteActions()}
        onSelectSession={(id) => {
          setSection("cockpit");
          selectSession(id);
        }}
        onClose={() => setPaletteOpen(false)}
      />

      <NewSessionModal
        open={newSessionOpen()}
        busy={busy()}
        initialRepo={newSessionInitialRepo()}
        onClose={() => {
          setNewSessionOpen(false);
          setNewSessionInitialRepo("");
        }}
        onCreate={handleCreateSession}
      />
      <HandoffModal
        open={handoffOpen()}
        session={activeSession()}
        busy={busy()}
        onClose={() => setHandoffOpen(false)}
        onDraftHandoff={handleDraftHandoff}
        onHandoff={handleHandoff}
      />
      <BaroAttachModal
        open={baroOpen()}
        busy={busy()}
        onClose={() => setBaroOpen(false)}
        onAttach={handleAttachBaro}
      />
    </div>
  );
}
