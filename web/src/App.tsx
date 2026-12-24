import { Show, createEffect, createMemo, createSignal, onSettled, untrack } from "solid-js";
import {
  attachBaroReport,
  createSession,
  createSessionComment,
  deleteSchedule,
  deleteSessionComment,
  fetchHealth,
  fetchRoutingStatus,
  fetchSystemStatus,
  getAuthMe,
  getBenchVariantDiff,
  getSessionDetail,
  getSessionDiff,
  handoffSession,
  listBenchmarks,
  listPushSubscriptions,
  listRunsPage,
  listSchedules,
  listSessionEvents,
  listSessions,
  listWorkers,
  logoutSession,
  publishSession,
  resolveGate,
  resolveSessionPermission,
  resolveSessionSecret,
  sendSessionTurn,
  setScheduleEnabled,
  setWorkerDraining,
  streamSessionEvents,
  subscribePush,
  unsubscribePush,
  updateSessionTriage,
  upsertSchedule,
  type AuthMeRecord,
  type BaroIncidentSummaryRecord,
  type BenchReportRecord,
  type CreateSessionRequest,
  type DiffScope,
  type HandoffRequest,
  type HealthRecord,
  type PushSubscriptionsResponse,
  type RoutingStatusResponse,
  type RunEventRecord,
  type RunRecord,
  type ScheduleRecord,
  type SessionDetailResponse,
  type SessionDiffResponse,
  type SystemCompanionStatusRecord,
  type TriageBucket,
  type UnifiedSessionRecord,
  type UpsertScheduleRequest,
  type WorkerRecord,
} from "./api";
import { DiffWorkspace } from "./components/DiffWorkspace";
import { MobileTabBar, type MobilePane } from "./components/MobileTabBar";
import { BaroAttachModal, HandoffModal, NewSessionModal } from "./components/Modals";
import {
  AuthSection,
  BenchmarksSection,
  FleetSection,
  PairingSection,
} from "./components/SecondaryViews";
import { SessionHeader } from "./components/SessionHeader";
import { SessionRail } from "./components/SessionRail";
import { ThreadPane } from "./components/ThreadPane";
import { TopBar, type PrimarySection, type ThemeChoice } from "./components/TopBar";
import {
  extractAndStripPairInviteFromLocation,
  loadPairWasm,
  type FragmentExtractResult,
  type PairWasmLoadResult,
} from "./pair";

const TOKEN_STORAGE_KEY = "oap_control_token";
const THEME_STORAGE_KEY = "oap_cockpit_theme";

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

/**
 * Reuses existing object references whenever an item with the same key has identical JSON
 * content, preventing Solid <For> from tearing down DOM inputs, focus, or open <details>
 * during periodic refreshes.
 */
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

  const [token, setToken] = createSignal(readInitialToken());
  const [theme, setTheme] = createSignal<ThemeChoice>(readInitialTheme());
  const [section, setSection] = createSignal<PrimarySection>("cockpit");
  const [mobilePane, setMobilePane] = createSignal<MobilePane>("thread");

  const [auth, setAuth] = createSignal<AuthMeRecord | null>(null);
  const [health, setHealth] = createSignal<HealthRecord | null>(null);
  const [systemStatus, setSystemStatus] = createSignal<SystemCompanionStatusRecord | null>(null);
  const [routingStatus, setRoutingStatus] = createSignal<RoutingStatusResponse | null>(null);

  const [sessions, setSessions] = createSignal<UnifiedSessionRecord[]>([]);
  const [counts, setCounts] = createSignal<Record<TriageBucket, number>>({ ...EMPTY_COUNTS });
  const [searchQuery, setSearchQuery] = createSignal("");
  const [selectedSessionId, setSelectedSessionId] = createSignal(parseInitialRouteSessionId());
  const [detail, setDetail] = createSignal<SessionDetailResponse | null>(null);
  const [events, setEvents] = createSignal<RunEventRecord[]>([]);
  const [diffScope, setDiffScope] = createSignal<DiffScope>("turn");
  const [diffData, setDiffData] = createSignal<SessionDiffResponse | null>(null);
  const [diffBlocked, setDiffBlocked] = createSignal(false);
  const [attachedCommentIds, setAttachedCommentIds] = createSignal<string[]>([]);
  const [detachedCommentIds, setDetachedCommentIds] = createSignal<string[]>([]);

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
  const [streamDisconnected, setStreamDisconnected] = createSignal(false);
  const [streamGen, setStreamGen] = createSignal(0);
  const [lastSyncedAt, setLastSyncedAt] = createSignal<string>("");
  const [notice, setNotice] = createSignal("");
  const [errorMsg, setErrorMsg] = createSignal("");
  const [busy, setBusy] = createSignal(false);

  const [newSessionOpen, setNewSessionOpen] = createSignal(false);
  const [handoffOpen, setHandoffOpen] = createSignal(false);
  const [baroOpen, setBaroOpen] = createSignal(false);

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

  const nextApprovalSession = createMemo<UnifiedSessionRecord | null>(() => {
    const curId = selectedSessionId();
    return sessions().find((s) => s.triage_bucket === "needs_approval" && s.id !== curId) ?? null;
  });

  const currentCsrf = (): string | undefined => auth()?.csrf_token;
  const currentBearer = (overrideToken?: string): string | undefined => {
    const raw = overrideToken !== undefined ? overrideToken : token();
    return raw.trim() || undefined;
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

  let refreshCtrl: AbortController | null = null;

  const refreshSelectedSession = async (
    sessionId: string,
    scope: DiffScope,
    overrideToken?: string,
  ): Promise<void> => {
    if (!sessionId) {
      return;
    }
    const tok = currentBearer(overrideToken);
    const [det, evList, diffOutcome] = await Promise.all([
      getSessionDetail(sessionId, tok),
      listSessionEvents(sessionId, 0, tok),
      getSessionDiff(sessionId, scope, tok)
        .then((val) => ({ ok: true as const, val }))
        .catch((err: unknown) => ({ ok: false as const, err })),
    ]);
    // Guard against stale async completion after switching sessions.
    if (selectedSessionId() !== sessionId) {
      return;
    }
    setDetail((prev) => reconcileSessionDetail(prev, det));
    setEvents((prev) => {
      const bySeq = new Map<number, RunEventRecord>();
      for (const e of prev) {
        if (e.run_id === sessionId) {
          bySeq.set(e.seq, e);
        }
      }
      for (const e of evList) {
        bySeq.set(e.seq, e);
      }
      const merged = Array.from(bySeq.values()).sort((a, b) => a.seq - b.seq);
      return reconcileByKey(prev, merged, (e) => `${e.id}:${e.seq}`);
    });

    if (diffScope() === scope) {
      if (diffOutcome.ok) {
        setDiffBlocked(false);
        setDiffData(diffOutcome.val);
      } else {
        const msg = diffOutcome.err instanceof Error ? diffOutcome.err.message : "";
        if (msg.includes("HTTP 403")) {
          // Blocked run diffs fail closed with 403 without breaking detail/events or flagging offline.
          setDiffBlocked(true);
          setDiffData(null);
        } else {
          throw diffOutcome.err;
        }
      }
    }

    // Preserve any comments the operator explicitly detached while attaching newly added ones.
    const detached = new Set(detachedCommentIds());
    const unconsumed = det.comments
      .filter((c) => !c.consumed_by_entry_id && !detached.has(c.id))
      .map((c) => c.id);
    setAttachedCommentIds(unconsumed);
  };

  const refreshAll = async (overrideToken?: string, overrideSessionId?: string): Promise<void> => {
    refreshCtrl?.abort();
    const ctrl = new AbortController();
    refreshCtrl = ctrl;
    const tok = currentBearer(overrideToken);

    try {
      const me = await getAuthMe(tok, ctrl.signal);
      setAuth(me);
      if (!me.authenticated) {
        setStaleOffline(false);
        return;
      }

      const [h, sessRes] = await Promise.all([
        fetchHealth(tok, ctrl.signal),
        listSessions(undefined, tok, ctrl.signal),
      ]);
      setHealth(h);
      setSessions((prev) => reconcileByKey(prev, sessRes.sessions, (s) => s.id));
      setCounts(sessRes.counts);
      setStaleOffline(false);
      setLastSyncedAt(new Date().toLocaleTimeString());

      // Preserve current active selection stably across updates.
      let targetId = overrideSessionId !== undefined ? overrideSessionId : selectedSessionId();
      if (!targetId && sessRes.sessions.length > 0) {
        targetId = sessRes.sessions[0].id;
        setSelectedSessionId(targetId);
      }
      if (targetId) {
        await refreshSelectedSession(targetId, diffScope(), overrideToken);
      }

      void Promise.allSettled([
        fetchSystemStatus(tok, ctrl.signal).then((st) => setSystemStatus(st)),
        fetchRoutingStatus(tok, ctrl.signal).then((rt) => setRoutingStatus(rt)),
        listPushSubscriptions(tok, ctrl.signal).then((ps) => setPushSubs(ps)),
      ]);
    } catch (err) {
      if (ctrl.signal.aborted) {
        return;
      }
      // Retain last known sessions, transcript events, and diff while flagging stale offline state.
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

  const isAuthed = createMemo(() => auth()?.authenticated ?? false);
  const isTerminalLegacyRun = (sess: UnifiedSessionRecord | null): boolean =>
    sess !== null &&
    sess.kind === "run" &&
    (sess.status === "succeeded" ||
      sess.status === "failed" ||
      sess.status === "cancelled" ||
      sess.status === "blocked");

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

  // Start live SSE stream for the currently selected non-terminal session with bounded backoff reconnect.
  // Solid 2.0 createEffect registers cleanup exclusively via the returned function from apply.
  createEffect(
    () => streamKey(),
    (key) => {
      if (!key) {
        setStreamDisconnected(false);
        return;
      }
      const sid = untrack(() => selectedSessionId());
      const curTok = untrack(() => token());
      let cancelled = false;
      let retryTimer: ReturnType<typeof setTimeout> | undefined;
      let localCtrl: AbortController | null = null;
      let backoffMs = 1000;

      const connectStream = (): void => {
        if (cancelled) {
          return;
        }
        const ctrl = new AbortController();
        localCtrl = ctrl;
        const startAfter = untrack(() =>
          events().reduce((max, e) => (e.run_id === sid && e.seq > max ? e.seq : max), 0),
        );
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
                backoffMs = 1000;
                setEvents((prev) => {
                  if (prev.some((p) => p.seq === ev.seq && p.id === ev.id)) {
                    return prev;
                  }
                  return [...prev, ev];
                });
                setStaleOffline(false);
                setStreamDisconnected(false);
                setLastSyncedAt(new Date().toLocaleTimeString());
              },
              ctrl.signal,
              () => {
                openedAt = Date.now();
                setStaleOffline(false);
                setStreamDisconnected(false);
              },
            );
            // Stream closed cleanly (EOF). Terminal legacy runs finish naturally; live streams retry with backoff.
            if (!cancelled && !ctrl.signal.aborted) {
              if (untrack(() => isTerminalLegacyRun(activeSession()))) {
                setStreamDisconnected(false);
                return;
              }
              if (receivedEvent || (openedAt > 0 && Date.now() - openedAt >= 2000)) {
                backoffMs = 1000;
              }
              setStreamDisconnected(true);
              const delay = backoffMs;
              backoffMs = Math.min(backoffMs * 2, 10_000);
              retryTimer = setTimeout(() => {
                connectStream();
              }, delay);
            }
          } catch {
            if (!cancelled && !ctrl.signal.aborted) {
              setStaleOffline(true);
              setStreamDisconnected(true);
              const delay = backoffMs;
              backoffMs = Math.min(backoffMs * 2, 10_000);
              retryTimer = setTimeout(() => {
                connectStream();
              }, delay);
            }
          }
        })();
      };

      connectStream();

      return () => {
        cancelled = true;
        if (retryTimer !== undefined) {
          clearTimeout(retryTimer);
        }
        localCtrl?.abort();
        localCtrl = null;
      };
    },
  );

  onSettled(() => {
    void refreshAll();
    const pollId = window.setInterval(() => {
      void refreshAll();
    }, 5000);
    return () => {
      window.clearInterval(pollId);
      refreshCtrl?.abort();
    };
  });

  const selectSession = (id: string): void => {
    if (id !== selectedSessionId()) {
      // Clear stale detail/diff/events immediately so session A's diff never pairs with session B's actions.
      setDetail(null);
      setDiffData(null);
      setDiffBlocked(false);
      setEvents([]);
      setDetachedCommentIds([]);
      setAttachedCommentIds([]);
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

  const handleScopeChange = (nextScope: DiffScope): void => {
    setDiffScope(nextScope);
    const reqSid = selectedSessionId();
    if (!reqSid) {
      return;
    }
    void getSessionDiff(reqSid, nextScope, currentBearer())
      .then((d) => {
        if (selectedSessionId() === reqSid && diffScope() === nextScope) {
          setDiffBlocked(false);
          setDiffData(d);
        }
      })
      .catch((err: unknown) => {
        if (selectedSessionId() !== reqSid || diffScope() !== nextScope) {
          return;
        }
        const msg = err instanceof Error ? err.message : "";
        if (msg.includes("HTTP 403")) {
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
      setDetachedCommentIds([]);
      setAttachedCommentIds([]);
      setSelectedSessionId(created.id);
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
    return withMutation(async () => {
      await sendSessionTurn(
        sid,
        {
          delivery,
          content,
          attach_comment_ids: attachedCommentIds(),
        },
        currentBearer(),
        currentCsrf(),
      );
      setAttachedCommentIds([]);
      await refreshAll(undefined, sid);
      if (goNextApproval) {
        const next = nextApprovalSession();
        if (next) {
          selectSession(next.id);
        }
      }
    });
  };

  const handleUpdateTriage = (bucket: "auto" | "snoozed" | "archived"): void => {
    const sid = selectedSessionId();
    if (!sid) return;
    void withMutation(async () => {
      await updateSessionTriage(sid, { bucket }, currentBearer(), currentCsrf());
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
      setDetachedCommentIds((prev) => prev.filter((id) => id !== created.id));
      setAttachedCommentIds((prev) => (prev.includes(created.id) ? prev : [...prev, created.id]));
      await refreshSelectedSession(sid, diffScope());
    });
  };

  const handleDeleteComment = (commentId: string): Promise<boolean> => {
    const sid = selectedSessionId();
    if (!sid) return Promise.resolve(false);
    return withMutation(async () => {
      await deleteSessionComment(sid, commentId, currentBearer(), currentCsrf());
      setDetachedCommentIds((prev) => prev.filter((id) => id !== commentId));
      setAttachedCommentIds((prev) => prev.filter((id) => id !== commentId));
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
      await refreshAll();
    });

  const handleHandoff = (req: HandoffRequest): Promise<boolean> => {
    const sid = selectedSessionId();
    if (!sid) return Promise.resolve(false);
    return withMutation(async () => {
      const child = await handoffSession(sid, req, currentBearer(), currentCsrf());
      setDetail(null);
      setDiffData(null);
      setDiffBlocked(false);
      setEvents([]);
      setDetachedCommentIds([]);
      setAttachedCommentIds([]);
      setSelectedSessionId(child.id);
      await refreshAll(undefined, child.id);
      setNotice(`Handed off to child session ${child.id} (${child.harness})`);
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

  const handleAttachBaro = (report: BaroIncidentSummaryRecord): Promise<boolean> => {
    const sid = selectedSessionId();
    if (!sid) return Promise.resolve(false);
    return withMutation(async () => {
      await attachBaroReport(sid, report, currentBearer(), currentCsrf());
      setNotice("Attached redacted Baro incident report");
      await refreshAll(undefined, sid);
    });
  };

  const handleSaveToken = (nextToken: string): void => {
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
    if (!nextToken) {
      setSessions([]);
      setDetail(null);
      setEvents([]);
      setDiffData(null);
      setDiffBlocked(false);
    }
    setSection("cockpit");
    // Pass nextToken explicitly so Solid 2.0 batched signal updates never delay auth/clear requests.
    void refreshAll(nextToken);
  };

  const handleLogout = (): void => {
    void withMutation(async () => {
      await logoutSession(currentCsrf(), currentBearer());
      setToken("");
      try {
        window.sessionStorage.removeItem(TOKEN_STORAGE_KEY);
      } catch {
        // Ignore storage error.
      }
      setSessions([]);
      setDetail(null);
      setEvents([]);
      setDiffData(null);
      setDiffBlocked(false);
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

      <Show when={auth() && !auth()?.authenticated && section() === "cockpit"}>
        <AuthSection
          auth={auth()}
          tokenValue={token()}
          onSaveToken={handleSaveToken}
          onClearToken={() => handleSaveToken("")}
          onLogout={handleLogout}
        />
      </Show>

      <Show when={section() === "cockpit" && (!auth() || auth()?.authenticated)}>
        <main class="cockpit-main">
          <SessionRail
            sessions={sessions()}
            counts={counts()}
            selectedId={selectedSessionId()}
            searchQuery={searchQuery()}
            onSearchChange={setSearchQuery}
            onSelectSession={selectSession}
            onOpenNewSession={() => setNewSessionOpen(true)}
            canMutate={canMutate()}
            mobileVisible={mobilePane() === "sessions"}
          />

          <section
            class={`thread-pane${mobilePane() === "thread" ? "" : " pane-mobile-hidden"}`}
            aria-label="Active session thread"
          >
            <Show
              when={activeSession()}
              fallback={
                <div class="secondary-shell">
                  <section class="section-box">
                    <h1 class="session-heading">Select or start a session</h1>
                    <p class="empty-note">
                      Pick a session from the triage rail or launch a new isolated Craft session.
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
                    onOpenHandoff={() => setHandoffOpen(true)}
                    onOpenBaroModal={() => setBaroOpen(true)}
                  />
                  <ThreadPane
                    sessionId={sess().id}
                    events={events()}
                    permissions={detail()?.permissions ?? []}
                    secretPrompts={detail()?.secret_prompts ?? []}
                    gates={detail()?.gates ?? []}
                    comments={detail()?.comments ?? []}
                    attachedCommentIds={attachedCommentIds()}
                    canMutate={canMutate()}
                    busy={busy()}
                    onToggleAttachedComment={(cid) => {
                      const isAttached = attachedCommentIds().includes(cid);
                      if (isAttached) {
                        setAttachedCommentIds((prev) => prev.filter((x) => x !== cid));
                        setDetachedCommentIds((prev) =>
                          prev.includes(cid) ? prev : [...prev, cid],
                        );
                      } else {
                        setDetachedCommentIds((prev) => prev.filter((x) => x !== cid));
                        setAttachedCommentIds((prev) => [...prev, cid]);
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
            onDeleteComment={handleDeleteComment}
            onPublish={handlePublish}
            mobileVisible={mobilePane() === "diff"}
          />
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

      <Show when={section() === "fleet"}>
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

      <Show when={section() === "benchmarks"}>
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

      <NewSessionModal
        open={newSessionOpen()}
        busy={busy()}
        onClose={() => setNewSessionOpen(false)}
        onCreate={handleCreateSession}
      />
      <HandoffModal
        open={handoffOpen()}
        session={activeSession()}
        busy={busy()}
        onClose={() => setHandoffOpen(false)}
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
