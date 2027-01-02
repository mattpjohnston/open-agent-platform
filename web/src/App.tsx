import { Show, createEffect, createMemo, createSignal, onSettled, untrack } from "solid-js";
import { AuthModal } from "./components/AuthModal";
import {
  HotkeysModal,
  MobileTabBar,
  OnboardingEmptyState,
  TopBar,
  formatModShortcut,
} from "./components/CockpitChrome";
import { CommandPalette } from "./components/CommandPalette";
import { DiffPane, type ReviewCommentMeta } from "./components/DiffPane";
import { GuidanceInspectorModal } from "./components/GuidanceInspectorModal";
import { HandoffModal, type HandoffLaunchOptions } from "./components/HandoffModal";
import { PtyDrawer } from "./components/PtyDrawer";
import { RestackModal } from "./components/RestackModal";
import { RevertDialog } from "./components/RevertDialog";
import { SessionImportModal } from "./components/SessionImportModal";
import { SessionInspectorModal } from "./components/SessionInspectorModal";
import { QuitGuardDialog, TauriConnectCard } from "./components/TauriOverlays";
import { ThreadView } from "./components/ThreadView";
import { TrustConfigModal } from "./components/TrustConfigModal";
import { WorkspaceRail } from "./components/WorkspaceRail";
import type { DiffScope, ThreadId, TurnId, WorkspaceId } from "./generated/protocol";
import {
  EMPTY_DIFF_STATE,
  appendCommentChip,
  applySelectionDiffSync,
  attachAppLifecycle,
  buildDiffFreshnessKey,
  buildPaletteItems,
  createCockpitActions,
  initCockpitRuntime,
  readSelectionDiffInput,
  removeCommentChip,
  resolveActivePtySession,
  toSnoozeEntries,
  updatePtySessionMap,
  type CommentChipMap,
  type PtySessionMap,
  type PtySessionState,
  type ScopedDiffState,
  type ThreadNotice,
  type ThreadPtySessionMap,
} from "./runtime/actions";
import {
  checkAuthStatus,
  exchangeAuthToken,
  extractAndStripBootstrapToken,
  logoutAuth,
} from "./runtime/auth";
import {
  OapConnection,
  RpcError,
  RpcTransportError,
  generateCommandId,
} from "./runtime/connection";
import type { ComposerDraftStore, ThreadDraft } from "./runtime/drafts";
import { isShellControlKey, isTerminalTarget } from "./runtime/platform";
import { buildRailModel } from "./runtime/railModel";
import {
  formatReviewCommentsForComposer,
  readPersistedReviewComments,
  writePersistedReviewComments,
} from "./runtime/reviewComments";
import { createSnoozeWakeClock } from "./runtime/snoozeClock";
import {
  confirmTauriQuit,
  getTauriRuntimeInfo,
  isBundledAssetOrigin,
  isTauriRuntime,
  listenTauriEvent,
  setTauriActiveRuns,
  setTauriAttentionCount,
  setTauriRemoteHost,
  type TauriDeepLinkEvent,
  type TauriLifecycleEvent,
  type TauriQuitGuardEvent,
} from "./runtime/tauriBridge";
import type { HarnessDescriptor, WorkspaceTrustStatusResult } from "./generated/protocol";
import type { CockpitStore, PtyBuffer } from "./runtime/store";
import type { TerminalSurfaceFactory } from "./runtime/terminalSurface";

export interface AppProps {
  readonly wsUrl?: string;
  readonly store?: CockpitStore;
  readonly connection?: OapConnection;
  readonly draftStore?: ComposerDraftStore;
  readonly ptySurfaceFactory?: TerminalSurfaceFactory;
}

type ThemeMode = "dark" | "light";

const TABLET_MEDIA_QUERY = "(min-width: 720px) and (max-width: 1199px)";
const PHONE_MEDIA_QUERY = "(max-width: 719px)";
const FOLDABLE_HORIZONTAL_QUERY = "(horizontal-viewport-segments: 2)";
const FOLDABLE_VERTICAL_QUERY = "(vertical-viewport-segments: 2)";
const LIGHT_SCHEME_QUERY = "(prefers-color-scheme: light)";
const GLOBAL_ESC_INTERRUPT_WINDOW_MS = 600;

function detectExplicitThemeAttr(): ThemeMode | null {
  if (typeof document !== "undefined") {
    const attr = document.documentElement.dataset.theme;
    if (attr === "light" || attr === "dark") {
      return attr;
    }
  }
  return null;
}

function detectSystemTheme(): ThemeMode {
  if (typeof window !== "undefined" && typeof window.matchMedia === "function") {
    return window.matchMedia(LIGHT_SCHEME_QUERY).matches ? "light" : "dark";
  }
  return "dark";
}

function isTabletViewport(): boolean {
  if (typeof window === "undefined" || typeof window.matchMedia !== "function") {
    return false;
  }
  return window.matchMedia(TABLET_MEDIA_QUERY).matches;
}

function isPhoneViewport(): boolean {
  if (typeof window === "undefined" || typeof window.matchMedia !== "function") {
    return false;
  }
  return window.matchMedia(PHONE_MEDIA_QUERY).matches;
}

function isFoldableHorizontalViewport(): boolean {
  if (typeof window === "undefined" || typeof window.matchMedia !== "function") {
    return false;
  }
  return window.matchMedia(FOLDABLE_HORIZONTAL_QUERY).matches;
}

function isFoldableVerticalViewport(): boolean {
  if (typeof window === "undefined" || typeof window.matchMedia !== "function") {
    return false;
  }
  return window.matchMedia(FOLDABLE_VERTICAL_QUERY).matches;
}

function isEditableTarget(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) {
    return false;
  }
  const tag = target.tagName.toLowerCase();
  return tag === "input" || tag === "textarea" || tag === "select" || target.isContentEditable;
}

function hasOpenModalDialog(): boolean {
  if (typeof document === "undefined") {
    return false;
  }
  return document.querySelector('[role="dialog"][aria-modal="true"]') !== null;
}

function subscribeMediaQuery(
  query: string,
  onChange: (matches: boolean) => void,
): (() => void) | undefined {
  if (typeof window === "undefined" || typeof window.matchMedia !== "function") {
    return undefined;
  }
  const mq = window.matchMedia(query);
  const handler = (ev: MediaQueryListEvent): void => {
    onChange(ev.matches);
  };
  if (typeof mq.addEventListener === "function") {
    mq.addEventListener("change", handler);
    return () => mq.removeEventListener("change", handler);
  }
  if (typeof mq.addListener === "function") {
    mq.addListener(handler);
    return () => mq.removeListener(handler);
  }
  return undefined;
}

export function App(props: AppProps) {
  let authCheckInFlight = false;
  let pendingDeepLinks: TauriDeepLinkEvent[] = [];
  let skipComposeUntilThreadSelected = false;
  let handleHandshakeFailure: () => void = () => undefined;

  const deps = untrack(() =>
    initCockpitRuntime({
      ...props,
      onHandshakeFailure: () => handleHandshakeFailure(),
    }),
  );
  const { store, drafts, connection } = deps;
  let latestSelectedThreadId: ThreadId | null = null;
  const [selectedThreadId, setSelectedThreadId] = createSignal<ThreadId | null>(null);
  const [draftVersion, setDraftVersion] = createSignal(0);
  const [paletteOpen, setPaletteOpen] = createSignal(false);
  const [hotkeysOpen, setHotkeysOpen] = createSignal(false);
  const [diffOpen, setDiffOpen] = createSignal(true);
  const [ptyOpen, setPtyOpen] = createSignal(false);
  const [ptyDrawerMode, setPtyDrawerMode] = createSignal<"shell" | "agent">("shell");
  const [railCollapsed, setRailCollapsed] = createSignal(false);
  const [railDrawerOpen, setRailDrawerOpen] = createSignal(false);
  const [viewportVersion, setViewportVersion] = createSignal(0);
  const [mobileTab, setMobileTab] = createSignal<"rail" | "thread" | "diff">("thread");
  const [diffScope, setDiffScope] = createSignal<DiffScope>("turn");
  const [diffState, setDiffState] = createSignal<ScopedDiffState>(EMPTY_DIFF_STATE);
  const [transcriptLoading, setTranscriptLoading] = createSignal(false);
  const [commentsByThread, setCommentsByThread] = createSignal<CommentChipMap>(
    readPersistedReviewComments(),
  );
  const [busyGitAction, setBusyGitAction] = createSignal<string | null>(null);
  const [ptyByWorkspace, setPtyByWorkspace] = createSignal<PtySessionMap>({});
  const [agentPtyByThread, setAgentPtyByThread] = createSignal<ThreadPtySessionMap>({});
  const [harnesses, setHarnesses] = createSignal<readonly HarnessDescriptor[]>([]);
  const [defaultHarnessId, setDefaultHarnessId] = createSignal("");
  const [defaultModel, setDefaultModel] = createSignal("");
  const [harnessOverrideByThread, setHarnessOverrideByThread] = createSignal<
    Readonly<Record<string, string | undefined>>
  >({});
  const [modelOverrideByThread, setModelOverrideByThread] = createSignal<
    Readonly<Record<string, string | undefined>>
  >({});
  const [trustModalOpen, setTrustModalOpen] = createSignal(false);
  const [trustStatusByWorkspace, setTrustStatusByWorkspace] = createSignal<
    Readonly<Record<string, WorkspaceTrustStatusResult | undefined>>
  >({});
  const [trustLoading, setTrustLoading] = createSignal(false);
  const [trustBusy, setTrustBusy] = createSignal(false);
  const [trustError, setTrustError] = createSignal<string | null>(null);
  const [handoffOpen, setHandoffOpen] = createSignal(false);
  const [sessionInspectorThreadId, setSessionInspectorThreadId] = createSignal<ThreadId | null>(
    null,
  );
  const [sessionInspectorTitle, setSessionInspectorTitle] = createSignal("");
  const [guidanceOpen, setGuidanceOpen] = createSignal(false);
  const [importOpen, setImportOpen] = createSignal(false);
  const [restackOpen, setRestackOpen] = createSignal(false);
  const [deepLinkNotice, setDeepLinkNotice] = createSignal<string | null>(null);
  const [revertTargetTurnId, setRevertTargetTurnId] = createSignal<TurnId | null>(null);
  const [revertBusy, setRevertBusy] = createSignal(false);
  const [authRequired, setAuthRequired] = createSignal(false);
  const [authenticated, setAuthenticated] = createSignal(true);
  const [authBusy, setAuthBusy] = createSignal(false);
  const [authError, setAuthError] = createSignal<string | null>(null);
  const [signOutError, setSignOutError] = createSignal<string | null>(null);
  const [tauriConnectOpen, setTauriConnectOpen] = createSignal(false);
  const [tauriConnectBusy, setTauriConnectBusy] = createSignal(false);
  const [tauriConnectError, setTauriConnectError] = createSignal<string | null>(null);
  const [tauriRemoteHostUrl, setTauriRemoteHostUrl] = createSignal("");
  const [desktopStartupNote, setDesktopStartupNote] = createSignal<string | null>(null);
  const [quitGuardActiveRuns, setQuitGuardActiveRuns] = createSignal<number | null>(null);
  const [themeOverride, setThemeOverride] = createSignal<ThemeMode | null>(
    detectExplicitThemeAttr(),
  );
  const [systemTheme, setSystemTheme] = createSignal<ThemeMode>(detectSystemTheme());
  const [registeringProject, setRegisteringProject] = createSignal(false);
  const [registerError, setRegisterError] = createSignal<string | null>(null);

  const theme = createMemo<ThemeMode>(() => themeOverride() ?? systemTheme());

  const toggleTheme = () => {
    const next: ThemeMode = untrack(theme) === "dark" ? "light" : "dark";
    setThemeOverride(next);
    if (typeof document !== "undefined") {
      document.documentElement.dataset.theme = next;
    }
  };

  // Atomically fall back to Thread whenever Diff is hidden while phone is on the Diff tab (P0-04).
  const toggleDiff = () => {
    setDiffOpen((wasOpen) => {
      const nextOpen = !wasOpen;
      if (!nextOpen && untrack(mobileTab) === "diff") {
        setMobileTab("thread");
      }
      return nextOpen;
    });
  };

  const togglePty = () => setPtyOpen((v) => !v);

  const toggleRail = () => {
    if (isTabletViewport() || isFoldableHorizontalViewport() || isFoldableVerticalViewport()) {
      setRailDrawerOpen((v) => !v);
      return;
    }
    if (isPhoneViewport()) {
      setMobileTab((tab) => (tab === "rail" ? "thread" : "rail"));
      return;
    }
    setRailCollapsed((v) => !v);
  };

  const withThread = (fn: (tid: ThreadId) => void) => {
    const tid = selectedThreadId();
    if (tid) {
      fn(tid);
    }
  };

  const actions = createCockpitActions({
    store,
    connection,
    drafts,
    getSelectedThreadId: () => latestSelectedThreadId ?? untrack(selectedThreadId),
    getDiffScope: () => untrack(diffScope),
    getDiffState: () => untrack(diffState),
    getPtyForWorkspace: (wsId) => untrack(ptyByWorkspace)[wsId],
    getAgentPtyForThread: (tid) => untrack(agentPtyByThread)[tid],
    listAgentPtys: () =>
      Object.values(untrack(agentPtyByThread)).filter((s): s is PtySessionState => s !== undefined),
    onDiffState: setDiffState,
    onTranscriptLoading: setTranscriptLoading,
    onBusyGitAction: setBusyGitAction,
    onOpenPtyDrawer: () => setPtyOpen(true),
    onPtyDrawerMode: setPtyDrawerMode,
    onPtySessionChanged: (wsId, session) =>
      setPtyByWorkspace((prev) => updatePtySessionMap(prev, wsId, session)),
    onAgentPtySessionChanged: (tid, session) =>
      setAgentPtyByThread((prev) => {
        const next = { ...prev };
        if (session) {
          next[tid] = session;
        } else {
          delete next[tid];
        }
        return next;
      }),
    onThreadSelected: (threadId) => {
      if (threadId !== null) {
        skipComposeUntilThreadSelected = false;
        setDeepLinkNotice(null);
      }
      latestSelectedThreadId = threadId;
      setSelectedThreadId(threadId);
      store.setSelectedThreadId(threadId);
      setRailDrawerOpen(false);
      setMobileTab("thread");
    },
  });

  const isOnline = createMemo(() => store.state.connectionState === "connected");
  const hasProjects = createMemo(() => store.state.projects.length > 0);
  const railShortcutsDisabled = createMemo(() => paletteOpen() || hotkeysOpen());
  const railExpanded = () => {
    void viewportVersion();
    const collapsed = railCollapsed();
    const drawer = railDrawerOpen();
    return isTabletViewport() || isFoldableHorizontalViewport() || isFoldableVerticalViewport()
      ? drawer
      : !collapsed;
  };

  const selectedThread = createMemo(() =>
    selectedThreadId() ? store.getThread(selectedThreadId()!) : undefined,
  );
  const activeThreadHarnessId = createMemo(() => {
    const thread = selectedThread();
    if (!thread) {
      return defaultHarnessId();
    }
    const override = harnessOverrideByThread()[thread.id];
    if (override) {
      return override;
    }
    if (thread.harness_id) {
      return thread.harness_id;
    }
    const matchByKind = harnesses().find((h) => h.kind === thread.harness);
    return matchByKind?.id ?? thread.harness;
  });
  const activeThreadModel = createMemo(() => {
    const thread = selectedThread();
    if (!thread) {
      return defaultModel();
    }
    const override = modelOverrideByThread()[thread.id];
    if (override !== undefined) {
      return override;
    }
    return thread.model ?? "";
  });
  const displayThread = createMemo(() => {
    const thread = selectedThread();
    if (!thread) {
      return undefined;
    }
    const effectiveMode = actions.getEffectiveInteractionMode(thread.id);
    return effectiveMode === thread.interaction_mode
      ? thread
      : { ...thread, interaction_mode: effectiveMode };
  });
  const selectedWorkspace = createMemo(() =>
    selectedThread() ? store.getWorkspace(selectedThread()!.workspace_id) : undefined,
  );
  const activeWorkspaceId = createMemo(() => selectedWorkspace()?.id ?? null);
  const activeWorkspaceName = createMemo(() => selectedWorkspace()?.name ?? "Workspace");
  const activeLatestTurnId = createMemo(() => selectedThread()?.latest_turn_id ?? null);
  const activePtySession = createMemo<PtySessionState | null>(() => {
    if (ptyDrawerMode() === "agent") {
      const tid = selectedThreadId();
      const agentSession = tid ? agentPtyByThread()[tid] : undefined;
      if (agentSession) {
        return agentSession;
      }
    }
    return resolveActivePtySession(store, selectedWorkspace()?.id, ptyByWorkspace());
  });
  // Hoist buffer, events, approvals, and comments to component-scope memos so Solid 2.0
  // never constructs inline memos inside prop getters read by downstream effects.
  const activePtyBuffer = createMemo<PtyBuffer | undefined>(() => {
    const session = activePtySession();
    return session ? store.state.ptyOutput[session.ptyId] : undefined;
  });
  const activeThreadEvents = createMemo(() => {
    const tid = selectedThreadId();
    return tid ? store.getThreadEvents(tid) : [];
  });
  const activeEphemeralDeltas = createMemo(() => {
    const tid = selectedThreadId();
    return tid ? store.getThreadEphemeralDeltas(tid) : [];
  });
  const activePendingApprovals = createMemo(() => {
    const tid = selectedThreadId();
    return tid ? store.getPendingApprovalsForThread(tid) : [];
  });
  const activeComments = createMemo(() => commentsByThread()[selectedThreadId() ?? ""] ?? []);
  const activeTrustStatus = createMemo(() => {
    const wsId = activeWorkspaceId();
    return wsId ? (trustStatusByWorkspace()[wsId] ?? null) : null;
  });

  // Direct reactive getter (tracks `draftVersion` + `selectedThreadId`) so synchronous
  // input followed immediately by Enter reads the latest draft without waiting for flush().
  const readActiveDraft = (): ThreadDraft => {
    void draftVersion();
    return drafts.get(selectedThreadId() ?? "");
  };
  const draftPersistenceWarning = createMemo<string | null>(() => {
    void draftVersion();
    return drafts.getPersistenceWarning();
  });
  const activeCommandOutput = createMemo(() => {
    const t = selectedThread();
    return t?.latest_turn_id ? store.state.commandOutput[`${t.id}:${t.latest_turn_id}`] : undefined;
  });
  const activeHistory = createMemo(() =>
    selectedThreadId() ? store.getThreadHistory(selectedThreadId()!) : undefined,
  );
  const activeFreshnessKey = createMemo(() =>
    buildDiffFreshnessKey(
      selectedThread(),
      selectedThreadId() ? store.getThreadDiffVersion(selectedThreadId()!) : 0,
    ),
  );
  const activeDiffError = createMemo<string | null>(() => {
    const tid = selectedThreadId();
    return diffState().error ?? (tid ? actions.diffError(tid) : null);
  });
  const activeNotice = createMemo<ThreadNotice | null>(() => {
    const tid = selectedThreadId();
    const notice = tid ? actions.threadNotice(tid) : null;
    if (notice) {
      return notice;
    }
    const warning = draftPersistenceWarning();
    return warning ? { kind: "warn", text: warning } : null;
  });
  const showDiffPane = createMemo(() => hasProjects() && diffOpen());
  const routeNoticeToDiff = createMemo(() => showDiffPane() && activeNotice()?.source === "git");
  const diffPaneNotice = createMemo<ThreadNotice | null>(() =>
    routeNoticeToDiff() ? activeNotice() : null,
  );
  const threadPaneNotice = createMemo<ThreadNotice | null>(() =>
    routeNoticeToDiff() ? null : activeNotice(),
  );
  const dismissActiveNotice = () => {
    const tid = selectedThreadId();
    if (tid) {
      actions.dismissThreadNotice(tid);
    }
  };
  const availablePaths = createMemo<readonly string[]>(() => {
    const data = diffState().data;
    if (!data) {
      return [];
    }
    const seen = new Set<string>();
    const paths: string[] = [];
    for (const file of data.files) {
      if (file.path && !seen.has(file.path)) {
        seen.add(file.path);
        paths.push(file.path);
      }
    }
    for (const drifted of data.excluded_base_drift_files) {
      if (drifted && !seen.has(drifted)) {
        seen.add(drifted);
        paths.push(drifted);
      }
    }
    return paths;
  });
  const attentionCount = createMemo(
    () =>
      buildRailModel(
        store.state.projects,
        store.state.workspaces,
        store.state.threads,
        store.state.approvals,
        selectedThreadId(),
        store.state.connectionState,
      ).attentionThreads.length,
  );
  const activeRunsCount = createMemo(
    () =>
      store.state.threads.filter(
        (t) =>
          !t.archived &&
          (t.status === "working" ||
            t.status === "preparing" ||
            t.status === "waiting" ||
            t.status === "approval" ||
            t.status === "input"),
      ).length,
  );

  const applyDeepLinkCompose = (threadId: ThreadId, text: string): void => {
    const existing = drafts.get(threadId).text;
    if (existing.trim().length > 0) {
      drafts.patch(threadId, { text: `${existing.trimEnd()}\n\n${text}` }, true);
      store.setThreadNotice(threadId, {
        kind: "info",
        text: "Appended deep-link text to your unsent draft.",
      });
    } else {
      drafts.patch(threadId, { text }, true);
    }
    setMobileTab("thread");
  };

  const updateComments = (updater: (prev: CommentChipMap) => CommentChipMap): void => {
    setCommentsByThread((prev) => {
      const next = updater(prev);
      writePersistedReviewComments(next);
      return next;
    });
  };

  const handleAddComment = (
    filePath: string,
    line: number,
    body: string,
    meta?: ReviewCommentMeta,
  ): string | undefined => {
    const tid = selectedThreadId();
    if (!tid) {
      return undefined;
    }
    const id = `rc_${generateCommandId()}`;
    updateComments((prev) => appendCommentChip(prev, tid, { id, filePath, line, body, ...meta }));
    return id;
  };

  const handleInsertReviewComments = (): void => {
    const tid = selectedThreadId();
    if (!tid) {
      return;
    }
    const list = commentsByThread()[tid] ?? [];
    if (list.length === 0) {
      return;
    }
    const formatted = formatReviewCommentsForComposer(list);
    const current = drafts.get(tid).text;
    const nextText = current.trim().length > 0 ? `${current.trimEnd()}\n\n${formatted}` : formatted;
    drafts.patch(tid, { text: nextText }, true);
    updateComments((prev) => {
      const next = { ...prev };
      delete next[tid];
      return next;
    });
    setMobileTab("thread");
  };

  const refreshTrustStatus = (workspaceId: WorkspaceId): void => {
    if (connection.getState() !== "connected") {
      return;
    }
    setTrustLoading(true);
    setTrustError(null);
    void actions
      .getWorkspaceTrustStatus(workspaceId)
      .then((res) => {
        setTrustStatusByWorkspace((prev) => ({ ...prev, [workspaceId]: res }));
      })
      .catch((err: unknown) => {
        setTrustError(
          err instanceof Error && err.message
            ? err.message
            : "Could not inspect workspace trust status.",
        );
      })
      .finally(() => {
        setTrustLoading(false);
      });
  };

  const handleGrantTrust = (workspaceId: WorkspaceId, expectedDigest: string): void => {
    setTrustBusy(true);
    setTrustError(null);
    void actions
      .grantWorkspaceTrust(workspaceId, expectedDigest)
      .then((res) => {
        setTrustStatusByWorkspace((prev) => {
          const existing = prev[workspaceId];
          return {
            ...prev,
            [workspaceId]: {
              workspace_id: res.workspace_id,
              trust_mode: res.trust_mode,
              detected_configs: existing?.detected_configs ?? [],
              config_digest: res.config_digest,
              truncated: false,
              trusted: res.trusted,
              granted_at_ms: res.granted_at_ms,
            },
          };
        });
      })
      .catch((err: unknown) => {
        setTrustError(
          err instanceof Error && err.message ? err.message : "Could not grant workspace trust.",
        );
      })
      .finally(() => {
        setTrustBusy(false);
      });
  };

  const handleLaunchHandoff = async (opts: HandoffLaunchOptions): Promise<boolean> => {
    const wsId = activeWorkspaceId();
    if (!wsId) {
      return false;
    }
    await actions.launchHandoff(wsId, {
      originThreadId: displayThread()?.id ?? null,
      title: opts.title,
      harness: opts.targetHarness,
      harnessId: opts.targetHarnessId,
      model: opts.targetModel,
      initialPrompt: opts.prompt,
    });
    return true;
  };

  const handleAuthSubmit = async (token: string): Promise<boolean> => {
    setAuthBusy(true);
    setAuthError(null);
    try {
      const res = await exchangeAuthToken(token);
      if (!res.ok) {
        setAuthError(res.error ?? "Sign-in failed.");
        return false;
      }
      setAuthenticated(true);
      setAuthError(null);
      connection.connect();
      return true;
    } finally {
      setAuthBusy(false);
    }
  };

  handleHandshakeFailure = () => {
    if (deps.externalConnection || authCheckInFlight) {
      return;
    }
    authCheckInFlight = true;
    void checkAuthStatus()
      .then((status) => {
        if (status && status.auth_required && !status.authenticated) {
          connection.pauseReconnect();
          setAuthRequired(true);
          setAuthenticated(false);
          setAuthError("Session expired after server restart. Sign in again to reconnect.");
        }
      })
      .finally(() => {
        authCheckInFlight = false;
      });
  };

  const handleSignOut = (): void => {
    setSignOutError(null);
    void logoutAuth().then((ok) => {
      if (!ok) {
        setSignOutError(
          "Sign-out failed — the session cookie could not be cleared. Check your connection and retry.",
        );
        return;
      }
      connection.disconnect();
      setAuthenticated(false);
      setAuthRequired(true);
      setAuthError(null);
    });
  };

  const handleTauriConnect = async (url: string): Promise<boolean> => {
    setTauriConnectBusy(true);
    setTauriConnectError(null);
    try {
      const res = await setTauriRemoteHost(url, true);
      if (!res.ok) {
        setTauriConnectError(res.error ?? "Could not connect to host.");
        return false;
      }
      setTauriConnectOpen(false);
      return true;
    } finally {
      setTauriConnectBusy(false);
    }
  };

  const handleRegisterProject = async (rootPath: string, name?: string): Promise<boolean> => {
    const trimmedPath = rootPath.trim();
    if (!trimmedPath) {
      return false;
    }
    setRegisteringProject(true);
    setRegisterError(null);
    try {
      const res = await connection.rpc("project.register", {
        command_id: generateCommandId(),
        root_path: trimmedPath,
        ...(name?.trim() ? { name: name.trim() } : {}),
      });
      store.upsertProject(res.project);
      store.upsertWorkspace(res.default_workspace);
      return true;
    } catch (err: unknown) {
      if (err instanceof RpcError) {
        setRegisterError(err.message || `Could not register project (${err.code}).`);
      } else if (err instanceof RpcTransportError) {
        setRegisterError(
          err.phase === "uncertain"
            ? "Connection dropped before project registration confirmed."
            : "Offline — connect to the local daemon before registering a project.",
        );
      } else if (err instanceof Error && err.message) {
        setRegisterError(err.message);
      } else {
        setRegisterError("Could not register project.");
      }
      return false;
    } finally {
      setRegisteringProject(false);
    }
  };

  const snoozeClock = createSnoozeWakeClock(
    () => toSnoozeEntries(store.state.threads),
    (dueIds) =>
      actions.wakeDueThreads(dueIds, {
        onTransientFailure: (ids) => snoozeClock.clearNotified(ids),
      }),
  );

  createEffect(
    () => readSelectionDiffInput(store, selectedThreadId(), selectedThread(), diffScope()),
    (input) =>
      untrack(() => {
        if (input.tid === null && latestSelectedThreadId !== null) {
          return;
        }
        applySelectionDiffSync(actions, input);
      }),
  );

  createEffect(
    () => ({
      tid: selectedThreadId(),
      snapVer: store.state.snapshotVersion,
      connected: store.state.connectionState === "connected",
    }),
    ({ tid, connected }) => {
      if (tid && connected) {
        untrack(() => actions.hydrateThread(tid));
      }
    },
  );

  createEffect(
    () => store.state.connectedVersion,
    (ver) => {
      if (ver > 0) {
        untrack(() => {
          actions.restorePtys();
          snoozeClock.checkNow();
          void actions
            .listHarnesses()
            .then((list) => {
              setHarnesses(list);
              if (!untrack(defaultHarnessId) && list.length > 0) {
                const initial = list.find((h) => h.available) ?? list[0]!;
                setDefaultHarnessId(initial.id);
                setDefaultModel(initial.default_model ?? "");
              }
            })
            .catch(() => {
              // Older server builds may not expose harness.list yet.
            });
        });
      }
    },
  );

  // Sync live active-run and attention counts to the thin Tauri 2 host shell (no-op in browsers).
  createEffect(
    () => activeRunsCount(),
    (count) => {
      if (isTauriRuntime()) {
        void setTauriActiveRuns(count);
      }
    },
  );
  createEffect(
    () => attentionCount(),
    (count) => {
      if (isTauriRuntime()) {
        void setTauriAttentionCount(count);
      }
    },
  );

  // Replay deferred deep links in strict FIFO order once snapshot hydrates so thread selection
  // and compose prefill stay paired across batches. Empty snapshots preserve queued compose text
  // until the first thread arrives; resolved missing threads never stall later valid links.
  createEffect(
    () => ({
      count: store.state.threads.length,
      snap: store.state.snapshotVersion,
      tid: selectedThreadId(),
    }),
    ({ count, snap, tid }) => {
      untrack(() => {
        if (pendingDeepLinks.length === 0 || (snap === 0 && count === 0)) {
          return;
        }
        const queued = pendingDeepLinks;
        pendingDeepLinks = [];
        const remaining: TauriDeepLinkEvent[] = [];
        let currentTid: ThreadId | undefined =
          tid ?? store.state.threads.find((t) => !t.archived)?.id;
        let skipComposeUntilNextThread = false;
        for (let i = 0; i < queued.length; i += 1) {
          const ev = queued[i]!;
          if (ev.kind === "open_thread") {
            if (store.getThread(ev.thread_id)) {
              actions.selectThread(ev.thread_id);
              currentTid = ev.thread_id;
              skipComposeUntilNextThread = false;
            } else if (snap === 0) {
              remaining.push(...queued.slice(i));
              break;
            } else {
              // Target thread absent after snapshot hydration: never dump its draft elsewhere
              // and never stall subsequent valid links.
              skipComposeUntilNextThread = true;
              if (currentTid) {
                store.setThreadNotice(currentTid, {
                  kind: "warn",
                  text: "Deep-link thread was not found in this workspace.",
                });
              } else {
                setDeepLinkNotice("Deep-link thread was not found in this workspace.");
              }
            }
          } else if (ev.kind === "prefill_compose") {
            if (skipComposeUntilNextThread) {
              continue;
            }
            if (currentTid) {
              applyDeepLinkCompose(currentTid, ev.text);
            } else {
              remaining.push(ev);
            }
          }
        }
        if (skipComposeUntilNextThread) {
          skipComposeUntilThreadSelected = true;
        }
        if (remaining.length > 0) {
          pendingDeepLinks = remaining;
        }
      });
    },
  );

  onSettled(() => {
    const skipAutoConnect = !deps.externalConnection;
    const detachLifecycle = attachAppLifecycle({
      ...deps,
      externalConnection: deps.externalConnection || skipAutoConnect,
      onDraftChange: () => setDraftVersion((n) => n + 1),
      onTogglePalette: () => {
        setHotkeysOpen(false);
        setPaletteOpen((open) => !open);
      },
    });

    let cancelled = false;
    if (skipAutoConnect) {
      void (async () => {
        const bootstrapToken = extractAndStripBootstrapToken();
        if (bootstrapToken) {
          const exchanged = await exchangeAuthToken(bootstrapToken);
          if (cancelled) {
            return;
          }
          if (!exchanged.ok) {
            setAuthRequired(true);
            setAuthenticated(false);
            setAuthError(exchanged.error ?? "Bootstrap token rejected.");
            return;
          }
        }
        const status = await checkAuthStatus();
        if (cancelled) {
          return;
        }
        if (status && status.auth_required && !status.authenticated) {
          setAuthRequired(true);
          setAuthenticated(false);
          return;
        }
        setAuthRequired(Boolean(status?.auth_required));
        setAuthenticated(status ? status.authenticated : true);
        connection.connect();
      })();
    }

    const unsubColorScheme = subscribeMediaQuery(LIGHT_SCHEME_QUERY, (isLight) => {
      setSystemTheme(isLight ? "light" : "dark");
    });
    const unsubTabletQuery = subscribeMediaQuery(TABLET_MEDIA_QUERY, () => {
      setViewportVersion((v) => v + 1);
    });
    const unsubFoldableQuery = subscribeMediaQuery(FOLDABLE_HORIZONTAL_QUERY, () => {
      setViewportVersion((v) => v + 1);
    });
    const unsubFoldableVerticalQuery = subscribeMediaQuery(FOLDABLE_VERTICAL_QUERY, () => {
      setViewportVersion((v) => v + 1);
    });

    // Keep --oap-topbar-h synced for vertical-fold grid sizing (zero inline styles).
    let topbarObserver: ResizeObserver | null = null;
    const syncTopbarHeight = (): void => {
      const header = document.querySelector<HTMLElement>("header.topbar");
      if (header && header.offsetHeight > 0) {
        document.documentElement.style.setProperty("--oap-topbar-h", `${header.offsetHeight}px`);
      }
    };
    syncTopbarHeight();
    if (typeof ResizeObserver !== "undefined") {
      const header = document.querySelector<HTMLElement>("header.topbar");
      if (header) {
        topbarObserver = new ResizeObserver(syncTopbarHeight);
        topbarObserver.observe(header);
      }
    }

    // Wire Tauri 2 native host events (100% no-op in plain browsers).
    const tauriUnlisteners: Array<() => void> = [];
    if (isTauriRuntime()) {
      void getTauriRuntimeInfo().then((info) => {
        if (cancelled || !info) {
          return;
        }
        if (info.remote_host) {
          setTauriRemoteHostUrl(info.remote_host);
        }
        if (info.startup_note && !info.server_url && info.mode !== "mobile_remote") {
          setDesktopStartupNote(info.startup_note);
        }
        if (info.mode === "mobile_remote" && isBundledAssetOrigin()) {
          setTauriConnectOpen(true);
        }
      });
      void listenTauriEvent<TauriQuitGuardEvent>("oap://quit-guard-requested", (payload) => {
        if (!cancelled) {
          setQuitGuardActiveRuns(payload.active_runs);
        }
      }).then((fn) => {
        if (fn) {
          if (cancelled) {
            fn();
          } else {
            tauriUnlisteners.push(fn);
          }
        }
      });
      void listenTauriEvent<TauriDeepLinkEvent>("oap://deep-link", (payload) => {
        if (cancelled) {
          return;
        }
        if (store.state.snapshotVersion === 0) {
          pendingDeepLinks.push(payload);
        } else if (payload.kind === "open_thread") {
          if (store.getThread(payload.thread_id)) {
            skipComposeUntilThreadSelected = false;
            actions.selectThread(payload.thread_id);
          } else {
            skipComposeUntilThreadSelected = true;
            if (latestSelectedThreadId) {
              store.setThreadNotice(latestSelectedThreadId, {
                kind: "warn",
                text: "Deep-link thread was not found in this workspace.",
              });
            } else {
              setDeepLinkNotice("Deep-link thread was not found in this workspace.");
            }
          }
        } else if (payload.kind === "prefill_compose") {
          if (skipComposeUntilThreadSelected) {
            return;
          }
          const tid =
            latestSelectedThreadId ??
            untrack(selectedThreadId) ??
            store.state.threads.find((t) => !t.archived)?.id;
          if (tid) {
            applyDeepLinkCompose(tid, payload.text);
          } else {
            pendingDeepLinks.push(payload);
          }
        }
      }).then((fn) => {
        if (fn) {
          if (cancelled) {
            fn();
          } else {
            tauriUnlisteners.push(fn);
          }
        }
      });
      void listenTauriEvent<TauriLifecycleEvent>("oap://lifecycle", (payload) => {
        if (cancelled) {
          return;
        }
        if (payload.state === "foreground") {
          connection.resync(true);
        } else if (payload.state === "background") {
          drafts.flush();
        }
      }).then((fn) => {
        if (fn) {
          if (cancelled) {
            fn();
          } else {
            tauriUnlisteners.push(fn);
          }
        }
      });
    }

    let lastGlobalEscAt: number | null = null;
    let lastGlobalEscThreadId: ThreadId | null = null;

    const onGlobalKeyDown = (ev: KeyboardEvent): void => {
      if (
        (ev.metaKey || ev.ctrlKey) &&
        !ev.altKey &&
        // The terminal keeps Ctrl+B for the shell, so Ctrl+Shift+B reaches the cockpit from there.
        (!ev.shiftKey || isTerminalTarget(ev.target)) &&
        ev.key.toLowerCase() === "b" &&
        !isShellControlKey(ev)
      ) {
        if (!paletteOpen() && !hotkeysOpen()) {
          ev.preventDefault();
          toggleRail();
        }
        return;
      }

      if (ev.altKey && !ev.metaKey && !ev.ctrlKey && !ev.shiftKey && ev.key.toLowerCase() === "a") {
        if (!paletteOpen() && !hotkeysOpen() && !hasOpenModalDialog()) {
          const card = document.querySelector<HTMLElement>('[data-approval-card="true"]');
          if (card) {
            ev.preventDefault();
            card.focus();
          }
        }
        return;
      }

      if (
        ev.key === "?" &&
        !ev.metaKey &&
        !ev.ctrlKey &&
        !ev.altKey &&
        !paletteOpen() &&
        !isEditableTarget(ev.target)
      ) {
        ev.preventDefault();
        setHotkeysOpen((open) => !open);
        return;
      }

      // Global Esc Esc interrupt outside inputs and modal overlays (Opus P2-11).
      if (ev.key === "Escape") {
        if (
          ev.defaultPrevented ||
          ev.repeat ||
          ev.metaKey ||
          ev.ctrlKey ||
          ev.altKey ||
          isEditableTarget(ev.target) ||
          paletteOpen() ||
          hotkeysOpen() ||
          railDrawerOpen() ||
          hasOpenModalDialog()
        ) {
          lastGlobalEscAt = null;
          lastGlobalEscThreadId = null;
          return;
        }
        const activeThread = untrack(selectedThread);
        const isActive =
          activeThread !== undefined &&
          (activeThread.status === "working" ||
            activeThread.status === "preparing" ||
            activeThread.status === "waiting");
        if (!isActive || !activeThread) {
          lastGlobalEscAt = null;
          lastGlobalEscThreadId = null;
          return;
        }
        const now = Date.now();
        if (
          lastGlobalEscAt !== null &&
          lastGlobalEscThreadId === activeThread.id &&
          now - lastGlobalEscAt <= GLOBAL_ESC_INTERRUPT_WINDOW_MS
        ) {
          ev.preventDefault();
          lastGlobalEscAt = null;
          lastGlobalEscThreadId = null;
          actions.interruptThread();
        } else {
          lastGlobalEscAt = now;
          lastGlobalEscThreadId = activeThread.id;
        }
        return;
      }

      lastGlobalEscAt = null;
      lastGlobalEscThreadId = null;
    };

    window.addEventListener("keydown", onGlobalKeyDown);
    return () => {
      cancelled = true;
      window.removeEventListener("keydown", onGlobalKeyDown);
      unsubColorScheme?.();
      unsubTabletQuery?.();
      unsubFoldableQuery?.();
      unsubFoldableVerticalQuery?.();
      topbarObserver?.disconnect();
      for (const unlisten of tauriUnlisteners) {
        unlisten();
      }
      detachLifecycle();
      if (!deps.externalConnection) {
        connection.dispose();
      }
    };
  });

  const openSessionInspector = (threadId: ThreadId, title?: string): void => {
    setSessionInspectorThreadId(threadId);
    setSessionInspectorTitle(title ?? store.getThread(threadId)?.title ?? threadId);
  };

  const defaultRestackBaseRef = createMemo(() => {
    const ws = selectedWorkspace();
    if (ws?.base_ref?.trim()) {
      return ws.base_ref.trim();
    }
    const project = ws ? store.getProject(ws.project_id) : undefined;
    return project?.default_branch?.trim() || "main";
  });

  const paletteItems = createMemo(() => {
    const base = buildPaletteItems({
      diffOpen: diffOpen(),
      ptyOpen: ptyOpen(),
      threads: store.state.threads,
      onToggleDiff: toggleDiff,
      onTogglePty: togglePty,
      onToggleMode: actions.toggleMode,
      onSelectThread: (id) => actions.selectThread(id),
    });
    const tid = selectedThreadId();
    const activeThread = selectedThread();
    const tTitle = activeThread?.title;
    const wsId = activeWorkspaceId();
    return [
      {
        id: "cmd-toggle-rail",
        group: "View",
        label: railExpanded() ? "Collapse workspace rail" : "Expand workspace rail",
        shortcut: formatModShortcut("B"),
        onSelect: toggleRail,
      },
      {
        id: "cmd-toggle-theme",
        group: "View",
        label: theme() === "dark" ? "Switch to light theme" : "Switch to dark theme",
        onSelect: toggleTheme,
      },
      ...(tid && activeThread
        ? [
            ...(!activeThread.archived
              ? [
                  {
                    id: "cmd-thread-pin",
                    group: "Thread",
                    label: activeThread.pinned ? "Unpin thread" : "Pin thread",
                    onSelect: () =>
                      void actions.setThreadTriage(tid, {
                        action: activeThread.pinned ? "unpin" : "pin",
                      }),
                  },
                  {
                    id: "cmd-thread-snooze",
                    group: "Thread",
                    label: activeThread.snoozed ? "Unsnooze thread" : "Snooze thread (1h)",
                    onSelect: () =>
                      void actions.setThreadTriage(
                        tid,
                        activeThread.snoozed
                          ? { action: "unsnooze" }
                          : { action: "snooze", untilMs: Date.now() + 60 * 60 * 1000 },
                      ),
                  },
                  {
                    id: "cmd-thread-settle",
                    group: "Thread",
                    label: activeThread.settled ? "Unsettle thread" : "Settle thread",
                    onSelect: () =>
                      void actions.setThreadTriage(tid, {
                        action: activeThread.settled ? "unsettle" : "settle",
                      }),
                  },
                ]
              : []),
            {
              id: "cmd-thread-archive",
              group: "Thread",
              label: activeThread.archived ? "Unarchive thread" : "Archive thread",
              onSelect: () =>
                void actions.setThreadTriage(tid, {
                  action: activeThread.archived ? "unarchive" : "archive",
                }),
            },
            {
              id: "cmd-session-inspector",
              group: "Thread",
              label: "Inspect thread history & context edits",
              onSelect: () => openSessionInspector(tid, tTitle),
            },
          ]
        : []),
      ...(store.state.workspaces.length > 0
        ? [
            {
              id: "cmd-session-import",
              group: "Thread",
              label: "Import or attach CLI session",
              onSelect: () => setImportOpen(true),
            },
          ]
        : []),
      ...(wsId
        ? [
            {
              id: "cmd-guidance-inspector",
              group: "Workspace",
              label: "Inspect guidance & skills",
              onSelect: () => setGuidanceOpen(true),
            },
            {
              id: "cmd-git-restack",
              group: "Git (Advanced)",
              label: "Restack commits",
              onSelect: () => setRestackOpen(true),
            },
          ]
        : []),
      {
        id: "cmd-hotkeys",
        group: "Help",
        label: "Keyboard shortcuts",
        shortcut: "?",
        onSelect: () => setHotkeysOpen(true),
      },
      ...base,
    ];
  });

  return (
    <div class="cockpit-shell">
      <TopBar
        connectionState={store.state.connectionState}
        diffOpen={diffOpen()}
        ptyOpen={ptyOpen()}
        railExpanded={railExpanded()}
        brandHeading={hasProjects()}
        showPaneControls={hasProjects()}
        theme={theme()}
        showSignOut={authRequired() && authenticated()}
        onSignOut={handleSignOut}
        onToggleRail={toggleRail}
        onOpenPalette={() => {
          setHotkeysOpen(false);
          setPaletteOpen(true);
        }}
        onToggleDiff={toggleDiff}
        onTogglePty={togglePty}
        onToggleTheme={toggleTheme}
        onOpenHotkeys={() => {
          setPaletteOpen(false);
          setHotkeysOpen(true);
        }}
      />

      <Show when={signOutError()}>
        {(err) => (
          <div class="redirect-notice" role="alert" data-testid="signout-error-banner">
            <span>{err()}</span>
            <button
              type="button"
              class="btn btn-ghost btn-sm"
              onClick={() => setSignOutError(null)}
            >
              Dismiss
            </button>
          </div>
        )}
      </Show>

      <Show when={desktopStartupNote()}>
        {(note) => (
          <div class="redirect-notice" role="alert" data-testid="desktop-startup-note">
            <span>{note()}</span>
            <button
              type="button"
              class="btn btn-ghost btn-sm"
              onClick={() => setDesktopStartupNote(null)}
            >
              Dismiss
            </button>
          </div>
        )}
      </Show>

      <Show when={deepLinkNotice()}>
        {(note) => (
          <div class="redirect-notice" role="alert" data-testid="deep-link-notice">
            <span>{note()}</span>
            <button
              type="button"
              class="btn btn-ghost btn-sm"
              onClick={() => setDeepLinkNotice(null)}
            >
              Dismiss
            </button>
          </div>
        )}
      </Show>

      <div class="cockpit-body">
        <main
          class={[
            "cockpit-main",
            {
              "diff-collapsed": !diffOpen(),
              "rail-collapsed": railCollapsed(),
              "onboarding-mode": !hasProjects(),
            },
          ]}
          data-mobile-tab={mobileTab()}
        >
          <Show
            when={hasProjects()}
            fallback={
              <Show
                when={store.state.snapshotVersion > 0}
                fallback={
                  <section class="onboarding-shell" aria-label="Loading workspace">
                    <div class="onboarding-card" role="status" data-testid="workspace-loading">
                      <p class="onboarding-lead">Loading workspace…</p>
                    </div>
                  </section>
                }
              >
                <OnboardingEmptyState
                  connectionState={store.state.connectionState}
                  busy={registeringProject()}
                  error={registerError()}
                  onRegisterProject={handleRegisterProject}
                />
              </Show>
            }
          >
            <WorkspaceRail
              projects={store.state.projects}
              workspaces={store.state.workspaces}
              threads={store.state.threads}
              approvals={store.state.approvals}
              selectedThreadId={selectedThreadId()}
              connectionState={store.state.connectionState}
              collapsed={railCollapsed()}
              drawerOpen={railDrawerOpen()}
              shortcutsDisabled={railShortcutsDisabled()}
              onSelectThread={(id) => actions.selectThread(id)}
              onCreateThread={(wsId) => {
                const chosen = harnesses().find((h) => h.id === defaultHarnessId());
                void actions.createThread(wsId, {
                  harness: chosen?.kind,
                  harnessId: chosen?.id,
                  model: defaultModel().trim() || undefined,
                });
              }}
              onCreateWorktreeThread={(projectId, workspace) => {
                const chosen = harnesses().find((h) => h.id === defaultHarnessId());
                void actions.createWorktreeThread(projectId, workspace, {
                  harness: chosen?.kind,
                  harnessId: chosen?.id,
                  model: defaultModel().trim() || undefined,
                });
              }}
              onUnarchiveThread={(tid) =>
                void actions.setThreadTriage(tid, { action: "unarchive" })
              }
              onCloseDrawer={() => setRailDrawerOpen(false)}
            />
            <ThreadView
              thread={displayThread()}
              workspace={selectedWorkspace()}
              onTriage={(op) => {
                const t = displayThread();
                if (t) {
                  return actions.setThreadTriage(t.id, op);
                }
              }}
              events={activeThreadEvents()}
              ephemeralDeltas={activeEphemeralDeltas()}
              loadingTranscript={transcriptLoading()}
              hasEarlierEvents={activeHistory()?.hasMore}
              loadingEarlierEvents={activeHistory()?.loadingEarlier}
              onLoadEarlierEvents={() => withThread((tid) => actions.loadEarlierEvents(tid))}
              onRetryCheckpoint={(turnId) =>
                withThread((tid) => actions.retryCheckpoint(tid, turnId))
              }
              approvals={activePendingApprovals()}
              approvalBusyById={store.state.approvalBusyById}
              approvalErrorById={store.state.approvalErrorById}
              commandOutput={activeCommandOutput()}
              draft={readActiveDraft()}
              approvalRedirectNotice={null}
              onDismissRedirectNotice={dismissActiveNotice}
              threadNotice={threadPaneNotice()}
              onDismissThreadNotice={dismissActiveNotice}
              availablePaths={availablePaths()}
              onOpenHotkeys={() => {
                setPaletteOpen(false);
                setHotkeysOpen(true);
              }}
              onRunShell={(command, attachToContext) => {
                const wsId = selectedWorkspace()?.id;
                if (wsId) {
                  void actions.runComposerShell(wsId, command, attachToContext);
                }
              }}
              onDraftChange={(partial) => withThread((tid) => drafts.patch(tid, partial))}
              onSend={() => {
                const tid = selectedThreadId();
                const overrideHarnessId = tid ? harnessOverrideByThread()[tid] : undefined;
                const overrideModel = tid ? modelOverrideByThread()[tid] : undefined;
                const resolvedHarness = overrideHarnessId
                  ? harnesses().find((h) => h.id === overrideHarnessId)
                  : undefined;
                const trimmedOverrideModel = overrideModel?.trim();
                const shouldClearModel = overrideModel !== undefined && !trimmedOverrideModel;
                const sendPromise = actions.sendPrompt(drafts.get(tid ?? ""), undefined, {
                  ...(overrideHarnessId
                    ? {
                        harnessId: overrideHarnessId,
                        ...(resolvedHarness ? { harness: resolvedHarness.kind } : {}),
                      }
                    : {}),
                  ...(trimmedOverrideModel
                    ? { model: trimmedOverrideModel }
                    : shouldClearModel
                      ? { clearModel: true }
                      : {}),
                });
                return sendPromise.then((disposition) => {
                  if (
                    !tid ||
                    disposition === undefined ||
                    disposition === "steered" ||
                    drafts.get(tid).text.trim().length > 0
                  ) {
                    return;
                  }
                  if (overrideHarnessId) {
                    setHarnessOverrideByThread((prev) => {
                      if (prev[tid] !== overrideHarnessId) {
                        return prev;
                      }
                      const next = { ...prev };
                      delete next[tid];
                      return next;
                    });
                  }
                  if (overrideModel !== undefined) {
                    setModelOverrideByThread((prev) => {
                      if (prev[tid] !== overrideModel) {
                        return prev;
                      }
                      const next = { ...prev };
                      delete next[tid];
                      return next;
                    });
                  }
                });
              }}
              onInterrupt={actions.interruptThread}
              onToggleMode={actions.toggleMode}
              onSetInteractionMode={(mode) =>
                withThread((tid) => void actions.setInteractionMode(tid, mode))
              }
              onVerbosityChange={actions.setVerbosity}
              harnesses={harnesses()}
              selectedHarnessId={activeThreadHarnessId()}
              selectedModel={activeThreadModel()}
              onSelectHarness={(h) => {
                const tid = selectedThreadId();
                if (tid) {
                  setHarnessOverrideByThread((prev) => ({ ...prev, [tid]: h.id }));
                  setModelOverrideByThread((prev) => ({ ...prev, [tid]: h.default_model ?? "" }));
                } else {
                  setDefaultHarnessId(h.id);
                  setDefaultModel(h.default_model ?? "");
                }
              }}
              onSelectModel={(model) => {
                const tid = selectedThreadId();
                if (tid) {
                  setModelOverrideByThread((prev) => ({ ...prev, [tid]: model }));
                } else {
                  setDefaultModel(model);
                }
              }}
              trustStatus={activeTrustStatus()}
              onInspectTrust={() => {
                setTrustModalOpen(true);
                const wsId = activeWorkspaceId();
                if (wsId) {
                  refreshTrustStatus(wsId);
                }
              }}
              onOpenInTerminal={() => {
                const thread = selectedThread();
                const ws = selectedWorkspace();
                if (thread && ws) {
                  void actions.openThreadInTerminal(thread.id, ws.id, ws.name);
                }
              }}
              onForkThread={(atTurnId) =>
                withThread((tid) => void actions.forkThread(tid, atTurnId))
              }
              onRequestRevert={(turnId) => setRevertTargetTurnId(turnId)}
              onOpenHandoff={() => setHandoffOpen(true)}
              onOpenSessionInspector={() =>
                withThread((tid) => openSessionInspector(tid, selectedThread()?.title))
              }
              onOpenGuidanceInspector={() => setGuidanceOpen(true)}
              onOpenSessionImport={() => setImportOpen(true)}
              onOpenRestack={() => setRestackOpen(true)}
              pendingCommentCount={activeComments().length}
              onInsertReviewComments={handleInsertReviewComments}
              onResolveApproval={actions.resolveApproval}
              onEditQueued={actions.editQueued}
              onPromoteQueued={actions.promoteQueued}
              onRemoveQueued={actions.removeQueued}
            />
            <Show when={showDiffPane()}>
              <DiffPane
                diff={diffState().data}
                activeThreadId={selectedThreadId()}
                activeWorkspaceId={activeWorkspaceId()}
                activeLatestTurnId={activeLatestTurnId()}
                diffLatestTurnId={diffState().latestTurnId ?? null}
                activeFreshnessKey={activeFreshnessKey()}
                diffFreshnessKey={diffState().freshnessKey ?? ""}
                gitBase={diffState().gitBase}
                stale={diffState().stale}
                online={isOnline()}
                error={activeDiffError()}
                notice={diffPaneNotice()}
                scope={diffScope()}
                loading={diffState().loading}
                comments={activeComments()}
                busyAction={busyGitAction()}
                onScopeChange={(scope) => {
                  setDiffScope(scope);
                  withThread((tid) => actions.refreshDiff(tid, scope));
                }}
                onRefresh={() => withThread((tid) => actions.refreshDiff(tid, diffScope()))}
                onRetry={() => withThread((tid) => actions.retryDiff(tid))}
                onDismissNotice={dismissActiveNotice}
                onAddComment={handleAddComment}
                onRemoveComment={(cid) =>
                  withThread((tid) => updateComments((prev) => removeCommentChip(prev, tid, cid)))
                }
                onInsertCommentsToComposer={handleInsertReviewComments}
                onCommit={(msg, push, opts) => {
                  const tid = selectedThreadId();
                  return tid
                    ? actions.commit(tid, {
                        message: msg,
                        stageAll: opts?.stageAll ?? false,
                        paths: opts?.paths ?? [],
                        push,
                        expectedDiffSha256: opts?.expectedDiffSha256,
                      })
                    : false;
                }}
                onOpenPr={(title, body) => {
                  const tid = selectedThreadId();
                  return tid ? actions.openPr(tid, { title, body }) : false;
                }}
              />
            </Show>
          </Show>
        </main>

        <PtyDrawer
          open={ptyOpen()}
          session={activePtySession()}
          buffer={activePtyBuffer()}
          selectedWorkspaceId={activeWorkspaceId()}
          selectedWorkspaceName={activeWorkspaceName()}
          theme={theme()}
          online={isOnline()}
          surfaceFactory={props.ptySurfaceFactory}
          onOpenPty={actions.openPty}
          onClosePty={(wsId) => {
            void actions.closePty(wsId);
          }}
          onCloseSession={(session) => {
            if (session.purpose === "agent" && session.threadId) {
              void actions.closeAgentPty(session.threadId);
            } else {
              void actions.closePty(session.workspaceId);
            }
          }}
          onSendInput={(ptyId, data) => connection.sendPtyInput(ptyId, data)}
          onResize={(ptyId, c, r) => connection.sendPtyResize(ptyId, c, r)}
          onReattachPty={actions.reattachPty}
          onClearError={(ptyId) => store.clearPtyError(ptyId)}
          onHide={() => setPtyOpen(false)}
        />
      </div>

      <Show when={hasProjects()}>
        <MobileTabBar
          activeTab={mobileTab()}
          ptyOpen={ptyOpen()}
          attentionCount={attentionCount()}
          onSelectTab={(tab) => {
            if (tab === "diff") {
              setDiffOpen(true);
            }
            setMobileTab(tab);
          }}
          onTogglePty={togglePty}
        />
      </Show>

      <CommandPalette
        open={paletteOpen()}
        items={paletteItems()}
        onClose={() => setPaletteOpen(false)}
        onSearchSessions={
          isOnline()
            ? (q) => actions.findSessions({ query: q, limit: 12 }).then((res) => res.hits)
            : undefined
        }
        onSelectSearchHit={(hit) => {
          if (store.getThread(hit.thread_id)) {
            actions.selectThread(hit.thread_id);
          } else {
            openSessionInspector(hit.thread_id, hit.title);
          }
        }}
      />

      <HotkeysModal open={hotkeysOpen()} onClose={() => setHotkeysOpen(false)} />

      <SessionInspectorModal
        open={sessionInspectorThreadId() !== null}
        threadId={sessionInspectorThreadId()}
        threadTitle={sessionInspectorTitle()}
        onClose={() => setSessionInspectorThreadId(null)}
        onLoad={actions.readSession}
      />

      <SessionImportModal
        open={importOpen()}
        workspaces={store.state.workspaces}
        activeWorkspaceId={activeWorkspaceId()}
        harnesses={harnesses()}
        onClose={() => setImportOpen(false)}
        onImport={actions.importSession}
        onAttach={actions.attachCliSession}
        onOpenThread={(tid) => actions.selectThread(tid)}
      />

      <GuidanceInspectorModal
        open={guidanceOpen()}
        workspaceId={activeWorkspaceId()}
        workspaceName={activeWorkspaceName()}
        onClose={() => setGuidanceOpen(false)}
        onInspect={actions.inspectGuidance}
      />

      <RestackModal
        open={restackOpen()}
        workspaceId={activeWorkspaceId()}
        workspaceName={activeWorkspaceName()}
        defaultBaseRef={defaultRestackBaseRef()}
        threadId={selectedThreadId()}
        onClose={() => setRestackOpen(false)}
        onListCommits={actions.listRestackCommits}
        onRestack={actions.restackCommits}
      />

      <TrustConfigModal
        open={trustModalOpen()}
        workspaceName={activeWorkspaceName()}
        workspaceId={activeWorkspaceId()}
        status={activeTrustStatus()}
        loading={trustLoading()}
        busy={trustBusy()}
        error={trustError()}
        onClose={() => setTrustModalOpen(false)}
        onRefresh={refreshTrustStatus}
        onGrantTrust={handleGrantTrust}
      />

      <HandoffModal
        open={handoffOpen()}
        thread={displayThread()}
        harnesses={harnesses()}
        relevantFiles={availablePaths()}
        onClose={() => setHandoffOpen(false)}
        onGenerateDraft={actions.draftHandoff}
        onLaunch={handleLaunchHandoff}
      />

      <RevertDialog
        open={revertTargetTurnId() !== null}
        targetTurnId={revertTargetTurnId()}
        busy={revertBusy()}
        onCancel={() => setRevertTargetTurnId(null)}
        onConfirm={(turnId, restoreFiles) => {
          const tid = selectedThreadId();
          if (!tid) {
            return;
          }
          setRevertBusy(true);
          void actions.revertThread(tid, turnId, restoreFiles).finally(() => {
            setRevertBusy(false);
            setRevertTargetTurnId(null);
          });
        }}
      />

      <AuthModal
        open={authRequired() && !authenticated()}
        busy={authBusy()}
        error={authError()}
        onSubmit={handleAuthSubmit}
      />

      <TauriConnectCard
        open={tauriConnectOpen()}
        initialUrl={tauriRemoteHostUrl()}
        busy={tauriConnectBusy()}
        error={tauriConnectError()}
        onConnect={handleTauriConnect}
      />

      <QuitGuardDialog
        open={quitGuardActiveRuns() !== null}
        activeRuns={quitGuardActiveRuns() ?? 0}
        onStayOpen={() => {
          setQuitGuardActiveRuns(null);
          void confirmTauriQuit(false);
        }}
        onQuitAnyway={() => {
          setQuitGuardActiveRuns(null);
          void confirmTauriQuit(true);
        }}
      />
    </div>
  );
}
