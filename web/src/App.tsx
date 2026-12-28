import { Show, createEffect, createMemo, createSignal, onSettled, untrack } from "solid-js";
import {
  HotkeysModal,
  MobileTabBar,
  OnboardingEmptyState,
  TopBar,
  formatModShortcut,
} from "./components/CockpitChrome";
import { CommandPalette } from "./components/CommandPalette";
import { DiffPane, type ReviewCommentMeta } from "./components/DiffPane";
import { PtyDrawer } from "./components/PtyDrawer";
import { ThreadView } from "./components/ThreadView";
import { WorkspaceRail } from "./components/WorkspaceRail";
import type { DiffScope, ThreadId } from "./generated/protocol";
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
} from "./runtime/actions";
import {
  OapConnection,
  RpcError,
  RpcTransportError,
  generateCommandId,
} from "./runtime/connection";
import type { ComposerDraftStore, ThreadDraft } from "./runtime/drafts";
import { isShellControlKey, isTerminalTarget } from "./runtime/platform";
import { buildRailModel } from "./runtime/railModel";
import { createSnoozeWakeClock } from "./runtime/snoozeClock";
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

const TABLET_MEDIA_QUERY = "(min-width: 768px) and (max-width: 1120px)";
const PHONE_MEDIA_QUERY = "(max-width: 767px)";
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
  const deps = untrack(() => initCockpitRuntime(props));
  const { store, drafts, connection } = deps;
  const [selectedThreadId, setSelectedThreadId] = createSignal<ThreadId | null>(null);
  const [draftVersion, setDraftVersion] = createSignal(0);
  const [paletteOpen, setPaletteOpen] = createSignal(false);
  const [hotkeysOpen, setHotkeysOpen] = createSignal(false);
  const [diffOpen, setDiffOpen] = createSignal(true);
  const [ptyOpen, setPtyOpen] = createSignal(false);
  const [railCollapsed, setRailCollapsed] = createSignal(false);
  const [railDrawerOpen, setRailDrawerOpen] = createSignal(false);
  const [viewportVersion, setViewportVersion] = createSignal(0);
  const [mobileTab, setMobileTab] = createSignal<"rail" | "thread" | "diff">("thread");
  const [diffScope, setDiffScope] = createSignal<DiffScope>("turn");
  const [diffState, setDiffState] = createSignal<ScopedDiffState>(EMPTY_DIFF_STATE);
  const [transcriptLoading, setTranscriptLoading] = createSignal(false);
  const [commentsByThread, setCommentsByThread] = createSignal<CommentChipMap>({});
  const [busyGitAction, setBusyGitAction] = createSignal<string | null>(null);
  const [ptyByWorkspace, setPtyByWorkspace] = createSignal<PtySessionMap>({});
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
    if (isTabletViewport()) {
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
    getSelectedThreadId: () => untrack(selectedThreadId),
    getDiffScope: () => untrack(diffScope),
    getDiffState: () => untrack(diffState),
    getPtyForWorkspace: (wsId) => untrack(ptyByWorkspace)[wsId],
    onDiffState: setDiffState,
    onTranscriptLoading: setTranscriptLoading,
    onBusyGitAction: setBusyGitAction,
    onOpenPtyDrawer: () => setPtyOpen(true),
    onPtySessionChanged: (wsId, session) =>
      setPtyByWorkspace((prev) => updatePtySessionMap(prev, wsId, session)),
    onThreadSelected: (threadId) => {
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
    return isTabletViewport() ? drawer : !collapsed;
  };

  const selectedThread = createMemo(() =>
    selectedThreadId() ? store.getThread(selectedThreadId()!) : undefined,
  );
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
  const activePtySession = createMemo<PtySessionState | null>(() =>
    resolveActivePtySession(store, selectedWorkspace()?.id, ptyByWorkspace()),
  );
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
  const activePendingApprovals = createMemo(() => {
    const tid = selectedThreadId();
    return tid ? store.getPendingApprovalsForThread(tid) : [];
  });
  const activeComments = createMemo(() => commentsByThread()[selectedThreadId() ?? ""] ?? []);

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
    setCommentsByThread((prev) =>
      appendCommentChip(prev, tid, { id, filePath, line, body, ...meta }),
    );
    return id;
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
    (input) => untrack(() => applySelectionDiffSync(actions, input)),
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
        });
      }
    },
  );

  onSettled(() => {
    const detachLifecycle = attachAppLifecycle({
      ...deps,
      onDraftChange: () => setDraftVersion((n) => n + 1),
      onTogglePalette: () => {
        setHotkeysOpen(false);
        setPaletteOpen((open) => !open);
      },
    });

    const unsubColorScheme = subscribeMediaQuery(LIGHT_SCHEME_QUERY, (isLight) => {
      setSystemTheme(isLight ? "light" : "dark");
    });
    const unsubTabletQuery = subscribeMediaQuery(TABLET_MEDIA_QUERY, () => {
      setViewportVersion((v) => v + 1);
    });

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
      window.removeEventListener("keydown", onGlobalKeyDown);
      unsubColorScheme?.();
      unsubTabletQuery?.();
      detachLifecycle();
    };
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
              <OnboardingEmptyState
                connectionState={store.state.connectionState}
                busy={registeringProject()}
                error={registerError()}
                onRegisterProject={handleRegisterProject}
              />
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
              onCreateThread={actions.createThread}
              onCloseDrawer={() => setRailDrawerOpen(false)}
            />
            <ThreadView
              thread={displayThread()}
              workspace={selectedWorkspace()}
              events={activeThreadEvents()}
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
              onSend={() => actions.sendPrompt(drafts.get(selectedThreadId() ?? ""))}
              onInterrupt={actions.interruptThread}
              onToggleMode={actions.toggleMode}
              onVerbosityChange={actions.setVerbosity}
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
                  withThread((tid) =>
                    setCommentsByThread((prev) => removeCommentChip(prev, tid, cid)),
                  )
                }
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
      />

      <HotkeysModal open={hotkeysOpen()} onClose={() => setHotkeysOpen(false)} />
    </div>
  );
}
