import { Show, createEffect, createMemo, createSignal, onSettled, untrack } from "solid-js";
import { MobileTabBar, TopBar } from "./components/CockpitChrome";
import { CommandPalette } from "./components/CommandPalette";
import { DiffPane } from "./components/DiffPane";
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
  wakeDueThreads,
  type CommentChipMap,
  type PtySessionMap,
  type PtySessionState,
  type ScopedDiffState,
} from "./runtime/actions";
import type { OapConnection } from "./runtime/connection";
import type { ComposerDraftStore, ThreadDraft } from "./runtime/drafts";
import { createSnoozeWakeClock } from "./runtime/snoozeClock";
import type { CockpitStore } from "./runtime/store";

export interface AppProps {
  readonly wsUrl?: string;
  readonly store?: CockpitStore;
  readonly connection?: OapConnection;
  readonly draftStore?: ComposerDraftStore;
}

export function App(props: AppProps) {
  const deps = untrack(() => initCockpitRuntime(props));
  const { store, drafts, connection } = deps;
  const [selectedThreadId, setSelectedThreadId] = createSignal<ThreadId | null>(null);
  const [draftVersion, setDraftVersion] = createSignal(0);
  const [paletteOpen, setPaletteOpen] = createSignal(false);
  const [diffOpen, setDiffOpen] = createSignal(true);
  const [ptyOpen, setPtyOpen] = createSignal(false);
  const [railDrawerOpen, setRailDrawerOpen] = createSignal(false);
  const [mobileTab, setMobileTab] = createSignal<"rail" | "thread" | "diff">("thread");
  const [diffScope, setDiffScope] = createSignal<DiffScope>("turn");
  const [diffState, setDiffState] = createSignal<ScopedDiffState>(EMPTY_DIFF_STATE);
  const [transcriptLoading, setTranscriptLoading] = createSignal(false);
  const [commentsByThread, setCommentsByThread] = createSignal<CommentChipMap>({});
  const [busyGitAction, setBusyGitAction] = createSignal<string | null>(null);
  const [ptyByWorkspace, setPtyByWorkspace] = createSignal<PtySessionMap>({});
  const [redirectNotice, setRedirectNotice] = createSignal<string | null>(null);

  const toggleDiff = () => setDiffOpen((v) => !v);
  const togglePty = () => setPtyOpen((v) => !v);
  const withThread = (fn: (tid: ThreadId) => void) => {
    const tid = selectedThreadId();
    if (tid) fn(tid);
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
    onRedirectNotice: setRedirectNotice,
    onBusyGitAction: setBusyGitAction,
    onPtySessionChanged: (wsId, session) =>
      setPtyByWorkspace((prev) => updatePtySessionMap(prev, wsId, session)),
    onThreadSelected: (threadId) => {
      setSelectedThreadId(threadId);
      setRailDrawerOpen(false);
      setMobileTab("thread");
    },
  });

  const selectedThread = createMemo(() =>
    selectedThreadId() ? store.getThread(selectedThreadId()!) : undefined,
  );
  const selectedWorkspace = createMemo(() =>
    selectedThread() ? store.getWorkspace(selectedThread()!.workspace_id) : undefined,
  );
  const activePtySession = createMemo<PtySessionState | null>(() =>
    resolveActivePtySession(store, selectedWorkspace()?.id, ptyByWorkspace()),
  );
  const activeDraft = createMemo<ThreadDraft>(() => {
    void draftVersion();
    return drafts.get(selectedThreadId() ?? "");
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

  createSnoozeWakeClock(
    () => toSnoozeEntries(store.state.threads),
    (dueIds) => wakeDueThreads(store, connection, dueIds),
  );

  createEffect(
    () => readSelectionDiffInput(store, selectedThreadId(), selectedThread(), diffScope()),
    (input) => applySelectionDiffSync(actions, input),
  );

  createEffect(
    () => ({
      tid: selectedThreadId(),
      snapVer: store.state.snapshotVersion,
      connected: store.state.connectionState === "connected",
    }),
    ({ tid, connected }) => {
      if (tid && connected) actions.hydrateThread(tid);
    },
  );

  createEffect(
    () => store.state.connectedVersion,
    (ver) => {
      if (ver > 0) actions.restorePtys();
    },
  );

  onSettled(() =>
    attachAppLifecycle({
      ...deps,
      onDraftChange: () => setDraftVersion((n) => n + 1),
      onTogglePalette: () => setPaletteOpen((open) => !open),
    }),
  );

  const paletteItems = createMemo(() =>
    buildPaletteItems({
      diffOpen: diffOpen(),
      ptyOpen: ptyOpen(),
      threads: store.state.threads,
      onToggleDiff: toggleDiff,
      onTogglePty: togglePty,
      onToggleMode: actions.toggleMode,
      onSelectThread: (id) => actions.selectThread(id),
    }),
  );

  return (
    <div class="cockpit-shell">
      <TopBar
        connectionState={store.state.connectionState}
        diffOpen={diffOpen()}
        ptyOpen={ptyOpen()}
        onToggleRail={() => setRailDrawerOpen((v) => !v)}
        onOpenPalette={() => setPaletteOpen(true)}
        onToggleDiff={toggleDiff}
        onTogglePty={togglePty}
      />

      <div class="cockpit-body">
        <main
          class={["cockpit-main", { "diff-collapsed": !diffOpen() }]}
          data-mobile-tab={mobileTab()}
        >
          <WorkspaceRail
            projects={store.state.projects}
            workspaces={store.state.workspaces}
            threads={store.state.threads}
            approvals={store.state.approvals}
            selectedThreadId={selectedThreadId()}
            drawerOpen={railDrawerOpen()}
            onSelectThread={(id) => actions.selectThread(id)}
            onCreateThread={actions.createThread}
          />
          <ThreadView
            thread={selectedThread()}
            workspace={selectedWorkspace()}
            events={selectedThreadId() ? store.getThreadEvents(selectedThreadId()!) : []}
            loadingTranscript={transcriptLoading()}
            hasEarlierEvents={activeHistory()?.hasMore}
            loadingEarlierEvents={activeHistory()?.loadingEarlier}
            onLoadEarlierEvents={() => withThread((tid) => actions.loadEarlierEvents(tid))}
            onRetryCheckpoint={(turnId) =>
              withThread((tid) => actions.retryCheckpoint(tid, turnId))
            }
            approvals={
              selectedThreadId() ? store.getPendingApprovalsForThread(selectedThreadId()!) : []
            }
            commandOutput={activeCommandOutput()}
            draft={activeDraft()}
            approvalRedirectNotice={redirectNotice()}
            onDismissRedirectNotice={() => setRedirectNotice(null)}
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
          <Show when={diffOpen()}>
            <DiffPane
              diff={diffState().data}
              activeThreadId={selectedThreadId()}
              activeWorkspaceId={selectedWorkspace()?.id ?? null}
              activeLatestTurnId={selectedThread()?.latest_turn_id ?? null}
              diffLatestTurnId={diffState().latestTurnId ?? null}
              activeFreshnessKey={activeFreshnessKey()}
              diffFreshnessKey={diffState().freshnessKey ?? ""}
              stale={diffState().stale}
              scope={diffScope()}
              loading={diffState().loading}
              comments={commentsByThread()[selectedThreadId() ?? ""] ?? []}
              busyAction={busyGitAction()}
              onScopeChange={(scope) => {
                setDiffScope(scope);
                withThread((tid) => actions.refreshDiff(tid, scope));
              }}
              onRefresh={() => withThread((tid) => actions.refreshDiff(tid, diffScope()))}
              onAddComment={(p, l, b) =>
                withThread((tid) =>
                  setCommentsByThread((prev) => appendCommentChip(prev, tid, p, l, b)),
                )
              }
              onRemoveComment={(cid) =>
                withThread((tid) =>
                  setCommentsByThread((prev) => removeCommentChip(prev, tid, cid)),
                )
              }
              onCommit={(msg, push) =>
                selectedWorkspace() && actions.commitChanges(selectedWorkspace()!.id, msg, push)
              }
              onOpenPr={(title, body) =>
                selectedWorkspace() && actions.openPullRequest(selectedWorkspace()!.id, title, body)
              }
            />
          </Show>
        </main>

        <PtyDrawer
          open={ptyOpen()}
          session={activePtySession()}
          buffer={activePtySession() ? store.state.ptyOutput[activePtySession()!.ptyId] : undefined}
          selectedWorkspaceId={selectedWorkspace()?.id ?? null}
          selectedWorkspaceName={selectedWorkspace()?.name ?? "Workspace"}
          onOpenPty={actions.openPty}
          onClosePty={actions.closePty}
          onSendInput={(ptyId, data) => connection.sendPtyInput(ptyId, data)}
          onResize={(ptyId, c, r) => connection.sendPtyResize(ptyId, c, r)}
          onReattachPty={actions.reattachPty}
          onClearError={(ptyId) => store.clearPtyError(ptyId)}
          onHide={() => setPtyOpen(false)}
        />
      </div>

      <MobileTabBar
        activeTab={mobileTab()}
        ptyOpen={ptyOpen()}
        onSelectTab={(tab) => {
          if (tab === "diff") setDiffOpen(true);
          setMobileTab(tab);
        }}
        onTogglePty={togglePty}
      />

      <CommandPalette
        open={paletteOpen()}
        items={paletteItems()}
        onClose={() => setPaletteOpen(false)}
      />
    </div>
  );
}
