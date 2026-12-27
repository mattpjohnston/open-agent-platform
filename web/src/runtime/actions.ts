import type { PaletteItem } from "../components/CommandPalette";
import type { ReviewCommentChip } from "../components/DiffPane";
import type {
  ActivityVerbosity,
  ApprovalDecision,
  ApprovalId,
  DiffGetResult,
  DiffScope,
  PtyId,
  Thread,
  ThreadId,
  TurnId,
  WorkspaceId,
} from "../generated/protocol";
import { OapConnection, RpcError, generateCommandId } from "./connection";
import { ComposerDraftStore, type ThreadDraft } from "./drafts";
import {
  clearPersistedPty,
  clearPersistedPtyById,
  readPersistedPtyMap,
  setPersistedPty,
} from "./ptyStorage";
import { createCockpitStore, type CockpitStore } from "./store";

export interface PtySessionState {
  readonly ptyId: PtyId;
  readonly workspaceId: WorkspaceId;
  readonly workspaceName: string;
}

export type PtySessionMap = Record<WorkspaceId, PtySessionState | undefined>;
export type CommentChipMap = Record<string, ReviewCommentChip[]>;

export interface DiffTarget {
  readonly threadId: ThreadId;
  readonly workspaceId: WorkspaceId;
  readonly scope: DiffScope;
  readonly turnId?: TurnId;
  readonly latestTurnId?: TurnId;
  readonly freshnessKey: string;
}

export interface ScopedDiffState {
  readonly target: DiffTarget | null;
  readonly latestTurnId?: TurnId;
  readonly freshnessKey?: string;
  readonly generation: number;
  readonly data: DiffGetResult | null;
  readonly loading: boolean;
  readonly stale: boolean;
}

export const EMPTY_DIFF_STATE: ScopedDiffState = {
  target: null,
  latestTurnId: undefined,
  freshnessKey: undefined,
  generation: 0,
  data: null,
  loading: false,
  stale: false,
};

export function buildDiffFreshnessKey(
  thread:
    | Pick<Thread, "latest_turn_id" | "status" | "last_completed_at_ms" | "last_failure_at_ms">
    | undefined,
  turnVersion: number,
): string {
  if (!thread) {
    return "";
  }
  return `${thread.latest_turn_id ?? ""}|${thread.status}|${thread.last_completed_at_ms ?? ""}|${thread.last_failure_at_ms ?? ""}|${turnVersion}`;
}

export function readSelectionDiffInput(
  store: CockpitStore,
  selectedThreadId: ThreadId | null,
  selectedThread: Thread | undefined,
  scope: DiffScope,
) {
  const first = store.state.threads[0];
  return {
    firstId: first?.id ?? null,
    firstWsId: first?.workspace_id ?? null,
    firstTurnId: first?.latest_turn_id,
    firstFreshness: first ? buildDiffFreshnessKey(first, store.getThreadDiffVersion(first.id)) : "",
    tid: selectedThreadId,
    wsId: selectedThread?.workspace_id ?? null,
    turnId: selectedThread?.latest_turn_id,
    freshness: selectedThread
      ? buildDiffFreshnessKey(selectedThread, store.getThreadDiffVersion(selectedThread.id))
      : "",
    scope,
  };
}

const HYDRATION_PAGE_LIMIT = 200;

export function defaultWsUrl(): string {
  if (typeof window === "undefined") {
    return "ws://127.0.0.1:47319/ws";
  }
  const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
  return `${proto}//${window.location.host}/ws`;
}

export function initCockpitRuntime(options: {
  readonly wsUrl?: string;
  readonly store?: CockpitStore;
  readonly connection?: OapConnection;
  readonly draftStore?: ComposerDraftStore;
}) {
  const store = options.store ?? createCockpitStore();
  const drafts = options.draftStore ?? new ComposerDraftStore();
  const externalConnection = Boolean(options.connection);
  const externalDrafts = Boolean(options.draftStore);
  const connection =
    options.connection ??
    new OapConnection({
      url: options.wsUrl ?? defaultWsUrl(),
      onStateChange: (next) => store.setConnectionState(next),
      onSnapshot: (frame) => store.applySnapshot(frame),
      onEventBatch: (events) => store.applyEventBatch(events),
      onPtyOutput: (frame) => {
        store.appendPtyOutput(frame);
        if (frame.closed) {
          clearPersistedPtyById(frame.pty_id);
        }
      },
      onPtyError: (frame) => store.recordPtyError(frame),
      onCommandOutput: (frame) => store.appendCommandOutput(frame),
    });
  return { store, drafts, connection, externalConnection, externalDrafts };
}

export function applySelectionDiffSync(
  actions: Pick<ReturnType<typeof createCockpitActions>, "selectThread" | "syncDiffSelection">,
  input: ReturnType<typeof readSelectionDiffInput>,
): void {
  if (input.tid === null && input.firstId && input.firstWsId) {
    actions.selectThread(input.firstId, input.scope, {
      workspaceId: input.firstWsId,
      latestTurnId: input.firstTurnId,
      freshnessKey: input.firstFreshness,
    });
  } else if (input.tid && input.wsId) {
    actions.syncDiffSelection(input.tid, input.wsId, input.scope, input.turnId, input.freshness);
  }
}

export function buildPaletteItems(options: {
  readonly diffOpen: boolean;
  readonly ptyOpen: boolean;
  readonly threads: readonly Thread[];
  readonly onToggleDiff: () => void;
  readonly onTogglePty: () => void;
  readonly onToggleMode: () => void;
  readonly onSelectThread: (threadId: ThreadId) => void;
}): readonly PaletteItem[] {
  return [
    {
      id: "cmd-toggle-diff",
      group: "View",
      label: options.diffOpen ? "Hide diff pane" : "Show diff pane",
      onSelect: options.onToggleDiff,
    },
    {
      id: "cmd-toggle-pty",
      group: "View",
      label: options.ptyOpen ? "Hide terminal drawer" : "Show terminal drawer",
      onSelect: options.onTogglePty,
    },
    {
      id: "cmd-toggle-mode",
      group: "Thread",
      label: "Toggle Build / Plan mode",
      shortcut: "Shift+Tab",
      onSelect: options.onToggleMode,
    },
    ...options.threads.map((t) => ({
      id: `thread-${t.id}`,
      group: "Threads",
      label: t.title,
      detail: t.id,
      onSelect: () => options.onSelectThread(t.id),
    })),
  ];
}

export function appendCommentChip(
  map: Record<string, ReviewCommentChip[]>,
  threadId: ThreadId,
  filePath: string,
  line: number,
  body: string,
): Record<string, ReviewCommentChip[]> {
  const chip: ReviewCommentChip = { id: `rc_${Date.now().toString(36)}`, filePath, line, body };
  return { ...map, [threadId]: [...(map[threadId] ?? []), chip] };
}

export function removeCommentChip(
  map: Record<string, ReviewCommentChip[]>,
  threadId: ThreadId,
  commentId: string,
): Record<string, ReviewCommentChip[]> {
  return { ...map, [threadId]: (map[threadId] ?? []).filter((c) => c.id !== commentId) };
}

export function resolveActivePtySession(
  store: CockpitStore,
  workspaceId: WorkspaceId | undefined,
  ptyByWorkspace: PtySessionMap,
): PtySessionState | null {
  if (!workspaceId) {
    return null;
  }
  const session = ptyByWorkspace[workspaceId];
  if (!session) {
    return null;
  }
  const liveName = store.getWorkspace(session.workspaceId)?.name ?? session.workspaceName;
  return liveName === session.workspaceName ? session : { ...session, workspaceName: liveName };
}

export function updatePtySessionMap(
  prev: PtySessionMap,
  workspaceId: WorkspaceId,
  session: PtySessionState | null,
): PtySessionMap {
  const next = { ...prev };
  if (session) {
    next[workspaceId] = session;
  } else {
    delete next[workspaceId];
  }
  return next;
}

export function toSnoozeEntries(
  threads: readonly Thread[],
): ReadonlyArray<{ readonly id: ThreadId; readonly snoozedUntilMs: number | null }> {
  return threads.map((t) => ({
    id: t.id,
    snoozedUntilMs: t.snoozed ? (t.snoozed_until_ms ?? null) : null,
  }));
}

export function attachAppLifecycle(options: {
  readonly drafts: ComposerDraftStore;
  readonly connection: OapConnection;
  readonly externalConnection: boolean;
  readonly externalDrafts: boolean;
  readonly onDraftChange: () => void;
  readonly onTogglePalette: () => void;
}): () => void {
  const unsubDrafts = options.drafts.subscribe(options.onDraftChange);
  if (!options.externalConnection) {
    options.connection.connect();
  }
  const onKeyDown = (ev: KeyboardEvent): void => {
    if ((ev.metaKey || ev.ctrlKey) && ev.key.toLowerCase() === "k") {
      ev.preventDefault();
      options.onTogglePalette();
    }
  };
  window.addEventListener("keydown", onKeyDown);
  return () => {
    unsubDrafts();
    window.removeEventListener("keydown", onKeyDown);
    if (!options.externalConnection) {
      options.connection.dispose();
    }
    if (!options.externalDrafts) {
      options.drafts.dispose();
    }
  };
}

export function wakeDueThreads(
  store: CockpitStore,
  connection: OapConnection,
  dueIds: readonly ThreadId[],
): void {
  store.wakeSnoozedThreads(dueIds);
  for (const threadId of dueIds) {
    void connection
      .rpc("thread.set_triage", {
        command_id: generateCommandId(),
        thread_id: threadId,
        snoozed: false,
      })
      .catch(() => undefined);
  }
}

export interface CockpitActionDeps {
  readonly store: CockpitStore;
  readonly connection: OapConnection;
  readonly drafts: ComposerDraftStore;
  readonly getSelectedThreadId: () => ThreadId | null;
  readonly getDiffScope: () => DiffScope;
  readonly getDiffState: () => ScopedDiffState;
  readonly getPtyForWorkspace: (workspaceId: WorkspaceId) => PtySessionState | undefined;
  readonly onDiffState: (state: ScopedDiffState) => void;
  readonly onTranscriptLoading: (loading: boolean) => void;
  readonly onRedirectNotice: (notice: string | null) => void;
  readonly onBusyGitAction: (action: string | null) => void;
  readonly onPtySessionChanged: (workspaceId: WorkspaceId, session: PtySessionState | null) => void;
  readonly onThreadSelected: (threadId: ThreadId) => void;
}

export function createCockpitActions(deps: CockpitActionDeps) {
  let diffGeneration = 0;
  let hydrationGeneration = 0;
  let ptyRestoreGeneration = 0;

  const hydrateThread = (threadId: ThreadId): void => {
    const gen = ++hydrationGeneration;
    const historyGen = deps.store.bumpThreadHistoryGeneration(threadId);
    deps.store.setThreadLoadingEarlier(threadId, false);
    deps.onTranscriptLoading(true);
    void (async () => {
      try {
        const res = await deps.connection.rpc("thread.get", {
          thread_id: threadId,
          tail: true,
          limit: HYDRATION_PAGE_LIMIT,
        });
        if (
          gen !== hydrationGeneration ||
          historyGen !== deps.store.getThreadHistoryGeneration(threadId) ||
          deps.getSelectedThreadId() !== threadId
        ) {
          return;
        }
        deps.store.hydrateThreadEvents(threadId, res.event_log_id, res.events, {
          oldestSeq: res.oldest_seq,
          newestSeq: res.newest_seq,
          hasMore: res.has_more,
          mode: "tail",
          expectedGeneration: historyGen,
        });
      } catch {
        // Transport offline or RPC cancelled; keep existing live events intact.
      } finally {
        if (gen === hydrationGeneration) {
          deps.onTranscriptLoading(false);
        }
      }
    })();
  };

  const loadEarlierEvents = (threadId: ThreadId): void => {
    const meta = deps.store.getThreadHistory(threadId);
    if (!meta || !meta.hasMore || meta.loadingEarlier || meta.oldestSeq === undefined) {
      return;
    }
    const beforeSeq = meta.oldestSeq;
    const historyGen = deps.store.getThreadHistoryGeneration(threadId);
    deps.store.setThreadLoadingEarlier(threadId, true);
    void (async () => {
      try {
        const res = await deps.connection.rpc("thread.get", {
          thread_id: threadId,
          before_seq: beforeSeq,
          limit: HYDRATION_PAGE_LIMIT,
        });
        if (
          historyGen !== deps.store.getThreadHistoryGeneration(threadId) ||
          deps.getSelectedThreadId() !== threadId ||
          deps.store.getThreadHistory(threadId)?.oldestSeq !== beforeSeq
        ) {
          return;
        }
        deps.store.hydrateThreadEvents(threadId, res.event_log_id, res.events, {
          oldestSeq: res.oldest_seq,
          newestSeq: res.newest_seq,
          hasMore: res.has_more,
          mode: "earlier",
          expectedGeneration: historyGen,
          expectedBeforeSeq: beforeSeq,
        });
      } catch {
        // Transport offline or RPC cancelled; keep existing events intact.
      } finally {
        if (historyGen === deps.store.getThreadHistoryGeneration(threadId)) {
          deps.store.setThreadLoadingEarlier(threadId, false);
        }
      }
    })();
  };

  const refreshDiff = (
    threadId: ThreadId,
    scope: DiffScope,
    targetHint?: {
      readonly workspaceId: WorkspaceId;
      readonly latestTurnId?: TurnId;
      readonly freshnessKey?: string;
    },
    options?: { readonly markStale?: boolean },
  ): void => {
    const gen = ++diffGeneration;
    let workspaceId = targetHint?.workspaceId;
    let latestTurnId = targetHint?.latestTurnId;
    let freshnessKey = targetHint?.freshnessKey;
    if (!targetHint) {
      const thread = deps.store.getThread(threadId);
      if (!thread) {
        deps.onDiffState({
          target: null,
          latestTurnId: undefined,
          freshnessKey: undefined,
          generation: gen,
          data: null,
          loading: false,
          stale: false,
        });
        return;
      }
      workspaceId = thread.workspace_id;
      latestTurnId = thread.latest_turn_id;
      freshnessKey = buildDiffFreshnessKey(thread, deps.store.getThreadDiffVersion(threadId));
    }
    if (!workspaceId) {
      deps.onDiffState({
        target: null,
        latestTurnId: undefined,
        freshnessKey: undefined,
        generation: gen,
        data: null,
        loading: false,
        stale: false,
      });
      return;
    }
    const resolvedFreshnessKey = freshnessKey ?? "";
    const target: DiffTarget = {
      threadId,
      workspaceId,
      scope,
      turnId: scope === "turn" ? latestTurnId : undefined,
      latestTurnId,
      freshnessKey: resolvedFreshnessKey,
    };
    const prev = deps.getDiffState();
    const preserveStaleData =
      Boolean(options?.markStale) &&
      prev.data !== null &&
      prev.target?.threadId === threadId &&
      prev.target?.workspaceId === workspaceId &&
      prev.target?.scope === scope;

    // Clear displayed diff immediately on switch so stale workspace data is never shown.
    // On same-thread/scope turn or checkpoint updates, keep the prior diff explicitly marked
    // stale while refreshing so source control actions remain disabled until the fresh diff loads.
    deps.onDiffState({
      target,
      latestTurnId: preserveStaleData ? prev.latestTurnId : undefined,
      freshnessKey: preserveStaleData ? prev.freshnessKey : undefined,
      generation: gen,
      data: preserveStaleData ? prev.data : null,
      loading: true,
      stale: Boolean(options?.markStale),
    });

    void deps.connection
      .rpc("diff.get", {
        thread_id: target.threadId,
        scope: target.scope,
        ...(target.turnId ? { turn_id: target.turnId } : {}),
        include_patch: true,
      })
      .then((res) => {
        const liveThread = deps.store.getThread(target.threadId);
        const liveFreshnessKey = buildDiffFreshnessKey(
          liveThread,
          deps.store.getThreadDiffVersion(target.threadId),
        );
        const matchesActive =
          gen === diffGeneration &&
          deps.getSelectedThreadId() === target.threadId &&
          deps.getDiffScope() === target.scope &&
          liveThread !== undefined &&
          liveThread.workspace_id === target.workspaceId &&
          liveThread.latest_turn_id === target.latestTurnId &&
          liveFreshnessKey === target.freshnessKey &&
          res.thread_id === target.threadId &&
          res.workspace_id === target.workspaceId &&
          res.scope === target.scope &&
          (target.turnId === undefined ||
            res.turn_id === undefined ||
            res.turn_id === target.turnId);
        if (!matchesActive) {
          return;
        }
        deps.onDiffState({
          target,
          latestTurnId: target.latestTurnId,
          freshnessKey: target.freshnessKey,
          generation: gen,
          data: res,
          loading: false,
          stale: false,
        });
      })
      .catch(() => {
        if (gen === diffGeneration) {
          deps.onDiffState({
            target,
            latestTurnId: undefined,
            freshnessKey: undefined,
            generation: gen,
            data: null,
            loading: false,
            stale: Boolean(options?.markStale),
          });
        }
      });
  };

  const syncDiffSelection = (
    threadId: ThreadId,
    workspaceId: WorkspaceId,
    scope: DiffScope,
    latestTurnId: TurnId | undefined,
    freshnessKey: string,
  ): void => {
    const current = deps.getDiffState();
    const target = current.target;
    if (
      target &&
      target.threadId === threadId &&
      target.workspaceId === workspaceId &&
      target.scope === scope &&
      target.latestTurnId === latestTurnId &&
      target.freshnessKey === freshnessKey
    ) {
      return;
    }
    const isFreshnessAdvance =
      target !== null &&
      target.threadId === threadId &&
      target.workspaceId === workspaceId &&
      target.scope === scope &&
      (target.latestTurnId !== latestTurnId || target.freshnessKey !== freshnessKey);
    refreshDiff(
      threadId,
      scope,
      { workspaceId, latestTurnId, freshnessKey },
      isFreshnessAdvance ? { markStale: true } : undefined,
    );
  };

  const selectThread = (
    threadId: ThreadId,
    scopeOverride?: DiffScope,
    targetHint?: {
      readonly workspaceId: WorkspaceId;
      readonly latestTurnId?: TurnId;
      readonly freshnessKey?: string;
    },
  ): void => {
    deps.onThreadSelected(threadId);
    deps.onRedirectNotice(null);
    deps.store.markThreadVisited(threadId, Date.now());
    deps.connection.subscribe(threadId);
    void deps.connection
      .rpc("thread.set_triage", {
        command_id: generateCommandId(),
        thread_id: threadId,
        mark_visited: true,
      })
      .catch(() => undefined);
    refreshDiff(threadId, scopeOverride ?? deps.getDiffScope(), targetHint);
  };

  const sendPrompt = (draft: ThreadDraft): void => {
    const id = deps.getSelectedThreadId();
    const thread = id ? deps.store.getThread(id) : undefined;
    const text = draft.text.trim();
    if (!thread || !text) {
      return;
    }
    if (deps.store.getPendingApprovalsForThread(thread.id).length > 0) {
      deps.onRedirectNotice(
        "Resolve the pending approval card before sending a new prompt to this thread.",
      );
      return;
    }
    const draftRevision = deps.drafts.getRevision(thread.id);
    // Do not attach review_comment_ids until durable comment storage is supported server-side.
    void deps.connection
      .rpc("thread.send", {
        command_id: generateCommandId(),
        thread_id: thread.id,
        prompt: text,
        delivery_mode: draft.delivery,
        interaction_mode: thread.interaction_mode,
      })
      .then(() => {
        deps.drafts.pushHistory(thread.id, text);
        deps.drafts.clearIfRevision(thread.id, draftRevision);
        deps.onRedirectNotice(null);
      })
      .catch((err: unknown) => {
        if (err instanceof RpcError) {
          if (err.code === "approval_pending") {
            deps.onRedirectNotice(
              "An approval arrived before your prompt could send. Resolve it above first.",
            );
          } else if (err.code === "invalid_params" || err.code === "forbidden") {
            deps.onRedirectNotice(err.message);
          }
        }
      });
  };

  const interruptThread = (): void => {
    const id = deps.getSelectedThreadId();
    if (!id) {
      return;
    }
    void deps.connection
      .rpc("thread.interrupt", { command_id: generateCommandId(), thread_id: id })
      .catch(() => undefined);
  };

  const retryCheckpoint = (threadId: ThreadId, turnId?: TurnId): void => {
    void deps.connection
      .rpc("thread.retry_checkpoint", {
        command_id: generateCommandId(),
        thread_id: threadId,
        ...(turnId ? { turn_id: turnId } : {}),
      })
      .then(() => {
        deps.onRedirectNotice(null);
      })
      .catch((err: unknown) => {
        if (err instanceof RpcError) {
          deps.onRedirectNotice(err.message);
        }
      });
  };

  const toggleMode = (): void => {
    const id = deps.getSelectedThreadId();
    const thread = id ? deps.store.getThread(id) : undefined;
    if (!thread) {
      return;
    }
    const prev = thread.interaction_mode;
    const next = prev === "plan" ? "build" : "plan";
    deps.drafts.patch(thread.id, { interactionMode: next });
    void deps.connection
      .rpc("thread.set_triage", {
        command_id: generateCommandId(),
        thread_id: thread.id,
        interaction_mode: next,
      })
      .then(() => {
        deps.onRedirectNotice(null);
      })
      .catch((err: unknown) => {
        if (err instanceof RpcError && err.code === "invalid_params") {
          deps.drafts.patch(thread.id, { interactionMode: prev });
          deps.onRedirectNotice(err.message);
        }
      });
  };

  const setVerbosity = (mode: ActivityVerbosity): void => {
    const id = deps.getSelectedThreadId();
    if (!id) {
      return;
    }
    void deps.connection
      .rpc("thread.set_triage", {
        command_id: generateCommandId(),
        thread_id: id,
        activity_verbosity: mode,
      })
      .catch(() => undefined);
  };

  const resolveApproval = (
    approvalId: ApprovalId,
    decision: ApprovalDecision,
    feedback?: string,
  ): void => {
    void deps.connection
      .rpc("approval.resolve", {
        command_id: generateCommandId(),
        approval_id: approvalId,
        decision,
        feedback,
      })
      .catch(() => undefined);
  };

  const editQueued = (queueItemId: string, prompt: string): void => {
    const id = deps.getSelectedThreadId();
    if (!id) {
      return;
    }
    void deps.connection
      .rpc("thread.queue", {
        command_id: generateCommandId(),
        thread_id: id,
        op: "edit",
        queue_item_id: queueItemId,
        prompt,
      })
      .catch(() => undefined);
  };

  const promoteQueued = (queueItemId: string, prompt: string): void => {
    const id = deps.getSelectedThreadId();
    if (!id) {
      return;
    }
    void deps.connection
      .rpc("thread.steer", {
        command_id: generateCommandId(),
        thread_id: id,
        queue_item_id: queueItemId,
        prompt,
      })
      .then(() => {
        deps.onRedirectNotice(null);
      })
      .catch((err: unknown) => {
        if (
          err instanceof RpcError &&
          (err.code === "invalid_params" || err.code === "forbidden")
        ) {
          deps.onRedirectNotice(err.message);
        }
      });
  };

  const removeQueued = (queueItemId: string): void => {
    const id = deps.getSelectedThreadId();
    if (!id) {
      return;
    }
    void deps.connection
      .rpc("thread.queue", {
        command_id: generateCommandId(),
        thread_id: id,
        op: "remove",
        queue_item_id: queueItemId,
      })
      .catch(() => undefined);
  };

  const createThread = (workspaceId: WorkspaceId): void => {
    void deps.connection
      .rpc("thread.create", { command_id: generateCommandId(), workspace_id: workspaceId })
      .then((res) => selectThread(res.thread.id))
      .catch(() => undefined);
  };

  const commitChanges = (workspaceId: WorkspaceId, message: string, push: boolean): void => {
    deps.onBusyGitAction("commit");
    void deps.connection
      .rpc("git.commit", {
        command_id: generateCommandId(),
        workspace_id: workspaceId,
        thread_id: deps.getSelectedThreadId() ?? undefined,
        message,
        stage_all: true,
        push,
      })
      .finally(() => deps.onBusyGitAction(null));
  };

  const openPullRequest = (workspaceId: WorkspaceId, title: string, body: string): void => {
    deps.onBusyGitAction("pr");
    void deps.connection
      .rpc("git.open_pr", {
        command_id: generateCommandId(),
        workspace_id: workspaceId,
        thread_id: deps.getSelectedThreadId() ?? undefined,
        title,
        body,
        push_first: true,
      })
      .finally(() => deps.onBusyGitAction(null));
  };

  const openPty = (
    workspaceId: WorkspaceId,
    workspaceName: string,
    cols: number,
    rows: number,
  ): void => {
    const originThreadId = deps.getSelectedThreadId() ?? undefined;
    void deps.connection
      .rpc("pty.open", {
        command_id: generateCommandId(),
        workspace_id: workspaceId,
        thread_id: originThreadId,
        cols,
        rows,
      })
      .then((res) => {
        const ownerWorkspaceId = res.workspace_id || workspaceId;
        const ownerName = deps.store.getWorkspace(ownerWorkspaceId)?.name ?? workspaceName;
        if (res.scrollback !== undefined || res.closed !== undefined) {
          deps.store.hydratePtyBuffer(
            res.pty_id,
            res.scrollback ?? "",
            res.scrollback_seq,
            res.closed ?? false,
            res.exit_code,
          );
        } else {
          deps.store.initPtyBuffer(res.pty_id, res.scrollback_seq);
        }
        if (res.closed) {
          clearPersistedPty(ownerWorkspaceId);
        } else {
          setPersistedPty(ownerWorkspaceId, res.pty_id);
        }
        deps.onPtySessionChanged(ownerWorkspaceId, {
          ptyId: res.pty_id,
          workspaceId: ownerWorkspaceId,
          workspaceName: ownerName,
        });
      })
      .catch(() => undefined);
  };

  const closePty = (workspaceId: WorkspaceId): void => {
    const session = deps.getPtyForWorkspace(workspaceId);
    if (!session) {
      clearPersistedPty(workspaceId);
      return;
    }
    clearPersistedPty(workspaceId);
    void deps.connection
      .rpc("pty.close", { command_id: generateCommandId(), pty_id: session.ptyId })
      .finally(() => deps.onPtySessionChanged(workspaceId, null));
  };

  const reattachPty = (ptyId: PtyId): void => {
    void deps.connection
      .rpc("pty.attach", { pty_id: ptyId })
      .then((res) => {
        const ownerWsId = res.workspace_id;
        deps.store.hydratePtyBuffer(
          res.pty_id,
          res.scrollback,
          res.scrollback_seq,
          res.closed,
          res.exit_code,
        );
        if (res.closed) {
          clearPersistedPty(ownerWsId);
          if (deps.getPtyForWorkspace(ownerWsId)?.ptyId === res.pty_id) {
            deps.onPtySessionChanged(ownerWsId, null);
          }
        } else {
          const ownerName =
            deps.store.getWorkspace(ownerWsId)?.name ??
            deps.getPtyForWorkspace(ownerWsId)?.workspaceName ??
            ownerWsId;
          setPersistedPty(ownerWsId, res.pty_id);
          deps.onPtySessionChanged(ownerWsId, {
            ptyId: res.pty_id,
            workspaceId: ownerWsId,
            workspaceName: ownerName,
          });
        }
      })
      .catch(() => undefined);
  };

  const restorePtys = (): void => {
    const gen = ++ptyRestoreGeneration;
    void (async () => {
      const persisted = readPersistedPtyMap();
      let serverSessions: Array<{ pty_id: PtyId; workspace_id: WorkspaceId; closed: boolean }> = [];
      try {
        const listed = await deps.connection.rpc("pty.list", {});
        if (gen !== ptyRestoreGeneration) {
          return;
        }
        serverSessions = listed.sessions;
      } catch {
        return;
      }

      const openByWorkspace = new Map<WorkspaceId, PtyId>();
      for (const s of serverSessions) {
        if (!s.closed) {
          openByWorkspace.set(s.workspace_id, s.pty_id);
        }
      }

      // Build workspace-scoped attach plan: prefer active server PTYs, plus persisted IDs
      // so we hydrate final exit scrollback or clear unavailable/closed persisted entries.
      const attachTargets = new Map<WorkspaceId, PtyId>();
      for (const [wsId, ptyId] of Object.entries(persisted)) {
        attachTargets.set(wsId, ptyId);
      }
      for (const [wsId, ptyId] of openByWorkspace.entries()) {
        attachTargets.set(wsId, ptyId);
      }

      for (const [wsId, ptyId] of attachTargets.entries()) {
        if (gen !== ptyRestoreGeneration) {
          return;
        }
        try {
          const res = await deps.connection.rpc("pty.attach", { pty_id: ptyId });
          if (gen !== ptyRestoreGeneration) {
            return;
          }
          const ownerWsId = res.workspace_id || wsId;
          const ownerName =
            deps.store.getWorkspace(ownerWsId)?.name ??
            deps.getPtyForWorkspace(ownerWsId)?.workspaceName ??
            ownerWsId;
          deps.store.hydratePtyBuffer(
            res.pty_id,
            res.scrollback,
            res.scrollback_seq,
            res.closed,
            res.exit_code,
          );
          if (res.closed) {
            clearPersistedPty(wsId);
            clearPersistedPty(ownerWsId);
            // Clear closed persisted PTY binding so drawer isn't pinned to a dead shell on reload,
            // while keeping scrollback/closed/exit_code hydrated in store.state.ptyOutput.
            if (deps.getPtyForWorkspace(ownerWsId)?.ptyId === res.pty_id) {
              deps.onPtySessionChanged(ownerWsId, null);
            }
          } else {
            setPersistedPty(ownerWsId, res.pty_id);
            deps.onPtySessionChanged(ownerWsId, {
              ptyId: res.pty_id,
              workspaceId: ownerWsId,
              workspaceName: ownerName,
            });
          }
        } catch {
          if (gen !== ptyRestoreGeneration) {
            return;
          }
          // Unavailable PTY on attach (e.g. server restarted) -> clear persisted & in-memory entry.
          clearPersistedPty(wsId);
          if (deps.getPtyForWorkspace(wsId)?.ptyId === ptyId) {
            deps.onPtySessionChanged(wsId, null);
          }
        }
      }
    })();
  };

  return {
    hydrateThread,
    loadEarlierEvents,
    refreshDiff,
    syncDiffSelection,
    selectThread,
    sendPrompt,
    interruptThread,
    retryCheckpoint,
    toggleMode,
    setVerbosity,
    resolveApproval,
    editQueued,
    promoteQueued,
    removeQueued,
    createThread,
    commitChanges,
    openPullRequest,
    openPty,
    closePty,
    reattachPty,
    restorePtys,
  };
}
