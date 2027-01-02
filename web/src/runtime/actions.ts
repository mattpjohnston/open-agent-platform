import type { PaletteItem } from "../components/CommandPalette";
import type { ReviewCommentChip } from "../components/DiffPane";
import type {
  ActivityVerbosity,
  ApprovalDecision,
  ApprovalId,
  ApprovalResolveResult,
  CommandId,
  DiffGetResult,
  DiffScope,
  ThreadFindParams,
  ThreadFindResult,
  GitListCommitsResult,
  GitRestackParams,
  GitRestackResult,
  GuidanceInspectParams,
  GuidanceInspectResult,
  HarnessDescriptor,
  HarnessKind,
  InteractionMode,
  ProjectId,
  ProjectRegisterResult,
  PtyId,
  ThreadReadResult,
  ThreadAttachParams,
  ThreadAttachResult,
  ThreadHandoffDraftParams,
  ThreadHandoffDraftResult,
  ThreadImportParams,
  ThreadImportResult,
  ThreadSendResult,
  Thread,
  ThreadCreateResult,
  ThreadId,
  TurnId,
  Workspace,
  WorkspaceGrantTrustResult,
  WorkspaceId,
  WorkspaceTrustStatusResult,
} from "../generated/protocol";
import {
  OapConnection,
  RpcError,
  RpcTransportError,
  generateCommandId,
  type ConnectionState,
} from "./connection";
import { hasReviewedDiffHash, type GitBaseEvidence } from "./diffLines";
import { ComposerDraftStore, type ThreadDraft } from "./drafts";
import { isShellControlKey } from "./platform";
import {
  clearPersistedPty,
  clearPersistedPtyById,
  readPersistedPtyMap,
  setPersistedPty,
} from "./ptyStorage";
import {
  createCockpitStore,
  type CockpitStore,
  type ThreadNotice,
  type ThreadNoticeKind,
  type ThreadSnoozeSnapshot,
  type ThreadVisitSnapshot,
} from "./store";

export type { ThreadNotice, ThreadNoticeKind };

export type ThreadTriageAction =
  | {
      readonly action:
        | "pin"
        | "unpin"
        | "unsnooze"
        | "settle"
        | "unsettle"
        | "archive"
        | "unarchive";
    }
  | { readonly action: "snooze"; readonly untilMs?: number };

export interface PtySessionState {
  readonly ptyId: PtyId;
  readonly workspaceId: WorkspaceId;
  readonly workspaceName: string;
  readonly purpose?: "shell" | "agent";
  readonly threadId?: ThreadId;
}

export type PtySessionMap = Record<WorkspaceId, PtySessionState | undefined>;
export type ThreadPtySessionMap = Record<ThreadId, PtySessionState | undefined>;
export type CommentChipMap = Record<string, ReviewCommentChip[]>;

export interface CommitOptions {
  readonly message: string;
  readonly stageAll: boolean;
  readonly paths: readonly string[];
  readonly push: boolean;
  readonly expectedDiffSha256?: string;
}

function collectDiffFilePaths(diff: DiffGetResult): string[] {
  const out: string[] = [];
  for (const file of diff.files) {
    if (file.old_path && file.old_path.length > 0) {
      out.push(file.old_path);
    }
    if (file.path.length > 0) {
      out.push(file.path);
    }
  }
  return out;
}

export interface OpenPrOptions {
  readonly title: string;
  readonly body: string;
  readonly baseBranch?: string;
  readonly draft?: boolean;
  readonly pushFirst?: boolean;
}

export interface ComposerShellResult {
  readonly ok: boolean;
  readonly ptyId?: PtyId;
  readonly openedNewPty?: boolean;
  readonly notice?: string;
}

export interface WakeDueThreadsOptions {
  readonly onTransientFailure?: (threadIds: readonly ThreadId[]) => void;
}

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
  /** Undefined until the host has answered; its fields stay undefined when it could not. */
  readonly gitBase?: GitBaseEvidence;
  readonly loading: boolean;
  readonly stale: boolean;
  readonly error: string | null;
}

export const EMPTY_DIFF_STATE: ScopedDiffState = {
  target: null,
  latestTurnId: undefined,
  freshnessKey: undefined,
  generation: 0,
  data: null,
  loading: false,
  stale: false,
  error: null,
};

interface PendingTriageQueues {
  readonly visits: Set<ThreadId>;
  readonly wakes: Set<ThreadId>;
}

const pendingTriageByStore = new WeakMap<CockpitStore, PendingTriageQueues>();

function getPendingTriageQueues(store: CockpitStore): PendingTriageQueues {
  let queues = pendingTriageByStore.get(store);
  if (!queues) {
    queues = { visits: new Set<ThreadId>(), wakes: new Set<ThreadId>() };
    pendingTriageByStore.set(store, queues);
  }
  return queues;
}

function formatRpcOrTransportError(fallbackPrefix: string, err: unknown): string {
  if (err instanceof RpcError) {
    return err.message || `${fallbackPrefix} (${err.code}).`;
  }
  if (err instanceof RpcTransportError) {
    if (err.phase === "uncertain") {
      return `${fallbackPrefix} — connection dropped before confirmation. Check status after reconnecting.`;
    }
    return `${fallbackPrefix} — connection is not live.`;
  }
  if (err instanceof Error && err.message) {
    return err.message;
  }
  return `${fallbackPrefix}.`;
}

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
  const first = store.state.threads.find((t) => !t.archived);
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
    connectedVersion: store.state.connectedVersion,
    connectionState: store.state.connectionState,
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
  readonly onHandshakeFailure?: () => void;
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
      onHandshakeFailure: options.onHandshakeFailure,
      onSnapshot: (frame) => store.applySnapshot(frame),
      onEventBatch: (events) => store.applyEventBatch(events),
      onTurnDelta: (frame) => store.applyTurnDelta(frame),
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
    actions.syncDiffSelection(
      input.tid,
      input.wsId,
      input.scope,
      input.turnId,
      input.freshness,
      input.connectedVersion,
      input.connectionState,
    );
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
      shortcut: "Alt+M",
      onSelect: options.onToggleMode,
    },
    ...options.threads
      .filter((t) => !t.archived)
      .map((t) => ({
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
  chip: ReviewCommentChip,
): Record<string, ReviewCommentChip[]> {
  return { ...map, [threadId]: [...(map[threadId] ?? []), chip] };
}

export function removeCommentChip(
  map: Record<string, ReviewCommentChip[]>,
  threadId: ThreadId,
  commentId: string,
): Record<string, ReviewCommentChip[]> {
  return { ...map, [threadId]: (map[threadId] ?? []).filter((c) => c.id !== commentId) };
}

function readPtyPurpose(raw: unknown): "shell" | "agent" {
  if (raw && typeof raw === "object" && (raw as { purpose?: unknown }).purpose === "agent") {
    return "agent";
  }
  return "shell";
}

function readPtyThreadId(raw: unknown): ThreadId | undefined {
  if (raw && typeof raw === "object") {
    const val = (raw as { thread_id?: unknown }).thread_id;
    if (typeof val === "string" && val.length > 0) {
      return val;
    }
  }
  return undefined;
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
    if ((ev.metaKey || ev.ctrlKey) && ev.key.toLowerCase() === "k" && !isShellControlKey(ev)) {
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
  options?: WakeDueThreadsOptions,
): void {
  if (dueIds.length === 0) {
    return;
  }
  const queues = getPendingTriageQueues(store);
  const snapshots = new Map<ThreadId, ThreadSnoozeSnapshot>();
  for (const threadId of dueIds) {
    const existing = store.getThread(threadId);
    if (existing) {
      snapshots.set(threadId, {
        snoozed: existing.snoozed,
        snoozed_until_ms: existing.snoozed_until_ms,
        woke: existing.woke,
      });
    }
  }
  store.wakeSnoozedThreads(dueIds);
  for (const threadId of dueIds) {
    const prev = snapshots.get(threadId);
    void connection
      .rpc("thread.set_triage", {
        command_id: generateCommandId(),
        thread_id: threadId,
        snoozed: false,
      })
      .then((res) => {
        queues.wakes.delete(threadId);
        if (res?.thread) {
          store.upsertThread(res.thread);
        }
      })
      .catch((err: unknown) => {
        if (err instanceof RpcTransportError) {
          queues.wakes.add(threadId);
          options?.onTransientFailure?.([threadId]);
          return;
        }
        queues.wakes.delete(threadId);
        if (prev) {
          store.restoreThreadSnoozeState(threadId, prev);
        }
        store.setThreadNotice(threadId, {
          kind: "error",
          text: formatRpcOrTransportError("Could not wake snoozed thread", err),
        });
      });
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
  readonly getAgentPtyForThread?: (threadId: ThreadId) => PtySessionState | undefined;
  readonly listAgentPtys?: () => ReadonlyArray<PtySessionState>;
  readonly onDiffState: (state: ScopedDiffState) => void;
  readonly onTranscriptLoading: (loading: boolean) => void;
  readonly onRedirectNotice?: (notice: string | null) => void;
  readonly onBusyGitAction: (action: string | null) => void;
  readonly onPtySessionChanged: (workspaceId: WorkspaceId, session: PtySessionState | null) => void;
  readonly onAgentPtySessionChanged?: (threadId: ThreadId, session: PtySessionState | null) => void;
  readonly onPtyDrawerMode?: (mode: "shell" | "agent") => void;
  readonly onThreadSelected: (threadId: ThreadId | null) => void;
  readonly onOpenPtyDrawer?: () => void;
}

export function createCockpitActions(deps: CockpitActionDeps) {
  let diffGeneration = 0;
  let hydrationGeneration = 0;
  let ptyRestoreGeneration = 0;
  let selectionGeneration = 0;
  let lastDiffAttemptConnectedVersion = 0;
  const inFlightSends = new Map<ThreadId, number>();
  // Reuse the same `command_id` on retries of an unchanged draft after an uncertain transport failure.
  const pendingSendCommands = new Map<
    ThreadId,
    {
      readonly draftRevision: number;
      readonly prompt: string;
      readonly deliveryMode: "steer" | "queue";
      readonly interactionMode: InteractionMode;
      readonly harness: string;
      readonly harnessId: string;
      readonly model: string;
      readonly clearModel: boolean;
      readonly commandId: CommandId;
    }
  >();
  const modeTransitionGen = new Map<ThreadId, number>();
  const inFlightPtyOpens = new Map<WorkspaceId, Promise<PtySessionState | null>>();
  const ptySessionGenByWorkspace = new Map<WorkspaceId, number>();
  const inFlightAgentPtyOpens = new Map<ThreadId, Promise<PtySessionState | null>>();
  const agentPtyGenByThread = new Map<ThreadId, number>();
  const pendingTriage = getPendingTriageQueues(deps.store);

  const bumpPtySessionGen = (workspaceId: WorkspaceId): number => {
    const next = (ptySessionGenByWorkspace.get(workspaceId) ?? 0) + 1;
    ptySessionGenByWorkspace.set(workspaceId, next);
    return next;
  };

  const bumpAgentPtyGen = (threadId: ThreadId): number => {
    const next = (agentPtyGenByThread.get(threadId) ?? 0) + 1;
    agentPtyGenByThread.set(threadId, next);
    return next;
  };

  const closePtyAndReportIfFailed = async (
    ptyId: PtyId,
    threadId: ThreadId,
    failurePrefix: string,
  ): Promise<boolean> => {
    try {
      await deps.connection.rpc("pty.close", {
        command_id: generateCommandId(),
        pty_id: ptyId,
      });
      // Host `manager.rs` returns `{ closed: false }` when the PTY is already gone, not still running.
      return true;
    } catch (err: unknown) {
      if (err instanceof RpcError && err.code === "not_found") {
        return true;
      }
      const detail = formatRpcOrTransportError(failurePrefix, err);
      setNotice(threadId, {
        kind: "warn",
        text: detail.startsWith(failurePrefix) ? detail : `${failurePrefix}: ${detail}`,
      });
      return false;
    }
  };

  const setNotice = (threadId: ThreadId | null, notice: ThreadNotice | null): void => {
    if (!threadId) {
      return;
    }
    deps.store.setThreadNotice(threadId, notice);
    if (deps.getSelectedThreadId() === threadId) {
      deps.onRedirectNotice?.(notice ? notice.text : null);
    }
  };

  const diffError = (threadId: ThreadId): string | null => deps.store.diffError(threadId);

  const threadNotice = (threadId: ThreadId): ThreadNotice | null =>
    deps.store.threadNotice(threadId);

  const dismissThreadNotice = (threadId: ThreadId): void => {
    deps.store.dismissThreadNotice(threadId);
    if (deps.getSelectedThreadId() === threadId) {
      deps.onRedirectNotice?.(null);
    }
  };

  const getEffectiveInteractionMode = (threadId: ThreadId): InteractionMode =>
    deps.store.getEffectiveInteractionMode(threadId);

  const isApprovalBusy = (approvalId: ApprovalId): boolean => deps.store.isApprovalBusy(approvalId);

  const approvalError = (approvalId: ApprovalId): string | null =>
    deps.store.approvalError(approvalId);

  const subscribeThread = (threadId: ThreadId | null): void => {
    if (threadId === null) {
      const prev = deps.connection.getSubscribedThreadId();
      if (prev !== undefined) {
        deps.connection.unsubscribe(prev);
      }
      return;
    }
    deps.connection.subscribe(threadId);
  };

  const reconcilePendingTriage = (): void => {
    if (deps.connection.getState() !== "connected") {
      return;
    }
    for (const threadId of pendingTriage.visits) {
      void deps.connection
        .rpc("thread.set_triage", {
          command_id: generateCommandId(),
          thread_id: threadId,
          mark_visited: true,
        })
        .then((res) => {
          pendingTriage.visits.delete(threadId);
          if (res?.thread) {
            deps.store.upsertThread(res.thread);
          }
        })
        .catch((err: unknown) => {
          if (!(err instanceof RpcTransportError)) {
            pendingTriage.visits.delete(threadId);
          }
        });
    }
    for (const threadId of pendingTriage.wakes) {
      void deps.connection
        .rpc("thread.set_triage", {
          command_id: generateCommandId(),
          thread_id: threadId,
          snoozed: false,
        })
        .then((res) => {
          pendingTriage.wakes.delete(threadId);
          if (res?.thread) {
            deps.store.upsertThread(res.thread);
          }
        })
        .catch((err: unknown) => {
          if (!(err instanceof RpcTransportError)) {
            pendingTriage.wakes.delete(threadId);
          }
        });
    }
  };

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

  /**
   * Asks the host which commit HEAD is on and where the branch starts. The displayed diff alone
   * cannot say whether it is safe to commit or whether there is anything to open a PR with.
   */
  const loadGitBase = async (
    loaded: ScopedDiffState & { readonly target: DiffTarget; readonly data: DiffGetResult },
  ): Promise<void> => {
    const { target, data } = loaded;
    const summarize = async (
      scope: Extract<DiffScope, "uncommitted" | "branch">,
    ): Promise<DiffGetResult | undefined> => {
      if (data.scope === scope) {
        return data;
      }
      try {
        const res = await deps.connection.rpc("diff.get", {
          thread_id: target.threadId,
          scope,
          include_patch: false,
        });
        return res.workspace_id === target.workspaceId && res.scope === scope ? res : undefined;
      } catch {
        // Without an answer the evidence stays absent and the git buttons stay disabled.
        return undefined;
      }
    };
    const [uncommitted, branch] = await Promise.all([
      summarize("uncommitted"),
      summarize("branch"),
    ]);
    const liveFreshnessKey = buildDiffFreshnessKey(
      deps.store.getThread(target.threadId),
      deps.store.getThreadDiffVersion(target.threadId),
    );
    if (loaded.generation !== diffGeneration || liveFreshnessKey !== target.freshnessKey) {
      return;
    }
    deps.onDiffState({
      ...loaded,
      gitBase: {
        headRef: uncommitted?.base_ref,
        branchBaseRef: branch?.base_ref,
        hasUncommittedChanges: uncommitted ? uncommitted.files.length > 0 : undefined,
        currentBranch: branch?.current_branch,
        prEligible: branch?.pr_eligible,
        prIneligibleReason: branch?.pr_ineligible_reason,
      },
    });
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
          error: null,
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
        error: null,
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

    lastDiffAttemptConnectedVersion =
      deps.store.state.connectionState === "connected" ? deps.store.state.connectedVersion : 0;
    deps.store.setDiffError(threadId, null);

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
      error: null,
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
        const contextMatches =
          gen === diffGeneration &&
          deps.getSelectedThreadId() === target.threadId &&
          deps.getDiffScope() === target.scope &&
          liveThread !== undefined &&
          liveThread.workspace_id === target.workspaceId &&
          liveThread.latest_turn_id === target.latestTurnId &&
          liveFreshnessKey === target.freshnessKey &&
          res.thread_id === target.threadId &&
          res.workspace_id === target.workspaceId &&
          res.scope === target.scope;
        if (!contextMatches) {
          return;
        }
        // Fail closed when a turn-scoped diff omits or mismatches turn_id while an active turn exists (Astra P1-9).
        const turnMatches =
          target.scope !== "turn" ||
          (target.turnId === undefined ? res.turn_id === undefined : res.turn_id === target.turnId);
        if (!turnMatches) {
          const message =
            "Turn diff response is missing or mismatched turn_id for the active turn; retry to reload.";
          deps.store.setDiffError(target.threadId, message);
          deps.onDiffState({
            target,
            latestTurnId: undefined,
            freshnessKey: undefined,
            generation: gen,
            data: null,
            loading: false,
            stale: true,
            error: message,
          });
          return;
        }
        deps.store.setDiffError(target.threadId, null);
        const loaded = {
          target,
          latestTurnId: target.latestTurnId,
          freshnessKey: target.freshnessKey,
          generation: gen,
          data: res,
          loading: false,
          stale: false,
          error: null,
        };
        deps.onDiffState(loaded);
        void loadGitBase(loaded);
      })
      .catch((err: unknown) => {
        if (gen === diffGeneration) {
          const message = formatRpcOrTransportError("Failed to load diff", err);
          deps.store.setDiffError(target.threadId, message);
          deps.onDiffState({
            target,
            latestTurnId: undefined,
            freshnessKey: undefined,
            generation: gen,
            data: null,
            loading: false,
            stale: true,
            error: message,
          });
        }
      });
  };

  const retryDiff = (threadId?: ThreadId): void => {
    const targetId = threadId ?? deps.getSelectedThreadId();
    if (!targetId) {
      return;
    }
    refreshDiff(targetId, deps.getDiffScope());
  };

  const syncDiffSelection = (
    threadId: ThreadId,
    workspaceId: WorkspaceId,
    scope: DiffScope,
    latestTurnId: TurnId | undefined,
    freshnessKey: string,
    connectedVersion?: number,
    connectionState?: ConnectionState,
  ): void => {
    const current = deps.getDiffState();
    const target = current.target;
    const liveConnectedVersion = connectedVersion ?? deps.store.state.connectedVersion;
    const liveConnectionState = connectionState ?? deps.store.state.connectionState;
    const targetMatches =
      target !== null &&
      target.threadId === threadId &&
      target.workspaceId === workspaceId &&
      target.scope === scope &&
      target.latestTurnId === latestTurnId &&
      target.freshnessKey === freshnessKey;

    if (targetMatches) {
      // Automatically retry failed or pre-disconnect diffs once connection recovers (P1-13).
      const needsReconnectRetry =
        liveConnectionState === "connected" &&
        liveConnectedVersion > 0 &&
        liveConnectedVersion > lastDiffAttemptConnectedVersion &&
        !current.loading;
      if (!needsReconnectRetry) {
        return;
      }
      refreshDiff(
        threadId,
        scope,
        { workspaceId, latestTurnId, freshnessKey },
        current.data !== null ? { markStale: true } : undefined,
      );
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
    selectionGeneration += 1;
    deps.store.setSelectedThreadId(threadId);
    deps.onThreadSelected(threadId);
    deps.onRedirectNotice?.(deps.store.threadNotice(threadId)?.text ?? null);

    const existing = deps.store.getThread(threadId);
    const prevVisit: ThreadVisitSnapshot | undefined = existing
      ? {
          last_visited_at_ms: existing.last_visited_at_ms,
          has_unseen_completion: existing.has_unseen_completion,
          has_unseen_failure: existing.has_unseen_failure,
          woke: existing.woke,
        }
      : undefined;

    deps.store.markThreadVisited(threadId, Date.now());
    subscribeThread(threadId);
    void deps.connection
      .rpc("thread.set_triage", {
        command_id: generateCommandId(),
        thread_id: threadId,
        mark_visited: true,
      })
      .then((res) => {
        pendingTriage.visits.delete(threadId);
        if (res?.thread) {
          deps.store.upsertThread(res.thread);
        }
      })
      .catch((err: unknown) => {
        if (err instanceof RpcTransportError) {
          pendingTriage.visits.add(threadId);
          return;
        }
        pendingTriage.visits.delete(threadId);
        if (prevVisit) {
          deps.store.restoreThreadVisitState(threadId, prevVisit);
        }
        setNotice(threadId, {
          kind: "error",
          text: formatRpcOrTransportError("Could not mark thread visited", err),
        });
      });
    refreshDiff(threadId, scopeOverride ?? deps.getDiffScope(), targetHint);
  };

  const sendPrompt = (
    draft: ThreadDraft,
    threadIdOverride?: ThreadId,
    options?: {
      readonly harness?: HarnessKind;
      readonly harnessId?: string;
      readonly model?: string;
      readonly clearModel?: boolean;
    },
  ): Promise<ThreadSendResult["disposition"] | undefined> => {
    const id = threadIdOverride ?? deps.getSelectedThreadId();
    const thread = id ? deps.store.getThread(id) : undefined;
    const text = draft.text.trim();
    if (!thread || !text) {
      return Promise.resolve(undefined);
    }
    if (deps.store.getPendingApprovalsForThread(thread.id).length > 0) {
      setNotice(thread.id, {
        kind: "warn",
        text: "Resolve the pending approval card before sending a new prompt to this thread.",
      });
      return Promise.resolve(undefined);
    }
    const connState = deps.connection.getState();
    if (connState !== "connected") {
      setNotice(thread.id, {
        kind: "error",
        text:
          connState === "offline"
            ? "Offline — prompt was not sent. Your draft is preserved."
            : "Connection is not live — prompt was not sent. Your draft is preserved.",
      });
      return Promise.resolve(undefined);
    }
    const draftRevision = deps.drafts.getRevision(thread.id);
    if (inFlightSends.get(thread.id) === draftRevision) {
      return Promise.resolve(undefined);
    }
    inFlightSends.set(thread.id, draftRevision);

    // Read pending desired mode as single source of truth so Build -> Plan + Enter never races (P0-07).
    const interactionMode = deps.store.getEffectiveInteractionMode(thread.id);
    const reqHarness = options?.harness ?? "";
    const reqHarnessId = options?.harnessId ?? "";
    const reqModel = options?.model ?? "";
    const reqClearModel = Boolean(options?.clearModel);
    const prevPending = pendingSendCommands.get(thread.id);
    const commandId =
      prevPending &&
      prevPending.draftRevision === draftRevision &&
      prevPending.prompt === text &&
      prevPending.deliveryMode === draft.delivery &&
      prevPending.interactionMode === interactionMode &&
      prevPending.harness === reqHarness &&
      prevPending.harnessId === reqHarnessId &&
      prevPending.model === reqModel &&
      prevPending.clearModel === reqClearModel
        ? prevPending.commandId
        : generateCommandId();
    pendingSendCommands.set(thread.id, {
      draftRevision,
      prompt: text,
      deliveryMode: draft.delivery,
      interactionMode,
      harness: reqHarness,
      harnessId: reqHarnessId,
      model: reqModel,
      clearModel: reqClearModel,
      commandId,
    });

    // Do not attach review_comment_ids until durable comment storage is supported server-side.
    return deps.connection
      .rpc("thread.send", {
        command_id: commandId,
        thread_id: thread.id,
        prompt: text,
        delivery_mode: draft.delivery,
        interaction_mode: interactionMode,
        ...(options?.harness ? { harness: options.harness } : {}),
        ...(options?.harnessId ? { harness_id: options.harnessId } : {}),
        ...(options?.model ? { model: options.model } : {}),
        ...(reqClearModel ? { clear_model: true } : {}),
      })
      .then((res) => {
        if (pendingSendCommands.get(thread.id)?.commandId === commandId) {
          pendingSendCommands.delete(thread.id);
        }
        deps.drafts.pushHistory(thread.id, text);
        deps.drafts.clearIfRevision(thread.id, draftRevision);
        setNotice(thread.id, null);
        return res.disposition;
      })
      .catch((err: unknown) => {
        if (err instanceof RpcError) {
          if (err.code === "approval_pending") {
            setNotice(thread.id, {
              kind: "warn",
              text: "An approval arrived before your prompt could send. Resolve it above first.",
            });
          } else if (err.code === "conflict" || err.code === "rate_limited") {
            setNotice(thread.id, {
              kind: "warn",
              text: err.message || `Prompt could not be sent (${err.code}).`,
            });
          } else {
            setNotice(thread.id, {
              kind: "error",
              text: err.message || `Prompt send failed (${err.code}).`,
            });
          }
        } else if (err instanceof RpcTransportError) {
          if (err.phase === "uncertain") {
            setNotice(thread.id, {
              kind: "warn",
              text: "Delivery uncertain — connection dropped before confirmation. Wait for reconnect and check the thread before retrying.",
            });
          } else {
            setNotice(thread.id, {
              kind: "error",
              text: "Offline — prompt was not sent. Your draft is preserved.",
            });
          }
        } else {
          setNotice(thread.id, {
            kind: "error",
            text: err instanceof Error && err.message ? err.message : "Failed to send prompt.",
          });
        }
        return undefined;
      })
      .finally(() => {
        if (inFlightSends.get(thread.id) === draftRevision) {
          inFlightSends.delete(thread.id);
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
      .catch((err: unknown) => {
        setNotice(id, {
          kind: "error",
          text: formatRpcOrTransportError("Could not interrupt turn", err),
        });
      });
  };

  const retryCheckpoint = (threadId: ThreadId, turnId?: TurnId): void => {
    void deps.connection
      .rpc("thread.retry_checkpoint", {
        command_id: generateCommandId(),
        thread_id: threadId,
        ...(turnId ? { turn_id: turnId } : {}),
      })
      .then((res) => {
        if (res?.thread) {
          deps.store.upsertThread(res.thread);
        }
        setNotice(threadId, null);
      })
      .catch((err: unknown) => {
        setNotice(threadId, {
          kind: "error",
          text: formatRpcOrTransportError("Could not retry checkpoint", err),
        });
      });
  };

  const setInteractionMode = (threadId: ThreadId, mode: InteractionMode): Promise<boolean> => {
    const thread = deps.store.getThread(threadId);
    if (!thread) {
      return Promise.resolve(false);
    }
    const prevAuthoritative = thread.interaction_mode;
    const gen = (modeTransitionGen.get(threadId) ?? 0) + 1;
    modeTransitionGen.set(threadId, gen);

    // Record pending desired mode immediately so fast mode switch + Enter sends `mode` (P0-07).
    deps.store.setPendingInteractionMode(threadId, mode);
    deps.drafts.patch(threadId, { interactionMode: mode });

    return deps.connection
      .rpc("thread.set_triage", {
        command_id: generateCommandId(),
        thread_id: threadId,
        interaction_mode: mode,
      })
      .then((res) => {
        if (modeTransitionGen.get(threadId) !== gen) {
          return true;
        }
        if (res?.thread) {
          deps.store.upsertThread(res.thread);
          if (res.thread.interaction_mode !== mode) {
            deps.store.setPendingInteractionMode(threadId, null);
            deps.drafts.patch(threadId, { interactionMode: res.thread.interaction_mode });
          }
        }
        setNotice(threadId, null);
        return true;
      })
      .catch((err: unknown) => {
        if (modeTransitionGen.get(threadId) !== gen) {
          return false;
        }
        const liveAuthoritative =
          deps.store.getThread(threadId)?.interaction_mode ?? prevAuthoritative;
        deps.store.setPendingInteractionMode(threadId, null);
        deps.drafts.patch(threadId, { interactionMode: liveAuthoritative });
        setNotice(threadId, {
          kind: "error",
          text: formatRpcOrTransportError("Could not switch interaction mode", err),
        });
        return false;
      });
  };

  const toggleMode = (): void => {
    const id = deps.getSelectedThreadId();
    if (!id || !deps.store.getThread(id)) {
      return;
    }
    const current = deps.store.getEffectiveInteractionMode(id);
    const next: InteractionMode = current === "plan" ? "build" : "plan";
    void setInteractionMode(id, next);
  };

  const setThreadTriage = (threadId: ThreadId, op: ThreadTriageAction): Promise<boolean> => {
    const patch = (() => {
      switch (op.action) {
        case "pin":
          return { pinned: true, snoozed: false, settled: false, archived: false };
        case "unpin":
          return { pinned: false };
        case "snooze":
          return {
            snoozed: true,
            ...(op.untilMs !== undefined ? { snoozed_until_ms: op.untilMs } : {}),
            archived: false,
          };
        case "unsnooze":
          return {
            snoozed: false,
            ...(deps.getSelectedThreadId() === threadId ? { mark_visited: true } : {}),
          };
        case "settle":
          return { settled: true, snoozed: false, archived: false };
        case "unsettle":
          return { settled: false };
        case "archive":
          return { archived: true };
        case "unarchive":
          return { archived: false };
      }
    })();
    return deps.connection
      .rpc("thread.set_triage", {
        command_id: generateCommandId(),
        thread_id: threadId,
        ...patch,
      })
      .then((res) => {
        if (res?.thread) {
          deps.store.upsertThread(res.thread);
        }
        setNotice(threadId, null);
        if (res?.thread?.archived && deps.getSelectedThreadId() === threadId) {
          const candidates = deps.store.state.threads.filter(
            (t) => t.id !== threadId && !t.archived,
          );
          const next =
            candidates.find((t) => t.workspace_id === res.thread.workspace_id) ?? candidates[0];
          if (next) {
            selectThread(next.id);
          } else {
            selectionGeneration += 1;
            diffGeneration += 1;
            hydrationGeneration += 1;
            deps.store.setSelectedThreadId(null);
            deps.onThreadSelected(null);
            deps.onTranscriptLoading(false);
            deps.onDiffState(EMPTY_DIFF_STATE);
            deps.onRedirectNotice?.(null);
          }
        }
        return true;
      })
      .catch((err: unknown) => {
        setNotice(threadId, {
          kind: "error",
          text: formatRpcOrTransportError("Could not update thread triage", err),
        });
        return false;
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
      .then((res) => {
        if (res?.thread) {
          deps.store.upsertThread(res.thread);
        }
      })
      .catch((err: unknown) => {
        setNotice(id, {
          kind: "error",
          text: formatRpcOrTransportError("Could not update activity verbosity", err),
        });
      });
  };

  const resolveApproval = (
    approvalId: ApprovalId,
    decision: ApprovalDecision,
    feedback?: string,
    rulePatterns?: readonly string[],
  ): Promise<boolean> => {
    if (deps.store.isApprovalBusy(approvalId)) {
      return Promise.resolve(false);
    }
    const targetThreadId =
      deps.store.getApproval(approvalId)?.thread_id ?? deps.getSelectedThreadId();
    const normalizedRules = rulePatterns && rulePatterns.length > 0 ? [...rulePatterns] : [];
    const fp = canonicalJson({
      approval_id: approvalId,
      decision,
      feedback: feedback ?? null,
      rule_patterns: normalizedRules,
    });
    deps.store.setApprovalBusy(approvalId, true);
    deps.store.setApprovalError(approvalId, null);
    return pendingApprovalCommand
      .run(fp, (commandId) =>
        deps.connection.rpc("approval.resolve", {
          command_id: commandId,
          approval_id: approvalId,
          decision,
          feedback,
          ...(normalizedRules.length > 0 ? { rule_patterns: normalizedRules } : {}),
        }),
      )
      .then(() => {
        deps.store.setApprovalError(approvalId, null);
        setNotice(targetThreadId, null);
        return true;
      })
      .catch((err: unknown) => {
        const message = formatRpcOrTransportError("Could not resolve approval", err);
        deps.store.setApprovalError(approvalId, message);
        setNotice(targetThreadId, { kind: "error", text: message });
        return false;
      })
      .finally(() => {
        deps.store.setApprovalBusy(approvalId, false);
      });
  };

  const editQueued = (queueItemId: string, prompt: string): Promise<void> => {
    const id = deps.getSelectedThreadId();
    if (!id) {
      return Promise.resolve();
    }
    return deps.connection
      .rpc("thread.queue", {
        command_id: generateCommandId(),
        thread_id: id,
        op: "edit",
        queue_item_id: queueItemId,
        prompt,
      })
      .then(() => {
        setNotice(id, null);
      })
      .catch((err: unknown) => {
        setNotice(id, {
          kind: "error",
          text: formatRpcOrTransportError("Could not update queued prompt", err),
        });
        throw err;
      });
  };

  const promoteQueued = (queueItemId: string, prompt: string): Promise<void> => {
    const id = deps.getSelectedThreadId();
    if (!id) {
      return Promise.resolve();
    }
    return deps.connection
      .rpc("thread.steer", {
        command_id: generateCommandId(),
        thread_id: id,
        queue_item_id: queueItemId,
        prompt,
      })
      .then(() => {
        setNotice(id, null);
      })
      .catch((err: unknown) => {
        setNotice(id, {
          kind: "error",
          text: formatRpcOrTransportError("Could not steer queued prompt", err),
        });
        throw err;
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
      .catch((err: unknown) => {
        setNotice(id, {
          kind: "error",
          text: formatRpcOrTransportError("Could not remove queued prompt", err),
        });
      });
  };

  const upsertThreadIfFresh = (incoming: Thread): void => {
    const existing = deps.store.getThread(incoming.id);
    if (!existing || incoming.updated_at_ms > existing.updated_at_ms) {
      deps.store.upsertThread(incoming);
    }
  };

  const selectCreatedThread = (thread: Thread, startSelectionGen: number): void => {
    // Upsert before selecting so reactive lookup never resolves undefined (P1-12),
    // and never overwrite newer live thread state with a replayed creation receipt.
    upsertThreadIfFresh(thread);
    const latest = deps.store.getThread(thread.id) ?? thread;
    if (selectionGeneration === startSelectionGen) {
      selectThread(latest.id, undefined, {
        workspaceId: latest.workspace_id,
        latestTurnId: latest.latest_turn_id,
        freshnessKey: buildDiffFreshnessKey(latest, deps.store.getThreadDiffVersion(latest.id)),
      });
    }
  };

  const createThread = (
    workspaceId: WorkspaceId,
    options?: {
      readonly title?: string;
      readonly harness?: HarnessKind;
      readonly harnessId?: string;
      readonly model?: string;
      readonly interactionMode?: InteractionMode;
      readonly initialPrompt?: string;
    },
  ): Promise<Thread | null> => {
    const startSelectionGen = selectionGeneration;
    const originThreadId = deps.getSelectedThreadId();
    return deps.connection
      .rpc("thread.create", {
        command_id: generateCommandId(),
        workspace_id: workspaceId,
        ...(options?.title ? { title: options.title } : {}),
        ...(options?.harness ? { harness: options.harness } : {}),
        ...(options?.harnessId ? { harness_id: options.harnessId } : {}),
        ...(options?.model ? { model: options.model } : {}),
        ...(options?.interactionMode ? { interaction_mode: options.interactionMode } : {}),
        ...(options?.initialPrompt ? { initial_prompt: options.initialPrompt } : {}),
      })
      .then((res) => {
        setNotice(originThreadId, null);
        selectCreatedThread(res.thread, startSelectionGen);
        return res.thread;
      })
      .catch((err: unknown) => {
        setNotice(originThreadId, {
          kind: "error",
          text: formatRpcOrTransportError("Could not create thread", err),
        });
        return null;
      });
  };

  const launchHandoff = (
    workspaceId: WorkspaceId,
    options: {
      readonly originThreadId?: ThreadId | null;
      readonly title?: string;
      readonly harness?: HarnessKind;
      readonly harnessId?: string;
      readonly model?: string;
      readonly interactionMode?: InteractionMode;
      readonly initialPrompt: string;
    },
  ): Promise<Thread> => {
    const startSelectionGen = selectionGeneration;
    const originThreadId = options.originThreadId ?? deps.getSelectedThreadId() ?? null;
    const fp = canonicalJson({
      origin_thread_id: originThreadId,
      workspace_id: workspaceId,
      title: options.title ?? null,
      harness: options.harness ?? null,
      harness_id: options.harnessId ?? null,
      model: options.model ?? null,
      interaction_mode: options.interactionMode ?? null,
      initial_prompt: options.initialPrompt,
    });
    return pendingHandoffCommand
      .run(fp, (commandId) =>
        deps.connection.rpc("thread.create", {
          command_id: commandId,
          workspace_id: workspaceId,
          ...(options.title ? { title: options.title } : {}),
          ...(options.harness ? { harness: options.harness } : {}),
          ...(options.harnessId ? { harness_id: options.harnessId } : {}),
          ...(options.model ? { model: options.model } : {}),
          ...(options.interactionMode ? { interaction_mode: options.interactionMode } : {}),
          initial_prompt: options.initialPrompt,
        }),
      )
      .then((res) => {
        setNotice(originThreadId, null);
        selectCreatedThread(res.thread, startSelectionGen);
        return res.thread;
      })
      .catch((err: unknown) => {
        const message = formatRpcOrTransportError("Could not launch handoff thread", err);
        if (originThreadId) {
          setNotice(originThreadId, { kind: "error", text: message });
        }
        throw new Error(message);
      });
  };

  const createWorktreeThread = async (
    projectId: ProjectId,
    sourceWorkspace: Workspace,
    options?: {
      readonly name?: string;
      readonly harness?: HarnessKind;
      readonly harnessId?: string;
      readonly model?: string;
    },
  ): Promise<Thread | null> => {
    const originThreadId = deps.getSelectedThreadId();
    try {
      const slug = options?.name?.trim() || `wt-${Date.now().toString(36)}`;
      const wsRes = await deps.connection.rpc("workspace.create", {
        command_id: generateCommandId(),
        project_id: projectId,
        kind: "git_worktree",
        name: slug,
        ...(sourceWorkspace.base_ref ? { base_ref: sourceWorkspace.base_ref } : {}),
      });
      deps.store.upsertWorkspace(wsRes.workspace);
      return await createThread(wsRes.workspace.id, {
        title: `Worktree: ${wsRes.workspace.branch ?? wsRes.workspace.name}`,
        harness: options?.harness,
        harnessId: options?.harnessId,
        model: options?.model,
      });
    } catch (err: unknown) {
      setNotice(originThreadId, {
        kind: "error",
        text: formatRpcOrTransportError("Could not create isolated worktree thread", err),
      });
      return null;
    }
  };

  const forkThread = (
    threadId: ThreadId,
    atTurnId?: TurnId,
    title?: string,
  ): Promise<Thread | null> => {
    const startSelectionGen = selectionGeneration;
    return deps.connection
      .rpc("thread.fork", {
        command_id: generateCommandId(),
        thread_id: threadId,
        ...(atTurnId ? { at_turn_id: atTurnId } : {}),
        ...(title?.trim() ? { title: title.trim() } : {}),
      })
      .then((res) => {
        deps.store.upsertThread(res.thread);
        if (selectionGeneration === startSelectionGen) {
          selectThread(res.thread.id, undefined, {
            workspaceId: res.thread.workspace_id,
            latestTurnId: res.thread.latest_turn_id,
            freshnessKey: buildDiffFreshnessKey(
              res.thread,
              deps.store.getThreadDiffVersion(res.thread.id),
            ),
          });
        }
        return res.thread;
      })
      .catch((err: unknown) => {
        setNotice(threadId, {
          kind: "error",
          text: formatRpcOrTransportError("Could not fork thread", err),
        });
        return null;
      });
  };

  const revertThread = (
    threadId: ThreadId,
    targetTurnId: TurnId,
    restoreFiles: boolean,
  ): Promise<boolean> => {
    return deps.connection
      .rpc("thread.revert", {
        command_id: generateCommandId(),
        thread_id: threadId,
        target_turn_id: targetTurnId,
        restore_files: restoreFiles,
      })
      .then((res) => {
        deps.store.upsertThread(res.thread);
        hydrateThread(threadId);
        refreshDiff(threadId, deps.getDiffScope());
        const fileNote = res.restore_files
          ? ` and restored ${res.restored_files.length} file${res.restored_files.length === 1 ? "" : "s"}`
          : " (chat only)";
        setNotice(threadId, {
          kind: "info",
          text: `Reverted to turn ${targetTurnId.slice(0, 10)}${fileNote}.`,
        });
        return true;
      })
      .catch((err: unknown) => {
        setNotice(threadId, {
          kind: "error",
          text: formatRpcOrTransportError("Could not revert thread", err),
        });
        return false;
      });
  };

  const draftHandoff = (params: ThreadHandoffDraftParams): Promise<ThreadHandoffDraftResult> =>
    deps.connection.rpc("thread.handoff_draft", params);

  const findSessions = (params: ThreadFindParams): Promise<ThreadFindResult> =>
    deps.connection.rpc("thread.find", params);

  const readSession = (threadId: ThreadId, branchId?: string): Promise<ThreadReadResult> =>
    deps.connection.rpc("thread.read", {
      thread_id: threadId,
      ...(branchId?.trim() ? { branch_id: branchId.trim() } : {}),
    });

  const canonicalJson = (value: unknown): string => {
    if (value === null || typeof value !== "object") {
      return JSON.stringify(value);
    }
    if (Array.isArray(value)) {
      return `[${value.map((item) => canonicalJson(item)).join(",")}]`;
    }
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj)
      .filter((k) => obj[k] !== undefined)
      .sort();
    return `{${keys.map((k) => `${JSON.stringify(k)}:${canonicalJson(obj[k])}`).join(",")}}`;
  };

  const MAX_PENDING_COMMANDS = 32;
  const HARD_PENDING_COMMANDS_CAP = 256;
  const createPendingCommandTracker = <T>() => {
    interface Entry {
      commandId: CommandId;
      inFlightPromise: Promise<T> | null;
      uncertain: boolean;
    }
    const entries = new Map<string, Entry>();
    const trimSettledOverflow = (skipKey?: string, targetMax = HARD_PENDING_COMMANDS_CAP): void => {
      while (entries.size > targetMax) {
        let evictKey: string | undefined;
        for (const [k, v] of entries) {
          if (k !== skipKey && v.inFlightPromise === null && !v.uncertain) {
            evictKey = k;
            break;
          }
        }
        if (evictKey === undefined) {
          for (const [k, v] of entries) {
            if (k !== skipKey && v.inFlightPromise === null) {
              evictKey = k;
              break;
            }
          }
        }
        if (evictKey === undefined) {
          break;
        }
        entries.delete(evictKey);
      }
    };
    const settleError = (entry: Entry, fingerprint: string, err: unknown): void => {
      if (entries.get(fingerprint)?.commandId !== entry.commandId) {
        return;
      }
      entry.inFlightPromise = null;
      if (err instanceof RpcError) {
        if (err.code === "conflict" && err.message.toLowerCase().includes("in flight")) {
          entry.uncertain = true;
          trimSettledOverflow(fingerprint);
          return;
        }
        entries.delete(fingerprint);
      } else if (err instanceof RpcTransportError && err.phase === "uncertain") {
        entry.uncertain = true;
      } else if (err instanceof RpcTransportError && err.phase !== "uncertain") {
        if (!entry.uncertain) {
          entries.delete(fingerprint);
        }
      } else {
        // Unknown transport failure: keep command_id so retry stays idempotent.
        entry.uncertain = true;
      }
      trimSettledOverflow(fingerprint);
    };
    const track = (
      entry: Entry,
      fingerprint: string,
      execute: (commandId: CommandId) => Promise<T>,
    ): Promise<T> => {
      const p = execute(entry.commandId).then(
        (res) => {
          if (entries.get(fingerprint)?.commandId === entry.commandId) {
            entries.delete(fingerprint);
          }
          trimSettledOverflow();
          return res;
        },
        (err: unknown) => {
          settleError(entry, fingerprint, err);
          throw err;
        },
      );
      entry.inFlightPromise = p;
      return p;
    };
    return {
      run(fingerprint: string, execute: (commandId: CommandId) => Promise<T>): Promise<T> {
        const existing = entries.get(fingerprint);
        if (existing) {
          entries.delete(fingerprint);
          entries.set(fingerprint, existing);
          if (existing.inFlightPromise) {
            return existing.inFlightPromise;
          }
          return track(existing, fingerprint, execute);
        }
        const commandId = generateCommandId();
        while (entries.size >= MAX_PENDING_COMMANDS) {
          let evictKey: string | undefined;
          for (const [k, v] of entries) {
            if (v.inFlightPromise === null && !v.uncertain) {
              evictKey = k;
              break;
            }
          }
          if (evictKey === undefined) {
            break;
          }
          entries.delete(evictKey);
        }
        if (entries.size >= HARD_PENDING_COMMANDS_CAP) {
          trimSettledOverflow(undefined, HARD_PENDING_COMMANDS_CAP - 1);
        }
        const entry: Entry = { commandId, inFlightPromise: null, uncertain: false };
        entries.set(fingerprint, entry);
        return track(entry, fingerprint, execute);
      },
    };
  };

  const pendingApprovalCommand = createPendingCommandTracker<ApprovalResolveResult>();
  const pendingHandoffCommand = createPendingCommandTracker<ThreadCreateResult>();
  const pendingImportCommand = createPendingCommandTracker<ThreadImportResult>();
  const pendingAttachCommand = createPendingCommandTracker<ThreadAttachResult>();
  const pendingRestackCommand = createPendingCommandTracker<GitRestackResult>();

  const importSession = (
    params: Omit<ThreadImportParams, "command_id">,
  ): Promise<ThreadImportResult> => {
    const fp = canonicalJson(params);
    return pendingImportCommand.run(fp, (commandId) =>
      deps.connection
        .rpc("thread.import", {
          command_id: commandId,
          ...params,
        })
        .then((res) => {
          upsertThreadIfFresh(res.thread);
          return res;
        }),
    );
  };

  const attachCliSession = (
    params: Omit<ThreadAttachParams, "command_id">,
  ): Promise<ThreadAttachResult> => {
    const fp = canonicalJson(params);
    return pendingAttachCommand.run(fp, (commandId) =>
      deps.connection
        .rpc("thread.attach", {
          command_id: commandId,
          ...params,
        })
        .then((res) => {
          upsertThreadIfFresh(res.thread);
          setNotice(res.thread.id, {
            kind: "info",
            text: `Attached CLI session ${res.thread.native_session_id ?? ""}.`.replace(" .", "."),
          });
          return res;
        }),
    );
  };

  const inspectGuidance = (params: GuidanceInspectParams): Promise<GuidanceInspectResult> =>
    deps.connection.rpc("guidance.inspect", params);

  const listRestackCommits = (
    workspaceId: WorkspaceId,
    baseRef?: string,
    limit?: number,
  ): Promise<GitListCommitsResult> =>
    deps.connection.rpc("git.list_commits", {
      workspace_id: workspaceId,
      ...(baseRef?.trim() ? { base_ref: baseRef.trim() } : {}),
      ...(limit !== undefined ? { limit } : {}),
    });

  const restackCommits = (
    params: Omit<GitRestackParams, "command_id">,
  ): Promise<GitRestackResult> => {
    const fp = canonicalJson(params);
    return pendingRestackCommand.run(fp, (commandId) =>
      deps.connection
        .rpc("git.restack", {
          command_id: commandId,
          ...params,
        })
        .then((res) => {
          const selectedTid = deps.getSelectedThreadId();
          const selected = selectedTid ? deps.store.getThread(selectedTid) : undefined;
          if (selectedTid && selected && selected.workspace_id === params.workspace_id) {
            refreshDiff(selectedTid, deps.getDiffScope());
            setNotice(selectedTid, {
              source: "git",
              kind: "info",
              text: `Restacked to ${res.new_head.slice(0, 7)} (tree ${res.tree_sha.slice(0, 7)} verified).`,
            });
          }
          return res;
        }),
    );
  };

  const listHarnesses = (): Promise<readonly HarnessDescriptor[]> =>
    deps.connection.rpc("harness.list", {}).then((res) => res.harnesses);

  const getWorkspaceTrustStatus = (workspaceId: WorkspaceId): Promise<WorkspaceTrustStatusResult> =>
    deps.connection.rpc("workspace.trust_status", { workspace_id: workspaceId });

  const grantWorkspaceTrust = (
    workspaceId: WorkspaceId,
    expectedDigest: string,
  ): Promise<WorkspaceGrantTrustResult> =>
    deps.connection.rpc("workspace.grant_trust", {
      command_id: generateCommandId(),
      workspace_id: workspaceId,
      expected_digest: expectedDigest,
    });

  const registerProject = (params: {
    readonly rootPath: string;
    readonly name?: string;
  }): Promise<ProjectRegisterResult | null> => {
    const rootPath = params.rootPath.trim();
    const originThreadId = deps.getSelectedThreadId();
    if (!rootPath) {
      return Promise.resolve(null);
    }
    return deps.connection
      .rpc("project.register", {
        command_id: generateCommandId(),
        root_path: rootPath,
        ...(params.name?.trim() ? { name: params.name.trim() } : {}),
      })
      .then((res) => {
        deps.store.upsertProject(res.project);
        deps.store.upsertWorkspace(res.default_workspace);
        return res;
      })
      .catch((err: unknown) => {
        setNotice(originThreadId, {
          kind: "error",
          text: formatRpcOrTransportError("Could not register project", err),
        });
        return null;
      });
  };

  const commit = async (threadId: ThreadId, opts: CommitOptions): Promise<boolean> => {
    const thread = deps.store.getThread(threadId);
    const diffState = deps.getDiffState();
    const workspaceId =
      thread?.workspace_id ??
      (diffState.target?.threadId === threadId ? diffState.target.workspaceId : undefined);
    if (!workspaceId) {
      setNotice(threadId, {
        source: "git",
        kind: "error",
        text: "Cannot commit: workspace not found for this thread.",
      });
      return false;
    }
    if (deps.connection.getState() !== "connected") {
      setNotice(threadId, {
        source: "git",
        kind: "error",
        text: "Offline — commit was not sent.",
      });
      return false;
    }
    const message = opts.message.trim();
    if (!message) {
      setNotice(threadId, {
        source: "git",
        kind: "warn",
        text: "Enter a commit message before committing.",
      });
      return false;
    }

    const matchingDiff =
      diffState.data &&
      diffState.data.thread_id === threadId &&
      diffState.data.workspace_id === workspaceId
        ? diffState.data
        : null;
    const refuse = (text: string): false => {
      setNotice(threadId, { source: "git", kind: "warn", text });
      return false;
    };
    const { expectedDiffSha256 } = opts;
    if (!hasReviewedDiffHash(expectedDiffSha256)) {
      return refuse("Nothing was committed: the reviewed diff is missing. Refresh the diff.");
    }
    if (matchingDiff?.diff_sha256 !== expectedDiffSha256) {
      return refuse("Diff changed since review — refresh and confirm before committing.");
    }
    if (opts.stageAll && matchingDiff.scope !== "uncommitted") {
      return refuse("Review the Uncommitted diff before committing with Stage all.");
    }

    let resolvedPaths: string[] | undefined;
    if (!opts.stageAll) {
      // Preserve exact filenames verbatim (never .trim() paths) and include both old_path + path for renames (Opus P1-15, Astra P1-5).
      const explicitPaths = opts.paths.filter((p) => p.length > 0);
      const chosen = explicitPaths.length > 0 ? explicitPaths : collectDiffFilePaths(matchingDiff);
      resolvedPaths = [...new Set(chosen)];
      if (resolvedPaths.length === 0) {
        setNotice(threadId, {
          source: "git",
          kind: "warn",
          text: "No diff files selected to commit. Refresh the diff or explicitly choose Stage all.",
        });
        return false;
      }
    }

    deps.onBusyGitAction("commit");
    try {
      const res = await deps.connection.rpc("git.commit", {
        command_id: generateCommandId(),
        workspace_id: workspaceId,
        thread_id: threadId,
        message,
        stage_all: opts.stageAll,
        expected_diff_sha256: expectedDiffSha256,
        ...(resolvedPaths ? { paths: resolvedPaths } : {}),
        push: opts.push,
      });
      const shortSha = res.commit_sha.slice(0, 7);
      const receipt = res.pushed
        ? `Committed ${shortSha} on ${res.branch} and pushed${res.remote_ref ? ` to ${res.remote_ref}` : ""}.`
        : `Committed ${shortSha} on ${res.branch}.`;
      setNotice(threadId, { source: "git", kind: "info", text: receipt });
      if (deps.getSelectedThreadId() === threadId) {
        refreshDiff(threadId, deps.getDiffScope());
      }
      return true;
    } catch (err: unknown) {
      setNotice(threadId, {
        source: "git",
        kind: "error",
        text: formatRpcOrTransportError("Commit failed", err),
      });
      return false;
    } finally {
      deps.onBusyGitAction(null);
    }
  };

  const openPr = async (threadId: ThreadId, opts: OpenPrOptions): Promise<boolean> => {
    const thread = deps.store.getThread(threadId);
    const diffState = deps.getDiffState();
    const workspaceId =
      thread?.workspace_id ??
      (diffState.target?.threadId === threadId ? diffState.target.workspaceId : undefined);
    if (!workspaceId) {
      setNotice(threadId, {
        source: "git",
        kind: "error",
        text: "Cannot open PR: workspace not found for this thread.",
      });
      return false;
    }
    if (deps.connection.getState() !== "connected") {
      setNotice(threadId, {
        source: "git",
        kind: "error",
        text: "Offline — pull request was not opened.",
      });
      return false;
    }
    const title = opts.title.trim();
    if (!title) {
      setNotice(threadId, {
        source: "git",
        kind: "warn",
        text: "Enter a pull request title before opening a PR.",
      });
      return false;
    }

    deps.onBusyGitAction("pr");
    try {
      const res = await deps.connection.rpc("git.open_pr", {
        command_id: generateCommandId(),
        workspace_id: workspaceId,
        thread_id: threadId,
        title,
        body: opts.body,
        ...(opts.baseBranch ? { base_branch: opts.baseBranch } : {}),
        ...(opts.draft !== undefined ? { draft: opts.draft } : {}),
        push_first: opts.pushFirst ?? true,
      });
      setNotice(threadId, {
        source: "git",
        kind: "info",
        text: `Opened PR #${res.pr_number} (${res.branch} -> ${res.base_branch}): ${res.pr_url}`,
      });
      return true;
    } catch (err: unknown) {
      setNotice(threadId, {
        source: "git",
        kind: "error",
        text: formatRpcOrTransportError("Open PR failed", err),
      });
      return false;
    } finally {
      deps.onBusyGitAction(null);
    }
  };

  const openPty = (
    workspaceId: WorkspaceId,
    workspaceName: string,
    cols: number,
    rows: number,
  ): Promise<PtySessionState | null> => {
    // Deduplicate concurrent in-flight pty.open requests per workspace (Astra P1-8).
    const existingOpen = inFlightPtyOpens.get(workspaceId);
    if (existingOpen) {
      return existingOpen;
    }
    const openGen = bumpPtySessionGen(workspaceId);
    const originThreadId = deps.getSelectedThreadId() ?? undefined;
    deps.onPtyDrawerMode?.("shell");
    const pending: Promise<PtySessionState | null> = deps.connection
      .rpc("pty.open", {
        command_id: generateCommandId(),
        workspace_id: workspaceId,
        thread_id: originThreadId,
        cols,
        rows,
      })
      .then((res) => {
        const ownerWorkspaceId = res.workspace_id || workspaceId;
        if (ptySessionGenByWorkspace.get(workspaceId) !== openGen) {
          // A newer close/restore/open superseded this workspace before pty.open settled (Astra P1-8).
          return null;
        }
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
        const session: PtySessionState = {
          ptyId: res.pty_id,
          workspaceId: ownerWorkspaceId,
          workspaceName: ownerName,
          purpose: "shell",
        };
        deps.onPtySessionChanged(ownerWorkspaceId, session);
        return session;
      })
      .catch((err: unknown) => {
        if (ptySessionGenByWorkspace.get(workspaceId) === openGen) {
          setNotice(originThreadId ?? null, {
            kind: "error",
            text: formatRpcOrTransportError("Could not open workspace terminal", err),
          });
        }
        return null;
      })
      .finally(() => {
        if (inFlightPtyOpens.get(workspaceId) === pending) {
          inFlightPtyOpens.delete(workspaceId);
        }
      });
    inFlightPtyOpens.set(workspaceId, pending);
    return pending;
  };

  /**
   * Opens or reuses a thread-attached provider CLI terminal strictly separate from
   * `ptyByWorkspace` so shell commands never type into an interactive agent PTY and
   * superseded/replaced agent PTYs are closed immediately instead of leaking.
   */
  const openThreadInTerminal = (
    threadId: ThreadId,
    workspaceId: WorkspaceId,
    workspaceName: string,
    cols = 100,
    rows = 24,
  ): Promise<PtySessionState | null> => {
    deps.onPtyDrawerMode?.("agent");
    deps.onOpenPtyDrawer?.();
    const existingOpen = inFlightAgentPtyOpens.get(threadId);
    if (existingOpen) {
      return existingOpen;
    }
    const prevSession = deps.getAgentPtyForThread?.(threadId);
    const openGen = bumpAgentPtyGen(threadId);
    let pending: Promise<PtySessionState | null> | undefined;
    const task: Promise<PtySessionState | null> = (async () => {
      try {
        if (prevSession) {
          const closedPrev = await closePtyAndReportIfFailed(
            prevSession.ptyId,
            threadId,
            "Could not close previous attached terminal",
          );
          if (agentPtyGenByThread.get(threadId) !== openGen) {
            return null;
          }
          if (!closedPrev) {
            return prevSession;
          }
          deps.onAgentPtySessionChanged?.(threadId, null);
        }
        const res = await deps.connection.rpc("pty.open", {
          command_id: generateCommandId(),
          workspace_id: workspaceId,
          thread_id: threadId,
          attach_thread_id: threadId,
          resume_native_session: true,
          cols,
          rows,
        });
        if (agentPtyGenByThread.get(threadId) !== openGen) {
          if (!res.closed) {
            await closePtyAndReportIfFailed(
              res.pty_id,
              threadId,
              "Could not close superseded attached terminal",
            );
          }
          return null;
        }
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
        const session: PtySessionState = {
          ptyId: res.pty_id,
          workspaceId: ownerWorkspaceId,
          workspaceName: ownerName,
          purpose: "agent",
          threadId,
        };
        deps.onAgentPtySessionChanged?.(threadId, session);
        return session;
      } catch (err: unknown) {
        if (agentPtyGenByThread.get(threadId) === openGen) {
          setNotice(threadId, {
            kind: "error",
            text: formatRpcOrTransportError("Could not attach thread terminal", err),
          });
        }
        return null;
      } finally {
        if (pending && inFlightAgentPtyOpens.get(threadId) === pending) {
          inFlightAgentPtyOpens.delete(threadId);
        }
      }
    })();
    pending = task;
    inFlightAgentPtyOpens.set(threadId, task);
    return task;
  };

  const closeAgentPty = (threadId: ThreadId): Promise<boolean> => {
    bumpAgentPtyGen(threadId);
    const session = deps.getAgentPtyForThread?.(threadId);
    if (!session) {
      return Promise.resolve(true);
    }
    return deps.connection
      .rpc("pty.close", { command_id: generateCommandId(), pty_id: session.ptyId })
      .then(() => {
        // Host `manager.rs` returns `{ closed: false }` when the PTY is already exited/gone.
        deps.onAgentPtySessionChanged?.(threadId, null);
        return true;
      })
      .catch((err: unknown) => {
        if (err instanceof RpcError && err.code === "not_found") {
          deps.onAgentPtySessionChanged?.(threadId, null);
          return true;
        }
        setNotice(threadId, {
          kind: "error",
          text: formatRpcOrTransportError(
            "Could not close attached terminal; it may still be running",
            err,
          ),
        });
        return false;
      });
  };

  const closePty = (workspaceId: WorkspaceId): Promise<boolean> => {
    bumpPtySessionGen(workspaceId);
    const session = deps.getPtyForWorkspace(workspaceId);
    if (!session) {
      clearPersistedPty(workspaceId);
      return Promise.resolve(true);
    }
    const activeThreadId = deps.getSelectedThreadId();
    const activeThread = activeThreadId ? deps.store.getThread(activeThreadId) : undefined;
    const noticeThreadId =
      activeThread && activeThread.workspace_id === workspaceId ? activeThread.id : null;

    // Never clear persisted or visible session before server confirms closure (P1-18).
    return deps.connection
      .rpc("pty.close", { command_id: generateCommandId(), pty_id: session.ptyId })
      .then(() => {
        // Host `manager.rs` returns `{ closed: false }` when the PTY is already exited/gone.
        clearPersistedPty(workspaceId);
        deps.onPtySessionChanged(workspaceId, null);
        return true;
      })
      .catch((err: unknown) => {
        if (err instanceof RpcError && err.code === "not_found") {
          clearPersistedPty(workspaceId);
          deps.onPtySessionChanged(workspaceId, null);
          return true;
        }
        const message = formatRpcOrTransportError(
          "Could not close shell; it may still be running on host",
          err,
        );
        deps.store.recordPtyError({
          type: "pty_error",
          pty_id: session.ptyId,
          operation: "stream",
          code: err instanceof RpcError ? err.code : "internal_error",
          message,
        });
        setNotice(noticeThreadId, { kind: "error", text: message });
        return false;
      });
  };

  const runComposerShell = async (
    workspaceId: WorkspaceId,
    command: string,
    attachToContext: boolean,
  ): Promise<ComposerShellResult> => {
    const trimmed = command.trim();
    const activeThreadId = deps.getSelectedThreadId();
    if (!trimmed) {
      return { ok: false };
    }
    if (deps.connection.getState() !== "connected") {
      const notice = "Offline — shell command was not sent.";
      setNotice(activeThreadId, { kind: "error", text: notice });
      return { ok: false, notice };
    }

    let session = deps.getPtyForWorkspace(workspaceId);
    const existingBuf = session ? deps.store.state.ptyOutput[session.ptyId] : undefined;
    let openedNewPty = false;

    // Never send shell commands into an interactive agent CLI PTY.
    if (!session || session.purpose === "agent" || existingBuf?.closed) {
      const wsName = deps.store.getWorkspace(workspaceId)?.name ?? workspaceId;
      const opened = await openPty(workspaceId, wsName, 100, 24);
      if (!opened) {
        const notice =
          (activeThreadId ? deps.store.threadNotice(activeThreadId)?.text : undefined) ??
          "Could not open workspace terminal for shell command.";
        return { ok: false, notice };
      }
      session = opened;
      openedNewPty = true;
    }

    deps.onPtyDrawerMode?.("shell");
    deps.onOpenPtyDrawer?.();
    const sent = deps.connection.sendPtyInput(session.ptyId, `${trimmed}\r`);
    if (!sent) {
      const notice = "Could not write command to workspace terminal — connection is not live.";
      setNotice(activeThreadId, { kind: "error", text: notice });
      return { ok: false, ptyId: session.ptyId, openedNewPty, notice };
    }

    // Honest copy: never claim command output is automatically attached to agent context (Opus P1-13).
    const notice = attachToContext
      ? "Sent command to workspace terminal. Output is not automatically attached to agent context yet."
      : "Sent command to workspace terminal.";
    setNotice(activeThreadId, { kind: "info", text: notice });
    return { ok: true, ptyId: session.ptyId, openedNewPty, notice };
  };

  const reattachPty = (ptyId: PtyId): void => {
    void deps.connection
      .rpc("pty.attach", { pty_id: ptyId })
      .then((res) => {
        const ownerWsId = res.workspace_id;
        const purpose = readPtyPurpose(res);
        const attachedThreadId = readPtyThreadId(res);
        deps.store.hydratePtyBuffer(
          res.pty_id,
          res.scrollback,
          res.scrollback_seq,
          res.closed,
          res.exit_code,
        );
        if (purpose === "agent") {
          if (attachedThreadId) {
            if (res.closed) {
              if (deps.getAgentPtyForThread?.(attachedThreadId)?.ptyId === res.pty_id) {
                deps.onAgentPtySessionChanged?.(attachedThreadId, null);
              }
            } else {
              const ownerName =
                deps.store.getWorkspace(ownerWsId)?.name ??
                deps.getAgentPtyForThread?.(attachedThreadId)?.workspaceName ??
                ownerWsId;
              bumpAgentPtyGen(attachedThreadId);
              deps.onAgentPtySessionChanged?.(attachedThreadId, {
                ptyId: res.pty_id,
                workspaceId: ownerWsId,
                workspaceName: ownerName,
                purpose: "agent",
                threadId: attachedThreadId,
              });
            }
          }
          return;
        }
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
          bumpPtySessionGen(ownerWsId);
          setPersistedPty(ownerWsId, res.pty_id);
          deps.onPtySessionChanged(ownerWsId, {
            ptyId: res.pty_id,
            workspaceId: ownerWsId,
            workspaceName: ownerName,
            purpose: "shell",
          });
        }
      })
      .catch((err: unknown) => {
        if (err instanceof RpcError && err.code === "not_found") {
          clearPersistedPtyById(ptyId);
          const selectedTid = deps.getSelectedThreadId();
          if (selectedTid && deps.getAgentPtyForThread?.(selectedTid)?.ptyId === ptyId) {
            deps.onAgentPtySessionChanged?.(selectedTid, null);
          }
          const activeWsId = selectedTid
            ? deps.store.getThread(selectedTid)?.workspace_id
            : undefined;
          if (activeWsId && deps.getPtyForWorkspace(activeWsId)?.ptyId === ptyId) {
            deps.onPtySessionChanged(activeWsId, null);
          }
          return;
        }
        deps.store.recordPtyError({
          type: "pty_error",
          pty_id: ptyId,
          operation: "stream",
          code: err instanceof RpcError ? err.code : "internal_error",
          message: formatRpcOrTransportError("Could not reattach to shell", err),
        });
      });
  };

  const restorePtys = (): void => {
    reconcilePendingTriage();
    const gen = ++ptyRestoreGeneration;
    void (async () => {
      const persisted = readPersistedPtyMap();
      let serverSessions: Array<{
        pty_id: PtyId;
        workspace_id: WorkspaceId;
        closed: boolean;
        purpose?: "shell" | "agent";
        thread_id?: ThreadId;
      }> = [];
      try {
        const listed = await deps.connection.rpc("pty.list", {});
        if (gen !== ptyRestoreGeneration) {
          return;
        }
        serverSessions = listed.sessions.map((s) => ({
          pty_id: s.pty_id,
          workspace_id: s.workspace_id,
          closed: s.closed,
          purpose: readPtyPurpose(s),
          thread_id: readPtyThreadId(s),
        }));
      } catch {
        return;
      }

      // Attach every live server PTY (shell and agent separately — never collapse per workspace)
      // plus any persisted shell PTY IDs so closed shells are cleaned up or scrollback hydrated.
      const attachQueue: Array<{
        readonly ptyId: PtyId;
        readonly workspaceId: WorkspaceId;
        readonly fromServerOpen: boolean;
        readonly hintedPurpose: "shell" | "agent";
        readonly hintedThreadId?: ThreadId;
      }> = [];
      const seenPtyIds = new Set<PtyId>();

      for (const s of serverSessions) {
        if (!s.closed && !seenPtyIds.has(s.pty_id)) {
          seenPtyIds.add(s.pty_id);
          attachQueue.push({
            ptyId: s.pty_id,
            workspaceId: s.workspace_id,
            fromServerOpen: true,
            hintedPurpose: s.purpose ?? "shell",
            hintedThreadId: s.thread_id,
          });
        } else if (
          s.closed &&
          s.purpose === "agent" &&
          s.thread_id &&
          deps.getAgentPtyForThread?.(s.thread_id)?.ptyId === s.pty_id &&
          !seenPtyIds.has(s.pty_id)
        ) {
          seenPtyIds.add(s.pty_id);
          attachQueue.push({
            ptyId: s.pty_id,
            workspaceId: s.workspace_id,
            fromServerOpen: false,
            hintedPurpose: "agent",
            hintedThreadId: s.thread_id,
          });
        }
      }
      for (const boundAgent of deps.listAgentPtys?.() ?? []) {
        if (boundAgent.threadId && !seenPtyIds.has(boundAgent.ptyId)) {
          seenPtyIds.add(boundAgent.ptyId);
          attachQueue.push({
            ptyId: boundAgent.ptyId,
            workspaceId: boundAgent.workspaceId,
            fromServerOpen: false,
            hintedPurpose: "agent",
            hintedThreadId: boundAgent.threadId,
          });
        }
      }
      for (const [wsId, ptyId] of Object.entries(persisted)) {
        if (!seenPtyIds.has(ptyId)) {
          seenPtyIds.add(ptyId);
          attachQueue.push({
            ptyId,
            workspaceId: wsId,
            fromServerOpen: false,
            hintedPurpose: "shell",
          });
        }
      }

      for (const target of attachQueue) {
        const { ptyId, workspaceId: wsId } = target;
        if (gen !== ptyRestoreGeneration) {
          return;
        }
        try {
          const res = await deps.connection.rpc("pty.attach", { pty_id: ptyId });
          if (gen !== ptyRestoreGeneration) {
            return;
          }
          const ownerWsId = res.workspace_id || wsId;
          const purpose = target.hintedPurpose === "agent" ? "agent" : readPtyPurpose(res);
          const attachedThreadId = readPtyThreadId(res) ?? target.hintedThreadId;
          deps.store.hydratePtyBuffer(
            res.pty_id,
            res.scrollback,
            res.scrollback_seq,
            res.closed,
            res.exit_code,
          );
          if (purpose === "agent") {
            if (attachedThreadId) {
              if (res.closed) {
                if (deps.getAgentPtyForThread?.(attachedThreadId)?.ptyId === res.pty_id) {
                  deps.onAgentPtySessionChanged?.(attachedThreadId, null);
                }
              } else {
                const ownerName =
                  deps.store.getWorkspace(ownerWsId)?.name ??
                  deps.getAgentPtyForThread?.(attachedThreadId)?.workspaceName ??
                  ownerWsId;
                bumpAgentPtyGen(attachedThreadId);
                deps.onAgentPtySessionChanged?.(attachedThreadId, {
                  ptyId: res.pty_id,
                  workspaceId: ownerWsId,
                  workspaceName: ownerName,
                  purpose: "agent",
                  threadId: attachedThreadId,
                });
              }
            }
            continue;
          }
          const ownerName =
            deps.store.getWorkspace(ownerWsId)?.name ??
            deps.getPtyForWorkspace(ownerWsId)?.workspaceName ??
            ownerWsId;
          if (res.closed) {
            clearPersistedPty(wsId);
            clearPersistedPty(ownerWsId);
            // Clear closed persisted PTY binding so drawer isn't pinned to a dead shell on reload,
            // while keeping scrollback/closed/exit_code hydrated in store.state.ptyOutput.
            if (deps.getPtyForWorkspace(ownerWsId)?.ptyId === res.pty_id) {
              deps.onPtySessionChanged(ownerWsId, null);
            }
          } else {
            bumpPtySessionGen(ownerWsId);
            setPersistedPty(ownerWsId, res.pty_id);
            deps.onPtySessionChanged(ownerWsId, {
              ptyId: res.pty_id,
              workspaceId: ownerWsId,
              workspaceName: ownerName,
              purpose: "shell",
            });
          }
        } catch (err: unknown) {
          if (gen !== ptyRestoreGeneration) {
            return;
          }
          // Only treat definitive server `not_found` as absence; keep transient errors visible (P1-18).
          if (err instanceof RpcError && err.code === "not_found") {
            if (target.hintedPurpose === "agent" && target.hintedThreadId) {
              if (deps.getAgentPtyForThread?.(target.hintedThreadId)?.ptyId === ptyId) {
                deps.onAgentPtySessionChanged?.(target.hintedThreadId, null);
              }
            } else {
              clearPersistedPty(wsId);
              if (deps.getPtyForWorkspace(wsId)?.ptyId === ptyId) {
                deps.onPtySessionChanged(wsId, null);
              }
            }
          } else {
            if (target.fromServerOpen) {
              const ownerName =
                deps.store.getWorkspace(wsId)?.name ??
                (target.hintedPurpose === "agent" && target.hintedThreadId
                  ? deps.getAgentPtyForThread?.(target.hintedThreadId)?.workspaceName
                  : deps.getPtyForWorkspace(wsId)?.workspaceName) ??
                wsId;
              if (target.hintedPurpose === "agent" && target.hintedThreadId) {
                deps.onAgentPtySessionChanged?.(target.hintedThreadId, {
                  ptyId,
                  workspaceId: wsId,
                  workspaceName: ownerName,
                  purpose: "agent",
                  threadId: target.hintedThreadId,
                });
              } else if (target.hintedPurpose === "shell") {
                deps.onPtySessionChanged(wsId, {
                  ptyId,
                  workspaceId: wsId,
                  workspaceName: ownerName,
                  purpose: "shell",
                });
              }
            }
            deps.store.recordPtyError({
              type: "pty_error",
              pty_id: ptyId,
              operation: "stream",
              code: err instanceof RpcError ? err.code : "internal_error",
              message: formatRpcOrTransportError(
                "Could not attach to terminal; click Reattach",
                err,
              ),
            });
          }
        }
      }
    })();
  };

  const wakeThreads = (dueIds: readonly ThreadId[], options?: WakeDueThreadsOptions): void => {
    wakeDueThreads(deps.store, deps.connection, dueIds, options);
  };

  return {
    hydrateThread,
    loadEarlierEvents,
    refreshDiff,
    retryDiff,
    diffError,
    threadNotice,
    dismissThreadNotice,
    syncDiffSelection,
    subscribeThread,
    selectThread,
    sendPrompt,
    interruptThread,
    retryCheckpoint,
    setInteractionMode,
    getEffectiveInteractionMode,
    toggleMode,
    setThreadTriage,
    setVerbosity,
    isApprovalBusy,
    approvalError,
    resolveApproval,
    editQueued,
    promoteQueued,
    removeQueued,
    createThread,
    launchHandoff,
    createWorktreeThread,
    forkThread,
    revertThread,
    draftHandoff,
    findSessions,
    readSession,
    importSession,
    attachCliSession,
    inspectGuidance,
    listRestackCommits,
    restackCommits,
    listHarnesses,
    getWorkspaceTrustStatus,
    grantWorkspaceTrust,
    registerProject,
    commit,
    openPr,
    openPty,
    openThreadInTerminal,
    closePty,
    closeAgentPty,
    reattachPty,
    restorePtys,
    runComposerShell,
    wakeDueThreads: wakeThreads,
    reconcilePendingTriage,
  };
}
