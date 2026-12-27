import { createStore } from "solid-js";
import type {
  ApprovalId,
  ApprovalRequest,
  Project,
  ProjectId,
  PtyErrorOp,
  PtyId,
  RpcErrorCode,
  SequencedEvent,
  Thread,
  ThreadId,
  ThreadSection,
  ThreadStatus,
  TurnId,
  Workspace,
  WorkspaceId,
} from "../generated/protocol";
import type {
  CommandOutputFrame,
  ConnectionState,
  PtyErrorFrame,
  PtyOutputFrame,
  SnapshotFrame,
} from "./connection";

/**
 * Exact 13-state `ThreadStatus` precedence (highest to lowest) matching `docs/v2/PROTOCOL.md`.
 */
export const THREAD_STATUS_PRECEDENCE: readonly ThreadStatus[] = [
  "approval",
  "input",
  "action",
  "request",
  "connecting",
  "reconnecting",
  "offline",
  "waiting",
  "preparing",
  "working",
  "failed",
  "limited",
  "ready",
];

export interface ThreadStatusInput {
  readonly hasPendingApproval?: boolean;
  readonly hasPendingInput?: boolean;
  readonly waitsOnlyOnUserAction?: boolean;
  readonly hasPendingRequest?: boolean;
  readonly connectionState?: "connecting" | "reconnecting" | "offline" | "connected";
  readonly blockedOnWait?: boolean;
  readonly preparing?: boolean;
  readonly working?: boolean;
  readonly failed?: boolean;
  readonly limited?: boolean;
}

export function resolveThreadListStatus(input: ThreadStatusInput): ThreadStatus {
  if (input.hasPendingApproval) {
    return "approval";
  }
  if (input.hasPendingInput) {
    return "input";
  }
  if (input.waitsOnlyOnUserAction) {
    return "action";
  }
  if (input.hasPendingRequest) {
    return "request";
  }
  if (
    input.connectionState === "connecting" ||
    input.connectionState === "reconnecting" ||
    input.connectionState === "offline"
  ) {
    return input.connectionState;
  }
  if (input.blockedOnWait) {
    return "waiting";
  }
  if (input.preparing) {
    return "preparing";
  }
  if (input.working) {
    return "working";
  }
  if (input.failed) {
    return "failed";
  }
  if (input.limited) {
    return "limited";
  }
  return "ready";
}

export interface ThreadRowStatusInput {
  readonly status: ThreadStatus;
  readonly hasUnseenFailure: boolean;
}

/**
 * Seen-failure settling: once the user visits a failed thread (`!hasUnseenFailure`),
 * the row status settles visually to `ready` so stale failures do not shout indefinitely.
 */
export function resolveThreadListRowStatus(input: ThreadRowStatusInput): ThreadStatus {
  if (input.status === "failed" && !input.hasUnseenFailure) {
    return "ready";
  }
  return input.status;
}

export interface ThreadRecedeInput {
  readonly rowStatus: ThreadStatus;
  readonly isSelected: boolean;
  readonly hasUnseenCompletion: boolean;
  readonly hasUnseenFailure: boolean;
  readonly woke: boolean;
}

/**
 * Attention hygiene (`shouldRecedeThreadListRow`): busy or already-read rows intentionally
 * step back in visual contrast while selected, unread, woke, input, action, request,
 * unseen-failed, limited, and connection-degraded rows stay high contrast.
 */
export function shouldRecedeThreadListRow(input: ThreadRecedeInput): boolean {
  if (input.isSelected || input.hasUnseenCompletion || input.hasUnseenFailure || input.woke) {
    return false;
  }
  return (
    input.rowStatus === "preparing" ||
    input.rowStatus === "working" ||
    input.rowStatus === "waiting" ||
    input.rowStatus === "ready" ||
    input.rowStatus === "approval"
  );
}

export interface ThreadSectionInput {
  readonly archived: boolean;
  readonly snoozed: boolean;
  readonly settled: boolean;
  readonly pinned: boolean;
  readonly status: ThreadStatus;
  readonly groupId?: string;
  readonly workingShelfEnabled?: boolean;
}

export function resolveThreadListSection(input: ThreadSectionInput): ThreadSection {
  if (input.archived) {
    return "archived";
  }
  if (input.snoozed) {
    return "snoozed";
  }
  if (input.settled) {
    return "settled";
  }
  if (input.pinned) {
    return "pinned";
  }
  const workingShelfEnabled = input.workingShelfEnabled ?? true;
  const isWorkingStatus =
    input.status === "preparing" || input.status === "working" || input.status === "waiting";
  if (workingShelfEnabled && !input.groupId && isWorkingStatus) {
    return "working";
  }
  return "active";
}

export function formatThreadStatusLabel(status: ThreadStatus): string {
  switch (status) {
    case "approval":
      return "Approval";
    case "input":
      return "Input";
    case "action":
      return "Action";
    case "request":
      return "Request";
    case "connecting":
      return "Connecting";
    case "reconnecting":
      return "Reconnecting";
    case "offline":
      return "Offline";
    case "waiting":
      return "Waiting";
    case "preparing":
      return "Preparing";
    case "working":
      return "Working";
    case "failed":
      return "Failed";
    case "limited":
      return "Limited";
    case "ready":
      return "Ready";
  }
}

export interface PtyErrorState {
  readonly id: number;
  readonly operation: PtyErrorOp;
  readonly code: RpcErrorCode;
  readonly message: string;
}

export function isPtyStreamLagError(
  err: Pick<PtyErrorState, "operation" | "code" | "message"> | undefined,
): boolean {
  if (!err || err.operation !== "stream") {
    return false;
  }
  return err.code === "rate_limited" || err.message.toLowerCase().includes("lag");
}

export interface PtyBuffer {
  ptyId: PtyId;
  chunks: string[];
  totalChars: number;
  lastSeq: number;
  closed: boolean;
  exitCode?: number;
  error?: PtyErrorState;
}

export interface ThreadHistoryMeta {
  oldestSeq?: number;
  newestSeq?: number;
  hasMore: boolean;
  loadingEarlier: boolean;
}

export interface ThreadHydrationPageMeta {
  readonly oldestSeq?: number;
  readonly newestSeq?: number;
  readonly hasMore?: boolean;
  readonly mode?: "tail" | "earlier";
  readonly expectedGeneration?: number;
  readonly expectedBeforeSeq?: number;
}

export interface CommandOutputBuffer {
  threadId: ThreadId;
  turnId: TurnId;
  stdout: string;
  stderr: string;
}

export interface CockpitStoreState {
  projects: Project[];
  workspaces: Workspace[];
  threads: Thread[];
  approvals: ApprovalRequest[];
  events: Record<ThreadId, SequencedEvent[]>;
  threadHistory: Record<ThreadId, ThreadHistoryMeta>;
  threadDiffVersion: Record<ThreadId, number>;
  ptyOutput: Record<PtyId, PtyBuffer>;
  commandOutput: Record<string, CommandOutputBuffer>;
  connectionState: ConnectionState;
  connectedVersion: number;
  eventLogId: string | null;
  latestSeq: number;
  snapshotVersion: number;
}

const MAX_PTY_CHARS = 256_000;
const MAX_COMMAND_OUTPUT_CHARS = 128_000;

function trimTail(text: string, limit: number): string {
  if (text.length <= limit) {
    return text;
  }
  return text.slice(text.length - limit);
}

function commandOutputKey(threadId: ThreadId, turnId: TurnId): string {
  return `${threadId}:${turnId}`;
}

function getEventThreadId(ev: SequencedEvent["event"]): ThreadId | undefined {
  switch (ev.kind) {
    case "project.registered":
    case "workspace.created":
    case "workspace.updated":
      return undefined;
    case "thread.created":
    case "thread.updated":
      return ev.thread.id;
    case "approval.requested":
      return ev.approval.thread_id;
    case "turn.started":
    case "turn.delta":
    case "turn.message":
    case "tool.started":
    case "tool.completed":
    case "turn.queued":
    case "turn.queue_updated":
    case "turn.completed":
    case "approval.resolved":
    case "checkpoint.captured":
    case "checkpoint.failed":
    case "context_edit.appended":
    case "security.redacted":
    case "security.blocked":
      return ev.thread_id;
    case "git.committed":
    case "git.pr_opened":
      return ev.thread_id;
    default: {
      const _exhaustive: never = ev;
      return _exhaustive;
    }
  }
}

export interface CockpitStore {
  readonly state: CockpitStoreState;
  readonly indexes: {
    readonly projects: ReadonlyMap<ProjectId, number>;
    readonly workspaces: ReadonlyMap<WorkspaceId, number>;
    readonly threads: ReadonlyMap<ThreadId, number>;
    readonly approvals: ReadonlyMap<ApprovalId, number>;
  };
  getProject(id: ProjectId): Project | undefined;
  getWorkspace(id: WorkspaceId): Workspace | undefined;
  getThread(id: ThreadId): Thread | undefined;
  getApproval(id: ApprovalId): ApprovalRequest | undefined;
  getThreadEvents(id: ThreadId): readonly SequencedEvent[];
  getThreadHistory(id: ThreadId): ThreadHistoryMeta | undefined;
  getThreadHistoryGeneration(id: ThreadId): number;
  bumpThreadHistoryGeneration(id: ThreadId): number;
  getThreadDiffVersion(id: ThreadId): number;
  getPendingApprovalsForThread(id: ThreadId): ApprovalRequest[];
  setConnectionState(next: ConnectionState): void;
  applySnapshot(frame: SnapshotFrame): void;
  applyEventBatch(events: readonly SequencedEvent[]): void;
  hydrateThreadEvents(
    threadId: ThreadId,
    eventLogId: string,
    events: readonly SequencedEvent[],
    page?: ThreadHydrationPageMeta,
  ): void;
  setThreadLoadingEarlier(threadId: ThreadId, loading: boolean): void;
  initPtyBuffer(ptyId: PtyId, scrollbackSeq: number): void;
  appendPtyOutput(frame: PtyOutputFrame): void;
  hydratePtyBuffer(
    ptyId: PtyId,
    scrollback: string,
    scrollbackSeq: number,
    closed: boolean,
    exitCode?: number,
  ): void;
  recordPtyError(frame: PtyErrorFrame): void;
  clearPtyError(ptyId: PtyId): void;
  clearPtyOutput(ptyId: PtyId): void;
  appendCommandOutput(frame: CommandOutputFrame): void;
  markThreadVisited(threadId: ThreadId, visitedAtMs: number): void;
  wakeSnoozedThreads(threadIds: readonly ThreadId[]): void;
}

export function createCockpitStore(): CockpitStore {
  const [state, setState] = createStore<CockpitStoreState>({
    projects: [],
    workspaces: [],
    threads: [],
    approvals: [],
    events: {},
    threadHistory: {},
    threadDiffVersion: {},
    ptyOutput: {},
    commandOutput: {},
    connectionState: "disconnected",
    connectedVersion: 0,
    eventLogId: null,
    latestSeq: 0,
    snapshotVersion: 0,
  });

  // O(1) sidecar indexes kept strictly synchronized with store arrays.
  const projectIndex = new Map<ProjectId, number>();
  const workspaceIndex = new Map<WorkspaceId, number>();
  const threadIndex = new Map<ThreadId, number>();
  const approvalIndex = new Map<ApprovalId, number>();
  const eventSeqIndex = new Map<ThreadId, Map<number, number>>();
  const snapshotCutoffSeq = new Map<ThreadId, number>();
  const historyGenerationByThread = new Map<ThreadId, number>();
  let nextHistoryGeneration = 0;
  let historyGenerationFloor = 0;
  let ptyErrorSeq = 0;

  const currentHistoryGeneration = (threadId: ThreadId): number =>
    historyGenerationByThread.get(threadId) ?? historyGenerationFloor;

  const advanceHistoryGeneration = (threadId: ThreadId): number => {
    nextHistoryGeneration += 1;
    historyGenerationByThread.set(threadId, nextHistoryGeneration);
    return nextHistoryGeneration;
  };

  const bumpThreadDiffVersion = (draft: CockpitStoreState, threadId: ThreadId): void => {
    draft.threadDiffVersion[threadId] = (draft.threadDiffVersion[threadId] ?? 0) + 1;
  };

  const rebuildIndexes = (draft: CockpitStoreState): void => {
    projectIndex.clear();
    draft.projects.forEach((p, i) => projectIndex.set(p.id, i));
    workspaceIndex.clear();
    draft.workspaces.forEach((w, i) => workspaceIndex.set(w.id, i));
    threadIndex.clear();
    draft.threads.forEach((t, i) => threadIndex.set(t.id, i));
    approvalIndex.clear();
    draft.approvals.forEach((a, i) => approvalIndex.set(a.id, i));
  };

  const upsertProject = (draft: CockpitStoreState, project: Project): void => {
    const idx = projectIndex.get(project.id);
    if (idx !== undefined) {
      draft.projects[idx] = project;
    } else {
      projectIndex.set(project.id, draft.projects.length);
      draft.projects.push(project);
    }
  };

  const upsertWorkspace = (draft: CockpitStoreState, workspace: Workspace): void => {
    const idx = workspaceIndex.get(workspace.id);
    if (idx !== undefined) {
      draft.workspaces[idx] = workspace;
    } else {
      workspaceIndex.set(workspace.id, draft.workspaces.length);
      draft.workspaces.push(workspace);
    }
  };

  const upsertThread = (draft: CockpitStoreState, thread: Thread): void => {
    const idx = threadIndex.get(thread.id);
    if (idx !== undefined) {
      draft.threads[idx] = thread;
    } else {
      threadIndex.set(thread.id, draft.threads.length);
      draft.threads.push(thread);
    }
  };

  const upsertApproval = (draft: CockpitStoreState, approval: ApprovalRequest): void => {
    const idx = approvalIndex.get(approval.id);
    if (idx !== undefined) {
      draft.approvals[idx] = approval;
    } else {
      approvalIndex.set(approval.id, draft.approvals.length);
      draft.approvals.push(approval);
    }
  };

  const recomputeThreadApprovalState = (draft: CockpitStoreState, threadId: ThreadId): void => {
    const tIdx = threadIndex.get(threadId);
    if (tIdx === undefined) {
      return;
    }
    const thread = draft.threads[tIdx];
    const hasPending = draft.approvals.some(
      (a) => a.thread_id === threadId && a.status === "pending",
    );
    thread.has_pending_approval = hasPending;
    if (hasPending) {
      thread.status = "approval";
      thread.snoozed = false;
      thread.snoozed_until_ms = undefined;
      thread.woke = true;
    } else if (thread.status === "approval") {
      thread.status = "ready";
    }
    thread.section = resolveThreadListSection({
      archived: thread.archived,
      snoozed: thread.snoozed,
      settled: thread.settled,
      pinned: thread.pinned,
      status: thread.status,
      groupId: thread.group_id,
    });
  };

  const appendSequencedEvent = (draft: CockpitStoreState, item: SequencedEvent): void => {
    const threadId = getEventThreadId(item.event);
    if (!threadId) {
      return;
    }
    let list = draft.events[threadId];
    if (!list) {
      list = [];
      draft.events[threadId] = list;
    }
    let seqMap = eventSeqIndex.get(threadId);
    if (!seqMap) {
      seqMap = new Map<number, number>();
      eventSeqIndex.set(threadId, seqMap);
    }
    const existingIdx = seqMap.get(item.seq);
    if (existingIdx !== undefined) {
      list[existingIdx] = item;
    } else {
      seqMap.set(item.seq, list.length);
      list.push(item);
    }
    const meta = draft.threadHistory[threadId];
    if (meta && (meta.newestSeq === undefined || item.seq > meta.newestSeq)) {
      meta.newestSeq = item.seq;
    }
  };

  const applyOneEvent = (draft: CockpitStoreState, item: SequencedEvent): void => {
    const ev = item.event;
    appendSequencedEvent(draft, item);

    switch (ev.kind) {
      case "project.registered":
        upsertProject(draft, ev.project);
        break;
      case "workspace.created":
      case "workspace.updated":
        upsertWorkspace(draft, ev.workspace);
        break;
      case "thread.created":
      case "thread.updated":
        upsertThread(draft, ev.thread);
        break;
      case "turn.started": {
        bumpThreadDiffVersion(draft, ev.thread_id);
        const idx = threadIndex.get(ev.thread_id);
        if (idx !== undefined) {
          const thread = draft.threads[idx];
          thread.latest_turn_id = ev.turn_id;
          thread.interaction_mode = ev.interaction_mode;
          thread.turn_count += 1;
          thread.settled = false;
          thread.status = thread.has_pending_approval ? "approval" : "working";
          thread.section = resolveThreadListSection({
            archived: thread.archived,
            snoozed: thread.snoozed,
            settled: thread.settled,
            pinned: thread.pinned,
            status: thread.status,
            groupId: thread.group_id,
          });
          thread.updated_at_ms = ev.started_at_ms;
        }
        break;
      }
      case "turn.queued": {
        const idx = threadIndex.get(ev.thread_id);
        if (idx !== undefined) {
          const thread = draft.threads[idx];
          if (!thread.queue.some((q) => q.queue_item_id === ev.queue_item_id)) {
            thread.queue.push({
              queue_item_id: ev.queue_item_id,
              prompt: ev.prompt,
              delivery_mode: ev.delivery_mode,
              state: ev.delivery_mode === "steer" ? "steering" : "queued",
              created_at_ms: ev.created_at_ms,
            });
          }
        }
        break;
      }
      case "turn.queue_updated": {
        const idx = threadIndex.get(ev.thread_id);
        if (idx !== undefined) {
          draft.threads[idx].queue = ev.queue;
        }
        break;
      }
      case "turn.completed": {
        bumpThreadDiffVersion(draft, ev.thread_id);
        const idx = threadIndex.get(ev.thread_id);
        if (idx !== undefined) {
          const thread = draft.threads[idx];
          thread.latest_turn_quiet = ev.quiet;
          thread.last_completed_at_ms = ev.completed_at_ms;
          thread.updated_at_ms = ev.completed_at_ms;
          if (ev.status === "failed") {
            thread.status = thread.has_pending_approval ? "approval" : "failed";
            thread.last_failure_at_ms = ev.completed_at_ms;
            thread.has_unseen_failure = true;
            thread.snoozed = false;
            thread.snoozed_until_ms = undefined;
            thread.woke = true;
          } else if (ev.status === "limited") {
            thread.status = thread.has_pending_approval ? "approval" : "limited";
          } else {
            thread.status = thread.has_pending_approval ? "approval" : "ready";
            if (!ev.quiet) {
              thread.has_unseen_completion = true;
            }
          }
          thread.section = resolveThreadListSection({
            archived: thread.archived,
            snoozed: thread.snoozed,
            settled: thread.settled,
            pinned: thread.pinned,
            status: thread.status,
            groupId: thread.group_id,
          });
        }
        break;
      }
      case "approval.requested":
        upsertApproval(draft, ev.approval);
        recomputeThreadApprovalState(draft, ev.approval.thread_id);
        break;
      case "approval.resolved": {
        const aIdx = approvalIndex.get(ev.approval_id);
        if (aIdx !== undefined) {
          const approval = draft.approvals[aIdx];
          approval.status = ev.decision === "reject" ? "rejected" : "approved";
          approval.decision = ev.decision;
          approval.feedback = ev.feedback;
          approval.resolved_at_ms = ev.resolved_at_ms;
        }
        recomputeThreadApprovalState(draft, ev.thread_id);
        break;
      }
      case "checkpoint.failed": {
        bumpThreadDiffVersion(draft, ev.thread_id);
        const idx = threadIndex.get(ev.thread_id);
        if (idx !== undefined) {
          const thread = draft.threads[idx];
          thread.status = thread.has_pending_approval ? "approval" : "failed";
          thread.has_unseen_failure = true;
          thread.last_failure_at_ms = ev.failed_at_ms;
          thread.updated_at_ms = ev.failed_at_ms;
          thread.snoozed = false;
          thread.snoozed_until_ms = undefined;
          thread.woke = true;
          thread.section = resolveThreadListSection({
            archived: thread.archived,
            snoozed: thread.snoozed,
            settled: thread.settled,
            pinned: thread.pinned,
            status: thread.status,
            groupId: thread.group_id,
          });
        }
        break;
      }
      case "checkpoint.captured":
        bumpThreadDiffVersion(draft, ev.thread_id);
        break;
      case "git.committed":
        if (ev.thread_id) {
          bumpThreadDiffVersion(draft, ev.thread_id);
        }
        break;
      case "turn.delta":
      case "turn.message":
      case "tool.started":
      case "tool.completed":
      case "context_edit.appended":
      case "security.redacted":
      case "security.blocked":
      case "git.pr_opened":
        break;
      default: {
        const _exhaustive: never = ev;
        void _exhaustive;
        break;
      }
    }

    if (item.seq > draft.latestSeq) {
      draft.latestSeq = item.seq;
    }
    draft.eventLogId = item.event_log_id;
  };

  return {
    state,
    indexes: {
      projects: projectIndex,
      workspaces: workspaceIndex,
      threads: threadIndex,
      approvals: approvalIndex,
    },

    getProject(id) {
      const idx = projectIndex.get(id);
      return idx !== undefined ? state.projects[idx] : undefined;
    },

    getWorkspace(id) {
      const idx = workspaceIndex.get(id);
      return idx !== undefined ? state.workspaces[idx] : undefined;
    },

    getThread(id) {
      const idx = threadIndex.get(id);
      return idx !== undefined ? state.threads[idx] : undefined;
    },

    getApproval(id) {
      const idx = approvalIndex.get(id);
      return idx !== undefined ? state.approvals[idx] : undefined;
    },

    getThreadEvents(id) {
      return state.events[id] ?? [];
    },

    getThreadHistory(id) {
      return state.threadHistory[id];
    },

    getThreadHistoryGeneration(id) {
      return currentHistoryGeneration(id);
    },

    bumpThreadHistoryGeneration(id) {
      return advanceHistoryGeneration(id);
    },

    getThreadDiffVersion(id) {
      return state.threadDiffVersion[id] ?? 0;
    },

    getPendingApprovalsForThread(id) {
      return state.approvals.filter((a) => a.thread_id === id && a.status === "pending");
    },

    setConnectionState(next) {
      setState((draft) => {
        draft.connectionState = next;
        if (next === "connected") {
          draft.connectedVersion += 1;
        }
      });
    },

    applySnapshot(frame) {
      setState((draft) => {
        const epochChanged = draft.eventLogId !== null && draft.eventLogId !== frame.event_log_id;
        draft.eventLogId = frame.event_log_id;
        draft.latestSeq = frame.latest_seq;
        draft.snapshotVersion += 1;
        draft.projects = frame.projects.map((p) => ({ ...p }));
        draft.workspaces = frame.workspaces.map((w) => ({ ...w }));
        draft.threads = frame.threads.map((t) => ({ ...t, queue: t.queue.map((q) => ({ ...q })) }));
        draft.approvals = frame.approvals.map((a) => ({ ...a }));
        if (epochChanged) {
          draft.events = {};
          draft.threadHistory = {};
          draft.threadDiffVersion = {};
          eventSeqIndex.clear();
          snapshotCutoffSeq.clear();
          nextHistoryGeneration += 1;
          historyGenerationFloor = nextHistoryGeneration;
          historyGenerationByThread.clear();
        } else {
          // Record each cached thread's highest pre-snapshot sequence so same-epoch tail hydration
          // can detect and replace non-overlapping pre-gap history cleanly (even if newer live
          // events arrive before the tail page resolves).
          for (const [tid, list] of Object.entries(draft.events)) {
            const last = list[list.length - 1];
            if (last && frame.latest_seq > last.seq) {
              const prevCutoff = snapshotCutoffSeq.get(tid);
              if (prevCutoff === undefined) {
                snapshotCutoffSeq.set(tid, last.seq);
              }
            }
          }
        }
        rebuildIndexes(draft);
      });
    },

    applyEventBatch(events) {
      if (events.length === 0) {
        return;
      }
      setState((draft) => {
        for (const item of events) {
          applyOneEvent(draft, item);
        }
      });
    },

    hydrateThreadEvents(threadId, eventLogId, incomingEvents, page) {
      setState((draft) => {
        // Ignore stale-epoch hydration responses when the live store moved to a newer log epoch.
        if (draft.eventLogId !== null && draft.eventLogId !== eventLogId) {
          return;
        }
        if (
          page?.expectedGeneration !== undefined &&
          page.expectedGeneration !== currentHistoryGeneration(threadId)
        ) {
          return;
        }
        if (
          page?.mode === "earlier" &&
          page.expectedBeforeSeq !== undefined &&
          draft.threadHistory[threadId]?.oldestSeq !== page.expectedBeforeSeq
        ) {
          return;
        }
        if (draft.eventLogId === null) {
          draft.eventLogId = eventLogId;
        }
        const bySeq = new Map<number, SequencedEvent>();
        let pageMinSeq: number | undefined;
        let pageMaxSeq: number | undefined;
        for (const ev of incomingEvents) {
          if (ev.event_log_id === eventLogId) {
            bySeq.set(ev.seq, ev);
            pageMinSeq = pageMinSeq === undefined ? ev.seq : Math.min(pageMinSeq, ev.seq);
            pageMaxSeq = pageMaxSeq === undefined ? ev.seq : Math.max(pageMaxSeq, ev.seq);
          }
        }
        const existing = (draft.events[threadId] ?? []).filter(
          (ev) => ev.event_log_id === eventLogId,
        );
        const pageOldest = page?.oldestSeq ?? pageMinSeq;
        const pageNewest = page?.newestSeq ?? pageMaxSeq;
        let replacePreGap = false;
        if (page?.mode === "tail" && pageOldest !== undefined) {
          const cutoff = snapshotCutoffSeq.get(threadId);
          snapshotCutoffSeq.delete(threadId);
          const preTailPool =
            cutoff !== undefined ? existing.filter((ev) => ev.seq <= cutoff) : existing;
          let maxOlderSeq: number | undefined;
          let overlapsTailPage = false;
          for (const ev of preTailPool) {
            if (ev.seq < pageOldest) {
              maxOlderSeq = maxOlderSeq === undefined ? ev.seq : Math.max(maxOlderSeq, ev.seq);
            } else if (pageNewest === undefined || ev.seq <= pageNewest) {
              overlapsTailPage = true;
            }
          }
          replacePreGap =
            !overlapsTailPage && maxOlderSeq !== undefined && pageOldest > maxOlderSeq + 1;
          if (replacePreGap) {
            // Invalidate any in-flight `before_seq` pagination captured before this gap reset.
            advanceHistoryGeneration(threadId);
          }
        }
        for (const ev of existing) {
          if (replacePreGap && pageOldest !== undefined && ev.seq < pageOldest) {
            // Drop unreachable pre-gap history so backward `before_seq` pagination stays hole-free.
            continue;
          }
          // Preserve live events at and above the fetched page without losing fresher stream state.
          bySeq.set(ev.seq, ev);
        }
        const merged = [...bySeq.values()].sort((a, b) => a.seq - b.seq);
        draft.events[threadId] = merged;
        const seqMap = new Map<number, number>();
        merged.forEach((ev, idx) => seqMap.set(ev.seq, idx));
        eventSeqIndex.set(threadId, seqMap);
        const tail = merged[merged.length - 1];
        if (tail && tail.seq > draft.latestSeq) {
          draft.latestSeq = tail.seq;
        }
        if (page) {
          const prev = replacePreGap ? undefined : draft.threadHistory[threadId];
          const alreadyLoadedEarlier =
            page.mode === "tail" &&
            prev?.oldestSeq !== undefined &&
            pageOldest !== undefined &&
            prev.oldestSeq < pageOldest;
          const nextOldest =
            pageOldest !== undefined
              ? prev?.oldestSeq !== undefined
                ? Math.min(prev.oldestSeq, pageOldest)
                : pageOldest
              : prev?.oldestSeq;
          const nextNewest =
            pageNewest !== undefined
              ? Math.max(pageNewest, prev?.newestSeq ?? 0, tail?.seq ?? 0)
              : (tail?.seq ?? prev?.newestSeq);
          draft.threadHistory[threadId] = {
            oldestSeq: nextOldest,
            newestSeq: nextNewest,
            hasMore: alreadyLoadedEarlier ? prev.hasMore : (page.hasMore ?? prev?.hasMore ?? false),
            loadingEarlier: false,
          };
        }
      });
    },

    setThreadLoadingEarlier(threadId, loading) {
      setState((draft) => {
        const prev = draft.threadHistory[threadId];
        if (prev) {
          prev.loadingEarlier = loading;
        }
      });
    },

    initPtyBuffer(ptyId, scrollbackSeq) {
      setState((draft) => {
        const existing = draft.ptyOutput[ptyId];
        if (!existing) {
          draft.ptyOutput[ptyId] = {
            ptyId,
            chunks: [],
            totalChars: 0,
            lastSeq: scrollbackSeq,
            closed: false,
          };
          return;
        }
        if (scrollbackSeq > existing.lastSeq) {
          existing.lastSeq = scrollbackSeq;
        }
        existing.error = undefined;
      });
    },

    appendPtyOutput(frame) {
      setState((draft) => {
        let buf = draft.ptyOutput[frame.pty_id];
        if (!buf) {
          buf = {
            ptyId: frame.pty_id,
            chunks: [],
            totalChars: 0,
            lastSeq: 0,
            closed: false,
          };
          draft.ptyOutput[frame.pty_id] = buf;
        }
        // Strictly monotonic watermark dedup: skip chunks already included in scrollback or applied.
        if (frame.seq <= buf.lastSeq) {
          return;
        }
        buf.lastSeq = frame.seq;
        if (frame.data.length > 0) {
          buf.chunks.push(frame.data);
          buf.totalChars += frame.data.length;
          while (buf.totalChars > MAX_PTY_CHARS && buf.chunks.length > 1) {
            const removed = buf.chunks.shift();
            if (removed) {
              buf.totalChars -= removed.length;
            }
          }
        }
        if (frame.closed !== undefined) {
          buf.closed = frame.closed;
        }
        if (frame.exit_code !== undefined) {
          buf.exitCode = frame.exit_code;
        }
      });
    },

    hydratePtyBuffer(ptyId, scrollback, scrollbackSeq, closed, exitCode) {
      setState((draft) => {
        const trimmed = trimTail(scrollback, MAX_PTY_CHARS);
        draft.ptyOutput[ptyId] = {
          ptyId,
          chunks: trimmed.length > 0 ? [trimmed] : [],
          totalChars: trimmed.length,
          lastSeq: scrollbackSeq,
          closed,
          exitCode,
          error: undefined,
        };
      });
    },

    recordPtyError(frame) {
      setState((draft) => {
        let buf = draft.ptyOutput[frame.pty_id];
        if (!buf) {
          buf = {
            ptyId: frame.pty_id,
            chunks: [],
            totalChars: 0,
            lastSeq: 0,
            closed: false,
          };
          draft.ptyOutput[frame.pty_id] = buf;
        }
        ptyErrorSeq += 1;
        buf.error = {
          id: ptyErrorSeq,
          operation: frame.operation,
          code: frame.code,
          message: frame.message,
        };
      });
    },

    clearPtyError(ptyId) {
      setState((draft) => {
        const buf = draft.ptyOutput[ptyId];
        if (buf) {
          buf.error = undefined;
        }
      });
    },

    clearPtyOutput(ptyId) {
      setState((draft) => {
        delete draft.ptyOutput[ptyId];
      });
    },

    appendCommandOutput(frame) {
      const key = commandOutputKey(frame.thread_id, frame.turn_id);
      setState((draft) => {
        let buf = draft.commandOutput[key];
        if (!buf) {
          buf = {
            threadId: frame.thread_id,
            turnId: frame.turn_id,
            stdout: "",
            stderr: "",
          };
          draft.commandOutput[key] = buf;
        }
        if (frame.stream === "stderr") {
          buf.stderr = trimTail(buf.stderr + frame.data, MAX_COMMAND_OUTPUT_CHARS);
        } else {
          buf.stdout = trimTail(buf.stdout + frame.data, MAX_COMMAND_OUTPUT_CHARS);
        }
      });
    },

    markThreadVisited(threadId, visitedAtMs) {
      const idx = threadIndex.get(threadId);
      if (idx === undefined) {
        return;
      }
      setState((draft) => {
        const thread = draft.threads[idx];
        thread.last_visited_at_ms = visitedAtMs;
        thread.has_unseen_completion = false;
        thread.has_unseen_failure = false;
        thread.woke = false;
      });
    },

    wakeSnoozedThreads(threadIds) {
      if (threadIds.length === 0) {
        return;
      }
      setState((draft) => {
        for (const id of threadIds) {
          const idx = threadIndex.get(id);
          if (idx === undefined) {
            continue;
          }
          const thread = draft.threads[idx];
          if (!thread.snoozed) {
            continue;
          }
          thread.snoozed = false;
          thread.snoozed_until_ms = undefined;
          thread.woke = true;
          thread.section = resolveThreadListSection({
            archived: thread.archived,
            snoozed: false,
            settled: thread.settled,
            pinned: thread.pinned,
            status: thread.status,
            groupId: thread.group_id,
          });
        }
      });
    },
  };
}
