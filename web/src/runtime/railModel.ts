import type {
  ApprovalRequest,
  Project,
  ProjectId,
  Thread,
  ThreadId,
  ThreadSection,
  ThreadStatus,
  Workspace,
  WorkspaceId,
} from "../generated/protocol";
import {
  resolveThreadListRowStatus,
  resolveThreadListSection,
  shouldRecedeThreadListRow,
} from "./store";

export interface ThreadRowView {
  readonly thread: Thread;
  readonly rowStatus: ThreadStatus;
  readonly section: ThreadSection;
  readonly receded: boolean;
  readonly pendingApprovals: number;
}

export interface RailModel {
  readonly sortedViews: readonly ThreadRowView[];
  readonly attentionThreads: readonly ThreadRowView[];
  readonly visibleThreadIds: readonly ThreadId[];
  readonly viewsByWorkspace: ReadonlyMap<WorkspaceId, readonly ThreadRowView[]>;
  readonly workspacesByProject: ReadonlyMap<ProjectId, readonly Workspace[]>;
}

const SECTION_ORDER: Readonly<Record<ThreadSection, number>> = {
  pinned: 0,
  active: 1,
  working: 2,
  snoozed: 3,
  settled: 4,
  archived: 5,
};

export function statusBadgeClass(status: ThreadStatus): string {
  if (
    status === "approval" ||
    status === "input" ||
    status === "action" ||
    status === "request" ||
    status === "limited"
  ) {
    return "badge badge-warn";
  }
  if (status === "failed" || status === "offline") {
    return "badge badge-danger";
  }
  if (
    status === "working" ||
    status === "preparing" ||
    status === "waiting" ||
    status === "connecting" ||
    status === "reconnecting"
  ) {
    return "badge badge-accent";
  }
  return "badge";
}

function isAttentionStatus(status: ThreadStatus): boolean {
  return (
    status === "approval" ||
    status === "input" ||
    status === "action" ||
    status === "request" ||
    status === "failed"
  );
}

export function buildRailModel(
  projects: readonly Project[],
  workspaces: readonly Workspace[],
  threads: readonly Thread[],
  approvals: readonly ApprovalRequest[],
  selectedThreadId: ThreadId | null,
): RailModel {
  const approvalCounts = new Map<ThreadId, number>();
  for (const approval of approvals) {
    if (approval.status === "pending") {
      approvalCounts.set(approval.thread_id, (approvalCounts.get(approval.thread_id) ?? 0) + 1);
    }
  }

  const sortedViews = threads
    .map((thread): ThreadRowView => {
      const pendingApprovals = approvalCounts.get(thread.id) ?? 0;
      const effectiveStatus: ThreadStatus = pendingApprovals > 0 ? "approval" : thread.status;
      const rowStatus = resolveThreadListRowStatus({
        status: effectiveStatus,
        hasUnseenFailure: thread.has_unseen_failure,
      });
      const section = resolveThreadListSection({
        archived: thread.archived,
        snoozed: thread.snoozed,
        settled: thread.settled,
        pinned: thread.pinned,
        status: effectiveStatus,
        groupId: thread.group_id,
      });
      const receded = shouldRecedeThreadListRow({
        rowStatus,
        isSelected: thread.id === selectedThreadId,
        hasUnseenCompletion: thread.has_unseen_completion,
        hasUnseenFailure: thread.has_unseen_failure,
        woke: thread.woke,
      });
      return { thread, rowStatus, section, receded, pendingApprovals };
    })
    .sort((a, b) => {
      const secDiff = SECTION_ORDER[a.section] - SECTION_ORDER[b.section];
      return secDiff !== 0 ? secDiff : b.thread.updated_at_ms - a.thread.updated_at_ms;
    });

  const attentionThreads = sortedViews.filter(
    (v) => !v.thread.archived && (v.pendingApprovals > 0 || isAttentionStatus(v.rowStatus)),
  );

  const viewsByWorkspace = new Map<WorkspaceId, ThreadRowView[]>();
  for (const view of sortedViews) {
    const list = viewsByWorkspace.get(view.thread.workspace_id) ?? [];
    list.push(view);
    viewsByWorkspace.set(view.thread.workspace_id, list);
  }

  const workspacesByProject = new Map<ProjectId, Workspace[]>();
  for (const ws of workspaces) {
    if (ws.archived) {
      continue;
    }
    const list = workspacesByProject.get(ws.project_id) ?? [];
    list.push(ws);
    workspacesByProject.set(ws.project_id, list);
  }

  const visibleThreadIds: ThreadId[] = [];
  for (const project of projects) {
    for (const ws of workspacesByProject.get(project.id) ?? []) {
      for (const view of viewsByWorkspace.get(ws.id) ?? []) {
        if (view.section !== "archived") {
          visibleThreadIds.push(view.thread.id);
        }
      }
    }
  }

  return {
    sortedViews,
    attentionThreads,
    visibleThreadIds,
    viewsByWorkspace,
    workspacesByProject,
  };
}
