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
import type { ConnectionState } from "./connection";
import {
  formatThreadStatusLabel,
  resolveThreadListRowStatus,
  resolveThreadListSection,
  resolveThreadListStatus,
  shouldRecedeThreadListRow,
} from "./store";

export type VisibleThreadSection = Exclude<ThreadSection, "archived">;

export interface ThreadRowView {
  readonly thread: Thread;
  readonly rowStatus: ThreadStatus;
  readonly statusLabel: string;
  readonly isSeenFailure: boolean;
  readonly section: ThreadSection;
  readonly receded: boolean;
  readonly pendingApprovals: number;
}

export interface WorkspaceSectionGroup {
  readonly section: VisibleThreadSection;
  readonly label: string;
  readonly views: readonly ThreadRowView[];
}

export interface RailModel {
  readonly sortedViews: readonly ThreadRowView[];
  readonly attentionThreads: readonly ThreadRowView[];
  readonly visibleThreadIds: readonly ThreadId[];
  readonly activeCount: number;
  readonly archivedCount: number;
  readonly viewsByWorkspace: ReadonlyMap<WorkspaceId, readonly ThreadRowView[]>;
  readonly sectionsByWorkspace: ReadonlyMap<WorkspaceId, readonly WorkspaceSectionGroup[]>;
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

const VISIBLE_SECTIONS: ReadonlyArray<{
  readonly section: VisibleThreadSection;
  readonly label: string;
}> = [
  { section: "pinned", label: "Pinned" },
  { section: "active", label: "Active" },
  { section: "working", label: "Working" },
  { section: "snoozed", label: "Snoozed" },
  { section: "settled", label: "Settled" },
];

export function statusBadgeClass(status: ThreadStatus, isSeenFailure = false): string {
  if (isSeenFailure) {
    return "badge";
  }
  if (
    status === "approval" ||
    status === "input" ||
    status === "action" ||
    status === "request" ||
    status === "limited" ||
    status === "connecting" ||
    status === "reconnecting"
  ) {
    return "badge badge-warn";
  }
  if (status === "failed" || status === "offline") {
    return "badge badge-danger";
  }
  if (status === "working" || status === "preparing" || status === "waiting") {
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

function resolveConnectionForThread(
  threadStatus: ThreadStatus,
  connectionState: ConnectionState,
): "connecting" | "reconnecting" | "offline" | "connected" {
  if (connectionState === "disconnected" || connectionState === "offline") {
    return "offline";
  }
  if (connectionState === "connecting" || connectionState === "reconnecting") {
    return connectionState;
  }
  if (
    threadStatus === "connecting" ||
    threadStatus === "reconnecting" ||
    threadStatus === "offline"
  ) {
    return threadStatus;
  }
  return "connected";
}

export function buildRailModel(
  projects: readonly Project[],
  workspaces: readonly Workspace[],
  threads: readonly Thread[],
  approvals: readonly ApprovalRequest[],
  selectedThreadId: ThreadId | null,
  connectionState: ConnectionState = "connected",
): RailModel {
  const approvalCounts = new Map<ThreadId, number>();
  for (const approval of approvals) {
    if (approval.status === "pending") {
      approvalCounts.set(approval.thread_id, (approvalCounts.get(approval.thread_id) ?? 0) + 1);
    }
  }

  let archivedCount = 0;
  const activeViews: ThreadRowView[] = [];

  for (const thread of threads) {
    if (thread.archived || thread.section === "archived") {
      archivedCount += 1;
      continue;
    }

    const pendingApprovals = approvalCounts.get(thread.id) ?? 0;
    const hasPendingApproval =
      pendingApprovals > 0 || thread.status === "approval" || thread.has_pending_approval;

    const effectiveStatus = resolveThreadListStatus({
      hasPendingApproval,
      hasPendingInput: thread.status === "input",
      waitsOnlyOnUserAction: thread.status === "action",
      hasPendingRequest: thread.status === "request",
      connectionState: resolveConnectionForThread(thread.status, connectionState),
      blockedOnWait: thread.status === "waiting",
      preparing: thread.status === "preparing",
      working: thread.status === "working",
      failed: thread.status === "failed",
      limited: thread.status === "limited",
    });

    const rowStatus = resolveThreadListRowStatus({
      status: effectiveStatus,
      hasUnseenFailure: thread.has_unseen_failure,
    });
    const isSeenFailure = effectiveStatus === "failed" && !thread.has_unseen_failure;
    const statusLabel = formatThreadStatusLabel(rowStatus);

    const section = resolveThreadListSection({
      archived: thread.archived,
      snoozed: thread.snoozed,
      settled: thread.settled,
      pinned: thread.pinned,
      status: effectiveStatus,
      groupId: thread.group_id,
    });

    // Pending approvals must never visually recede, even when unselected.
    const receded =
      !hasPendingApproval &&
      rowStatus !== "approval" &&
      shouldRecedeThreadListRow({
        rowStatus,
        isSelected: thread.id === selectedThreadId,
        hasUnseenCompletion: thread.has_unseen_completion,
        hasUnseenFailure: thread.has_unseen_failure,
        woke: thread.woke,
      });

    activeViews.push({
      thread,
      rowStatus,
      statusLabel,
      isSeenFailure,
      section,
      receded,
      pendingApprovals,
    });
  }

  const sortedViews = activeViews.sort((a, b) => {
    const secDiff = SECTION_ORDER[a.section] - SECTION_ORDER[b.section];
    return secDiff !== 0 ? secDiff : b.thread.updated_at_ms - a.thread.updated_at_ms;
  });

  const attentionThreads = sortedViews.filter(
    (v) =>
      v.pendingApprovals > 0 ||
      v.thread.has_pending_approval ||
      (isAttentionStatus(v.rowStatus) && !v.isSeenFailure),
  );

  const viewsByWorkspace = new Map<WorkspaceId, ThreadRowView[]>();
  for (const view of sortedViews) {
    const list = viewsByWorkspace.get(view.thread.workspace_id) ?? [];
    list.push(view);
    viewsByWorkspace.set(view.thread.workspace_id, list);
  }

  const sectionsByWorkspace = new Map<WorkspaceId, WorkspaceSectionGroup[]>();
  for (const [workspaceId, views] of viewsByWorkspace.entries()) {
    const groups: WorkspaceSectionGroup[] = [];
    for (const def of VISIBLE_SECTIONS) {
      const sectionViews = views.filter((v) => v.section === def.section);
      if (sectionViews.length > 0) {
        groups.push({ section: def.section, label: def.label, views: sectionViews });
      }
    }
    sectionsByWorkspace.set(workspaceId, groups);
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
        visibleThreadIds.push(view.thread.id);
      }
    }
  }

  return {
    sortedViews,
    attentionThreads,
    visibleThreadIds,
    activeCount: visibleThreadIds.length,
    archivedCount,
    viewsByWorkspace,
    sectionsByWorkspace,
    workspacesByProject,
  };
}
