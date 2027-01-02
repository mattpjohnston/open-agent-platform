import { describe, expect, it } from "vitest";
import type { ApprovalRequest, Project, Thread, Workspace } from "../src/generated/protocol";
import { buildRailModel, statusBadgeClass } from "../src/runtime/railModel";

const PROJECT: Project = {
  id: "proj_1",
  name: "open-agent-platform",
  root_path: "/repos/oap",
  default_branch: "main",
  default_trust_mode: "native_local",
  default_harness: "claude",
  created_at_ms: 1000,
  updated_at_ms: 1000,
};

const WORKSPACE: Workspace = {
  id: "ws_1",
  project_id: "proj_1",
  name: "main",
  kind: "local_dir",
  trust_mode: "native_local",
  path: "/repos/oap",
  branch: "main",
  archived: false,
  created_at_ms: 1000,
  updated_at_ms: 1000,
};

function makeThread(id: string, title: string, overrides?: Partial<Thread>): Thread {
  return {
    id,
    project_id: "proj_1",
    workspace_id: "ws_1",
    title,
    harness: "claude",
    trust_mode: "native_local",
    status: "ready",
    section: "active",
    interaction_mode: "build",
    activity_verbosity: "hide_successful",
    pinned: false,
    settled: false,
    archived: false,
    snoozed: false,
    woke: false,
    has_pending_approval: false,
    has_unseen_completion: false,
    has_unseen_failure: false,
    latest_turn_quiet: false,
    turn_count: 1,
    queue: [],
    created_at_ms: 1000,
    updated_at_ms: 2000,
    ...overrides,
  };
}

describe("railModel offline/reconnecting, archived exclusion, approval receding & sections", () => {
  it("applies offline and reconnecting connection states with strict precedence over working/ready (P1-01)", () => {
    const approval: ApprovalRequest = {
      id: "apr_1",
      thread_id: "thr_apr",
      kind: "command",
      status: "pending",
      title: "Run migration",
      summary: "Execute schema migration",
      created_at_ms: 1500,
    };

    const threads = [
      makeThread("thr_apr", "Needs approval", {
        status: "approval",
        has_pending_approval: true,
        updated_at_ms: 4000,
      }),
      makeThread("thr_work", "Running tests", { status: "working", updated_at_ms: 3000 }),
      makeThread("thr_ready", "Idle thread", { status: "ready", updated_at_ms: 2000 }),
    ];

    const offlineModel = buildRailModel(
      [PROJECT],
      [WORKSPACE],
      threads,
      [approval],
      null,
      "offline",
    );
    const byIdOffline = new Map(offlineModel.sortedViews.map((v) => [v.thread.id, v]));
    expect(byIdOffline.get("thr_apr")?.rowStatus).toBe("approval");
    expect(byIdOffline.get("thr_work")?.rowStatus).toBe("offline");
    expect(byIdOffline.get("thr_work")?.statusLabel).toBe("Offline");
    expect(byIdOffline.get("thr_ready")?.rowStatus).toBe("offline");
    expect(statusBadgeClass("offline")).toBe("badge badge-danger");

    const reconnectingModel = buildRailModel(
      [PROJECT],
      [WORKSPACE],
      threads,
      [approval],
      null,
      "reconnecting",
    );
    const byIdReconn = new Map(reconnectingModel.sortedViews.map((v) => [v.thread.id, v]));
    expect(byIdReconn.get("thr_apr")?.rowStatus).toBe("approval");
    expect(byIdReconn.get("thr_ready")?.rowStatus).toBe("reconnecting");
    expect(byIdReconn.get("thr_ready")?.statusLabel).toBe("Reconnecting");
    expect(statusBadgeClass("reconnecting")).toBe("badge badge-warn");
  });

  it("excludes archived threads from active counts, sections, attention, and visibleThreadIds (P1-01, P2-#6)", () => {
    const threads = [
      makeThread("thr_active", "Active thread", { updated_at_ms: 5000 }),
      makeThread("thr_arch_ok", "Archived normal", { archived: true, updated_at_ms: 4000 }),
      makeThread("thr_arch_apr", "Archived with approval", {
        archived: true,
        status: "approval",
        has_pending_approval: true,
        updated_at_ms: 3000,
      }),
    ];

    const model = buildRailModel([PROJECT], [WORKSPACE], threads, [], null, "connected");
    expect(model.activeCount).toBe(1);
    expect(model.archivedCount).toBe(2);
    expect(model.visibleThreadIds).toEqual(["thr_active"]);
    expect(model.attentionThreads).toHaveLength(0);
    expect(model.viewsByWorkspace.get("ws_1")?.map((v) => v.thread.id)).toEqual(["thr_active"]);
    expect(model.sectionsByWorkspace.get("ws_1")?.map((g) => g.section)).toEqual(["active"]);
  });

  it("never visually recedes unselected rows with a pending approval (P1-08)", () => {
    const approval: ApprovalRequest = {
      id: "apr_unselected",
      thread_id: "thr_apr",
      kind: "file_edit",
      status: "pending",
      title: "Edit config",
      summary: "Update config file",
      created_at_ms: 1500,
    };

    const threads = [
      makeThread("thr_apr", "Unselected approval row", {
        status: "approval",
        has_pending_approval: true,
        updated_at_ms: 5000,
      }),
      makeThread("thr_work", "Unselected working row", {
        status: "working",
        updated_at_ms: 4000,
      }),
      makeThread("thr_selected", "Selected ready row", {
        status: "ready",
        updated_at_ms: 3000,
      }),
    ];

    const model = buildRailModel(
      [PROJECT],
      [WORKSPACE],
      threads,
      [approval],
      "thr_selected",
      "connected",
    );
    const byId = new Map(model.sortedViews.map((v) => [v.thread.id, v]));
    expect(byId.get("thr_apr")?.receded).toBe(false);
    expect(byId.get("thr_work")?.receded).toBe(true);
    expect(byId.get("thr_selected")?.receded).toBe(false);
  });

  it("settles seen failures calmly while keeping honest Failed label and groups 5 visible sections (P2-#4, P2-#6)", () => {
    const threads = [
      makeThread("thr_settled", "Settled task", { settled: true, updated_at_ms: 1000 }),
      makeThread("thr_snoozed", "Snoozed task", { snoozed: true, updated_at_ms: 2000 }),
      makeThread("thr_working", "Working task", { status: "working", updated_at_ms: 3000 }),
      makeThread("thr_seen_fail", "Seen failure", {
        status: "failed",
        has_unseen_failure: false,
        updated_at_ms: 4000,
      }),
      makeThread("thr_pinned", "Pinned task", { pinned: true, updated_at_ms: 5000 }),
    ];

    const model = buildRailModel([PROJECT], [WORKSPACE], threads, [], null, "connected");
    const sections = model.sectionsByWorkspace.get("ws_1") ?? [];
    expect(sections.map((g) => g.section)).toEqual([
      "pinned",
      "active",
      "working",
      "snoozed",
      "settled",
    ]);
    expect(sections.map((g) => g.label)).toEqual([
      "Pinned",
      "Active",
      "Working",
      "Snoozed",
      "Settled",
    ]);

    const seenFail = model.sortedViews.find((v) => v.thread.id === "thr_seen_fail")!;
    expect(seenFail.rowStatus).toBe("failed");
    expect(seenFail.isSeenFailure).toBe(true);
    expect(seenFail.receded).toBe(true);
    expect(seenFail.statusLabel).toBe("Failed");
    expect(statusBadgeClass(seenFail.rowStatus, seenFail.isSeenFailure)).toBe("badge");
    expect(statusBadgeClass("failed", false)).toBe("badge badge-danger");
    expect(model.attentionThreads).toHaveLength(0);

    // Unseen failures stay in Needs Attention, high contrast, with danger badge.
    const unseenModel = buildRailModel(
      [PROJECT],
      [WORKSPACE],
      [
        makeThread("thr_unseen_fail", "Unseen failure", {
          status: "failed",
          has_unseen_failure: true,
          updated_at_ms: 6000,
        }),
      ],
      [],
      null,
      "connected",
    );
    const unseenFail = unseenModel.sortedViews[0]!;
    expect(unseenFail.rowStatus).toBe("failed");
    expect(unseenFail.isSeenFailure).toBe(false);
    expect(unseenFail.receded).toBe(false);
    expect(unseenModel.attentionThreads.map((v) => v.thread.id)).toEqual(["thr_unseen_fail"]);
  });
});
