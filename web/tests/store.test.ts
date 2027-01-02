import { createMemo, createRoot, flush } from "solid-js";
import { describe, expect, it } from "vitest";
import type { ApprovalRequest, Project, Thread, Workspace } from "../src/generated/protocol";
import {
  MAX_COMMAND_OUTPUT_CHARS,
  MAX_COMMAND_OUTPUT_ENTRIES,
  MAX_COMMAND_OUTPUT_TURNS_PER_THREAD,
  MAX_PTY_CHARS,
  THREAD_STATUS_PRECEDENCE,
  createCockpitStore,
  detachString,
  resolveThreadListRowStatus,
  resolveThreadListSection,
  resolveThreadListStatus,
  shouldRecedeThreadListRow,
} from "../src/runtime/store";
import { deriveVisibleTimelineItems } from "../src/runtime/timeline";

const SAMPLE_PROJECT: Project = {
  id: "proj_1",
  name: "oap",
  root_path: "/repos/oap",
  default_branch: "main",
  default_trust_mode: "native_local",
  default_harness: "claude",
  created_at_ms: 1000,
  updated_at_ms: 1000,
};

const SAMPLE_WORKSPACE: Workspace = {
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

function makeThread(overrides?: Partial<Thread>): Thread {
  return {
    id: "thr_1",
    project_id: "proj_1",
    workspace_id: "ws_1",
    title: "Refactor runtime",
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

describe("ThreadListStatus 13-state precedence, settling, receding & section placement", () => {
  it("enforces all 13 status states in strict precedence order", () => {
    expect(THREAD_STATUS_PRECEDENCE).toEqual([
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
    ]);

    expect(
      resolveThreadListStatus({
        hasPendingApproval: true,
        hasPendingInput: true,
        waitsOnlyOnUserAction: true,
        hasPendingRequest: true,
        connectionState: "offline",
        blockedOnWait: true,
        preparing: true,
        working: true,
        failed: true,
        limited: true,
      }),
    ).toBe("approval");

    expect(
      resolveThreadListStatus({
        hasPendingInput: true,
        waitsOnlyOnUserAction: true,
        working: true,
      }),
    ).toBe("input");

    expect(
      resolveThreadListStatus({
        waitsOnlyOnUserAction: true,
        hasPendingRequest: true,
        working: true,
      }),
    ).toBe("action");

    expect(
      resolveThreadListStatus({
        hasPendingRequest: true,
        connectionState: "offline",
      }),
    ).toBe("request");

    expect(resolveThreadListStatus({ connectionState: "connecting", working: true })).toBe(
      "connecting",
    );
    expect(resolveThreadListStatus({ connectionState: "reconnecting", working: true })).toBe(
      "reconnecting",
    );
    expect(resolveThreadListStatus({ connectionState: "offline", working: true })).toBe("offline");
    expect(resolveThreadListStatus({ blockedOnWait: true, preparing: true, working: true })).toBe(
      "waiting",
    );
    expect(resolveThreadListStatus({ preparing: true, working: true })).toBe("preparing");
    expect(resolveThreadListStatus({ working: true, failed: true })).toBe("working");
    expect(resolveThreadListStatus({ failed: true, limited: true })).toBe("failed");
    expect(resolveThreadListStatus({ limited: true })).toBe("limited");
    expect(resolveThreadListStatus({})).toBe("ready");
  });

  it("preserves honest failed row status for both unseen and seen failures", () => {
    expect(resolveThreadListRowStatus({ status: "failed", hasUnseenFailure: true })).toBe("failed");
    expect(resolveThreadListRowStatus({ status: "failed", hasUnseenFailure: false })).toBe(
      "failed",
    );
    expect(resolveThreadListRowStatus({ status: "approval", hasUnseenFailure: false })).toBe(
      "approval",
    );
  });

  it("applies shouldRecedeThreadListRow accurately across attention and busy states", () => {
    for (const status of ["preparing", "working", "waiting", "ready", "failed"] as const) {
      expect(
        shouldRecedeThreadListRow({
          rowStatus: status,
          isSelected: false,
          hasUnseenCompletion: false,
          hasUnseenFailure: false,
          woke: false,
        }),
      ).toBe(true);
    }

    // Selected, unread completion, unread failure, or woke rows never recede.
    expect(
      shouldRecedeThreadListRow({
        rowStatus: "ready",
        isSelected: true,
        hasUnseenCompletion: false,
        hasUnseenFailure: false,
        woke: false,
      }),
    ).toBe(false);
    expect(
      shouldRecedeThreadListRow({
        rowStatus: "ready",
        isSelected: false,
        hasUnseenCompletion: true,
        hasUnseenFailure: false,
        woke: false,
      }),
    ).toBe(false);
    expect(
      shouldRecedeThreadListRow({
        rowStatus: "failed",
        isSelected: false,
        hasUnseenCompletion: false,
        hasUnseenFailure: true,
        woke: false,
      }),
    ).toBe(false);
    expect(
      shouldRecedeThreadListRow({
        rowStatus: "working",
        isSelected: false,
        hasUnseenCompletion: false,
        hasUnseenFailure: false,
        woke: true,
      }),
    ).toBe(false);

    // Interactive approval/input/action/request/limited/connection states stay high contrast (P1-08).
    for (const status of [
      "approval",
      "input",
      "action",
      "request",
      "limited",
      "connecting",
      "reconnecting",
      "offline",
    ] as const) {
      expect(
        shouldRecedeThreadListRow({
          rowStatus: status,
          isSelected: false,
          hasUnseenCompletion: false,
          hasUnseenFailure: false,
          woke: false,
        }),
      ).toBe(false);
    }
  });

  it("places threads into pinned/active/working/snoozed/settled/archived with group pinning", () => {
    expect(
      resolveThreadListSection({
        archived: true,
        snoozed: true,
        settled: true,
        pinned: true,
        status: "working",
      }),
    ).toBe("archived");

    expect(
      resolveThreadListSection({
        archived: false,
        snoozed: true,
        settled: true,
        pinned: true,
        status: "working",
      }),
    ).toBe("snoozed");

    expect(
      resolveThreadListSection({
        archived: false,
        snoozed: false,
        settled: true,
        pinned: true,
        status: "ready",
      }),
    ).toBe("settled");

    expect(
      resolveThreadListSection({
        archived: false,
        snoozed: false,
        settled: false,
        pinned: true,
        status: "working",
      }),
    ).toBe("pinned");

    expect(
      resolveThreadListSection({
        archived: false,
        snoozed: false,
        settled: false,
        pinned: false,
        status: "working",
      }),
    ).toBe("working");

    // Threads inside a group remain anchored in active rather than jumping to working shelf.
    expect(
      resolveThreadListSection({
        archived: false,
        snoozed: false,
        settled: false,
        pinned: false,
        status: "working",
        groupId: "grp_1",
      }),
    ).toBe("active");
  });
});

describe("createCockpitStore fine-grained state, O(1) maps, and approval.resolved", () => {
  it("maintains O(1) index maps, handles approval.resolved cross-client dismissal, and keeps command_output ephemeral", () => {
    const ctx = createRoot((rootDispose) => ({
      store: createCockpitStore(),
      dispose: rootDispose,
    }));
    const { store } = ctx;
    const approval: ApprovalRequest = {
      id: "apr_1",
      thread_id: "thr_1",
      turn_id: "trn_1",
      kind: "command",
      status: "pending",
      title: "Run cargo test",
      summary: "Execute workspace test suite",
      created_at_ms: 2000,
    };

    store.applySnapshot({
      type: "snapshot",
      event_log_id: "log_A",
      latest_seq: 5,
      projects: [SAMPLE_PROJECT],
      workspaces: [SAMPLE_WORKSPACE],
      threads: [makeThread({ status: "approval", has_pending_approval: true })],
      approvals: [approval],
    });
    flush();

    expect(store.indexes.projects.get("proj_1")).toBe(0);
    expect(store.indexes.workspaces.get("ws_1")).toBe(0);
    expect(store.indexes.threads.get("thr_1")).toBe(0);
    expect(store.indexes.approvals.get("apr_1")).toBe(0);
    expect(store.getPendingApprovalsForThread("thr_1")).toHaveLength(1);

    // Cross-client approval.resolved immediately dismisses the approval and returns thread to ready.
    store.applyEventBatch([
      {
        seq: 6,
        event_log_id: "log_A",
        event: {
          kind: "approval.resolved",
          approval_id: "apr_1",
          thread_id: "thr_1",
          turn_id: "trn_1",
          decision: "allow_once",
          resolved_at_ms: 3000,
        },
      },
    ]);
    flush();

    expect(store.getApproval("apr_1")?.status).toBe("approved");
    expect(store.getPendingApprovalsForThread("thr_1")).toHaveLength(0);
    expect(store.getThread("thr_1")?.has_pending_approval).toBe(false);
    expect(store.getThread("thr_1")?.status).toBe("ready");

    // Ephemeral command_output does not pollute durable thread events.
    const prevEventCount = store.getThreadEvents("thr_1").length;
    store.appendCommandOutput({
      type: "command_output",
      thread_id: "thr_1",
      turn_id: "trn_1",
      stream: "stdout",
      data: "running 12 tests\n",
    });
    flush();
    expect(store.state.commandOutput["thr_1:trn_1"]?.stdout).toBe("running 12 tests\n");
    expect(store.getThreadEvents("thr_1")).toHaveLength(prevEventCount);

    ctx.dispose();
  });

  it("merges hydrated historical events with live events by (event_log_id, seq) without losing live tail (H5)", () => {
    const ctx = createRoot((rootDispose) => ({
      store: createCockpitStore(),
      dispose: rootDispose,
    }));
    const { store } = ctx;

    store.applySnapshot({
      type: "snapshot",
      event_log_id: "log_live",
      latest_seq: 10,
      projects: [SAMPLE_PROJECT],
      workspaces: [SAMPLE_WORKSPACE],
      threads: [makeThread()],
      approvals: [],
    });

    // Live event arrives at seq 11 before thread.get historical page returns.
    store.applyEventBatch([
      {
        seq: 11,
        event_log_id: "log_live",
        event: {
          kind: "turn.message",
          thread_id: "thr_1",
          turn_id: "trn_2",
          item_id: "m11",
          role: "assistant",
          content: "Live tail reply",
          created_at_ms: 5000,
        },
      },
    ]);

    // Historical page returns seq 1 and seq 2 (plus overlapping seq 11).
    store.hydrateThreadEvents("thr_1", "log_live", [
      {
        seq: 1,
        event_log_id: "log_live",
        event: {
          kind: "turn.message",
          thread_id: "thr_1",
          turn_id: "trn_1",
          item_id: "m1",
          role: "user",
          content: "Historical prompt",
          created_at_ms: 1000,
        },
      },
      {
        seq: 2,
        event_log_id: "log_live",
        event: {
          kind: "turn.message",
          thread_id: "thr_1",
          turn_id: "trn_1",
          item_id: "m2",
          role: "assistant",
          content: "Historical answer",
          created_at_ms: 2000,
        },
      },
    ]);
    // Stale epoch hydration response must be ignored cleanly.
    store.hydrateThreadEvents("thr_1", "log_stale", [
      {
        seq: 3,
        event_log_id: "log_stale",
        event: {
          kind: "turn.message",
          thread_id: "thr_1",
          turn_id: "trn_old",
          item_id: "m3",
          role: "user",
          content: "Wrong epoch",
          created_at_ms: 900,
        },
      },
    ]);
    flush();

    const seqs = store.getThreadEvents("thr_1").map((e) => e.seq);
    expect(seqs).toEqual([1, 2, 11]);

    ctx.dispose();
  });

  it("handles checkpoint.failed and skipped_non_git in store state and across all verbosity modes (H6)", () => {
    const ctx = createRoot((rootDispose) => ({
      store: createCockpitStore(),
      dispose: rootDispose,
    }));
    const { store } = ctx;

    store.applySnapshot({
      type: "snapshot",
      event_log_id: "log_ckpt",
      latest_seq: 1,
      projects: [SAMPLE_PROJECT],
      workspaces: [SAMPLE_WORKSPACE],
      threads: [makeThread({ status: "working", snoozed: true, snoozed_until_ms: 99_999 })],
      approvals: [],
    });

    store.applyEventBatch([
      {
        seq: 2,
        event_log_id: "log_ckpt",
        event: {
          kind: "checkpoint.captured",
          thread_id: "thr_1",
          turn_id: "trn_0",
          git_ref: "",
          diff_sha256: "",
          files_changed: 0,
          insertions: 0,
          deletions: 0,
          excluded_base_drift_files: [],
          skipped_non_git: true,
          captured_at_ms: 3000,
        },
      },
      {
        seq: 3,
        event_log_id: "log_ckpt",
        event: {
          kind: "checkpoint.failed",
          thread_id: "thr_1",
          turn_id: "trn_1",
          error_code: "internal_error",
          message: "git write-tree failed: index locked",
          failed_at_ms: 4000,
        },
      },
    ]);
    flush();

    const thread = store.getThread("thr_1")!;
    expect(thread.status).toBe("failed");
    expect(thread.has_unseen_failure).toBe(true);
    expect(thread.snoozed).toBe(false);
    expect(thread.woke).toBe(true);
    expect(store.getThreadEvents("thr_1")).toHaveLength(2);

    const allItems = deriveVisibleTimelineItems(store.getThreadEvents("thr_1"), "all");
    expect(allItems).toEqual([
      {
        kind: "notice",
        id: "ckpt-skip-2",
        tone: "neutral",
        label: "Checkpoint skipped",
        body: "Non-Git workspace (no Git checkpoint created)",
        detail: "trn_0",
      },
      {
        kind: "notice",
        id: "ckpt-fail-trn_1-3",
        tone: "danger",
        label: "Checkpoint failed",
        body: "git write-tree failed: index locked",
        meta: "internal_error",
        retryCheckpointTurnId: "trn_1",
      },
    ]);

    // Checkpoint failure remains visible even in Zen mode while neutral skipped notice hides.
    const zenItems = deriveVisibleTimelineItems(store.getThreadEvents("thr_1"), "zen");
    expect(zenItems).toHaveLength(1);
    expect(zenItems[0]).toMatchObject({
      kind: "notice",
      tone: "danger",
      label: "Checkpoint failed",
      meta: "internal_error",
      retryCheckpointTurnId: "trn_1",
    });

    // Once checkpoint.captured succeeds for trn_1, retryCheckpointTurnId clears from the failure card.
    store.applyEventBatch([
      {
        seq: 4,
        event_log_id: "log_ckpt",
        event: {
          kind: "checkpoint.captured",
          thread_id: "thr_1",
          turn_id: "trn_1",
          git_ref: "refs/oap/checkpoints/thr_1/trn_1",
          diff_sha256: "deadbeef",
          files_changed: 1,
          insertions: 2,
          deletions: 0,
          excluded_base_drift_files: [],
          captured_at_ms: 5000,
        },
      },
    ]);
    flush();
    const afterRetryItems = deriveVisibleTimelineItems(store.getThreadEvents("thr_1"), "zen");
    expect(afterRetryItems).toHaveLength(1);
    expect(afterRetryItems[0]).toEqual({
      kind: "notice",
      id: "ckpt-fail-trn_1-3",
      tone: "danger",
      label: "Checkpoint failed",
      body: "git write-tree failed: index locked",
      meta: "internal_error",
    });

    ctx.dispose();
  });

  it("deduplicates PTY output chunks against scrollback_seq watermark and tracks pty_error", () => {
    const ctx = createRoot((rootDispose) => ({
      store: createCockpitStore(),
      dispose: rootDispose,
    }));
    const { store } = ctx;

    store.hydratePtyBuffer("pty_1", "scrollback up to seq 5\n", 5, false);
    // Chunks at or below scrollback_seq (5) MUST be skipped.
    store.appendPtyOutput({ type: "pty_output", pty_id: "pty_1", seq: 4, data: "dup-4\n" });
    store.appendPtyOutput({ type: "pty_output", pty_id: "pty_1", seq: 5, data: "dup-5\n" });
    // Strictly newer chunks append and advance lastSeq.
    store.appendPtyOutput({ type: "pty_output", pty_id: "pty_1", seq: 6, data: "live-6\n" });
    store.appendPtyOutput({ type: "pty_output", pty_id: "pty_1", seq: 6, data: "dup-6\n" });
    store.appendPtyOutput({
      type: "pty_output",
      pty_id: "pty_1",
      seq: 7,
      data: "done-7\n",
      closed: true,
      exit_code: 0,
    });
    flush();

    const buf = store.state.ptyOutput["pty_1"]!;
    expect(buf.chunks.join("")).toBe("scrollback up to seq 5\nlive-6\ndone-7\n");
    expect(buf.lastSeq).toBe(7);
    expect(buf.closed).toBe(true);
    expect(buf.exitCode).toBe(0);

    // initPtyBuffer also sets the watermark from pty.open without dropping newer chunks.
    store.initPtyBuffer("pty_2", 2);
    store.appendPtyOutput({ type: "pty_output", pty_id: "pty_2", seq: 2, data: "skip\n" });
    store.appendPtyOutput({ type: "pty_output", pty_id: "pty_2", seq: 3, data: "keep\n" });
    store.recordPtyError({
      type: "pty_error",
      pty_id: "pty_2",
      operation: "input",
      code: "rate_limited",
      message: "PTY input buffer full",
    });
    flush();

    expect(store.state.ptyOutput["pty_2"]?.chunks.join("")).toBe("keep\n");
    expect(store.state.ptyOutput["pty_2"]?.error).toMatchObject({
      operation: "input",
      code: "rate_limited",
      message: "PTY input buffer full",
    });

    store.clearPtyError("pty_2");
    flush();
    expect(store.state.ptyOutput["pty_2"]?.error).toBeUndefined();

    ctx.dispose();
  });

  it("tracks oldest_seq, newest_seq, and has_more across tail and before_seq hydration without dropping live tail", () => {
    const ctx = createRoot((rootDispose) => ({
      store: createCockpitStore(),
      dispose: rootDispose,
    }));
    const { store } = ctx;

    store.applySnapshot({
      type: "snapshot",
      event_log_id: "log_tail",
      latest_seq: 3000,
      projects: [SAMPLE_PROJECT],
      workspaces: [SAMPLE_WORKSPACE],
      threads: [makeThread()],
      approvals: [],
    });

    const msg = (seq: number, content: string) => ({
      seq,
      event_log_id: "log_tail",
      event: {
        kind: "turn.message" as const,
        thread_id: "thr_1",
        turn_id: `trn_${seq}`,
        item_id: `item_${seq}`,
        role: "assistant" as const,
        content,
        created_at_ms: seq * 10,
      },
    });

    store.hydrateThreadEvents(
      "thr_1",
      "log_tail",
      [msg(2801, "tail-start"), msg(3000, "tail-end")],
      {
        oldestSeq: 2801,
        newestSeq: 3000,
        hasMore: true,
        mode: "tail",
      },
    );
    store.applyEventBatch([msg(3001, "live-event")]);
    store.hydrateThreadEvents(
      "thr_1",
      "log_tail",
      [msg(2601, "earlier-start"), msg(2800, "earlier-end")],
      {
        oldestSeq: 2601,
        newestSeq: 2800,
        hasMore: false,
        mode: "earlier",
      },
    );
    flush();

    expect(store.getThreadEvents("thr_1").map((e) => e.seq)).toEqual([
      2601, 2800, 2801, 3000, 3001,
    ]);
    expect(store.getThreadHistory("thr_1")).toEqual({
      oldestSeq: 2601,
      newestSeq: 3001,
      hasMore: false,
      loadingEarlier: false,
    });

    ctx.dispose();
  });

  it("replaces stale pre-gap thread events with contiguous newest tail on same-epoch snapshot recovery (>2,000-event gap) and paginates backward cleanly (Astra M4)", () => {
    const ctx = createRoot((rootDispose) => ({
      store: createCockpitStore(),
      dispose: rootDispose,
    }));
    const { store } = ctx;

    const msg = (seq: number, content: string) => ({
      seq,
      event_log_id: "log_gap",
      event: {
        kind: "turn.message" as const,
        thread_id: "thr_1",
        turn_id: `trn_${seq}`,
        item_id: `item_${seq}`,
        role: "assistant" as const,
        content,
        created_at_ms: seq * 10,
      },
    });

    // Initial connect: thread has early history [10, 20].
    store.applySnapshot({
      type: "snapshot",
      event_log_id: "log_gap",
      latest_seq: 20,
      projects: [SAMPLE_PROJECT],
      workspaces: [SAMPLE_WORKSPACE],
      threads: [makeThread()],
      approvals: [],
    });
    store.hydrateThreadEvents("thr_1", "log_gap", [msg(10, "early-10"), msg(20, "early-20")], {
      oldestSeq: 10,
      newestSeq: 20,
      hasMore: false,
      mode: "tail",
    });

    // Long disconnect in the SAME epoch (>2,000 events elapsed), followed by a live event at 2521
    // arriving before the tail hydration page resolves!
    store.applySnapshot({
      type: "snapshot",
      event_log_id: "log_gap",
      latest_seq: 2520,
      projects: [SAMPLE_PROJECT],
      workspaces: [SAMPLE_WORKSPACE],
      threads: [makeThread({ turn_count: 50 })],
      approvals: [],
    });
    store.applyEventBatch([msg(2521, "live-2521")]);

    // Tail page returns [2322, 2520, 2521] (non-overlapping with pre-snapshot [10, 20]).
    store.hydrateThreadEvents(
      "thr_1",
      "log_gap",
      [msg(2322, "tail-2322"), msg(2520, "tail-2520"), msg(2521, "live-2521")],
      {
        oldestSeq: 2322,
        newestSeq: 2521,
        hasMore: true,
        mode: "tail",
      },
    );
    flush();

    // Pre-gap events [10, 20] MUST be replaced so there is no unreachable hole!
    const preGapGen = store.getThreadHistoryGeneration("thr_1");
    expect(store.getThreadEvents("thr_1").map((e) => e.seq)).toEqual([2322, 2520, 2521]);
    expect(store.getThreadHistory("thr_1")).toEqual({
      oldestSeq: 2322,
      newestSeq: 2521,
      hasMore: true,
      loadingEarlier: false,
    });

    // A stale earlier-page write targeting pre-gap generation or mismatched before_seq is ignored!
    store.hydrateThreadEvents("thr_1", "log_gap", [msg(1, "stale-pre-gap")], {
      oldestSeq: 1,
      newestSeq: 9,
      hasMore: false,
      mode: "earlier",
      expectedGeneration: preGapGen - 1,
      expectedBeforeSeq: 10,
    });
    store.hydrateThreadEvents("thr_1", "log_gap", [msg(2, "stale-cursor")], {
      oldestSeq: 2,
      newestSeq: 9,
      hasMore: false,
      mode: "earlier",
      expectedGeneration: preGapGen,
      expectedBeforeSeq: 10,
    });
    flush();
    expect(store.getThreadEvents("thr_1").map((e) => e.seq)).toEqual([2322, 2520, 2521]);
    expect(store.getThreadHistory("thr_1")?.oldestSeq).toBe(2322);

    // Backward pagination (`before_seq: 2322`) now extends contiguously with zero hole!
    store.hydrateThreadEvents(
      "thr_1",
      "log_gap",
      [msg(2122, "earlier-2122"), msg(2321, "earlier-2321")],
      {
        oldestSeq: 2122,
        newestSeq: 2321,
        hasMore: true,
        mode: "earlier",
      },
    );
    flush();

    expect(store.getThreadEvents("thr_1").map((e) => e.seq)).toEqual([
      2122, 2321, 2322, 2520, 2521,
    ]);
    expect(store.getThreadHistory("thr_1")).toEqual({
      oldestSeq: 2122,
      newestSeq: 2521,
      hasMore: true,
      loadingEarlier: false,
    });

    // Overlapping same-epoch tail reload preserves already-loaded earlier history without dropping it.
    store.applySnapshot({
      type: "snapshot",
      event_log_id: "log_gap",
      latest_seq: 2525,
      projects: [SAMPLE_PROJECT],
      workspaces: [SAMPLE_WORKSPACE],
      threads: [makeThread({ turn_count: 51 })],
      approvals: [],
    });
    store.hydrateThreadEvents(
      "thr_1",
      "log_gap",
      [msg(2322, "tail-2322"), msg(2525, "tail-2525")],
      {
        oldestSeq: 2322,
        newestSeq: 2525,
        hasMore: true,
        mode: "tail",
      },
    );
    flush();

    expect(store.getThreadEvents("thr_1").map((e) => e.seq)).toEqual([
      2122, 2321, 2322, 2520, 2521, 2525,
    ]);
    expect(store.getThreadHistory("thr_1")?.oldestSeq).toBe(2122);

    ctx.dispose();
  });

  it("resolves getThread reactively via state.threadsById when a thread arrives after selection (P1-12)", () => {
    const ctx = createRoot((rootDispose) => {
      const store = createCockpitStore();
      const selected = createMemo(() => store.getThread("thr_late"));
      return { store, selected, dispose: rootDispose };
    });

    // Before creation event arrives, memo tracks state.threadsById["thr_late"] -> undefined.
    expect(ctx.selected()).toBeUndefined();

    // Once thread.created arrives, memo reactively updates without needing a selection change!
    ctx.store.applyEventBatch([
      {
        seq: 1,
        event_log_id: "log_reactive",
        event: {
          kind: "thread.created",
          thread: makeThread({ id: "thr_late", title: "Late Thread", status: "ready" }),
        },
      },
    ]);
    flush();

    expect(ctx.selected()?.id).toBe("thr_late");
    expect(ctx.selected()?.title).toBe("Late Thread");

    // In-place array mutations (turn.started) stay reactive through state.threadsById too!
    ctx.store.applyEventBatch([
      {
        seq: 2,
        event_log_id: "log_reactive",
        event: {
          kind: "turn.started",
          thread_id: "thr_late",
          turn_id: "trn_1",
          prompt: "hello",
          delivery_mode: "steer",
          interaction_mode: "plan",
          harness: "claude",
          started_at_ms: 3000,
        },
      },
    ]);
    flush();
    expect(ctx.selected()?.status).toBe("working");
    expect(ctx.selected()?.interaction_mode).toBe("plan");

    ctx.dispose();
  });

  it("tracks per-thread notices, git receipts, diffError, and pending interaction mode (P0-06, P0-07, P1-13, P1-15)", () => {
    const ctx = createRoot((rootDispose) => ({
      store: createCockpitStore(),
      dispose: rootDispose,
    }));
    const { store } = ctx;

    store.applySnapshot({
      type: "snapshot",
      event_log_id: "log_n",
      latest_seq: 1,
      projects: [SAMPLE_PROJECT],
      workspaces: [SAMPLE_WORKSPACE],
      threads: [makeThread({ id: "thr_1", interaction_mode: "build" })],
      approvals: [],
    });

    // Pending interaction mode overrides server value until echoed.
    store.setPendingInteractionMode("thr_1", "plan");
    flush();
    expect(store.getEffectiveInteractionMode("thr_1")).toBe("plan");
    store.applyEventBatch([
      {
        seq: 2,
        event_log_id: "log_n",
        event: {
          kind: "thread.updated",
          thread: makeThread({ id: "thr_1", interaction_mode: "plan" }),
        },
      },
    ]);
    flush();
    expect(store.state.pendingInteractionMode["thr_1"]).toBeUndefined();
    expect(store.getEffectiveInteractionMode("thr_1")).toBe("plan");

    // Per-thread diffError and git receipts.
    store.setDiffError("thr_1", "git diff failed");
    flush();
    expect(store.diffError("thr_1")).toBe("git diff failed");
    store.setDiffError("thr_1", null);
    flush();
    expect(store.diffError("thr_1")).toBeNull();

    store.applyEventBatch([
      {
        seq: 3,
        event_log_id: "log_n",
        event: {
          kind: "git.committed",
          thread_id: "thr_1",
          workspace_id: "ws_1",
          commit_sha: "abcdef1234567890",
          branch: "feat/v2",
          summary: "fix: safe staging",
          committed_at_ms: 4000,
        },
      },
    ]);
    flush();
    expect(store.threadNotice("thr_1")).toEqual({
      kind: "info",
      source: "git",
      text: "Committed abcdef1 on feat/v2: fix: safe staging",
    });

    store.applyEventBatch([
      {
        seq: 4,
        event_log_id: "log_n",
        event: {
          kind: "git.pr_opened",
          thread_id: "thr_1",
          workspace_id: "ws_1",
          pr_number: 42,
          pr_url: "https://github.com/org/repo/pull/42",
          branch: "feat/v2",
          base_branch: "main",
          opened_at_ms: 5000,
        },
      },
    ]);
    flush();
    expect(store.threadNotice("thr_1")).toEqual({
      kind: "info",
      source: "git",
      text: "Opened PR #42 (feat/v2 -> main): https://github.com/org/repo/pull/42",
    });

    store.dismissThreadNotice("thr_1");
    flush();
    expect(store.threadNotice("thr_1")).toBeNull();

    ctx.dispose();
  });

  it("suppresses unread completion dot on visibly selected thread and handles interrupted turns cleanly (P2-#2, P2-#8)", () => {
    let visible = true;
    const ctx = createRoot((rootDispose) => ({
      store: createCockpitStore({ isDocumentVisible: () => visible }),
      dispose: rootDispose,
    }));
    const { store } = ctx;

    store.applySnapshot({
      type: "snapshot",
      event_log_id: "log_vis",
      latest_seq: 1,
      projects: [SAMPLE_PROJECT],
      workspaces: [SAMPLE_WORKSPACE],
      threads: [
        makeThread({ id: "thr_selected", status: "working" }),
        makeThread({ id: "thr_other", status: "working" }),
      ],
      approvals: [],
    });
    store.setSelectedThreadId("thr_selected");

    // Selected + visible thread completes -> NO unread dot!
    store.applyEventBatch([
      {
        seq: 2,
        event_log_id: "log_vis",
        event: {
          kind: "turn.completed",
          thread_id: "thr_selected",
          turn_id: "trn_1",
          status: "succeeded",
          quiet: false,
          duration_ms: 300,
          completed_at_ms: 3000,
        },
      },
    ]);
    flush();
    expect(store.getThread("thr_selected")?.has_unseen_completion).toBe(false);

    // Background thread completes -> unread dot IS lit!
    store.applyEventBatch([
      {
        seq: 3,
        event_log_id: "log_vis",
        event: {
          kind: "turn.completed",
          thread_id: "thr_other",
          turn_id: "trn_2",
          status: "succeeded",
          quiet: false,
          duration_ms: 300,
          completed_at_ms: 3100,
        },
      },
    ]);
    flush();
    expect(store.getThread("thr_other")?.has_unseen_completion).toBe(true);

    // Hidden document completes on selected thread -> unread dot IS lit!
    visible = false;
    store.applyEventBatch([
      {
        seq: 4,
        event_log_id: "log_vis",
        event: {
          kind: "turn.completed",
          thread_id: "thr_selected",
          turn_id: "trn_3",
          status: "succeeded",
          quiet: false,
          duration_ms: 300,
          completed_at_ms: 3200,
        },
      },
    ]);
    flush();
    expect(store.getThread("thr_selected")?.has_unseen_completion).toBe(true);

    // Interrupted turn on unselected thread does NOT light unread dot and emits an interruption notice (P2-#8).
    store.markThreadVisited("thr_other", 3300);
    store.applyEventBatch([
      {
        seq: 5,
        event_log_id: "log_vis",
        event: {
          kind: "turn.completed",
          thread_id: "thr_other",
          turn_id: "trn_4",
          status: "interrupted",
          quiet: false,
          duration_ms: 150,
          completed_at_ms: 3400,
        },
      },
    ]);
    flush();
    expect(store.getThread("thr_other")?.status).toBe("ready");
    expect(store.getThread("thr_other")?.has_unseen_completion).toBe(false);
    expect(store.threadNotice("thr_other")).toEqual({
      kind: "info",
      text: "Turn interrupted.",
    });

    ctx.dispose();
  });

  it("caps commandOutput per thread, globally via LRU, per stream, and detaches string slices (P1-22)", () => {
    const ctx = createRoot((rootDispose) => ({
      store: createCockpitStore(),
      dispose: rootDispose,
    }));
    const { store } = ctx;

    // Verify detachString preserves content cleanly including empty strings.
    expect(detachString("")).toBe("");
    const big = "x".repeat(20_000) + "needle";
    expect(detachString(big.slice(20_000))).toBe("needle");

    // Per-thread turn cap: emitting more than MAX_COMMAND_OUTPUT_TURNS_PER_THREAD evicts oldest turns.
    for (let i = 0; i < MAX_COMMAND_OUTPUT_TURNS_PER_THREAD + 3; i += 1) {
      store.appendCommandOutput({
        type: "command_output",
        thread_id: "thr_cap",
        turn_id: `trn_${i}`,
        stream: "stdout",
        data: `line-${i}\n`,
      });
    }
    flush();
    const thrCapKeys = Object.keys(store.state.commandOutput).filter((k) =>
      k.startsWith("thr_cap:"),
    );
    expect(thrCapKeys).toHaveLength(MAX_COMMAND_OUTPUT_TURNS_PER_THREAD);
    expect(store.state.commandOutput["thr_cap:trn_0"]).toBeUndefined();
    expect(
      store.state.commandOutput[`thr_cap:trn_${MAX_COMMAND_OUTPUT_TURNS_PER_THREAD + 2}`]?.stdout,
    ).toBe(`line-${MAX_COMMAND_OUTPUT_TURNS_PER_THREAD + 2}\n`);

    // Global LRU cap across many threads.
    for (let i = 0; i < MAX_COMMAND_OUTPUT_ENTRIES + 10; i += 1) {
      store.appendCommandOutput({
        type: "command_output",
        thread_id: `thr_global_${i}`,
        turn_id: "trn_1",
        stream: "stderr",
        data: `err-${i}`,
      });
    }
    flush();
    expect(Object.keys(store.state.commandOutput).length).toBeLessThanOrEqual(
      MAX_COMMAND_OUTPUT_ENTRIES,
    );

    // Per-stream char cap retains tail cleanly.
    const oversized = "a".repeat(MAX_COMMAND_OUTPUT_CHARS + 500) + "TAIL_END";
    store.appendCommandOutput({
      type: "command_output",
      thread_id: "thr_big",
      turn_id: "trn_big",
      stream: "stdout",
      data: oversized,
    });
    flush();
    const bigBuf = store.state.commandOutput["thr_big:trn_big"]!;
    expect(bigBuf.stdout.length).toBe(MAX_COMMAND_OUTPUT_CHARS);
    expect(bigBuf.stdout.endsWith("TAIL_END")).toBe(true);

    ctx.dispose();
  });

  it("tracks monotonic droppedChunks and hydrationGeneration on PtyBuffer across trimming and reattach (Opus P0-2, Astra P1-6)", () => {
    const ctx = createRoot((rootDispose) => ({
      store: createCockpitStore(),
      dispose: rootDispose,
    }));
    const { store } = ctx;

    store.initPtyBuffer("pty_mono", 0);
    flush();
    expect(store.state.ptyOutput["pty_mono"]?.droppedChunks).toBe(0);
    expect(store.state.ptyOutput["pty_mono"]?.hydrationGeneration).toBe(0);

    // Append 3 large chunks that exceed MAX_PTY_CHARS so the oldest chunk trims and increments droppedChunks.
    const half = Math.ceil(MAX_PTY_CHARS / 2) + 100;
    store.appendPtyOutput({
      type: "pty_output",
      pty_id: "pty_mono",
      seq: 1,
      data: "a".repeat(half),
    });
    store.appendPtyOutput({
      type: "pty_output",
      pty_id: "pty_mono",
      seq: 2,
      data: "b".repeat(half),
    });
    store.appendPtyOutput({
      type: "pty_output",
      pty_id: "pty_mono",
      seq: 3,
      data: "c".repeat(half),
    });
    flush();

    const trimmedBuf = store.state.ptyOutput["pty_mono"]!;
    expect(trimmedBuf.droppedChunks).toBe(2);
    expect(trimmedBuf.chunks).toHaveLength(1);
    expect(trimmedBuf.hydrationGeneration).toBe(0);

    // Reattach/hydrate increments hydrationGeneration monotonically and resets droppedChunks to 0.
    store.hydratePtyBuffer("pty_mono", "reattached scrollback\n", 10, false);
    flush();
    expect(store.state.ptyOutput["pty_mono"]?.hydrationGeneration).toBe(1);
    expect(store.state.ptyOutput["pty_mono"]?.droppedChunks).toBe(0);

    store.hydratePtyBuffer("pty_mono", "second reattach\n", 20, false);
    flush();
    expect(store.state.ptyOutput["pty_mono"]?.hydrationGeneration).toBe(2);
    expect(store.state.ptyOutput["pty_mono"]?.droppedChunks).toBe(0);
    // Only real scrollback counts as replay; a fresh shell hydrates empty (N14).
    expect(store.state.ptyOutput["pty_mono"]?.replayChunkCount).toBe(1);
    store.hydratePtyBuffer("pty_fresh", "", 0, false);
    flush();
    expect(store.state.ptyOutput["pty_fresh"]?.replayChunkCount).toBe(0);

    ctx.dispose();
  });

  it("tracks per-approval busy and error state and clears them on approval.resolved (Opus P1-5)", () => {
    const ctx = createRoot((rootDispose) => ({
      store: createCockpitStore(),
      dispose: rootDispose,
    }));
    const { store } = ctx;

    store.applySnapshot({
      type: "snapshot",
      event_log_id: "log_apr",
      latest_seq: 1,
      projects: [SAMPLE_PROJECT],
      workspaces: [SAMPLE_WORKSPACE],
      threads: [makeThread({ id: "thr_1", status: "approval", has_pending_approval: true })],
      approvals: [
        {
          id: "apr_busy",
          thread_id: "thr_1",
          kind: "command",
          status: "pending",
          title: "Run deploy",
          summary: "Execute deploy",
          created_at_ms: 1000,
        },
      ],
    });
    flush();

    // Synchronous double-click guard works immediately even before flush().
    store.setApprovalBusy("apr_busy", true);
    expect(store.isApprovalBusy("apr_busy")).toBe(true);
    store.setApprovalError("apr_busy", "Approval policy rejected");
    flush();
    expect(store.state.approvalBusyById["apr_busy"]).toBe(true);
    expect(store.approvalError("apr_busy")).toBe("Approval policy rejected");

    store.applyEventBatch([
      {
        seq: 2,
        event_log_id: "log_apr",
        event: {
          kind: "approval.resolved",
          approval_id: "apr_busy",
          thread_id: "thr_1",
          decision: "allow_once",
          resolved_at_ms: 2000,
        },
      },
    ]);
    flush();

    expect(store.isApprovalBusy("apr_busy")).toBe(false);
    expect(store.approvalError("apr_busy")).toBeNull();

    ctx.dispose();
  });

  it("converges imported thread state on final thread.updated event (Astra C3)", () => {
    const ctx = createRoot((rootDispose) => ({
      store: createCockpitStore(),
      dispose: rootDispose,
    }));
    const { store } = ctx;

    store.applySnapshot({
      type: "snapshot",
      event_log_id: "log_imp",
      latest_seq: 0,
      projects: [SAMPLE_PROJECT],
      workspaces: [SAMPLE_WORKSPACE],
      threads: [],
      approvals: [],
    });

    const baseThread = makeThread({
      id: "thr_imp_c3",
      status: "ready",
      section: "active",
      settled: false,
      turn_count: 0,
      latest_turn_quiet: false,
    });
    const finalThread = {
      ...baseThread,
      section: "settled" as const,
      settled: true,
      turn_count: 1,
      latest_turn_id: "trn_imp_c3",
      latest_turn_quiet: true,
      last_completed_at_ms: 5000,
    };

    store.applyEventBatch([
      {
        seq: 1,
        event_log_id: "log_imp",
        event: { kind: "thread.created", thread: baseThread },
      },
      {
        seq: 2,
        event_log_id: "log_imp",
        event: {
          kind: "turn.started",
          thread_id: "thr_imp_c3",
          turn_id: "trn_imp_c3",
          prompt: "Imported task",
          delivery_mode: "queue",
          interaction_mode: "build",
          harness: "claude",
          started_at_ms: 5000,
        },
      },
      {
        seq: 3,
        event_log_id: "log_imp",
        event: {
          kind: "turn.message",
          thread_id: "thr_imp_c3",
          turn_id: "trn_imp_c3",
          item_id: "imp_msg_0",
          role: "user",
          content: "Imported task",
          created_at_ms: 5000,
        },
      },
      {
        seq: 4,
        event_log_id: "log_imp",
        event: {
          kind: "turn.completed",
          thread_id: "thr_imp_c3",
          turn_id: "trn_imp_c3",
          status: "interrupted",
          summary: "Imported foreign session history",
          quiet: true,
          duration_ms: 0,
          completed_at_ms: 5000,
        },
      },
      {
        seq: 5,
        event_log_id: "log_imp",
        event: { kind: "thread.updated", thread: finalThread },
      },
    ]);
    flush();

    const projected = store.getThread("thr_imp_c3")!;
    expect(projected.turn_count).toBe(1);
    expect(projected.settled).toBe(true);
    expect(projected.status).toBe("ready");
    expect(projected.section).toBe("settled");

    ctx.dispose();
  });
});
