import { describe, expect, it } from "vitest";
import type { ActivityVerbosity, SequencedEvent } from "../src/generated/protocol";
import {
  BACKFILL_MOUNT_STEP,
  INITIAL_MOUNT_BUDGET,
  deriveVisibleTimelineItems,
  formatDurationMs,
  formatTimestampShort,
  getTimelineItemWeight,
  sliceTimelineByMountBudget,
  type TimelineItem,
} from "../src/runtime/timeline";

function seqEvent(seq: number, event: SequencedEvent["event"]): SequencedEvent {
  return { seq, event_log_id: "log_t1", event };
}

describe("timeline projection (P0-01, Opus P0-3/P0-4, P1-23, P2-#7, P2-#8)", () => {
  it("projects turn.started.prompt as a user message across all 4 verbosity modes (P0-01)", () => {
    const events: SequencedEvent[] = [
      seqEvent(1, {
        kind: "turn.started",
        thread_id: "thr_1",
        turn_id: "trn_1",
        prompt: "Audit the reconnect backoff loop",
        delivery_mode: "steer",
        interaction_mode: "build",
        harness: "claude",
        started_at_ms: 1_700_000_000_000,
      }),
      seqEvent(2, {
        kind: "turn.message",
        thread_id: "thr_1",
        turn_id: "trn_1",
        item_id: "claude_trn_1_msg_0",
        role: "assistant",
        content: "Intermediate update",
        created_at_ms: 1_700_000_001_000,
      }),
      seqEvent(3, {
        kind: "turn.message",
        thread_id: "thr_1",
        turn_id: "trn_1",
        item_id: "claude_trn_1_msg_1",
        role: "assistant",
        content: "Final answer",
        created_at_ms: 1_700_000_002_000,
      }),
    ];

    const modes: readonly ActivityVerbosity[] = ["all", "hide_successful", "hide_all", "zen"];
    for (const mode of modes) {
      const items = deriveVisibleTimelineItems(events, mode);
      const userMsgs = items.filter((item) => item.kind === "message" && item.role === "user");
      expect(userMsgs).toHaveLength(1);
      expect(userMsgs[0]).toMatchObject({
        kind: "message",
        id: "user-turn:trn_1",
        turnId: "trn_1",
        role: "user",
        content: "Audit the reconnect backoff loop",
        createdAtMs: 1_700_000_000_000,
      });
    }
  });

  it("appends steered user prompts without overwriting turn.started and dedups echoes", () => {
    const events: SequencedEvent[] = [
      seqEvent(1, {
        kind: "turn.started",
        thread_id: "thr_1",
        turn_id: "trn_2",
        prompt: "Fix scroll restore",
        delivery_mode: "steer",
        interaction_mode: "build",
        harness: "claude",
        started_at_ms: 1000,
      }),
      seqEvent(2, {
        kind: "turn.message",
        thread_id: "thr_1",
        turn_id: "trn_2",
        item_id: "claude_trn_2_user_0",
        role: "user",
        content: "Fix scroll restore",
        created_at_ms: 1010,
      }),
      seqEvent(3, {
        kind: "turn.delta",
        thread_id: "thr_1",
        turn_id: "trn_2",
        item_id: "claude_trn_2_msg_0",
        channel: "text",
        delta: "Checking ThreadView...",
      }),
      seqEvent(4, {
        kind: "turn.message",
        thread_id: "thr_1",
        turn_id: "trn_2",
        item_id: "steer_trn_2_1",
        role: "user",
        content: "Also check server backfill anchor",
        created_at_ms: 1200,
      }),
      seqEvent(5, {
        kind: "turn.message",
        thread_id: "thr_1",
        turn_id: "trn_2",
        item_id: "claude_trn_2_msg_1",
        role: "assistant",
        content: "Fixed both scroll restore and backfill anchor.",
        created_at_ms: 1500,
      }),
    ];

    const allItems = deriveVisibleTimelineItems(events, "all");
    const users = allItems.filter((i) => i.kind === "message" && i.role === "user");
    expect(users).toHaveLength(2);
    expect(users[0]).toMatchObject({ id: "user-turn:trn_2", content: "Fix scroll restore" });
    expect(users[1]).toMatchObject({
      id: "steer_trn_2_1",
      content: "Also check server backfill anchor",
    });

    // Steered prompt without a preceding exact user echo MUST also append, never overwrite!
    const steerWithoutEcho: SequencedEvent[] = [
      seqEvent(1, {
        kind: "turn.started",
        thread_id: "thr_1",
        turn_id: "trn_3",
        prompt: "Initial prompt",
        delivery_mode: "steer",
        interaction_mode: "build",
        harness: "pi",
        started_at_ms: 2000,
      }),
      seqEvent(2, {
        kind: "turn.delta",
        thread_id: "thr_1",
        turn_id: "trn_3",
        item_id: "pi_trn_3_0",
        channel: "text",
        delta: "Working on it",
      }),
      seqEvent(3, {
        kind: "turn.message",
        thread_id: "thr_1",
        turn_id: "trn_3",
        item_id: "pi_trn_3_steer_1",
        role: "user",
        content: "Change direction to approach B",
        created_at_ms: 2100,
      }),
      seqEvent(4, {
        kind: "turn.message",
        thread_id: "thr_1",
        turn_id: "trn_3",
        item_id: "pi_trn_3_0",
        role: "assistant",
        content: "Switched to approach B.",
        created_at_ms: 2300,
      }),
    ];

    const piZen = deriveVisibleTimelineItems(steerWithoutEcho, "zen");
    const piUsers = piZen.filter((i) => i.kind === "message" && i.role === "user");
    expect(piUsers.map((u) => (u.kind === "message" ? u.content : ""))).toEqual([
      "Initial prompt",
      "Change direction to approach B",
    ]);
    const piAssistant = piZen.filter((i) => i.kind === "message" && i.role === "assistant");
    expect(piAssistant).toHaveLength(1);
    expect(piAssistant[0]).toMatchObject({ id: "pi_trn_3_0", content: "Switched to approach B." });
  });

  it("handles realistic Claude, Pi, and ACP item IDs across streaming and finalization", () => {
    const events: SequencedEvent[] = [
      seqEvent(1, {
        kind: "turn.started",
        thread_id: "thr_1",
        turn_id: "trn_acp",
        prompt: "Summarize diff",
        delivery_mode: "steer",
        interaction_mode: "plan",
        harness: "acp",
        started_at_ms: 3000,
      }),
      seqEvent(2, {
        kind: "turn.delta",
        thread_id: "thr_1",
        turn_id: "trn_acp",
        item_id: "acp_trn_acp_0",
        channel: "text",
        delta: "Part A ",
      }),
      seqEvent(3, {
        kind: "turn.delta",
        thread_id: "thr_1",
        turn_id: "trn_acp",
        item_id: "acp_trn_acp_0",
        channel: "text",
        delta: "Part B",
      }),
      seqEvent(4, {
        kind: "turn.message",
        thread_id: "thr_1",
        turn_id: "trn_acp",
        item_id: "acp_trn_acp_0",
        role: "assistant",
        content: "Part A Part B",
        created_at_ms: 3400,
      }),
    ];

    const items = deriveVisibleTimelineItems(events, "zen");
    expect(items).toHaveLength(2);
    expect(items[0]).toMatchObject({ role: "user", content: "Summarize diff" });
    expect(items[1]).toMatchObject({
      id: "acp_trn_acp_0",
      role: "assistant",
      content: "Part A Part B",
      isFinalAssistant: true,
    });
  });

  it("preserves tool arguments_redacted and durationMs on tool completion (P1-23)", () => {
    const events: SequencedEvent[] = [
      seqEvent(1, {
        kind: "tool.started",
        thread_id: "thr_1",
        turn_id: "trn_1",
        item_id: "tool_1",
        tool_name: "bash",
        summary: "Running unit tests",
        arguments_redacted: '{"cmd":"pnpm test"}',
        started_at_ms: 5000,
      }),
      seqEvent(2, {
        kind: "tool.completed",
        thread_id: "thr_1",
        turn_id: "trn_1",
        item_id: "tool_1",
        tool_name: "bash",
        status: "succeeded",
        summary: "Running unit tests",
        output_preview: "42 passed",
        duration_ms: 845,
        completed_at_ms: 5845,
      }),
    ];

    const items = deriveVisibleTimelineItems(events, "all");
    expect(items).toHaveLength(1);
    expect(items[0]).toMatchObject({
      kind: "tool",
      id: "tool_1",
      toolName: "bash",
      status: "succeeded",
      argumentsRedacted: '{"cmd":"pnpm test"}',
      outputPreview: "42 passed",
      durationMs: 845,
    });
  });

  it("keeps the started tool name when completion only says 'tool' (N4)", () => {
    const completed = (itemId: string, toolName: string): SequencedEvent["event"] => ({
      kind: "tool.completed",
      thread_id: "thr_1",
      turn_id: "trn_1",
      item_id: itemId,
      tool_name: toolName,
      status: "succeeded",
      summary: "Done",
      duration_ms: 5,
      completed_at_ms: 5005,
    });
    const started = (itemId: string): SequencedEvent["event"] => ({
      kind: "tool.started",
      thread_id: "thr_1",
      turn_id: "trn_1",
      item_id: itemId,
      tool_name: "bash",
      summary: "Running",
      started_at_ms: 5000,
    });
    const items = deriveVisibleTimelineItems(
      [
        seqEvent(1, started("tool_generic")),
        seqEvent(2, completed("tool_generic", "tool")),
        seqEvent(3, started("tool_renamed")),
        seqEvent(4, completed("tool_renamed", "edit_file")),
        seqEvent(5, completed("tool_orphan", "tool")),
      ],
      "all",
    );
    expect(items.map((item) => (item.kind === "tool" ? item.toolName : ""))).toEqual([
      "bash",
      "edit_file",
      "tool",
    ]);
  });

  it("shows a steer that repeats the opening prompt, before or after turn.started (N13)", () => {
    const turnStarted: SequencedEvent["event"] = {
      kind: "turn.started",
      thread_id: "thr_1",
      turn_id: "trn_9",
      prompt: "Keep going",
      delivery_mode: "steer",
      interaction_mode: "build",
      harness: "claude",
      started_at_ms: 1000,
    };
    const steer: SequencedEvent["event"] = {
      kind: "turn.message",
      thread_id: "thr_1",
      turn_id: "trn_9",
      item_id: "steer_trn_9_1",
      role: "user",
      content: "Keep going",
      created_at_ms: 1200,
    };
    for (const events of [
      [seqEvent(1, turnStarted), seqEvent(2, steer)],
      [seqEvent(1, steer), seqEvent(2, turnStarted)],
    ]) {
      const ids = deriveVisibleTimelineItems(events, "zen").map((item) => item.id);
      expect(ids.toSorted()).toEqual(["steer_trn_9_1", "user-turn:trn_9"]);
    }
  });

  it("keeps failed/blocked tools, system errors, and interrupted notices in Zen (P2-#7)", () => {
    const events: SequencedEvent[] = [
      seqEvent(1, {
        kind: "turn.started",
        thread_id: "thr_1",
        turn_id: "trn_1",
        prompt: "Deploy check",
        delivery_mode: "steer",
        interaction_mode: "build",
        harness: "codex",
        started_at_ms: 1000,
      }),
      seqEvent(2, {
        kind: "tool.completed",
        thread_id: "thr_1",
        turn_id: "trn_1",
        item_id: "tool_ok",
        tool_name: "read_file",
        status: "succeeded",
        summary: "Read README.md",
        duration_ms: 12,
        completed_at_ms: 1020,
      }),
      seqEvent(3, {
        kind: "tool.completed",
        thread_id: "thr_1",
        turn_id: "trn_1",
        item_id: "tool_fail",
        tool_name: "shell",
        status: "failed",
        summary: "Tests failed",
        output_preview: "exit code 1",
        duration_ms: 300,
        completed_at_ms: 1320,
      }),
      seqEvent(4, {
        kind: "tool.completed",
        thread_id: "thr_1",
        turn_id: "trn_1",
        item_id: "tool_block",
        tool_name: "shell",
        status: "blocked",
        summary: "Blocked by policy",
        duration_ms: 5,
        completed_at_ms: 1325,
      }),
      seqEvent(5, {
        kind: "turn.message",
        thread_id: "thr_1",
        turn_id: "trn_1",
        item_id: "sys_steer_err",
        role: "system",
        content: "Steer delivery failed: harness busy",
        created_at_ms: 1330,
      }),
      seqEvent(6, {
        kind: "turn.completed",
        thread_id: "thr_1",
        turn_id: "trn_1",
        status: "interrupted",
        summary: "Interrupted by operator",
        quiet: false,
        duration_ms: 400,
        completed_at_ms: 1400,
      }),
      seqEvent(7, {
        kind: "git.committed",
        thread_id: "thr_1",
        workspace_id: "ws_1",
        commit_sha: "abcdef1234567890",
        branch: "feat/v2",
        summary: "feat: fix timeline",
        committed_at_ms: 1500,
      }),
    ];

    const zenItems = deriveVisibleTimelineItems(events, "zen");
    const zenIds = zenItems.map((i) => i.id);
    expect(zenIds).toContain("user-turn:trn_1");
    expect(zenIds).toContain("tool_fail");
    expect(zenIds).toContain("tool_block");
    expect(zenIds).toContain("sys_steer_err");
    expect(zenIds).toContain("turn-end-trn_1-6");
    expect(zenIds).not.toContain("tool_ok");
    expect(zenIds).not.toContain("git-commit-7");

    const hideAllItems = deriveVisibleTimelineItems(events, "hide_all");
    const hideAllIds = hideAllItems.map((i) => i.id);
    expect(hideAllIds).toContain("tool_fail");
    expect(hideAllIds).toContain("tool_block");
    expect(hideAllIds).not.toContain("tool_ok");
    expect(hideAllIds).toContain("git-commit-7");
  });
});

describe("entry-weighted mount budget, scroll-up pinning & formatting (P1-22, Opus P1-6)", () => {
  it("slices ~40 weighted items, pins first item while scrolled up, and backfills", () => {
    const items: TimelineItem[] = Array.from({ length: 120 }, (_, i) => ({
      kind: "message",
      id: `m_${i}`,
      turnId: `trn_${i}`,
      role: i % 2 === 0 ? "user" : "assistant",
      content: `Message ${i}`,
      isFinalAssistant: true,
    }));

    const initial = sliceTimelineByMountBudget(items, INITIAL_MOUNT_BUDGET);
    expect(initial.items).toHaveLength(40);
    expect(initial.hiddenCount).toBe(80);
    expect(initial.items[0]?.id).toBe("m_80");
    expect(initial.items.at(-1)?.id).toBe("m_119");

    // When pinned at m_80 while scrolled up, appending new items MUST NOT evict m_80!
    const withNewTail: TimelineItem[] = [
      ...items,
      ...Array.from({ length: 10 }, (_, j) => ({
        kind: "message" as const,
        id: `m_${120 + j}`,
        turnId: `trn_${120 + j}`,
        role: "assistant" as const,
        content: `Tail ${j}`,
        isFinalAssistant: true,
      })),
    ];
    const pinned = sliceTimelineByMountBudget(withNewTail, INITIAL_MOUNT_BUDGET, "m_80");
    expect(pinned.items[0]?.id).toBe("m_80");
    expect(pinned.items).toHaveLength(50);

    const expanded = sliceTimelineByMountBudget(items, INITIAL_MOUNT_BUDGET + BACKFILL_MOUNT_STEP);
    expect(expanded.items).toHaveLength(100);
    expect(expanded.hiddenCount).toBe(20);
  });

  it("keeps static tool weight independent of disclosure and mounts >= 1 tail item", () => {
    const tool: TimelineItem = {
      kind: "tool",
      id: "t_static",
      turnId: "trn_1",
      toolName: "bash",
      summary: "Run suite",
      status: "succeeded",
      argumentsRedacted: '{"cmd":"cargo test"}',
      outputPreview: "ok",
    };
    expect(getTimelineItemWeight(tool)).toBe(1);

    const hugeMsg: TimelineItem = {
      kind: "message",
      id: "m_huge",
      turnId: "trn_1",
      role: "assistant",
      content: "x".repeat(7000),
      isFinalAssistant: true,
    };
    expect(getTimelineItemWeight(hugeMsg)).toBe(3);

    const tinyBudget = sliceTimelineByMountBudget([tool, hugeMsg], 1);
    expect(tinyBudget.items).toHaveLength(1);
    expect(tinyBudget.items[0]?.id).toBe("m_huge");
  });

  it("formats durations and timestamps deterministically", () => {
    expect(formatDurationMs(0)).toBe("0ms");
    expect(formatDurationMs(245)).toBe("245ms");
    expect(formatDurationMs(1_250)).toBe("1.3s");
    expect(formatDurationMs(14_800)).toBe("15s");
    expect(formatDurationMs(125_000)).toBe("2m 5s");
    expect(formatDurationMs(-5)).toBe("0ms");
    expect(formatTimestampShort(undefined)).toBe("");
    expect(formatTimestampShort(1_700_000_000_000)).toMatch(/^\d{2}:\d{2}:\d{2}$/);
  });
});
