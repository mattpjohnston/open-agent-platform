import { cleanup, fireEvent, render, screen, waitFor } from "@solidjs/testing-library";
import { createSignal, flush } from "solid-js";
import { afterEach, describe, expect, it, vi } from "vitest";
import type {
  RoutingOptionsResponse,
  RunEventRecord,
  SessionDetailResponse,
  SessionDiffResponse,
  SessionReviewCommentRecord,
  UnifiedSessionRecord,
} from "../src/api";
import { CommandPalette } from "../src/components/CommandPalette";
import { DiffWorkspace } from "../src/components/DiffWorkspace";
import { RoutingPicker } from "../src/components/RoutingPicker";
import { ThreadPane } from "../src/components/ThreadPane";
import { foldToolOutput, relocateDiffReviewComment } from "../src/diffRelocate";
import {
  computeSnoozeUntilISO,
  hasUnseenCompletion,
  shouldRecedeSessionRow,
} from "../src/store/attention";
import { CockpitDraftStore, mergeDraftMaps } from "../src/store/drafts";
import { SessionLRUCache } from "../src/store/sessionCache";
import { formatSafeShellRelayArg, validateInviteUrl } from "../src/pair";
import { tokenizeCodeLine } from "../src/syntax";
import { parseUnifiedDiff } from "../src/text";

afterEach(() => {
  cleanup();
  window.localStorage.clear();
});

const SAMPLE_SESSION: UnifiedSessionRecord = {
  id: "craft-v2-1",
  kind: "craft",
  triage_bucket: "working",
  status: "active",
  mode: "craft",
  interaction_mode: "build",
  effort: "high",
  trust_mode: "native_local",
  billing_source: "local_auth",
  repo: "org/oap-cockpit",
  harness: "claude",
  model: "claude-sonnet-4-6",
  summary: "Upgrade Solid 2.0 cockpit",
  pending_approvals: 0,
  pending_secrets: 0,
  pending_gates: 0,
  turn_count: 3,
  created_at: "2026-12-24T16:00:00Z",
  updated_at: "2026-12-24T16:05:00Z",
};

describe("Cockpit v2 stores, syntax, relocation, and folding", () => {
  it("persists per-session drafts and performs 3-way cross-tab merge without clobbering sibling sessions", () => {
    const store = new CockpitDraftStore();
    store.patch("sess-a", { text: "Draft for A", delivery: "queue" }, true);
    store.patch("sess-b", { text: "Draft for B", delivery: "steer" }, true);
    expect(store.get("sess-a").text).toBe("Draft for A");
    expect(store.get("sess-a").delivery).toBe("queue");
    expect(store.get("sess-b").text).toBe("Draft for B");

    const merged = mergeDraftMaps(
      {
        "sess-a": {
          text: "Tab 2 edit on A",
          delivery: "steer",
          attachedCommentIds: [],
          detachedCommentIds: [],
          updatedAt: 20,
        },
      },
      {},
      {
        "sess-b": {
          text: "Tab 1 edit on B",
          delivery: "queue",
          attachedCommentIds: ["rc-1"],
          detachedCommentIds: [],
          updatedAt: 30,
        },
      },
      new Set(),
    );
    expect(merged["sess-a"]?.text).toBe("Tab 2 edit on A");
    expect(merged["sess-b"]?.text).toBe("Tab 1 edit on B");
    expect(merged["sess-b"]?.attachedCommentIds).toEqual(["rc-1"]);
  });

  it("caches up to 16 sessions in LRU order and applies cross-client serverRequest/resolved immediately", () => {
    const cache = new SessionLRUCache(16);
    for (let i = 1; i <= 18; i++) {
      cache.mergeEvents(`s-${i}`, [
        {
          id: `e-${i}`,
          run_id: `s-${i}`,
          seq: i,
          type: "assistant",
          timestamp: "2026-12-24T16:00:00Z",
          summary: `msg ${i}`,
        },
      ]);
    }
    expect(cache.size()).toBe(16);
    expect(cache.get("s-1")).toBeUndefined();
    expect(cache.get("s-2")).toBeUndefined();
    expect(cache.get("s-18")?.lastSeq).toBe(18);

    const detail: SessionDetailResponse = {
      session: { ...SAMPLE_SESSION, id: "s-18", pending_approvals: 1 },
      entries: [],
      checkpoints: [],
      comments: [],
      permissions: [
        {
          id: "perm-99",
          session_id: "s-18",
          tool_name: "deploy",
          summary: "Deploy staging",
          decision: "pending",
          created_at: "2026-12-24T16:00:00Z",
        },
      ],
      secret_prompts: [],
      gates: [],
      publications: [],
    };
    cache.setDetail("s-18", detail);
    const updated = cache.applyServerRequestResolved("s-18", "permission", "perm-99", "approved");
    expect(updated?.session.pending_approvals).toBe(0);
    expect(updated?.permissions[0].decision).toBe("approved");
  });

  it("relocates diff review comments when edited lines shift and folds shell output to tail vs reads to head", () => {
    const refreshedPatch = [
      "diff --git a/src/feature.ts b/src/feature.ts",
      "--- a/src/feature.ts",
      "+++ b/src/feature.ts",
      "@@ -1,2 +1,5 @@",
      "+// inserted header 1",
      "+// inserted header 2",
      " export const keepMe = 42;",
      "+export const targetGuard = true;",
      " export const tail = 1;",
      "",
    ].join("\n");
    const [file] = parseUnifiedDiff(refreshedPatch);
    const comment: SessionReviewCommentRecord = {
      id: "rc-reloc",
      session_id: SAMPLE_SESSION.id,
      diff_scope: "turn",
      file_path: "src/feature.ts",
      line_start: 2,
      line_end: 2,
      body: "Ensure guard stays strict",
      created_at: "2026-12-24T16:00:00Z",
    };
    const relocated = relocateDiffReviewComment(comment, file, "+export const targetGuard = true;");
    expect(relocated.relocated).toBe(true);
    expect(relocated.lineStart).toBe(4);
    expect(relocated.originalLineStart).toBe(2);

    const manyLines = Array.from({ length: 20 }, (_, i) => `line-${i + 1}`).join("\n");
    const shellFold = foldToolOutput(manyLines, true, 5, 6);
    expect(shellFold.mode).toBe("tail");
    expect(shellFold.truncated).toBe(true);
    expect(shellFold.preview).toContain("14 earlier lines hidden");
    expect(shellFold.preview).toContain("line-20");

    const readFold = foldToolOutput(manyLines, false, 5, 6);
    expect(readFold.mode).toBe("head");
    expect(readFold.preview).toContain("line-1");
    expect(readFold.preview).toContain("15 more lines");

    const tokens = tokenizeCodeLine("export const answer = 42; // ok", "src/app.ts");
    expect(tokens.some((t) => t.kind === "kw" && t.text === "const")).toBe(true);
    expect(tokens.some((t) => t.kind === "num" && t.text === "42")).toBe(true);
    expect(tokens.some((t) => t.kind === "cmt")).toBe(true);

    const verifiedSess: UnifiedSessionRecord = {
      ...SAMPLE_SESSION,
      triage_bucket: "verified",
    };
    expect(hasUnseenCompletion(verifiedSess, {}, "other-id")).toBe(true);
    expect(shouldRecedeSessionRow(verifiedSess, false, false)).toBe(true);
    expect(shouldRecedeSessionRow(verifiedSess, false, true)).toBe(false);
    expect(computeSnoozeUntilISO("until_needed")).toBe("until_needed");
  });

  it("supports Enter steer, Cmd+Enter queue, Esc Esc interrupt, Shift+Tab plan/build, and running-tool visibility", async () => {
    const onSendTurn = vi.fn(async () => true);
    const onInterrupt = vi.fn(async () => true);
    const onToggleMode = vi.fn();
    const events: RunEventRecord[] = [
      {
        id: "e-run",
        run_id: SAMPLE_SESSION.id,
        seq: 1,
        type: "tool_call",
        timestamp: "2026-12-24T16:00:00Z",
        summary: "Running cargo clippy",
        metadata: { tool_name: "bash", status: "running" },
      },
      {
        id: "e-ok",
        run_id: SAMPLE_SESSION.id,
        seq: 2,
        type: "tool_result",
        timestamp: "2026-12-24T16:01:00Z",
        summary: "go vet passed",
        metadata: { tool_name: "bash", status: "passed" },
      },
    ];

    render(() => (
      <ThreadPane
        sessionId={SAMPLE_SESSION.id}
        session={SAMPLE_SESSION}
        events={events}
        permissions={[]}
        secretPrompts={[]}
        gates={[]}
        comments={[]}
        attachedCommentIds={[]}
        queuedTurns={[
          { id: "ce-q1", content: "Queued verification step", created_at: "2026-12-24T16:02:00Z" },
        ]}
        interactionMode="build"
        onToggleInteractionMode={onToggleMode}
        onInterrupt={onInterrupt}
        canMutate={true}
        busy={false}
        onToggleAttachedComment={() => undefined}
        onSendTurn={onSendTurn}
        onResolvePermission={async () => true}
        onResolveSecret={async () => true}
        onResolveGate={async () => true}
        onOpenHandoff={() => undefined}
        hasNextApproval={false}
      />
    ));

    // In "Hide successful" mode: running tool stays visible while succeeded tool collapses!
    fireEvent.click(screen.getByRole("tab", { name: "Hide successful" }));
    flush();
    await waitFor(() => {
      expect(screen.queryByText(/go vet passed/)).toBeNull();
    });
    expect(screen.getByText(/Running cargo clippy/)).toBeTruthy();

    // Queued chip renders above composer.
    expect(screen.getByTestId("queued-chips-strip").textContent).toContain(
      "Queued verification step",
    );

    const composer = screen.getByLabelText("Send message or steer active session");
    fireEvent.input(composer, { target: { value: "Steer with Enter" } });
    flush();
    fireEvent.keyDown(composer, { key: "Enter" });
    await waitFor(() => {
      expect(onSendTurn).toHaveBeenCalledWith("steer", "Steer with Enter", false);
    });

    fireEvent.input(composer, { target: { value: "Queue with Ctrl+Enter" } });
    flush();
    fireEvent.keyDown(composer, { key: "Enter", ctrlKey: true });
    await waitFor(() => {
      expect(onSendTurn).toHaveBeenCalledWith("queue", "Queue with Ctrl+Enter", false);
    });

    // Shift+Tab toggles Build/Plan mode.
    fireEvent.keyDown(composer, { key: "Tab", shiftKey: true });
    expect(onToggleMode).toHaveBeenCalledTimes(1);

    // Single Esc blurs composer and arms hint without interrupting;
    // rapid second Esc on window (after blur) interrupts active turn!
    composer.focus();
    fireEvent.keyDown(composer, { key: "Escape" });
    flush();
    expect(onInterrupt).not.toHaveBeenCalled();
    expect(screen.getByTestId("esc-interrupt-hint")).toBeTruthy();
    fireEvent.keyDown(window, { key: "Escape" });
    expect(onInterrupt).toHaveBeenCalledTimes(1);
  });

  it("renders CommandPalette fuzzy search, RoutingPicker harnesses, and DiffWorkspace v2 blue-dot reorder", async () => {
    const onSelectSess = vi.fn();
    const onRunAction = vi.fn();
    render(() => (
      <CommandPalette
        open={true}
        sessions={[SAMPLE_SESSION]}
        actions={[
          {
            id: "act-restack",
            label: "Restack Branch Commits",
            group: "Actions",
            onSelect: onRunAction,
          },
        ]}
        onSelectSession={onSelectSess}
        onClose={() => undefined}
      />
    ));
    const input = screen.getByTestId("command-palette-input");
    fireEvent.input(input, { target: { value: "restack" } });
    flush();
    fireEvent.keyDown(input, { key: "Enter" });
    expect(onRunAction).toHaveBeenCalledTimes(1);
    cleanup();

    const opts: RoutingOptionsResponse = {
      checked_at: "2026-12-24T16:00:00Z",
      effort_levels: ["low", "medium", "high", "xhigh"],
      trust_modes: [],
      harnesses: [
        {
          id: "agy",
          label: "Antigravity (agy)",
          adapter: "acp",
          available: true,
          models: ["gemini-4-neon"],
          default_model: "gemini-4-neon",
          efforts: ["low", "medium", "high", "xhigh"],
          default_effort: "high",
          trust_modes: ["native_local"],
          billing_source: "local_auth",
        },
        {
          id: "codex",
          label: "Codex CLI",
          adapter: "codex",
          available: true,
          models: ["gpt-5-codex"],
          default_model: "gpt-5-codex",
          efforts: ["low", "medium", "high", "xhigh"],
          default_effort: "high",
          trust_modes: ["native_local"],
          billing_source: "local_auth",
        },
      ],
      roles: [],
      pace: { available: false, checked_at: "2026-12-24T16:00:00Z", max_age_sec: 300 },
      cache_invalidation_warning: "Switching invalidates prompt cache.",
    };
    const onApply = vi.fn(async () => true);
    render(() => (
      <RoutingPicker
        open={true}
        session={SAMPLE_SESSION}
        options={opts}
        canMutate={true}
        busy={false}
        onApply={onApply}
        onClose={() => undefined}
      />
    ));
    fireEvent.click(screen.getByRole("option", { name: /agy/i }));
    flush();
    expect(screen.getByTestId("routing-cache-warning").textContent).toContain("prompt cache");
    fireEvent.click(screen.getByTestId("routing-picker-apply"));
    await waitFor(() => {
      expect(onApply).toHaveBeenCalledWith(expect.objectContaining({ harness: "agy" }));
    });
    cleanup();

    // Non-jarring blue-dot pill when refreshed diff changes review guide order!
    const diff1: SessionDiffResponse = {
      session_id: SAMPLE_SESSION.id,
      scope: "turn",
      base_commit: "abc",
      verify_status: "passed",
      patch: [
        "diff --git a/a.ts b/a.ts",
        "--- a/a.ts",
        "+++ a/a.ts",
        "@@ -1,1 +1,2 @@",
        " const a = 1;",
        "+const b = 2;",
        "diff --git a/b_test.ts b/b_test.ts",
        "--- a/b_test.ts",
        "+++ b/b_test.ts",
        "@@ -1,1 +1,2 @@",
        " test();",
        "+test2();",
        "",
      ].join("\n"),
      excluded_base_drift_files: [],
      review_guide: [
        { file_path: "a.ts", added: 1, removed: 0, hunks: 1, category: "core" },
        { file_path: "b_test.ts", added: 1, removed: 0, hunks: 1, category: "tests" },
      ],
    };
    const [diffSig, setDiffSig] = createSignal<SessionDiffResponse>(diff1);
    render(() => (
      <DiffWorkspace
        sessionId={SAMPLE_SESSION.id}
        diff={diffSig()}
        scope="turn"
        onScopeChange={() => undefined}
        comments={[]}
        publications={[]}
        canMutate={true}
        busy={false}
        onAddComment={async () => true}
        onDeleteComment={async () => true}
        onPublish={async () => true}
        mobileVisible={true}
      />
    ));
    expect(screen.queryByTestId("updated-order-pill")).toBeNull();
    setDiffSig({
      ...diff1,
      review_guide: [
        { file_path: "b_test.ts", added: 1, removed: 0, hunks: 1, category: "tests" },
        { file_path: "a.ts", added: 1, removed: 0, hunks: 1, category: "core" },
      ],
    });
    flush();
    expect(await screen.findByTestId("updated-order-pill")).toBeTruthy();
    fireEvent.click(screen.getByTestId("updated-order-pill"));
    flush();
    expect(screen.queryByTestId("updated-order-pill")).toBeNull();
  });

  it("enforces pairing relay shell safety, cross-tab clearedAt timestamps, RoutingPicker SSE edit stability, and cached DiffWorkspace switch without spurious blue-dot pill", async () => {
    // 1. Pairing relay URL shell safety.
    expect(validateInviteUrl("https://pair.mattpjohnston.com", false)).toBe(true);
    expect(validateInviteUrl("http://127.0.0.1:4173", false)).toBe(true);
    expect(validateInviteUrl("http://evil.example.com", false)).toBe(false);
    expect(validateInviteUrl("https://relay.example/$(id)", false)).toBe(false);
    expect(validateInviteUrl("https://relay.example/;id", false)).toBe(false);
    expect(validateInviteUrl("https://user:pass@relay.example", false)).toBe(false);
    expect(formatSafeShellRelayArg("https://pair.mattpjohnston.com")).toBe(
      "'https://pair.mattpjohnston.com'",
    );
    expect(formatSafeShellRelayArg("https://relay.example/$(curl evil)")).toBeNull();

    // 2. Cross-tab draft merge preserves remote edit newer than local clear timestamp.
    const mergedNewer = mergeDraftMaps(
      {
        "s-1": {
          text: "Newer tab 2 draft",
          delivery: "steer",
          attachedCommentIds: [],
          detachedCommentIds: [],
          updatedAt: 500,
        },
      },
      {},
      {},
      new Map([["s-1", 400]]),
    );
    expect(mergedNewer["s-1"]?.text).toBe("Newer tab 2 draft");

    // 3. Relocated multi-line comment clamps anchorLine into existing hunk & refreshes comment record from cache.
    const [file] = parseUnifiedDiff(
      [
        "diff --git a/src/a.ts b/src/a.ts",
        "--- a/src/a.ts",
        "+++ a/src/a.ts",
        "@@ -1,1 +1,2 @@",
        " const x = 1;",
        "+const y = 2;",
        "",
      ].join("\n"),
    );
    const multiComment: SessionReviewCommentRecord = {
      id: "rc-multi",
      session_id: SAMPLE_SESSION.id,
      diff_scope: "turn",
      file_path: "src/a.ts",
      line_start: 1,
      line_end: 9,
      body: "Span extends past hunk",
      created_at: "2026-12-24T16:00:00Z",
    };
    const rel1 = relocateDiffReviewComment(multiComment, file);
    expect(rel1.anchorLine).toBe(2);
    const rel2 = relocateDiffReviewComment(
      { ...multiComment, consumed_by_entry_id: "ce-sent" },
      file,
    );
    expect(rel2.comment.consumed_by_entry_id).toBe("ce-sent");

    // 4. RoutingPicker retains user selection across background SSE session object refreshes.
    const [sessSig, setSessSig] = createSignal<UnifiedSessionRecord>(SAMPLE_SESSION);
    render(() => (
      <RoutingPicker
        open={true}
        session={sessSig()}
        options={null}
        canMutate={true}
        busy={false}
        onApply={async () => true}
        onClose={() => undefined}
      />
    ));
    fireEvent.click(screen.getByRole("option", { name: /agy/i }));
    flush();
    // Simulate background SSE session update cloning session object with unchanged id.
    setSessSig({ ...SAMPLE_SESSION, updated_at: "2026-12-24T16:06:00Z" });
    flush();
    expect(screen.getByRole("option", { name: /agy/i }).getAttribute("aria-selected")).toBe("true");
    cleanup();

    // 5. Cached session switch in DiffWorkspace resets cleanly without spurious blue-dot pill.
    const mkDiff = (sid: string, path: string): SessionDiffResponse => ({
      session_id: sid,
      scope: "turn",
      base_commit: "abc",
      verify_status: "passed",
      patch: [
        `diff --git a/${path} b/${path}`,
        `--- a/${path}`,
        `+++ b/${path}`,
        "@@ -1,1 +1,2 @@",
        " const a = 1;",
        "+const b = 2;",
        "",
      ].join("\n"),
      excluded_base_drift_files: [],
      review_guide: [{ file_path: path, added: 1, removed: 0, hunks: 1, category: "core" }],
    });
    const [activeSid, setActiveSid] = createSignal("s-a");
    const [activeDiff, setActiveDiff] = createSignal<SessionDiffResponse>(mkDiff("s-a", "a.ts"));
    render(() => (
      <DiffWorkspace
        sessionId={activeSid()}
        diff={activeDiff()}
        scope="turn"
        onScopeChange={() => undefined}
        comments={[]}
        publications={[]}
        canMutate={true}
        busy={false}
        onAddComment={async () => true}
        onDeleteComment={async () => true}
        onPublish={async () => true}
        mobileVisible={true}
      />
    ));
    // Simultaneous cached switch of sessionId + diff in one batch:
    setActiveSid("s-b");
    setActiveDiff(mkDiff("s-b", "b.ts"));
    flush();
    expect(screen.queryByTestId("updated-order-pill")).toBeNull();
  });
});
