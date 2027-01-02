import { cleanup, fireEvent, render, screen } from "@solidjs/testing-library";
import { createSignal, flush } from "solid-js";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "../src/App";
import { CommandPalette } from "../src/components/CommandPalette";
import { DiffPane } from "../src/components/DiffPane";
import { PtyDrawer } from "../src/components/PtyDrawer";
import { ThreadView } from "../src/components/ThreadView";
import { WorkspaceRail } from "../src/components/WorkspaceRail";
import type {
  ActivityVerbosity,
  ApprovalRequest,
  ClientFrame,
  Project,
  SequencedEvent,
  ServerFrame,
  Thread,
  Workspace,
} from "../src/generated/protocol";
import { OapConnection, type WebSocketLike } from "../src/runtime/connection";
import { EMPTY_THREAD_DRAFT } from "../src/runtime/drafts";
import { readPersistedPtyMap, writePersistedPtyMap } from "../src/runtime/ptyStorage";
import { createCockpitStore } from "../src/runtime/store";
import type {
  TerminalDimensions,
  TerminalSurface,
  TerminalSurfaceFactory,
} from "../src/runtime/terminalSurface";

interface MockTerminalInstance {
  readonly surface: TerminalSurface;
  writtenText: string;
  emitData: (data: string) => void;
  emitResize: (cols: number, rows: number) => void;
}

function createMockTerminalSurfaceHarness() {
  const instances: MockTerminalInstance[] = [];
  const factory: TerminalSurfaceFactory = (_container, options) => {
    let cols = options?.cols ?? 100;
    let rows = options?.rows ?? 24;
    const dataListeners = new Set<(data: string) => void>();
    const resizeListeners = new Set<(size: TerminalDimensions) => void>();
    const record: MockTerminalInstance = {
      writtenText: "",
      emitData(data: string) {
        for (const listener of dataListeners) {
          listener(data);
        }
      },
      emitResize(nextCols: number, nextRows: number) {
        cols = nextCols;
        rows = nextRows;
        for (const listener of resizeListeners) {
          listener({ cols, rows });
        }
      },
      surface: {
        get cols() {
          return cols;
        },
        get rows() {
          return rows;
        },
        write(data: string, onDone?: () => void) {
          record.writtenText += data;
          onDone?.();
        },
        writeln(data: string, onDone?: () => void) {
          record.writtenText += `${data}\r\n`;
          onDone?.();
        },
        onData(listener) {
          dataListeners.add(listener);
          return () => dataListeners.delete(listener);
        },
        onResize(listener) {
          resizeListeners.add(listener);
          return () => resizeListeners.delete(listener);
        },
        fit() {
          return { cols, rows };
        },
        resize(nextCols, nextRows) {
          cols = nextCols;
          rows = nextRows;
        },
        clear() {
          record.writtenText = "";
        },
        reset() {
          record.writtenText = "";
        },
        focus() {
          return undefined;
        },
        setTheme() {
          return undefined;
        },
        isAtBottom() {
          return true;
        },
        scrollToBottom() {
          return undefined;
        },
        dispose() {
          dataListeners.clear();
          resizeListeners.clear();
        },
      },
    };
    instances.push(record);
    return record.surface;
  };
  return {
    factory,
    instances,
    last(): MockTerminalInstance {
      const latest = instances.at(-1);
      if (!latest) {
        throw new Error("Expected at least one mock terminal surface instance");
      }
      return latest;
    },
  };
}

function isGitBaseLookup(rpc: Extract<ClientFrame, { type: "rpc" }>): boolean {
  return (rpc.params as { include_patch?: boolean }).include_patch === false;
}

afterEach(() => {
  cleanup();
  window.localStorage.clear();
  window.sessionStorage.clear();
  vi.useRealTimers();
});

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
  name: "v2-reboot",
  kind: "git_worktree",
  trust_mode: "native_local",
  path: "/repos/oap.worktrees/v2",
  branch: "feat/v2",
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

describe("WorkspaceRail rendering, attention strip, receding & Mod+1..9 frozen jump overlay", () => {
  it("renders hierarchy, Needs Attention strip, receding classes, and 200ms frozen Mod+1..9 jump overlay", () => {
    vi.useFakeTimers();
    const selected: string[] = [];
    const approval: ApprovalRequest = {
      id: "apr_1",
      thread_id: "thr_1",
      kind: "command",
      status: "pending",
      title: "Run tests",
      summary: "Run workspace test suite",
      created_at_ms: 1500,
    };

    const [threads, setThreads] = createSignal<Thread[]>([
      makeThread("thr_1", "Approve deploy script", {
        status: "approval",
        has_pending_approval: true,
        updated_at_ms: 5000,
      }),
      makeThread("thr_2", "Background worker", {
        status: "working",
        section: "working",
        updated_at_ms: 4000,
      }),
      makeThread("thr_3", "Seen failure thread", {
        status: "failed",
        has_unseen_failure: false,
        updated_at_ms: 3000,
      }),
    ]);

    render(() => (
      <WorkspaceRail
        projects={[PROJECT]}
        workspaces={[WORKSPACE]}
        threads={threads()}
        approvals={[approval]}
        selectedThreadId="thr_1"
        onSelectThread={(id) => selected.push(id)}
      />
    ));

    // Needs Attention strip surfaces the pending approval thread.
    expect(screen.getByLabelText("Needs Attention")).toBeTruthy();
    expect(screen.getByText("open-agent-platform")).toBeTruthy();
    expect(screen.getByText("feat/v2 (wt)")).toBeTruthy();

    // Working row recedes; selected row does not; seen failure recedes while preserving honest Failed status.
    const workingRow = document.querySelector('[data-thread-id="thr_2"]');
    expect(workingRow?.classList.contains("row-receded")).toBe(true);
    const seenFailRow = document.querySelector('[data-thread-id="thr_3"]');
    expect(seenFailRow?.getAttribute("data-status")).toBe("failed");
    expect(seenFailRow?.classList.contains("row-receded")).toBe(true);
    expect(seenFailRow?.querySelector(".badge")?.className).toBe("badge");

    // Hold Meta for 200ms -> frozen jump overlay appears for top visible threads.
    window.dispatchEvent(new KeyboardEvent("keydown", { key: "Meta", metaKey: true }));
    vi.advanceTimersByTime(199);
    expect(document.querySelectorAll(".jump-hint")).toHaveLength(0);

    vi.advanceTimersByTime(1);
    flush();
    expect(document.querySelector('[data-jump-slot="1"]')).toBeTruthy();
    expect(document.querySelector('[data-jump-slot="2"]')).toBeTruthy();

    // Reorder threads while Meta is STILL held -> jump slots remain frozen!
    setThreads([
      makeThread("thr_3", "Seen failure thread", { updated_at_ms: 9000 }),
      makeThread("thr_1", "Approve deploy script", {
        status: "approval",
        has_pending_approval: true,
        updated_at_ms: 5000,
      }),
      makeThread("thr_2", "Background worker", {
        status: "working",
        section: "working",
        updated_at_ms: 4000,
      }),
    ]);
    flush();

    // Press Meta+2 -> selects the frozen slot 2 thread (thr_3 was originally #2 in active before thr_2 in working!).
    window.dispatchEvent(new KeyboardEvent("keydown", { key: "2", metaKey: true }));
    expect(selected).toEqual(["thr_3"]);

    // Release Meta clears overlay.
    window.dispatchEvent(new KeyboardEvent("keyup", { key: "Meta" }));
    flush();
    expect(document.querySelectorAll(".jump-hint")).toHaveLength(0);
  });
});

describe("ThreadView verbosity modes, Build/Plan badge, approvals, and Esc Esc interrupt", () => {
  it("handles Hide successful (shown while running, collapses on success), Zen mode, Build/Plan badge, and approval cards", () => {
    const [verbosity, setVerbosity] = createSignal<ActivityVerbosity>("hide_successful");
    const [events, setEvents] = createSignal<SequencedEvent[]>([
      {
        seq: 1,
        event_log_id: "log_1",
        event: {
          kind: "turn.message",
          thread_id: "thr_1",
          turn_id: "trn_1",
          item_id: "u1",
          role: "user",
          content: "Fix the race condition",
          created_at_ms: 1000,
        },
      },
      {
        seq: 2,
        event_log_id: "log_1",
        event: {
          kind: "turn.message",
          thread_id: "thr_1",
          turn_id: "trn_1",
          item_id: "a1",
          role: "assistant",
          content: "Intermediate thinking note",
          created_at_ms: 1100,
        },
      },
      {
        seq: 3,
        event_log_id: "log_1",
        event: {
          kind: "tool.started",
          thread_id: "thr_1",
          turn_id: "trn_1",
          item_id: "t1",
          tool_name: "cargo_test",
          summary: "Running cargo test",
          started_at_ms: 1200,
        },
      },
      {
        seq: 4,
        event_log_id: "log_1",
        event: {
          kind: "turn.message",
          thread_id: "thr_1",
          turn_id: "trn_1",
          item_id: "a2",
          role: "assistant",
          content: "Final fix explanation",
          created_at_ms: 1300,
        },
      },
    ]);

    const toggledModes: number[] = [];
    const resolved: Array<{ id: string; decision: string }> = [];
    const interrupted: number[] = [];

    const approval: ApprovalRequest = {
      id: "apr_edit",
      thread_id: "thr_1",
      turn_id: "trn_1",
      kind: "file_edit",
      status: "pending",
      title: "Edit connection.ts",
      summary: "Apply reconnect fix",
      proposed_always_patterns: ["web/src/**"],
      created_at_ms: 1400,
    };

    render(() => (
      <ThreadView
        thread={makeThread("thr_1", "Fix race", {
          status: "working",
          interaction_mode: "plan",
          activity_verbosity: verbosity(),
        })}
        workspace={WORKSPACE}
        events={events()}
        approvals={[approval]}
        commandOutput={undefined}
        draft={{ ...EMPTY_THREAD_DRAFT, text: "Next prompt" }}
        approvalRedirectNotice="Resolve pending approval first."
        onDismissRedirectNotice={() => undefined}
        onDraftChange={() => undefined}
        onSend={() => undefined}
        onInterrupt={() => interrupted.push(1)}
        onToggleMode={() => toggledModes.push(1)}
        onVerbosityChange={(mode) => setVerbosity(mode)}
        onResolveApproval={(id, decision) => {
          resolved.push({ id, decision });
        }}
        onEditQueued={() => undefined}
        onPromoteQueued={() => undefined}
        onRemoveQueued={() => undefined}
      />
    ));

    // In `hide_successful`, a running tool IS visible while running.
    expect(screen.getByText("Running cargo test")).toBeTruthy();
    expect(screen.getByText(/Mode: Plan/)).toBeTruthy();
    expect(screen.getByText("Edit connection.ts")).toBeTruthy();
    expect(screen.getByRole("alert").textContent).toContain("Resolve pending approval first.");

    // Once the tool succeeds, `hide_successful` collapses it automatically!
    setEvents((prev) => [
      ...prev,
      {
        seq: 5,
        event_log_id: "log_1",
        event: {
          kind: "tool.completed",
          thread_id: "thr_1",
          turn_id: "trn_1",
          item_id: "t1",
          tool_name: "cargo_test",
          status: "succeeded",
          summary: "Running cargo test",
          duration_ms: 210,
          completed_at_ms: 1500,
        },
      },
    ]);
    flush();
    expect(screen.queryByText("Running cargo test")).toBeNull();

    // Switching to `Zen` hides intermediate assistant messages, keeping user prompt + final reply!
    fireEvent.click(screen.getByRole("button", { name: "Zen" }));
    flush();
    expect(screen.getByText("Fix the race condition")).toBeTruthy();
    expect(screen.queryByText("Intermediate thinking note")).toBeNull();
    expect(screen.getByText("Final fix explanation")).toBeTruthy();

    // Alt+M in composer toggles Build/Plan mode; double Escape triggers interrupt!
    const composer = screen.getByLabelText("Thread composer");
    fireEvent.keyDown(composer, { key: "m", altKey: true });
    expect(toggledModes).toHaveLength(1);

    fireEvent.keyDown(composer, { key: "Escape" });
    expect(interrupted).toHaveLength(0);
    fireEvent.keyDown(composer, { key: "Escape" });
    expect(interrupted).toHaveLength(1);

    // Resolving inline approval card invokes callback.
    fireEvent.click(screen.getByRole("button", { name: "Allow once" }));
    expect(resolved).toEqual([{ id: "apr_edit", decision: "allow_once" }]);
  });
});

describe("App end-to-end runtime integration", () => {
  it("dismisses approval card live on approval.resolved and shows approvalRedirectNotice on blocked send", async () => {
    vi.useFakeTimers();
    let activeSocket: {
      sent: ClientFrame[];
      emitOpen: () => void;
      emitServerFrame: (frame: ServerFrame) => void;
    } | null = null;

    const store = createCockpitStore();
    const connection = new OapConnection({
      url: "ws://127.0.0.1:4173/ws",
      socketFactory: () => {
        const sent: ClientFrame[] = [];
        const ws: WebSocketLike & {
          sent: ClientFrame[];
          emitOpen: () => void;
          emitServerFrame: (frame: ServerFrame) => void;
        } = {
          readyState: 0,
          sent,
          onopen: null,
          onmessage: null,
          onclose: null,
          onerror: null,
          send(data: string) {
            sent.push(JSON.parse(data) as ClientFrame);
          },
          close() {
            (ws as { readyState: number }).readyState = 3;
          },
          emitOpen() {
            (ws as { readyState: number }).readyState = 1;
            ws.onopen?.(new Event("open"));
          },
          emitServerFrame(frame: ServerFrame) {
            ws.onmessage?.(new MessageEvent("message", { data: JSON.stringify(frame) }));
          },
        };
        activeSocket = ws;
        return ws;
      },
      onStateChange: (next) => store.setConnectionState(next),
      onSnapshot: (frame) => store.applySnapshot(frame),
      onEventBatch: (events) => store.applyEventBatch(events),
      onPtyOutput: (frame) => store.appendPtyOutput(frame),
      onPtyError: (frame) => store.recordPtyError(frame),
      onCommandOutput: (frame) => store.appendCommandOutput(frame),
    });

    const surfaces = createMockTerminalSurfaceHarness();
    connection.connect();
    render(() => (
      <App store={store} connection={connection} ptySurfaceFactory={surfaces.factory} />
    ));

    activeSocket!.emitOpen();
    activeSocket!.emitServerFrame({
      type: "connected",
      version: "2.0.0",
      event_log_id: "log_live",
      latest_seq: 1,
      server_time_ms: 1000,
    });
    activeSocket!.emitServerFrame({
      type: "snapshot",
      event_log_id: "log_live",
      latest_seq: 1,
      projects: [PROJECT],
      workspaces: [WORKSPACE],
      threads: [
        makeThread("thr_1", "Live thread", { status: "approval", has_pending_approval: true }),
      ],
      approvals: [
        {
          id: "apr_live",
          thread_id: "thr_1",
          kind: "command",
          status: "pending",
          title: "Approve migration",
          summary: "Run DB migration",
          created_at_ms: 1000,
        },
      ],
    });
    flush();

    expect(screen.getByText("Approve migration")).toBeTruthy();

    // Trying to send while approval is pending surfaces approvalRedirectNotice instead of sending.
    const composer = screen.getByLabelText("Thread composer");
    fireEvent.input(composer, { target: { value: "Continue anyway" } });
    fireEvent.keyDown(composer, { key: "Enter" });
    flush();
    expect(screen.getByRole("alert").textContent).toContain("Resolve the pending approval card");

    // Cross-client approval.resolved dismisses the approval card immediately after 10ms micro-batch.
    activeSocket!.emitServerFrame({
      type: "event",
      seq: 2,
      event_log_id: "log_live",
      event: {
        kind: "approval.resolved",
        approval_id: "apr_live",
        thread_id: "thr_1",
        decision: "allow_once",
        resolved_at_ms: 2000,
      },
    });
    vi.advanceTimersByTime(10);
    flush();
    expect(screen.queryByText("Approve migration")).toBeNull();

    // Open Terminal drawer via topbar, open PTY, stream pty_output, and send pty_input + pty_resize.
    fireEvent.click(screen.getAllByRole("button", { name: "Terminal" })[0]!);
    flush();
    fireEvent.click(screen.getByRole("button", { name: "Open shell" }));
    const openRpc = activeSocket!.sent.find(
      (f): f is Extract<ClientFrame, { type: "rpc" }> =>
        f.type === "rpc" && f.method === "pty.open",
    );
    expect(openRpc).toBeTruthy();
    activeSocket!.emitServerFrame({
      type: "rpc_result",
      id: openRpc!.id,
      result: {
        pty_id: "pty_9",
        workspace_id: "ws_1",
        cols: 100,
        rows: 24,
        scrollback_seq: 0,
      },
    });
    await Promise.resolve();
    flush();

    activeSocket!.emitServerFrame({
      type: "pty_output",
      pty_id: "pty_9",
      seq: 1,
      data: "$ cargo check\nFinished dev\n",
    });
    flush();
    expect(surfaces.last().writtenText).toContain("Finished dev");

    surfaces.last().emitData("git status\r");
    surfaces.last().emitResize(120, 24);
    expect(activeSocket!.sent).toContainEqual({
      type: "pty_input",
      pty_id: "pty_9",
      data: "git status\r",
    });
    expect(activeSocket!.sent).toContainEqual({
      type: "pty_resize",
      pty_id: "pty_9",
      cols: 120,
      rows: 24,
    });

    // Cmd/Ctrl+K opens CommandPalette.
    window.dispatchEvent(new KeyboardEvent("keydown", { key: "k", metaKey: true }));
    flush();
    expect(screen.getByRole("dialog", { name: "Command palette" })).toBeTruthy();

    connection.dispose();
  });
});

describe("DiffPane, PtyDrawer, and CommandPalette interactions", () => {
  it("renders turn-scoped diff, adds review comment chip, and fires Commit/PR actions", () => {
    const added: Array<{ path: string; line: number; body: string }> = [];
    const commits: Array<{ msg: string; push: boolean }> = [];
    const prs: Array<{ title: string; body: string }> = [];

    render(() => (
      <DiffPane
        diff={{
          thread_id: "thr_1",
          workspace_id: "ws_1",
          scope: "turn",
          turn_id: "trn_1",
          base_ref: "HEAD~1",
          head_ref: "HEAD",
          diff_sha256: "a".repeat(64),
          excluded_base_drift_files: ["Cargo.lock"],
          truncated: false,
          files: [
            {
              path: "src/lib.rs",
              status: "modified",
              insertions: 1,
              deletions: 0,
              patch: "@@ -1,1 +1,2 @@\n fn a() {}\n+fn b() {}",
              hunks: [
                {
                  header: "@@ -1,1 +1,2 @@",
                  old_start: 1,
                  old_lines: 1,
                  new_start: 1,
                  new_lines: 2,
                },
              ],
            },
          ],
        }}
        activeThreadId="thr_1"
        activeWorkspaceId="ws_1"
        activeLatestTurnId="trn_1"
        gitBase={{ headRef: "HEAD~1", branchBaseRef: "main_sha" }}
        scope="turn"
        loading={false}
        comments={[{ id: "rc_1", filePath: "src/lib.rs", line: 2, body: "Check edge case" }]}
        busyAction={null}
        onScopeChange={() => undefined}
        onRefresh={() => undefined}
        onAddComment={(path, line, body) => {
          added.push({ path, line, body });
        }}
        onRemoveComment={() => undefined}
        onCommit={(msg, push) => {
          commits.push({ msg, push });
        }}
        onOpenPr={(title, body) => {
          prs.push({ title, body });
        }}
      />
    ));

    expect(screen.getByText("1 drift excluded")).toBeTruthy();
    expect(screen.getByText("Check edge case")).toBeTruthy();
    // L1: a quiet note says where notes live whenever there are any.
    expect(screen.getByTestId("local-comment-notice").textContent).toContain(
      "Notes stay on this device",
    );

    fireEvent.click(screen.getByRole("button", { name: "Comment on src/lib.rs:2" }));
    flush();
    const commentBox = screen.getByPlaceholderText(/Local note at line 2/);
    fireEvent.input(commentBox, { target: { value: "Rename helper" } });
    flush();
    fireEvent.click(screen.getByRole("button", { name: "Add" }));
    expect(added).toEqual([{ path: "src/lib.rs", line: 2, body: "Rename helper" }]);

    const msgInput = screen.getByLabelText("Commit message or PR title");
    fireEvent.input(msgInput, { target: { value: "feat: add b()" } });
    flush();
    fireEvent.click(screen.getByRole("button", { name: "Commit & Push" }));
    expect(commits).toEqual([{ msg: "feat: add b()", push: true }]);

    fireEvent.input(msgInput, { target: { value: "Add b() PR" } });
    flush();
    fireEvent.click(screen.getByRole("button", { name: "Open PR" }));
    expect(prs).toEqual([{ title: "Add b() PR", body: "" }]);
  });

  it("disables git actions in DiffPane when loading or when diff workspace mismatches active workspace (H8)", () => {
    const commits: string[] = [];
    render(() => (
      <DiffPane
        diff={{
          thread_id: "thr_1",
          workspace_id: "ws_1",
          scope: "turn",
          base_ref: "HEAD~1",
          head_ref: "HEAD",
          diff_sha256: "a".repeat(64),
          excluded_base_drift_files: [],
          truncated: false,
          files: [],
        }}
        activeThreadId="thr_2"
        activeWorkspaceId="ws_2"
        scope="turn"
        loading={false}
        comments={[]}
        busyAction={null}
        onScopeChange={() => undefined}
        onRefresh={() => undefined}
        onAddComment={() => undefined}
        onRemoveComment={() => undefined}
        onCommit={(msg) => {
          commits.push(msg);
        }}
        onOpenPr={() => undefined}
      />
    ));

    const commitBtn = screen.getByRole("button", { name: "Commit" }) as HTMLButtonElement;
    const pushBtn = screen.getByRole("button", { name: "Commit & Push" }) as HTMLButtonElement;
    const prBtn = screen.getByRole("button", { name: "Open PR" }) as HTMLButtonElement;
    expect(commitBtn.disabled).toBe(true);
    expect(pushBtn.disabled).toBe(true);
    expect(prBtn.disabled).toBe(true);
    fireEvent.click(commitBtn);
    expect(commits).toHaveLength(0);
  });

  it("disables git actions and renders stale notice in DiffPane when latest_turn_id advances (H8)", () => {
    const commits: string[] = [];
    render(() => (
      <DiffPane
        diff={{
          thread_id: "thr_1",
          workspace_id: "ws_1",
          scope: "uncommitted",
          base_ref: "HEAD~1",
          head_ref: "HEAD",
          diff_sha256: "a".repeat(64),
          excluded_base_drift_files: [],
          truncated: false,
          files: [],
        }}
        activeThreadId="thr_1"
        activeWorkspaceId="ws_1"
        activeLatestTurnId="trn_2"
        diffLatestTurnId="trn_1"
        stale={false}
        scope="uncommitted"
        loading={false}
        comments={[]}
        busyAction={null}
        onScopeChange={() => undefined}
        onRefresh={() => undefined}
        onAddComment={() => undefined}
        onRemoveComment={() => undefined}
        onCommit={(msg) => {
          commits.push(msg);
        }}
        onOpenPr={() => undefined}
      />
    ));

    expect(screen.getByTestId("diff-stale-badge").textContent).toBe("Stale");
    expect(screen.getByTestId("diff-stale-notice").textContent).toContain("stale");
    expect((screen.getByRole("button", { name: "Commit" }) as HTMLButtonElement).disabled).toBe(
      true,
    );
    expect(
      (screen.getByRole("button", { name: "Commit & Push" }) as HTMLButtonElement).disabled,
    ).toBe(true);
    expect((screen.getByRole("button", { name: "Open PR" }) as HTMLButtonElement).disabled).toBe(
      true,
    );
    fireEvent.click(screen.getByRole("button", { name: "Commit" }));
    expect(commits).toHaveLength(0);
  });

  it("filters CommandPalette items and runs selected command, and renders PtyDrawer with owning workspace (H7)", () => {
    const ran: string[] = [];
    const surfaces = createMockTerminalSurfaceHarness();
    render(() => (
      <>
        <CommandPalette
          open={true}
          items={[
            { id: "c1", group: "View", label: "Toggle Diff", onSelect: () => ran.push("diff") },
            { id: "c2", group: "Thread", label: "Switch Mode", onSelect: () => ran.push("mode") },
          ]}
          onClose={() => ran.push("close")}
        />
        <PtyDrawer
          open={true}
          session={{ ptyId: "pty_1", workspaceId: "ws_owner", workspaceName: "owner-ws" }}
          buffer={{
            ptyId: "pty_1",
            chunks: ["hello pty\n"],
            totalChars: 10,
            lastSeq: 1,
            droppedChunks: 0,
            hydrationGeneration: 0,
            closed: false,
          }}
          selectedWorkspaceId="ws_other"
          selectedWorkspaceName="other-ws"
          surfaceFactory={surfaces.factory}
          onOpenPty={() => undefined}
          onClosePty={() => undefined}
          onSendInput={() => undefined}
          onResize={() => undefined}
          onHide={() => undefined}
        />
      </>
    ));

    const search = screen.getByLabelText("Filter commands and threads");
    fireEvent.input(search, { target: { value: "Switch" } });
    flush();
    fireEvent.keyDown(search, { key: "Enter" });
    expect(ran).toEqual(["close", "mode"]);
    expect(surfaces.last().writtenText).toContain("hello pty");
    expect(screen.getByTestId("pty-workspace-label").textContent).toBe("owner-ws");
  });

  it("surfaces PTY resize/input errors cleanly and triggers reattach only on stream lag (Astra L1, M6)", () => {
    const [buffer, setBuffer] = createSignal<{
      ptyId: string;
      chunks: string[];
      totalChars: number;
      lastSeq: number;
      droppedChunks: number;
      hydrationGeneration: number;
      closed: boolean;
      error?: {
        readonly id: number;
        readonly operation: "input" | "resize" | "stream";
        readonly code: "rate_limited" | "invalid_params";
        readonly message: string;
      };
    }>({
      ptyId: "pty_1",
      chunks: ["ready\n"],
      totalChars: 6,
      lastSeq: 1,
      droppedChunks: 0,
      hydrationGeneration: 0,
      closed: false,
    });
    const reattached: string[] = [];
    const sentInputs: string[] = [];
    const surfaces = createMockTerminalSurfaceHarness();

    render(() => (
      <PtyDrawer
        open={true}
        session={{ ptyId: "pty_1", workspaceId: "ws_1", workspaceName: "main-ws" }}
        buffer={buffer()}
        selectedWorkspaceId="ws_1"
        selectedWorkspaceName="main-ws"
        surfaceFactory={surfaces.factory}
        onOpenPty={() => undefined}
        onClosePty={() => undefined}
        onSendInput={(_ptyId, data) => {
          sentInputs.push(data);
          return true;
        }}
        onResize={() => undefined}
        onReattachPty={(id) => reattached.push(id)}
        onClearError={() => setBuffer((prev) => ({ ...prev, error: undefined }))}
        onHide={() => undefined}
      />
    ));

    surfaces.last().emitData("git status\r");
    expect(sentInputs).toEqual(["git status\r"]);

    // Resize error displays banner without triggering stream reattach.
    setBuffer((prev) => ({
      ...prev,
      error: { id: 1, operation: "resize", code: "invalid_params", message: "bad size" },
    }));
    flush();
    expect(screen.getByTestId("pty-error-banner").textContent).toContain("resize:invalid_params");
    expect(reattached).toEqual([]);

    // Input error displays banner without triggering stream reattach.
    setBuffer((prev) => ({
      ...prev,
      error: { id: 2, operation: "input", code: "rate_limited", message: "buffer full" },
    }));
    flush();
    expect(screen.getByTestId("pty-error-banner").textContent).toContain("input:rate_limited");
    expect(reattached).toEqual([]);

    // Stream lag error triggers automatic reattach and surfaces Reattach action.
    setBuffer((prev) => ({
      ...prev,
      error: { id: 3, operation: "stream", code: "rate_limited", message: "output lagged" },
    }));
    flush();
    expect(reattached).toEqual(["pty_1"]);
    fireEvent.click(screen.getByRole("button", { name: "Reattach" }));
    expect(reattached).toEqual(["pty_1", "pty_1"]);
  });
});

describe("App concurrency & isolation regressions (H5, H7, H8, M8, L1)", () => {
  it("hydrates paginated transcripts, discards stale thread.get/diff.get, isolates workspace PTYs, and guards draft clears", async () => {
    vi.useFakeTimers();
    const sent: ClientFrame[] = [];
    let activeWs: {
      emitOpen: () => void;
      emitServerFrame: (frame: ServerFrame) => void;
    } | null = null;

    const ws2: Workspace = {
      ...WORKSPACE,
      id: "ws_2",
      name: "second-worktree",
      branch: "feat/ws2",
      path: "/repos/oap.worktrees/ws2",
    };
    const thr1 = makeThread("thr_1", "Thread One", { workspace_id: "ws_1", updated_at_ms: 5000 });
    const thr2 = makeThread("thr_2", "Thread Two", { workspace_id: "ws_2", updated_at_ms: 4000 });

    const store = createCockpitStore();
    const connection = new OapConnection({
      url: "ws://127.0.0.1:4173/ws",
      socketFactory: () => {
        const ws: WebSocketLike & {
          emitOpen: () => void;
          emitServerFrame: (frame: ServerFrame) => void;
        } = {
          readyState: 0,
          onopen: null,
          onmessage: null,
          onclose: null,
          onerror: null,
          send(data: string) {
            sent.push(JSON.parse(data) as ClientFrame);
          },
          close() {
            (ws as { readyState: number }).readyState = 3;
          },
          emitOpen() {
            (ws as { readyState: number }).readyState = 1;
            ws.onopen?.(new Event("open"));
          },
          emitServerFrame(frame: ServerFrame) {
            ws.onmessage?.(new MessageEvent("message", { data: JSON.stringify(frame) }));
          },
        };
        activeWs = ws;
        return ws;
      },
      onStateChange: (next) => store.setConnectionState(next),
      onSnapshot: (frame) => store.applySnapshot(frame),
      onEventBatch: (events) => store.applyEventBatch(events),
      onPtyOutput: (frame) => store.appendPtyOutput(frame),
      onPtyError: (frame) => store.recordPtyError(frame),
      onCommandOutput: (frame) => store.appendCommandOutput(frame),
    });

    const findLastRpc = (method: string) =>
      [...sent]
        .reverse()
        .find(
          (f): f is Extract<ClientFrame, { type: "rpc" }> =>
            f.type === "rpc" && f.method === method,
        );

    const surfaces = createMockTerminalSurfaceHarness();
    connection.connect();
    render(() => (
      <App store={store} connection={connection} ptySurfaceFactory={surfaces.factory} />
    ));

    activeWs!.emitOpen();
    activeWs!.emitServerFrame({
      type: "connected",
      version: "2.0.0",
      event_log_id: "log_v2",
      latest_seq: 5,
      server_time_ms: 1000,
    });
    activeWs!.emitServerFrame({
      type: "snapshot",
      event_log_id: "log_v2",
      latest_seq: 5,
      projects: [PROJECT],
      workspaces: [WORKSPACE, ws2],
      threads: [thr1, thr2],
      approvals: [],
    });
    flush();

    // H5: thread.get issued for thr_1; capture RPCs for thr_1 before switching to thr_2!
    const thr1GetRpc = findLastRpc("thread.get");
    const thr1DiffRpc = findLastRpc("diff.get");
    expect(thr1GetRpc).toBeTruthy();
    expect(thr1DiffRpc).toBeTruthy();

    // H7: Open PTY in ws_1, then switch to thr_2 (ws_2) -> PtyDrawer switches to ws_2!
    fireEvent.click(screen.getAllByRole("button", { name: "Terminal" })[0]!);
    flush();
    fireEvent.click(screen.getByRole("button", { name: "Open shell" }));
    const openWs1Pty = findLastRpc("pty.open")!;
    activeWs!.emitServerFrame({
      type: "rpc_result",
      id: openWs1Pty.id,
      result: {
        pty_id: "pty_ws1",
        workspace_id: "ws_1",
        cols: 100,
        rows: 24,
        scrollback_seq: 0,
      },
    });
    await Promise.resolve();
    flush();
    expect(screen.getByTestId("pty-workspace-label").textContent).toBe("v2-reboot");
    expect(screen.getByText("pty_ws1")).toBeTruthy();

    // Switch to thr_2 (ws_2) while thr_1's thread.get and diff.get are STILL in flight!
    fireEvent.click(document.querySelector('[data-thread-id="thr_2"]')!);
    flush();

    // H7: PtyDrawer now shows ws_2 with NO mismatched ws_1 pty_id!
    expect(screen.getByTestId("pty-workspace-label").textContent).toBe("second-worktree");
    expect(screen.queryByText("pty_ws1")).toBeNull();

    // H8: Diff cleared immediately & Commit disabled while thr_2 diff is loading!
    expect((screen.getByRole("button", { name: "Commit" }) as HTMLButtonElement).disabled).toBe(
      true,
    );

    const thr2GetRpc = findLastRpc("thread.get")!;
    const thr2DiffRpc = findLastRpc("diff.get")!;
    expect((thr2GetRpc.params as { thread_id: string }).thread_id).toBe("thr_2");

    // Late stale thr_1 diff.get and thread.get arrive AFTER switching to thr_2 -> MUST be discarded!
    activeWs!.emitServerFrame({
      type: "rpc_result",
      id: thr1DiffRpc!.id,
      result: {
        thread_id: "thr_1",
        workspace_id: "ws_1",
        scope: "turn",
        base_ref: "HEAD~1",
        head_ref: "HEAD",
        diff_sha256: "stale",
        excluded_base_drift_files: [],
        truncated: false,
        files: [
          {
            path: "stale_ws1.rs",
            status: "modified",
            insertions: 1,
            deletions: 0,
            patch: "@@ -0,0 +1,1 @@\n+stale",
            hunks: [],
          },
        ],
      },
    });
    activeWs!.emitServerFrame({
      type: "rpc_result",
      id: thr1GetRpc!.id,
      result: {
        event_log_id: "log_v2",
        latest_seq: 5,
        thread: thr1,
        workspace: WORKSPACE,
        project: PROJECT,
        approvals: [],
        has_more: false,
        events: [
          {
            seq: 1,
            event_log_id: "log_v2",
            event: {
              kind: "turn.message",
              thread_id: "thr_1",
              turn_id: "trn_1",
              item_id: "stale_msg",
              role: "user",
              content: "STALE THREAD 1 MSG",
              created_at_ms: 1000,
            },
          },
        ],
      },
    });
    await Promise.resolve();
    await Promise.resolve();
    flush();

    expect(screen.queryByText("stale_ws1.rs")).toBeNull();
    expect(store.getThreadEvents("thr_1")).toHaveLength(0);

    // Fresh thr_2 tail thread.get (newest events first, has_more: true) + fresh thr_2 diff.get land!
    expect((thr2GetRpc.params as { tail?: boolean }).tail).toBe(true);
    activeWs!.emitServerFrame({
      type: "rpc_result",
      id: thr2GetRpc.id,
      result: {
        event_log_id: "log_v2",
        latest_seq: 5,
        thread: thr2,
        workspace: ws2,
        project: PROJECT,
        approvals: [],
        oldest_seq: 3,
        newest_seq: 3,
        has_more: true,
        events: [
          {
            seq: 3,
            event_log_id: "log_v2",
            event: {
              kind: "turn.message",
              thread_id: "thr_2",
              turn_id: "trn_2",
              item_id: "p2",
              role: "assistant",
              content: "Page 2 history",
              created_at_ms: 2100,
            },
          },
        ],
      },
    });
    activeWs!.emitServerFrame({
      type: "rpc_result",
      id: thr2DiffRpc.id,
      result: {
        thread_id: "thr_2",
        workspace_id: "ws_2",
        scope: "turn",
        base_ref: "HEAD~1",
        head_ref: "HEAD",
        diff_sha256: "b".repeat(64),
        excluded_base_drift_files: [],
        truncated: false,
        files: [
          {
            path: "fresh_ws2.rs",
            status: "modified",
            insertions: 1,
            deletions: 0,
            patch: "@@ -0,0 +1,1 @@\n+fresh",
            hunks: [],
          },
        ],
      },
    });
    await Promise.resolve();
    await Promise.resolve();
    flush();

    // Clicking "Load earlier events" paginates backward using before_seq!
    fireEvent.click(screen.getByRole("button", { name: "Load earlier events" }));
    flush();
    const thr2EarlierRpc = findLastRpc("thread.get")!;
    expect((thr2EarlierRpc.params as { before_seq?: number }).before_seq).toBe(3);
    activeWs!.emitServerFrame({
      type: "rpc_result",
      id: thr2EarlierRpc.id,
      result: {
        event_log_id: "log_v2",
        latest_seq: 5,
        thread: thr2,
        workspace: ws2,
        project: PROJECT,
        approvals: [],
        oldest_seq: 2,
        newest_seq: 2,
        has_more: false,
        events: [
          {
            seq: 2,
            event_log_id: "log_v2",
            event: {
              kind: "turn.message",
              thread_id: "thr_2",
              turn_id: "trn_2",
              item_id: "p1",
              role: "user",
              content: "Page 1 history",
              created_at_ms: 2000,
            },
          },
        ],
      },
    });
    await Promise.resolve();
    await Promise.resolve();
    flush();

    expect(screen.getByText("Page 1 history")).toBeTruthy();
    expect(screen.getByText("Page 2 history")).toBeTruthy();
    expect(document.querySelector('[data-diff-path="fresh_ws2.rs"]')).toBeTruthy();
    // This turn diff names no turn, so a commit message alone must not enable Commit (P1-9).
    fireEvent.input(screen.getByLabelText("Commit message or PR title"), {
      target: { value: "feat: ws2 diff" },
    });
    flush();
    expect((screen.getByRole("button", { name: "Commit" }) as HTMLButtonElement).disabled).toBe(
      true,
    );

    // M8 + L1: Send a prompt, type a follow-up while send is in flight -> newer text is preserved,
    // and review_comment_ids is NEVER sent non-empty!
    const composer = screen.getByLabelText("Thread composer") as HTMLTextAreaElement;
    fireEvent.input(composer, { target: { value: "Ship first prompt" } });
    flush();
    fireEvent.keyDown(composer, { key: "Enter" });
    const sendRpc = findLastRpc("thread.send")!;
    expect(
      (sendRpc.params as { review_comment_ids?: string[] }).review_comment_ids,
    ).toBeUndefined();

    // User immediately types new text before send RPC resolves!
    fireEvent.input(composer, { target: { value: "Second draft while sending" } });
    flush();
    activeWs!.emitServerFrame({
      type: "rpc_result",
      id: sendRpc.id,
      result: { thread_id: "thr_2", turn_id: "trn_9", disposition: "started" },
    });
    await Promise.resolve();
    flush();
    expect(composer.value).toBe("Second draft while sending");

    // Switching back to thr_1 restores ws_1's open PTY immediately!
    fireEvent.click(document.querySelector('[data-thread-id="thr_1"]')!);
    flush();
    expect(screen.getByTestId("pty-workspace-label").textContent).toBe("v2-reboot");
    expect(screen.getByText("pty_ws1")).toBeTruthy();

    connection.dispose();
  });

  it("restores active PTY scrollback via pty.list + pty.attach on reconnect, clears closed/unavailable PTYs, and renders checkpoint.failed (M9, H6)", async () => {
    vi.useFakeTimers();
    const sent: ClientFrame[] = [];
    const sockets: Array<{
      emitOpen: () => void;
      emitServerFrame: (frame: ServerFrame) => void;
      emitClose: () => void;
    }> = [];

    const ws2: Workspace = {
      ...WORKSPACE,
      id: "ws_2",
      name: "second-worktree",
      branch: "feat/ws2",
      path: "/repos/oap.worktrees/ws2",
    };
    const thr1 = makeThread("thr_1", "Thread One", {
      workspace_id: "ws_1",
      activity_verbosity: "zen",
      updated_at_ms: 5000,
    });
    const thr2 = makeThread("thr_2", "Thread Two", {
      workspace_id: "ws_2",
      updated_at_ms: 4000,
    });

    // Simulate reload with persisted PTYs across two workspaces + one dead workspace PTY.
    writePersistedPtyMap({
      ws_1: "pty_live",
      ws_2: "pty_exited",
      ws_gone: "pty_missing",
    });

    const store = createCockpitStore();
    const connection = new OapConnection({
      url: "ws://127.0.0.1:4173/ws",
      socketFactory: () => {
        const ws: WebSocketLike & {
          emitOpen: () => void;
          emitServerFrame: (frame: ServerFrame) => void;
          emitClose: () => void;
        } = {
          readyState: 0,
          onopen: null,
          onmessage: null,
          onclose: null,
          onerror: null,
          send(data: string) {
            sent.push(JSON.parse(data) as ClientFrame);
          },
          close() {
            (ws as { readyState: number }).readyState = 3;
          },
          emitOpen() {
            (ws as { readyState: number }).readyState = 1;
            ws.onopen?.(new Event("open"));
          },
          emitServerFrame(frame: ServerFrame) {
            ws.onmessage?.(new MessageEvent("message", { data: JSON.stringify(frame) }));
          },
          emitClose() {
            (ws as { readyState: number }).readyState = 3;
            ws.onclose?.(new CloseEvent("close", { code: 1006 }));
          },
        };
        sockets.push(ws);
        return ws;
      },
      onStateChange: (next) => store.setConnectionState(next),
      onSnapshot: (frame) => store.applySnapshot(frame),
      onEventBatch: (events) => store.applyEventBatch(events),
      onPtyOutput: (frame) => store.appendPtyOutput(frame),
      onPtyError: (frame) => store.recordPtyError(frame),
      onCommandOutput: (frame) => store.appendCommandOutput(frame),
    });

    const findRpcs = (method: string) =>
      sent.filter(
        (f): f is Extract<ClientFrame, { type: "rpc" }> => f.type === "rpc" && f.method === method,
      );

    const surfaces = createMockTerminalSurfaceHarness();
    connection.connect();
    render(() => (
      <App store={store} connection={connection} ptySurfaceFactory={surfaces.factory} />
    ));

    const ws = sockets[0]!;
    ws.emitOpen();
    ws.emitServerFrame({
      type: "connected",
      version: "2.0.0",
      event_log_id: "log_m9",
      latest_seq: 1,
      server_time_ms: 1000,
    });
    ws.emitServerFrame({
      type: "snapshot",
      event_log_id: "log_m9",
      latest_seq: 1,
      projects: [PROJECT],
      workspaces: [WORKSPACE, ws2],
      threads: [thr1, thr2],
      approvals: [],
    });
    flush();

    // Connected handshake triggers pty.list automatically.
    const listRpc = findRpcs("pty.list").at(-1)!;
    expect(listRpc).toBeTruthy();
    ws.emitServerFrame({
      type: "rpc_result",
      id: listRpc.id,
      result: {
        sessions: [
          { pty_id: "pty_live", workspace_id: "ws_1", cols: 100, rows: 24, closed: false },
          {
            pty_id: "pty_exited",
            workspace_id: "ws_2",
            cols: 100,
            rows: 24,
            closed: true,
            exit_code: 0,
          },
        ],
      },
    });

    // Flush microtasks through sequential pty.attach calls for ws_1, ws_2, ws_gone.
    await Promise.resolve();
    await Promise.resolve();
    const attach1 = findRpcs("pty.attach").at(-1)!;
    expect((attach1.params as { pty_id: string }).pty_id).toBe("pty_live");
    ws.emitServerFrame({
      type: "rpc_result",
      id: attach1.id,
      result: {
        pty_id: "pty_live",
        workspace_id: "ws_1",
        scrollback: "$ cargo test\nall green\n",
        scrollback_seq: 10,
        closed: false,
      },
    });

    await Promise.resolve();
    await Promise.resolve();
    const attach2 = findRpcs("pty.attach").at(-1)!;
    expect((attach2.params as { pty_id: string }).pty_id).toBe("pty_exited");
    ws.emitServerFrame({
      type: "rpc_result",
      id: attach2.id,
      result: {
        pty_id: "pty_exited",
        workspace_id: "ws_2",
        scrollback: "shell exited cleanly\n",
        scrollback_seq: 4,
        closed: true,
        exit_code: 0,
      },
    });

    await Promise.resolve();
    await Promise.resolve();
    const attach3 = findRpcs("pty.attach").at(-1)!;
    expect((attach3.params as { pty_id: string }).pty_id).toBe("pty_missing");
    ws.emitServerFrame({
      type: "rpc_error",
      id: attach3.id,
      code: "not_found",
      message: "PTY not found",
    });

    await Promise.resolve();
    await Promise.resolve();
    flush();

    // Closed (ws_2) and unavailable (ws_gone) PTYs cleared from localStorage; live (ws_1) kept!
    expect(readPersistedPtyMap()).toEqual({ ws_1: "pty_live" });
    expect(store.state.ptyOutput["pty_exited"]?.closed).toBe(true);
    expect(store.state.ptyOutput["pty_exited"]?.exitCode).toBe(0);
    expect(store.state.ptyOutput["pty_exited"]?.chunks.join("")).toBe("shell exited cleanly\n");

    // Open terminal drawer on thr_1 (ws_1) -> hydrated scrollback + live pty_output stream works!
    fireEvent.click(screen.getAllByRole("button", { name: "Terminal" })[0]!);
    flush();
    expect(screen.getByTestId("pty-workspace-label").textContent).toBe("v2-reboot");
    expect(screen.getByText("pty_live")).toBeTruthy();
    expect(surfaces.last().writtenText).toContain("all green");

    // Duplicate/older chunks at or below scrollback_seq (10) MUST be skipped; seq 11 appends cleanly!
    ws.emitServerFrame({
      type: "pty_output",
      pty_id: "pty_live",
      seq: 9,
      data: "STALE_DUP_9\n",
    });
    ws.emitServerFrame({
      type: "pty_output",
      pty_id: "pty_live",
      seq: 10,
      data: "STALE_DUP_10\n",
    });
    ws.emitServerFrame({
      type: "pty_output",
      pty_id: "pty_live",
      seq: 11,
      data: "live follow-up line\n",
    });
    flush();
    expect(surfaces.last().writtenText).not.toContain("STALE_DUP");
    expect(surfaces.last().writtenText).toContain("live follow-up line");

    // Astra L1: `resize` pty_error surfaces explicit operation+code+message without reattaching.
    surfaces.last().emitData("echo already-ran\r");
    flush();
    ws.emitServerFrame({
      type: "pty_error",
      pty_id: "pty_live",
      operation: "resize",
      code: "invalid_params",
      message: "PTY resize rejected",
    });
    flush();
    expect(screen.getByTestId("pty-error-banner").textContent).toContain("resize:invalid_params");

    // Astra #19 + L1: async `input` pty_error surfaces explicit operation+code+message.
    surfaces.last().emitData("cargo test --release\r");
    flush();
    ws.emitServerFrame({
      type: "pty_error",
      pty_id: "pty_live",
      operation: "input",
      code: "rate_limited",
      message: "PTY input buffer full",
    });
    flush();
    expect(screen.getByTestId("pty-error-banner").textContent).toContain("input:rate_limited");
    expect(screen.getByTestId("pty-error-banner").textContent).toContain("PTY input buffer full");

    // Astra M6: `stream` lag pty_error triggers automatic pty.attach reattach!
    const attachCountBeforeLag = findRpcs("pty.attach").length;
    ws.emitServerFrame({
      type: "pty_error",
      pty_id: "pty_live",
      operation: "stream",
      code: "rate_limited",
      message: "PTY output stream lagged; reattach required",
    });
    flush();
    expect(screen.getByTestId("pty-error-banner").textContent).toContain("stream:rate_limited");
    expect(screen.getByRole("button", { name: "Reattach" })).toBeTruthy();
    expect(findRpcs("pty.attach").length).toBe(attachCountBeforeLag + 1);
    const reattachRpc = findRpcs("pty.attach").at(-1)!;
    expect(reattachRpc.params).toEqual({ pty_id: "pty_live" });
    ws.emitServerFrame({
      type: "rpc_result",
      id: reattachRpc.id,
      result: {
        pty_id: "pty_live",
        workspace_id: "ws_1",
        scrollback: "recovered full scrollback after lag\n",
        scrollback_seq: 25,
        closed: false,
      },
    });
    await Promise.resolve();
    flush();
    expect(surfaces.last().writtenText).toContain("recovered full scrollback after lag");
    expect(screen.queryByTestId("pty-error-banner")).toBeNull();

    // Closing the live shell explicitly clears ws_1 from localStorage too.
    fireEvent.click(screen.getByRole("button", { name: "Close shell" }));
    const closeRpc = findRpcs("pty.close").at(-1)!;
    ws.emitServerFrame({
      type: "rpc_result",
      id: closeRpc.id,
      result: { pty_id: "pty_live", closed: true },
    });
    await Promise.resolve();
    flush();
    expect(readPersistedPtyMap()).toEqual({});

    // H6: checkpoint.failed surfaces explicitly in ThreadView even in Zen mode.
    ws.emitServerFrame({
      type: "event",
      seq: 2,
      event_log_id: "log_m9",
      event: {
        kind: "checkpoint.failed",
        thread_id: "thr_1",
        turn_id: "trn_7",
        error_code: "internal_error",
        message: "hidden ref update rejected",
        failed_at_ms: 2500,
      },
    });
    vi.advanceTimersByTime(10);
    flush();
    expect(screen.getByText("Checkpoint failed")).toBeTruthy();
    expect(screen.getByText("hidden ref update rejected")).toBeTruthy();
    expect(screen.getByText("internal_error")).toBeTruthy();

    // Astra #13: clicking "Retry checkpoint" invokes thread.retry_checkpoint with durable command_id!
    fireEvent.click(screen.getByRole("button", { name: "Retry checkpoint" }));
    const retryRpc = findRpcs("thread.retry_checkpoint").at(-1)!;
    expect(retryRpc).toBeTruthy();
    expect(retryRpc.params).toMatchObject({
      thread_id: "thr_1",
      turn_id: "trn_7",
    });
    expect(typeof (retryRpc.params as { command_id?: string }).command_id).toBe("string");

    connection.dispose();
  });

  it("marks diff stale, disables git actions, refreshes diff.get, and rejects late older-turn diff.get when a newer turn lands (H8)", async () => {
    vi.useFakeTimers();
    const sent: ClientFrame[] = [];
    let activeWs: {
      emitOpen: () => void;
      emitServerFrame: (frame: ServerFrame) => void;
    } | null = null;

    const thr1 = makeThread("thr_1", "Turn Advance Thread", {
      workspace_id: "ws_1",
      latest_turn_id: "trn_1",
      updated_at_ms: 5000,
    });

    const store = createCockpitStore();
    const connection = new OapConnection({
      url: "ws://127.0.0.1:47319/ws",
      socketFactory: () => {
        const ws: WebSocketLike & {
          emitOpen: () => void;
          emitServerFrame: (frame: ServerFrame) => void;
        } = {
          readyState: 0,
          onopen: null,
          onmessage: null,
          onclose: null,
          onerror: null,
          send(data: string) {
            sent.push(JSON.parse(data) as ClientFrame);
          },
          close() {
            (ws as { readyState: number }).readyState = 3;
          },
          emitOpen() {
            (ws as { readyState: number }).readyState = 1;
            ws.onopen?.(new Event("open"));
          },
          emitServerFrame(frame: ServerFrame) {
            ws.onmessage?.(new MessageEvent("message", { data: JSON.stringify(frame) }));
          },
        };
        activeWs = ws;
        return ws;
      },
      onStateChange: (next) => store.setConnectionState(next),
      onSnapshot: (frame) => store.applySnapshot(frame),
      onEventBatch: (events) => store.applyEventBatch(events),
      onPtyOutput: (frame) => store.appendPtyOutput(frame),
      onPtyError: (frame) => store.recordPtyError(frame),
      onCommandOutput: (frame) => store.appendCommandOutput(frame),
    });

    const findDiffRpcs = () =>
      sent.filter(
        (f): f is Extract<ClientFrame, { type: "rpc" }> =>
          f.type === "rpc" && f.method === "diff.get" && !isGitBaseLookup(f),
      );

    const makeDiffResult = (scope: "turn" | "uncommitted", path: string, turnId?: string) => ({
      thread_id: "thr_1",
      workspace_id: "ws_1",
      scope,
      ...(turnId ? { turn_id: turnId } : {}),
      base_ref: "HEAD~1",
      head_ref: "HEAD",
      diff_sha256: "c".repeat(64),
      excluded_base_drift_files: [],
      truncated: false,
      files: [
        {
          path,
          status: "modified",
          insertions: 1,
          deletions: 0,
          patch: `@@ -0,0 +1,1 @@\n+${path}`,
          hunks: [],
        },
      ],
    });

    // Answers the lookups that say where HEAD and the branch base are.
    const answeredLookups = new Set<string | number>();
    const answerGitBase = async (): Promise<void> => {
      for (const rpc of sent) {
        if (
          rpc.type !== "rpc" ||
          rpc.method !== "diff.get" ||
          !isGitBaseLookup(rpc) ||
          answeredLookups.has(rpc.id)
        ) {
          continue;
        }
        answeredLookups.add(rpc.id);
        const { scope } = rpc.params as { scope: "uncommitted" | "branch" };
        activeWs!.emitServerFrame({
          type: "rpc_result",
          id: rpc.id,
          result: {
            ...makeDiffResult("uncommitted", "changed.rs"),
            scope,
            base_ref: scope === "branch" ? "main_sha" : "HEAD~1",
          },
        });
      }
      for (let i = 0; i < 10; i += 1) {
        await Promise.resolve();
      }
      flush();
    };

    connection.connect();
    render(() => <App store={store} connection={connection} />);

    activeWs!.emitOpen();
    activeWs!.emitServerFrame({
      type: "connected",
      version: "2.0.0",
      event_log_id: "log_h8",
      latest_seq: 1,
      server_time_ms: 1000,
    });
    activeWs!.emitServerFrame({
      type: "snapshot",
      event_log_id: "log_h8",
      latest_seq: 1,
      projects: [PROJECT],
      workspaces: [WORKSPACE],
      threads: [thr1],
      approvals: [],
    });
    flush();

    // Initial turn-scoped diff.get for trn_1 resolves -> git actions enabled!
    const diff1Rpc = findDiffRpcs().at(-1)!;
    expect(diff1Rpc.params).toMatchObject({
      thread_id: "thr_1",
      scope: "turn",
      turn_id: "trn_1",
    });
    activeWs!.emitServerFrame({
      type: "rpc_result",
      id: diff1Rpc.id,
      result: makeDiffResult("turn", "turn_v1.rs", "trn_1"),
    });
    await Promise.resolve();
    flush();

    await answerGitBase();
    expect(document.querySelector('[data-diff-path="turn_v1.rs"]')).toBeTruthy();
    expect(screen.queryByTestId("diff-stale-badge")).toBeNull();
    fireEvent.input(screen.getByLabelText("Commit message or PR title"), {
      target: { value: "feat: turn diff" },
    });
    flush();
    expect((screen.getByRole("button", { name: "Commit" }) as HTMLButtonElement).disabled).toBe(
      false,
    );
    expect(
      (screen.getByRole("button", { name: "Commit & Push" }) as HTMLButtonElement).disabled,
    ).toBe(false);
    expect((screen.getByRole("button", { name: "Open PR" }) as HTMLButtonElement).disabled).toBe(
      false,
    );

    // Newer turn trn_2 lands while viewing trn_1 diff -> marked stale, actions disabled, fresh diff.get issued!
    activeWs!.emitServerFrame({
      type: "event",
      seq: 2,
      event_log_id: "log_h8",
      event: {
        kind: "turn.started",
        thread_id: "thr_1",
        turn_id: "trn_2",
        prompt: "Second turn",
        delivery_mode: "steer",
        interaction_mode: "build",
        harness: "claude",
        started_at_ms: 6000,
      },
    });
    vi.advanceTimersByTime(10);
    flush();

    expect(screen.getByTestId("diff-stale-badge")).toBeTruthy();
    expect(screen.getByTestId("diff-stale-notice")).toBeTruthy();
    expect((screen.getByRole("button", { name: "Commit" }) as HTMLButtonElement).disabled).toBe(
      true,
    );
    expect(
      (screen.getByRole("button", { name: "Commit & Push" }) as HTMLButtonElement).disabled,
    ).toBe(true);
    expect((screen.getByRole("button", { name: "Open PR" }) as HTMLButtonElement).disabled).toBe(
      true,
    );
    const diff2Rpc = findDiffRpcs().at(-1)!;
    expect(diff2Rpc.id).not.toBe(diff1Rpc.id);
    expect(diff2Rpc.params).toMatchObject({
      thread_id: "thr_1",
      scope: "turn",
      turn_id: "trn_2",
    });

    // Turn trn_3 lands BEFORE trn_2's diff.get resolves; even if trn_2 resolves before Solid flushes
    // the new diff.get effect, the late trn_2 response MUST be rejected because latestTurnId changed!
    activeWs!.emitServerFrame({
      type: "event",
      seq: 3,
      event_log_id: "log_h8",
      event: {
        kind: "turn.started",
        thread_id: "thr_1",
        turn_id: "trn_3",
        prompt: "Third turn",
        delivery_mode: "steer",
        interaction_mode: "build",
        harness: "claude",
        started_at_ms: 7000,
      },
    });
    vi.advanceTimersByTime(10);
    activeWs!.emitServerFrame({
      type: "rpc_result",
      id: diff2Rpc.id,
      result: makeDiffResult("turn", "stale_turn_v2.rs", "trn_2"),
    });
    await Promise.resolve();
    flush();

    expect(screen.queryByText("stale_turn_v2.rs")).toBeNull();
    expect(screen.getByTestId("diff-stale-badge")).toBeTruthy();
    expect((screen.getByRole("button", { name: "Commit" }) as HTMLButtonElement).disabled).toBe(
      true,
    );

    // Fresh diff.get for trn_3 resolves -> stale clears, new diff renders, git actions re-enable!
    const diff3Rpc = findDiffRpcs().at(-1)!;
    expect(diff3Rpc.params).toMatchObject({
      thread_id: "thr_1",
      scope: "turn",
      turn_id: "trn_3",
    });
    activeWs!.emitServerFrame({
      type: "rpc_result",
      id: diff3Rpc.id,
      result: makeDiffResult("turn", "fresh_turn_v3.rs", "trn_3"),
    });
    await Promise.resolve();
    flush();

    await answerGitBase();
    expect(document.querySelector('[data-diff-path="fresh_turn_v3.rs"]')).toBeTruthy();
    expect(screen.queryByTestId("diff-stale-badge")).toBeNull();
    expect((screen.getByRole("button", { name: "Commit" }) as HTMLButtonElement).disabled).toBe(
      false,
    );
    expect(
      (screen.getByRole("button", { name: "Commit & Push" }) as HTMLButtonElement).disabled,
    ).toBe(false);
    expect((screen.getByRole("button", { name: "Open PR" }) as HTMLButtonElement).disabled).toBe(
      false,
    );

    // Switch to `uncommitted` scope, load it, then land trn_4 -> must also mark stale & refresh!
    fireEvent.click(screen.getByRole("button", { name: "Uncommitted" }));
    flush();
    const uncomm3Rpc = findDiffRpcs().at(-1)!;
    expect(uncomm3Rpc.params).toMatchObject({ thread_id: "thr_1", scope: "uncommitted" });
    activeWs!.emitServerFrame({
      type: "rpc_result",
      id: uncomm3Rpc.id,
      result: makeDiffResult("uncommitted", "uncommitted_v3.rs"),
    });
    await Promise.resolve();
    flush();
    expect(document.querySelector('[data-diff-path="uncommitted_v3.rs"]')).toBeTruthy();
    expect((screen.getByRole("button", { name: "Commit" }) as HTMLButtonElement).disabled).toBe(
      false,
    );

    activeWs!.emitServerFrame({
      type: "event",
      seq: 4,
      event_log_id: "log_h8",
      event: {
        kind: "turn.started",
        thread_id: "thr_1",
        turn_id: "trn_4",
        prompt: "Fourth turn while viewing uncommitted diff",
        delivery_mode: "steer",
        interaction_mode: "build",
        harness: "claude",
        started_at_ms: 8000,
      },
    });
    vi.advanceTimersByTime(10);
    flush();

    expect(screen.getByTestId("diff-stale-badge")).toBeTruthy();
    expect((screen.getByRole("button", { name: "Commit" }) as HTMLButtonElement).disabled).toBe(
      true,
    );
    expect(
      (screen.getByRole("button", { name: "Commit & Push" }) as HTMLButtonElement).disabled,
    ).toBe(true);
    expect((screen.getByRole("button", { name: "Open PR" }) as HTMLButtonElement).disabled).toBe(
      true,
    );

    const uncomm4Rpc = findDiffRpcs().at(-1)!;
    expect(uncomm4Rpc.id).not.toBe(uncomm3Rpc.id);
    expect(uncomm4Rpc.params).toMatchObject({ thread_id: "thr_1", scope: "uncommitted" });
    activeWs!.emitServerFrame({
      type: "rpc_result",
      id: uncomm4Rpc.id,
      result: makeDiffResult("uncommitted", "uncommitted_v4.rs"),
    });
    await Promise.resolve();
    flush();

    expect(document.querySelector('[data-diff-path="uncommitted_v4.rs"]')).toBeTruthy();
    expect(screen.queryByTestId("diff-stale-badge")).toBeNull();
    expect((screen.getByRole("button", { name: "Commit" }) as HTMLButtonElement).disabled).toBe(
      false,
    );

    connection.dispose();
  });

  it("hydrates newest tail events first, loads earlier history via before_seq without dropping live tail, and surfaces capability invalid_params without clearing draft (Astra #14, #17, M1)", async () => {
    vi.useFakeTimers();
    const sent: ClientFrame[] = [];
    let activeWs: {
      emitOpen: () => void;
      emitServerFrame: (frame: ServerFrame) => void;
    } | null = null;

    const thrDeep = makeThread("thr_deep", "3000-event thread", {
      workspace_id: "ws_1",
      harness: "claude",
      latest_turn_id: "trn_300",
      updated_at_ms: 9000,
    });

    const store = createCockpitStore();
    const connection = new OapConnection({
      url: "ws://127.0.0.1:47319/ws",
      socketFactory: () => {
        const ws: WebSocketLike & {
          emitOpen: () => void;
          emitServerFrame: (frame: ServerFrame) => void;
        } = {
          readyState: 0,
          onopen: null,
          onmessage: null,
          onclose: null,
          onerror: null,
          send(data: string) {
            sent.push(JSON.parse(data) as ClientFrame);
          },
          close() {
            (ws as { readyState: number }).readyState = 3;
          },
          emitOpen() {
            (ws as { readyState: number }).readyState = 1;
            ws.onopen?.(new Event("open"));
          },
          emitServerFrame(frame: ServerFrame) {
            ws.onmessage?.(new MessageEvent("message", { data: JSON.stringify(frame) }));
          },
        };
        activeWs = ws;
        return ws;
      },
      onStateChange: (next) => store.setConnectionState(next),
      onSnapshot: (frame) => store.applySnapshot(frame),
      onEventBatch: (events) => store.applyEventBatch(events),
      onPtyOutput: (frame) => store.appendPtyOutput(frame),
      onPtyError: (frame) => store.recordPtyError(frame),
      onCommandOutput: (frame) => store.appendCommandOutput(frame),
    });

    const findRpcs = (method: string) =>
      sent.filter(
        (f): f is Extract<ClientFrame, { type: "rpc" }> => f.type === "rpc" && f.method === method,
      );

    connection.connect();
    render(() => <App store={store} connection={connection} />);

    activeWs!.emitOpen();
    activeWs!.emitServerFrame({
      type: "connected",
      version: "2.0.0",
      event_log_id: "log_deep",
      latest_seq: 3000,
      server_time_ms: 1000,
    });
    activeWs!.emitServerFrame({
      type: "snapshot",
      event_log_id: "log_deep",
      latest_seq: 3000,
      projects: [PROJECT],
      workspaces: [WORKSPACE],
      threads: [thrDeep],
      approvals: [],
    });
    flush();

    // Initial hydration MUST request tail: true (no after_seq / before_seq).
    const tailRpc = findRpcs("thread.get").at(-1)!;
    expect(tailRpc.params).toEqual({ thread_id: "thr_deep", tail: true, limit: 200 });

    activeWs!.emitServerFrame({
      type: "rpc_result",
      id: tailRpc.id,
      result: {
        event_log_id: "log_deep",
        latest_seq: 3000,
        thread: thrDeep,
        workspace: WORKSPACE,
        project: PROJECT,
        approvals: [],
        oldest_seq: 2801,
        newest_seq: 3000,
        has_more: true,
        events: [
          {
            seq: 2801,
            event_log_id: "log_deep",
            event: {
              kind: "turn.message",
              thread_id: "thr_deep",
              turn_id: "trn_280",
              item_id: "m_2801",
              role: "user",
              content: "Tail boundary prompt 2801",
              created_at_ms: 28010,
            },
          },
          {
            seq: 3000,
            event_log_id: "log_deep",
            event: {
              kind: "turn.message",
              thread_id: "thr_deep",
              turn_id: "trn_300",
              item_id: "m_3000",
              role: "assistant",
              content: "Newest tail answer 3000",
              created_at_ms: 30000,
            },
          },
        ],
      },
    });
    await Promise.resolve();
    flush();

    // Live event arrives at seq 3001.
    activeWs!.emitServerFrame({
      type: "event",
      seq: 3001,
      event_log_id: "log_deep",
      event: {
        kind: "turn.message",
        thread_id: "thr_deep",
        turn_id: "trn_301",
        item_id: "m_3001",
        role: "assistant",
        content: "Live stream event 3001",
        created_at_ms: 30010,
      },
    });
    vi.advanceTimersByTime(10);
    flush();

    expect(screen.getByText("Newest tail answer 3000")).toBeTruthy();
    expect(screen.getByText("Live stream event 3001")).toBeTruthy();

    // Clicking "Load earlier events" fetches strictly before_seq: 2801 without losing live seq 3001.
    fireEvent.click(screen.getByRole("button", { name: "Load earlier events" }));
    flush();
    const earlierRpc = findRpcs("thread.get").at(-1)!;
    expect(earlierRpc.params).toEqual({
      thread_id: "thr_deep",
      before_seq: 2801,
      limit: 200,
    });
    activeWs!.emitServerFrame({
      type: "rpc_result",
      id: earlierRpc.id,
      result: {
        event_log_id: "log_deep",
        latest_seq: 3001,
        thread: thrDeep,
        workspace: WORKSPACE,
        project: PROJECT,
        approvals: [],
        oldest_seq: 2601,
        newest_seq: 2800,
        has_more: false,
        events: [
          {
            seq: 2601,
            event_log_id: "log_deep",
            event: {
              kind: "turn.message",
              thread_id: "thr_deep",
              turn_id: "trn_260",
              item_id: "m_2601",
              role: "user",
              content: "Earlier history 2601",
              created_at_ms: 26010,
            },
          },
        ],
      },
    });
    await Promise.resolve();
    flush();

    expect(screen.getByText("Earlier history 2601")).toBeTruthy();
    expect(screen.getByText("Newest tail answer 3000")).toBeTruthy();
    expect(screen.getByText("Live stream event 3001")).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Load earlier events" })).toBeNull();
    expect(store.getThreadEvents("thr_deep").map((e) => e.seq)).toEqual([2601, 2801, 3000, 3001]);

    // Astra #17 & M1: invalid_params capability rejection surfaces clearly without clearing draft!
    const composer = screen.getByLabelText("Thread composer") as HTMLTextAreaElement;
    fireEvent.input(composer, { target: { value: "Steer mid-turn prompt" } });
    flush();
    fireEvent.keyDown(composer, { key: "Enter" });
    const sendRpc = findRpcs("thread.send").at(-1)!;
    activeWs!.emitServerFrame({
      type: "rpc_error",
      id: sendRpc.id,
      code: "invalid_params",
      message: "claude does not support mid-turn steering; use queue delivery",
    });
    await Promise.resolve();
    await Promise.resolve();
    flush();

    expect(screen.getByRole("alert").textContent).toContain(
      "claude does not support mid-turn steering; use queue delivery",
    );
    expect(composer.value).toBe("Steer mid-turn prompt");

    // Capability rejection on toggling Plan mode surfaces error cleanly and preserves composer draft.
    fireEvent.click(screen.getByRole("button", { name: /Mode: (Build|Plan)/i }));
    const triageRpc = findRpcs("thread.set_triage").at(-1)!;
    activeWs!.emitServerFrame({
      type: "rpc_error",
      id: triageRpc.id,
      code: "invalid_params",
      message: "codex does not support plan interaction mode",
    });
    await Promise.resolve();
    await Promise.resolve();
    flush();

    expect(screen.getByRole("alert").textContent).toContain(
      "codex does not support plan interaction mode",
    );
    expect(composer.value).toBe("Steer mid-turn prompt");

    // Capability rejection on promoting a queued item (`thread.steer`) surfaces error cleanly too.
    activeWs!.emitServerFrame({
      type: "event",
      seq: 3002,
      event_log_id: "log_deep",
      event: {
        kind: "turn.queued",
        thread_id: "thr_deep",
        queue_item_id: "q_1",
        prompt: "Queued follow-up",
        delivery_mode: "queue",
        position: 0,
        created_at_ms: 30020,
      },
    });
    vi.advanceTimersByTime(10);
    flush();
    fireEvent.click(screen.getByRole("button", { name: "Steer now" }));
    const steerRpc = findRpcs("thread.steer").at(-1)!;
    activeWs!.emitServerFrame({
      type: "rpc_error",
      id: steerRpc.id,
      code: "invalid_params",
      message: "claude does not support steer",
    });
    await Promise.resolve();
    await Promise.resolve();
    flush();

    expect(screen.getByRole("alert").textContent).toContain("claude does not support steer");
    expect(composer.value).toBe("Steer mid-turn prompt");

    connection.dispose();
  });

  it("marks diff stale and refreshes on turn.completed, checkpoint.captured, and checkpoint.failed for the same turn (Astra H8)", async () => {
    vi.useFakeTimers();
    const sent: ClientFrame[] = [];
    let activeWs: {
      emitOpen: () => void;
      emitServerFrame: (frame: ServerFrame) => void;
    } | null = null;

    const thr1 = makeThread("thr_1", "Turn Lifecycle Diff Thread", {
      workspace_id: "ws_1",
      status: "working",
      latest_turn_id: "trn_1",
      updated_at_ms: 5000,
    });

    const store = createCockpitStore();
    const connection = new OapConnection({
      url: "ws://127.0.0.1:47319/ws",
      socketFactory: () => {
        const ws: WebSocketLike & {
          emitOpen: () => void;
          emitServerFrame: (frame: ServerFrame) => void;
        } = {
          readyState: 0,
          onopen: null,
          onmessage: null,
          onclose: null,
          onerror: null,
          send(data: string) {
            sent.push(JSON.parse(data) as ClientFrame);
          },
          close() {
            (ws as { readyState: number }).readyState = 3;
          },
          emitOpen() {
            (ws as { readyState: number }).readyState = 1;
            ws.onopen?.(new Event("open"));
          },
          emitServerFrame(frame: ServerFrame) {
            ws.onmessage?.(new MessageEvent("message", { data: JSON.stringify(frame) }));
          },
        };
        activeWs = ws;
        return ws;
      },
      onStateChange: (next) => store.setConnectionState(next),
      onSnapshot: (frame) => store.applySnapshot(frame),
      onEventBatch: (events) => store.applyEventBatch(events),
      onPtyOutput: (frame) => store.appendPtyOutput(frame),
      onPtyError: (frame) => store.recordPtyError(frame),
      onCommandOutput: (frame) => store.appendCommandOutput(frame),
    });

    const findDiffRpcs = () =>
      sent.filter(
        (f): f is Extract<ClientFrame, { type: "rpc" }> =>
          f.type === "rpc" && f.method === "diff.get" && !isGitBaseLookup(f),
      );

    const makeDiff = (scope: "turn" | "uncommitted", path: string, turnId?: string) => ({
      thread_id: "thr_1",
      workspace_id: "ws_1",
      scope,
      ...(turnId ? { turn_id: turnId } : {}),
      base_ref: "HEAD~1",
      head_ref: "HEAD",
      diff_sha256: "c".repeat(64),
      excluded_base_drift_files: [],
      truncated: false,
      files: [
        {
          path,
          status: "modified",
          insertions: 1,
          deletions: 0,
          patch: `@@ -0,0 +1,1 @@\n+${path}`,
          hunks: [],
        },
      ],
    });

    // Answers the lookups that say where HEAD and the branch base are.
    const answeredLookups = new Set<string | number>();
    const answerGitBase = async (): Promise<void> => {
      for (const rpc of sent) {
        if (
          rpc.type !== "rpc" ||
          rpc.method !== "diff.get" ||
          !isGitBaseLookup(rpc) ||
          answeredLookups.has(rpc.id)
        ) {
          continue;
        }
        answeredLookups.add(rpc.id);
        const { scope } = rpc.params as { scope: "uncommitted" | "branch" };
        activeWs!.emitServerFrame({
          type: "rpc_result",
          id: rpc.id,
          result: {
            ...makeDiff("uncommitted", "changed.rs"),
            scope,
            base_ref: scope === "branch" ? "main_sha" : "HEAD~1",
          },
        });
      }
      for (let i = 0; i < 10; i += 1) {
        await Promise.resolve();
      }
      flush();
    };

    connection.connect();
    render(() => <App store={store} connection={connection} />);

    activeWs!.emitOpen();
    activeWs!.emitServerFrame({
      type: "connected",
      version: "2.0.0",
      event_log_id: "log_r3_h8",
      latest_seq: 1,
      server_time_ms: 1000,
    });
    activeWs!.emitServerFrame({
      type: "snapshot",
      event_log_id: "log_r3_h8",
      latest_seq: 1,
      projects: [PROJECT],
      workspaces: [WORKSPACE],
      threads: [thr1],
      approvals: [],
    });
    flush();

    // Diff fetched when trn_1 starts resolves -> enabled.
    const diffStart = findDiffRpcs().at(-1)!;
    activeWs!.emitServerFrame({
      type: "rpc_result",
      id: diffStart.id,
      result: makeDiff("turn", "mid_turn.rs", "trn_1"),
    });
    await Promise.resolve();
    flush();
    await answerGitBase();
    expect(document.querySelector('[data-diff-path="mid_turn.rs"]')).toBeTruthy();
    fireEvent.input(screen.getByLabelText("Commit message or PR title"), {
      target: { value: "feat: checkpoint diff" },
    });
    flush();
    expect((screen.getByRole("button", { name: "Commit" }) as HTMLButtonElement).disabled).toBe(
      false,
    );

    // turn.completed arrives for the SAME turn_id (trn_1) -> MUST mark stale, disable git actions, and refresh!
    activeWs!.emitServerFrame({
      type: "event",
      seq: 2,
      event_log_id: "log_r3_h8",
      event: {
        kind: "turn.completed",
        thread_id: "thr_1",
        turn_id: "trn_1",
        status: "succeeded",
        quiet: false,
        duration_ms: 900,
        completed_at_ms: 6000,
      },
    });
    vi.advanceTimersByTime(10);
    flush();

    expect(screen.getByTestId("diff-stale-badge")).toBeTruthy();
    expect((screen.getByRole("button", { name: "Commit" }) as HTMLButtonElement).disabled).toBe(
      true,
    );
    expect(
      (screen.getByRole("button", { name: "Commit & Push" }) as HTMLButtonElement).disabled,
    ).toBe(true);
    expect((screen.getByRole("button", { name: "Open PR" }) as HTMLButtonElement).disabled).toBe(
      true,
    );
    const diffAfterComplete = findDiffRpcs().at(-1)!;
    expect(diffAfterComplete.id).not.toBe(diffStart.id);

    // Before diffAfterComplete resolves, checkpoint.captured arrives for trn_1 -> late pre-checkpoint
    // response MUST be ignored and a post-checkpoint diff.get MUST be requested!
    activeWs!.emitServerFrame({
      type: "event",
      seq: 3,
      event_log_id: "log_r3_h8",
      event: {
        kind: "checkpoint.captured",
        thread_id: "thr_1",
        turn_id: "trn_1",
        git_ref: "refs/oap/checkpoints/thr_1/trn_1",
        diff_sha256: "d".repeat(64),
        files_changed: 1,
        insertions: 1,
        deletions: 0,
        excluded_base_drift_files: [],
        captured_at_ms: 6500,
      },
    });
    vi.advanceTimersByTime(10);
    activeWs!.emitServerFrame({
      type: "rpc_result",
      id: diffAfterComplete.id,
      result: makeDiff("turn", "pre_checkpoint_stale.rs", "trn_1"),
    });
    await Promise.resolve();
    flush();

    expect(screen.queryByText("pre_checkpoint_stale.rs")).toBeNull();
    expect(screen.getByTestId("diff-stale-badge")).toBeTruthy();
    expect((screen.getByRole("button", { name: "Commit" }) as HTMLButtonElement).disabled).toBe(
      true,
    );

    const diffAfterCkpt = findDiffRpcs().at(-1)!;
    expect(diffAfterCkpt.id).not.toBe(diffAfterComplete.id);
    activeWs!.emitServerFrame({
      type: "rpc_result",
      id: diffAfterCkpt.id,
      result: makeDiff("turn", "post_checkpoint.rs", "trn_1"),
    });
    await Promise.resolve();
    flush();

    await answerGitBase();
    expect(document.querySelector('[data-diff-path="post_checkpoint.rs"]')).toBeTruthy();
    expect(screen.queryByTestId("diff-stale-badge")).toBeNull();
    expect((screen.getByRole("button", { name: "Commit" }) as HTMLButtonElement).disabled).toBe(
      false,
    );

    // Switch to uncommitted scope, then checkpoint.failed arrives -> MUST also mark stale & refresh!
    fireEvent.click(screen.getByRole("button", { name: "Uncommitted" }));
    flush();
    const diffUncomm1 = findDiffRpcs().at(-1)!;
    activeWs!.emitServerFrame({
      type: "rpc_result",
      id: diffUncomm1.id,
      result: makeDiff("uncommitted", "uncomm_before_fail.rs"),
    });
    await Promise.resolve();
    flush();
    expect((screen.getByRole("button", { name: "Commit" }) as HTMLButtonElement).disabled).toBe(
      false,
    );

    activeWs!.emitServerFrame({
      type: "event",
      seq: 4,
      event_log_id: "log_r3_h8",
      event: {
        kind: "checkpoint.failed",
        thread_id: "thr_1",
        turn_id: "trn_1",
        error_code: "internal_error",
        message: "checkpoint write failed",
        failed_at_ms: 7000,
      },
    });
    vi.advanceTimersByTime(10);
    flush();

    expect(screen.getByTestId("diff-stale-badge")).toBeTruthy();
    expect((screen.getByRole("button", { name: "Commit" }) as HTMLButtonElement).disabled).toBe(
      true,
    );
    const diffUncomm2 = findDiffRpcs().at(-1)!;
    expect(diffUncomm2.id).not.toBe(diffUncomm1.id);
    activeWs!.emitServerFrame({
      type: "rpc_result",
      id: diffUncomm2.id,
      result: makeDiff("uncommitted", "uncomm_after_fail.rs"),
    });
    await Promise.resolve();
    flush();

    expect(document.querySelector('[data-diff-path="uncomm_after_fail.rs"]')).toBeTruthy();
    expect(screen.queryByTestId("diff-stale-badge")).toBeNull();
    expect((screen.getByRole("button", { name: "Commit" }) as HTMLButtonElement).disabled).toBe(
      false,
    );

    connection.dispose();
  });

  it("discards stale in-flight loadEarlierEvents response after same-epoch >2,000-event snapshot tail replacement (Astra #9 / M4)", async () => {
    vi.useFakeTimers();
    const sent: ClientFrame[] = [];
    let activeWs: {
      emitOpen: () => void;
      emitServerFrame: (frame: ServerFrame) => void;
    } | null = null;

    const thr1 = makeThread("thr_gap", "Gap Race Thread", {
      workspace_id: "ws_1",
      latest_turn_id: "trn_1",
      updated_at_ms: 5000,
    });

    const store = createCockpitStore();
    const connection = new OapConnection({
      url: "ws://127.0.0.1:47319/ws",
      socketFactory: () => {
        const ws: WebSocketLike & {
          emitOpen: () => void;
          emitServerFrame: (frame: ServerFrame) => void;
        } = {
          readyState: 0,
          onopen: null,
          onmessage: null,
          onclose: null,
          onerror: null,
          send(data: string) {
            sent.push(JSON.parse(data) as ClientFrame);
          },
          close() {
            (ws as { readyState: number }).readyState = 3;
          },
          emitOpen() {
            (ws as { readyState: number }).readyState = 1;
            ws.onopen?.(new Event("open"));
          },
          emitServerFrame(frame: ServerFrame) {
            ws.onmessage?.(new MessageEvent("message", { data: JSON.stringify(frame) }));
          },
        };
        activeWs = ws;
        return ws;
      },
      onStateChange: (next) => store.setConnectionState(next),
      onSnapshot: (frame) => store.applySnapshot(frame),
      onEventBatch: (events) => store.applyEventBatch(events),
      onPtyOutput: (frame) => store.appendPtyOutput(frame),
      onPtyError: (frame) => store.recordPtyError(frame),
      onCommandOutput: (frame) => store.appendCommandOutput(frame),
    });

    const findThreadGets = () =>
      sent.filter(
        (f): f is Extract<ClientFrame, { type: "rpc" }> =>
          f.type === "rpc" && f.method === "thread.get",
      );

    const makeMsg = (seq: number, content: string) => ({
      seq,
      event_log_id: "log_r4_gap",
      event: {
        kind: "turn.message" as const,
        thread_id: "thr_gap",
        turn_id: `trn_${seq}`,
        item_id: `item_${seq}`,
        role: "assistant" as const,
        content,
        created_at_ms: seq * 10,
      },
    });

    const surfaces = createMockTerminalSurfaceHarness();
    connection.connect();
    render(() => (
      <App store={store} connection={connection} ptySurfaceFactory={surfaces.factory} />
    ));

    activeWs!.emitOpen();
    activeWs!.emitServerFrame({
      type: "connected",
      version: "2.0.0",
      event_log_id: "log_r4_gap",
      latest_seq: 60,
      server_time_ms: 1000,
    });
    activeWs!.emitServerFrame({
      type: "snapshot",
      event_log_id: "log_r4_gap",
      latest_seq: 60,
      projects: [PROJECT],
      workspaces: [WORKSPACE],
      threads: [thr1],
      approvals: [],
    });
    flush();

    // 1. Initial tail hydration loads [50, 60] with has_more: true.
    const tail1Rpc = findThreadGets().at(-1)!;
    activeWs!.emitServerFrame({
      type: "rpc_result",
      id: tail1Rpc.id,
      result: {
        event_log_id: "log_r4_gap",
        latest_seq: 60,
        thread: thr1,
        workspace: WORKSPACE,
        project: PROJECT,
        approvals: [],
        oldest_seq: 50,
        newest_seq: 60,
        has_more: true,
        events: [makeMsg(50, "Pre-gap 50"), makeMsg(60, "Pre-gap 60")],
      },
    });
    await Promise.resolve();
    flush();

    // 2. User triggers loadEarlierEvents against pre-gap cursor before_seq: 50 (kept in-flight!).
    fireEvent.click(screen.getByRole("button", { name: "Load earlier events" }));
    flush();
    const staleEarlierRpc = findThreadGets().at(-1)!;
    expect(staleEarlierRpc.params).toEqual({
      thread_id: "thr_gap",
      before_seq: 50,
      limit: 200,
    });

    // 3. Same-epoch snapshot with >2,000-event gap arrives -> hydrateThread starts & replaces tail!
    activeWs!.emitServerFrame({
      type: "snapshot",
      event_log_id: "log_r4_gap",
      latest_seq: 2520,
      projects: [PROJECT],
      workspaces: [WORKSPACE],
      threads: [{ ...thr1, turn_count: 50 }],
      approvals: [],
    });
    flush();

    const tail2Rpc = findThreadGets().at(-1)!;
    expect(tail2Rpc.params).toEqual({ thread_id: "thr_gap", tail: true, limit: 200 });
    activeWs!.emitServerFrame({
      type: "rpc_result",
      id: tail2Rpc.id,
      result: {
        event_log_id: "log_r4_gap",
        latest_seq: 2520,
        thread: { ...thr1, turn_count: 50 },
        workspace: WORKSPACE,
        project: PROJECT,
        approvals: [],
        oldest_seq: 2321,
        newest_seq: 2520,
        has_more: true,
        events: [makeMsg(2321, "Post-gap 2321"), makeMsg(2520, "Post-gap 2520")],
      },
    });
    await Promise.resolve();
    flush();

    expect(store.getThreadEvents("thr_gap").map((e) => e.seq)).toEqual([2321, 2520]);

    // 4. Stale in-flight loadEarlierEvents (before_seq: 50) resolves late -> MUST be discarded!
    activeWs!.emitServerFrame({
      type: "rpc_result",
      id: staleEarlierRpc.id,
      result: {
        event_log_id: "log_r4_gap",
        latest_seq: 60,
        thread: thr1,
        workspace: WORKSPACE,
        project: PROJECT,
        approvals: [],
        oldest_seq: 10,
        newest_seq: 49,
        has_more: false,
        events: [makeMsg(10, "STALE_PRE_GAP_10"), makeMsg(49, "STALE_PRE_GAP_49")],
      },
    });
    await Promise.resolve();
    await Promise.resolve();
    flush();

    expect(screen.queryByText("STALE_PRE_GAP_10")).toBeNull();
    expect(screen.queryByText("STALE_PRE_GAP_49")).toBeNull();
    expect(store.getThreadEvents("thr_gap").map((e) => e.seq)).toEqual([2321, 2520]);
    expect(store.getThreadHistory("thr_gap")).toEqual({
      oldestSeq: 2321,
      newestSeq: 2520,
      hasMore: true,
      loadingEarlier: false,
    });

    // 5. Clicking "Load earlier events" now paginates cleanly from contiguous cursor before_seq: 2321!
    fireEvent.click(screen.getByRole("button", { name: "Load earlier events" }));
    flush();
    const freshEarlierRpc = findThreadGets().at(-1)!;
    expect(freshEarlierRpc.params).toEqual({
      thread_id: "thr_gap",
      before_seq: 2321,
      limit: 200,
    });

    // Astra #10: replayed pty.open with scrollback + closed + exit_code hydrates full scrollback,
    // shows Exited status, skips duplicate seq <= scrollback_seq, and clears persisted active PTY!
    writePersistedPtyMap({ ws_1: "pty_old" });
    fireEvent.click(screen.getAllByRole("button", { name: "Terminal" })[0]!);
    flush();
    fireEvent.click(screen.getByRole("button", { name: "Open shell" }));
    const openReplayRpc = sent
      .filter(
        (f): f is Extract<ClientFrame, { type: "rpc" }> =>
          f.type === "rpc" && f.method === "pty.open",
      )
      .at(-1)!;
    activeWs!.emitServerFrame({
      type: "rpc_result",
      id: openReplayRpc.id,
      result: {
        pty_id: "pty_replay",
        workspace_id: "ws_1",
        cols: 100,
        rows: 24,
        scrollback_seq: 12,
        scrollback: "$ echo replayed\nreplayed output line\n",
        closed: true,
        exit_code: 42,
      },
    });
    await Promise.resolve();
    flush();

    expect(surfaces.last().writtenText).toContain("replayed output line");
    expect(screen.getByText("Exited (42)")).toBeTruthy();
    expect(store.state.ptyOutput["pty_replay"]?.lastSeq).toBe(12);
    expect(store.state.ptyOutput["pty_replay"]?.closed).toBe(true);
    expect(store.state.ptyOutput["pty_replay"]?.exitCode).toBe(42);
    expect(readPersistedPtyMap()).toEqual({});

    connection.dispose();
  });

  it("reveals archived threads in WorkspaceRail without nested buttons and unarchives cleanly", () => {
    const selected: string[] = [];
    const unarchived: string[] = [];
    const [threads, setThreads] = createSignal([
      makeThread("thr_live", "Active thread"),
      makeThread("thr_arch", "Archived thread", { archived: true, section: "archived" }),
    ]);

    render(() => (
      <WorkspaceRail
        projects={[PROJECT]}
        workspaces={[WORKSPACE]}
        threads={threads()}
        approvals={[]}
        selectedThreadId="thr_live"
        onSelectThread={(id) => selected.push(id)}
        onUnarchiveThread={(id) => {
          unarchived.push(id);
          setThreads((prev) =>
            prev.map((t) =>
              t.id === id ? { ...t, archived: false, section: "active" as const } : t,
            ),
          );
        }}
      />
    ));
    flush();

    const toggle = screen.getByTestId("rail-archived-count");
    expect(toggle.textContent).toContain("1 archived hidden");
    expect(toggle.getAttribute("aria-expanded")).toBe("false");
    expect(screen.queryByTestId("rail-archived-list")).toBeNull();

    fireEvent.click(toggle);
    flush();
    expect(toggle.getAttribute("aria-expanded")).toBe("true");
    const list = screen.getByTestId("rail-archived-list");
    expect(list.querySelectorAll("button button")).toHaveLength(0);

    fireEvent.click(screen.getByRole("button", { name: "Archived thread" }));
    expect(selected).toEqual(["thr_arch"]);

    fireEvent.click(screen.getByRole("button", { name: "Unarchive Archived thread" }));
    flush();
    expect(unarchived).toEqual(["thr_arch"]);
    expect(screen.queryByTestId("rail-archived-count")).toBeNull();
  });
});
