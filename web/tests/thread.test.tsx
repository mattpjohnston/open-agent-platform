import { cleanup, fireEvent, render, screen } from "@solidjs/testing-library";
import { createSignal, flush } from "solid-js";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ApprovalCard } from "../src/components/ApprovalCard";
import { ThreadComposer } from "../src/components/ThreadComposer";
import { ThreadView } from "../src/components/ThreadView";
import type {
  ActivityVerbosity,
  ApprovalDecision,
  ApprovalRequest,
  InteractionMode,
  QueuedTurn,
  SequencedEvent,
  Thread,
  Workspace,
} from "../src/generated/protocol";
import { EMPTY_THREAD_DRAFT, type ThreadDraft } from "../src/runtime/drafts";

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  vi.useRealTimers();
});

const WORKSPACE: Workspace = {
  id: "ws_1",
  project_id: "proj_1",
  name: "v2",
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

function makeScrollContainerMetrics(
  el: HTMLElement,
  initial: { scrollHeight: number; clientHeight: number; scrollTop?: number },
): { setScrollHeight: (h: number) => void } {
  let height = initial.scrollHeight;
  let top = initial.scrollTop ?? 0;
  Object.defineProperty(el, "scrollHeight", {
    configurable: true,
    get: () => height,
  });
  Object.defineProperty(el, "clientHeight", {
    configurable: true,
    get: () => initial.clientHeight,
  });
  Object.defineProperty(el, "scrollTop", {
    configurable: true,
    get: () => top,
    set: (v: number) => {
      top = v;
    },
  });
  return {
    setScrollHeight: (h: number) => {
      height = h;
    },
  };
}

describe("ThreadView transcript rendering, scroll persistence, tail-follow & mount budget", () => {
  it("renders turn.started.prompt in all 4 verbosity modes without duplicates (P0-01)", () => {
    const [verbosity, setVerbosity] = createSignal<ActivityVerbosity>("all");
    const events: SequencedEvent[] = [
      {
        seq: 1,
        event_log_id: "log_1",
        event: {
          kind: "turn.started",
          thread_id: "thr_1",
          turn_id: "trn_1",
          prompt: "Investigate flaky scroll",
          delivery_mode: "steer",
          interaction_mode: "build",
          harness: "claude",
          started_at_ms: 1_700_000_000_000,
        },
      },
      {
        seq: 2,
        event_log_id: "log_1",
        event: {
          kind: "turn.message",
          thread_id: "thr_1",
          turn_id: "trn_1",
          item_id: "u_dup",
          role: "user",
          content: "Investigate flaky scroll",
          created_at_ms: 1_700_000_000_050,
        },
      },
      {
        seq: 3,
        event_log_id: "log_1",
        event: {
          kind: "turn.message",
          thread_id: "thr_1",
          turn_id: "trn_1",
          item_id: "a_1",
          role: "assistant",
          content: "Done investigating.",
          created_at_ms: 1_700_000_001_000,
        },
      },
    ];

    render(() => (
      <ThreadView
        thread={makeThread("thr_1", "Scroll audit", { activity_verbosity: verbosity() })}
        workspace={WORKSPACE}
        events={events}
        approvals={[]}
        commandOutput={undefined}
        draft={EMPTY_THREAD_DRAFT}
        approvalRedirectNotice={null}
        onDismissRedirectNotice={() => undefined}
        onDraftChange={() => undefined}
        onSend={() => undefined}
        onInterrupt={() => undefined}
        onToggleMode={() => undefined}
        onVerbosityChange={(mode) => setVerbosity(mode)}
        onResolveApproval={() => undefined}
        onEditQueued={() => undefined}
        onPromoteQueued={() => undefined}
        onRemoveQueued={() => undefined}
      />
    ));

    const modes: readonly ActivityVerbosity[] = ["all", "hide_successful", "hide_all", "zen"];
    for (const mode of modes) {
      setVerbosity(mode);
      flush();
      const userCards = document.querySelectorAll('[data-item-kind="message"][data-role="user"]');
      expect(userCards).toHaveLength(1);
      expect(userCards[0]?.textContent).toContain("Investigate flaky scroll");
    }
  });

  it("resets scroll on newly opened thread and restores offset per threadId (P1-03)", () => {
    const [activeThread, setActiveThread] = createSignal<Thread>(makeThread("thr_a", "Thread A"));
    const eventsA: SequencedEvent[] = [
      {
        seq: 1,
        event_log_id: "log_1",
        event: {
          kind: "turn.started",
          thread_id: "thr_a",
          turn_id: "trn_a",
          prompt: "Prompt A",
          delivery_mode: "steer",
          interaction_mode: "build",
          harness: "claude",
          started_at_ms: 1000,
        },
      },
    ];
    const eventsB: SequencedEvent[] = [
      {
        seq: 2,
        event_log_id: "log_1",
        event: {
          kind: "turn.started",
          thread_id: "thr_b",
          turn_id: "trn_b",
          prompt: "Prompt B",
          delivery_mode: "steer",
          interaction_mode: "build",
          harness: "claude",
          started_at_ms: 2000,
        },
      },
    ];

    render(() => (
      <ThreadView
        thread={activeThread()}
        workspace={WORKSPACE}
        events={activeThread().id === "thr_a" ? eventsA : eventsB}
        approvals={[]}
        commandOutput={undefined}
        draft={EMPTY_THREAD_DRAFT}
        approvalRedirectNotice={null}
        onDismissRedirectNotice={() => undefined}
        onDraftChange={() => undefined}
        onSend={() => undefined}
        onInterrupt={() => undefined}
        onToggleMode={() => undefined}
        onVerbosityChange={() => undefined}
        onResolveApproval={() => undefined}
        onEditQueued={() => undefined}
        onPromoteQueued={() => undefined}
        onRemoveQueued={() => undefined}
      />
    ));

    const scrollEl = document.querySelector(".event-list") as HTMLDivElement;
    expect(scrollEl).toBeTruthy();
    makeScrollContainerMetrics(scrollEl, {
      scrollHeight: 1500,
      clientHeight: 400,
      scrollTop: 1500,
    });

    // Reader scrolls up in Thread A.
    scrollEl.scrollTop = 100;
    fireEvent.scroll(scrollEl);
    flush();

    // Switching to newly opened Thread B resets to tail (scrollHeight = 1500), never leaking 100!
    setActiveThread(makeThread("thr_b", "Thread B"));
    flush();
    expect(scrollEl.scrollTop).toBe(1500);

    // Switching back to Thread A restores saved scroll offset 100 without tail-effect clobber.
    setActiveThread(makeThread("thr_a", "Thread A"));
    flush();
    expect(scrollEl.scrollTop).toBe(100);
  });

  it("keeps tail attached on streaming growth and freezes completed blocks (P1-21)", () => {
    const [events, setEvents] = createSignal<SequencedEvent[]>([
      {
        seq: 1,
        event_log_id: "log_1",
        event: {
          kind: "turn.delta",
          thread_id: "thr_1",
          turn_id: "trn_1",
          item_id: "stream_1",
          channel: "text",
          delta: "```ts\nconst stable = 1;\n```\n\nPart 1",
        },
      },
    ]);

    render(() => (
      <ThreadView
        thread={makeThread("thr_1", "Streaming thread", { status: "working" })}
        workspace={WORKSPACE}
        events={events()}
        approvals={[]}
        commandOutput={undefined}
        draft={EMPTY_THREAD_DRAFT}
        approvalRedirectNotice={null}
        onDismissRedirectNotice={() => undefined}
        onDraftChange={() => undefined}
        onSend={() => undefined}
        onInterrupt={() => undefined}
        onToggleMode={() => undefined}
        onVerbosityChange={() => undefined}
        onResolveApproval={() => undefined}
        onEditQueued={() => undefined}
        onPromoteQueued={() => undefined}
        onRemoveQueued={() => undefined}
      />
    ));

    const scrollEl = document.querySelector(".event-list") as HTMLDivElement;
    const metrics = makeScrollContainerMetrics(scrollEl, {
      scrollHeight: 600,
      clientHeight: 400,
      scrollTop: 600,
    });
    const cardBefore = document.querySelector('[data-item-id="stream_1"]');
    const frozenCodeBefore = document.querySelector('[data-md-code-block="true"]');
    expect(cardBefore).toBeTruthy();
    expect(frozenCodeBefore).toBeTruthy();

    // Append text delta without changing timeline item array length; height grows to 950.
    metrics.setScrollHeight(950);
    setEvents((prev) => [
      ...prev,
      {
        seq: 2,
        event_log_id: "log_1",
        event: {
          kind: "turn.delta",
          thread_id: "thr_1",
          turn_id: "trn_1",
          item_id: "stream_1",
          channel: "text",
          delta: " and Part 2 streamed.",
        },
      },
    ]);
    flush();

    expect(scrollEl.scrollTop).toBe(950);
    // Stable key preserves card DOM node AND frozen completed code block DOM node!
    expect(document.querySelector('[data-item-id="stream_1"]')).toBe(cardBefore);
    expect(document.querySelector('[data-md-code-block="true"]')).toBe(frozenCodeBefore);
    expect(cardBefore?.textContent).toContain("Part 1 and Part 2 streamed.");

    // Scrolling up detaches tail-follow so further deltas do NOT yank scrollTop.
    scrollEl.scrollTop = 120;
    fireEvent.scroll(scrollEl);
    metrics.setScrollHeight(1300);
    setEvents((prev) => [
      ...prev,
      {
        seq: 3,
        event_log_id: "log_1",
        event: {
          kind: "turn.delta",
          thread_id: "thr_1",
          turn_id: "trn_1",
          item_id: "stream_1",
          channel: "text",
          delta: " and Part 3.",
        },
      },
    ]);
    flush();
    expect(scrollEl.scrollTop).toBe(120);
  });

  it("enforces ~40-item mount budget with Load earlier backfill button (P1-22)", () => {
    const events: SequencedEvent[] = Array.from({ length: 70 }, (_, idx) => ({
      seq: idx + 1,
      event_log_id: "log_1",
      event: {
        kind: "turn.message",
        thread_id: "thr_1",
        turn_id: `trn_${idx}`,
        item_id: `msg_${idx}`,
        role: idx % 2 === 0 ? "user" : "assistant",
        content: `Entry number ${idx}`,
        created_at_ms: 1000 + idx,
      },
    }));

    render(() => (
      <ThreadView
        thread={makeThread("thr_1", "Long thread", { activity_verbosity: "all" })}
        workspace={WORKSPACE}
        events={events}
        approvals={[]}
        commandOutput={undefined}
        draft={EMPTY_THREAD_DRAFT}
        approvalRedirectNotice={null}
        onDismissRedirectNotice={() => undefined}
        onDraftChange={() => undefined}
        onSend={() => undefined}
        onInterrupt={() => undefined}
        onToggleMode={() => undefined}
        onVerbosityChange={() => undefined}
        onResolveApproval={() => undefined}
        onEditQueued={() => undefined}
        onPromoteQueued={() => undefined}
        onRemoveQueued={() => undefined}
      />
    ));

    expect(document.querySelectorAll('[data-item-kind="message"]')).toHaveLength(40);
    const loadBtn = screen.getByTestId("load-earlier-local");
    expect(loadBtn.textContent).toContain("Load earlier (30 hidden)");

    fireEvent.click(loadBtn);
    flush();
    expect(document.querySelectorAll('[data-item-kind="message"]')).toHaveLength(70);
    expect(screen.queryByTestId("load-earlier-local")).toBeNull();
  });

  it("renders tool disclosure, Markdown copy-code/copy-path, and working pill", async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: { writeText },
    });

    const [status, setStatus] = createSignal<Thread["status"]>("working");
    const events: SequencedEvent[] = [
      {
        seq: 1,
        event_log_id: "log_1",
        event: {
          kind: "tool.started",
          thread_id: "thr_1",
          turn_id: "trn_1",
          item_id: "tool_1",
          tool_name: "cargo_test",
          summary: "Running workspace tests",
          arguments_redacted: '{"pkg":"oap-server"}',
          started_at_ms: 1000,
        },
      },
      {
        seq: 2,
        event_log_id: "log_1",
        event: {
          kind: "tool.completed",
          thread_id: "thr_1",
          turn_id: "trn_1",
          item_id: "tool_1",
          tool_name: "cargo_test",
          status: "succeeded",
          summary: "Running workspace tests",
          output_preview: "test result: ok. 12 passed",
          duration_ms: 420,
          completed_at_ms: 1420,
        },
      },
      {
        seq: 3,
        event_log_id: "log_1",
        event: {
          kind: "turn.message",
          thread_id: "thr_1",
          turn_id: "trn_1",
          item_id: "msg_md",
          role: "assistant",
          content:
            "Result in [file](/abs/path.ts:42):\n\n```ts\nconst answer = 42;\n```\n\n" +
            "<script>bad()</script>",
          created_at_ms: 1500,
        },
      },
    ];

    render(() => (
      <ThreadView
        thread={makeThread("thr_1", "Craft check", {
          status: status(),
          activity_verbosity: "all",
        })}
        workspace={WORKSPACE}
        events={events}
        approvals={[]}
        commandOutput={{
          threadId: "thr_1",
          turnId: "trn_1",
          stdout: "running live...",
          stderr: "",
        }}
        draft={EMPTY_THREAD_DRAFT}
        approvalRedirectNotice={null}
        onDismissRedirectNotice={() => undefined}
        onDraftChange={() => undefined}
        onSend={() => undefined}
        onInterrupt={() => undefined}
        onToggleMode={() => undefined}
        onVerbosityChange={() => undefined}
        onResolveApproval={() => undefined}
        onEditQueued={() => undefined}
        onPromoteQueued={() => undefined}
        onRemoveQueued={() => undefined}
      />
    ));

    // Duration is visible; args & output open cleanly via expandable disclosure.
    expect(screen.getByTestId("tool-duration").textContent).toBe("420ms");
    expect(screen.queryByTestId("tool-args")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Show arguments & output" }));
    flush();
    expect(screen.getByTestId("tool-args").textContent).toBe('{"pkg":"oap-server"}');
    expect(screen.getByTestId("tool-output").textContent).toBe("test result: ok. 12 passed");

    // Sanitized Markdown has zero inline styles/scripts; copy-code & copy-path work.
    expect(document.querySelectorAll("style")).toHaveLength(0);
    expect(document.querySelectorAll("[style]")).toHaveLength(0);
    expect(document.querySelectorAll("script")).toHaveLength(0);
    fireEvent.click(screen.getByRole("button", { name: "Copy code block" }));
    await Promise.resolve();
    expect(writeText).toHaveBeenCalledWith("const answer = 42;");

    const pathBtn = document.querySelector<HTMLButtonElement>('[data-copy-path="/abs/path.ts:42"]');
    expect(pathBtn).toBeTruthy();
    fireEvent.click(pathBtn!);
    await Promise.resolve();
    expect(writeText).toHaveBeenCalledWith("/abs/path.ts:42");

    // Consistent Working indicator + live command output hide once turn completes (P2-#3, P2-7).
    expect(screen.getByTestId("working-indicator").textContent).toContain("Working");
    expect(screen.getByLabelText("Live command output")).toBeTruthy();
    setStatus("ready");
    flush();
    expect(screen.queryByTestId("working-indicator")).toBeNull();
    expect(screen.queryByLabelText("Live command output")).toBeNull();
  });
});

describe("ThreadView elapsed time and calm routine states (N18, N20, N22, N23)", () => {
  function startedEvents(threadId: string, turnId: string, startedAtMs: number): SequencedEvent[] {
    return [
      {
        seq: 1,
        event_log_id: "log_1",
        event: {
          kind: "turn.started",
          thread_id: threadId,
          turn_id: turnId,
          prompt: `Prompt for ${threadId}`,
          delivery_mode: "steer",
          interaction_mode: "build",
          harness: "claude",
          started_at_ms: startedAtMs,
        },
      },
    ];
  }

  function renderThread(
    thread: () => Thread,
    events: (threadId: string) => readonly SequencedEvent[],
  ): void {
    render(() => (
      <ThreadView
        thread={thread()}
        workspace={WORKSPACE}
        events={events(thread().id)}
        approvals={[]}
        commandOutput={undefined}
        draft={EMPTY_THREAD_DRAFT}
        approvalRedirectNotice={null}
        onDismissRedirectNotice={() => undefined}
        onDraftChange={() => undefined}
        onSend={() => undefined}
        onInterrupt={() => undefined}
        onToggleMode={() => undefined}
        onVerbosityChange={() => undefined}
        onResolveApproval={() => undefined}
        onEditQueued={() => undefined}
        onPromoteQueued={() => undefined}
        onRemoveQueued={() => undefined}
      />
    ));
    flush();
  }

  it("counts elapsed time from the turn's start, even after switching threads (N18)", () => {
    vi.useFakeTimers();
    vi.setSystemTime(100_000);
    const working = (id: string, turnId: string) =>
      makeThread(id, id, { status: "working", latest_turn_id: turnId });
    const [thread, setThread] = createSignal<Thread>(working("thr_a", "trn_a"));
    renderThread(thread, (id) =>
      id === "thr_a"
        ? startedEvents("thr_a", "trn_a", 40_000)
        : id === "thr_b"
          ? startedEvents("thr_b", "trn_b", 95_000)
          : [],
    );
    const indicator = () => screen.getByTestId("working-indicator").textContent;
    expect(indicator()).toContain("60s");

    setThread(working("thr_b", "trn_b"));
    flush();
    expect(indicator()).toContain("5s");

    vi.advanceTimersByTime(3000);
    setThread(working("thr_a", "trn_a"));
    flush();
    expect(indicator()).toContain("63s");
    vi.advanceTimersByTime(2000);
    flush();
    expect(indicator()).toContain("65s");

    // When the start event is not loaded, show no number rather than a made-up one.
    setThread(working("thr_c", "trn_c"));
    flush();
    expect(indicator()).toBe("Working");
  });

  it("keeps routine details quiet and offers Follow-up only during a turn (N20, N22, N23)", () => {
    const [thread, setThread] = createSignal<Thread>(makeThread("thr_a", "Calm"));
    renderThread(thread, () => startedEvents("thr_a", "trn_a", 1000));

    expect(screen.queryByText("trn_a")).toBeNull();
    expect(document.querySelector(".event-header")?.getAttribute("title")).toBe("Turn trn_a");
    expect(screen.queryByText("Ready")).toBeNull();
    expect(screen.getByText("Native Local").classList.contains("badge-accent")).toBe(false);
    expect(screen.getByText("feat/v2").classList.contains("thread-branch")).toBe(true);
    expect(screen.getByLabelText("Thread composer").getAttribute("placeholder")).toBe(
      "Write a prompt",
    );
    expect(screen.getByText("Alt+M").classList.contains("shortcut-hint")).toBe(true);
    expect(screen.queryByRole("button", { name: /Follow-up/ })).toBeNull();

    setThread(makeThread("thr_a", "Calm", { status: "working", latest_turn_id: "trn_a" }));
    flush();
    expect(screen.getByRole("button", { name: /Follow-up/ })).toBeTruthy();
    expect(screen.getByText("(Esc Esc)").classList.contains("shortcut-hint")).toBe(true);
  });
});

describe("ThreadComposer focus hygiene, guards, isolation, Steer now & Pi ergonomics", () => {
  it("removes Shift+Tab focus trap and exposes active mode in aria-label (P1-05, P2-5)", () => {
    const [mode, setMode] = createSignal<InteractionMode>("build");
    const toggles: number[] = [];

    render(() => (
      <ThreadComposer
        threadId="thr_1"
        interactionMode={mode()}
        isActiveTurn={false}
        queue={[]}
        draft={EMPTY_THREAD_DRAFT}
        approvalRedirectNotice={null}
        onDismissRedirectNotice={() => undefined}
        onDraftChange={() => undefined}
        onSend={() => undefined}
        onInterrupt={() => undefined}
        onToggleMode={() => {
          toggles.push(1);
          setMode((m) => (m === "build" ? "plan" : "build"));
        }}
        onEditQueued={() => undefined}
        onPromoteQueued={() => undefined}
        onRemoveQueued={() => undefined}
      />
    ));

    const composer = screen.getByLabelText("Thread composer");

    // Shift+Tab MUST NOT be prevented or toggle mode!
    const shiftTabEvent = new KeyboardEvent("keydown", {
      key: "Tab",
      shiftKey: true,
      bubbles: true,
      cancelable: true,
    });
    composer.dispatchEvent(shiftTabEvent);
    expect(shiftTabEvent.defaultPrevented).toBe(false);
    expect(toggles).toHaveLength(0);

    // Mode button aria-label announces active mode clearly.
    expect(
      screen.getByRole("button", { name: "Mode: Build — switch to Plan (Alt+M)" }),
    ).toBeTruthy();

    // Alt+M toggles Build -> Plan cleanly.
    fireEvent.keyDown(composer, { key: "m", code: "KeyM", altKey: true });
    flush();
    expect(toggles).toHaveLength(1);
    expect(mode()).toBe("plan");

    // Clicking the segmented mode button toggles Plan -> Build.
    fireEvent.click(screen.getByRole("button", { name: "Mode: Plan — switch to Build (Alt+M)" }));
    flush();
    expect(toggles).toHaveLength(2);
    expect(mode()).toBe("build");
  });

  it("guards Enter against composing/repeat/in-flight and isolates per threadId", async () => {
    let resolveSend!: () => void;
    const sends = vi.fn(
      () =>
        new Promise<void>((resolve) => {
          resolveSend = resolve;
        }),
    );
    const interrupts = vi.fn();
    const [threadId, setThreadId] = createSignal("thr_a");

    render(() => (
      <ThreadComposer
        threadId={threadId()}
        interactionMode="build"
        isActiveTurn={true}
        queue={[]}
        draft={{ ...EMPTY_THREAD_DRAFT, text: "Ship it" }}
        approvalRedirectNotice={null}
        onDismissRedirectNotice={() => undefined}
        onDraftChange={() => undefined}
        onSend={sends}
        onInterrupt={interrupts}
        onToggleMode={() => undefined}
        onEditQueued={() => undefined}
        onPromoteQueued={() => undefined}
        onRemoveQueued={() => undefined}
      />
    ));

    const composer = screen.getByLabelText("Thread composer");

    // IME composing Enter does not submit and does not preventDefault.
    const composingEvent = new KeyboardEvent("keydown", {
      key: "Enter",
      isComposing: true,
      bubbles: true,
      cancelable: true,
    });
    composer.dispatchEvent(composingEvent);
    expect(composingEvent.defaultPrevented).toBe(false);
    expect(sends).toHaveBeenCalledTimes(0);

    // Held repeat Enter / Escape ignored.
    fireEvent.keyDown(composer, { key: "Enter", repeat: true });
    expect(sends).toHaveBeenCalledTimes(0);
    fireEvent.keyDown(composer, { key: "Escape", repeat: false });
    fireEvent.keyDown(composer, { key: "Escape", repeat: true });
    expect(interrupts).toHaveBeenCalledTimes(0);

    // First Enter starts async submit on thr_a; immediate duplicate Enter blocked!
    fireEvent.keyDown(composer, { key: "Enter" });
    flush();
    expect(sends).toHaveBeenCalledTimes(1);
    fireEvent.keyDown(composer, { key: "Enter" });
    expect(sends).toHaveBeenCalledTimes(1);

    // Switching to thr_b MUST NOT lock thr_b on "Sending..." (Opus P1-12)!
    setThreadId("thr_b");
    flush();
    expect((screen.getByRole("button", { name: "Steer" }) as HTMLButtonElement).disabled).toBe(
      false,
    );

    // Switch back to thr_a, resolve promise, and verify unlock.
    setThreadId("thr_a");
    flush();
    resolveSend();
    await Promise.resolve();
    await Promise.resolve();
    flush();
    fireEvent.keyDown(composer, { key: "Enter" });
    expect(sends).toHaveBeenCalledTimes(2);
  });

  it("submits edited chip text on Steer now and keeps editor open on reject", async () => {
    const promoted: Array<{ id: string; prompt: string }> = [];
    const queue: QueuedTurn[] = [
      {
        queue_item_id: "q_1",
        prompt: "Original queued prompt",
        delivery_mode: "queue",
        state: "queued",
        created_at_ms: 1000,
      },
    ];

    render(() => (
      <ThreadComposer
        threadId="thr_1"
        interactionMode="build"
        isActiveTurn={true}
        queue={queue}
        draft={EMPTY_THREAD_DRAFT}
        approvalRedirectNotice={null}
        onDismissRedirectNotice={() => undefined}
        onDraftChange={() => undefined}
        onSend={() => undefined}
        onInterrupt={() => undefined}
        onToggleMode={() => undefined}
        onEditQueued={() => Promise.reject(new Error("RPC conflict"))}
        onPromoteQueued={(id, prompt) => {
          promoted.push({ id, prompt });
        }}
        onRemoveQueued={() => undefined}
      />
    ));

    fireEvent.click(screen.getByRole("button", { name: "Edit" }));
    flush();
    const editBox = screen.getByLabelText("Edit queued prompt");
    fireEvent.input(editBox, { target: { value: "Edited urgent steer prompt" } });
    flush();

    // Failed Save MUST keep the queue editor open!
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await Promise.resolve();
    await Promise.resolve();
    flush();
    expect(screen.getByLabelText("Edit queued prompt")).toBeTruthy();

    // Clicking Steer now promotes the edited text rather than dropping it.
    fireEvent.click(screen.getByRole("button", { name: "Steer now" }));
    flush();
    expect(promoted).toEqual([{ id: "q_1", prompt: "Edited urgent steer prompt" }]);
  });

  it("supports /copy, /hotkeys, ARIA-linked @file, and honest !cmd / !!cmd", async () => {
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", {
      configurable: true,
      value: { writeText },
    });

    const [draft, setDraft] = createSignal<ThreadDraft>({ ...EMPTY_THREAD_DRAFT });
    const sent = vi.fn();
    const hotkeysOpened = vi.fn();
    const shellRuns: Array<{ command: string; attach: boolean }> = [];

    render(() => (
      <ThreadComposer
        threadId="thr_1"
        interactionMode="build"
        isActiveTurn={false}
        queue={[]}
        draft={draft()}
        approvalRedirectNotice={null}
        onDismissRedirectNotice={() => undefined}
        onDraftChange={(partial) => setDraft((prev) => ({ ...prev, ...partial }))}
        onSend={sent}
        onInterrupt={() => undefined}
        onToggleMode={() => undefined}
        onEditQueued={() => undefined}
        onPromoteQueued={() => undefined}
        onRemoveQueued={() => undefined}
        lastAssistantReply="Final assistant markdown answer"
        availablePaths={[
          "web/src/runtime/timeline.ts",
          "web/src/runtime/markdown.ts",
          "web/src/components/ThreadView.tsx",
        ]}
        onOpenHotkeys={hotkeysOpened}
        onRunShell={(command, attach) => {
          shellRuns.push({ command, attach });
        }}
      />
    ));

    const composer = screen.getByLabelText("Thread composer") as HTMLTextAreaElement;

    // 1. /copy copies last assistant reply without calling onSend.
    fireEvent.input(composer, { target: { value: "/copy" } });
    flush();
    fireEvent.keyDown(composer, { key: "Enter" });
    await Promise.resolve();
    flush();
    expect(writeText).toHaveBeenCalledWith("Final assistant markdown answer");
    expect(sent).not.toHaveBeenCalled();

    // 2. /hotkeys triggers onOpenHotkeys callback.
    fireEvent.input(composer, { target: { value: "/hotkeys" } });
    flush();
    fireEvent.keyDown(composer, { key: "Enter" });
    flush();
    expect(hotkeysOpened).toHaveBeenCalledTimes(1);
    expect(sent).not.toHaveBeenCalled();

    // 3. @file fuzzy path menu links aria-controls + aria-activedescendant and inserts path.
    fireEvent.input(composer, { target: { value: "Review @mkdn" } });
    flush();
    const listbox = screen.getByRole("listbox", { name: "Workspace file suggestions" });
    expect(composer.getAttribute("aria-controls")).toBe(listbox.id);
    expect(composer.getAttribute("aria-activedescendant")).toBe(`${listbox.id}-opt-0`);
    fireEvent.keyDown(composer, { key: "Enter" });
    flush();
    expect(draft().text).toBe("Review @web/src/runtime/markdown.ts ");
    expect(sent).not.toHaveBeenCalled();

    // 4. !cmd shows honest workspace terminal banner and dispatches attachToContext = true.
    fireEvent.input(composer, { target: { value: "!git status -s" } });
    flush();
    const ctxBanner = document.querySelector('[data-shell-mode="context"]');
    expect(ctxBanner?.textContent).toContain("Run in workspace terminal");
    expect(ctxBanner?.textContent).not.toContain("attach output to context");
    fireEvent.keyDown(composer, { key: "Enter" });
    flush();
    expect(shellRuns).toEqual([{ command: "git status -s", attach: true }]);

    // 5. !!cmd dispatches attachToContext = false.
    fireEvent.input(composer, { target: { value: "!!ls -la" } });
    flush();
    expect(document.querySelector('[data-shell-mode="local"]')).toBeTruthy();
    fireEvent.keyDown(composer, { key: "Enter" });
    flush();
    expect(shellRuns).toEqual([
      { command: "git status -s", attach: true },
      { command: "ls -la", attach: false },
    ]);
    expect(sent).not.toHaveBeenCalled();
  });

  it("restores saved caret position per thread without stealing focus and clamps shortened drafts", async () => {
    const [activeThread, setActiveThread] = createSignal("thr_a");
    const [drafts, setDrafts] = createSignal<Record<string, ThreadDraft>>({
      thr_a: { ...EMPTY_THREAD_DRAFT, text: "alpha beta gamma" },
      thr_b: { ...EMPTY_THREAD_DRAFT, text: "one two three four" },
      thr_c: { ...EMPTY_THREAD_DRAFT, text: "unvisited draft text" },
    });

    render(() => (
      <div>
        <button type="button">Outside focus anchor</button>
        <ThreadComposer
          threadId={activeThread()}
          interactionMode="build"
          isActiveTurn={false}
          queue={[]}
          draft={drafts()[activeThread()] ?? { ...EMPTY_THREAD_DRAFT }}
          approvalRedirectNotice={null}
          onDismissRedirectNotice={() => undefined}
          onDraftChange={(partial) => {
            const tid = activeThread();
            setDrafts((prev) => ({
              ...prev,
              [tid]: { ...(prev[tid] ?? EMPTY_THREAD_DRAFT), ...partial },
            }));
          }}
          onSend={() => undefined}
          onInterrupt={() => undefined}
          onToggleMode={() => undefined}
          onEditQueued={() => undefined}
          onPromoteQueued={() => undefined}
          onRemoveQueued={() => undefined}
        />
      </div>
    ));

    const composer = screen.getByLabelText("Thread composer") as HTMLTextAreaElement;
    const anchor = screen.getByRole("button", { name: "Outside focus anchor" });

    // Record mid-draft caret on Thread A (offset 5).
    composer.focus();
    composer.setSelectionRange(5, 5);
    fireEvent.click(composer);
    flush();

    // Switch to Thread B and record a different caret (offset 11).
    setActiveThread("thr_b");
    flush();
    await Promise.resolve();
    composer.setSelectionRange(11, 11);
    fireEvent.keyUp(composer);
    flush();

    // Move focus away before switching back to verify focus is not stolen.
    anchor.focus();
    setActiveThread("thr_a");
    flush();
    await Promise.resolve();
    expect(composer.selectionStart).toBe(5);
    expect(composer.selectionEnd).toBe(5);
    expect(document.activeElement).toBe(anchor);

    // Switching to an unvisited thread places the caret at draft.length.
    setActiveThread("thr_c");
    flush();
    await Promise.resolve();
    expect(composer.selectionStart).toBe("unvisited draft text".length);
    expect(composer.selectionEnd).toBe("unvisited draft text".length);
    expect(document.activeElement).toBe(anchor);

    // External shortening clamps Thread B's saved caret (11 -> 3).
    setDrafts((prev) => ({
      ...prev,
      thr_b: { ...(prev.thr_b ?? EMPTY_THREAD_DRAFT), text: "hey" },
    }));
    setActiveThread("thr_b");
    flush();
    await Promise.resolve();
    expect(composer.selectionStart).toBe(3);
    expect(composer.selectionEnd).toBe(3);
    expect(document.activeElement).toBe(anchor);
  });
});

describe("ApprovalCard safety hierarchy, honest scope & focus-scoped 1/2/3 shortcuts", () => {
  const APPROVAL: ApprovalRequest = {
    id: "apr_42",
    thread_id: "thr_1",
    turn_id: "trn_1",
    kind: "command",
    status: "pending",
    title: "Run cargo test",
    summary: "Execute crate test suite",
    arguments_redacted: "cargo test -p oap-server",
    proposed_always_patterns: ["cargo test -p oap-*"],
    created_at_ms: 1000,
  };

  it("fires 1/2/3 ONLY when approval card has focus (WCAG 2.1.4) with exact scope", () => {
    const resolved: Array<{ id: string; decision: ApprovalDecision; feedback?: string }> = [];

    render(() => (
      <ApprovalCard
        approval={APPROVAL}
        onResolve={(id, decision, feedback) => {
          resolved.push({ id, decision, feedback });
        }}
      />
    ));

    const card = document.querySelector('[data-approval-card="true"]') as HTMLElement;
    expect(card).toBeTruthy();
    expect(card.getAttribute("tabindex")).toBe("-1");

    const allowOnceBtn = screen.getByRole("button", { name: "Allow once" });
    const allowAlwaysBtn = screen.getByRole("button", { name: /Allow always/ });
    const rejectBtn = screen.getByRole("button", { name: "Reject" });

    expect(allowOnceBtn.classList.contains("btn-primary")).toBe(true);
    expect(allowAlwaysBtn.classList.contains("btn-primary")).toBe(false);
    // The scope appears once, on its own line, and still describes the button to screen readers.
    const scopeLine = screen.getByTestId("approval-always-rules");
    expect(scopeLine.textContent).toContain("cargo test -p oap-*");
    expect(allowAlwaysBtn.textContent).not.toContain("cargo test -p oap-*");
    expect(allowAlwaysBtn.getAttribute("aria-describedby")).toBe(scopeLine.id);
    expect(screen.getByRole("heading", { name: "Run cargo test" }).className).toBe(
      "approval-title",
    );
    expect(rejectBtn.classList.contains("btn-danger")).toBe(true);

    // Pressing 1 globally when card does NOT have focus MUST NOT trigger approval (WCAG 2.1.4).
    window.dispatchEvent(new KeyboardEvent("keydown", { key: "1", bubbles: true }));
    expect(resolved).toHaveLength(0);

    // Typing "1" inside the feedback input MUST NOT trigger approval.
    const feedbackInput = screen.getByLabelText("Feedback for Run cargo test");
    feedbackInput.focus();
    fireEvent.keyDown(feedbackInput, { key: "1" });
    expect(resolved).toHaveLength(0);

    // Focusing the approval card (e.g. via Alt+A) enables 1/2/3 shortcuts cleanly.
    card.focus();
    fireEvent.keyDown(card, { key: "1" });
    fireEvent.keyDown(card, { key: "2" });
    fireEvent.input(feedbackInput, { target: { value: "Use narrower scope" } });
    flush();
    card.focus();
    fireEvent.keyDown(card, { key: "3" });

    expect(resolved).toEqual([
      { id: "apr_42", decision: "allow_once", feedback: undefined },
      { id: "apr_42", decision: "allow_always", feedback: undefined },
      { id: "apr_42", decision: "reject", feedback: "Use narrower scope" },
    ]);
  });

  it("shows every proposed rule before Allow always is chosen (N21)", () => {
    const rules = ["cargo test -p oap-*", "cargo check", "rm -rf target"];
    render(() => (
      <ApprovalCard
        approval={{ ...APPROVAL, proposed_always_patterns: rules }}
        onResolve={() => undefined}
      />
    ));
    expect(screen.getByTestId("approval-always-rules").textContent).toBe(
      `Allow always covers ${rules.join(", ")}`,
    );
  });

  it("never invents Allow always scope when proposed_always_patterns is empty", () => {
    const noPatterns: ApprovalRequest = {
      ...APPROVAL,
      id: "apr_no_pat",
      proposed_always_patterns: [],
    };

    render(() => <ApprovalCard approval={noPatterns} onResolve={() => undefined} />);

    const sessionBtn = screen.getByRole("button", { name: /Allow always/ });
    expect(sessionBtn.textContent).toContain("Scope set by agent");
    expect(sessionBtn.textContent).not.toContain("cargo test -p oap-server");
  });

  it("shows busy disabled state and inline error alert when resolving fails", async () => {
    render(() => (
      <ApprovalCard
        approval={APPROVAL}
        onResolve={() => Promise.reject(new Error("Approval already expired"))}
      />
    ));

    fireEvent.click(screen.getByRole("button", { name: "Allow once" }));
    await Promise.resolve();
    await Promise.resolve();
    flush();

    expect(screen.getByRole("alert").textContent).toContain("Approval already expired");
  });
});

describe("ThreadView triage controls and status banners (#148)", () => {
  it("dispatches pin, snooze, settle, archive, unsnooze, and unarchive actions", () => {
    const ops: Array<Record<string, unknown>> = [];
    const [thread, setThread] = createSignal<Thread>(
      makeThread("thr_triage", "Triage controls", { pinned: false, snoozed: false }),
    );

    render(() => (
      <ThreadView
        thread={thread()}
        workspace={WORKSPACE}
        events={[]}
        approvals={[]}
        commandOutput={undefined}
        draft={EMPTY_THREAD_DRAFT}
        approvalRedirectNotice={null}
        onDismissRedirectNotice={() => undefined}
        onDraftChange={() => undefined}
        onSend={() => undefined}
        onInterrupt={() => undefined}
        onToggleMode={() => undefined}
        onTriage={(op) => {
          ops.push(op);
        }}
        onVerbosityChange={() => undefined}
        onResolveApproval={() => undefined}
        onEditQueued={() => undefined}
        onPromoteQueued={() => undefined}
        onRemoveQueued={() => undefined}
      />
    ));
    flush();

    // Header Pin button toggles pin while keeping a stable accessible label.
    const pinBtn = screen.getByRole("button", { name: "Pin" });
    expect(pinBtn.getAttribute("aria-pressed")).toBe("false");
    fireEvent.click(pinBtn);
    expect(ops.at(-1)).toEqual({ action: "pin" });

    setThread(makeThread("thr_triage", "Triage controls", { pinned: true, snoozed: false }));
    flush();
    const pinnedBtn = screen.getByRole("button", { name: "Pin" });
    expect(pinnedBtn.getAttribute("aria-pressed")).toBe("true");
    expect(pinnedBtn.classList.contains("btn-active")).toBe(true);
    setThread(makeThread("thr_triage", "Triage controls", { pinned: false, snoozed: false }));
    flush();

    // More menu exposes Snooze, Settle, and Archive.
    const details = screen.getByTestId("thread-more-menu") as HTMLDetailsElement;
    details.open = true;
    fireEvent.click(screen.getByRole("menuitem", { name: "Snooze 1h" }));
    expect(ops.at(-1)?.action).toBe("snooze");
    expect(typeof ops.at(-1)?.untilMs).toBe("number");
    expect(details.open).toBe(false);

    details.open = true;
    fireEvent.click(screen.getByRole("menuitem", { name: "Settle thread" }));
    expect(ops.at(-1)).toEqual({ action: "settle" });

    details.open = true;
    fireEvent.click(screen.getByRole("menuitem", { name: "Archive thread" }));
    expect(ops.at(-1)).toEqual({ action: "archive" });

    // Snoozed banner offers one-click Unsnooze and moves focus to More summary.
    setThread(
      makeThread("thr_triage", "Triage controls", {
        snoozed: true,
        snoozed_until_ms: Date.now() + 3_600_000,
      }),
    );
    flush();
    const snoozeBanner = screen.getByTestId("snoozed-thread-banner");
    expect(snoozeBanner.textContent).toContain("Snoozed until");
    fireEvent.click(screen.getByRole("button", { name: "Unsnooze" }));
    expect(ops.at(-1)).toEqual({ action: "unsnooze" });
    expect(document.activeElement).toBe(details.querySelector("summary"));

    // Archived banner offers one-click Unarchive, moves focus to More summary, and hides Pin.
    setThread(makeThread("thr_triage", "Triage controls", { archived: true }));
    flush();
    expect(screen.queryByRole("button", { name: "Pin" })).toBeNull();
    expect(screen.getByTestId("archived-thread-banner").textContent).toContain("archived");
    fireEvent.click(screen.getByRole("button", { name: "Unarchive" }));
    expect(ops.at(-1)).toEqual({ action: "unarchive" });
    expect(document.activeElement).toBe(details.querySelector("summary"));
  });

  it("snoozes until 09:00 tomorrow even when clicked before 09:00 and shows the date", () => {
    vi.useFakeTimers();
    vi.setSystemTime(new Date(2026, 11, 31, 8, 55, 0));

    const ops: Array<Record<string, unknown>> = [];
    const [thread, setThread] = createSignal<Thread>(
      makeThread("thr_tomorrow", "Morning snooze", { pinned: false, snoozed: false }),
    );

    render(() => (
      <ThreadView
        thread={thread()}
        workspace={WORKSPACE}
        events={[]}
        approvals={[]}
        commandOutput={undefined}
        draft={EMPTY_THREAD_DRAFT}
        approvalRedirectNotice={null}
        onDismissRedirectNotice={() => undefined}
        onDraftChange={() => undefined}
        onSend={() => undefined}
        onInterrupt={() => undefined}
        onToggleMode={() => undefined}
        onTriage={(op) => {
          ops.push(op);
        }}
        onVerbosityChange={() => undefined}
        onResolveApproval={() => undefined}
        onEditQueued={() => undefined}
        onPromoteQueued={() => undefined}
        onRemoveQueued={() => undefined}
      />
    ));
    flush();

    const details = screen.getByTestId("thread-more-menu") as HTMLDetailsElement;
    details.open = true;
    fireEvent.click(screen.getByRole("menuitem", { name: "Snooze until tomorrow" }));

    const expectedUntil = new Date(2027, 0, 1, 9, 0, 0).getTime();
    expect(ops.at(-1)).toEqual({ action: "snooze", untilMs: expectedUntil });

    setThread(
      makeThread("thr_tomorrow", "Morning snooze", {
        snoozed: true,
        snoozed_until_ms: expectedUntil,
      }),
    );
    flush();
    const banner = screen.getByTestId("snoozed-thread-banner");
    expect(banner.textContent).toContain("2027-01-01");
    expect(banner.textContent).toContain("09:00");
  });
});
