import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { cleanup, fireEvent, render, screen } from "@solidjs/testing-library";
import { flush, createSignal } from "solid-js";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "../src/App";
import { AuthModal } from "../src/components/AuthModal";
import { HandoffModal } from "../src/components/HandoffModal";
import { HarnessPicker } from "../src/components/HarnessPicker";
import { RevertDialog } from "../src/components/RevertDialog";
import { QuitGuardDialog, TauriConnectCard } from "../src/components/TauriOverlays";
import { ThreadComposer } from "../src/components/ThreadComposer";
import { TrustConfigModal } from "../src/components/TrustConfigModal";
import type {
  HarnessDescriptor,
  ThreadHandoffDraftResult,
  Thread,
} from "../src/generated/protocol";
import { OapConnection, type WebSocketLike } from "../src/runtime/connection";
import { EMPTY_THREAD_DRAFT } from "../src/runtime/drafts";
import { attachVisualViewportInset } from "../src/runtime/platform";
import {
  formatReviewCommentsForComposer,
  readPersistedReviewComments,
  writePersistedReviewComments,
} from "../src/runtime/reviewComments";
import { createCockpitStore } from "../src/runtime/store";
import { isTauriRuntime } from "../src/runtime/tauriBridge";
import { deriveVisibleTimelineItems, mergeEphemeralDeltas } from "../src/runtime/timeline";
import { WORKFLOW_DEFINITIONS, matchSlashEntries } from "../src/runtime/workflows";

afterEach(() => {
  cleanup();
  window.localStorage.clear();
  vi.restoreAllMocks();
});

const SAMPLE_HARNESSES: readonly HarnessDescriptor[] = [
  {
    id: "claude-stock",
    kind: "claude",
    display_name: "Claude Code",
    binary_name: "claude",
    available: true,
    is_custom: false,
    default_model: "sonnet-4",
    models: ["sonnet-4", "opus-4"],
    capabilities: {
      supports_steer: true,
      supports_resume: true,
      supports_fork: true,
      supports_permission_mediation: true,
      supports_plan_mode: true,
    },
  },
  {
    id: "my-acp",
    kind: "acp",
    display_name: "Custom ACP",
    binary_name: "my-acp",
    available: false,
    is_custom: true,
    models: [],
    capabilities: {
      supports_steer: false,
      supports_resume: false,
      supports_fork: false,
      supports_permission_mediation: false,
      supports_plan_mode: true,
    },
  },
];

const SAMPLE_THREAD: Thread = {
  id: "thr_1",
  project_id: "proj_1",
  workspace_id: "ws_1",
  title: "Auth refactor",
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
  turn_count: 2,
  queue: [],
  created_at_ms: 1000,
  updated_at_ms: 2000,
};

describe("Stage 1 parity components & runtime modules", () => {
  it("submits AuthModal token cleanly and shows inline rejection alerts", async () => {
    const submitted: string[] = [];
    render(() => (
      <AuthModal
        open={true}
        error="Token rejected."
        onSubmit={async (tok) => {
          submitted.push(tok);
          return true;
        }}
      />
    ));
    flush();

    expect(screen.getByTestId("auth-modal-error").textContent).toContain("Token rejected.");
    const input = screen.getByLabelText("Access token");
    fireEvent.input(input, { target: { value: "  tok_abc  " } });
    flush();
    fireEvent.submit(input.closest("form")!);
    await Promise.resolve();
    expect(submitted).toEqual(["tok_abc"]);
  });

  it("displays detected configs and SHA-256 digest in TrustConfigModal and grants trust", () => {
    const granted: Array<{ wsId: string; digest: string }> = [];
    render(() => (
      <TrustConfigModal
        open={true}
        workspaceId="ws_1"
        workspaceName="oap-main"
        status={{
          workspace_id: "ws_1",
          trust_mode: "native_local",
          detected_configs: [".oap.yaml", ".mcp.json"],
          config_digest: "sha256:deadbeef",
          truncated: false,
          trusted: false,
        }}
        onClose={() => undefined}
        onGrantTrust={(wsId, digest) => granted.push({ wsId, digest })}
      />
    ));
    flush();

    expect(screen.getByTestId("trust-config-digest").textContent).toBe("sha256:deadbeef");
    expect(screen.getByTestId("trust-config-files").textContent).toContain(".mcp.json");
    fireEvent.click(screen.getByRole("button", { name: "Trust repo config" }));
    expect(granted).toEqual([{ wsId: "ws_1", digest: "sha256:deadbeef" }]);
  });

  it("generates and edits HandoffModal draft before launching a cross-provider thread", async () => {
    const launched: unknown[] = [];
    const draftResult: ThreadHandoffDraftResult = {
      thread_id: "thr_1",
      system_instruction: "Summarize concisely",
      prompt: "Continue auth refactor with cookie exchange.",
      relevant_files: ["web/src/runtime/auth.ts"],
      target_harness: "codex",
      target_trust_mode: "native_local",
      token_budget: 16_000,
      estimated_tokens: 420,
      included_messages: 5,
      omitted_messages: 2,
      context_truncated: true,
      goal_exceeds_budget: false,
    };

    render(() => (
      <HandoffModal
        open={true}
        thread={SAMPLE_THREAD}
        harnesses={SAMPLE_HARNESSES}
        relevantFiles={["web/src/runtime/auth.ts"]}
        onClose={() => undefined}
        onGenerateDraft={async () => draftResult}
        onLaunch={async (opts) => {
          launched.push(opts);
          return true;
        }}
      />
    ));
    flush();

    fireEvent.input(screen.getByLabelText("Goal for the next thread"), {
      target: { value: "Finish cookie auth tests" },
    });
    flush();
    fireEvent.click(screen.getByRole("button", { name: "Generate draft" }));
    await Promise.resolve();
    await Promise.resolve();
    flush();

    expect(screen.getByTestId("handoff-draft-preview").textContent).toContain("2 omitted");
    expect(screen.getByTestId("handoff-files").textContent).toContain("web/src/runtime/auth.ts");
    fireEvent.input(screen.getByLabelText("Editable handoff brief"), {
      target: { value: "Edited handoff brief" },
    });
    flush();
    fireEvent.click(screen.getByRole("button", { name: "Launch handoff thread" }));
    await Promise.resolve();
    expect(launched).toHaveLength(1);
    expect(launched[0]).toMatchObject({ prompt: "Edited handoff brief" });
  });

  it("shows HandoffModal error inline on uncertain launch failure and closes cleanly on retry", async () => {
    let attempts = 0;
    let closed = 0;
    const draftResult: ThreadHandoffDraftResult = {
      thread_id: "thr_1",
      system_instruction: "Summarize concisely",
      prompt: "Continue auth refactor with cookie exchange.",
      relevant_files: ["web/src/runtime/auth.ts"],
      target_harness: "codex",
      target_trust_mode: "native_local",
      token_budget: 16_000,
      estimated_tokens: 420,
      included_messages: 5,
      omitted_messages: 0,
      context_truncated: false,
      goal_exceeds_budget: false,
    };

    render(() => (
      <HandoffModal
        open={true}
        thread={SAMPLE_THREAD}
        harnesses={SAMPLE_HARNESSES}
        relevantFiles={["web/src/runtime/auth.ts"]}
        onClose={() => {
          closed += 1;
        }}
        onGenerateDraft={async () => draftResult}
        onLaunch={async () => {
          attempts += 1;
          if (attempts === 1) {
            throw new Error(
              "Could not launch handoff thread: connection dropped before confirmation",
            );
          }
          return true;
        }}
      />
    ));
    flush();

    fireEvent.input(screen.getByLabelText("Goal for the next thread"), {
      target: { value: "Verify retry safety" },
    });
    flush();
    fireEvent.click(screen.getByRole("button", { name: "Generate draft" }));
    await Promise.resolve();
    await Promise.resolve();
    flush();

    fireEvent.input(screen.getByLabelText("Editable handoff brief"), {
      target: { value: "Keep this edited handoff brief" },
    });
    flush();
    fireEvent.click(screen.getByRole("button", { name: "Launch handoff thread" }));
    await Promise.resolve();
    await Promise.resolve();
    flush();

    expect(closed).toBe(0);
    expect(screen.getByRole("alert").textContent).toContain("connection dropped");
    expect((screen.getByLabelText("Editable handoff brief") as HTMLTextAreaElement).value).toBe(
      "Keep this edited handoff brief",
    );

    fireEvent.click(screen.getByRole("button", { name: "Launch handoff thread" }));
    await Promise.resolve();
    await Promise.resolve();
    flush();

    expect(attempts).toBe(2);
    expect(closed).toBe(1);
  });

  it("toggles RevertDialog between chat-only and restore-files scopes", () => {
    const confirmed: Array<{ turnId: string; restoreFiles: boolean }> = [];
    render(() => (
      <RevertDialog
        open={true}
        targetTurnId="trn_42"
        onCancel={() => undefined}
        onConfirm={(turnId, restoreFiles) => confirmed.push({ turnId, restoreFiles })}
      />
    ));
    flush();

    fireEvent.click(screen.getByRole("button", { name: "Revert chat only" }));
    expect(confirmed).toEqual([{ turnId: "trn_42", restoreFiles: false }]);

    fireEvent.click(screen.getByRole("radio", { name: /Restore files/i }));
    flush();
    fireEvent.click(screen.getByRole("button", { name: "Revert & restore files" }));
    expect(confirmed[1]).toEqual({ turnId: "trn_42", restoreFiles: true });
  });

  it("renders HarnessPicker stock + custom ACP descriptors, availability, capabilities, and models", () => {
    const selected: HarnessDescriptor[] = [];
    render(() => (
      <HarnessPicker
        harnesses={SAMPLE_HARNESSES}
        selectedHarnessId="claude-stock"
        selectedModel="sonnet-4"
        onSelectHarness={(h) => selected.push(h)}
        onSelectModel={() => undefined}
      />
    ));
    flush();

    expect(screen.getByTestId("harness-meta").textContent).toContain("Available");
    expect(screen.getByTestId("harness-meta").textContent).toContain("steer");
    fireEvent.change(screen.getByLabelText("Harness"), { target: { value: "my-acp" } });
    expect(selected[0]?.id).toBe("my-acp");
  });

  it("renders free-text model input for pi/opencode, hides it for mock, and toggles custom model for listed descriptors", () => {
    const picked: string[] = [];
    const byoHarnesses: readonly HarnessDescriptor[] = [
      {
        id: "pi",
        kind: "pi",
        display_name: "Pi",
        binary_name: "pi",
        available: true,
        is_custom: false,
        models: [],
        capabilities: {
          supports_steer: true,
          supports_resume: true,
          supports_fork: true,
          supports_permission_mediation: true,
          supports_plan_mode: true,
        },
      },
      {
        id: "opencode",
        kind: "acp",
        display_name: "OpenCode",
        binary_name: "opencode",
        available: true,
        is_custom: false,
        models: [],
        capabilities: {
          supports_steer: true,
          supports_resume: true,
          supports_fork: true,
          supports_permission_mediation: true,
          supports_plan_mode: false,
        },
      },
      {
        id: "mock",
        kind: "mock",
        display_name: "Mock Harness",
        binary_name: "mock",
        available: true,
        is_custom: false,
        models: [],
        capabilities: {
          supports_steer: true,
          supports_resume: false,
          supports_fork: false,
          supports_permission_mediation: false,
          supports_plan_mode: true,
        },
      },
      {
        id: "listed-acp",
        kind: "acp",
        display_name: "Listed ACP",
        binary_name: "listed-acp",
        available: true,
        is_custom: true,
        default_model: "opencode-go/glm-5.3-flash",
        models: ["opencode-go/glm-5.3-flash", "opencode-go/deepseek-v4.1-flash"],
        capabilities: {
          supports_steer: true,
          supports_resume: true,
          supports_fork: false,
          supports_permission_mediation: true,
          supports_plan_mode: false,
        },
      },
    ];

    const piView = render(() => (
      <HarnessPicker
        harnesses={byoHarnesses}
        selectedHarnessId="pi"
        selectedModel=""
        onSelectHarness={() => undefined}
        onSelectModel={(m) => picked.push(m)}
      />
    ));
    flush();
    const piInput = screen.getByTestId("harness-model-input") as HTMLInputElement;
    expect(piInput.placeholder).toBe("Model (e.g. provider/model)");
    fireEvent.input(piInput, {
      target: { value: "openrouter/~deepseek/deepseek-flash-latest" },
    });
    expect(picked.at(-1)).toBe("openrouter/~deepseek/deepseek-flash-latest");
    piView.unmount();

    const ocView = render(() => (
      <HarnessPicker
        harnesses={byoHarnesses}
        selectedHarnessId="opencode"
        selectedModel=""
        onSelectHarness={() => undefined}
        onSelectModel={(m) => picked.push(m)}
      />
    ));
    flush();
    const ocInput = screen.getByTestId("harness-model-input") as HTMLInputElement;
    expect(ocInput.placeholder).toBe("Model (e.g. provider/model)");
    fireEvent.input(ocInput, { target: { value: "opencode-go/deepseek-v4.1-flash" } });
    expect(picked.at(-1)).toBe("opencode-go/deepseek-v4.1-flash");
    ocView.unmount();

    const mockView = render(() => (
      <HarnessPicker
        harnesses={byoHarnesses}
        selectedHarnessId="mock"
        selectedModel=""
        onSelectHarness={() => undefined}
        onSelectModel={() => undefined}
      />
    ));
    flush();
    expect(screen.queryByLabelText("Model")).toBeNull();
    mockView.unmount();

    const [threadId, setThreadId] = createSignal("thr_listed_a");
    const [model, setModel] = createSignal("opencode-go/glm-5.3-flash-x");
    render(() => (
      <HarnessPicker
        threadId={threadId()}
        harnesses={byoHarnesses}
        selectedHarnessId="listed-acp"
        selectedModel={model()}
        onSelectHarness={() => undefined}
        onSelectModel={(m) => {
          picked.push(m);
          setModel(m);
        }}
      />
    ));
    flush();

    // B2: Starting on an unlisted model keeps input mounted while clearing to "" or typing a listed name.
    const stickyInput = screen.getByTestId("harness-model-input") as HTMLInputElement;
    stickyInput.focus();
    fireEvent.input(stickyInput, { target: { value: "" } });
    flush();
    expect(screen.getByTestId("harness-model-input")).toBe(stickyInput);
    fireEvent.input(stickyInput, { target: { value: "opencode-go/deepseek-v4.1-flash" } });
    flush();
    expect(screen.getByTestId("harness-model-input")).toBe(stickyInput);

    // B3 + N1: Click List focuses select, then switching from model B -> Custom -> List restores model B and focuses both ways.
    fireEvent.click(screen.getByRole("button", { name: "Choose listed model" }));
    flush();
    let modelSelect = screen.getByLabelText("Model") as HTMLSelectElement;
    expect(modelSelect.tagName).toBe("SELECT");
    expect(document.activeElement).toBe(modelSelect);
    fireEvent.change(modelSelect, { target: { value: "opencode-go/deepseek-v4.1-flash" } });
    flush();
    expect(model()).toBe("opencode-go/deepseek-v4.1-flash");
    fireEvent.change(modelSelect, { target: { value: "__oap_custom_model__" } });
    flush();
    const customInput = screen.getByTestId("harness-model-input") as HTMLInputElement;
    expect(customInput.tagName).toBe("INPUT");
    expect(document.activeElement).toBe(customInput);
    fireEvent.input(customInput, { target: { value: "ollama/qwen3-coder" } });
    flush();
    expect(picked.at(-1)).toBe("ollama/qwen3-coder");
    fireEvent.click(screen.getByRole("button", { name: "Choose listed model" }));
    flush();
    modelSelect = screen.getByLabelText("Model") as HTMLSelectElement;
    expect(modelSelect.tagName).toBe("SELECT");
    expect(document.activeElement).toBe(modelSelect);
    expect(model()).toBe("opencode-go/deepseek-v4.1-flash");

    // N2: Switching threadId on the same harness exits custom mode when the new thread uses a listed model.
    fireEvent.change(modelSelect, { target: { value: "__oap_custom_model__" } });
    flush();
    expect(screen.getByTestId("harness-model-input").tagName).toBe("INPUT");
    setThreadId("thr_listed_b");
    setModel("opencode-go/glm-5.3-flash");
    flush();
    expect(screen.getByLabelText("Model").tagName).toBe("SELECT");
  });

  it("persists durable review comments in localStorage and formats quoted path:line feedback", () => {
    const map = {
      thr_1: [
        {
          id: "rc_1",
          filePath: "src/app.ts",
          line: 42,
          side: "new" as const,
          body: "Check null return here",
        },
      ],
    };
    expect(writePersistedReviewComments(map)).toBe(true);
    expect(readPersistedReviewComments()).toEqual(map);
    expect(formatReviewCommentsForComposer(map.thr_1)).toContain("> src/app.ts:42 (new)");
    expect(formatReviewCommentsForComposer(map.thr_1)).toContain("> Check null return here");
  });

  it("previews all 6 workflows inspectably via chips and slash menu before inserting", () => {
    expect(WORKFLOW_DEFINITIONS.map((w) => w.label)).toEqual([
      "Plan",
      "Implement",
      "Debug",
      "Verify",
      "Review",
      "Handoff",
    ]);
    expect(matchSlashEntries("/pl").map((e) => e.command)).toEqual(["/plan"]);

    let draftText = "";
    const modes: string[] = [];
    let handoffOpened = 0;
    render(() => (
      <ThreadComposer
        threadId="thr_1"
        interactionMode="build"
        isActiveTurn={false}
        queue={[]}
        draft={{ ...EMPTY_THREAD_DRAFT, text: "/pl" }}
        approvalRedirectNotice={null}
        onDismissRedirectNotice={() => undefined}
        onDraftChange={(p) => {
          if (p.text !== undefined) {
            draftText = p.text;
          }
        }}
        onSend={() => undefined}
        onInterrupt={() => undefined}
        onToggleMode={() => undefined}
        onSetInteractionMode={(m) => modes.push(m)}
        onOpenHandoff={() => {
          handoffOpened += 1;
        }}
        onEditQueued={() => undefined}
        onPromoteQueued={() => undefined}
        onRemoveQueued={() => undefined}
      />
    ));
    flush();

    expect(screen.getByTestId("composer-slash-menu").textContent).toContain("/plan");
    fireEvent.click(screen.getByRole("button", { name: "Plan" }));
    flush();
    expect(screen.getByTestId("workflow-preview-card").textContent).toContain("Mode: Plan");
    fireEvent.click(screen.getByRole("button", { name: "Insert into composer" }));
    expect(draftText).toContain("propose a minimal plan");
    expect(modes).toEqual(["plan"]);

    fireEvent.click(screen.getByRole("button", { name: "Handoff" }));
    expect(handoffOpened).toBe(1);
  });

  it("streams ephemeral turn_delta entries without touching latestSeq and clears on turn.message", () => {
    const store = createCockpitStore();
    store.applySnapshot({
      type: "snapshot",
      event_log_id: "log_ephem",
      latest_seq: 10,
      projects: [],
      workspaces: [],
      threads: [SAMPLE_THREAD],
      approvals: [],
    });
    flush();

    store.applyTurnDelta({
      type: "turn_delta",
      thread_id: "thr_1",
      turn_id: "trn_2",
      item_id: "msg_ephem",
      channel: "text",
      delta: "Hello ",
      created_at_ms: 5000,
    });
    store.applyTurnDelta({
      type: "turn_delta",
      thread_id: "thr_1",
      turn_id: "trn_2",
      item_id: "msg_ephem",
      channel: "text",
      delta: "world",
      created_at_ms: 5001,
    });
    flush();

    expect(store.state.latestSeq).toBe(10);
    expect(store.state.eventLogId).toBe("log_ephem");
    const projected = mergeEphemeralDeltas(
      deriveVisibleTimelineItems(store.getThreadEvents("thr_1"), "all"),
      store.getThreadEphemeralDeltas("thr_1"),
    );
    expect(projected).toHaveLength(1);
    expect(projected[0]).toMatchObject({ kind: "message", content: "Hello world" });

    store.applyEventBatch([
      {
        seq: 11,
        event_log_id: "log_ephem",
        event: {
          kind: "turn.message",
          thread_id: "thr_1",
          turn_id: "trn_2",
          item_id: "msg_ephem",
          role: "assistant",
          content: "Hello world!",
          created_at_ms: 5002,
        },
      },
    ]);
    flush();
    expect(store.getThreadEphemeralDeltas("thr_1")).toHaveLength(0);
    expect(store.state.latestSeq).toBe(11);
  });

  it("updates --oap-keyboard-inset from visualViewport and resets on dispose", () => {
    const listeners = new Map<string, Set<() => void>>();
    const vv = {
      height: 500,
      offsetTop: 0,
      addEventListener: (type: string, cb: () => void) => {
        if (!listeners.has(type)) {
          listeners.set(type, new Set());
        }
        listeners.get(type)!.add(cb);
      },
      removeEventListener: (type: string, cb: () => void) => {
        listeners.get(type)?.delete(cb);
      },
    };
    const fakeWin = {
      innerHeight: 844,
      visualViewport: vv,
      addEventListener: () => undefined,
      removeEventListener: () => undefined,
    } as unknown as Window;
    const detach = attachVisualViewportInset(fakeWin, document.documentElement);
    expect(document.documentElement.style.getPropertyValue("--oap-keyboard-inset")).toBe("344px");
    detach();
    expect(document.documentElement.style.getPropertyValue("--oap-keyboard-inset")).toBe("0px");
  });

  it("keeps alternating text and reasoning ephemeral deltas keyed by item and channel (R1)", () => {
    const store = createCockpitStore();
    store.applySnapshot({
      type: "snapshot",
      event_log_id: "log_chan",
      latest_seq: 1,
      projects: [],
      workspaces: [],
      threads: [SAMPLE_THREAD],
      approvals: [],
    });
    store.applyTurnDelta({
      type: "turn_delta",
      thread_id: "thr_1",
      turn_id: "trn_2",
      item_id: "msg_shared",
      channel: "text",
      delta: "One",
      created_at_ms: 1000,
    });
    store.applyTurnDelta({
      type: "turn_delta",
      thread_id: "thr_1",
      turn_id: "trn_2",
      item_id: "msg_shared",
      channel: "reasoning",
      delta: "think",
      created_at_ms: 1001,
    });
    store.applyTurnDelta({
      type: "turn_delta",
      thread_id: "thr_1",
      turn_id: "trn_2",
      item_id: "msg_shared",
      channel: "text",
      delta: "Two",
      created_at_ms: 1002,
    });
    flush();

    const projected = mergeEphemeralDeltas(
      deriveVisibleTimelineItems(store.getThreadEvents("thr_1"), "all"),
      store.getThreadEphemeralDeltas("thr_1"),
    );
    expect(projected).toHaveLength(1);
    expect(projected[0]).toMatchObject({ kind: "message", content: "OneTwo" });
    expect(store.getThreadEphemeralDeltas("thr_1")).toHaveLength(2);
  });

  it("documents --token / OAP_AUTH_TOKEN in AuthModal and scopes sw.js cleanup cleanly (R1)", () => {
    render(() => <AuthModal open={true} onSubmit={() => undefined} />);
    flush();
    expect(document.body.textContent).toContain("--token");
    expect(document.body.textContent).toContain("OAP_AUTH_TOKEN");

    const swPath = join(dirname(fileURLToPath(import.meta.url)), "../public/sw.js");
    const sw = readFileSync(swPath, "utf8");
    expect(sw).toContain('k.startsWith("oap-cockpit-shell-") && k !== SHELL_CACHE');
    expect(sw).not.toMatch(/addAll\(SHELL_ASSETS\)\)\.catch/);
  });

  it("recovers auth modal after server restart WS rejection and stays connected when logout fails (R1)", async () => {
    let authStatusPayload = { auth_required: true, authenticated: true };
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = String(input);
      if (url.endsWith("/api/v1/auth/status")) {
        return new Response(JSON.stringify(authStatusPayload), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (url.endsWith("/api/v1/auth/logout")) {
        return new Response(null, { status: 500 });
      }
      return new Response(null, { status: 404 });
    });

    const origWs = globalThis.WebSocket;
    interface StubSocket {
      readyState: number;
      onopen: ((ev: Event) => void) | null;
      onmessage: ((ev: MessageEvent) => void) | null;
      onclose: ((ev: CloseEvent) => void) | null;
      onerror: ((ev: Event) => void) | null;
      send: () => void;
      close: () => void;
    }
    const sockets: StubSocket[] = [];
    const StubWs = function StubWs(this: StubSocket) {
      const inst: StubSocket = {
        readyState: 0,
        onopen: null,
        onmessage: null,
        onclose: null,
        onerror: null,
        send: () => undefined,
        close: () => {
          inst.readyState = 3;
        },
      };
      sockets.push(inst);
      return inst;
    } as unknown as typeof WebSocket;
    Object.defineProperty(globalThis, "WebSocket", { configurable: true, value: StubWs });

    try {
      render(() => <App wsUrl="ws://127.0.0.1:47319/ws" />);
      await vi.waitFor(() => {
        expect(sockets.length).toBeGreaterThan(0);
      });
      const ws1 = sockets[0]!;
      ws1.readyState = 1;
      ws1.onopen?.(new Event("open"));
      ws1.onmessage?.(
        new MessageEvent("message", {
          data: JSON.stringify({
            type: "connected",
            version: "2.0.0",
            event_log_id: "log_auth",
            latest_seq: 0,
            server_time_ms: 1000,
          }),
        }),
      );
      flush();

      // Failed logout keeps Sign out visible and displays error banner instead of falsely disconnecting.
      fireEvent.click(screen.getByRole("button", { name: "Sign out" }));
      await vi.waitFor(() => {
        expect(screen.getByTestId("signout-error-banner")).toBeTruthy();
      });
      expect(screen.getByRole("button", { name: "Sign out" })).toBeTruthy();

      // Server restart closes ws1, then rejects the reconnect handshake before `connected` arrives.
      authStatusPayload = { auth_required: true, authenticated: false };
      ws1.readyState = 3;
      ws1.onclose?.(new CloseEvent("close", { code: 1006 }));
      await vi.waitFor(() => {
        expect(sockets.length).toBe(2);
      });
      const ws2 = sockets[1]!;
      ws2.readyState = 3;
      ws2.onclose?.(new CloseEvent("close", { code: 1006 }));
      await vi.waitFor(() => {
        expect(screen.getByRole("dialog", { name: "Sign in to Open Agent Platform" })).toBeTruthy();
      });
      expect(document.body.textContent).toContain("Session expired after server restart");
      expect(fetchSpy).toHaveBeenCalledWith("/api/v1/auth/status", expect.anything());
    } finally {
      Object.defineProperty(globalThis, "WebSocket", { configurable: true, value: origWs });
    }
  });

  it("wires Tauri 2 connect card, quit guard, deep links, lifecycle, and live run counts (R1)", async () => {
    expect(isTauriRuntime()).toBe(false);

    const invoked: Array<{ cmd: string; args?: Record<string, unknown> }> = [];
    const handlers = new Map<string, (ev: { event: string; payload: unknown }) => void>();
    const origTauri = (window as unknown as Record<string, unknown>).__TAURI__;
    (window as unknown as Record<string, unknown>).__TAURI__ = {
      core: {
        invoke: async (cmd: string, args?: Record<string, unknown>) => {
          invoked.push({ cmd, args });
          if (cmd === "oap_runtime_info") {
            return {
              mode: "desktop_local",
              platform: "linux",
              server_url: "http://127.0.0.1:47319",
              server_owned: true,
              has_auth_token: true,
              remote_host: null,
              attention_count: 0,
              active_runs: 0,
              quit_guard_pending: false,
              connectivity_stage: "stage1",
              startup_note: null,
              app_version: "2.0.0",
            };
          }
          if (cmd === "oap_set_remote_host") {
            return args?.url ?? null;
          }
          if (cmd === "oap_confirm_quit") {
            return { decision: args?.allow ? "allow_close" : "stay_open" };
          }
          return args?.count ?? 0;
        },
      },
      event: {
        listen: async (event: string, cb: (ev: { event: string; payload: unknown }) => void) => {
          handlers.set(event, cb);
          return () => handlers.delete(event);
        },
      },
    };

    const sent: Array<Record<string, unknown>> = [];
    let activeWs: { emitOpen: () => void; emitFrame: (f: unknown) => void } | null = null;
    const store = createCockpitStore();
    const conn = new OapConnection({
      url: "ws://127.0.0.1:47319/ws",
      socketFactory: () => {
        const ws: WebSocketLike & { emitOpen: () => void; emitFrame: (f: unknown) => void } = {
          readyState: 0,
          onopen: null,
          onmessage: null,
          onclose: null,
          onerror: null,
          send: (d) => sent.push(JSON.parse(d) as Record<string, unknown>),
          close: () => undefined,
          emitOpen: () => {
            (ws as { readyState: number }).readyState = 1;
            ws.onopen?.(new Event("open"));
          },
          emitFrame: (f) => {
            ws.onmessage?.(new MessageEvent("message", { data: JSON.stringify(f) }));
          },
        };
        activeWs = ws;
        return ws;
      },
      onStateChange: (st) => store.setConnectionState(st),
      onSnapshot: (snap) => store.applySnapshot(snap),
      onEventBatch: (evs) => store.applyEventBatch(evs),
    });

    try {
      conn.connect();
      render(() => <App store={store} connection={conn} />);
      activeWs!.emitOpen();
      activeWs!.emitFrame({
        type: "connected",
        version: "2.0.0",
        event_log_id: "log_t",
        latest_seq: 1,
        server_time_ms: 1000,
      });
      activeWs!.emitFrame({
        type: "snapshot",
        event_log_id: "log_t",
        latest_seq: 1,
        projects: [
          {
            id: "proj_1",
            name: "oap",
            root_path: "/repo",
            default_trust_mode: "native_local",
            default_harness: "codex",
            created_at_ms: 1000,
            updated_at_ms: 1000,
          },
        ],
        workspaces: [
          {
            id: "ws_1",
            project_id: "proj_1",
            name: "main",
            kind: "local_dir",
            trust_mode: "native_local",
            path: "/repo",
            archived: false,
            created_at_ms: 1000,
            updated_at_ms: 1000,
          },
        ],
        threads: [
          { ...SAMPLE_THREAD, id: "thr_codex", harness: "codex", status: "working" },
          { ...SAMPLE_THREAD, id: "thr_2", title: "Second", harness: "claude", status: "ready" },
        ],
        approvals: [],
      });
      await Promise.resolve();
      await Promise.resolve();
      flush();

      // Respond to harness.list with Claude FIRST, then Codex -> thr_codex MUST stay on codex on Send!
      const listRpc = sent.find((f) => f.type === "rpc" && f.method === "harness.list");
      expect(listRpc).toBeTruthy();
      activeWs!.emitFrame({
        type: "rpc_result",
        id: listRpc!.id,
        result: {
          harnesses: [
            SAMPLE_HARNESSES[0],
            {
              id: "codex-stock",
              kind: "codex",
              display_name: "Codex",
              binary_name: "codex",
              available: true,
              is_custom: false,
              models: ["gpt-5"],
              capabilities: {
                supports_steer: true,
                supports_resume: true,
                supports_fork: true,
                supports_permission_mediation: false,
                supports_plan_mode: false,
              },
            },
          ],
        },
      });
      await Promise.resolve();
      await Promise.resolve();
      flush();

      const harnessSelect = screen.getByLabelText("Harness") as HTMLSelectElement;
      expect(harnessSelect.value).toBe("codex-stock");
      fireEvent.input(screen.getByLabelText("Thread composer"), {
        target: { value: "Hello codex" },
      });
      flush();
      fireEvent.click(screen.getByRole("button", { name: "Steer" }));
      flush();
      const sendRpc = sent.find((f) => f.type === "rpc" && f.method === "thread.send");
      expect(sendRpc?.params).not.toHaveProperty("harness_id", "claude-stock");

      // Active run count synced to Tauri shell.
      expect(invoked.some((c) => c.cmd === "oap_set_active_runs" && c.args?.count === 1)).toBe(
        true,
      );

      // Deep-link prefill populates composer without sending; open_thread switches thread read-only.
      const sendCountBefore = sent.filter(
        (f) => f.type === "rpc" && f.method === "thread.send",
      ).length;
      handlers.get("oap://deep-link")?.({
        event: "oap://deep-link",
        payload: { kind: "prefill_compose", text: "Draft from deep link" },
      });
      flush();
      expect((screen.getByLabelText("Thread composer") as HTMLTextAreaElement).value).toBe(
        "Hello codex\n\nDraft from deep link",
      );
      expect(sent.filter((f) => f.type === "rpc" && f.method === "thread.send")).toHaveLength(
        sendCountBefore,
      );

      handlers.get("oap://deep-link")?.({
        event: "oap://deep-link",
        payload: { kind: "open_thread", thread_id: "thr_2" },
      });
      flush();
      expect(store.state.selectedThreadId).toBe("thr_2");

      // Lifecycle background flushes drafts; foreground resyncs connection.
      const resyncSpy = vi.spyOn(conn, "resync");
      handlers.get("oap://lifecycle")?.({
        event: "oap://lifecycle",
        payload: { state: "foreground" },
      });
      expect(resyncSpy).toHaveBeenCalledWith(true);

      // Quit guard dialog invokes oap_confirm_quit({ allow: false }).
      handlers.get("oap://quit-guard-requested")?.({
        event: "oap://quit-guard-requested",
        payload: { active_runs: 1 },
      });
      flush();
      fireEvent.click(screen.getByRole("button", { name: "Keep running" }));
      await Promise.resolve();
      expect(invoked.some((c) => c.cmd === "oap_confirm_quit" && c.args?.allow === false)).toBe(
        true,
      );

      // Standalone component coverage for Connect Card + QuitGuardDialog.
      const urls: string[] = [];
      render(() => (
        <TauriConnectCard
          open={true}
          onConnect={(u) => {
            urls.push(u);
          }}
        />
      ));
      flush();
      const hostInput = screen.getByLabelText("Host URL");
      fireEvent.input(hostInput, { target: { value: "http://100.64.0.10:47319" } });
      flush();
      fireEvent.submit(hostInput.closest("form")!);
      expect(urls).toEqual(["http://100.64.0.10:47319"]);

      render(() => (
        <QuitGuardDialog
          open={true}
          activeRuns={2}
          onStayOpen={() => undefined}
          onQuitAnyway={() => undefined}
        />
      ));
      flush();
      expect(screen.getByText(/2 agent turns are still running/)).toBeTruthy();
    } finally {
      conn.dispose();
      if (origTauri === undefined) {
        delete (window as unknown as Record<string, unknown>).__TAURI__;
      } else {
        (window as unknown as Record<string, unknown>).__TAURI__ = origTauri;
      }
    }
  });

  it("fails closed on truncated TrustConfigModal status (R2)", () => {
    const granted: string[] = [];
    const truncatedStatus = {
      workspace_id: "ws_1",
      trust_mode: "native_local" as const,
      detected_configs: [".oap.yaml"],
      config_digest: "sha256:truncated",
      trusted: false,
      truncated: true,
    };
    render(() => (
      <TrustConfigModal
        open={true}
        workspaceId="ws_1"
        workspaceName="oap-main"
        status={truncatedStatus}
        onClose={() => undefined}
        onGrantTrust={(_, digest) => granted.push(digest)}
      />
    ));
    flush();

    expect(screen.getByTestId("trust-config-truncated-badge").textContent).toBe("Incomplete");
    expect(screen.getByTestId("trust-config-truncated").textContent).toContain("4,096-entry");
    const trustBtn = screen.getByRole("button", { name: "Trust repo config" }) as HTMLButtonElement;
    expect(trustBtn.disabled).toBe(true);
    fireEvent.click(trustBtn);
    expect(granted).toEqual([]);
  });

  it("shows workspace-loading before first snapshot and handles R2 Tauri guards, deferred append deep link, startup note, and HTTPS card", async () => {
    const invoked: Array<{ cmd: string; args?: Record<string, unknown> }> = [];
    const handlers = new Map<string, (ev: { event: string; payload: unknown }) => void>();
    const origTauri = (window as unknown as Record<string, unknown>).__TAURI__;
    (window as unknown as Record<string, unknown>).__TAURI__ = {
      core: {
        invoke: async (cmd: string, args?: Record<string, unknown>) => {
          invoked.push({ cmd, args });
          if (cmd === "oap_runtime_info") {
            return {
              mode: "desktop_local",
              platform: "linux",
              server_url: null,
              server_owned: false,
              has_auth_token: false,
              remote_host: null,
              attention_count: 0,
              active_runs: 0,
              quit_guard_pending: false,
              connectivity_stage: "stage1",
              startup_note: "Local server failed to bind port 47319.",
              app_version: "2.0.0",
            };
          }
          return args?.count ?? 0;
        },
      },
      event: {
        listen: async (event: string, cb: (ev: { event: string; payload: unknown }) => void) => {
          handlers.set(event, cb);
          return () => handlers.delete(event);
        },
      },
    };

    let activeWs: { emitOpen: () => void; emitFrame: (f: unknown) => void } | null = null;
    const store = createCockpitStore();
    const conn = new OapConnection({
      url: "ws://127.0.0.1:47319/ws",
      socketFactory: () => {
        const ws: WebSocketLike & { emitOpen: () => void; emitFrame: (f: unknown) => void } = {
          readyState: 0,
          onopen: null,
          onmessage: null,
          onclose: null,
          onerror: null,
          send: () => undefined,
          close: () => undefined,
          emitOpen: () => {
            (ws as { readyState: number }).readyState = 1;
            ws.onopen?.(new Event("open"));
          },
          emitFrame: (f) => {
            ws.onmessage?.(new MessageEvent("message", { data: JSON.stringify(f) }));
          },
        };
        activeWs = ws;
        return ws;
      },
      onStateChange: (st) => store.setConnectionState(st),
      onSnapshot: (snap) => store.applySnapshot(snap),
      onEventBatch: (evs) => store.applyEventBatch(evs),
    });

    try {
      conn.connect();
      render(() => <App store={store} connection={conn} />);
      flush();

      // Cold start before first snapshot renders Loading workspace instead of OnboardingEmptyState.
      expect(screen.getByTestId("workspace-loading").textContent).toContain("Loading workspace…");
      expect(screen.queryByRole("heading", { name: "Get started" })).toBeNull();

      await vi.waitFor(() => {
        expect(screen.getByTestId("desktop-startup-note").textContent).toContain(
          "Local server failed to bind port 47319.",
        );
      });

      // Emit TWO prefill_compose links BEFORE snapshot arrives -> both queued and preserved in order.
      handlers.get("oap://deep-link")?.({
        event: "oap://deep-link",
        payload: { kind: "prefill_compose", text: "Deferred first" },
      });
      handlers.get("oap://deep-link")?.({
        event: "oap://deep-link",
        payload: { kind: "prefill_compose", text: "Deferred second" },
      });

      activeWs!.emitOpen();
      activeWs!.emitFrame({
        type: "connected",
        version: "2.0.0",
        event_log_id: "log_r2",
        latest_seq: 1,
        server_time_ms: 1000,
      });
      activeWs!.emitFrame({
        type: "snapshot",
        event_log_id: "log_r2",
        latest_seq: 1,
        projects: [
          {
            id: "proj_1",
            name: "oap",
            root_path: "/repo",
            default_trust_mode: "native_local",
            default_harness: "codex",
            created_at_ms: 1000,
            updated_at_ms: 1000,
          },
        ],
        workspaces: [
          {
            id: "ws_1",
            project_id: "proj_1",
            name: "main",
            kind: "local_dir",
            trust_mode: "native_local",
            path: "/repo",
            archived: false,
            created_at_ms: 1000,
            updated_at_ms: 1000,
          },
        ],
        threads: [
          { ...SAMPLE_THREAD, id: "thr_appr", status: "approval" },
          { ...SAMPLE_THREAD, id: "thr_wait", status: "waiting" },
          { ...SAMPLE_THREAD, id: "thr_in", status: "input" },
        ],
        approvals: [],
      });
      await Promise.resolve();
      await Promise.resolve();
      flush();

      // approval, waiting, and input threads ALL count toward Tauri quit guard active runs.
      expect(invoked.some((c) => c.cmd === "oap_set_active_runs" && c.args?.count === 3)).toBe(
        true,
      );

      // Both deferred prefills populated composer in arrival order after hydration.
      const composer = screen.getByLabelText("Thread composer") as HTMLTextAreaElement;
      expect(composer.value).toBe("Deferred first\n\nDeferred second");

      // Subsequent prefill_compose appends instead of overwriting unsent draft and surfaces notice.
      handlers.get("oap://deep-link")?.({
        event: "oap://deep-link",
        payload: { kind: "prefill_compose", text: "Third link text" },
      });
      flush();
      expect(composer.value).toBe("Deferred first\n\nDeferred second\n\nThird link text");
      expect(document.body.textContent).toContain("Appended deep-link text to your unsent draft.");

      // Mobile connect card recommends HTTPS via tailscale serve.
      render(() => <TauriConnectCard open={true} onConnect={() => undefined} />);
      flush();
      expect(document.body.textContent).toContain("https://my-host.tailnet.ts.net");
      expect(document.body.textContent).toContain("tailscale serve");
    } finally {
      conn.dispose();
      if (origTauri === undefined) {
        delete (window as unknown as Record<string, unknown>).__TAURI__;
      } else {
        (window as unknown as Record<string, unknown>).__TAURI__ = origTauri;
      }
    }
  });

  it("preserves FIFO thread-to-compose pairing across multiple pre-hydration deep links (R5)", async () => {
    const origTauri = (window as unknown as Record<string, unknown>).__TAURI__;
    const handlers = new Map<string, (event: { event: string; payload: unknown }) => void>();
    (window as unknown as Record<string, unknown>).__TAURI__ = {
      core: {
        invoke: vi.fn(async () => null),
      },
      event: {
        listen: vi.fn(
          async (name: string, cb: (event: { event: string; payload: unknown }) => void) => {
            handlers.set(name, cb);
            return () => {
              handlers.delete(name);
            };
          },
        ),
      },
    };

    window.localStorage.clear();
    let activeWs: { emitOpen: () => void; emitFrame: (f: unknown) => void } | null = null;
    const store = createCockpitStore();
    const conn = new OapConnection({
      url: "ws://127.0.0.1:47319/ws",
      socketFactory: () => {
        const ws: WebSocketLike & { emitOpen: () => void; emitFrame: (f: unknown) => void } = {
          readyState: 0,
          onopen: null,
          onmessage: null,
          onclose: null,
          onerror: null,
          send: () => undefined,
          close: () => undefined,
          emitOpen: () => {
            (ws as { readyState: number }).readyState = 1;
            ws.onopen?.(new Event("open"));
          },
          emitFrame: (f) => {
            ws.onmessage?.(new MessageEvent("message", { data: JSON.stringify(f) }));
          },
        };
        activeWs = ws;
        return ws;
      },
      onStateChange: (st) => store.setConnectionState(st),
      onSnapshot: (snap) => store.applySnapshot(snap),
      onEventBatch: (evs) => store.applyEventBatch(evs),
    });
    try {
      conn.connect();
      render(() => <App store={store} connection={conn} />);
      flush();
      await vi.waitFor(() => {
        expect(handlers.has("oap://deep-link")).toBe(true);
      });

      // Emit TWO open_thread + prefill_compose pairs BEFORE snapshot arrives.
      handlers.get("oap://deep-link")?.({
        event: "oap://deep-link",
        payload: { kind: "open_thread", thread_id: "thr_a" },
      });
      handlers.get("oap://deep-link")?.({
        event: "oap://deep-link",
        payload: { kind: "prefill_compose", text: "Draft for A" },
      });
      handlers.get("oap://deep-link")?.({
        event: "oap://deep-link",
        payload: { kind: "open_thread", thread_id: "thr_b" },
      });
      handlers.get("oap://deep-link")?.({
        event: "oap://deep-link",
        payload: { kind: "prefill_compose", text: "Draft for B" },
      });

      activeWs!.emitOpen();
      activeWs!.emitFrame({
        type: "connected",
        version: "2.0.0",
        event_log_id: "log_r5_dl",
        latest_seq: 1,
        server_time_ms: 1000,
      });
      activeWs!.emitFrame({
        type: "snapshot",
        event_log_id: "log_r5_dl",
        latest_seq: 1,
        projects: [
          {
            id: "proj_1",
            name: "oap",
            root_path: "/repo",
            default_trust_mode: "native_local",
            default_harness: "codex",
            created_at_ms: 1000,
            updated_at_ms: 1000,
          },
        ],
        workspaces: [
          {
            id: "ws_1",
            project_id: "proj_1",
            name: "main",
            kind: "local_dir",
            trust_mode: "native_local",
            path: "/repo",
            archived: false,
            created_at_ms: 1000,
            updated_at_ms: 1000,
          },
        ],
        threads: [
          { ...SAMPLE_THREAD, id: "thr_a", title: "Thread A" },
          { ...SAMPLE_THREAD, id: "thr_b", title: "Thread B" },
        ],
        approvals: [],
      });
      await Promise.resolve();
      await Promise.resolve();
      flush();

      expect(screen.getByRole("heading", { name: "Thread B" })).toBeTruthy();
      const composer = screen.getByLabelText("Thread composer") as HTMLTextAreaElement;
      expect(composer.value).toBe("Draft for B");

      fireEvent.click(screen.getByRole("button", { name: /Thread A/ }));
      flush();
      expect((screen.getByLabelText("Thread composer") as HTMLTextAreaElement).value).toBe(
        "Draft for A",
      );
    } finally {
      conn.dispose();
      if (origTauri === undefined) {
        delete (window as unknown as Record<string, unknown>).__TAURI__;
      } else {
        (window as unknown as Record<string, unknown>).__TAURI__ = origTauri;
      }
    }
  });

  it("does not stall valid post-hydration deep links behind an unknown open_thread (R6)", async () => {
    const origTauri = (window as unknown as Record<string, unknown>).__TAURI__;
    const handlers = new Map<string, (event: { event: string; payload: unknown }) => void>();
    (window as unknown as Record<string, unknown>).__TAURI__ = {
      core: { invoke: vi.fn(async () => null) },
      event: {
        listen: vi.fn(
          async (name: string, cb: (event: { event: string; payload: unknown }) => void) => {
            handlers.set(name, cb);
            return () => {
              handlers.delete(name);
            };
          },
        ),
      },
    };
    window.localStorage.clear();
    let activeWs: { emitOpen: () => void; emitFrame: (f: unknown) => void } | null = null;
    const store = createCockpitStore();
    const conn = new OapConnection({
      url: "ws://127.0.0.1:47319/ws",
      socketFactory: () => {
        const ws: WebSocketLike & { emitOpen: () => void; emitFrame: (f: unknown) => void } = {
          readyState: 0,
          onopen: null,
          onmessage: null,
          onclose: null,
          onerror: null,
          send: () => undefined,
          close: () => undefined,
          emitOpen: () => {
            (ws as { readyState: number }).readyState = 1;
            ws.onopen?.(new Event("open"));
          },
          emitFrame: (f) => {
            ws.onmessage?.(new MessageEvent("message", { data: JSON.stringify(f) }));
          },
        };
        activeWs = ws;
        return ws;
      },
      onStateChange: (st) => store.setConnectionState(st),
      onSnapshot: (snap) => store.applySnapshot(snap),
      onEventBatch: (evs) => store.applyEventBatch(evs),
    });
    try {
      conn.connect();
      render(() => <App store={store} connection={conn} />);
      flush();
      await vi.waitFor(() => {
        expect(handlers.has("oap://deep-link")).toBe(true);
      });
      activeWs!.emitOpen();
      activeWs!.emitFrame({
        type: "connected",
        version: "2.0.0",
        event_log_id: "log_r6_dl",
        latest_seq: 1,
        server_time_ms: 1000,
      });
      activeWs!.emitFrame({
        type: "snapshot",
        event_log_id: "log_r6_dl",
        latest_seq: 1,
        projects: [
          {
            id: "proj_1",
            name: "oap",
            root_path: "/repo",
            default_trust_mode: "native_local",
            default_harness: "codex",
            created_at_ms: 1000,
            updated_at_ms: 1000,
          },
        ],
        workspaces: [
          {
            id: "ws_1",
            project_id: "proj_1",
            name: "main",
            kind: "local_dir",
            trust_mode: "native_local",
            path: "/repo",
            archived: false,
            created_at_ms: 1000,
            updated_at_ms: 1000,
          },
        ],
        threads: [
          { ...SAMPLE_THREAD, id: "thr_a", title: "Thread A" },
          { ...SAMPLE_THREAD, id: "thr_b", title: "Thread B" },
        ],
        approvals: [],
      });
      await Promise.resolve();
      await Promise.resolve();
      flush();

      // Post-hydration unknown thread suppresses immediately following paired prefill_compose
      // (preventing leakage onto Thread A) and MUST NOT block later valid links.
      expect(screen.getByRole("heading", { name: "Thread A" })).toBeTruthy();
      handlers.get("oap://deep-link")?.({
        event: "oap://deep-link",
        payload: { kind: "open_thread", thread_id: "thr_missing" },
      });
      handlers.get("oap://deep-link")?.({
        event: "oap://deep-link",
        payload: { kind: "prefill_compose", text: "Do not leak to A" },
      });
      flush();
      expect((screen.getByLabelText("Thread composer") as HTMLTextAreaElement).value).toBe("");

      handlers.get("oap://deep-link")?.({
        event: "oap://deep-link",
        payload: { kind: "open_thread", thread_id: "thr_b" },
      });
      handlers.get("oap://deep-link")?.({
        event: "oap://deep-link",
        payload: { kind: "prefill_compose", text: "After missing" },
      });
      flush();

      expect(screen.getByRole("heading", { name: "Thread B" })).toBeTruthy();
      expect((screen.getByLabelText("Thread composer") as HTMLTextAreaElement).value).toBe(
        "After missing",
      );
    } finally {
      conn.dispose();
      if (origTauri === undefined) {
        delete (window as unknown as Record<string, unknown>).__TAURI__;
      } else {
        (window as unknown as Record<string, unknown>).__TAURI__ = origTauri;
      }
    }
  });

  it("preserves pre-hydration prefill_compose across an empty snapshot until the first thread arrives (R6)", async () => {
    const origTauri = (window as unknown as Record<string, unknown>).__TAURI__;
    const handlers = new Map<string, (event: { event: string; payload: unknown }) => void>();
    (window as unknown as Record<string, unknown>).__TAURI__ = {
      core: { invoke: vi.fn(async () => null) },
      event: {
        listen: vi.fn(
          async (name: string, cb: (event: { event: string; payload: unknown }) => void) => {
            handlers.set(name, cb);
            return () => {
              handlers.delete(name);
            };
          },
        ),
      },
    };
    window.localStorage.clear();
    let activeWs: { emitOpen: () => void; emitFrame: (f: unknown) => void } | null = null;
    const store = createCockpitStore();
    const conn = new OapConnection({
      url: "ws://127.0.0.1:47319/ws",
      socketFactory: () => {
        const ws: WebSocketLike & { emitOpen: () => void; emitFrame: (f: unknown) => void } = {
          readyState: 0,
          onopen: null,
          onmessage: null,
          onclose: null,
          onerror: null,
          send: () => undefined,
          close: () => undefined,
          emitOpen: () => {
            (ws as { readyState: number }).readyState = 1;
            ws.onopen?.(new Event("open"));
          },
          emitFrame: (f) => {
            ws.onmessage?.(new MessageEvent("message", { data: JSON.stringify(f) }));
          },
        };
        activeWs = ws;
        return ws;
      },
      onStateChange: (st) => store.setConnectionState(st),
      onSnapshot: (snap) => store.applySnapshot(snap),
      onEventBatch: (evs) => store.applyEventBatch(evs),
    });
    try {
      conn.connect();
      render(() => <App store={store} connection={conn} />);
      flush();
      await vi.waitFor(() => {
        expect(handlers.has("oap://deep-link")).toBe(true);
      });

      handlers.get("oap://deep-link")?.({
        event: "oap://deep-link",
        payload: { kind: "prefill_compose", text: "Saved on empty workspace" },
      });

      activeWs!.emitOpen();
      activeWs!.emitFrame({
        type: "connected",
        version: "2.0.0",
        event_log_id: "log_r6_empty",
        latest_seq: 1,
        server_time_ms: 1000,
      });
      activeWs!.emitFrame({
        type: "snapshot",
        event_log_id: "log_r6_empty",
        latest_seq: 1,
        projects: [
          {
            id: "proj_1",
            name: "oap",
            root_path: "/repo",
            default_trust_mode: "native_local",
            default_harness: "codex",
            created_at_ms: 1000,
            updated_at_ms: 1000,
          },
        ],
        workspaces: [
          {
            id: "ws_1",
            project_id: "proj_1",
            name: "main",
            kind: "local_dir",
            trust_mode: "native_local",
            path: "/repo",
            archived: false,
            created_at_ms: 1000,
            updated_at_ms: 1000,
          },
        ],
        threads: [],
        approvals: [],
      });
      await Promise.resolve();
      flush();

      // Post-hydration missing open_thread + paired compose + second empty snapshot MUST keep
      // the pre-queued empty-snapshot draft while suppressing the missing thread's paired compose.
      handlers.get("oap://deep-link")?.({
        event: "oap://deep-link",
        payload: { kind: "open_thread", thread_id: "thr_missing" },
      });
      handlers.get("oap://deep-link")?.({
        event: "oap://deep-link",
        payload: { kind: "prefill_compose", text: "Paired with missing" },
      });
      activeWs!.emitFrame({
        type: "snapshot",
        event_log_id: "log_r6_empty",
        latest_seq: 2,
        projects: [
          {
            id: "proj_1",
            name: "oap",
            root_path: "/repo",
            default_trust_mode: "native_local",
            default_harness: "codex",
            created_at_ms: 1000,
            updated_at_ms: 1000,
          },
        ],
        workspaces: [
          {
            id: "ws_1",
            project_id: "proj_1",
            name: "main",
            kind: "local_dir",
            trust_mode: "native_local",
            path: "/repo",
            archived: false,
            created_at_ms: 1000,
            updated_at_ms: 1000,
          },
        ],
        threads: [],
        approvals: [],
      });
      await Promise.resolve();
      flush();

      activeWs!.emitFrame({
        type: "event",
        event_log_id: "log_r6_empty",
        seq: 3,
        event: {
          kind: "thread.created",
          thread: { ...SAMPLE_THREAD, id: "thr_new", title: "First thread" },
        },
      });
      await vi.waitFor(() => {
        flush();
        expect(screen.getByRole("heading", { name: "First thread" })).toBeTruthy();
      });
      expect((screen.getByLabelText("Thread composer") as HTMLTextAreaElement).value).toBe(
        "Saved on empty workspace",
      );
    } finally {
      conn.dispose();
      if (origTauri === undefined) {
        delete (window as unknown as Record<string, unknown>).__TAURI__;
      } else {
        (window as unknown as Record<string, unknown>).__TAURI__ = origTauri;
      }
    }
  });

  it("sends clear_model when thread.model is unset (NB3) and retains overrides after steered send (NB1)", async () => {
    const sent: Array<Record<string, unknown>> = [];
    let activeWs: { emitOpen: () => void; emitFrame: (f: unknown) => void } | null = null;
    const store = createCockpitStore();
    const conn = new OapConnection({
      url: "ws://127.0.0.1:47319/ws",
      socketFactory: () => {
        const ws: WebSocketLike & { emitOpen: () => void; emitFrame: (f: unknown) => void } = {
          readyState: 0,
          onopen: null,
          onmessage: null,
          onclose: null,
          onerror: null,
          send: (d) => sent.push(JSON.parse(d) as Record<string, unknown>),
          close: () => undefined,
          emitOpen: () => {
            (ws as { readyState: number }).readyState = 1;
            ws.onopen?.(new Event("open"));
          },
          emitFrame: (f) => {
            ws.onmessage?.(new MessageEvent("message", { data: JSON.stringify(f) }));
          },
        };
        activeWs = ws;
        return ws;
      },
      onStateChange: (st) => store.setConnectionState(st),
      onSnapshot: (snap) => store.applySnapshot(snap),
      onEventBatch: (evs) => store.applyEventBatch(evs),
    });

    try {
      conn.connect();
      render(() => <App store={store} connection={conn} />);
      activeWs!.emitOpen();
      activeWs!.emitFrame({
        type: "connected",
        version: "2.0.0",
        event_log_id: "log_cm_ui",
        latest_seq: 1,
        server_time_ms: 1000,
      });
      activeWs!.emitFrame({
        type: "snapshot",
        event_log_id: "log_cm_ui",
        latest_seq: 1,
        projects: [
          {
            id: "proj_1",
            name: "oap",
            root_path: "/repo",
            default_trust_mode: "native_local",
            default_harness: "pi",
            created_at_ms: 1000,
            updated_at_ms: 1000,
          },
        ],
        workspaces: [
          {
            id: "ws_1",
            project_id: "proj_1",
            name: "main",
            kind: "local_dir",
            trust_mode: "native_local",
            path: "/repo",
            archived: false,
            created_at_ms: 1000,
            updated_at_ms: 1000,
          },
        ],
        threads: [
          { ...SAMPLE_THREAD, id: "thr_unset", harness: "pi", status: "ready" },
          {
            ...SAMPLE_THREAD,
            id: "thr_active",
            title: "Active pinned",
            harness: "pi",
            model: "openrouter/pinned",
            status: "working",
          },
        ],
        approvals: [],
      });
      await Promise.resolve();
      await Promise.resolve();
      flush();

      const listRpc = sent.find((f) => f.type === "rpc" && f.method === "harness.list");
      expect(listRpc).toBeTruthy();
      activeWs!.emitFrame({
        type: "rpc_result",
        id: listRpc!.id,
        result: {
          harnesses: [
            {
              id: "pi",
              kind: "pi",
              display_name: "Pi",
              binary_name: "pi",
              available: true,
              is_custom: false,
              models: [],
              capabilities: {
                supports_steer: true,
                supports_resume: true,
                supports_fork: true,
                supports_permission_mediation: true,
                supports_plan_mode: false,
              },
            },
          ],
        },
      });
      await Promise.resolve();
      await Promise.resolve();
      flush();

      // NB3: clearing a typed model override on a thread with unset model still sends clear_model: true.
      const modelInput = screen.getByLabelText("Model") as HTMLInputElement;
      fireEvent.input(modelInput, { target: { value: "openrouter/temp" } });
      fireEvent.input(modelInput, { target: { value: "" } });
      fireEvent.input(screen.getByLabelText("Thread composer"), {
        target: { value: "Use CLI default" },
      });
      flush();
      fireEvent.click(screen.getByRole("button", { name: "Send" }));
      flush();
      const nb3Rpc = sent.filter((f) => f.type === "rpc" && f.method === "thread.send").at(-1)!;
      expect(nb3Rpc.params).toMatchObject({ thread_id: "thr_unset", clear_model: true });
      expect((nb3Rpc.params as { model?: string }).model).toBeUndefined();
      activeWs!.emitFrame({
        type: "rpc_result",
        id: nb3Rpc.id,
        result: { thread_id: "thr_unset", turn_id: "trn_nb3", disposition: "started" },
      });
      await vi.waitFor(() => {
        flush();
        expect(screen.getByRole("button", { name: "Send" })).toBeTruthy();
      });

      // NB1: steered send preserves the pending cleared model override for the next started turn.
      fireEvent.click(screen.getByText("Active pinned"));
      flush();
      const activeModelInput = screen.getByLabelText("Model") as HTMLInputElement;
      expect(activeModelInput.value).toBe("openrouter/pinned");
      fireEvent.input(activeModelInput, { target: { value: "" } });
      fireEvent.input(screen.getByLabelText("Thread composer"), {
        target: { value: "Mid-turn steer" },
      });
      flush();
      fireEvent.click(screen.getByRole("button", { name: "Steer" }));
      flush();
      const steerRpc = sent.filter((f) => f.type === "rpc" && f.method === "thread.send").at(-1)!;
      expect(steerRpc.params).toMatchObject({ thread_id: "thr_active", clear_model: true });
      activeWs!.emitFrame({
        type: "rpc_result",
        id: steerRpc.id,
        result: { thread_id: "thr_active", disposition: "steered" },
      });
      await vi.waitFor(() => {
        flush();
        expect(screen.getByRole("button", { name: "Steer" })).toBeTruthy();
      });
      expect((screen.getByLabelText("Model") as HTMLInputElement).value).toBe("");

      activeWs!.emitFrame({
        type: "event",
        event_log_id: "log_cm_ui",
        seq: 2,
        event: {
          kind: "thread.updated",
          thread: {
            ...SAMPLE_THREAD,
            id: "thr_active",
            title: "Active pinned",
            harness: "pi",
            model: "openrouter/pinned",
            status: "ready",
          },
        },
      });
      await vi.waitFor(() => {
        flush();
        expect(screen.getByRole("button", { name: "Send" })).toBeTruthy();
      });

      fireEvent.input(screen.getByLabelText("Thread composer"), {
        target: { value: "Next turn uses default" },
      });
      flush();
      fireEvent.click(screen.getByRole("button", { name: "Send" }));
      flush();
      const nextRpc = sent.filter((f) => f.type === "rpc" && f.method === "thread.send").at(-1)!;
      expect(nextRpc.params).toMatchObject({ thread_id: "thr_active", clear_model: true });
      activeWs!.emitFrame({
        type: "rpc_result",
        id: nextRpc.id,
        result: { thread_id: "thr_active", turn_id: "trn_nb1", disposition: "started" },
      });
      // Once the started turn is accepted, the cleared override is dropped and the thread projection shows.
      await vi.waitFor(() => {
        flush();
        expect((screen.getByLabelText("Model") as HTMLInputElement).value).toBe(
          "openrouter/pinned",
        );
      });
    } finally {
      conn.dispose();
    }
  });
});
