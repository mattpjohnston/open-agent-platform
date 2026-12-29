import { cleanup, fireEvent, render, screen } from "@solidjs/testing-library";
import { createSignal, flush } from "solid-js";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "../src/App";
import { CommandPalette } from "../src/components/CommandPalette";
import { GuidanceInspectorModal } from "../src/components/GuidanceInspectorModal";
import { RestackModal } from "../src/components/RestackModal";
import { SessionImportModal } from "../src/components/SessionImportModal";
import { SessionInspectorModal } from "../src/components/SessionInspectorModal";
import { ThreadView } from "../src/components/ThreadView";
import type {
  GitCommitSummary,
  GitListCommitsResult,
  GitRestackResult,
  GuidanceInspectResult,
  HarnessDescriptor,
  ReadSessionResult,
  SessionImportResult,
  SessionSearchHitItem,
  Thread,
  Workspace,
} from "../src/generated/protocol";
import { createCockpitActions, EMPTY_DIFF_STATE } from "../src/runtime/actions";
import {
  OapConnection,
  RpcError,
  RpcTransportError,
  type WebSocketLike,
} from "../src/runtime/connection";
import {
  buildAutoGroupState,
  MAX_SESSION_IMPORT_BYTES,
  parseGuidanceInspection,
  parseSearchSnippetSegments,
  pruneManualBlocks,
  reconcileEditedGroupManualBlocks,
  type RestackDraftGroup,
  utf8ByteLength,
  validateRestackDraft,
} from "../src/runtime/phase2";
import { createCockpitStore } from "../src/runtime/store";

afterEach(() => {
  cleanup();
  window.localStorage.clear();
  vi.useRealTimers();
  vi.restoreAllMocks();
});

const SAMPLE_WORKSPACE: Workspace = {
  id: "ws_1",
  project_id: "proj_1",
  name: "main",
  kind: "local_dir",
  trust_mode: "native_local",
  path: "/repo",
  branch: "main",
  base_ref: "main",
  archived: false,
  created_at_ms: 1000,
  updated_at_ms: 1000,
};

const SAMPLE_THREAD: Thread = {
  id: "thr_1",
  project_id: "proj_1",
  workspace_id: "ws_1",
  title: "Wave 4 thread",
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
};

const SAMPLE_HARNESSES: readonly HarnessDescriptor[] = [
  {
    id: "claude",
    kind: "claude",
    display_name: "Claude Code",
    binary_name: "claude",
    available: true,
    is_custom: false,
    default_model: "sonnet-4",
    models: ["sonnet-4", "opus-4"],
    capabilities: {
      supports_steer: false,
      supports_resume: true,
      supports_fork: true,
      supports_permission_mediation: true,
      supports_plan_mode: true,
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
];

describe("Wave 4 Phase 2 helpers", () => {
  it("parses search snippets safely without treating HTML tags or [REDACTED] as markup", () => {
    expect(parseSearchSnippetSegments("fix [oauth] with [REDACTED] and <b>x</b>")).toEqual([
      { text: "fix ", highlight: false },
      { text: "oauth", highlight: true },
      { text: " with ", highlight: false },
      { text: "[REDACTED]", highlight: false },
      { text: " and <b>x</b>", highlight: false },
    ]);
  });

  it("normalizes guidance inspection payloads and validates restack drafts", () => {
    const parsed = parseGuidanceInspection({
      isolated: false,
      base_prompt_bytes: 400,
      base_prompt_projected_tokens: 100,
      mcp_policy: { detected: true, policy: "fail_closed_ignored" },
      entries: [
        {
          source: "AGENTS.md",
          tier: "repo_root",
          trigger: "always",
          bytes: 200,
          projected_tokens: 50,
          deduplicated: false,
          loaded: true,
        },
      ],
      skipped: [{ source: "old.md", reason: "duplicate_content" }],
    });
    expect(parsed.mcpDetected).toBe(true);
    expect(parsed.mcpPolicy).toBe("fail_closed_ignored");
    expect(parsed.entries).toHaveLength(1);
    expect(parsed.skipped).toHaveLength(1);

    const commits: GitCommitSummary[] = [
      {
        sha: "aaa1111",
        short_sha: "aaa1111",
        subject: "c1",
        message: "c1",
        message_redacted: false,
        author_name: "A",
        authored_at_iso: "",
      },
      {
        sha: "bbb2222",
        short_sha: "bbb2222",
        subject: "c2",
        message: "c2",
        message_redacted: false,
        author_name: "B",
        authored_at_iso: "",
      },
    ];
    expect(
      validateRestackDraft(commits, [
        { id: "g1", message: "squash", commits: ["aaa1111", "bbb2222"], userEdited: true },
      ]).valid,
    ).toBe(true);
    expect(
      validateRestackDraft(commits, [
        { id: "g1", message: "", commits: ["aaa1111", "bbb2222"], userEdited: true },
      ]).valid,
    ).toBe(false);
    expect(
      validateRestackDraft(commits, [
        { id: "g1", message: "", commits: ["aaa1111"], originalSha: "aaa1111", userEdited: false },
        { id: "g2", message: "", commits: ["bbb2222"], originalSha: "bbb2222", userEdited: false },
      ]).valid,
    ).toBe(true);
    expect(
      validateRestackDraft(commits, [
        { id: "g1", message: "only one", commits: ["aaa1111"], userEdited: true },
      ]).valid,
    ).toBe(false);
    expect(
      validateRestackDraft(commits, [
        { id: "g1", message: "a", commits: ["aaa1111", "aaa1111"], userEdited: true },
        { id: "g2", message: "b", commits: ["bbb2222"], userEdited: true },
      ]).valid,
    ).toBe(false);
    expect(utf8ByteLength("héllo")).toBe(6);
  });
});

describe("Wave 4 Phase 2 UI components", () => {
  it("debounces FTS5 session.find, drops stale responses, renders <mark> safely, and selects hit", async () => {
    vi.useFakeTimers();
    const pendingResolvers: Array<(hits: readonly SessionSearchHitItem[]) => void> = [];
    const selectedHits: SessionSearchHitItem[] = [];
    const searchFn = vi.fn(
      () =>
        new Promise<readonly SessionSearchHitItem[]>((resolve) => {
          pendingResolvers.push(resolve);
        }),
    );

    render(() => (
      <CommandPalette
        open={true}
        items={[{ id: "c1", group: "View", label: "Toggle Diff", onSelect: () => undefined }]}
        onClose={() => undefined}
        onSearchSessions={searchFn}
        onSelectSearchHit={(hit) => selectedHits.push(hit)}
      />
    ));
    flush();

    const input = screen.getByRole("combobox", { name: "Filter commands and threads" });
    fireEvent.input(input, { target: { value: "old" } });
    flush();
    await vi.advanceTimersByTimeAsync(160);
    expect(searchFn).toHaveBeenCalledTimes(1);

    fireEvent.input(input, { target: { value: "oauth" } });
    flush();
    await vi.advanceTimersByTimeAsync(160);
    expect(searchFn).toHaveBeenCalledTimes(2);

    // Resolve fresh response first, then stale response — stale MUST NOT overwrite fresh.
    pendingResolvers[1]!([
      {
        thread_id: "thr_fresh",
        project_id: "proj_1",
        title: "Fresh Hit",
        snippet: "fix [oauth] <img src=x onerror=alert(1)>",
        rank: -1,
        matched_paths: ["src/auth.rs"],
        latest_at_ms: 2000,
      },
    ]);
    await Promise.resolve();
    await Promise.resolve();
    flush();

    pendingResolvers[0]!([
      {
        thread_id: "thr_stale",
        project_id: "proj_1",
        title: "Stale Hit",
        snippet: "stale",
        rank: -1,
        matched_paths: [],
        latest_at_ms: 1000,
      },
    ]);
    await Promise.resolve();
    await Promise.resolve();
    flush();

    expect(screen.getByText("Fresh Hit")).toBeTruthy();
    expect(screen.queryByText("Stale Hit")).toBeNull();
    const mark = document.querySelector("mark.palette-hit-mark");
    expect(mark?.textContent).toBe("oauth");
    expect(document.querySelector("img")).toBeNull();

    fireEvent.keyDown(input, { key: "Enter" });
    flush();
    expect(selectedHits).toHaveLength(1);
    expect(selectedHits[0]?.thread_id).toBe("thr_fresh");
  });

  it("renders SessionInspectorModal original audit vs effective context-edit views and branch filter", async () => {
    const loads: Array<{ tid: string; branch?: string }> = [];
    const sessionData: ReadSessionResult = {
      thread_id: "thr_1",
      turns: [
        {
          id: "trn_1",
          thread_id: "thr_1",
          prompt: "Inspect edits",
          delivery_mode: "queue",
          interaction_mode: "build",
          harness: "claude",
          status: "succeeded",
          quiet: false,
          started_at_ms: 1000,
        },
      ],
      records: [
        {
          seq: 1,
          event: {
            kind: "turn.message",
            thread_id: "thr_1",
            turn_id: "trn_1",
            item_id: "msg_omit",
            role: "assistant",
            content: "ORIGINAL OMITTED",
            created_at_ms: 1001,
          },
          superseded_by_edit_id: "ed_omit",
        },
        {
          seq: 2,
          event: {
            kind: "turn.message",
            thread_id: "thr_1",
            turn_id: "trn_1",
            item_id: "msg_rep",
            role: "assistant",
            content: "ORIGINAL TEXT",
            created_at_ms: 1002,
          },
          superseded_by_edit_id: "ed_rep",
        },
      ],
      context_edits: [
        {
          edit_id: "ed_omit",
          thread_id: "thr_1",
          target_item_id: "msg_omit",
          op: "omit",
          created_at_ms: 1003,
        },
        {
          edit_id: "ed_rep",
          thread_id: "thr_1",
          target_item_id: "msg_rep",
          op: "replace",
          replacement_text: "REPLACED TEXT",
          created_at_ms: 1004,
        },
      ],
    };

    render(() => (
      <SessionInspectorModal
        open={true}
        threadId="thr_1"
        threadTitle="Wave 4 thread"
        onClose={() => undefined}
        onLoad={async (tid, branch) => {
          loads.push({ tid, branch });
          return sessionData;
        }}
      />
    ));
    await vi.waitFor(() => {
      flush();
      expect(screen.getByTestId("session-inspector-summary")).toBeTruthy();
    });

    expect(screen.getByTestId("session-inspector-summary").textContent).toContain("2 superseded");
    expect(screen.getByText("ORIGINAL OMITTED")).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "Effective view" }));
    flush();
    expect(screen.queryByText("ORIGINAL OMITTED")).toBeNull();
    expect(screen.getByText("REPLACED TEXT")).toBeTruthy();

    fireEvent.input(screen.getByLabelText("Branch ID filter"), { target: { value: "br_1" } });
    fireEvent.click(screen.getByRole("button", { name: "Refresh" }));
    await vi.waitFor(() => {
      expect(loads).toContainEqual({ tid: "thr_1", branch: "br_1" });
    });
  });

  it("handles SessionImportModal import, 512 KiB guard, dedup badge, and Attach handoff", async () => {
    const importedCalls: unknown[] = [];
    const attachedCalls: unknown[] = [];
    const opened: string[] = [];

    const mockResult: SessionImportResult = {
      thread: { ...SAMPLE_THREAD, id: "thr_imp_1", title: "Imported chat" },
      dedup_id: "dedup_abc",
      source_format: "claude",
      source_session_id: "claude-sess-77",
      imported_message_count: 2,
      touched_files: ["src/main.rs"],
      already_imported: true,
    };

    render(() => (
      <SessionImportModal
        open={true}
        workspaces={[SAMPLE_WORKSPACE]}
        activeWorkspaceId="ws_1"
        harnesses={SAMPLE_HARNESSES}
        onClose={() => undefined}
        onImport={async (params) => {
          importedCalls.push(params);
          return mockResult;
        }}
        onAttach={async (params) => {
          attachedCalls.push(params);
          return { thread: { ...SAMPLE_THREAD, id: "thr_att_1" } };
        }}
        onOpenThread={(tid) => opened.push(tid)}
      />
    ));
    flush();

    const jsonlInput = screen.getByLabelText("Raw JSONL rollout");
    fireEvent.input(jsonlInput, { target: { value: "x".repeat(MAX_SESSION_IMPORT_BYTES + 1) } });
    flush();
    expect(
      (screen.getByRole("button", { name: "Import session" }) as HTMLButtonElement).disabled,
    ).toBe(true);

    fireEvent.input(jsonlInput, {
      target: { value: '{"type":"user","message":{"role":"user","content":"hi"}}\n' },
    });
    flush();
    fireEvent.click(screen.getByRole("button", { name: "Import session" }));
    await vi.waitFor(() => {
      flush();
      expect(screen.getByTestId("session-import-receipt")).toBeTruthy();
    });
    expect(importedCalls).toHaveLength(1);
    expect(screen.getByTestId("session-import-receipt").textContent).toContain("Already imported");

    fireEvent.click(screen.getByRole("button", { name: "Attach this CLI session ID" }));
    flush();
    expect((screen.getByLabelText("Native CLI session ID") as HTMLInputElement).value).toBe(
      "claude-sess-77",
    );
    fireEvent.click(screen.getByRole("button", { name: "Attach session" }));
    await vi.waitFor(() => {
      expect(attachedCalls).toHaveLength(1);
    });
    expect(attachedCalls[0]).toMatchObject({
      workspace_id: "ws_1",
      harness: "claude",
      native_session_id: "claude-sess-77",
    });
    expect(opened).toEqual(["thr_att_1"]);
  });

  it("renders GuidanceInspectorModal metrics, .mcp.json policy, filter pills, and skipped entries", async () => {
    const mockInspect: GuidanceInspectResult = {
      repo_root: "/repo",
      target_path: "/repo/pkg",
      inspection: {
        isolated: false,
        base_prompt_bytes: 120,
        base_prompt_projected_tokens: 30,
        lazy_emitted_bytes: 0,
        lazy_emitted_projected_tokens: 0,
        skill_index_bytes: 40,
        skill_index_projected_tokens: 10,
        skill_body_loaded_bytes: 0,
        skill_body_loaded_projected_tokens: 0,
        mcp_policy: { detected: true, policy: "fail_closed_ignored" },
        entries: [
          {
            source: "AGENTS.md",
            tier: "repo_root",
            trigger: "always",
            bytes: 120,
            projected_tokens: 30,
            deduplicated: false,
            loaded: true,
          },
          {
            source: ".oap/skills/demo/SKILL.md",
            tier: "repo",
            trigger: "skill",
            bytes: 40,
            projected_tokens: 10,
            deduplicated: false,
            loaded: false,
          },
        ],
        skipped: [{ source: "dup.md", reason: "duplicate_content" }],
      },
    };

    render(() => (
      <GuidanceInspectorModal
        open={true}
        workspaceId="ws_1"
        workspaceName="main"
        onClose={() => undefined}
        onInspect={async () => mockInspect}
      />
    ));
    await vi.waitFor(() => {
      flush();
      expect(screen.getByTestId("guidance-mcp-policy")).toBeTruthy();
    });
    expect(screen.getByTestId("guidance-mcp-policy").textContent).toBe("fail_closed_ignored");
    expect(screen.getByTestId("guidance-skipped").textContent).toContain("duplicate_content");

    fireEvent.click(screen.getByRole("button", { name: "Skills" }));
    flush();
    expect(screen.getByTestId("guidance-entries").textContent).toContain("SKILL.md");
    expect(screen.getByTestId("guidance-entries").textContent).not.toContain("AGENTS.md");
  });

  it("blocks RestackModal on dirty/non-linear ranges and submits squashed groups on clean linear range", async () => {
    const restackCalls: unknown[] = [];
    let currentList: GitListCommitsResult = {
      workspace_id: "ws_1",
      base_ref: "main",
      base_sha: "0000000000000000000000000000000000000000",
      head_sha: "2222222222222222222222222222222222222222",
      branch: "feat/w4",
      linear: true,
      clean: false,
      commits: [
        {
          sha: "1111111111111111111111111111111111111111",
          short_sha: "1111111",
          subject: "first",
          message: "first\n\nBody one.",
          message_redacted: false,
          author_name: "Alice",
          authored_at_iso: "",
        },
        {
          sha: "2222222222222222222222222222222222222222",
          short_sha: "2222222",
          subject: "second",
          message: "second\n\nBody two.",
          message_redacted: false,
          author_name: "Bob",
          authored_at_iso: "",
        },
      ],
    };

    const restackRes: GitRestackResult = {
      workspace_id: "ws_1",
      base_sha: currentList.base_sha,
      original_head: currentList.head_sha,
      new_head: "3333333333333333333333333333333333333333",
      tree_sha: "4444444444444444444444444444444444444444",
      new_commits: ["3333333333333333333333333333333333333333"],
    };

    let listCalls = 0;
    const onClose = vi.fn();

    render(() => (
      <RestackModal
        open={true}
        workspaceId="ws_1"
        workspaceName="main"
        defaultBaseRef="main"
        onClose={onClose}
        onListCommits={async () => {
          listCalls += 1;
          return currentList;
        }}
        onRestack={async (params) => {
          restackCalls.push(params);
          currentList = {
            ...currentList,
            head_sha: restackRes.new_head,
            commits: [
              {
                sha: restackRes.new_head,
                short_sha: "3333333",
                subject: "first",
                message: "first\n\nBody one.\n\nsecond\n\nBody two.",
                message_redacted: false,
                author_name: "Alice",
                authored_at_iso: "",
              },
            ],
          };
          return restackRes;
        }}
      />
    ));

    await vi.waitFor(() => {
      flush();
      expect(screen.getByTestId("restack-blocked")).toBeTruthy();
    });
    expect(
      (screen.getByRole("button", { name: "Restack & verify tree" }) as HTMLButtonElement).disabled,
    ).toBe(true);

    currentList = { ...currentList, clean: true };
    fireEvent.click(screen.getByRole("button", { name: "Load commits" }));
    await vi.waitFor(() => {
      flush();
      expect(screen.queryByTestId("restack-blocked")).toBeNull();
    });

    fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
    flush();
    fireEvent.click(screen.getByRole("button", { name: "Restack & verify tree" }));
    await vi.waitFor(() => {
      flush();
      expect(screen.getByTestId("restack-receipt")).toBeTruthy();
      expect(screen.getByTestId("restack-status").textContent).toContain("HEAD 3333333");
    });
    expect(listCalls).toBe(3);
    expect(screen.getByTestId("restack-receipt").textContent).toContain("1 commit");
    expect(screen.getByTestId("restack-receipt").textContent).not.toContain("1 commits");
    expect(restackCalls).toHaveLength(1);
    expect(restackCalls[0]).toMatchObject({
      workspace_id: "ws_1",
      base_ref: "main",
      groups: [
        {
          message: "first\n\nBody one.\n\nsecond\n\nBody two.",
          commits: [
            "1111111111111111111111111111111111111111",
            "2222222222222222222222222222222222222222",
          ],
        },
      ],
    });

    // Simulate focus dropping to document.body after submit button disabled.
    document.body.dispatchEvent(new KeyboardEvent("keydown", { key: "Escape", bubbles: true }));
    expect(onClose).toHaveBeenCalledTimes(1);
  });

  it("shows top-level deep-link notice when missing open_thread arrives with no selected thread", async () => {
    const handlers = new Map<string, (ev: { event: string; payload: unknown }) => void>();
    const origTauri = (window as unknown as Record<string, unknown>).__TAURI__;
    (window as unknown as Record<string, unknown>).__TAURI__ = {
      core: {
        invoke: async () => null,
      },
      event: {
        listen: async (name: string, cb: (ev: { event: string; payload: unknown }) => void) => {
          handlers.set(name, cb);
          return () => handlers.delete(name);
        },
      },
    };

    class FakeWs implements WebSocketLike {
      readyState = 0;
      onopen: (() => void) | null = null;
      onmessage: ((ev: { data: string }) => void) | null = null;
      onclose: ((ev: { code: number; reason: string }) => void) | null = null;
      onerror: (() => void) | null = null;
      send = () => undefined;
      close = () => {
        this.readyState = 3;
      };
      emitOpen() {
        this.readyState = 1;
        this.onopen?.();
      }
      emitFrame(frame: unknown) {
        this.onmessage?.({ data: JSON.stringify(frame) });
      }
    }

    let activeWs: FakeWs | undefined;
    const store = createCockpitStore();
    const conn = new OapConnection({
      url: "ws://127.0.0.1:47319/ws",
      socketFactory: () => {
        activeWs = new FakeWs();
        return activeWs;
      },
      onStateChange: (s) => store.setConnectionState(s),
      onSnapshot: (s) => store.applySnapshot(s),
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
        event_log_id: "log_dl_notice",
        latest_seq: 1,
        server_time_ms: 1000,
      });
      activeWs!.emitFrame({
        type: "snapshot",
        event_log_id: "log_dl_notice",
        latest_seq: 1,
        projects: [
          {
            id: "proj_1",
            name: "oap",
            root_path: "/repo",
            default_trust_mode: "native_local",
            default_harness: "claude",
            created_at_ms: 1000,
            updated_at_ms: 1000,
          },
        ],
        workspaces: [SAMPLE_WORKSPACE],
        threads: [],
        approvals: [],
      });
      await Promise.resolve();
      flush();

      handlers.get("oap://deep-link")?.({
        event: "oap://deep-link",
        payload: { kind: "open_thread", thread_id: "thr_missing_none_selected" },
      });
      await vi.waitFor(() => {
        flush();
        expect(screen.getByTestId("deep-link-notice").textContent).toContain("not found");
      });

      activeWs!.emitFrame({
        type: "event",
        event_log_id: "log_dl_notice",
        seq: 2,
        event: {
          kind: "thread.created",
          thread: SAMPLE_THREAD,
        },
      });
      await vi.waitFor(() => {
        flush();
        expect(screen.queryByTestId("deep-link-notice")).toBeNull();
      });
    } finally {
      conn.dispose();
      if (origTauri === undefined) {
        delete (window as unknown as Record<string, unknown>).__TAURI__;
      } else {
        (window as unknown as Record<string, unknown>).__TAURI__ = origTauri;
      }
    }
  });
});

describe("Wave 4 Round-2 regressions", () => {
  it("preserves textarea focus, sends preserve_original_message, guards ws/base_ref drift, and warns on redaction", async () => {
    const restackCalls: unknown[] = [];
    const listCalls: Array<{ wsId: string; baseRef?: string; limit?: number }> = [];
    const [wsId, setWsId] = createSignal("ws_a");
    const makeList = (id: string, redacted: boolean): GitListCommitsResult => ({
      workspace_id: id,
      base_ref: "main",
      base_sha: "0000000000000000000000000000000000000000",
      head_sha: "2222222222222222222222222222222222222222",
      branch: "feat/r2",
      linear: true,
      clean: true,
      commits: [
        {
          sha: `${id === "ws_a" ? "a" : "c"}111111111111111111111111111111111111111`,
          short_sha: id === "ws_a" ? "a111111" : "c111111",
          subject: "first",
          message: redacted ? "first\n\n[REDACTED]" : "first\n\nSigned-off-by: Dev <d@example.com>",
          message_redacted: redacted,
          author_name: "Dev",
          authored_at_iso: "",
        },
        {
          sha: `${id === "ws_a" ? "b" : "d"}222222222222222222222222222222222222222`,
          short_sha: id === "ws_a" ? "b222222" : "d222222",
          subject: "second",
          message: "second",
          message_redacted: false,
          author_name: "Dev",
          authored_at_iso: "",
        },
      ],
    });

    render(() => (
      <RestackModal
        open={true}
        workspaceId={wsId()}
        workspaceName={wsId()}
        defaultBaseRef="main"
        onClose={() => undefined}
        onListCommits={async (id, ref, limit) => {
          listCalls.push({ wsId: id, baseRef: ref, limit });
          return makeList(id, id === "ws_a");
        }}
        onRestack={async (params) => {
          restackCalls.push(params);
          return {
            workspace_id: params.workspace_id,
            base_sha: "0000000000000000000000000000000000000000",
            original_head: "2222222222222222222222222222222222222222",
            new_head: "3333333333333333333333333333333333333333",
            tree_sha: "4444444444444444444444444444444444444444",
            new_commits: ["3333333333333333333333333333333333333333"],
          };
        }}
      />
    ));

    await vi.waitFor(() => {
      flush();
      expect(screen.getByLabelText("Group 2 commit message")).toBeTruthy();
    });
    expect(listCalls[0]?.limit).toBe(100);

    // Keyed textarea stays mounted and focused across keystrokes.
    const msg2 = screen.getByLabelText("Group 2 commit message") as HTMLTextAreaElement;
    msg2.focus();
    fireEvent.input(msg2, { target: { value: "second edited" } });
    flush();
    const msg2After = screen.getByLabelText("Group 2 commit message") as HTMLTextAreaElement;
    expect(msg2After).toBe(msg2);
    expect(document.activeElement).toBe(msg2);

    // Editing group 1 with [REDACTED] shows warning while [REDACTED] remains, clears once removed.
    const msg1 = screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement;
    fireEvent.input(msg1, { target: { value: "first\n\n[REDACTED] edited" } });
    flush();
    expect(screen.getByTestId("restack-redacted-warning")).toBeTruthy();
    fireEvent.input(msg1, { target: { value: "first cleaned" } });
    flush();
    expect(screen.queryByTestId("restack-redacted-warning")).toBeNull();

    // Up/Down cross-group move preserves both messages & Signed-off-by trailers.
    fireEvent.click(screen.getByRole("button", { name: "Reset 1 per commit" }));
    flush();
    fireEvent.click(screen.getByRole("button", { name: "Move commit a111111 down" }));
    flush();
    const combinedText = (screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement)
      .value;
    expect(combinedText).toContain("first");
    expect(combinedText).toContain("[REDACTED]");
    expect(combinedText).toContain("second");
    // Splitting auto-merged redacted commit clears [REDACTED] from non-redacted remaining group.
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[0]!);
    flush();
    expect(screen.queryByTestId("restack-redacted-warning")).toBeNull();
    // Editing non-redacted commit B individually before merging keeps redacted warning clear on split.
    fireEvent.click(screen.getByRole("button", { name: "Reset 1 per commit" }));
    flush();
    fireEvent.input(screen.getByLabelText("Group 2 commit message"), {
      target: { value: "second custom" },
    });
    flush();
    fireEvent.click(screen.getByRole("button", { name: "Move commit a111111 down" }));
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[0]!);
    flush();
    expect(screen.queryByTestId("restack-redacted-warning")).toBeNull();
    // Editing the combined textarea containing [REDACTED] keeps BOTH redacted and reconciliation warnings after split.
    fireEvent.click(screen.getByRole("button", { name: "Reset 1 per commit" }));
    flush();
    fireEvent.click(screen.getByRole("button", { name: "Move commit a111111 down" }));
    flush();
    const editedMerged = screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement;
    fireEvent.input(editedMerged, { target: { value: `${editedMerged.value} custom` } });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[0]!);
    flush();
    expect(screen.getByTestId("restack-redacted-warning")).toBeTruthy();
    expect(screen.getByTestId("restack-reconcile-warning")).toBeTruthy();
    // Prefix-and-suffix edit across the combined group also keeps both warnings after split.
    fireEvent.click(screen.getByRole("button", { name: "Reset 1 per commit" }));
    flush();
    fireEvent.click(screen.getByRole("button", { name: "Move commit a111111 down" }));
    flush();
    const taintedMerged = screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement;
    fireEvent.input(taintedMerged, { target: { value: `prefix ${taintedMerged.value} custom` } });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[0]!);
    flush();
    expect(screen.getByTestId("restack-redacted-warning")).toBeTruthy();
    expect(screen.getByTestId("restack-reconcile-warning")).toBeTruthy();

    // Editing base_ref without reloading blocks submission.
    const baseInput = screen.getByLabelText("Base ref") as HTMLInputElement;
    fireEvent.input(baseInput, { target: { value: "release" } });
    flush();
    expect(
      (screen.getByRole("button", { name: "Restack & verify tree" }) as HTMLButtonElement).disabled,
    ).toBe(true);
    expect(screen.getByTestId("restack-blocked").textContent).toContain("Base ref changed");

    // Switching workspaceId reloads commits for ws_b and submits ws_b commits against ws_b.
    setWsId("ws_b");
    flush();
    await vi.waitFor(() => {
      flush();
      expect(listCalls.some((c) => c.wsId === "ws_b")).toBe(true);
      expect(screen.getByLabelText("Group 2 commit message")).toBeTruthy();
      expect(screen.queryByTestId("restack-blocked")).toBeNull();
    });
    const wsBMsg2 = screen.getByLabelText("Group 2 commit message") as HTMLTextAreaElement;
    fireEvent.input(wsBMsg2, { target: { value: "ws_b second edited" } });
    flush();
    fireEvent.click(screen.getByRole("button", { name: "Restack & verify tree" }));
    await vi.waitFor(() => {
      flush();
      expect(restackCalls).toHaveLength(1);
    });
    expect(restackCalls[0]).toMatchObject({
      workspace_id: "ws_b",
      expected_branch: "feat/r2",
      groups: [
        {
          message: "",
          commits: ["c111111111111111111111111111111111111111"],
          preserve_original_message: true,
        },
        {
          message: "ws_b second edited",
          commits: ["d222222222222222222222222222222222222222"],
        },
      ],
    });
  });

  it("resets SessionImportModal workspace on reopen and ignores late attach completion", async () => {
    const [open, setOpen] = createSignal(true);
    const [activeWs, setActiveWs] = createSignal("ws_a");
    const [wsList, setWsList] = createSignal<Workspace[]>([
      { ...SAMPLE_WORKSPACE, id: "ws_a", name: "Alpha" },
      { ...SAMPLE_WORKSPACE, id: "ws_b", name: "Beta" },
    ]);
    const [harnessList, setHarnessList] =
      createSignal<readonly HarnessDescriptor[]>(SAMPLE_HARNESSES);
    const onClose = vi.fn(() => setOpen(false));
    const onOpenThread = vi.fn();
    const attachResolvers: Array<() => void> = [];
    const attachCalls: Array<{ workspace_id: string; native_session_id: string }> = [];

    render(() => (
      <SessionImportModal
        open={open()}
        workspaces={wsList()}
        activeWorkspaceId={activeWs()}
        harnesses={harnessList()}
        onClose={onClose}
        onImport={async () => {
          throw new Error("unused");
        }}
        onAttach={(params) =>
          new Promise((resolve) => {
            attachCalls.push({
              workspace_id: params.workspace_id,
              native_session_id: params.native_session_id,
            });
            attachResolvers.push(() => resolve({ thread: SAMPLE_THREAD }));
          })
        }
        onOpenThread={onOpenThread}
      />
    ));
    flush();

    fireEvent.click(screen.getByRole("tab", { name: "Attach CLI session" }));
    flush();
    fireEvent.input(screen.getByLabelText("Native CLI session ID"), {
      target: { value: "sess-first" },
    });
    flush();
    fireEvent.click(screen.getByRole("button", { name: "Attach session" }));
    flush();
    expect(attachCalls).toHaveLength(1);
    expect(attachCalls[0]).toEqual({ workspace_id: "ws_a", native_session_id: "sess-first" });
    // Attach inputs are disabled while request is in flight.
    expect((screen.getByLabelText("Native CLI session ID") as HTMLInputElement).disabled).toBe(
      true,
    );
    expect((screen.getByLabelText("Target workspace") as HTMLSelectElement).disabled).toBe(true);

    // Close modal, switch workspace to ws_b, reopen and enter new draft before first attach resolves.
    setOpen(false);
    setActiveWs("ws_b");
    flush();
    setOpen(true);
    flush();
    expect((screen.getByLabelText("Target workspace") as HTMLSelectElement).value).toBe("ws_b");
    // Cloning workspaces and replacing harnesses MUST preserve displayed select value.
    setWsList(wsList().map((w) => ({ ...w })));
    setHarnessList(SAMPLE_HARNESSES.map((h) => ({ ...h })));
    flush();
    expect((screen.getByLabelText("Target workspace") as HTMLSelectElement).value).toBe("ws_b");

    fireEvent.input(screen.getByLabelText("Native CLI session ID"), {
      target: { value: "sess-second" },
    });
    flush();

    // Late resolution of first attach MUST NOT clear new draft, close modal, or hijack active thread.
    attachResolvers[0]!();
    await Promise.resolve();
    flush();
    expect(onClose).not.toHaveBeenCalled();
    expect(onOpenThread).not.toHaveBeenCalled();
    expect((screen.getByLabelText("Native CLI session ID") as HTMLInputElement).value).toBe(
      "sess-second",
    );

    // Oversized file is rejected before calling file.text().
    fireEvent.click(screen.getByRole("tab", { name: "Import JSONL" }));
    flush();
    const fileInput = screen.getByLabelText(
      "Pick JSONL rollout file (optional)",
    ) as HTMLInputElement;
    const textSpy = vi.fn(async () => "should not read");
    const bigFile = { size: MAX_SESSION_IMPORT_BYTES + 1, text: textSpy };
    Object.defineProperty(fileInput, "files", { value: [bigFile], configurable: true });
    fireEvent.change(fileInput);
    flush();
    expect(textSpy).not.toHaveBeenCalled();
    expect(screen.getByTestId("session-import-error").textContent).toContain("exceeds");

    // Late file.text() completion after user types manually MUST be ignored.
    let resolveLateFile!: (s: string) => void;
    const smallFile = {
      size: 10,
      text: () =>
        new Promise<string>((r) => {
          resolveLateFile = r;
        }),
    };
    Object.defineProperty(fileInput, "files", { value: [smallFile], configurable: true });
    fireEvent.change(fileInput);
    fireEvent.input(screen.getByLabelText("Raw JSONL rollout"), {
      target: { value: "manual-draft" },
    });
    resolveLateFile("stale-file-content");
    await Promise.resolve();
    flush();
    expect((screen.getByLabelText("Raw JSONL rollout") as HTMLTextAreaElement).value).toBe(
      "manual-draft",
    );
  });

  it("clears previous CommandPalette history hits immediately on query change", async () => {
    vi.useFakeTimers();
    const selected: SessionSearchHitItem[] = [];
    const searchFn = vi.fn(async (q: string): Promise<readonly SessionSearchHitItem[]> =>
      q === "old"
        ? [
            {
              thread_id: "thr_old",
              project_id: "proj_1",
              title: "Old Hit",
              snippet: "[old] result",
              rank: -1,
              matched_paths: [],
              latest_at_ms: 1,
            },
          ]
        : [],
    );

    render(() => (
      <CommandPalette
        open={true}
        items={[]}
        onClose={() => undefined}
        onSearchSessions={searchFn}
        onSelectSearchHit={(hit) => selected.push(hit)}
      />
    ));
    flush();

    const input = screen.getByRole("combobox", { name: "Filter commands and threads" });
    fireEvent.input(input, { target: { value: "old" } });
    flush();
    await vi.advanceTimersByTimeAsync(160);
    await Promise.resolve();
    flush();
    expect(screen.getByText("Old Hit")).toBeTruthy();

    fireEvent.input(input, { target: { value: "new" } });
    flush();
    expect(screen.queryByText("Old Hit")).toBeNull();
    fireEvent.keyDown(input, { key: "Enter" });
    flush();
    expect(selected).toHaveLength(0);
    vi.useRealTimers();
  });

  it("reuses command_id when retrying attachCliSession after uncertain transport error", async () => {
    const commandIds: string[] = [];
    let attempt = 0;
    const store = createCockpitStore();
    const fakeConn = {
      subscribe: () => undefined,
      unsubscribe: () => undefined,
      rpc: vi.fn(
        async (method: string, params: { command_id?: string; native_session_id?: string }) => {
          if (method === "session.attach") {
            commandIds.push(params.command_id ?? "");
            if (params.native_session_id === "claude-retry-1") {
              attempt += 1;
              if (attempt === 1) {
                throw new RpcTransportError("session.attach", "connection dropped", "uncertain");
              }
              if (attempt === 2) {
                throw new RpcTransportError("session.attach", "still offline", "not_sent");
              }
            }
            return { thread: SAMPLE_THREAD };
          }
          return {};
        },
      ),
    } as unknown as OapConnection;
    const actions = createCockpitActions({
      connection: fakeConn,
      store,
      drafts: {
        getDraft: () => ({
          text: "",
          delivery: "steer" as const,
          interactionMode: "build" as const,
          attachedCommentIds: [],
          updatedAt: 0,
        }),
        getRevision: () => 0,
        setText: () => undefined,
        setDelivery: () => undefined,
        clearIfRevision: () => undefined,
        pushHistory: () => undefined,
      } as never,
      getSelectedThreadId: () => null,
      getDiffScope: () => "turn",
      getDiffState: () => EMPTY_DIFF_STATE,
      getPtyForWorkspace: () => undefined,
      onDiffState: () => undefined,
      onTranscriptLoading: () => undefined,
      onBusyGitAction: () => undefined,
      onPtySessionChanged: () => undefined,
      onThreadSelected: () => undefined,
    });

    const params = {
      workspace_id: "ws_1",
      harness: "claude" as const,
      harness_id: "claude",
      native_session_id: "claude-retry-1",
    };
    const reorderedParams = {
      native_session_id: "claude-retry-1",
      harness_id: "claude",
      harness: "claude" as const,
      workspace_id: "ws_1",
    };
    await expect(actions.attachCliSession(params)).rejects.toThrow("connection dropped");
    // Offline retry returning not_sent must NOT discard uncertain command_id.
    await expect(actions.attachCliSession(params)).rejects.toThrow("still offline");
    // Intervening request for another session must NOT evict uncertain command_id.
    await actions.attachCliSession({
      workspace_id: "ws_1",
      harness: "claude",
      harness_id: "claude",
      native_session_id: "claude-other",
    });
    await actions.attachCliSession(reorderedParams);
    expect(commandIds).toHaveLength(4);
    expect(commandIds[0]).toBe(commandIds[1]);
    expect(commandIds[0]).toBe(commandIds[3]);
    expect(commandIds[2]).not.toBe(commandIds[0]);
  });

  it("resets SessionInspectorModal and GuidanceInspectorModal filters before loading switched target", async () => {
    const [tid, setTid] = createSignal("thr_1");
    const loadedBranches: Array<string | undefined> = [];
    render(() => (
      <SessionInspectorModal
        open={true}
        threadId={tid()}
        threadTitle="T"
        onClose={() => undefined}
        onLoad={async (t, branch) => {
          loadedBranches.push(branch);
          return {
            thread_id: t,
            turns: [],
            records: [],
            context_edits: [],
          };
        }}
      />
    ));
    await vi.waitFor(() => {
      flush();
      expect(loadedBranches).toHaveLength(1);
    });
    fireEvent.input(screen.getByLabelText("Branch ID filter"), { target: { value: "br_old" } });
    flush();
    setTid("thr_2");
    await vi.waitFor(() => {
      flush();
      expect(loadedBranches).toHaveLength(2);
    });
    expect(loadedBranches[1]).toBeUndefined();

    cleanup();
    const [wsId, setWsId] = createSignal("ws_1");
    const loadedPaths: Array<string | undefined> = [];
    render(() => (
      <GuidanceInspectorModal
        open={true}
        workspaceId={wsId()}
        workspaceName="W"
        onClose={() => undefined}
        onInspect={async (p) => {
          loadedPaths.push(p.path);
          return {
            repo_root: "/repo",
            target_path: "/repo",
            inspection: {
              repo_root: "/repo",
              target_path: "/repo",
              mcp_detected: false,
              mcp_policy: "none",
              base_prompt_bytes: 0,
              base_prompt_tokens: 0,
              entries: [],
              skipped: [],
            },
          };
        }}
      />
    ));
    await vi.waitFor(() => {
      flush();
      expect(loadedPaths).toHaveLength(1);
    });
    fireEvent.input(screen.getByLabelText("Relative subdirectory path"), {
      target: { value: "packages/old" },
    });
    flush();
    setWsId("ws_2");
    await vi.waitFor(() => {
      flush();
      expect(loadedPaths).toHaveLength(2);
    });
    expect(loadedPaths[1]).toBeUndefined();
  });

  it("focuses More summary before opening a modal from ThreadView menu", () => {
    const focusOrder: string[] = [];
    const onOpen = vi.fn(() => {
      focusOrder.push(document.activeElement?.tagName ?? "NONE");
    });

    render(() => (
      <ThreadView
        thread={SAMPLE_THREAD}
        workspace={SAMPLE_WORKSPACE}
        events={[]}
        approvals={[]}
        commandOutput={undefined}
        draft={{
          text: "",
          delivery: "steer",
          interactionMode: "build",
          attachedCommentIds: [],
          updatedAt: 0,
        }}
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
        onOpenRestack={onOpen}
      />
    ));
    flush();

    const details = screen.getByTestId("thread-more-menu") as HTMLDetailsElement;
    details.open = true;
    fireEvent.click(screen.getByRole("menuitem", { name: "Restack commits (Advanced)" }));
    flush();
    expect(details.open).toBe(false);
    expect(onOpen).toHaveBeenCalledTimes(1);
    expect(focusOrder).toEqual(["SUMMARY"]);
  });
});

describe("Wave 4 Round-4 regressions", () => {
  it("reorders 3 commits via Down/Down/Split without duplicating messages and blocks redacted branch", async () => {
    const restackCalls: unknown[] = [];
    const c1 = {
      sha: "1111111111111111111111111111111111111111",
      short_sha: "1111111",
      subject: "feat: alpha",
      message: "feat: alpha\n\nBody A.\n\nSigned-off-by: Alice <a@x>",
      message_redacted: false,
      author_name: "Alice",
      authored_at_iso: "",
    };
    const c2 = {
      sha: "2222222222222222222222222222222222222222",
      short_sha: "2222222",
      subject: "fix: beta",
      message: "fix: beta\n\nBody B.\n\nSigned-off-by: Bob <b@x>",
      message_redacted: false,
      author_name: "Bob",
      authored_at_iso: "",
    };
    const c3 = {
      sha: "3333333333333333333333333333333333333333",
      short_sha: "3333333",
      subject: "chore: gamma",
      message: "chore: gamma\n\nBody C.",
      message_redacted: false,
      author_name: "Carol",
      authored_at_iso: "",
    };
    let resolveRestack!: (v: GitRestackResult) => void;
    render(() => (
      <RestackModal
        open={true}
        workspaceId="ws_r4"
        workspaceName="r4"
        defaultBaseRef="main"
        onClose={() => undefined}
        onListCommits={async () => ({
          workspace_id: "ws_r4",
          base_ref: "main",
          base_sha: "0000000000000000000000000000000000000000",
          head_sha: c3.sha,
          branch: "feat/r4",
          linear: true,
          clean: true,
          commits: [c1, c2, c3],
        })}
        onRestack={(params) => {
          restackCalls.push(params);
          return new Promise<GitRestackResult>((resolve) => {
            resolveRestack = resolve;
          });
        }}
      />
    ));
    await vi.waitFor(() => {
      flush();
      expect(screen.getByLabelText("Group 3 commit message")).toBeTruthy();
    });

    // Move A down into B (A+B, C), then move B down into C (A, B+C), then split B out (A, C, B).
    fireEvent.click(screen.getByRole("button", { name: "Move commit 1111111 down" }));
    flush();
    fireEvent.click(screen.getByRole("button", { name: "Move commit 2222222 down" }));
    flush();
    expect((screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement).value).toBe(
      c1.message,
    );
    expect((screen.getByLabelText("Group 2 commit message") as HTMLTextAreaElement).value).toBe(
      `${c2.message}\n\n${c3.message}`,
    );
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[0]!);
    flush();
    expect((screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement).value).toBe(
      c1.message,
    );
    expect((screen.getByLabelText("Group 2 commit message") as HTMLTextAreaElement).value).toBe(
      c3.message,
    );
    expect((screen.getByLabelText("Group 3 commit message") as HTMLTextAreaElement).value).toBe(
      c2.message,
    );

    // Controls are disabled while restack is submitting.
    fireEvent.click(screen.getByRole("button", { name: "Restack & verify tree" }));
    flush();
    expect((screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement).disabled).toBe(
      true,
    );
    expect(
      (screen.getByRole("button", { name: "Move commit 1111111 down" }) as HTMLButtonElement)
        .disabled,
    ).toBe(true);
    expect(restackCalls[0]).toMatchObject({
      groups: [
        { message: "", commits: [c1.sha], preserve_original_message: true },
        { message: "", commits: [c3.sha], preserve_original_message: true },
        { message: "", commits: [c2.sha], preserve_original_message: true },
      ],
    });
    resolveRestack({
      workspace_id: "ws_r4",
      base_sha: "0000000000000000000000000000000000000000",
      original_head: c3.sha,
      new_head: c3.sha,
      tree_sha: "4444444444444444444444444444444444444444",
      new_commits: [c1.sha, c3.sha, c2.sha],
    });
    await vi.waitFor(() => {
      flush();
      expect(screen.getByTestId("restack-receipt")).toBeTruthy();
    });

    // Redacted current branch blocks submission explicitly.
    cleanup();
    render(() => (
      <RestackModal
        open={true}
        workspaceId="ws_r4"
        workspaceName="r4"
        defaultBaseRef="main"
        onClose={() => undefined}
        onListCommits={async () => ({
          workspace_id: "ws_r4",
          base_ref: "main",
          base_sha: "0000000000000000000000000000000000000000",
          head_sha: c3.sha,
          branch: "feat/[REDACTED]",
          linear: true,
          clean: true,
          commits: [c1],
        })}
        onRestack={async () => {
          throw new Error("should not run");
        }}
      />
    ));
    await vi.waitFor(() => {
      flush();
      expect(screen.getByTestId("restack-blocked").textContent).toContain("redacted");
    });
    expect(
      (screen.getByRole("button", { name: "Restack & verify tree" }) as HTMLButtonElement).disabled,
    ).toBe(true);
  });

  it("retains uncertain command_id across in-flight conflict and 33 commands and skips stale receipt upsert", async () => {
    const commandIds: string[] = [];
    let firstAttempts = 0;
    const store = createCockpitStore();
    const newerThread: Thread = {
      ...SAMPLE_THREAD,
      id: "thr_replay_guard",
      status: "working",
      updated_at_ms: 500,
    };
    store.upsertThread(newerThread);
    const fakeConn = {
      subscribe: () => undefined,
      unsubscribe: () => undefined,
      rpc: vi.fn(
        async (method: string, params: { command_id?: string; native_session_id?: string }) => {
          if (method === "session.attach") {
            commandIds.push(params.command_id ?? "");
            if (params.native_session_id === "sid-0") {
              firstAttempts += 1;
              if (firstAttempts === 1) {
                throw new RpcTransportError("session.attach", "dropped", "uncertain");
              }
              if (firstAttempts === 2) {
                throw new RpcError("conflict", "session.attach command_id is already in flight");
              }
              return { thread: { ...newerThread, status: "ready", updated_at_ms: 100 } };
            }
            throw new RpcTransportError("session.attach", "dropped", "uncertain");
          }
          return {};
        },
      ),
    } as unknown as OapConnection;
    const actions = createCockpitActions({
      connection: fakeConn,
      store,
      drafts: {
        getDraft: () => ({
          text: "",
          delivery: "steer" as const,
          interactionMode: "build" as const,
          attachedCommentIds: [],
          updatedAt: 0,
        }),
        getRevision: () => 0,
        setText: () => undefined,
        setDelivery: () => undefined,
        clearIfRevision: () => undefined,
        pushHistory: () => undefined,
      } as never,
      getSelectedThreadId: () => null,
      getDiffScope: () => "turn",
      getDiffState: () => EMPTY_DIFF_STATE,
      getPtyForWorkspace: () => undefined,
      onDiffState: () => undefined,
      onTranscriptLoading: () => undefined,
      onBusyGitAction: () => undefined,
      onPtySessionChanged: () => undefined,
      onThreadSelected: () => undefined,
    });

    const p0 = {
      workspace_id: "ws_1",
      harness: "claude" as const,
      harness_id: "claude",
      native_session_id: "sid-0",
    };
    await expect(actions.attachCliSession(p0)).rejects.toThrow("dropped");
    await expect(actions.attachCliSession(p0)).rejects.toThrow("already in flight");
    for (let i = 1; i <= 33; i += 1) {
      await expect(
        actions.attachCliSession({
          workspace_id: "ws_1",
          harness: "claude",
          harness_id: "claude",
          native_session_id: `sid-${i}`,
        }),
      ).rejects.toThrow("dropped");
    }
    await actions.attachCliSession(p0);
    expect(commandIds[0]).toBe(commandIds[1]);
    expect(commandIds[0]).toBe(commandIds[commandIds.length - 1]);
    // Older replayed receipt (updated_at_ms=100) must NOT regress working thread (updated_at_ms=500).
    expect(store.getThread("thr_replay_guard")?.status).toBe("working");
  });

  it("hardens SessionImportModal against tab switches, stale harness models, slow file replacement, and escape-heavy frames", async () => {
    const attachCalls: unknown[] = [];
    const harnesses: HarnessDescriptor[] = [
      { ...SAMPLE_HARNESSES[0]!, id: "claude", kind: "claude", models: ["c1", "c2"] },
      { ...SAMPLE_HARNESSES[1]!, id: "codex", kind: "codex", models: ["x1"] },
    ];
    let resolveAttach!: (v: { thread: Thread }) => void;
    render(() => (
      <SessionImportModal
        open={true}
        workspaces={[SAMPLE_WORKSPACE]}
        activeWorkspaceId={SAMPLE_WORKSPACE.id}
        harnesses={harnesses}
        onClose={() => undefined}
        onImport={async () => ({
          thread: SAMPLE_THREAD,
          source_format: "codex",
          source_session_id: "codex-imported-1",
          dedup_id: "dedup_r4_1",
          imported_message_count: 1,
          already_imported: false,
          touched_files: [],
        })}
        onAttach={(params) => {
          attachCalls.push(params);
          return new Promise((r) => {
            resolveAttach = r;
          });
        }}
        onOpenThread={() => undefined}
      />
    ));
    flush();

    // Escape-heavy 500 KiB JSONL exceeds frame limit (> 900 KiB after JSON.stringify).
    const heavyQuotes = '"'.repeat(480 * 1024);
    fireEvent.input(screen.getByLabelText("Raw JSONL rollout"), { target: { value: heavyQuotes } });
    flush();
    expect(
      (screen.getByRole("button", { name: "Import session" }) as HTMLButtonElement).disabled,
    ).toBe(true);

    // Valid import -> pick slow replacement file clears rawJsonl and disables submit.
    fireEvent.input(screen.getByLabelText("Raw JSONL rollout"), {
      target: { value: '{"type":"user","message":{"role":"user","content":"ok"}}' },
    });
    flush();
    const fileInput = screen.getByLabelText(
      "Pick JSONL rollout file (optional)",
    ) as HTMLInputElement;
    let resolveFile!: (t: string) => void;
    Object.defineProperty(fileInput, "files", {
      value: [{ size: 20, text: () => new Promise<string>((r) => (resolveFile = r)) }],
      configurable: true,
    });
    fireEvent.change(fileInput);
    flush();
    expect((screen.getByLabelText("Raw JSONL rollout") as HTMLTextAreaElement).value).toBe("");
    expect(
      (screen.getByRole("button", { name: "Reading file…" }) as HTMLButtonElement).disabled,
    ).toBe(true);
    resolveFile('{"type":"user","message":{"role":"user","content":"loaded"}}');
    await vi.waitFor(() => {
      flush();
      expect(
        (screen.getByRole("button", { name: "Import session" }) as HTMLButtonElement).disabled,
      ).toBe(false);
    });

    fireEvent.click(screen.getByRole("button", { name: "Import session" }));
    await vi.waitFor(() => {
      flush();
      expect(screen.getByRole("button", { name: "Attach this CLI session ID" })).toBeTruthy();
    });

    // Select claude model c2, then use Attach handoff from codex import -> model must clear!
    fireEvent.click(screen.getByRole("tab", { name: "Attach CLI session" }));
    flush();
    fireEvent.change(screen.getByLabelText("Model (optional)"), { target: { value: "c2" } });
    flush();
    fireEvent.click(screen.getByRole("tab", { name: "Import JSONL" }));
    flush();
    fireEvent.click(screen.getByRole("button", { name: "Attach this CLI session ID" }));
    flush();
    fireEvent.click(screen.getByRole("button", { name: "Attach session" }));
    flush();

    // Tabs disabled while attach is busy.
    expect((screen.getByRole("tab", { name: "Import JSONL" }) as HTMLButtonElement).disabled).toBe(
      true,
    );
    expect(attachCalls[0]).toEqual({
      workspace_id: SAMPLE_WORKSPACE.id,
      harness: "codex",
      harness_id: "codex",
      native_session_id: "codex-imported-1",
      title: SAMPLE_THREAD.title,
    });
    resolveAttach({ thread: SAMPLE_THREAD });
  });

  it("clears stale SessionInspectorModal and GuidanceInspectorModal content while switching targets", async () => {
    const [tid, setTid] = createSignal("thr_1");
    let resolveSecond!: (v: ReadSessionResult) => void;
    render(() => (
      <SessionInspectorModal
        open={true}
        threadId={tid()}
        threadTitle={tid()}
        onClose={() => undefined}
        onLoad={(t) =>
          t === "thr_1"
            ? Promise.resolve({
                thread_id: "thr_1",
                turns: [
                  {
                    id: "trn_old",
                    thread_id: "thr_1",
                    status: "succeeded",
                    prompt: "OLD_THREAD_CONTENT",
                    delivery_mode: "queue",
                    interaction_mode: "build",
                    harness: "claude",
                    quiet: false,
                    started_at_ms: 1,
                  },
                ],
                records: [],
                context_edits: [],
              })
            : new Promise((r) => {
                resolveSecond = r;
              })
        }
      />
    ));
    await vi.waitFor(() => {
      flush();
      expect(screen.getByTestId("session-inspector-summary")).toBeTruthy();
    });
    setTid("thr_2");
    flush();
    expect(screen.queryByTestId("session-inspector-summary")).toBeNull();
    resolveSecond({ thread_id: "thr_2", turns: [], records: [], context_edits: [] });
  });
});

describe("Wave 4 Round-5 regressions", () => {
  it("preserves single-commit edits across Down/Down/Split, Squash All, and disables draft during reload", async () => {
    const c1 = {
      sha: "1111111111111111111111111111111111111111",
      short_sha: "1111111",
      subject: "feat: alpha",
      message: "feat: alpha\n\nBody A.\n\nSigned-off-by: Alice <a@x>",
      message_redacted: false,
      author_name: "Alice",
      authored_at_iso: "",
    };
    const c2 = {
      sha: "2222222222222222222222222222222222222222",
      short_sha: "2222222",
      subject: "fix: beta",
      message: "fix: beta\n\nBody B.\n\nSigned-off-by: Bob <b@x>",
      message_redacted: false,
      author_name: "Bob",
      authored_at_iso: "",
    };
    const c3 = {
      sha: "3333333333333333333333333333333333333333",
      short_sha: "3333333",
      subject: "chore: gamma",
      message: "chore: gamma",
      message_redacted: false,
      author_name: "Carol",
      authored_at_iso: "",
    };
    let listCallCount = 0;
    let resolveReload!: (v: GitListCommitsResult) => void;
    const baseList: GitListCommitsResult = {
      workspace_id: "ws_r5",
      base_ref: "main",
      base_sha: "0000000000000000000000000000000000000000",
      head_sha: c3.sha,
      branch: "feat/r5",
      linear: true,
      clean: true,
      commits: [c1, c2, c3],
    };
    const restackCalls: unknown[] = [];
    render(() => (
      <RestackModal
        open={true}
        workspaceId="ws_r5"
        workspaceName="r5"
        defaultBaseRef="main"
        onClose={() => undefined}
        onListCommits={() => {
          listCallCount += 1;
          if (listCallCount === 1) {
            return Promise.resolve(baseList);
          }
          return new Promise<GitListCommitsResult>((resolve) => {
            resolveReload = resolve;
          });
        }}
        onRestack={async (params) => {
          restackCalls.push(params);
          return {
            workspace_id: "ws_r5",
            base_sha: baseList.base_sha,
            original_head: c3.sha,
            new_head: c3.sha,
            tree_sha: "4444444444444444444444444444444444444444",
            new_commits: [c2.sha, c1.sha, c3.sha],
          };
        }}
      />
    ));
    await vi.waitFor(() => {
      flush();
      expect(screen.getByLabelText("Group 3 commit message")).toBeTruthy();
    });

    // Edit B -> Down A, Down A, Split A keeps Edited B on B and preserves untouched A and C.
    fireEvent.input(screen.getByLabelText("Group 2 commit message"), {
      target: { value: "Edited B" },
    });
    flush();
    fireEvent.click(screen.getByRole("button", { name: "Move commit 1111111 down" }));
    flush();
    fireEvent.click(screen.getByRole("button", { name: "Move commit 1111111 down" }));
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
    flush();
    expect((screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement).value).toBe(
      "Edited B",
    );
    expect((screen.getByLabelText("Group 2 commit message") as HTMLTextAreaElement).value).toBe(
      c1.message,
    );
    expect((screen.getByLabelText("Group 3 commit message") as HTMLTextAreaElement).value).toBe(
      c3.message,
    );

    // Edit A -> Squash All preserves current draft order (B, A, C) and both edits.
    fireEvent.input(screen.getByLabelText("Group 2 commit message"), {
      target: { value: "Edited A" },
    });
    flush();
    fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
    flush();
    expect((screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement).value).toBe(
      `Edited B\n\nEdited A\n\n${c3.message}`,
    );

    // Reset -> edit A -> Down A, Down A, Split A keeps Edited A on A and leaves B/C untouched.
    fireEvent.click(screen.getByRole("button", { name: "Reset 1 per commit" }));
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "Edited A" },
    });
    flush();
    fireEvent.click(screen.getByRole("button", { name: "Move commit 1111111 down" }));
    flush();
    fireEvent.click(screen.getByRole("button", { name: "Move commit 1111111 down" }));
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
    flush();
    expect((screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement).value).toBe(
      c2.message,
    );
    expect((screen.getByLabelText("Group 2 commit message") as HTMLTextAreaElement).value).toBe(
      "Edited A",
    );
    expect((screen.getByLabelText("Group 3 commit message") as HTMLTextAreaElement).value).toBe(
      c3.message,
    );

    // Submit -> during post-success reload, textareas stay disabled until reload finishes.
    fireEvent.click(screen.getByRole("button", { name: "Restack & verify tree" }));
    await vi.waitFor(() => {
      flush();
      expect(screen.getByTestId("restack-receipt")).toBeTruthy();
    });
    expect(restackCalls[0]).toMatchObject({
      groups: [
        { message: "", commits: [c2.sha], preserve_original_message: true },
        { message: "Edited A", commits: [c1.sha] },
        { message: "", commits: [c3.sha], preserve_original_message: true },
      ],
    });
    expect((screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement).disabled).toBe(
      true,
    );
    resolveReload(baseList);
    await vi.waitFor(() => {
      flush();
      expect(
        (screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement).disabled,
      ).toBe(false);
    });
  });

  it("keeps attach command_id stable across harness discovery, clears readingFile on handoff, and names 900 KiB budget", async () => {
    const commandIds: string[] = [];
    let attempt = 0;
    const store = createCockpitStore();
    const fakeConn = {
      subscribe: () => undefined,
      unsubscribe: () => undefined,
      rpc: vi.fn(async (method: string, params: { command_id?: string }) => {
        if (method === "session.attach") {
          commandIds.push(params.command_id ?? "");
          attempt += 1;
          if (attempt === 1) {
            throw new RpcTransportError("session.attach", "lost reply", "uncertain");
          }
          return { thread: SAMPLE_THREAD };
        }
        return {};
      }),
    } as unknown as OapConnection;
    const actions = createCockpitActions({
      connection: fakeConn,
      store,
      drafts: {
        getDraft: () => ({
          text: "",
          delivery: "steer" as const,
          interactionMode: "build" as const,
          attachedCommentIds: [],
          updatedAt: 0,
        }),
        getRevision: () => 0,
        setText: () => undefined,
        setDelivery: () => undefined,
        clearIfRevision: () => undefined,
        pushHistory: () => undefined,
      } as never,
      getSelectedThreadId: () => null,
      getDiffScope: () => "turn",
      getDiffState: () => EMPTY_DIFF_STATE,
      getPtyForWorkspace: () => undefined,
      onDiffState: () => undefined,
      onTranscriptLoading: () => undefined,
      onBusyGitAction: () => undefined,
      onPtySessionChanged: () => undefined,
      onThreadSelected: () => undefined,
    });

    const [harnesses, setHarnesses] = createSignal<readonly HarnessDescriptor[]>([]);
    render(() => (
      <SessionImportModal
        open={true}
        workspaces={[SAMPLE_WORKSPACE]}
        activeWorkspaceId={SAMPLE_WORKSPACE.id}
        harnesses={harnesses()}
        onClose={() => undefined}
        onImport={async () => ({
          thread: SAMPLE_THREAD,
          source_format: "codex",
          source_session_id: "codex-r5",
          dedup_id: "dedup_r5",
          imported_message_count: 1,
          already_imported: false,
          touched_files: [],
        })}
        onAttach={(params) => actions.attachCliSession(params)}
        onOpenThread={() => undefined}
      />
    ));
    flush();

    // Frame budget alert mentions 900 KiB budget explicitly.
    const heavyQuotes = '"'.repeat(480 * 1024);
    fireEvent.input(screen.getByLabelText("Raw JSONL rollout"), { target: { value: heavyQuotes } });
    flush();
    expect(screen.getByRole("alert").textContent).toContain("900 KiB");

    // Import -> start slow file read -> click Attach handoff -> return to Import: readingFile is cleared.
    fireEvent.input(screen.getByLabelText("Raw JSONL rollout"), {
      target: { value: '{"type":"user","message":{"role":"user","content":"ok"}}' },
    });
    flush();
    fireEvent.click(screen.getByRole("button", { name: "Import session" }));
    await vi.waitFor(() => {
      flush();
      expect(screen.getByRole("button", { name: "Attach this CLI session ID" })).toBeTruthy();
    });
    const fileInput = screen.getByLabelText(
      "Pick JSONL rollout file (optional)",
    ) as HTMLInputElement;
    Object.defineProperty(fileInput, "files", {
      value: [{ size: 12, text: () => new Promise<string>(() => undefined) }],
      configurable: true,
    });
    fireEvent.change(fileInput);
    flush();
    fireEvent.click(screen.getByRole("button", { name: "Attach this CLI session ID" }));
    flush();
    fireEvent.click(screen.getByRole("tab", { name: "Import JSONL" }));
    flush();
    expect(screen.queryByRole("button", { name: "Reading file…" })).toBeNull();
    expect(screen.getByRole("button", { name: "Import session" })).toBeTruthy();

    // Attach before harnesses list populates, fail uncertain, populate harnesses, retry -> same command_id.
    fireEvent.click(screen.getByRole("tab", { name: "Attach CLI session" }));
    flush();
    fireEvent.input(screen.getByLabelText("Native CLI session ID"), {
      target: { value: "sid-discovery-1" },
    });
    flush();
    fireEvent.click(screen.getByRole("button", { name: "Attach session" }));
    await vi.waitFor(() => {
      flush();
      expect(commandIds).toHaveLength(1);
      expect(screen.getByRole("button", { name: "Attach session" })).toBeTruthy();
    });
    setHarnesses([
      ...SAMPLE_HARNESSES,
      {
        ...SAMPLE_HARNESSES[0]!,
        id: "codex",
        kind: "codex",
        display_name: "Codex",
        binary_name: "codex",
        models: [],
      },
    ]);
    flush();
    fireEvent.click(screen.getByRole("button", { name: "Attach session" }));
    await vi.waitFor(() => {
      flush();
      expect(commandIds).toHaveLength(2);
    });
    expect(commandIds[0]).toBe(commandIds[1]);
  });

  it("never evicts unresolved in-flight commands at 32 when 31 uncertain entries exist", async () => {
    const commandIds: string[] = [];
    const resolvers = new Map<
      string,
      { reject: (e: Error) => void; resolve: (v: unknown) => void }
    >();
    const store = createCockpitStore();
    const fakeConn = {
      subscribe: () => undefined,
      unsubscribe: () => undefined,
      rpc: vi.fn((method: string, params: { command_id?: string; native_session_id?: string }) => {
        if (method === "session.attach") {
          const sid = params.native_session_id ?? "";
          commandIds.push(`${sid}:${params.command_id ?? ""}`);
          return new Promise((resolve, reject) => {
            resolvers.set(`${sid}#${commandIds.length}`, { resolve, reject });
          });
        }
        return Promise.resolve({});
      }),
    } as unknown as OapConnection;
    const actions = createCockpitActions({
      connection: fakeConn,
      store,
      drafts: {
        getDraft: () => ({
          text: "",
          delivery: "steer" as const,
          interactionMode: "build" as const,
          attachedCommentIds: [],
          updatedAt: 0,
        }),
        getRevision: () => 0,
        setText: () => undefined,
        setDelivery: () => undefined,
        clearIfRevision: () => undefined,
        pushHistory: () => undefined,
      } as never,
      getSelectedThreadId: () => null,
      getDiffScope: () => "turn",
      getDiffState: () => EMPTY_DIFF_STATE,
      getPtyForWorkspace: () => undefined,
      onDiffState: () => undefined,
      onTranscriptLoading: () => undefined,
      onBusyGitAction: () => undefined,
      onPtySessionChanged: () => undefined,
      onThreadSelected: () => undefined,
    });

    for (let i = 0; i < 31; i += 1) {
      const p = actions.attachCliSession({
        workspace_id: "ws_1",
        harness: "claude",
        harness_id: "claude",
        native_session_id: `u-${i}`,
      });
      resolvers
        .get(`u-${i}#${i + 1}`)!
        .reject(new RpcTransportError("session.attach", "dropped", "uncertain"));
      await expect(p).rejects.toThrow("dropped");
    }
    const pA = actions.attachCliSession({
      workspace_id: "ws_1",
      harness: "claude",
      harness_id: "claude",
      native_session_id: "inflight-A",
    });
    const pB = actions.attachCliSession({
      workspace_id: "ws_1",
      harness: "claude",
      harness_id: "claude",
      native_session_id: "inflight-B",
    });
    resolvers
      .get("inflight-A#32")!
      .reject(new RpcTransportError("session.attach", "dropped A", "uncertain"));
    resolvers
      .get("inflight-B#33")!
      .reject(new RpcTransportError("session.attach", "dropped B", "uncertain"));
    await expect(pA).rejects.toThrow("dropped A");
    await expect(pB).rejects.toThrow("dropped B");

    const pARetry = actions.attachCliSession({
      workspace_id: "ws_1",
      harness: "claude",
      harness_id: "claude",
      native_session_id: "inflight-A",
    });
    resolvers.get("inflight-A#34")!.resolve({ thread: SAMPLE_THREAD });
    await pARetry;
    const firstA = commandIds[31]!.split(":")[1];
    const retryA = commandIds[33]!.split(":")[1];
    expect(retryA).toBe(firstA);
  });

  it("clears GuidanceInspectorModal and SessionInspectorModal when target becomes null while open", async () => {
    const [wsId, setWsId] = createSignal<string | null>("ws_1");
    render(() => (
      <GuidanceInspectorModal
        open={true}
        workspaceId={wsId()}
        workspaceName="W"
        onClose={() => undefined}
        onInspect={async () => ({
          repo_root: "/repo-old",
          target_path: "/repo-old",
          inspection: {
            repo_root: "/repo-old",
            target_path: "/repo-old",
            mcp_detected: false,
            mcp_policy: "none",
            base_prompt_bytes: 12,
            base_prompt_tokens: 3,
            entries: [],
            skipped: [],
          },
        })}
      />
    ));
    await vi.waitFor(() => {
      flush();
      expect(screen.getAllByText("/repo-old").length).toBeGreaterThan(0);
    });
    setWsId(null);
    flush();
    expect(screen.queryAllByText("/repo-old")).toHaveLength(0);

    cleanup();
    const [tid, setTid] = createSignal<string | null>("thr_1");
    render(() => (
      <SessionInspectorModal
        open={true}
        threadId={tid()}
        threadTitle="T"
        onClose={() => undefined}
        onLoad={async (t) => ({
          thread_id: t,
          turns: [
            {
              id: "trn_old",
              thread_id: t,
              status: "succeeded",
              prompt: "OLD",
              delivery_mode: "queue",
              interaction_mode: "build",
              harness: "claude",
              quiet: false,
              started_at_ms: 1,
            },
          ],
          records: [],
          context_edits: [],
        })}
      />
    ));
    await vi.waitFor(() => {
      flush();
      expect(screen.getByTestId("session-inspector-summary")).toBeTruthy();
    });
    setTid(null);
    flush();
    expect(screen.queryByTestId("session-inspector-summary")).toBeNull();
  });
});

describe("Wave 4 Round-6 regressions", () => {
  it("keeps manual group text separate across Merge, Squash all, Move up, and Split, keeps empty edit invalid, and enforces 900 KiB restack cap", async () => {
    const c1 = {
      sha: "1111111111111111111111111111111111111111",
      short_sha: "1111111",
      subject: "feat: alpha",
      message: "feat: alpha",
      message_redacted: false,
      author_name: "Alice",
      authored_at_iso: "",
    };
    const c2 = {
      sha: "2222222222222222222222222222222222222222",
      short_sha: "2222222",
      subject: "fix: beta",
      message: "fix: beta",
      message_redacted: false,
      author_name: "Bob",
      authored_at_iso: "",
    };
    const c3 = {
      sha: "3333333333333333333333333333333333333333",
      short_sha: "3333333",
      subject: "chore: gamma",
      message: "chore: gamma",
      message_redacted: false,
      author_name: "Carol",
      authored_at_iso: "",
    };
    const editedC = "Edited C\n\nSigned-off-by: Carol <c@example.com>";
    render(() => (
      <RestackModal
        open={true}
        workspaceId="ws_r6"
        workspaceName="r6"
        defaultBaseRef="main"
        onClose={() => undefined}
        onListCommits={async () => ({
          workspace_id: "ws_r6",
          base_ref: "main",
          base_sha: "0000000000000000000000000000000000000000",
          head_sha: c3.sha,
          branch: "feat/r6",
          linear: true,
          clean: true,
          commits: [c1, c2, c3],
        })}
        onRestack={async () => {
          throw new Error("unused");
        }}
      />
    ));
    await vi.waitFor(() => {
      flush();
      expect(screen.getByLabelText("Group 3 commit message")).toBeTruthy();
    });

    // Helper: merge A+B, edit AB to Custom AB, edit C to editedC.
    const setupEditedAbAndC = () => {
      fireEvent.click(screen.getByRole("button", { name: "Reset 1 per commit" }));
      flush();
      fireEvent.click(screen.getAllByRole("button", { name: "Merge with previous" })[0]!);
      flush();
      fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
        target: { value: "Custom AB" },
      });
      fireEvent.input(screen.getByLabelText("Group 2 commit message"), {
        target: { value: editedC },
      });
      flush();
    };

    // 1. Merge with previous -> Split C
    setupEditedAbAndC();
    fireEvent.click(screen.getAllByRole("button", { name: "Merge with previous" })[0]!);
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[2]!);
    flush();
    expect((screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement).value).toBe(
      "Custom AB",
    );
    expect((screen.getByLabelText("Group 2 commit message") as HTMLTextAreaElement).value).toBe(
      editedC,
    );

    // 2. Squash all -> Split C
    setupEditedAbAndC();
    fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[2]!);
    flush();
    expect((screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement).value).toBe(
      "Custom AB",
    );
    expect((screen.getByLabelText("Group 2 commit message") as HTMLTextAreaElement).value).toBe(
      editedC,
    );

    // 3. Move C up -> Split C
    setupEditedAbAndC();
    fireEvent.click(screen.getByRole("button", { name: "Move commit 3333333 up" }));
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[2]!);
    flush();
    expect((screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement).value).toBe(
      "Custom AB",
    );
    expect((screen.getByLabelText("Group 2 commit message") as HTMLTextAreaElement).value).toBe(
      editedC,
    );

    // 4. Empty single-commit edit stays empty (not "Restacked 1111111") and blocks submit.
    fireEvent.click(screen.getByRole("button", { name: "Reset 1 per commit" }));
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), { target: { value: "" } });
    flush();
    fireEvent.click(screen.getByRole("button", { name: "Move commit 1111111 down" }));
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[0]!);
    flush();
    expect((screen.getByLabelText("Group 2 commit message") as HTMLTextAreaElement).value).toBe("");
    expect(
      (screen.getByRole("button", { name: "Restack & verify tree" }) as HTMLButtonElement).disabled,
    ).toBe(true);

    // 5. >900 KiB payload blocks submit with 900 KiB budget message.
    fireEvent.input(screen.getByLabelText("Group 2 commit message"), {
      target: { value: "a".repeat(920 * 1024) },
    });
    flush();
    expect(screen.getByTestId("restack-blocked").textContent).toContain("900 KiB");
    expect(
      (screen.getByRole("button", { name: "Restack & verify tree" }) as HTMLButtonElement).disabled,
    ).toBe(true);
  });

  it("coalesces overlapping identical attach requests across modal close/reopen and preserves command_id on uncertain retry", async () => {
    const sent: Array<{ command_id: string }> = [];
    const resolvers: Array<{ reject: (e: Error) => void; resolve: (v: unknown) => void }> = [];
    const store = createCockpitStore();
    const fakeConn = {
      subscribe: () => undefined,
      unsubscribe: () => undefined,
      rpc: vi.fn((method: string, params: { command_id: string }) => {
        if (method === "session.attach") {
          sent.push({ command_id: params.command_id });
          return new Promise((resolve, reject) => {
            resolvers.push({ resolve, reject });
          });
        }
        return Promise.resolve({});
      }),
    } as unknown as OapConnection;
    const actions = createCockpitActions({
      connection: fakeConn,
      store,
      drafts: {
        getDraft: () => ({
          text: "",
          delivery: "steer" as const,
          interactionMode: "build" as const,
          attachedCommentIds: [],
          updatedAt: 0,
        }),
        getRevision: () => 0,
        setText: () => undefined,
        setDelivery: () => undefined,
        clearIfRevision: () => undefined,
        pushHistory: () => undefined,
      } as never,
      getSelectedThreadId: () => null,
      getDiffScope: () => "turn",
      getDiffState: () => EMPTY_DIFF_STATE,
      getPtyForWorkspace: () => undefined,
      onDiffState: () => undefined,
      onTranscriptLoading: () => undefined,
      onBusyGitAction: () => undefined,
      onPtySessionChanged: () => undefined,
      onThreadSelected: () => undefined,
    });

    const [open, setOpen] = createSignal(true);
    render(() => (
      <SessionImportModal
        open={open()}
        workspaces={[SAMPLE_WORKSPACE]}
        activeWorkspaceId={SAMPLE_WORKSPACE.id}
        harnesses={SAMPLE_HARNESSES}
        onClose={() => setOpen(false)}
        onImport={async () => {
          throw new Error("unused");
        }}
        onAttach={(params) => actions.attachCliSession(params)}
        onOpenThread={() => undefined}
      />
    ));
    flush();

    fireEvent.click(screen.getByRole("tab", { name: "Attach CLI session" }));
    flush();
    fireEvent.input(screen.getByLabelText("Native CLI session ID"), { target: { value: "abc" } });
    flush();
    fireEvent.click(screen.getByRole("button", { name: "Attach session" }));
    flush();
    expect(sent).toHaveLength(1);

    // Close modal while RPC is still in flight, reopen, and submit identical attach.
    setOpen(false);
    flush();
    setOpen(true);
    flush();
    fireEvent.click(screen.getByRole("tab", { name: "Attach CLI session" }));
    flush();
    fireEvent.input(screen.getByLabelText("Native CLI session ID"), { target: { value: "abc" } });
    flush();
    fireEvent.click(screen.getByRole("button", { name: "Attach session" }));
    flush();
    // Coalesced onto the single in-flight RPC.
    expect(sent).toHaveLength(1);

    // Uncertain failure clears in-flight promise but keeps command_id for retry.
    resolvers[0]!.reject(new RpcTransportError("session.attach", "dropped", "uncertain"));
    await vi.waitFor(() => {
      flush();
      expect(screen.getByRole("button", { name: "Attach session" })).toBeTruthy();
    });
    fireEvent.click(screen.getByRole("button", { name: "Attach session" }));
    flush();
    expect(sent).toHaveLength(2);
    expect(sent[1]!.command_id).toBe(sent[0]!.command_id);
    resolvers[1]!.resolve({ thread: SAMPLE_THREAD });
    await vi.waitFor(() => {
      flush();
      expect(open()).toBe(false);
    });
  });

  it("never evicts an in-flight entry even with 257 simultaneously active commands", async () => {
    const commandIds: string[] = [];
    const rejectors = new Map<string, (e: Error) => void>();
    const store = createCockpitStore();
    const fakeConn = {
      subscribe: () => undefined,
      unsubscribe: () => undefined,
      rpc: vi.fn((method: string, params: { command_id?: string; native_session_id?: string }) => {
        if (method === "session.attach") {
          const sid = params.native_session_id ?? "";
          commandIds.push(`${sid}:${params.command_id ?? ""}`);
          return new Promise((_resolve, reject) => {
            rejectors.set(`${sid}#${commandIds.length}`, reject);
          });
        }
        return Promise.resolve({});
      }),
    } as unknown as OapConnection;
    const actions = createCockpitActions({
      connection: fakeConn,
      store,
      drafts: {
        getDraft: () => ({
          text: "",
          delivery: "steer" as const,
          interactionMode: "build" as const,
          attachedCommentIds: [],
          updatedAt: 0,
        }),
        getRevision: () => 0,
        setText: () => undefined,
        setDelivery: () => undefined,
        clearIfRevision: () => undefined,
        pushHistory: () => undefined,
      } as never,
      getSelectedThreadId: () => null,
      getDiffScope: () => "turn",
      getDiffState: () => EMPTY_DIFF_STATE,
      getPtyForWorkspace: () => undefined,
      onDiffState: () => undefined,
      onTranscriptLoading: () => undefined,
      onBusyGitAction: () => undefined,
      onPtySessionChanged: () => undefined,
      onThreadSelected: () => undefined,
    });

    const pending: Promise<unknown>[] = [];
    for (let i = 0; i < 257; i += 1) {
      pending.push(
        actions
          .attachCliSession({
            workspace_id: "ws_1",
            harness: "claude",
            harness_id: "claude",
            native_session_id: `active-${i}`,
          })
          .catch((e: unknown) => e),
      );
    }
    rejectors.get("active-0#1")!(new RpcTransportError("session.attach", "dropped 0", "uncertain"));
    await pending[0];
    const retry0 = actions
      .attachCliSession({
        workspace_id: "ws_1",
        harness: "claude",
        harness_id: "claude",
        native_session_id: "active-0",
      })
      .catch((e: unknown) => e);
    rejectors.get("active-0#258")!(
      new RpcTransportError("session.attach", "dropped again", "uncertain"),
    );
    await retry0;
    const firstCmd = commandIds[0]!.split(":")[1];
    const retryCmd = commandIds[257]!.split(":")[1];
    expect(retryCmd).toBe(firstCmd);

    // Once all 257 settle as uncertain, the cache trims oldest settled entries down to <=256.
    for (let i = 1; i < 257; i += 1) {
      rejectors.get(`active-${i}#${i + 1}`)!(
        new RpcTransportError("session.attach", `dropped ${i}`, "uncertain"),
      );
    }
    await Promise.all(pending);
    // Retrying active-1 (within the newest 256) reuses its original command_id;
    // retrying active-0 (evicted after settling) gets a fresh command_id.
    const check1 = actions
      .attachCliSession({
        workspace_id: "ws_1",
        harness: "claude",
        harness_id: "claude",
        native_session_id: "active-1",
      })
      .catch((e: unknown) => e);
    const active1Orig = commandIds[1]!.split(":")[1];
    const active1Retry = commandIds[258]!.split(":")[1];
    expect(active1Retry).toBe(active1Orig);
    rejectors.get("active-1#259")!(new RpcTransportError("session.attach", "done", "uncertain"));
    await check1;

    const check0 = actions
      .attachCliSession({
        workspace_id: "ws_1",
        harness: "claude",
        harness_id: "claude",
        native_session_id: "active-0",
      })
      .catch((e: unknown) => e);
    const active0AfterTrim = commandIds[259]!.split(":")[1];
    expect(active0AfterTrim).not.toBe(firstCmd);
    rejectors.get("active-0#260")!(new RpcTransportError("session.attach", "done", "uncertain"));
    await check0;
  });

  it("requires explicit reconciliation when splitting any edited combined message while keeping unedited merges, custom squashes, and full undo frictionless", async () => {
    const mk = (sha: string, message: string, author_name = "Test"): GitCommitSummary => ({
      sha,
      short_sha: sha.slice(0, 7),
      subject: message.split("\n")[0]!,
      message,
      message_redacted: false,
      author_name,
      authored_at_iso: "",
    });
    const cA = mk("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "feat: alpha", "Alice");
    const cB = mk("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "fix: beta", "Bob");
    const cBBody = mk("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "fix: beta\n\nbeta body", "Bob");
    const cC = mk("cccccccccccccccccccccccccccccccccccccccc", "chore: gamma", "Carol");
    const cWip1 = mk("1111111111111111111111111111111111111111", "wip", "Eve");
    const cWip2 = mk("2222222222222222222222222222222222222222", "wip", "Eve");
    const editedC = "Edited C\n\nSigned-off-by: Carol <c@example.com>";

    const [commits, setCommits] = createSignal<GitCommitSummary[]>([cA, cB, cC]);
    const [wsId, setWsId] = createSignal("ws_r17_1");
    const submitted: Array<
      readonly {
        message: string;
        commits: readonly string[];
        preserve_original_message?: boolean;
      }[]
    > = [];
    render(() => (
      <RestackModal
        open={true}
        workspaceId={wsId()}
        workspaceName="r17"
        defaultBaseRef="main"
        onClose={() => undefined}
        onListCommits={async (id) => ({
          workspace_id: id,
          base_ref: "main",
          base_sha: "0000000000000000000000000000000000000000",
          head_sha: commits()[commits().length - 1]!.sha,
          branch: "feat/r17",
          linear: true,
          clean: true,
          commits: commits(),
        })}
        onRestack={async (params) => {
          submitted.push(
            params.groups.map((g) => ({
              message: g.message,
              commits: g.commits,
              ...(g.preserve_original_message ? { preserve_original_message: true } : {}),
            })),
          );
          const head = params.expected_head ?? cA.sha;
          return {
            workspace_id: params.workspace_id,
            base_sha: "0000000000000000000000000000000000000000",
            original_head: head,
            new_head: head,
            tree_sha: head,
            new_commits: [head],
          };
        }}
      />
    ));

    const expectReconcileBlocked = () => {
      expect(screen.getByTestId("restack-reconcile-warning")).toBeTruthy();
      expect(
        (screen.getByRole("button", { name: "Restack & verify tree" }) as HTMLButtonElement)
          .disabled,
      ).toBe(true);
    };

    const submitAndExpect = async (
      expected: ReadonlyArray<{
        message: string;
        commits: readonly string[];
        preserve_original_message?: boolean;
      }>,
    ) => {
      expect(screen.queryByTestId("restack-reconcile-warning")).toBeNull();
      const before = submitted.length;
      fireEvent.click(screen.getByRole("button", { name: "Restack & verify tree" }));
      await vi.waitFor(() => {
        flush();
        expect(submitted).toHaveLength(before + 1);
      });
      expect(submitted[before]).toEqual(expected);
      await vi.waitFor(() => {
        flush();
        expect(
          (screen.getByRole("button", { name: "Restack & verify tree" }) as HTMLButtonElement)
            .disabled,
        ).toBe(false);
      });
    };

    const loadCommits = async (id: string, list: GitCommitSummary[]) => {
      setCommits(list);
      setWsId(id);
      await vi.waitFor(() => {
        flush();
        expect(screen.getByLabelText(`Group ${list.length} commit message`)).toBeTruthy();
      });
    };

    // 1. Custom squash without split submits cleanly with no warning.
    await loadCommits("ws_r17_squash", [cA, cB, cC]);
    fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "feat: unified alpha beta gamma" },
    });
    flush();
    await submitAndExpect([
      { message: "feat: unified alpha beta gamma", commits: [cA.sha, cB.sha, cC.sha] },
    ]);

    // 2. Edit AB and C individually, merge C into AB, split C without editing combined box.
    const setupCustomAbAndC = () => {
      fireEvent.click(screen.getByRole("button", { name: "Reset 1 per commit" }));
      flush();
      fireEvent.click(screen.getAllByRole("button", { name: "Merge with previous" })[0]!);
      flush();
      fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
        target: { value: "Custom AB" },
      });
      fireEvent.input(screen.getByLabelText("Group 2 commit message"), {
        target: { value: editedC },
      });
      flush();
      fireEvent.click(screen.getAllByRole("button", { name: "Merge with previous" })[0]!);
      flush();
    };
    setupCustomAbAndC();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[2]!);
    flush();
    await submitAndExpect([
      { message: "Custom AB", commits: [cA.sha, cB.sha] },
      { message: editedC, commits: [cC.sha] },
    ]);

    // 3. Editing combined textarea then splitting C blocks submission (no silent Carol duplication).
    //    Confirm message enables submit; editing the flagged textarea clears warning.
    setupCustomAbAndC();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: `Revised AB\n\n${editedC}` },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[2]!);
    flush();
    expectReconcileBlocked();
    fireEvent.click(screen.getByRole("button", { name: "Confirm message" }));
    flush();
    expect(screen.queryByTestId("restack-reconcile-warning")).toBeNull();
    expect(
      (screen.getByRole("button", { name: "Restack & verify tree" }) as HTMLButtonElement).disabled,
    ).toBe(false);

    setupCustomAbAndC();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: `Revised AB\n\n${editedC}` },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[2]!);
    flush();
    expectReconcileBlocked();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "Revised AB" },
    });
    flush();
    await submitAndExpect([
      { message: "Revised AB", commits: [cA.sha, cB.sha] },
      { message: editedC, commits: [cC.sha] },
    ]);

    // 4. Astra R16 Blocker 2: deleting B's subject and retyping inside squashed AB warns on either split.
    for (const splitIdx of [1, 0]) {
      await loadCommits(`ws_r17_retype_${splitIdx}`, [cA, cBBody]);
      fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
      flush();
      fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
        target: { value: "feat: alpha\n\n\n\nbeta body" },
      });
      flush();
      fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
        target: { value: "feat: alpha\n\nfix: parser\n\nbeta body" },
      });
      flush();
      fireEvent.click(screen.getAllByRole("button", { name: "Split" })[splitIdx]!);
      flush();
      expectReconcileBlocked();
    }

    // Editing single card B directly without squashing preserves A and submits edited B cleanly.
    await loadCommits("ws_r17_single_edit", [cA, cBBody]);
    fireEvent.input(screen.getByLabelText("Group 2 commit message"), {
      target: { value: "fix: parser\n\nbeta body" },
    });
    flush();
    await submitAndExpect([
      { message: "", commits: [cA.sha], preserve_original_message: true },
      { message: "fix: parser\n\nbeta body", commits: [cBBody.sha] },
    ]);

    // 5. Full undo to originals restores preserve_original_message for 3 commits and duplicate wip.
    for (const [id, list, dirty, clean] of [
      [
        "ws_r17_undo_orig",
        [cA, cB, cC],
        "Completely rewritten",
        "feat: alpha\n\nfix: beta\n\nchore: gamma",
      ],
      [
        "ws_r17_undo_dup",
        [cA, cWip1, cWip2],
        "feat: alphaX\n\nwip\n\nwip",
        "feat: alpha\n\nwip\n\nwip",
      ],
    ] as const) {
      await loadCommits(id, [...list]);
      fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
      flush();
      fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
        target: { value: dirty },
      });
      flush();
      fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
        target: { value: clean },
      });
      flush();
      fireEvent.click(screen.getAllByRole("button", { name: "Split" })[2]!);
      flush();
      fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
      flush();
      await submitAndExpect(
        list.map((c) => ({ message: "", commits: [c.sha], preserve_original_message: true })),
      );
    }

    // 6. Full undo to commitEdits baseline keeps A's single edit and preserves B.
    await loadCommits("ws_r17_undo_edits", [cA, cB]);
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), { target: { value: "alt" } });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Merge with previous" })[0]!);
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "Unified AB" },
    });
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "alt\n\nfix: beta" },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
    flush();
    await submitAndExpect([
      { message: "alt", commits: [cA.sha] },
      { message: "", commits: [cB.sha], preserve_original_message: true },
    ]);

    // 7. Trailing whitespace on unedited [A, B] is a no-op and preserves both originals on split.
    await loadCommits("ws_r17_ws_noop", [cA, cB]);
    fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "feat: alpha\n\nfix: beta " },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
    flush();
    await submitAndExpect([
      { message: "", commits: [cA.sha], preserve_original_message: true },
      { message: "", commits: [cB.sha], preserve_original_message: true },
    ]);
  });

  it("preserves redacted commit originals on undo and keeps reconciliation warnings across split, move, merge, and whitespace edits", async () => {
    const mk = (
      sha: string,
      message: string,
      message_redacted = false,
      author_name = "Test",
    ): GitCommitSummary => ({
      sha,
      short_sha: sha.slice(0, 7),
      subject: message.split("\n")[0]!,
      message,
      message_redacted,
      author_name,
      authored_at_iso: "",
    });
    const cA = mk("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "feat: alpha", false, "Alice");
    const cB = mk("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "fix: beta", false, "Bob");
    const cC = mk("cccccccccccccccccccccccccccccccccccccccc", "chore: gamma", false, "Carol");
    const cD = mk("dddddddddddddddddddddddddddddddddddddddd", "docs: delta", false, "Dan");
    const cRed = mk("eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee", "[REDACTED]", true, "Eve");
    const cRedCrlf = mk(
      "ffffffffffffffffffffffffffffffffffffffff",
      "feat: subject\r\n\r\n[REDACTED]\r",
      true,
      "Eve",
    );

    const [commits, setCommits] = createSignal<GitCommitSummary[]>([cRed, cB]);
    const [wsId, setWsId] = createSignal("ws_r17_red_1");
    const submitted: Array<
      readonly {
        message: string;
        commits: readonly string[];
        preserve_original_message?: boolean;
      }[]
    > = [];
    render(() => (
      <RestackModal
        open={true}
        workspaceId={wsId()}
        workspaceName="r17-red"
        defaultBaseRef="main"
        onClose={() => undefined}
        onListCommits={async (id) => ({
          workspace_id: id,
          base_ref: "main",
          base_sha: "0000000000000000000000000000000000000000",
          head_sha: commits()[commits().length - 1]!.sha,
          branch: "feat/r17-red",
          linear: true,
          clean: true,
          commits: commits(),
        })}
        onRestack={async (params) => {
          submitted.push(
            params.groups.map((g) => ({
              message: g.message,
              commits: g.commits,
              ...(g.preserve_original_message ? { preserve_original_message: true } : {}),
            })),
          );
          const head = params.expected_head ?? cB.sha;
          return {
            workspace_id: params.workspace_id,
            base_sha: "0000000000000000000000000000000000000000",
            original_head: head,
            new_head: head,
            tree_sha: head,
            new_commits: [head],
          };
        }}
      />
    ));

    const expectReconcileBlocked = () => {
      expect(screen.getByTestId("restack-reconcile-warning")).toBeTruthy();
      expect(
        (screen.getByRole("button", { name: "Restack & verify tree" }) as HTMLButtonElement)
          .disabled,
      ).toBe(true);
    };

    const submitAndExpect = async (
      expected: ReadonlyArray<{
        message: string;
        commits: readonly string[];
        preserve_original_message?: boolean;
      }>,
    ) => {
      expect(screen.queryByTestId("restack-reconcile-warning")).toBeNull();
      const before = submitted.length;
      fireEvent.click(screen.getByRole("button", { name: "Restack & verify tree" }));
      await vi.waitFor(() => {
        flush();
        expect(submitted).toHaveLength(before + 1);
      });
      expect(submitted[before]).toEqual(expected);
      await vi.waitFor(() => {
        flush();
        expect(
          (screen.getByRole("button", { name: "Restack & verify tree" }) as HTMLButtonElement)
            .disabled,
        ).toBe(false);
      });
    };

    const loadCommits = async (id: string, list: GitCommitSummary[]) => {
      setCommits(list);
      setWsId(id);
      await vi.waitFor(() => {
        flush();
        expect(screen.getByLabelText(`Group ${list.length} commit message`)).toBeTruthy();
      });
    };

    // 1. Single-commit [REDACTED] and CRLF redacted edit + undo (including trailing newline).
    await loadCommits("ws_r17_red_single", [cRed, cB]);
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "replacement" },
    });
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "[REDACTED]" },
    });
    flush();
    await submitAndExpect([
      { message: "", commits: [cRed.sha], preserve_original_message: true },
      { message: "", commits: [cB.sha], preserve_original_message: true },
    ]);

    await loadCommits("ws_r17_red_crlf", [cRedCrlf, cB]);
    const savedCrlf = (screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement)
      .value;
    expect(savedCrlf).toBe("feat: subject\n\n[REDACTED]\n");
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: `x${savedCrlf}` },
    });
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: `${savedCrlf}\n` },
    });
    flush();
    await submitAndExpect([
      { message: "", commits: [cRedCrlf.sha], preserve_original_message: true },
      { message: "", commits: [cB.sha], preserve_original_message: true },
    ]);

    // 2. Merged [REDACTED] + B edit + undo preserves both originals on split.
    await loadCommits("ws_r17_red_merged", [cRed, cB]);
    fireEvent.click(screen.getAllByRole("button", { name: "Merge with previous" })[0]!);
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "redacted replacement\n\nfix: beta" },
    });
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "[REDACTED]\n\nfix: beta" },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[0]!);
    flush();
    await submitAndExpect([
      { message: "", commits: [cB.sha], preserve_original_message: true },
      { message: "", commits: [cRed.sha], preserve_original_message: true },
    ]);

    // 3. Masked single-edit undo on both first commit (CRLF redacted) and second commit.
    await loadCommits("ws_r17_red_mask_first", [cRedCrlf, cB]);
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), { target: { value: "alt" } });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Merge with previous" })[0]!);
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: `${savedCrlf}\nfix: beta` },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[0]!);
    flush();
    await submitAndExpect([
      { message: "", commits: [cB.sha], preserve_original_message: true },
      { message: "", commits: [cRedCrlf.sha], preserve_original_message: true },
    ]);

    await loadCommits("ws_r17_red_mask_second", [cA, cRedCrlf]);
    fireEvent.input(screen.getByLabelText("Group 2 commit message"), { target: { value: "alt" } });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Merge with previous" })[0]!);
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "feat: alpha\n\nfeat: subject\n\n[REDACTED]" },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
    flush();
    await submitAndExpect([
      { message: "", commits: [cA.sha], preserve_original_message: true },
      { message: "", commits: [cRedCrlf.sha], preserve_original_message: true },
    ]);

    // 4. Disputed needsReconciliation persists across split, move, merge, and whitespace edits.
    await loadCommits("ws_r17_disp_abc", [cA, cB, cC]);
    fireEvent.click(screen.getAllByRole("button", { name: "Merge with previous" })[0]!);
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "Unified AB" },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Merge with previous" })[0]!);
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
    flush();
    expectReconcileBlocked();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[0]!);
    flush();
    expectReconcileBlocked();

    await loadCommits("ws_r17_disp_abcd", [cA, cB, cC, cD]);
    fireEvent.click(screen.getAllByRole("button", { name: "Merge with previous" })[1]!);
    flush();
    fireEvent.input(screen.getByLabelText("Group 2 commit message"), {
      target: { value: "Unified BC" },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Merge with previous" })[1]!);
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
    flush();
    expectReconcileBlocked();
    fireEvent.click(screen.getByRole("button", { name: "Move commit bbbbbbb up" }));
    flush();
    expectReconcileBlocked();
    fireEvent.click(screen.getAllByRole("button", { name: "Merge with previous" })[0]!);
    flush();
    const abdTa = screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement;
    fireEvent.input(abdTa, { target: { value: `${abdTa.value} ` } });
    flush();
    expectReconcileBlocked();
    fireEvent.input(abdTa, { target: { value: "A modified\n\nUnified BC\n\nD modified" } });
    flush();
    expectReconcileBlocked();
    fireEvent.input(abdTa, { target: { value: "A modified again\n\nUnified BC\n\nD modified" } });
    flush();
    expectReconcileBlocked();
    fireEvent.input(abdTa, { target: { value: "A modified\n\nUnified BC\n\nD modified " } });
    flush();
    expectReconcileBlocked();
    fireEvent.input(abdTa, { target: { value: "A modified\n\nUnified BC\n\nD modified\n" } });
    flush();
    expectReconcileBlocked();

    // 5. Flagged 1-commit whitespace, merge, extra internal newline, undo, split keeps warning.
    await loadCommits("ws_r17_disp_1c", [cA, cB]);
    fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "Unified AB" },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
    flush();
    expectReconcileBlocked();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "Unified AB " },
    });
    flush();
    expectReconcileBlocked();
    fireEvent.click(screen.getAllByRole("button", { name: "Merge with previous" })[0]!);
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "Unified AB\n\n\nfix: beta" },
    });
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "Unified AB\n\nfix: beta" },
    });
    flush();
    expectReconcileBlocked();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
    flush();
    expectReconcileBlocked();
    fireEvent.click(screen.getByRole("button", { name: "Confirm message" }));
    flush();
    await submitAndExpect([
      { message: "Unified AB", commits: [cA.sha] },
      { message: "", commits: [cB.sha], preserve_original_message: true },
    ]);

    // 6. Round-18 B1: disputedTexts survive space+undo, type+delete, repeated unrelated edits,
    //    concrete Bob attribution, and merging two disputed blocks when only one is resolved.
    await loadCommits("ws_r18_b1_ac", [cA, cB, cC]);
    fireEvent.click(screen.getAllByRole("button", { name: "Merge with previous" })[0]!);
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "Unified AB" },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Merge with previous" })[0]!);
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
    flush();
    expectReconcileBlocked();
    const acTa = screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement;
    fireEvent.input(acTa, { target: { value: "Unified AB \n\nchore: gamma" } });
    flush();
    expectReconcileBlocked();
    fireEvent.input(acTa, { target: { value: "Unified AB\n\nchore: gamma" } });
    flush();
    expectReconcileBlocked();
    fireEvent.input(acTa, { target: { value: "Unified AB\n\nchore: gammax" } });
    flush();
    expectReconcileBlocked();
    fireEvent.input(acTa, { target: { value: "Unified AB\n\nchore: gamma" } });
    flush();
    expectReconcileBlocked();
    fireEvent.input(acTa, { target: { value: "Unified AB\n\nchore: gamma v2" } });
    flush();
    expectReconcileBlocked();
    fireEvent.input(acTa, { target: { value: "Unified AB\n\nchore: gamma v3" } });
    flush();
    expectReconcileBlocked();

    await loadCommits("ws_r18_b1_bob", [cA, cB, cC]);
    fireEvent.click(screen.getAllByRole("button", { name: "Merge with previous" })[0]!);
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "feat: alpha\n\nfix: beta v2\n\nReviewed-by: Bob" },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Merge with previous" })[0]!);
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
    flush();
    expectReconcileBlocked();
    const bobTa = screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement;
    fireEvent.input(bobTa, {
      target: { value: "feat: alpha\n\nfix: beta v2\n\nReviewed-by: Bob \n\nchore: gamma" },
    });
    flush();
    fireEvent.input(bobTa, {
      target: { value: "feat: alpha\n\nfix: beta v2\n\nReviewed-by: Bob\n\nchore: gamma" },
    });
    flush();
    expectReconcileBlocked();

    await loadCommits("ws_r18_b1_two_disputes", [cA, cB, cC, cD]);
    fireEvent.click(screen.getAllByRole("button", { name: "Merge with previous" })[1]!);
    flush();
    fireEvent.input(screen.getByLabelText("Group 2 commit message"), {
      target: { value: "Unified BC" },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
    flush();
    expectReconcileBlocked();
    // Create second disputed block on C+D -> split D out so C holds "Unified CD".
    fireEvent.click(screen.getAllByRole("button", { name: "Merge with previous" })[2]!);
    flush();
    fireEvent.input(screen.getByLabelText("Group 3 commit message"), {
      target: { value: "Unified CD" },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
    flush();
    // Merge flagged B ("Unified BC") and flagged C ("Unified CD") into one card.
    fireEvent.click(screen.getAllByRole("button", { name: "Merge with previous" })[1]!);
    flush();
    const twoTa = screen.getByLabelText("Group 2 commit message") as HTMLTextAreaElement;
    expect(twoTa.value).toBe("Unified BC\n\nUnified CD");
    fireEvent.input(twoTa, { target: { value: "renamed B\n\nUnified CD" } });
    flush();
    expectReconcileBlocked();
    fireEvent.input(twoTa, { target: { value: "renamed B again\n\nUnified CD" } });
    flush();
    expectReconcileBlocked();
    fireEvent.input(twoTa, { target: { value: "renamed B again\n\nrenamed C" } });
    flush();
    expect(screen.queryByTestId("restack-reconcile-warning")).toBeNull();

    // 7. Round-18 B2: moving a paragraph or trailer between adjacent commits via single edits,
    //    then squashing, typing, deleting, and splitting preserves commitEdits (no revert).
    for (const [id, msgA, msgB, editA, editB] of [
      ["ws_r18_b2_para", "feat: alpha\n\nfix: beta", "wip", "feat: alpha", "fix: beta\n\nwip"],
      [
        "ws_r18_b2_trailer",
        "feat: alpha\n\nFixes #10",
        "fix: beta",
        "feat: alpha",
        "Fixes #10\n\nfix: beta",
      ],
    ] as const) {
      const mA = mk(cA.sha, msgA, false, "Alice");
      const mB = mk(cB.sha, msgB, false, "Bob");
      await loadCommits(id, [mA, mB]);
      fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
        target: { value: editA },
      });
      fireEvent.input(screen.getByLabelText("Group 2 commit message"), {
        target: { value: editB },
      });
      flush();
      fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
      flush();
      const sqTa = screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement;
      const joined = sqTa.value;
      fireEvent.input(sqTa, { target: { value: `${joined}x` } });
      flush();
      fireEvent.input(sqTa, { target: { value: joined } });
      flush();
      fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
      flush();
      await submitAndExpect([
        { message: editA, commits: [mA.sha] },
        { message: editB, commits: [mB.sha] },
      ]);
    }

    // 8. Round-18 Astra NB: redacted-preview provenance survives direct edit, confirm+space,
    //    merge into A, and split back out until [REDACTED] is removed.
    const cSecret = mk(cC.sha, "secret\r\n\r\n[REDACTED]\r", true, "Carol");
    await loadCommits("ws_r18_red_prov_edit", [cA, cB, cSecret]);
    fireEvent.click(screen.getAllByRole("button", { name: "Merge with previous" })[1]!);
    flush();
    fireEvent.input(screen.getByLabelText("Group 2 commit message"), {
      target: { value: "beta revised\n\nsecret v2\n\n[REDACTED]" },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
    flush();
    expect(screen.getByTestId("restack-reconcile-warning")).toBeTruthy();
    expect(screen.getByTestId("restack-redacted-warning")).toBeTruthy();
    fireEvent.input(screen.getByLabelText("Group 2 commit message"), {
      target: { value: "beta revised\n\nsecret v2\n\n[REDACTED]!" },
    });
    flush();
    expect(screen.queryByTestId("restack-reconcile-warning")).toBeNull();
    expect(screen.getByTestId("restack-redacted-warning")).toBeTruthy();
    fireEvent.click(screen.getAllByRole("button", { name: "Merge with previous" })[0]!);
    flush();
    expect(screen.getByTestId("restack-redacted-warning")).toBeTruthy();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
    flush();
    expect(screen.getAllByTestId("restack-redacted-warning")).toHaveLength(1);
    expect((screen.getByLabelText("Group 2 commit message") as HTMLTextAreaElement).value).toBe(
      "beta revised\n\nsecret v2\n\n[REDACTED]!",
    );
    // Removing [REDACTED] clears the warning cleanly.
    fireEvent.input(screen.getByLabelText("Group 2 commit message"), {
      target: { value: "beta revised\n\nsecret v2" },
    });
    flush();
    expect(screen.queryByTestId("restack-redacted-warning")).toBeNull();

    await loadCommits("ws_r18_red_prov_confirm", [cA, cB, cSecret]);
    fireEvent.click(screen.getAllByRole("button", { name: "Merge with previous" })[1]!);
    flush();
    fireEvent.input(screen.getByLabelText("Group 2 commit message"), {
      target: { value: "beta revised\n\nsecret v2\n\n[REDACTED]" },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
    flush();
    fireEvent.click(screen.getByRole("button", { name: "Confirm message" }));
    flush();
    fireEvent.input(screen.getByLabelText("Group 2 commit message"), {
      target: { value: "beta revised\n\nsecret v2\n\n[REDACTED] " },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Merge with previous" })[0]!);
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
    flush();
    expect(screen.getAllByTestId("restack-redacted-warning")).toHaveLength(1);
  });

  it("preserves redacted single-commit edits, restore points, persistent disputes, and redaction undo provenance", async () => {
    const mk = (
      sha: string,
      message: string,
      message_redacted = false,
      author_name = "Test",
    ): GitCommitSummary => ({
      sha,
      short_sha: sha.slice(0, 7),
      subject: message.split("\n")[0]!,
      message,
      message_redacted,
      author_name,
      authored_at_iso: "",
    });
    const cA = mk("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "feat: alpha", false, "Alice");
    const cB = mk("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "fix: beta", false, "Bob");
    const cC = mk("cccccccccccccccccccccccccccccccccccccccc", "chore: gamma", false, "Carol");
    const cD = mk("dddddddddddddddddddddddddddddddddddddddd", "docs: delta", false, "Dan");
    const cCRed = mk(cC.sha, "chore: rotate token\n\nold [REDACTED]", true, "Carol");
    const cBRed = mk(cB.sha, "fix: beta\n\n[REDACTED]", true, "Bob");

    const [commits, setCommits] = createSignal<GitCommitSummary[]>([cA, cB, cCRed]);
    const [wsId, setWsId] = createSignal("ws_r19_init");
    const submitted: Array<
      readonly {
        message: string;
        commits: readonly string[];
        preserve_original_message?: boolean;
      }[]
    > = [];
    render(() => (
      <RestackModal
        open={true}
        workspaceId={wsId()}
        workspaceName="r19"
        defaultBaseRef="main"
        onClose={() => undefined}
        onListCommits={async (id) => ({
          workspace_id: id,
          base_ref: "main",
          base_sha: "0000000000000000000000000000000000000000",
          head_sha: commits()[commits().length - 1]!.sha,
          branch: "feat/r19",
          linear: true,
          clean: true,
          commits: commits(),
        })}
        onRestack={async (params) => {
          submitted.push(
            params.groups.map((g) => ({
              message: g.message,
              commits: g.commits,
              ...(g.preserve_original_message ? { preserve_original_message: true } : {}),
            })),
          );
          const head = params.expected_head ?? cA.sha;
          return {
            workspace_id: params.workspace_id,
            base_sha: "0000000000000000000000000000000000000000",
            original_head: head,
            new_head: head,
            tree_sha: head,
            new_commits: [head],
          };
        }}
      />
    ));

    const expectReconcileBlocked = () => {
      expect(screen.getByTestId("restack-reconcile-warning")).toBeTruthy();
      expect(
        (screen.getByRole("button", { name: "Restack & verify tree" }) as HTMLButtonElement)
          .disabled,
      ).toBe(true);
    };

    const loadCommits = async (id: string, list: GitCommitSummary[]) => {
      setCommits(list);
      setWsId(id);
      await vi.waitFor(() => {
        flush();
        expect(screen.getByLabelText(`Group ${list.length} commit message`)).toBeTruthy();
      });
    };

    const submitAndExpect = async (
      expected: ReadonlyArray<{
        message: string;
        commits: readonly string[];
        preserve_original_message?: boolean;
      }>,
    ) => {
      expect(screen.queryByTestId("restack-reconcile-warning")).toBeNull();
      const before = submitted.length;
      fireEvent.click(screen.getByRole("button", { name: "Restack & verify tree" }));
      await vi.waitFor(() => {
        flush();
        expect(submitted).toHaveLength(before + 1);
      });
      expect(submitted[before]).toEqual(expected);
      await vi.waitFor(() => {
        flush();
        expect(
          (screen.getByRole("button", { name: "Restack & verify tree" }) as HTMLButtonElement)
            .disabled,
        ).toBe(false);
      });
    };

    // 1. Opus B1: redacted single-commit edit survives squash + combined edit + split.
    await loadCommits("ws_r19_opus_b1", [cA, cB, cCRed]);
    fireEvent.input(screen.getByLabelText("Group 3 commit message"), {
      target: { value: "chore: rotate deploy token\n\nold [REDACTED]" },
    });
    flush();
    fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "Unified" },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[2]!);
    flush();
    expectReconcileBlocked();
    expect((screen.getByLabelText("Group 2 commit message") as HTMLTextAreaElement).value).toBe(
      "chore: rotate deploy token\n\nold [REDACTED]",
    );
    expect(screen.getAllByTestId("restack-redacted-warning").length).toBeGreaterThanOrEqual(1);
    fireEvent.click(screen.getByRole("button", { name: "Confirm message" }));
    flush();
    await submitAndExpect([
      { message: "Unified", commits: [cA.sha, cB.sha] },
      { message: "chore: rotate deploy token\n\nold [REDACTED]", commits: [cCRed.sha] },
    ]);

    // 2. Astra B1 row 1: deleting just B's " v2" inside squashed edit+redacted blocks and keeps B's edit.
    await loadCommits("ws_r19_astra_b1_row1", [cA, cBRed]);
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "feat: alpha v2" },
    });
    fireEvent.input(screen.getByLabelText("Group 2 commit message"), {
      target: { value: "fix: beta v2\n\n[REDACTED]" },
    });
    flush();
    fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "feat: alpha v2\n\nfix: beta\n\n[REDACTED]" },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
    flush();
    expectReconcileBlocked();
    expect((screen.getByLabelText("Group 2 commit message") as HTMLTextAreaElement).value).toBe(
      "fix: beta v2\n\n[REDACTED]",
    );

    // 3. Astra B1 row 3: edit redacted B, squash, type x, delete x, split B -> clean split keeping edit.
    await loadCommits("ws_r19_astra_b1_row3", [cA, cBRed]);
    fireEvent.input(screen.getByLabelText("Group 2 commit message"), {
      target: { value: "fix: beta v2\n\n[REDACTED]" },
    });
    flush();
    fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
    flush();
    const redSq = screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement;
    const redJoined = redSq.value;
    fireEvent.input(redSq, { target: { value: `${redJoined}x` } });
    fireEvent.input(redSq, { target: { value: redJoined } });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
    flush();
    await submitAndExpect([
      { message: "", commits: [cA.sha], preserve_original_message: true },
      { message: "fix: beta v2\n\n[REDACTED]", commits: [cBRed.sha] },
    ]);

    // 4. Moving Fixes #10 trailer between ordinary and redacted commits preserves both edits on undo.
    for (const [id, mA, mB, editA, editB] of [
      [
        "ws_r19_trailer_to_red",
        mk(cA.sha, "feat: alpha\n\nFixes #10", false, "Alice"),
        mk(cB.sha, "secret\n\n[REDACTED]", true, "Bob"),
        "feat: alpha",
        "Fixes #10\n\nsecret\n\n[REDACTED]",
      ],
      [
        "ws_r19_trailer_from_red",
        mk(cA.sha, "feat: alpha\n\n[REDACTED]\n\nFixes #10", true, "Alice"),
        mk(cB.sha, "fix: beta", false, "Bob"),
        "feat: alpha\n\n[REDACTED]",
        "Fixes #10\n\nfix: beta",
      ],
    ] as const) {
      await loadCommits(id, [mA, mB]);
      fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
        target: { value: editA },
      });
      fireEvent.input(screen.getByLabelText("Group 2 commit message"), {
        target: { value: editB },
      });
      flush();
      fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
      flush();
      const ta = screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement;
      const joined = ta.value;
      fireEvent.input(ta, { target: { value: `${joined}x` } });
      fireEvent.input(ta, { target: { value: joined } });
      flush();
      fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
      flush();
      await submitAndExpect([
        { message: editA, commits: [mA.sha] },
        { message: editB, commits: [mB.sha] },
      ]);
    }

    // 5. Opus B2: confirmed block, cleared A, and merged AB paragraph moves survive undo.
    await loadCommits("ws_r19_b2_confirmed", [
      mk(cA.sha, "feat: alpha\n\nfix: beta", false, "Alice"),
      mk(cB.sha, "wip", false, "Bob"),
    ]);
    fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "feat: alpha" },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
    flush();
    fireEvent.click(screen.getByRole("button", { name: "Confirm message" }));
    flush();
    fireEvent.input(screen.getByLabelText("Group 2 commit message"), {
      target: { value: "fix: beta\n\nwip" },
    });
    flush();
    fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
    flush();
    const b2Ta = screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement;
    const b2Joined = b2Ta.value;
    fireEvent.input(b2Ta, { target: { value: `${b2Joined}x` } });
    fireEvent.input(b2Ta, { target: { value: b2Joined } });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
    flush();
    await submitAndExpect([
      { message: "feat: alpha", commits: [cA.sha] },
      { message: "fix: beta\n\nwip", commits: [cB.sha] },
    ]);

    await loadCommits("ws_r19_b2_cleared_a", [
      mk(cA.sha, "feat: alpha\n\nfix: beta", false, "Alice"),
      mk(cB.sha, "wip", false, "Bob"),
    ]);
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), { target: { value: "" } });
    fireEvent.input(screen.getByLabelText("Group 2 commit message"), {
      target: { value: "feat: alpha\n\nfix: beta\n\nwip" },
    });
    flush();
    fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
    flush();
    const clTa = screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement;
    const clJoined = clTa.value;
    fireEvent.input(clTa, { target: { value: `${clJoined}x` } });
    fireEvent.input(clTa, { target: { value: clJoined } });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
    flush();
    expect((screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement).value).toBe("");
    expect((screen.getByLabelText("Group 2 commit message") as HTMLTextAreaElement).value).toBe(
      "feat: alpha\n\nfix: beta\n\nwip",
    );
    expect(
      (screen.getByRole("button", { name: "Restack & verify tree" }) as HTMLButtonElement).disabled,
    ).toBe(true);

    await loadCommits("ws_r19_b2_merged_ab", [cA, cB, cC]);
    fireEvent.click(screen.getAllByRole("button", { name: "Merge with previous" })[0]!);
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "feat: alpha" },
    });
    fireEvent.input(screen.getByLabelText("Group 2 commit message"), {
      target: { value: "fix: beta\n\nchore: gamma" },
    });
    flush();
    fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
    flush();
    const mTa = screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement;
    const mJoined = mTa.value;
    fireEvent.input(mTa, { target: { value: `${mJoined}x` } });
    fireEvent.input(mTa, { target: { value: mJoined } });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[2]!);
    flush();
    await submitAndExpect([
      { message: "feat: alpha", commits: [cA.sha, cB.sha] },
      { message: "fix: beta\n\nchore: gamma", commits: [cC.sha] },
    ]);

    // Stale restore point must not survive restoring full originals.
    await loadCommits("ws_r19_stale_rp", [cA, cB]);
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), { target: { value: "alt" } });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Merge with previous" })[0]!);
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "feat: alpha\n\nfix: beta" },
    });
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "alt\n\nfix: beta" },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
    flush();
    expectReconcileBlocked();

    // 6. Astra B2 & Opus NB3: internal whitespace/transient edits inside disputes and blank disputes stay blocked.
    await loadCommits("ws_r19_internal_bob", [cA, cB, cC]);
    fireEvent.click(screen.getAllByRole("button", { name: "Merge with previous" })[0]!);
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "feat: alpha\n\nfix: beta v2\n\nReviewed-by: Bob" },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Merge with previous" })[0]!);
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
    flush();
    expectReconcileBlocked();
    const bobTa = screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement;
    fireEvent.input(bobTa, {
      target: { value: "feat: alpha \n\nfix: beta v2\n\nReviewed-by: Bob\n\nchore: gamma" },
    });
    flush();
    expectReconcileBlocked();
    fireEvent.input(bobTa, {
      target: { value: "feat: alpha\n\nfix: beta v2\n\nReviewed-by: Bob\n\nchore: gamma" },
    });
    flush();
    expectReconcileBlocked();

    await loadCommits("ws_r19_two_disputes_internal", [cA, cB, cC, cD]);
    fireEvent.click(screen.getAllByRole("button", { name: "Merge with previous" })[1]!);
    flush();
    fireEvent.input(screen.getByLabelText("Group 2 commit message"), {
      target: { value: "Unified BC" },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Merge with previous" })[2]!);
    flush();
    fireEvent.input(screen.getByLabelText("Group 3 commit message"), {
      target: { value: "Unified CD" },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Merge with previous" })[1]!);
    flush();
    const twoTa = screen.getByLabelText("Group 2 commit message") as HTMLTextAreaElement;
    fireEvent.input(twoTa, { target: { value: "Unified BC\n\nUnified  CD" } });
    flush();
    expectReconcileBlocked();
    fireEvent.input(twoTa, { target: { value: "Unified BC\n\nUnified CD" } });
    flush();
    fireEvent.input(twoTa, { target: { value: "renamed B\n\nUnified CD" } });
    flush();
    expectReconcileBlocked();
    fireEvent.input(twoTa, { target: { value: "renamed B\n\nUnified XCD" } });
    flush();
    fireEvent.input(twoTa, { target: { value: "renamed B\n\nUnified CD" } });
    flush();
    expectReconcileBlocked();

    await loadCommits("ws_r19_blank_dispute", [cA, cB, cC]);
    fireEvent.click(screen.getAllByRole("button", { name: "Merge with previous" })[0]!);
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), { target: { value: "" } });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Merge with previous" })[0]!);
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
    flush();
    expectReconcileBlocked();
    const blankTa = screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement;
    fireEvent.input(blankTa, { target: { value: "chore: gammax" } });
    flush();
    expectReconcileBlocked();
    fireEvent.input(blankTa, { target: { value: "chore: gamma" } });
    flush();
    expectReconcileBlocked();

    // 7. Astra advisory: deleting ']' from tainted B hides warning; restoring ']' brings it back.
    const cSecret = mk(cC.sha, "secret\r\n\r\n[REDACTED]\r", true, "Carol");
    await loadCommits("ws_r19_red_undo_bracket", [cA, cB, cSecret]);
    fireEvent.click(screen.getAllByRole("button", { name: "Merge with previous" })[1]!);
    flush();
    fireEvent.input(screen.getByLabelText("Group 2 commit message"), {
      target: { value: "beta revised\n\nsecret v2\n\n[REDACTED]" },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
    flush();
    fireEvent.input(screen.getByLabelText("Group 2 commit message"), {
      target: { value: "beta revised\n\nsecret v2\n\n[REDACTED]!" },
    });
    flush();
    expect(screen.getByTestId("restack-redacted-warning")).toBeTruthy();
    fireEvent.input(screen.getByLabelText("Group 2 commit message"), {
      target: { value: "beta revised\n\nsecret v2\n\n[REDACTED!" },
    });
    flush();
    expect(screen.queryByTestId("restack-redacted-warning")).toBeNull();
    fireEvent.input(screen.getByLabelText("Group 2 commit message"), {
      target: { value: "beta revised\n\nsecret v2\n\n[REDACTED]!" },
    });
    flush();
    expect(screen.getByTestId("restack-redacted-warning")).toBeTruthy();
  });

  it("preserves disputed formatting, dormant disputes across baseline/singleton undo, redaction undo provenance, and stale block-only reset", async () => {
    const mk = (
      sha: string,
      message: string,
      message_redacted = false,
      author_name = "Test",
    ): GitCommitSummary => ({
      sha,
      short_sha: sha.slice(0, 7),
      subject: message.split("\n")[0]!,
      message,
      message_redacted,
      author_name,
      authored_at_iso: "",
    });
    const cA = mk("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "feat: alpha", false, "Alice");
    const cB = mk("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "fix: beta", false, "Bob");
    const cC = mk("cccccccccccccccccccccccccccccccccccccccc", "chore: gamma", false, "Carol");
    const cSecret = mk(cC.sha, "secret\n\n[REDACTED]", true, "Carol");

    const [commits, setCommits] = createSignal<GitCommitSummary[]>([cA, cB, cC]);
    const [wsId, setWsId] = createSignal("ws_r20_init");
    const submitted: Array<
      readonly {
        message: string;
        commits: readonly string[];
        preserve_original_message?: boolean;
      }[]
    > = [];
    render(() => (
      <RestackModal
        open={true}
        workspaceId={wsId()}
        workspaceName="r20"
        defaultBaseRef="main"
        onClose={() => undefined}
        onListCommits={async (id) => ({
          workspace_id: id,
          base_ref: "main",
          base_sha: "0000000000000000000000000000000000000000",
          head_sha: commits()[commits().length - 1]!.sha,
          branch: "feat/r20",
          linear: true,
          clean: true,
          commits: commits(),
        })}
        onRestack={async (params) => {
          submitted.push(
            params.groups.map((g) => ({
              message: g.message,
              commits: g.commits,
              ...(g.preserve_original_message ? { preserve_original_message: true } : {}),
            })),
          );
          const head = params.expected_head ?? cA.sha;
          return {
            workspace_id: params.workspace_id,
            base_sha: "0000000000000000000000000000000000000000",
            original_head: head,
            new_head: head,
            tree_sha: head,
            new_commits: [head],
          };
        }}
      />
    ));

    const expectReconcileBlocked = () => {
      expect(screen.getByTestId("restack-reconcile-warning")).toBeTruthy();
      expect(
        (screen.getByRole("button", { name: "Restack & verify tree" }) as HTMLButtonElement)
          .disabled,
      ).toBe(true);
    };

    const loadCommits = async (id: string, list: GitCommitSummary[]) => {
      setCommits(list);
      setWsId(id);
      await vi.waitFor(() => {
        flush();
        expect(screen.getByLabelText(`Group ${list.length} commit message`)).toBeTruthy();
      });
    };

    const submitAndExpect = async (
      expected: ReadonlyArray<{
        message: string;
        commits: readonly string[];
        preserve_original_message?: boolean;
      }>,
    ) => {
      expect(screen.queryByTestId("restack-reconcile-warning")).toBeNull();
      const before = submitted.length;
      fireEvent.click(screen.getByRole("button", { name: "Restack & verify tree" }));
      await vi.waitFor(() => {
        flush();
        expect(submitted).toHaveLength(before + 1);
      });
      expect(submitted[before]).toEqual(expected);
      await vi.waitFor(() => {
        flush();
        expect(
          (screen.getByRole("button", { name: "Restack & verify tree" }) as HTMLButtonElement)
            .disabled,
        ).toBe(false);
      });
    };

    // 1. Round-19 Opus B1 & Astra B2: formatting edits (\n\n) on a disputed single-commit card
    //    survive merge, squash, move, and split.
    await loadCommits("ws_r20_fmt_merge", [cA, cB, cC]);
    fireEvent.click(screen.getAllByRole("button", { name: "Merge with previous" })[0]!);
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "Unified alpha and beta Explains why" },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
    flush();
    expectReconcileBlocked();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "Unified alpha and beta\n\nExplains why" },
    });
    flush();
    expectReconcileBlocked();
    fireEvent.click(screen.getAllByRole("button", { name: "Merge with previous" })[0]!);
    flush();
    expect((screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement).value).toBe(
      "Unified alpha and beta\n\nExplains why\n\nfix: beta",
    );
    fireEvent.click(screen.getByRole("button", { name: "Confirm message" }));
    flush();
    await submitAndExpect([
      { message: "Unified alpha and beta\n\nExplains why\n\nfix: beta", commits: [cA.sha, cB.sha] },
      { message: "", commits: [cC.sha], preserve_original_message: true },
    ]);

    await loadCommits("ws_r20_fmt_trailer", [cA, cB]);
    fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "feat: alpha Reviewed-by: Bob" },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "feat: alpha\n\nReviewed-by: Bob" },
    });
    flush();
    expectReconcileBlocked();
    fireEvent.click(screen.getAllByRole("button", { name: "Merge with previous" })[0]!);
    flush();
    expect((screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement).value).toBe(
      "feat: alpha\n\nReviewed-by: Bob\n\nfix: beta",
    );
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
    flush();
    expect((screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement).value).toBe(
      "feat: alpha\n\nReviewed-by: Bob",
    );
    fireEvent.click(screen.getByRole("button", { name: "Confirm message" }));
    flush();
    await submitAndExpect([
      { message: "feat: alpha\n\nReviewed-by: Bob", commits: [cA.sha] },
      { message: "", commits: [cB.sha], preserve_original_message: true },
    ]);

    await loadCommits("ws_r20_fmt_squash", [cA, cB]);
    fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "feat: alpha Reviewed-by: Bob" },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "feat: alpha\n\nReviewed-by: Bob" },
    });
    flush();
    fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
    flush();
    expect((screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement).value).toBe(
      "feat: alpha\n\nReviewed-by: Bob\n\nfix: beta",
    );
    fireEvent.click(screen.getByRole("button", { name: "Confirm message" }));
    flush();
    await submitAndExpect([
      { message: "feat: alpha\n\nReviewed-by: Bob\n\nfix: beta", commits: [cA.sha, cB.sha] },
    ]);

    await loadCommits("ws_r20_fmt_move", [cA, cB]);
    fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "feat: alpha Reviewed-by: Bob" },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "feat: alpha\n\nReviewed-by: Bob" },
    });
    flush();
    fireEvent.click(screen.getByRole("button", { name: `Move commit ${cB.short_sha} up` }));
    flush();
    expect((screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement).value).toBe(
      "feat: alpha\n\nReviewed-by: Bob\n\nfix: beta",
    );
    fireEvent.click(screen.getByRole("button", { name: "Confirm message" }));
    flush();
    await submitAndExpect([
      { message: "feat: alpha\n\nReviewed-by: Bob\n\nfix: beta", commits: [cA.sha, cB.sha] },
    ]);

    // 2. Round-19 Opus B2 & Astra B1: multi-commit undo through originals and baseline stays blocked;
    //    clean split from originals stays clean.
    await loadCommits("ws_r20_undo_orig", [cA, cB, cC]);
    fireEvent.input(screen.getByLabelText("Group 3 commit message"), {
      target: { value: "chore: gamma v2" },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Merge with previous" })[0]!);
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "feat: alpha\n\nfix: beta v2\n\nReviewed-by: Bob" },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Merge with previous" })[0]!);
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
    flush();
    expectReconcileBlocked();
    const acOrigTa = screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement;
    fireEvent.input(acOrigTa, { target: { value: "feat: alpha\n\nchore: gamma" } });
    flush();
    expect(screen.queryByTestId("restack-reconcile-warning")).toBeNull();
    expect(
      (screen.getByRole("button", { name: "Restack & verify tree" }) as HTMLButtonElement).disabled,
    ).toBe(false);
    const beforeOrigUndo = submitted.length;
    fireEvent.input(acOrigTa, {
      target: { value: "feat: alpha\n\nfix: beta v2\n\nReviewed-by: Bob\n\nchore: gamma v2" },
    });
    flush();
    expectReconcileBlocked();
    fireEvent.click(screen.getByRole("button", { name: "Restack & verify tree" }));
    flush();
    expect(submitted).toHaveLength(beforeOrigUndo);
    fireEvent.click(screen.getByRole("button", { name: "Confirm message" }));
    flush();
    await submitAndExpect([
      {
        message: "feat: alpha\n\nfix: beta v2\n\nReviewed-by: Bob\n\nchore: gamma v2",
        commits: [cA.sha, cC.sha],
      },
      { message: "", commits: [cB.sha], preserve_original_message: true },
    ]);

    await loadCommits("ws_r20_clean_orig_split", [cA, cB, cC]);
    fireEvent.click(screen.getAllByRole("button", { name: "Merge with previous" })[0]!);
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "feat: alpha\n\nfix: beta v2\n\nReviewed-by: Bob" },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Merge with previous" })[0]!);
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "feat: alpha\n\nchore: gamma" },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
    flush();
    await submitAndExpect([
      { message: "", commits: [cA.sha], preserve_original_message: true },
      { message: "", commits: [cC.sha], preserve_original_message: true },
      { message: "", commits: [cB.sha], preserve_original_message: true },
    ]);

    await loadCommits("ws_r20_undo_baseline", [cA, cB, cC]);
    fireEvent.click(screen.getAllByRole("button", { name: "Merge with previous" })[0]!);
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "feat: alpha\n\nfix: beta v2\n\nReviewed-by: Bob" },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Merge with previous" })[0]!);
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
    flush();
    const acBaseTa = screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement;
    fireEvent.input(acBaseTa, {
      target: { value: "feat: alpha\n\nfix: beta v2\n\nReviewed-by: Bob\n\nchore: gamma v2" },
    });
    flush();
    expectReconcileBlocked();
    fireEvent.input(acBaseTa, { target: { value: "feat: alpha\n\nchore: gamma" } });
    flush();
    expect(screen.queryByTestId("restack-reconcile-warning")).toBeNull();
    fireEvent.input(acBaseTa, {
      target: { value: "feat: alpha\n\nfix: beta v2\n\nReviewed-by: Bob\n\nchore: gamma v2" },
    });
    flush();
    expectReconcileBlocked();

    // 3. Round-19 Astra B1 paragraph 3: singleton disputed card undo (Bob text and blank dispute).
    await loadCommits("ws_r20_single_bob", [cA, cB]);
    fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "feat: alpha\n\nReviewed-by: Bob" },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
    flush();
    expectReconcileBlocked();
    const singleBobTa = screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement;
    fireEvent.input(singleBobTa, { target: { value: "feat: alXpha\n\nReviewed-by: Bob" } });
    flush();
    expect(screen.queryByTestId("restack-reconcile-warning")).toBeNull();
    fireEvent.input(singleBobTa, { target: { value: "feat: alpha\n\nReviewed-by: Bob" } });
    flush();
    expectReconcileBlocked();
    fireEvent.click(screen.getByRole("button", { name: "Confirm message" }));
    flush();
    fireEvent.input(singleBobTa, { target: { value: "feat: alXpha\n\nReviewed-by: Bob" } });
    fireEvent.input(singleBobTa, { target: { value: "feat: alpha\n\nReviewed-by: Bob" } });
    flush();
    await submitAndExpect([
      { message: "feat: alpha\n\nReviewed-by: Bob", commits: [cA.sha] },
      { message: "", commits: [cB.sha], preserve_original_message: true },
    ]);

    await loadCommits("ws_r20_single_blank", [cA, cB, cC]);
    fireEvent.click(screen.getAllByRole("button", { name: "Merge with previous" })[0]!);
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), { target: { value: "" } });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
    flush();
    expectReconcileBlocked();
    const singleBlankTa = screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement;
    fireEvent.input(singleBlankTa, { target: { value: "x" } });
    flush();
    expect(screen.queryByTestId("restack-reconcile-warning")).toBeNull();
    fireEvent.input(singleBlankTa, { target: { value: "" } });
    flush();
    expectReconcileBlocked();
    fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
    flush();
    expectReconcileBlocked();

    // 4. Round-19 Opus NB1 & Astra advisory: redaction warning returns on undo after full original
    //    reset on both AB and single B, while fresh literal [REDACTED] stays clean.
    await loadCommits("ws_r20_red_undo_ab", [cA, cB, cSecret]);
    fireEvent.click(screen.getAllByRole("button", { name: "Merge with previous" })[1]!);
    flush();
    fireEvent.input(screen.getByLabelText("Group 2 commit message"), {
      target: { value: "beta revised\n\nsecret v2\n\n[REDACTED]" },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
    flush();
    fireEvent.input(screen.getByLabelText("Group 2 commit message"), {
      target: { value: "beta revised\n\nsecret v2\n\n[REDACTED]!" },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Merge with previous" })[0]!);
    flush();
    expect(screen.getAllByTestId("restack-redacted-warning")).toHaveLength(1);
    const abRedTa = screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement;
    fireEvent.input(abRedTa, { target: { value: "feat: alpha\n\nfix: beta" } });
    flush();
    expect(screen.queryByTestId("restack-redacted-warning")).toBeNull();
    fireEvent.input(abRedTa, {
      target: { value: "feat: alpha\n\nbeta revised\n\nsecret v2\n\n[REDACTED]!" },
    });
    flush();
    expect(screen.getAllByTestId("restack-redacted-warning")).toHaveLength(1);
    fireEvent.input(abRedTa, { target: { value: "feat: alpha\n\nfix: beta" } });
    flush();
    expect(screen.queryByTestId("restack-redacted-warning")).toBeNull();
    fireEvent.input(abRedTa, { target: { value: "feat: alpha\n\nfresh [REDACTED]" } });
    flush();
    expect(screen.queryByTestId("restack-redacted-warning")).toBeNull();

    await loadCommits("ws_r20_red_undo_single_b", [cA, cB, cSecret]);
    fireEvent.click(screen.getAllByRole("button", { name: "Merge with previous" })[1]!);
    flush();
    fireEvent.input(screen.getByLabelText("Group 2 commit message"), {
      target: { value: "beta revised\n\nsecret v2\n\n[REDACTED]" },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
    flush();
    fireEvent.click(screen.getByRole("button", { name: "Confirm message" }));
    flush();
    expect(screen.getAllByTestId("restack-redacted-warning")).toHaveLength(1);
    const bRedTa = screen.getByLabelText("Group 2 commit message") as HTMLTextAreaElement;
    fireEvent.input(bRedTa, { target: { value: "fix: beta" } });
    flush();
    expect(screen.queryByTestId("restack-redacted-warning")).toBeNull();
    fireEvent.input(bRedTa, { target: { value: "beta revised\n\nsecret v2\n\n[REDACTED]" } });
    flush();
    expect(screen.getAllByTestId("restack-redacted-warning")).toHaveLength(1);
    fireEvent.input(bRedTa, { target: { value: "fix: beta" } });
    flush();
    expect(screen.queryByTestId("restack-redacted-warning")).toBeNull();
    fireEvent.input(bRedTa, { target: { value: "fresh [REDACTED]" } });
    flush();
    expect(screen.queryByTestId("restack-redacted-warning")).toBeNull();

    // 5. Round-19 Astra restore-point consistency: restoring full originals resets a blocks-only restorePoint.
    await loadCommits("ws_r20_stale_rp_blocks", [cA, cB, cC]);
    fireEvent.click(screen.getAllByRole("button", { name: "Merge with previous" })[0]!);
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "Unified AB" },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Merge with previous" })[0]!);
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "feat: alpha\n\nfix: beta\n\nchore: gamma" },
    });
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "Unified AB\n\nchore: gamma" },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[2]!);
    flush();
    expectReconcileBlocked();
  });

  it("tracks redacted draft fingerprints across multi-step undo, prevents prefix false positives, keeps fingerprints on confirm, and rotates reset card ids", async () => {
    const mk = (
      sha: string,
      message: string,
      message_redacted = false,
      author_name = "Test",
    ): GitCommitSummary => ({
      sha,
      short_sha: sha.slice(0, 7),
      subject: message.split("\n")[0]!,
      message,
      message_redacted,
      author_name,
      authored_at_iso: "",
    });
    const cA = mk("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "feat: alpha", false, "Alice");
    const cB = mk("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "fix: beta", false, "Bob");
    const cSecret = mk(
      "cccccccccccccccccccccccccccccccccccccccc",
      "secret\n\n[REDACTED]",
      true,
      "Carol",
    );

    const [commits, setCommits] = createSignal<GitCommitSummary[]>([cA, cB, cSecret]);
    const [wsId, setWsId] = createSignal("ws_r21_init");
    const submitted: Array<
      readonly {
        message: string;
        commits: readonly string[];
        preserve_original_message?: boolean;
      }[]
    > = [];
    render(() => (
      <RestackModal
        open={true}
        workspaceId={wsId()}
        workspaceName="r21"
        defaultBaseRef="main"
        onClose={() => undefined}
        onListCommits={async (id) => ({
          workspace_id: id,
          base_ref: "main",
          base_sha: "0000000000000000000000000000000000000000",
          head_sha: commits()[commits().length - 1]!.sha,
          branch: "feat/r21",
          linear: true,
          clean: true,
          commits: commits(),
        })}
        onRestack={async (params) => {
          submitted.push(
            params.groups.map((g) => ({
              message: g.message,
              commits: g.commits,
              ...(g.preserve_original_message ? { preserve_original_message: true } : {}),
            })),
          );
          const head = params.expected_head ?? cA.sha;
          return {
            workspace_id: params.workspace_id,
            base_sha: "0000000000000000000000000000000000000000",
            original_head: head,
            new_head: head,
            tree_sha: head,
            new_commits: [head],
          };
        }}
      />
    ));

    const loadCommits = async (id: string, list: GitCommitSummary[]) => {
      setCommits(list);
      setWsId(id);
      await vi.waitFor(() => {
        flush();
        expect(screen.getByLabelText(`Group ${list.length} commit message`)).toBeTruthy();
      });
    };

    const submitAndExpect = async (
      expected: ReadonlyArray<{
        message: string;
        commits: readonly string[];
        preserve_original_message?: boolean;
      }>,
    ) => {
      expect(screen.queryByTestId("restack-reconcile-warning")).toBeNull();
      const before = submitted.length;
      fireEvent.click(screen.getByRole("button", { name: "Restack & verify tree" }));
      await vi.waitFor(() => {
        flush();
        expect(submitted).toHaveLength(before + 1);
      });
      expect(submitted[before]).toEqual(expected);
      await vi.waitFor(() => {
        flush();
        expect(
          (screen.getByRole("button", { name: "Restack & verify tree" }) as HTMLButtonElement)
            .disabled,
        ).toBe(false);
      });
    };

    const expectRedactedCards = (expectedCardIndices: readonly number[]) => {
      const cards = Array.from(
        screen.getByTestId("restack-groups").querySelectorAll(".restack-group-card"),
      );
      const flagged = cards
        .map((card, idx) =>
          card.querySelector('[data-testid="restack-redacted-warning"]') ? idx : -1,
        )
        .filter((idx) => idx >= 0);
      expect(flagged).toEqual(expectedCardIndices);
    };

    const typeChars = (ta: HTMLTextAreaElement, text: string, prefix = "") => {
      for (let i = 1; i <= text.length; i += 1) {
        fireEvent.input(ta, { target: { value: `${prefix}${text.slice(0, i)}` } });
        flush();
      }
    };

    const taintedB = "beta revised\n\nsecret v2\n\n[REDACTED]";
    const confirmTaintedB = async (id: string) => {
      await loadCommits(id, [cA, cB, cSecret]);
      fireEvent.click(screen.getAllByRole("button", { name: "Merge with previous" })[1]!);
      flush();
      fireEvent.input(screen.getByLabelText("Group 2 commit message"), {
        target: { value: taintedB },
      });
      flush();
      fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
      flush();
      fireEvent.click(screen.getByRole("button", { name: "Confirm message" }));
      flush();
      expectRedactedCards([1]);
    };

    // 1. Single B: char-by-char typing originals then multi-step undo recovers advisory on card 2.
    await confirmTaintedB("ws_r21_single_b_type_undo");
    const bTypeTa = screen.getByLabelText("Group 2 commit message") as HTMLTextAreaElement;
    typeChars(bTypeTa, "fix: beta");
    expectRedactedCards([]);
    fireEvent.input(bTypeTa, { target: { value: "f" } });
    flush();
    expectRedactedCards([]);
    fireEvent.input(bTypeTa, { target: { value: taintedB } });
    flush();
    expectRedactedCards([1]);
    await submitAndExpect([
      { message: "", commits: [cA.sha], preserve_original_message: true },
      { message: taintedB, commits: [cB.sha] },
      { message: "", commits: [cSecret.sha], preserve_original_message: true },
    ]);

    // 2. Single B: partial prefix "fix: bet" must never taint a fresh literal [REDACTED].
    await confirmTaintedB("ws_r21_single_b_prefix_ctrl");
    const bPrefixTa = screen.getByLabelText("Group 2 commit message") as HTMLTextAreaElement;
    typeChars(bPrefixTa, "fix: beta");
    fireEvent.input(bPrefixTa, { target: { value: "fix: bet" } });
    flush();
    fireEvent.input(bPrefixTa, { target: { value: "fresh [REDACTED]" } });
    flush();
    expectRedactedCards([]);

    // 3. Single B: clear to empty, paste original, two-step undo recovers advisory on card 2.
    await confirmTaintedB("ws_r21_single_b_clear_undo");
    const bClearTa = screen.getByLabelText("Group 2 commit message") as HTMLTextAreaElement;
    fireEvent.input(bClearTa, { target: { value: "" } });
    flush();
    fireEvent.input(bClearTa, { target: { value: "fix: beta" } });
    flush();
    expectRedactedCards([]);
    fireEvent.input(bClearTa, { target: { value: "" } });
    flush();
    fireEvent.input(bClearTa, { target: { value: taintedB } });
    flush();
    expectRedactedCards([1]);
    await submitAndExpect([
      { message: "", commits: [cA.sha], preserve_original_message: true },
      { message: taintedB, commits: [cB.sha] },
      { message: "", commits: [cSecret.sha], preserve_original_message: true },
    ]);

    // 4. Confirmed AB block: clear to empty, paste originals, two-step undo recovers advisory.
    await loadCommits("ws_r21_ab_block_clear_undo", [cA, cB, cSecret]);
    fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "feat: alpha\n\nfix: beta [REDACTED]" },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[2]!);
    flush();
    fireEvent.click(screen.getByRole("button", { name: "Confirm message" }));
    flush();
    expectRedactedCards([0]);
    const abClearTa = screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement;
    fireEvent.input(abClearTa, { target: { value: "" } });
    flush();
    fireEvent.input(abClearTa, { target: { value: "feat: alpha\n\nfix: beta" } });
    flush();
    expectRedactedCards([]);
    fireEvent.input(abClearTa, { target: { value: "" } });
    flush();
    fireEvent.input(abClearTa, { target: { value: "feat: alpha\n\nfix: beta [REDACTED]" } });
    flush();
    expectRedactedCards([0]);
    await submitAndExpect([
      { message: "feat: alpha\n\nfix: beta [REDACTED]", commits: [cA.sha, cB.sha] },
      { message: "", commits: [cSecret.sha], preserve_original_message: true },
    ]);

    // 5. Confirmed AB block: char-by-char backspace + undo recovers advisory; prefix stays clean.
    await loadCommits("ws_r21_ab_block_bs_prefix", [cA, cB, cSecret]);
    fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "feat: alpha\n\nfix: beta [REDACTED]" },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[2]!);
    flush();
    fireEvent.click(screen.getByRole("button", { name: "Confirm message" }));
    flush();
    const abBsTa = screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement;
    const baseAB = "feat: alpha\n\nfix: beta";
    const suffix = " [REDACTED]";
    for (let i = suffix.length - 1; i >= 0; i -= 1) {
      fireEvent.input(abBsTa, { target: { value: `${baseAB}${suffix.slice(0, i)}` } });
      flush();
    }
    expectRedactedCards([]);
    fireEvent.input(abBsTa, { target: { value: `${baseAB}${suffix}` } });
    flush();
    expectRedactedCards([0]);
    typeChars(abBsTa, "fix: beta", "feat: alpha\n\n");
    fireEvent.input(abBsTa, { target: { value: "feat: alpha\n\nfix: bet" } });
    flush();
    fireEvent.input(abBsTa, { target: { value: "feat: alpha\n\nfresh [REDACTED]" } });
    flush();
    expectRedactedCards([]);

    // 6. Merged tainted AB typing undo, Confirm keeps older dormant fingerprint, and Reset rotates ids.
    await confirmTaintedB("ws_r21_merged_ab_type");
    fireEvent.click(screen.getAllByRole("button", { name: "Merge with previous" })[0]!);
    flush();
    expectRedactedCards([0]);
    const mergedTa = screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement;
    typeChars(mergedTa, "feat: alpha\n\nfix: beta");
    expectRedactedCards([]);
    fireEvent.input(mergedTa, { target: { value: `feat: alpha\n\n${taintedB}` } });
    flush();
    expectRedactedCards([0]);

    await loadCommits("ws_r21_confirm_keeps_fp", [cA, cB, cSecret]);
    fireEvent.click(screen.getAllByRole("button", { name: "Merge with previous" })[1]!);
    flush();
    fireEvent.input(screen.getByLabelText("Group 2 commit message"), {
      target: { value: taintedB },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
    flush();
    const bKeepTa = screen.getByLabelText("Group 2 commit message") as HTMLTextAreaElement;
    const taintedBAlt = "beta revised\n\nsecret v2\n\n\n[REDACTED]";
    fireEvent.input(bKeepTa, { target: { value: taintedBAlt } });
    flush();
    fireEvent.click(screen.getByRole("button", { name: "Confirm message" }));
    flush();
    fireEvent.input(bKeepTa, { target: { value: "" } });
    flush();
    fireEvent.input(bKeepTa, { target: { value: "fix: beta" } });
    flush();
    expectRedactedCards([]);
    fireEvent.input(bKeepTa, { target: { value: taintedB } });
    flush();
    expectRedactedCards([1]);
    fireEvent.input(bKeepTa, { target: { value: "fix: beta" } });
    flush();
    expectRedactedCards([]);
    fireEvent.input(bKeepTa, { target: { value: taintedBAlt } });
    flush();
    expectRedactedCards([1]);

    await loadCommits("ws_r21_reset_card_ids", [cA, cB]);
    fireEvent.click(screen.getAllByRole("button", { name: "Merge with previous" })[0]!);
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "Unified AB" },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
    flush();
    const beforeTa = screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement;
    fireEvent.input(beforeTa, { target: { value: "feat: alpha" } });
    flush();
    const beforeId = beforeTa.id;
    fireEvent.click(screen.getByRole("button", { name: "Reset 1 per commit" }));
    flush();
    const afterTa = screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement;
    expect(afterTa).not.toBe(beforeTa);
    expect(afterTa.id).not.toBe(beforeId);

    // 7. Round-22 Astra B3: two-space formatting return on a disputed 1-commit card revives
    //    the redaction advisory and keeps it through Confirm and Submit.
    await loadCommits("ws_r22_format_revive_redacted", [cA, cB, cSecret]);
    fireEvent.click(screen.getAllByRole("button", { name: "Merge with previous" })[1]!);
    flush();
    fireEvent.input(screen.getByLabelText("Group 2 commit message"), {
      target: { value: taintedB },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
    flush();
    const bFmtTa = screen.getByLabelText("Group 2 commit message") as HTMLTextAreaElement;
    fireEvent.input(bFmtTa, { target: { value: "fix: beta" } });
    flush();
    expectRedactedCards([]);
    fireEvent.input(bFmtTa, { target: { value: "beta  revised\n\nsecret v2\n\n[REDACTED]" } });
    flush();
    expect(screen.getByTestId("restack-reconcile-warning")).toBeTruthy();
    expect(
      (screen.getByRole("button", { name: "Restack & verify tree" }) as HTMLButtonElement).disabled,
    ).toBe(true);
    expectRedactedCards([]);
    fireEvent.input(bFmtTa, { target: { value: taintedB } });
    flush();
    expect(screen.getByTestId("restack-reconcile-warning")).toBeTruthy();
    expect(
      (screen.getByRole("button", { name: "Restack & verify tree" }) as HTMLButtonElement).disabled,
    ).toBe(true);
    expectRedactedCards([1]);
    fireEvent.click(screen.getByRole("button", { name: "Confirm message" }));
    flush();
    expectRedactedCards([1]);
    await submitAndExpect([
      { message: "", commits: [cA.sha], preserve_original_message: true },
      { message: taintedB, commits: [cB.sha] },
      { message: "", commits: [cSecret.sha], preserve_original_message: true },
    ]);

    // 8. Round-22 Opus B1 & Astra B1/B2: Merge, Move, Split, and Squash remount affected textareas
    //    while keeping untouched sibling textareas and button focus intact.
    await loadCommits("ws_r22_regroup_fresh_textarea", [cA, cB, cSecret]);
    const ta1_0 = screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement;
    const ta3_0 = screen.getByLabelText("Group 3 commit message") as HTMLTextAreaElement;
    fireEvent.click(screen.getAllByRole("button", { name: "Merge with previous" })[0]!);
    flush();
    const ta1_1 = screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement;
    const ta3_1 = screen.getByLabelText("Group 2 commit message") as HTMLTextAreaElement;
    expect(ta1_1).not.toBe(ta1_0);
    expect(ta3_1).toBe(ta3_0);
    const moveDownBtn = screen.getByRole("button", { name: `Move commit ${cA.short_sha} down` });
    moveDownBtn.focus();
    fireEvent.click(moveDownBtn);
    flush();
    const ta1_2 = screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement;
    const ta3_2 = screen.getByLabelText("Group 2 commit message") as HTMLTextAreaElement;
    expect(ta1_2).not.toBe(ta1_1);
    expect(ta3_2).toBe(ta3_0);
    const group1Card = screen.getByTestId("restack-groups").querySelector(".restack-group-card")!;
    expect(group1Card.contains(document.activeElement)).toBe(true);
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
    flush();
    const ta1_3 = screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement;
    const ta3_3 = screen.getByLabelText("Group 3 commit message") as HTMLTextAreaElement;
    expect(ta1_3).not.toBe(ta1_2);
    expect(ta3_3).toBe(ta3_0);
    fireEvent.click(screen.getByRole("button", { name: `Move commit ${cA.short_sha} up` }));
    flush();
    const ta1_4 = screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement;
    const ta3_4 = screen.getByLabelText("Group 2 commit message") as HTMLTextAreaElement;
    expect(ta1_4).not.toBe(ta1_3);
    expect(ta3_4).toBe(ta3_0);
    fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
    flush();
    const ta1_5 = screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement;
    expect(ta1_5).not.toBe(ta1_4);

    // 9. Round-23 follow-ups: multi-commit Confirm keeps older dormant fingerprint, reflow revival
    //    survives Merge before Confirm, individual regroup rotations fail under mutation, and
    //    focus recovers instead of dropping to document.body when a button disappears.
    const cD = mk("dddddddddddddddddddddddddddddddddddddddd", "docs: delta", false, "Dan");

    await loadCommits("ws_r23_multi_confirm_fp", [cA, cB, cSecret]);
    fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
    flush();
    const mcOlder = "feat: alpha\n\nfix: beta [REDACTED]";
    const mcNewer = "feat: alpha\n\nfix: beta  [REDACTED]";
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: mcOlder },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[2]!);
    flush();
    const mcTa = screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement;
    fireEvent.input(mcTa, { target: { value: mcNewer } });
    flush();
    fireEvent.click(screen.getByRole("button", { name: "Confirm message" }));
    flush();
    fireEvent.input(mcTa, { target: { value: "" } });
    flush();
    fireEvent.input(mcTa, { target: { value: "feat: alpha\n\nfix: beta" } });
    flush();
    expectRedactedCards([]);
    fireEvent.input(mcTa, { target: { value: mcOlder } });
    flush();
    expectRedactedCards([0]);
    fireEvent.input(mcTa, { target: { value: "feat: alpha\n\nfix: beta" } });
    flush();
    expectRedactedCards([]);
    fireEvent.input(mcTa, { target: { value: mcNewer } });
    flush();
    expectRedactedCards([0]);

    await loadCommits("ws_r23_reflow_merge_before_confirm", [cA, cB, cSecret]);
    fireEvent.click(screen.getAllByRole("button", { name: "Merge with previous" })[1]!);
    flush();
    fireEvent.input(screen.getByLabelText("Group 2 commit message"), {
      target: { value: taintedB },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
    flush();
    const bMergeReflowTa = screen.getByLabelText("Group 2 commit message") as HTMLTextAreaElement;
    fireEvent.input(bMergeReflowTa, { target: { value: "fix: beta" } });
    flush();
    fireEvent.input(bMergeReflowTa, {
      target: { value: "beta  revised\n\nsecret v2\n\n[REDACTED]" },
    });
    flush();
    fireEvent.input(bMergeReflowTa, { target: { value: taintedB } });
    flush();
    expectRedactedCards([1]);
    const mergeAfterReflow = screen.getAllByRole("button", { name: "Merge with previous" })[0]!;
    mergeAfterReflow.focus();
    fireEvent.click(mergeAfterReflow);
    flush();
    await Promise.resolve();
    expect(screen.getByTestId("restack-reconcile-warning")).toBeTruthy();
    expectRedactedCards([0]);
    expect(document.activeElement).toBe(screen.getByLabelText("Group 1 commit message"));

    await loadCommits("ws_r23_consecutive_resets_and_squash", [cA, cB]);
    const r0 = screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement;
    fireEvent.click(screen.getByRole("button", { name: "Reset 1 per commit" }));
    flush();
    const r1 = screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement;
    expect(r1).not.toBe(r0);
    fireEvent.click(screen.getByRole("button", { name: "Reset 1 per commit" }));
    flush();
    const r2 = screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement;
    expect(r2).not.toBe(r1);
    fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
    flush();
    const sq1 = screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement;
    fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
    flush();
    const sq2 = screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement;
    expect(sq2).not.toBe(sq1);

    await loadCommits("ws_r23_split_and_move_after_squash", [cA, cB, cSecret]);
    fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
    flush();
    const sp0 = screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement;
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[2]!);
    flush();
    const sp1 = screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement;
    expect(sp1).not.toBe(sp0);
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
    flush();
    const sp2 = screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement;
    expect(sp2).not.toBe(sp1);

    await loadCommits("ws_r23_same_group_move_after_squash", [cA, cB]);
    fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
    flush();
    const mv0 = screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement;
    fireEvent.click(screen.getByRole("button", { name: `Move commit ${cA.short_sha} down` }));
    flush();
    const mv1 = screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement;
    expect(mv1).not.toBe(mv0);
    fireEvent.click(screen.getByRole("button", { name: `Move commit ${cA.short_sha} up` }));
    flush();
    const mv2 = screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement;
    expect(mv2).not.toBe(mv1);

    await loadCommits("ws_r23_cross_group_surviving_both", [cA, cB, cSecret, cD]);
    fireEvent.click(screen.getAllByRole("button", { name: "Merge with previous" })[0]!);
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Merge with previous" })[0]!);
    flush();
    const src0 = screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement;
    const dst0 = screen.getByLabelText("Group 2 commit message") as HTMLTextAreaElement;
    const moveCDown = screen.getByRole("button", { name: `Move commit ${cSecret.short_sha} down` });
    moveCDown.focus();
    fireEvent.click(moveCDown);
    flush();
    await Promise.resolve();
    const src1 = screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement;
    const dst1 = screen.getByLabelText("Group 2 commit message") as HTMLTextAreaElement;
    expect(src1).not.toBe(src0);
    expect(dst1).not.toBe(dst0);
    expect(document.activeElement).not.toBe(document.body);
    expect(document.activeElement).toBe(
      screen.getByRole("button", { name: `Move commit ${cSecret.short_sha} down` }),
    );
    fireEvent.click(screen.getByRole("button", { name: `Move commit ${cB.short_sha} down` }));
    flush();
    const src2 = screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement;
    const dst2 = screen.getByLabelText("Group 2 commit message") as HTMLTextAreaElement;
    expect(src2).not.toBe(src1);
    expect(dst2).not.toBe(dst1);

    await loadCommits("ws_r23_focus_surviving_and_confirm", [cA, cB, cSecret, cD]);
    fireEvent.click(screen.getAllByRole("button", { name: "Merge with previous" })[1]!);
    flush();
    const cUpBtn = screen.getByRole("button", { name: `Move commit ${cSecret.short_sha} up` });
    cUpBtn.focus();
    fireEvent.click(cUpBtn);
    flush();
    await Promise.resolve();
    expect(document.activeElement).toBe(cUpBtn);
    const bDownBtn = screen.getByRole("button", { name: `Move commit ${cB.short_sha} down` });
    bDownBtn.focus();
    fireEvent.click(bDownBtn);
    flush();
    await Promise.resolve();
    expect(document.activeElement).not.toBe(document.body);
    expect(document.activeElement).toBe(
      screen.getByRole("button", { name: `Move commit ${cB.short_sha} down` }),
    );
    fireEvent.input(screen.getByLabelText("Group 3 commit message"), {
      target: { value: "Unified BD" },
    });
    flush();
    const splitAfterEdit = screen.getAllByRole("button", { name: "Split" })[0]!;
    splitAfterEdit.focus();
    fireEvent.click(splitAfterEdit);
    flush();
    await Promise.resolve();
    expect(document.activeElement).toBe(screen.getByLabelText("Group 3 commit message"));
    const confirmBtn = screen.getByRole("button", { name: "Confirm message" });
    confirmBtn.focus();
    fireEvent.click(confirmBtn);
    flush();
    await Promise.resolve();
    expect(document.activeElement).toBe(screen.getByLabelText("Group 3 commit message"));

    // 10. Round-24 focus recovery, outside-focus preservation, held-Enter repeat suppression,
    //     boundary Move fallback, multi-commit Confirm, and same-task workspace switch.
    const outsideBtn = document.createElement("button");
    outsideBtn.type = "button";
    outsideBtn.textContent = "Outside control";
    document.body.appendChild(outsideBtn);
    try {
      // Outside focus BEFORE action stays outside.
      await loadCommits("ws_r24_outside_before", [cA, cB]);
      outsideBtn.focus();
      expect(document.activeElement).toBe(outsideBtn);
      fireEvent.click(screen.getByRole("button", { name: "Merge with previous" }));
      flush();
      await Promise.resolve();
      expect(document.activeElement).toBe(outsideBtn);

      // Outside focus BETWEEN dispatch and microtask recovery stays outside (Merge, Split, Move, Confirm).
      await loadCommits("ws_r24_outside_between_merge", [cA, cB]);
      const mergeOutside = screen.getByRole("button", { name: "Merge with previous" });
      mergeOutside.focus();
      fireEvent.click(mergeOutside);
      flush();
      outsideBtn.focus();
      expect(document.activeElement).toBe(outsideBtn);
      await Promise.resolve();
      expect(document.activeElement).toBe(outsideBtn);

      await loadCommits("ws_r24_outside_between_split", [cA, cB, cSecret]);
      fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
      flush();
      fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
        target: { value: "Edited ABC" },
      });
      flush();
      const splitOutside = screen.getAllByRole("button", { name: "Split" })[2]!;
      splitOutside.focus();
      fireEvent.click(splitOutside);
      flush();
      outsideBtn.focus();
      expect(document.activeElement).toBe(outsideBtn);
      await Promise.resolve();
      expect(document.activeElement).toBe(outsideBtn);

      const confirmOutside = screen.getByRole("button", { name: "Confirm message" });
      confirmOutside.focus();
      fireEvent.click(confirmOutside);
      flush();
      outsideBtn.focus();
      expect(document.activeElement).toBe(outsideBtn);
      await Promise.resolve();
      expect(document.activeElement).toBe(outsideBtn);

      await loadCommits("ws_r24_outside_between_move", [cA, cB]);
      const moveOutside = screen.getByRole("button", { name: `Move commit ${cA.short_sha} down` });
      moveOutside.focus();
      fireEvent.click(moveOutside);
      flush();
      outsideBtn.focus();
      expect(document.activeElement).toBe(outsideBtn);
      await Promise.resolve();
      expect(document.activeElement).toBe(outsideBtn);
    } finally {
      outsideBtn.remove();
    }

    // Move at top & bottom boundaries falls back to the enabled opposite Move button.
    await loadCommits("ws_r24_move_boundaries", [cA, cB, cSecret, cD]);
    const bUp = screen.getByRole("button", { name: `Move commit ${cB.short_sha} up` });
    bUp.focus();
    fireEvent.click(bUp);
    flush();
    await Promise.resolve();
    const bUpInTopGroup = screen.getByRole("button", {
      name: `Move commit ${cB.short_sha} up`,
    }) as HTMLButtonElement;
    expect(bUpInTopGroup.disabled).toBe(false);
    expect(document.activeElement).toBe(bUpInTopGroup);
    fireEvent.click(bUpInTopGroup);
    flush();
    await Promise.resolve();
    const bDownAfterTop = screen.getByRole("button", {
      name: `Move commit ${cB.short_sha} down`,
    }) as HTMLButtonElement;
    expect(
      (screen.getByRole("button", { name: `Move commit ${cB.short_sha} up` }) as HTMLButtonElement)
        .disabled,
    ).toBe(true);
    expect(bDownAfterTop.disabled).toBe(false);
    expect(document.activeElement).toBe(bDownAfterTop);

    const cDown = screen.getByRole("button", { name: `Move commit ${cSecret.short_sha} down` });
    cDown.focus();
    fireEvent.click(cDown);
    flush();
    await Promise.resolve();
    const cDownInBottomGroup = screen.getByRole("button", {
      name: `Move commit ${cSecret.short_sha} down`,
    }) as HTMLButtonElement;
    expect(cDownInBottomGroup.disabled).toBe(false);
    expect(document.activeElement).toBe(cDownInBottomGroup);
    fireEvent.click(cDownInBottomGroup);
    flush();
    await Promise.resolve();
    const cUpAfterBottom = screen.getByRole("button", {
      name: `Move commit ${cSecret.short_sha} up`,
    }) as HTMLButtonElement;
    expect(
      (
        screen.getByRole("button", {
          name: `Move commit ${cSecret.short_sha} down`,
        }) as HTMLButtonElement
      ).disabled,
    ).toBe(true);
    expect(cUpAfterBottom.disabled).toBe(false);
    expect(document.activeElement).toBe(cUpAfterBottom);

    // Multi-commit Confirm recovers focus to that card's textarea (flush Split's recovery first).
    await loadCommits("ws_r24_multi_confirm_focus", [cA, cB, cSecret]);
    fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "Edited all three" },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[2]!);
    flush();
    await Promise.resolve();
    const multiConfirmBtn = screen.getByRole("button", { name: "Confirm message" });
    multiConfirmBtn.focus();
    fireEvent.click(multiConfirmBtn);
    flush();
    await Promise.resolve();
    expect(document.activeElement).toBe(screen.getByLabelText("Group 1 commit message"));

    // Held-Enter repeat suppression persists across consecutive repeats, unrelated keys, and blur/refocus.
    const dispatchEnter = (target: Element, repeat: boolean) => {
      const ev = new KeyboardEvent("keydown", {
        key: "Enter",
        repeat,
        bubbles: true,
        cancelable: true,
      });
      target.dispatchEvent(ev);
      return ev.defaultPrevented;
    };

    await loadCommits("ws_r24_held_enter_keyup", [cA, cB]);
    const mergeForKeyup = screen.getByRole("button", { name: "Merge with previous" });
    mergeForKeyup.focus();
    fireEvent.click(mergeForKeyup);
    flush();
    await Promise.resolve();
    const taKeyup = screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement;
    expect(document.activeElement).toBe(taKeyup);
    expect(dispatchEnter(taKeyup, true)).toBe(true);
    expect(dispatchEnter(taKeyup, true)).toBe(true);
    taKeyup.dispatchEvent(new KeyboardEvent("keydown", { key: "Shift", bubbles: true }));
    taKeyup.dispatchEvent(new KeyboardEvent("keyup", { key: "Shift", bubbles: true }));
    taKeyup.dispatchEvent(new KeyboardEvent("keydown", { key: "Home", bubbles: true }));
    taKeyup.dispatchEvent(new KeyboardEvent("keyup", { key: "Home", bubbles: true }));
    taKeyup.blur();
    taKeyup.focus();
    expect(dispatchEnter(taKeyup, true)).toBe(true);
    expect(dispatchEnter(taKeyup, true)).toBe(true);
    window.dispatchEvent(new KeyboardEvent("keyup", { key: "Enter", bubbles: true }));
    expect(dispatchEnter(taKeyup, false)).toBe(false);
    expect(dispatchEnter(taKeyup, true)).toBe(false);

    await loadCommits("ws_r24_held_enter_fresh_press", [cA, cB]);
    const mergeForFresh = screen.getByRole("button", { name: "Merge with previous" });
    mergeForFresh.focus();
    fireEvent.click(mergeForFresh);
    flush();
    await Promise.resolve();
    const taFresh = screen.getByLabelText("Group 1 commit message");
    expect(document.activeElement).toBe(taFresh);
    expect(dispatchEnter(taFresh, false)).toBe(false);
    expect(dispatchEnter(taFresh, true)).toBe(false);

    // Same-task workspace switch recovers focus to Close instead of dropping to document.body.
    await loadCommits("ws_r24_ws_switch_from", [cA, cB]);
    const mergeBeforeSwitch = screen.getByRole("button", { name: "Merge with previous" });
    mergeBeforeSwitch.focus();
    expect(document.activeElement).toBe(mergeBeforeSwitch);
    setWsId("ws_r24_ws_switch_to");
    flush();
    await Promise.resolve();
    expect(document.activeElement).toBe(
      screen.getByRole("button", { name: "Close restack modal" }),
    );

    // Same-task action (Merge, Split, Confirm, Move) followed by workspace switch still lands on Close.
    await loadCommits("ws_r25_switch_after_merge", [cA, cB]);
    const mergeThenSwitch = screen.getByRole("button", { name: "Merge with previous" });
    mergeThenSwitch.focus();
    fireEvent.click(mergeThenSwitch);
    flush();
    setWsId("ws_r25_switch_after_merge_to");
    flush();
    await Promise.resolve();
    const closeAfterMergeSwitch = screen.getByRole("button", { name: "Close restack modal" });
    expect(document.activeElement).toBe(closeAfterMergeSwitch);
    expect(dispatchEnter(closeAfterMergeSwitch, true)).toBe(true);
    window.dispatchEvent(new KeyboardEvent("keyup", { key: "Enter", bubbles: true }));
    expect(dispatchEnter(closeAfterMergeSwitch, false)).toBe(false);

    await loadCommits("ws_r25_switch_after_split", [cA, cB, cSecret]);
    fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "Edited ABC" },
    });
    flush();
    const splitThenSwitch = screen.getAllByRole("button", { name: "Split" })[2]!;
    splitThenSwitch.focus();
    fireEvent.click(splitThenSwitch);
    flush();
    setWsId("ws_r25_switch_after_split_to");
    flush();
    await Promise.resolve();
    expect(document.activeElement).toBe(
      screen.getByRole("button", { name: "Close restack modal" }),
    );

    await loadCommits("ws_r25_switch_after_confirm", [cA, cB, cSecret]);
    fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "Edited ABC" },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[2]!);
    flush();
    await Promise.resolve();
    const confirmThenSwitch = screen.getByRole("button", { name: "Confirm message" });
    confirmThenSwitch.focus();
    fireEvent.click(confirmThenSwitch);
    flush();
    setWsId("ws_r25_switch_after_confirm_to");
    flush();
    await Promise.resolve();
    expect(document.activeElement).toBe(
      screen.getByRole("button", { name: "Close restack modal" }),
    );

    await loadCommits("ws_r25_switch_after_move", [cA, cB]);
    const moveThenSwitch = screen.getByRole("button", {
      name: `Move commit ${cA.short_sha} down`,
    });
    moveThenSwitch.focus();
    fireEvent.click(moveThenSwitch);
    flush();
    setWsId("ws_r25_switch_after_move_to");
    flush();
    await Promise.resolve();
    expect(document.activeElement).toBe(
      screen.getByRole("button", { name: "Close restack modal" }),
    );

    // Outside focus claimed before recovery still wins across a workspace switch.
    const outsideSwitchBtn = document.createElement("button");
    outsideSwitchBtn.type = "button";
    outsideSwitchBtn.textContent = "Outside switch control";
    document.body.appendChild(outsideSwitchBtn);
    try {
      await loadCommits("ws_r25_switch_outside_wins", [cA, cB]);
      const mergeThenOutside = screen.getByRole("button", { name: "Merge with previous" });
      mergeThenOutside.focus();
      fireEvent.click(mergeThenOutside);
      flush();
      outsideSwitchBtn.focus();
      setWsId("ws_r25_switch_outside_wins_to");
      flush();
      await Promise.resolve();
      expect(document.activeElement).toBe(outsideSwitchBtn);
    } finally {
      outsideSwitchBtn.remove();
    }

    // Synthetic malformed SHAs containing CSS selector metacharacters recover safely without throwing.
    const mA = mk("a\"]':#\\ 00000000000000000000000000000000", "feat: weird alpha", false, "Al");
    const mB = mk("b\"]':#\\ 11111111111111111111111111111111", "fix: weird beta", false, "Be");
    await loadCommits("ws_r25_malformed_sha_selectors", [mA, mB]);
    const weirdMoveDown = screen.getByRole("button", {
      name: `Move commit ${mA.short_sha} down`,
    });
    weirdMoveDown.focus();
    fireEvent.click(weirdMoveDown);
    flush();
    await Promise.resolve();
    expect(document.activeElement).toBe(
      screen.getByRole("button", { name: `Move commit ${mA.short_sha} down` }),
    );
    const weirdSplit = screen.getAllByRole("button", { name: "Split" })[1]!;
    weirdSplit.focus();
    fireEvent.click(weirdSplit);
    flush();
    await Promise.resolve();
    expect(document.activeElement).toBe(screen.getByLabelText("Group 1 commit message"));
    const weirdMerge = screen.getByRole("button", { name: "Merge with previous" });
    weirdMerge.focus();
    fireEvent.click(weirdMerge);
    flush();
    await Promise.resolve();
    expect(document.activeElement).toBe(screen.getByLabelText("Group 1 commit message"));

    // Intervening in-dialog controls also cancel repeated Enter while suppression is armed.
    await loadCommits("ws_r26_intervening_controls", [cA, cB, cSecret]);
    fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
    flush();
    const g1Edited = screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement;
    fireEvent.input(g1Edited, { target: { value: "Edited alphaword" } });
    flush();
    const splitForHeld = screen.getAllByRole("button", { name: "Split" })[2]!;
    splitForHeld.focus();
    fireEvent.click(splitForHeld);
    flush();
    await Promise.resolve();
    const taAfterSplit = screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement;
    expect(document.activeElement).toBe(taAfterSplit);
    expect(dispatchEnter(taAfterSplit, true)).toBe(true);
    const confirmIntervening = screen.getByRole("button", { name: "Confirm message" });
    confirmIntervening.focus();
    expect(dispatchEnter(confirmIntervening, true)).toBe(true);
    const resetIntervening = screen.getByRole("button", { name: "Reset 1 per commit" });
    resetIntervening.focus();
    expect(dispatchEnter(resetIntervening, true)).toBe(true);
    const moveIntervening = screen.getByRole("button", {
      name: `Move commit ${cA.short_sha} down`,
    });
    moveIntervening.focus();
    expect(dispatchEnter(moveIntervening, true)).toBe(true);
    const baseRefIntervening = screen.getByLabelText("Base ref");
    baseRefIntervening.focus();
    expect(dispatchEnter(baseRefIntervening, true)).toBe(true);
    expect(screen.getByTestId("restack-reconcile-warning")).toBeTruthy();
    expect(taAfterSplit.value).toBe("Edited alphaword");
    expect(
      screen
        .getAllByRole("button", { name: /^Move commit .* down$/ })
        .map((el) => el.getAttribute("data-move-sha")),
    ).toEqual([cA.sha, cB.sha, cSecret.sha]);
    window.dispatchEvent(new KeyboardEvent("keyup", { key: "Enter", bubbles: true }));
    confirmIntervening.focus();
    expect(dispatchEnter(confirmIntervening, false)).toBe(false);

    // Completed recovery clears pendingFocusRecovery so a later blur + workspace switch does not steal body focus.
    await loadCommits("ws_r26_pending_cleared", [cA, cB]);
    const mergeToClear = screen.getByRole("button", { name: "Merge with previous" });
    mergeToClear.focus();
    fireEvent.click(mergeToClear);
    flush();
    await Promise.resolve();
    const taAfterMergeClear = screen.getByLabelText(
      "Group 1 commit message",
    ) as HTMLTextAreaElement;
    expect(document.activeElement).toBe(taAfterMergeClear);
    taAfterMergeClear.blur();
    expect(document.activeElement).toBe(document.body);
    setWsId("ws_r26_pending_cleared_to");
    flush();
    await Promise.resolve();
    expect(document.activeElement).toBe(document.body);
  });

  const runBlockedRestackAttacks = async (
    wsPrefix: string,
    attacks: ReadonlyArray<readonly [string, GitCommitSummary[], readonly string[], number]>,
  ) => {
    const [commits, setCommits] = createSignal<GitCommitSummary[]>(attacks[0]![1]);
    const [wsId, setWsId] = createSignal(`${wsPrefix}_init`);
    render(() => (
      <RestackModal
        open={true}
        workspaceId={wsId()}
        workspaceName={wsPrefix}
        defaultBaseRef="main"
        onClose={() => undefined}
        onListCommits={async (id) => ({
          workspace_id: id,
          base_ref: "main",
          base_sha: "0000000000000000000000000000000000000000",
          head_sha: commits()[commits().length - 1]!.sha,
          branch: `feat/${wsPrefix}`,
          linear: true,
          clean: true,
          commits: commits(),
        })}
        onRestack={async () => {
          throw new Error("should stay blocked");
        }}
      />
    ));

    for (const [label, list, inputs, splitIdx] of attacks) {
      setCommits(list);
      setWsId(`${wsPrefix}_${label}`);
      await vi.waitFor(() => {
        flush();
        expect(screen.getByLabelText(`Group ${list.length} commit message`)).toBeTruthy();
      });
      fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
      flush();
      const ta = screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement;
      for (const inp of inputs) {
        fireEvent.input(ta, { target: { value: inp } });
        flush();
      }
      fireEvent.click(screen.getAllByRole("button", { name: "Split" })[splitIdx]!);
      flush();
      expect(screen.getByTestId("restack-reconcile-warning")).toBeTruthy();
      expect(
        (screen.getByRole("button", { name: "Restack & verify tree" }) as HTMLButtonElement)
          .disabled,
      ).toBe(true);
    }
  };

  it("blocks Rounds 8-13 multi-commit paste, duplicate, shared-initial, and whitespace attacks before submission", async () => {
    const mk = (sha: string, message: string): GitCommitSummary => ({
      sha,
      short_sha: sha.slice(0, 7),
      subject: message.split("\n")[0]!,
      message,
      message_redacted: false,
      author_name: "Test",
      authored_at_iso: "",
    });
    const cA = mk("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "feat: alpha");
    const cB = mk("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "fix: beta");
    const cBBody = mk("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "fix: beta\n\nbeta body");
    const cC = mk("cccccccccccccccccccccccccccccccccccccccc", "chore: gamma");
    const cCSigned = mk(
      "cccccccccccccccccccccccccccccccccccccccc",
      "chore: gamma\n\nSigned-off-by: Carol <c@example.com>",
    );
    const cAdd = mk("1111111111111111111111111111111111111111", "Add alpha");
    const cFix = mk("2222222222222222222222222222222222222222", "Fix beta");
    const cATrailer = mk(
      "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "feat: alpha\n\nSigned-off-by: Alice",
    );
    const cBTrailer = mk(
      "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
      "fix: beta\n\nSigned-off-by: Alice",
    );
    const cADot = mk("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "feat: alpha.");
    const cBDot = mk("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "fix: beta.");

    await runBlockedRestackAttacks("ws_r17_atk_r8_13", [
      [
        "bob_amended_c",
        [cA, cB, cCSigned],
        [
          "feat: alpha\n\nfix: beta\n\nSigned-off-by: Bob <b@example.com>\n\nchore: gamma amended\n\nSigned-off-by: Carol <c@example.com>\n\nReviewed-by: Chris",
        ],
        2,
      ],
      [
        "period_b",
        [cA, cB, cCSigned],
        [`feat: alpha\n\npa\n\nfix: beta.\n\npb\n\n${cCSigned.message}`],
        1,
      ],
      ["dup_b_pa_pb_pc", [cA, cB], ["feat: alpha\n\npa\n\nfix: beta\n\npb\n\nfix: beta\n\npc"], 1],
      ["dup_b_pb_pc", [cA, cB], ["feat: alpha\n\nfix: beta\n\npb\n\nfix: beta\n\npc"], 1],
      ["dup_b_pa_pb", [cA, cB], ["feat: alpha\n\npa\n\nfix: beta\n\npb\n\nfix: beta"], 1],
      ["abb", [cA, cB], ["feat: alpha\n\nfix: beta\n\nfix: beta"], 0],
      ["anna_b", [cA, cB], ["feat: alpha\n\nfix: beta\n\nReviewed-by: Anna\n\nfix: beta"], 1],
      [
        "shared_alice",
        [cATrailer, cBTrailer],
        [
          "feat: alpha\n\nSigned-off-by: Alice\n\nfix: beta\n\nSigned-off-by: Alice\n\nfix: beta\n\nSigned-off-by: Alice",
        ],
        0,
      ],
      [
        "prose_dot",
        [cADot, cBDot],
        ["feat: alpha.\n\nfix: beta.\n\nTested by hand.\n\nfix: beta."],
        0,
      ],
      [
        "beta_data",
        [cA, cBBody],
        ["feat: alpha\n\npa\n\nfix: beta\n\nbeta data\n\nfix: beta\n\nbeta body"],
        1,
      ],
      ["fixes_10", [cAdd, cFix], ["Add alpha\n\nFixes #10\n\nFix beta v2"], 1],
      [
        "closes_11",
        [cAdd, cFix, mk(cC.sha, "chore: gamma\n\nbody")],
        ["Add alpha\n\nFix beta\n\ncloses #11\n\nchore: gamma\n\nbody v2"],
        2,
      ],
      ["fixes_crash", [cA, cBBody], ["feat: alpha\n\nfixes crash\n\nfix: beta"], 1],
      ["unicode_nbsp", [cA, cB], ["feat: alpha\n\npa\n\nfix: beta\n\npb\n\nfix: beta\u00a0"], 1],
      ["unicode_emspace", [cA, cB], ["feat: alpha\n\npa\n\nfix: beta\n\npb\n\nfix: beta\u2003"], 1],
      ["unicode_nnbsp", [cA, cB], ["feat: alpha\n\npa\n\nfix: beta\n\npb\n\nfix: beta\u202f"], 1],
      ["ws_blank_line", [cAdd, cFix], ["Add alpha\n\nFixes #10\n \nFix beta v2"], 1],
    ]);
  });

  it("blocks Rounds 14-16 collapsed-append, body-line collision, combined-reorder, empty-block, and retype attacks before submission", async () => {
    const mk = (sha: string, message: string): GitCommitSummary => ({
      sha,
      short_sha: sha.slice(0, 7),
      subject: message.split("\n")[0]!,
      message,
      message_redacted: false,
      author_name: "Test",
      authored_at_iso: "",
    });
    const cA = mk("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "feat: alpha");
    const cB = mk("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "fix: beta");
    const cBBody = mk("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "fix: beta\n\nbeta body");
    const cC = mk("cccccccccccccccccccccccccccccccccccccccc", "chore: gamma");
    const cD = mk("dddddddddddddddddddddddddddddddddddddddd", "docs: delta");
    const cWip1 = mk("1111111111111111111111111111111111111111", "wip\n\nfirst part");
    const cWip2 = mk("2222222222222222222222222222222222222222", "wip\n\nsecond part");
    const cWip2Extra = mk(
      "2222222222222222222222222222222222222222",
      "wip\n\nsecond part\n\nSupported states:\nready\nwip\ndone",
    );
    const cWip3 = mk("3333333333333333333333333333333333333333", "wip\n\nthird part");
    const cCStates = mk(
      "cccccccccccccccccccccccccccccccccccccccc",
      "chore: gamma\n\nSupported states:\nready\nwip\ndone",
    );
    const cCStatesOpen = mk(
      "cccccccccccccccccccccccccccccccccccccccc",
      "chore: gamma\n\nSupported states:\nready\nopen\ndone",
    );
    const cCStatesBlank = mk(
      "cccccccccccccccccccccccccccccccccccccccc",
      "chore: gamma\n\nSupported states:\nready\n\nwip\n\ndone",
    );
    const cCStatesIndent = mk(
      "cccccccccccccccccccccccccccccccccccccccc",
      "chore: gamma\n\nSupported states:\nready\n  wip  \ndone",
    );
    const cCStatesHeader = mk(
      "cccccccccccccccccccccccccccccccccccccccc",
      "chore: gamma\n\nSupported states:",
    );
    const cCPrep = mk(
      "cccccccccccccccccccccccccccccccccccccccc",
      "chore: gamma\n\nPrepares for:\ndocs: delta",
    );
    const cDBody = mk("dddddddddddddddddddddddddddddddddddddddd", "docs: delta\n\ndelta body");

    await runBlockedRestackAttacks("ws_r17_atk_r14_16", [
      [
        "r14_append_c_paste",
        [cA, cB, cC],
        [
          "feat: alpha\n\nSigned-off-by: Alice\n\nfix: beta\n\nchore: gamma v2\n\nReviewed-by: Chris",
          "feat: alpha\n\nSigned-off-by: Alice\n\nfix: beta\n\nchore: gamma v2\n\nReviewed-by: Chris\n\nchore: gamma",
        ],
        2,
      ],
      [
        "r14_append_c_typed",
        [cA, cB, cC],
        [
          "feat: alpha\n\nSigned-off-by: Alice\n\nfix: beta\n\nchore: gamma v2\n\nReviewed-by: Chris",
          "feat: alpha\n\nSigned-off-by: Alice\n\nfix: beta\n\nchore: gamma v2\n\nReviewed-by: Chris\n\nchore: g",
          "feat: alpha\n\nSigned-off-by: Alice\n\nfix: beta\n\nchore: gamma v2\n\nReviewed-by: Chris\n\nchore: gamma",
        ],
        2,
      ],
      [
        "r14_shared_wip",
        [cA, cWip1, cWip2],
        [
          "feat: alpha\n\nfix: beta v2\n\nfirst part\n\nchore: new gamma\n\nsecond part\n\nReviewed-by: Chris\n\nwip\n\nfirst part",
        ],
        0,
      ],
      [
        "r14_4c_delta",
        [cA, cB, cC, cD],
        ["feat: alpha\n\nfix: beta v2\n\ndocs: new delta\n\nfix: beta\n\nchore: gamma"],
        0,
      ],
      [
        "r14_twopaste_wip",
        [cA, cWip2],
        [
          "feat: alpha\n\nwip\n\nfirst part\n\nwip\n\nsecond part",
          "feat: alpha\n\nwip\n\nfirst part\n\nwip\n\nsecond part\n\npb",
        ],
        1,
      ],
      [
        "r15_states_unchanged",
        [cA, cB, cCStates, cWip3],
        [
          "feat: alpha\n\ndocs: new delta\n\nthird part\n\nReviewed-by: Chris\n\nfix: beta\n\nchore: gamma\n\nSupported states:\nready\nwip\ndone",
        ],
        0,
      ],
      [
        "r15_states_open_wip",
        [cA, cB, cCStatesOpen, cWip3],
        [
          "feat: alpha\n\ndocs: new delta\n\nthird part\n\nReviewed-by: Chris\n\nfix: beta\n\nchore: gamma\n\nSupported states:\nready\nwip\ndone",
        ],
        0,
      ],
      [
        "r15_states_blank",
        [cA, cB, cCStatesBlank, cWip3],
        [
          "feat: alpha\n\ndocs: new delta\n\nthird part\n\nReviewed-by: Chris\n\nfix: beta\n\nchore: gamma\n\nSupported states:\nready\n\nwip\n\ndone",
        ],
        0,
      ],
      [
        "r15_states_indent",
        [cA, cB, cCStatesIndent, cWip3],
        [
          "feat: alpha\n\ndocs: new delta\n\nthird part\n\nReviewed-by: Chris\n\nfix: beta\n\nchore: gamma\n\nSupported states:\nready\n  wip  \ndone",
        ],
        0,
      ],
      [
        "r15_all_wip_extra_c",
        [cA, cWip1, cWip2Extra, cWip3],
        [
          "feat: alpha\n\ndocs: new delta\n\nthird part\n\nReviewed-by: Chris\n\nwip\n\nfirst part\n\nwip\n\nsecond part\n\nSupported states:\nready\nwip\ndone",
        ],
        0,
      ],
      [
        "r15_astra2_b_cont",
        [cA, cWip1, cWip2],
        [
          "feat: alpha\n\nfix: beta v2\n\nfirst part\n\nchore: new gamma\n\nsecond part\n\nReviewed-by: Chris\n\nwip\n\nfirst part\nSupported states:\nready\nwip\ndone",
        ],
        0,
      ],
      [
        "r15_opus_nb1_prep",
        [cA, cB, cCPrep, cDBody],
        [
          "feat: alpha\n\nfix: beta v2\n\ndocs: new delta\n\ndelta body\n\nfix: beta\n\nchore: gamma\n\nPrepares for:\ndocs: delta",
        ],
        0,
      ],
      [
        "r16_opus_combined_cd",
        [cA, cB, cC, cD],
        [
          "feat: alpha\n\nfix: beta\n\nchore: gamma\n\nReviewed-by: Chris\n\ndocs: delta v2",
          "feat: alpha\n\ndocs: delta v2\n\nfix: beta\n\nchore: gamma\n\nReviewed-by: Chris",
        ],
        0,
      ],
      [
        "r16_opus_cut_paste_d",
        [cA, cB, cC, cD],
        [
          "feat: alpha\n\nfix: beta\n\nchore: gamma",
          "feat: alpha\n\ndocs: delta\n\nfix: beta\n\nchore: gamma",
        ],
        0,
      ],
      [
        "r16_astra_list_moved",
        [cA, cB, cCStatesHeader, cWip3],
        [
          "feat: alpha\n\ndocs: new delta\n\nthird part\n\nReviewed-by: Chris\n\nfix: beta\n\nchore: gamma\n\nSupported states:\n\nwip\nready\ndone",
        ],
        0,
      ],
      [
        "r16_astra_list_inorder",
        [cA, cB, cCStatesHeader, cWip3],
        [
          "feat: alpha\n\npa\n\nfix: beta\n\npb\n\nchore: gamma\n\nSupported states:\n\nwip\nready\ndone\n\ndocs: new delta\n\nthird part\n\nReviewed-by: Chris",
        ],
        3,
      ],
      [
        "r16_astra_empty_block",
        [cA, cB, cWip3],
        [
          "feat: alpha\n\nfix: beta\n\n",
          "feat: alpha\n\ndocs: new delta\n\nthird part\n\nReviewed-by: Chris\n\nfix: beta\n\nready\nopen\ndone",
        ],
        0,
      ],
      [
        "r16_astra_3c_retype_b",
        [cA, cBBody, cC],
        [
          "feat: alpha\n\n\n\nbeta body\n\nchore: gamma",
          "feat: alpha\n\nfix: parser\n\nbeta body\n\nchore: gamma",
        ],
        1,
      ],
    ]);
  });

  it("guarantees zero silent misassignments across exhaustive edit, typing, append/prepend, duplicate, and 100-commit invariants", () => {
    const sets: ReadonlyArray<ReadonlyArray<readonly [string, string]>> = [
      [
        ["A", "feat: alpha"],
        ["B", "fix: beta"],
      ],
      [
        ["A", "Add alpha"],
        ["B", "Fix beta"],
      ],
      [
        ["A", "feat: alpha"],
        ["B", "fix: beta\n\nbeta body"],
      ],
      [
        ["A", "feat: alpha"],
        ["B", "fix: beta"],
        ["C", "chore: gamma\n\nSigned-off-by: Carol"],
      ],
      [
        ["A", "feat: alpha"],
        ["B", "fix: beta"],
        ["C", "Support retries\n\nSigned-off-by: Carol"],
      ],
      [
        ["A", "feat: alpha"],
        ["B", "wip\n\nfirst part"],
        ["C", "wip\n\nsecond part"],
      ],
      [
        ["A", "feat: alpha"],
        ["B", "wip"],
        ["C", "wip"],
      ],
      [
        ["A", "wip"],
        ["B", "wip"],
      ],
      [
        ["A", "feat: alpha\n\nalpha body"],
        ["B", "fix: beta\n\nbeta body"],
        ["C", "chore: gamma\n\ngamma body"],
      ],
      [
        ["A", "feat: alpha\n\nalpha body"],
        ["B", "Refactor parser\n\nbeta body"],
        ["C", "chore: gamma\n\ngamma body"],
      ],
      [
        ["A", "Add alpha"],
        ["B", "Fix beta"],
        ["C", "chore: gamma\n\nbody"],
      ],
      [
        ["A", "feat: alpha"],
        ["B", "fix: beta"],
        ["C", "chore: gamma"],
        ["D", "docs: delta"],
      ],
      [
        ["A", "feat: alpha"],
        ["B", "fix: beta"],
        ["C", "chore: gamma\n\nSupported states:\nready\nwip\ndone"],
        ["D", "wip\n\nthird part"],
      ],
      [
        ["A", "feat: alpha"],
        ["B", "fix: beta"],
        ["C", "chore: gamma\n\nPrepares for:\ndocs: delta"],
        ["D", "docs: delta\n\ndelta body"],
      ],
      [
        ["A", "feat: alpha"],
        ["B", "wip\n\nfirst part"],
        ["C", "wip\n\nsecond part"],
        ["D", "wip\n\nthird part"],
      ],
    ];
    const ops = [
      "keep",
      "amend_subj",
      "replace_subj",
      "add_trailer",
      "add_body",
      "drop_body",
      "amend_body",
      "replace_all",
      "add_trailer_and_amend",
      "add_fixes",
      "add_fixes_lower",
      "add_closes",
      "add_reviewed",
    ] as const;
    const applyEdit = (msg: string, op: (typeof ops)[number]): string => {
      const lines = msg.split("\n");
      const paras = msg.split("\n\n");
      switch (op) {
        case "keep":
          return msg;
        case "amend_subj":
          return [`${lines[0]} v2`, ...lines.slice(1)].join("\n");
        case "replace_subj":
          return ["refactor: new", ...lines.slice(1)].join("\n");
        case "add_trailer":
          return `${msg}\n\nSigned-off-by: Bob`;
        case "add_body":
          return `${msg}\n\nextra detail`;
        case "drop_body":
          return lines[0]!;
        case "amend_body":
          return paras.length > 1
            ? [paras[0], `${paras[1]} edited`, ...paras.slice(2)].join("\n\n")
            : `${msg}\n\nadded body`;
        case "replace_all":
          return "fix: lint";
        case "add_trailer_and_amend":
          return `${[`${lines[0]} v2`, ...lines.slice(1)].join("\n")}\n\nReviewed-by: Chris`;
        case "add_fixes":
          return `${msg}\n\nFixes #10`;
        case "add_fixes_lower":
          return `${msg}\n\nfixes crash`;
        case "add_closes":
          return `${msg}\n\ncloses #11`;
        case "add_reviewed":
          return `${msg}\n\nReviewed-by: Chris`;
      }
    };
    const applyInput = (
      group: RestackDraftGroup,
      nextMessage: string,
      bySha: ReadonlyMap<string, GitCommitSummary>,
    ): RestackDraftGroup => {
      const { manualBlocks } = reconcileEditedGroupManualBlocks(group, nextMessage, bySha, {});
      return {
        ...group,
        message: nextMessage,
        originalSha: undefined,
        manualBlocks,
        userEdited: manualBlocks.length > 0,
        needsReconciliation: manualBlocks.some((b) => Boolean(b.needsReconciliation)),
      };
    };
    const checkAllSplits = (
      label: string,
      commits: readonly string[],
      group: RestackDraftGroup,
      expected: readonly string[],
      bySha: ReadonlyMap<string, GitCommitSummary>,
      wrongSamples: string[],
    ) => {
      for (let splitIdx = 0; splitIdx < commits.length; splitIdx += 1) {
        const splitSha = commits[splitIdx]!;
        const remaining = commits.filter((_, i) => i !== splitIdx);
        const remAuto = buildAutoGroupState(
          remaining,
          bySha,
          {},
          pruneManualBlocks(group.manualBlocks, remaining),
        );
        const splitAuto = buildAutoGroupState(
          [splitSha],
          bySha,
          {},
          (group.manualBlocks ?? []).filter((b) => b.shas.length === 1 && b.shas[0] === splitSha),
        );
        const isOrigCombined =
          group.message.trim() ===
          commits.map((sha) => bySha.get(sha)!.message.trim()).join("\n\n");
        const warned = Boolean(remAuto.needsReconciliation || splitAuto.needsReconciliation);
        if (!isOrigCombined) {
          if (!warned) {
            wrongSamples.push(`${label} split=${splitIdx} expected reconciliation warning`);
          }
          continue;
        }
        if (warned) {
          wrongSamples.push(`${label} split=${splitIdx} unexpected reconciliation warning`);
          continue;
        }
        const expRem = expected.filter((_, i) => i !== splitIdx).join("\n\n");
        const expSplit = expected[splitIdx]!;
        if (remAuto.message !== expRem || splitAuto.message !== expSplit) {
          wrongSamples.push(
            `${label} split=${splitIdx} got=(${JSON.stringify(remAuto.message)}, ${JSON.stringify(splitAuto.message)}) exp=(${JSON.stringify(expRem)}, ${JSON.stringify(expSplit)})`,
          );
        }
      }
    };

    const wrongSamples: string[] = [];
    for (const set of sets) {
      const bySha = new Map<string, GitCommitSummary>(
        set.map(([sha, message]) => [
          sha,
          {
            sha,
            short_sha: sha,
            subject: message.split("\n")[0]!,
            message,
            message_redacted: false,
            author_name: "Test",
            authored_at_iso: "",
          },
        ]),
      );
      const commits = set.map(([sha]) => sha);
      const combos: Array<Array<(typeof ops)[number]>> = [];
      const sampleOps = set.length <= 3 ? ops : ops.slice(0, 5);
      const gen = (cur: Array<(typeof ops)[number]>) => {
        if (cur.length === set.length) {
          combos.push(cur);
          return;
        }
        for (const op of sampleOps) {
          gen([...cur, op]);
        }
      };
      gen([]);

      const firstOrig = set[0]![1];
      const lastOrig = set[set.length - 1]![1];
      for (const combo of combos) {
        const expected = set.map(([, msg], i) => applyEdit(msg, combo[i]!));
        const joined = expected.join("\n\n");
        const baseGroup: RestackDraftGroup = {
          id: "g0",
          commits: [...commits],
          ...buildAutoGroupState(commits, bySha, {}, []),
        };

        // 1. Single paste + append-last + prepend-first.
        const pasted = applyInput(baseGroup, joined, bySha);
        checkAllSplits(
          `paste [${combo.join(",")}]`,
          commits,
          pasted,
          expected,
          bySha,
          wrongSamples,
        );
        const appended = applyInput(pasted, `${joined}\n\n${lastOrig}`, bySha);
        checkAllSplits(
          `appendLast [${combo.join(",")}]`,
          commits,
          appended,
          expected.map((m, i) => (i === set.length - 1 ? `${m}\n\n${lastOrig}` : m)),
          bySha,
          wrongSamples,
        );
        const prepended = applyInput(pasted, `${firstOrig}\n\n${joined}`, bySha);
        checkAllSplits(
          `prependFirst [${combo.join(",")}]`,
          commits,
          prepended,
          expected.map((m, i) => (i === 0 ? `${firstOrig}\n\n${m}` : m)),
          bySha,
          wrongSamples,
        );

        // 2. One-input-per-commit and suffix-preserving subject delete + retype.
        let onePer = baseGroup;
        const curMsgs = set.map(([, m]) => m);
        for (let i = 0; i < set.length; i += 1) {
          if (curMsgs[i] === expected[i]) {
            continue;
          }
          const origI = curMsgs[i]!;
          const nextI = expected[i]!;
          const nlIdx = origI.indexOf("\n");
          if (nlIdx !== -1 && nextI.endsWith(origI.slice(nlIdx))) {
            curMsgs[i] = origI.slice(nlIdx);
            onePer = applyInput(onePer, curMsgs.join("\n\n"), bySha);
          }
          curMsgs[i] = nextI;
          onePer = applyInput(onePer, curMsgs.join("\n\n"), bySha);
        }
        checkAllSplits(
          `onePer [${combo.join(",")}]`,
          commits,
          onePer,
          expected,
          bySha,
          wrongSamples,
        );
      }

      // 3. Duplicate-B pastes for every set.
      const dupMsg = `${firstOrig}\n\n${set[1]![1]}\n\nReviewed-by: Anna\n\n${set[1]![1]}`;
      const dupGroup = applyInput(
        {
          id: "g0",
          commits: [...commits],
          ...buildAutoGroupState(commits, bySha, {}, []),
        },
        dupMsg,
        bySha,
      );
      checkAllSplits(
        `dupB [${commits.join("")}]`,
        commits,
        dupGroup,
        set.map(([, m]) => m),
        bySha,
        wrongSamples,
      );
    }
    expect(wrongSamples).toEqual([]);

    // 4. 100-commit single paste stays fast and unsplit; splitting commit 50 requires confirmation.
    const c100 = Array.from({ length: 100 }, (_, i) => {
      const idx = String(i).padStart(3, "0");
      return {
        sha: idx.padStart(40, "0"),
        short_sha: idx.padStart(7, "0"),
        subject: `fix: case ${idx}`,
        message: `fix: case ${idx}`,
        message_redacted: false,
        author_name: "Test",
        authored_at_iso: "",
      };
    });
    const bySha100 = new Map(c100.map((c) => [c.sha, c]));
    const shas100 = c100.map((c) => c.sha);
    const edited100 = c100.map((c) => `${c.message}\n\nReviewed-by: Alice`).join("\n\n");
    const group100: RestackDraftGroup = {
      id: "g0",
      commits: [...shas100],
      ...buildAutoGroupState(shas100, bySha100, {}, []),
    };
    const { manualBlocks } = reconcileEditedGroupManualBlocks(group100, edited100, bySha100, {});
    const unsplit100 = buildAutoGroupState(shas100, bySha100, {}, manualBlocks);
    expect(unsplit100.needsReconciliation).toBe(false);
    expect(unsplit100.message).toBe(edited100);
    const remaining100 = shas100.filter((_, i) => i !== 50);
    const remAuto100 = buildAutoGroupState(
      remaining100,
      bySha100,
      {},
      pruneManualBlocks(manualBlocks, remaining100),
    );
    const splitAuto100 = buildAutoGroupState(
      [shas100[50]!],
      bySha100,
      {},
      manualBlocks.filter((b) => b.shas.length === 1 && b.shas[0] === shas100[50]),
    );
    expect(remAuto100.needsReconciliation).toBe(true);
    expect(splitAuto100.needsReconciliation).toBe(false);
    expect(splitAuto100.message).toBe("fix: case 050");
  }, 15_000);
});
