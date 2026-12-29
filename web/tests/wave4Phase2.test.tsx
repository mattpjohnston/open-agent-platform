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
    // User-edited group containing [REDACTED] KEEPS taint warning even after split.
    fireEvent.click(screen.getByRole("button", { name: "Reset 1 per commit" }));
    flush();
    fireEvent.click(screen.getByRole("button", { name: "Move commit a111111 down" }));
    flush();
    const editedMerged = screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement;
    // Editing only the non-redacted tail keeps the redacted commit untouched and untainted.
    fireEvent.input(editedMerged, { target: { value: `${editedMerged.value} custom` } });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[0]!);
    flush();
    expect(screen.queryByTestId("restack-redacted-warning")).toBeNull();
    // Editing across the redacted segment keeps the taint warning even after split.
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

  it("preserves segment boundaries across combined RestackModal edits, undo, and total overwrite reconciliation", async () => {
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
    const editedCv2 = "Edited C v2\n\nSigned-off-by: Carol <c@example.com>";
    const submitted: Array<readonly { message: string; commits: readonly string[] }[]> = [];
    render(() => (
      <RestackModal
        open={true}
        workspaceId="ws_r7"
        workspaceName="r7"
        defaultBaseRef="main"
        onClose={() => undefined}
        onListCommits={async () => ({
          workspace_id: "ws_r7",
          base_ref: "main",
          base_sha: "0000000000000000000000000000000000000000",
          head_sha: c3.sha,
          branch: "feat/r7",
          linear: true,
          clean: true,
          commits: [c1, c2, c3],
        })}
        onRestack={async (params) => {
          submitted.push(params.groups.map((g) => ({ message: g.message, commits: g.commits })));
          return {
            workspace_id: "ws_r7",
            base_sha: "0000000000000000000000000000000000000000",
            original_head: c3.sha,
            new_head: c3.sha,
            tree_sha: c3.sha,
            new_commits: [c1.sha, c3.sha],
          };
        }}
      />
    ));
    await vi.waitFor(() => {
      flush();
      expect(screen.getByLabelText("Group 3 commit message")).toBeTruthy();
    });

    const mergeAbAndC = () => {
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

    // 1. Edit Custom AB -> Revised AB in combined textarea, then split C out.
    mergeAbAndC();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: `Revised AB\n\n${editedC}` },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[2]!);
    flush();
    expect((screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement).value).toBe(
      "Revised AB",
    );
    expect((screen.getByLabelText("Group 2 commit message") as HTMLTextAreaElement).value).toBe(
      editedC,
    );
    fireEvent.click(screen.getByRole("button", { name: "Restack & verify tree" }));
    await vi.waitFor(() => {
      flush();
      expect(submitted).toHaveLength(1);
    });
    expect(submitted[0]).toEqual([
      { message: "Revised AB", commits: [c1.sha, c2.sha] },
      { message: editedC, commits: [c3.sha] },
    ]);
    await vi.waitFor(() => {
      flush();
      expect(screen.getByLabelText("Group 3 commit message")).toBeTruthy();
    });

    // 2. Edit Custom AB -> Revised AB, then undo back to Custom AB, then split C out.
    mergeAbAndC();
    const combined = screen.getByLabelText("Group 1 commit message");
    fireEvent.input(combined, { target: { value: `Revised AB\n\n${editedC}` } });
    fireEvent.input(combined, { target: { value: `Custom AB\n\n${editedC}` } });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[2]!);
    flush();
    expect((screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement).value).toBe(
      "Custom AB",
    );
    expect((screen.getByLabelText("Group 2 commit message") as HTMLTextAreaElement).value).toBe(
      editedC,
    );

    // 3. Edit C's segment inside the combined textarea, then split C out.
    mergeAbAndC();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: `Custom AB\n\n${editedCv2}` },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[2]!);
    flush();
    expect((screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement).value).toBe(
      "Custom AB",
    );
    expect((screen.getByLabelText("Group 2 commit message") as HTMLTextAreaElement).value).toBe(
      editedCv2,
    );

    // 4. Total overwrite then split requires explicit reconciliation before submit.
    mergeAbAndC();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "Completely unified" },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[2]!);
    flush();
    expect(screen.getByTestId("restack-reconcile-warning")).toBeTruthy();
    expect(
      (screen.getByRole("button", { name: "Restack & verify tree" }) as HTMLButtonElement).disabled,
    ).toBe(true);
    fireEvent.click(screen.getByRole("button", { name: "Confirm message" }));
    flush();
    expect(screen.queryByTestId("restack-reconcile-warning")).toBeNull();
    expect(
      (screen.getByRole("button", { name: "Restack & verify tree" }) as HTMLButtonElement).disabled,
    ).toBe(false);
  });

  it("keeps text added beneath a commit on that commit, persists reconciliation across split/move, and restores preserve_original_message on redacted undo", async () => {
    const cA = {
      sha: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      short_sha: "aaaaaaa",
      subject: "feat: alpha",
      message: "feat: alpha",
      message_redacted: false,
      author_name: "Alice",
      authored_at_iso: "",
    };
    const cB = {
      sha: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
      short_sha: "bbbbbbb",
      subject: "fix: beta",
      message: "fix: beta",
      message_redacted: false,
      author_name: "Bob",
      authored_at_iso: "",
    };
    const cC = {
      sha: "cccccccccccccccccccccccccccccccccccccccc",
      short_sha: "ccccccc",
      subject: "chore: gamma",
      message: "chore: gamma\n\nSigned-off-by: Carol <c@example.com>",
      message_redacted: false,
      author_name: "Carol",
      authored_at_iso: "",
    };
    const cD = {
      sha: "dddddddddddddddddddddddddddddddddddddddd",
      short_sha: "ddddddd",
      subject: "docs: delta",
      message: "docs: delta",
      message_redacted: false,
      author_name: "Dan",
      authored_at_iso: "",
    };
    const cRed = {
      sha: "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee",
      short_sha: "eeeeeee",
      subject: "secret commit",
      message: "[REDACTED]",
      message_redacted: true,
      author_name: "Eve",
      authored_at_iso: "",
    };

    const [commits, setCommits] = createSignal([cA, cB, cC]);
    const submitted: Array<
      readonly {
        message: string;
        commits: readonly string[];
        preserve_original_message?: boolean;
      }[]
    > = [];
    const [wsId, setWsId] = createSignal("ws_r8_1");
    render(() => (
      <RestackModal
        open={true}
        workspaceId={wsId()}
        workspaceName="r8"
        defaultBaseRef="main"
        onClose={() => undefined}
        onListCommits={async (id) => ({
          workspace_id: id,
          base_ref: "main",
          base_sha: "0000000000000000000000000000000000000000",
          head_sha: commits()[commits().length - 1]!.sha,
          branch: "feat/r8",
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
            new_commits: [cA.sha],
          };
        }}
      />
    ));
    await vi.waitFor(() => {
      flush();
      expect(screen.getByLabelText("Group 3 commit message")).toBeTruthy();
    });

    // 1. Opus B1: trailer added beneath B in squashed ABC stays on AB (not C's subject).
    fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: {
        value: `feat: alpha\n\nfix: beta\n\nSigned-off-by: Bob <b@example.com>\n\n${cC.message}`,
      },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[2]!);
    flush();
    expect((screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement).value).toBe(
      "feat: alpha\n\nfix: beta\n\nSigned-off-by: Bob <b@example.com>",
    );
    expect((screen.getByLabelText("Group 2 commit message") as HTMLTextAreaElement).value).toBe(
      cC.message,
    );
    expect(screen.queryByTestId("restack-reconcile-warning")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Restack & verify tree" }));
    await vi.waitFor(() => {
      flush();
      expect(submitted).toHaveLength(1);
    });
    expect(submitted[0]).toEqual([
      {
        message: "feat: alpha\n\nfix: beta\n\nSigned-off-by: Bob <b@example.com>",
        commits: [cA.sha, cB.sha],
      },
      { message: "", commits: [cC.sha], preserve_original_message: true },
    ]);
    await vi.waitFor(() => {
      flush();
      expect(screen.getByLabelText("Group 3 commit message")).toBeTruthy();
    });

    // 2. Opus B2: splitting B after splitting C keeps reconciliation warning on B.
    fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: {
        value: "feat: alpha\n\nCombined beta and gamma\n\nSigned-off-by: Carol <c@example.com>",
      },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[2]!);
    flush();
    expect(screen.getByTestId("restack-reconcile-warning")).toBeTruthy();
    expect(
      (screen.getByRole("button", { name: "Restack & verify tree" }) as HTMLButtonElement).disabled,
    ).toBe(true);
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
    flush();
    expect(screen.getByTestId("restack-reconcile-warning")).toBeTruthy();
    expect(
      (screen.getByRole("button", { name: "Restack & verify tree" }) as HTMLButtonElement).disabled,
    ).toBe(true);

    // 3. Astra B2 split: Merge A+B -> "Unified AB", merge C, split B, split A keeps gate on A.
    fireEvent.click(screen.getByRole("button", { name: "Reset 1 per commit" }));
    flush();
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
    expect(screen.getByTestId("restack-reconcile-warning")).toBeTruthy();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[0]!);
    flush();
    expect(screen.getByTestId("restack-reconcile-warning")).toBeTruthy();
    expect(
      (screen.getByRole("button", { name: "Restack & verify tree" }) as HTMLButtonElement).disabled,
    ).toBe(true);

    // 4. Astra B2 move: 4 commits A,B,C,D -> merge B+C -> "Unified BC", merge D, split C, move B up into A keeps gate on AB.
    setCommits([cA, cB, cC, cD]);
    setWsId("ws_r8_2");
    await vi.waitFor(() => {
      flush();
      expect(screen.getByLabelText("Group 4 commit message")).toBeTruthy();
    });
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
    expect(screen.getByTestId("restack-reconcile-warning")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Move commit bbbbbbb up" }));
    flush();
    expect(screen.getByTestId("restack-reconcile-warning")).toBeTruthy();
    expect(
      (screen.getByRole("button", { name: "Restack & verify tree" }) as HTMLButtonElement).disabled,
    ).toBe(true);

    // 5. Astra B3: redacted commit A merged with B, edit A, undo to "[REDACTED]\n\nB", split A -> preserve_original_message: true.
    setCommits([cRed, cB]);
    setWsId("ws_r8_3");
    await vi.waitFor(() => {
      flush();
      expect(screen.getByLabelText("Group 2 commit message")).toBeTruthy();
      expect((screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement).value).toBe(
        "[REDACTED]",
      );
    });
    fireEvent.click(screen.getAllByRole("button", { name: "Merge with previous" })[0]!);
    flush();
    const redCombined = screen.getByLabelText("Group 1 commit message");
    fireEvent.input(redCombined, { target: { value: "redacted replacement\n\nfix: beta" } });
    fireEvent.input(redCombined, { target: { value: "[REDACTED]\n\nfix: beta" } });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[0]!);
    flush();
    fireEvent.click(screen.getByRole("button", { name: "Restack & verify tree" }));
    await vi.waitFor(() => {
      flush();
      expect(submitted).toHaveLength(2);
    });
    expect(submitted[1]).toEqual([
      { message: "", commits: [cB.sha], preserve_original_message: true },
      { message: "", commits: [cRed.sha], preserve_original_message: true },
    ]);

    // 6. 1-commit redacted edit+undo restores preserve_original_message.
    await vi.waitFor(() => {
      flush();
      expect(screen.getByTestId("restack-receipt")).toBeTruthy();
      expect(
        (screen.getByRole("button", { name: "Restack & verify tree" }) as HTMLButtonElement)
          .disabled,
      ).toBe(false);
    });
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "replacement" },
    });
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "[REDACTED]" },
    });
    flush();
    fireEvent.click(screen.getByRole("button", { name: "Restack & verify tree" }));
    await vi.waitFor(() => {
      flush();
      expect(submitted).toHaveLength(3);
    });
    expect(submitted[2]).toEqual([
      { message: "", commits: [cRed.sha], preserve_original_message: true },
      { message: "", commits: [cB.sha], preserve_original_message: true },
    ]);
  });

  it("handles CRLF redacted undo, masked single-edit undo, multi-message paste, surviving disputed text, and trailing whitespace", async () => {
    const cA = {
      sha: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      short_sha: "aaaaaaa",
      subject: "feat: alpha",
      message: "feat: alpha",
      message_redacted: false,
      author_name: "Alice",
      authored_at_iso: "",
    };
    const cB = {
      sha: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
      short_sha: "bbbbbbb",
      subject: "fix: beta",
      message: "fix: beta",
      message_redacted: false,
      author_name: "Bob",
      authored_at_iso: "",
    };
    const cC = {
      sha: "cccccccccccccccccccccccccccccccccccccccc",
      short_sha: "ccccccc",
      subject: "chore: gamma",
      message: "chore: gamma\n\nSigned-off-by: Carol <c@example.com>",
      message_redacted: false,
      author_name: "Carol",
      authored_at_iso: "",
    };
    const cD = {
      sha: "dddddddddddddddddddddddddddddddddddddddd",
      short_sha: "ddddddd",
      subject: "docs: delta",
      message: "docs: delta",
      message_redacted: false,
      author_name: "Dan",
      authored_at_iso: "",
    };
    const cCrlf = {
      sha: "ffffffffffffffffffffffffffffffffffffffff",
      short_sha: "fffffff",
      subject: "feat: subject",
      message: "feat: subject\r\n\r\n[REDACTED]\r",
      message_redacted: true,
      author_name: "Eve",
      authored_at_iso: "",
    };

    const [commits, setCommits] = createSignal([cCrlf, cB]);
    const [wsId, setWsId] = createSignal("ws_r9_1");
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
        workspaceName="r9"
        defaultBaseRef="main"
        onClose={() => undefined}
        onListCommits={async (id) => ({
          workspace_id: id,
          base_ref: "main",
          base_sha: "0000000000000000000000000000000000000000",
          head_sha: commits()[commits().length - 1]!.sha,
          branch: "feat/r9",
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
            new_commits: [cB.sha],
          };
        }}
      />
    ));
    await vi.waitFor(() => {
      flush();
      expect(screen.getByLabelText("Group 2 commit message")).toBeTruthy();
    });

    // 1. Astra B2 (CRLF): single-card edit + undo (and trailing newline) preserve original.
    const crlfTa = screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement;
    const savedCrlf = crlfTa.value;
    expect(savedCrlf).toBe("feat: subject\n\n[REDACTED]\n");
    fireEvent.input(crlfTa, { target: { value: `x${savedCrlf}` } });
    fireEvent.input(crlfTa, { target: { value: `${savedCrlf}\n` } });
    flush();
    fireEvent.click(screen.getByRole("button", { name: "Restack & verify tree" }));
    await vi.waitFor(() => {
      flush();
      expect(submitted).toHaveLength(1);
    });
    expect(submitted[0]).toEqual([
      { message: "", commits: [cCrlf.sha], preserve_original_message: true },
      { message: "", commits: [cB.sha], preserve_original_message: true },
    ]);

    // 2. Astra B2 (CRLF merged + masked single edit): edit single A -> "alt", merge B,
    //    restore original preview, split A -> preserve_original_message: true.
    await vi.waitFor(() => {
      flush();
      expect(
        (screen.getByRole("button", { name: "Restack & verify tree" }) as HTMLButtonElement)
          .disabled,
      ).toBe(false);
    });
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
    fireEvent.click(screen.getByRole("button", { name: "Restack & verify tree" }));
    await vi.waitFor(() => {
      flush();
      expect(submitted).toHaveLength(2);
    });
    expect(submitted[1]).toEqual([
      { message: "", commits: [cB.sha], preserve_original_message: true },
      { message: "", commits: [cCrlf.sha], preserve_original_message: true },
    ]);

    // 3. Astra B3: single paste adding Bob below B and Reviewed-by below C keeps Bob on AB.
    setCommits([cA, cB, cC]);
    setWsId("ws_r9_2");
    await vi.waitFor(() => {
      flush();
      expect(screen.getByLabelText("Group 3 commit message")).toBeTruthy();
    });
    fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: {
        value: `feat: alpha\n\nfix: beta\n\nSigned-off-by: Bob <b@example.com>\n\n${cC.message}\n\nReviewed-by: Chris`,
      },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[2]!);
    flush();
    expect((screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement).value).toBe(
      "feat: alpha\n\nfix: beta\n\nSigned-off-by: Bob <b@example.com>",
    );
    expect((screen.getByLabelText("Group 2 commit message") as HTMLTextAreaElement).value).toBe(
      `${cC.message}\n\nReviewed-by: Chris`,
    );

    // 4. Opus NB2: single paste adding pa under A and pb under B keeps both on right commits.
    fireEvent.click(screen.getByRole("button", { name: "Reset 1 per commit" }));
    flush();
    fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: `feat: alpha\n\npa\n\nfix: beta\n\npb\n\n${cC.message}` },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[2]!);
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
    flush();
    expect((screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement).value).toBe(
      "feat: alpha\n\npa",
    );
    expect((screen.getByLabelText("Group 2 commit message") as HTMLTextAreaElement).value).toBe(
      "fix: beta\n\npb",
    );
    expect((screen.getByLabelText("Group 3 commit message") as HTMLTextAreaElement).value).toBe(
      cC.message,
    );

    // 5. Astra B3 sub-case: disputed "Unified BC" surviving inside rebuilt paste keeps warning.
    setCommits([cA, cB, cC, cD]);
    setWsId("ws_r9_3");
    await vi.waitFor(() => {
      flush();
      expect(screen.getByLabelText("Group 4 commit message")).toBeTruthy();
    });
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
    fireEvent.click(screen.getByRole("button", { name: "Move commit bbbbbbb up" }));
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Merge with previous" })[0]!);
    flush();
    // Opus NB3: trailing space on D next to flagged Unified BC keeps warning.
    const dTa = screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement;
    fireEvent.input(dTa, { target: { value: `${dTa.value} ` } });
    flush();
    expect(screen.getByTestId("restack-reconcile-warning")).toBeTruthy();
    fireEvent.input(dTa, { target: { value: "A modified\n\nUnified BC\n\nD modified" } });
    flush();
    expect(screen.getByTestId("restack-reconcile-warning")).toBeTruthy();
    expect(
      (screen.getByRole("button", { name: "Restack & verify tree" }) as HTMLButtonElement).disabled,
    ).toBe(true);
  });

  it("closes Wave 4 Round-9 multi-commit paste and whitespace reconciliation regressions", async () => {
    const cA = {
      sha: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      short_sha: "aaaaaaa",
      subject: "feat: alpha",
      message: "feat: alpha",
      message_redacted: false,
      author_name: "Alice",
      authored_at_iso: "",
    };
    const cB = {
      sha: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
      short_sha: "bbbbbbb",
      subject: "fix: beta",
      message: "fix: beta",
      message_redacted: false,
      author_name: "Bob",
      authored_at_iso: "",
    };
    const cC = {
      sha: "cccccccccccccccccccccccccccccccccccccccc",
      short_sha: "ccccccc",
      subject: "chore: gamma",
      message: "chore: gamma\n\nSigned-off-by: Carol <c@example.com>",
      message_redacted: false,
      author_name: "Carol",
      authored_at_iso: "",
    };
    const cD = {
      sha: "dddddddddddddddddddddddddddddddddddddddd",
      short_sha: "ddddddd",
      subject: "docs: delta",
      message: "docs: delta",
      message_redacted: false,
      author_name: "Dan",
      authored_at_iso: "",
    };
    const cWip1 = {
      sha: "1111111111111111111111111111111111111111",
      short_sha: "1111111",
      subject: "wip",
      message: "wip\n\nfirst part",
      message_redacted: false,
      author_name: "Eve",
      authored_at_iso: "",
    };
    const cWip2 = {
      sha: "2222222222222222222222222222222222222222",
      short_sha: "2222222",
      subject: "wip",
      message: "wip\n\nsecond part",
      message_redacted: false,
      author_name: "Eve",
      authored_at_iso: "",
    };
    const cACrlf = {
      sha: "3333333333333333333333333333333333333333",
      short_sha: "3333333",
      subject: "feat: alpha",
      message: "feat: alpha\r",
      message_redacted: false,
      author_name: "Alice",
      authored_at_iso: "",
    };

    const [commits, setCommits] = createSignal([cA, cB, cC]);
    const [wsId, setWsId] = createSignal("ws_r10_1");
    render(() => (
      <RestackModal
        open={true}
        workspaceId={wsId()}
        workspaceName="r10"
        defaultBaseRef="main"
        onClose={() => undefined}
        onListCommits={async (id) => ({
          workspace_id: id,
          base_ref: "main",
          base_sha: "0000000000000000000000000000000000000000",
          head_sha: commits()[commits().length - 1]!.sha,
          branch: "feat/r10",
          linear: true,
          clean: true,
          commits: commits(),
        })}
        onRestack={async (params) => {
          const head = params.expected_head ?? cC.sha;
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

    // 1. Bob under B + amended C subject asks for confirmation instead of moving Bob onto C.
    await vi.waitFor(() => {
      flush();
      expect(screen.getByLabelText("Group 3 commit message")).toBeTruthy();
    });
    fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: {
        value:
          "feat: alpha\n\nfix: beta\n\nSigned-off-by: Bob <b@example.com>\n\nchore: gamma amended\n\nSigned-off-by: Carol <c@example.com>\n\nReviewed-by: Chris",
      },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[2]!);
    flush();
    expectReconcileBlocked();

    // 2. Period appended to B subject (`feat: alpha\n\npa\n\nfix: beta.\n\npb`) blocks silently.
    fireEvent.click(screen.getByRole("button", { name: "Reset 1 per commit" }));
    flush();
    fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: `feat: alpha\n\npa\n\nfix: beta.\n\npb\n\n${cC.message}` },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
    flush();
    expectReconcileBlocked();

    // 3. Shared `wip` first line on B and C reworded in one paste + split A preserves A and keeps
    //    both reworded parts on BC.
    setCommits([cA, cWip1, cWip2]);
    setWsId("ws_r10_wip");
    await vi.waitFor(() => {
      flush();
      expect(screen.getByLabelText("Group 3 commit message")).toBeTruthy();
    });
    fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: {
        value: "feat: alpha\n\nwip\n\nfirst part reworded\n\nwip\n\nsecond part reworded",
      },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[0]!);
    flush();
    expect((screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement).value).toBe(
      "wip\n\nfirst part reworded\n\nwip\n\nsecond part reworded",
    );
    expect((screen.getByLabelText("Group 2 commit message") as HTMLTextAreaElement).value).toBe(
      "feat: alpha",
    );
    expect(screen.queryByTestId("restack-reconcile-warning")).toBeNull();

    // 4. All three duplicate-B rows block submission instead of guessing silently.
    const dupRows = [
      "feat: alpha\n\npa\n\nfix: beta\n\npb\n\nfix: beta\n\npc",
      "feat: alpha\n\nfix: beta\n\npb\n\nfix: beta\n\npc",
      "feat: alpha\n\npa\n\nfix: beta\n\npb\n\nfix: beta",
    ];
    for (let i = 0; i < dupRows.length; i += 1) {
      setCommits([cA, cB]);
      setWsId(`ws_r10_dup_${i}`);
      await vi.waitFor(() => {
        flush();
        expect(screen.getByLabelText("Group 2 commit message")).toBeTruthy();
      });
      fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
      flush();
      fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
        target: { value: dupRows[i]! },
      });
      flush();
      fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
      flush();
      expectReconcileBlocked();
    }

    // 5. CRLF bare CR on A produces exactly two newlines in two-body paste.
    setCommits([cACrlf, cB]);
    setWsId("ws_r10_crlf");
    await vi.waitFor(() => {
      flush();
      expect(screen.getByLabelText("Group 2 commit message")).toBeTruthy();
    });
    fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "feat: alpha\n\npa\n\nfix: beta\n\npb" },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
    flush();
    expect((screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement).value).toBe(
      "feat: alpha\n\npa",
    );

    // 6. Whitespace-only edits preserve pending review on ABD, split ABC, and 1-commit AB.
    setCommits([cA, cB, cC, cD]);
    setWsId("ws_r10_ws_abd");
    await vi.waitFor(() => {
      flush();
      expect(screen.getByLabelText("Group 4 commit message")).toBeTruthy();
    });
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
    fireEvent.click(screen.getByRole("button", { name: "Move commit bbbbbbb up" }));
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Merge with previous" })[0]!);
    flush();
    const abdTa = screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement;
    fireEvent.input(abdTa, { target: { value: "A modified\n\nUnified BC\n\nD modified" } });
    flush();
    expectReconcileBlocked();
    fireEvent.input(abdTa, { target: { value: "A modified\n\nUnified BC\n\nD modified " } });
    flush();
    expectReconcileBlocked();
    fireEvent.input(abdTa, { target: { value: "A modified\n\nUnified BC\n\nD modified\n" } });
    flush();
    expectReconcileBlocked();

    setCommits([cA, cB, cC]);
    setWsId("ws_r10_ws_abc");
    await vi.waitFor(() => {
      flush();
      expect(screen.getByLabelText("Group 3 commit message")).toBeTruthy();
    });
    fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "Unified ABC" },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[2]!);
    flush();
    expectReconcileBlocked();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "Unified ABC " },
    });
    flush();
    expectReconcileBlocked();

    setCommits([cA, cB]);
    setWsId("ws_r10_ws_ab");
    await vi.waitFor(() => {
      flush();
      expect(screen.getByLabelText("Group 2 commit message")).toBeTruthy();
    });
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
  });

  it("closes Wave 4 Round-10 typing, paste, redacted undo, and regrouping reconciliation findings", async () => {
    const cA = {
      sha: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      short_sha: "aaaaaaa",
      subject: "feat: alpha",
      message: "feat: alpha",
      message_redacted: false,
      author_name: "Alice",
      authored_at_iso: "",
    };
    const cB = {
      sha: "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
      short_sha: "bbbbbbb",
      subject: "fix: beta",
      message: "fix: beta",
      message_redacted: false,
      author_name: "Bob",
      authored_at_iso: "",
    };
    const cBBody = {
      ...cB,
      message: "fix: beta\n\nbeta body",
    };
    const cC = {
      sha: "cccccccccccccccccccccccccccccccccccccccc",
      short_sha: "ccccccc",
      subject: "chore: gamma",
      message: "chore: gamma\n\nSigned-off-by: Carol <c@example.com>",
      message_redacted: false,
      author_name: "Carol",
      authored_at_iso: "",
    };
    const cWipA = {
      sha: "1111111111111111111111111111111111111111",
      short_sha: "1111111",
      subject: "wip",
      message: "wip",
      message_redacted: false,
      author_name: "Eve",
      authored_at_iso: "",
    };
    const cWipB = {
      sha: "2222222222222222222222222222222222222222",
      short_sha: "2222222",
      subject: "wip",
      message: "wip",
      message_redacted: false,
      author_name: "Eve",
      authored_at_iso: "",
    };
    const cWipSecond = {
      sha: "3333333333333333333333333333333333333333",
      short_sha: "3333333",
      subject: "wip",
      message: "wip\n\nsecond part",
      message_redacted: false,
      author_name: "Eve",
      authored_at_iso: "",
    };
    const cRedactedCrlf = {
      sha: "4444444444444444444444444444444444444444",
      short_sha: "4444444",
      subject: "feat: subject",
      message: "feat: subject\r\n\r\n[REDACTED]\r",
      message_redacted: true,
      author_name: "Eve",
      authored_at_iso: "",
    };

    const [commits, setCommits] = createSignal<GitCommitSummary[]>([cA, cWipA, cWipB]);
    const [wsId, setWsId] = createSignal("ws_r11_1");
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
        workspaceName="r11"
        defaultBaseRef="main"
        onClose={() => undefined}
        onListCommits={async (id) => ({
          workspace_id: id,
          base_ref: "main",
          base_sha: "0000000000000000000000000000000000000000",
          head_sha: commits()[commits().length - 1]!.sha,
          branch: "feat/r11",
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
    const typeDiff = (el: HTMLTextAreaElement, oldVal: string, newVal: string) => {
      let cp = 0;
      while (cp < oldVal.length && cp < newVal.length && oldVal[cp] === newVal[cp]) {
        cp += 1;
      }
      let cur = oldVal;
      while (cur.length > cp) {
        cur = cur.slice(0, -1);
        fireEvent.input(el, { target: { value: cur } });
        flush();
      }
      while (cur.length < newVal.length) {
        cur = newVal.slice(0, cur.length + 1);
        fireEvent.input(el, { target: { value: cur } });
        flush();
      }
    };

    // 1. Opus B1 Case 1 (typed step-by-step AND select-and-delete) with duplicate `wip`.
    await vi.waitFor(() => {
      flush();
      expect(screen.getByLabelText("Group 3 commit message")).toBeTruthy();
    });
    fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
    flush();
    const ta1 = screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement;
    fireEvent.input(ta1, { target: { value: "feat: alpha v2\n\nwip\n\nwip" } });
    flush();
    typeDiff(ta1, "feat: alpha v2\n\nwip\n\nwip", "feat: alpha v2\n\nwip\n\nfix: lint");
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[2]!);
    flush();
    expect(screen.queryByTestId("restack-reconcile-warning")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Restack & verify tree" }));
    await vi.waitFor(() => {
      flush();
      expect(submitted).toHaveLength(1);
    });
    expect(submitted[0]).toEqual([
      { message: "feat: alpha v2\n\nwip", commits: [cA.sha, cWipA.sha] },
      { message: "fix: lint", commits: [cWipB.sha] },
    ]);

    await vi.waitFor(() => {
      flush();
      expect(
        (screen.getByRole("button", { name: "Restack & verify tree" }) as HTMLButtonElement)
          .disabled,
      ).toBe(false);
    });
    fireEvent.click(screen.getByRole("button", { name: "Reset 1 per commit" }));
    flush();
    fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
    flush();
    const ta1b = screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement;
    fireEvent.input(ta1b, { target: { value: "feat: alpha v2\n\nwip\n\nwip" } });
    flush();
    fireEvent.input(ta1b, { target: { value: "feat: alpha v2\n\nwip\n\n" } });
    flush();
    fireEvent.input(ta1b, { target: { value: "feat: alpha v2\n\nwip\n\nfix: lint" } });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[2]!);
    flush();
    expect(screen.queryByTestId("restack-reconcile-warning")).toBeNull();
    expect((screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement).value).toBe(
      "feat: alpha v2\n\nwip",
    );
    expect((screen.getByLabelText("Group 2 commit message") as HTMLTextAreaElement).value).toBe(
      "fix: lint",
    );

    // 2. Opus B1 Case 2: add trailer under A and drop B body in one paste -> asks.
    setCommits([cA, cBBody]);
    setWsId("ws_r11_2");
    await vi.waitFor(() => {
      flush();
      expect(screen.getByLabelText("Group 2 commit message")).toBeTruthy();
    });
    fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "feat: alpha\n\nReviewed-by: Chris\n\nfix: beta" },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
    flush();
    expectReconcileBlocked();

    // 3. Astra 2 `wip` competing boundary: pasting a competing copy of B's subject (`wip`) across
    //    blank lines in one shot (with or without `pb`) asks for confirmation; typing the addition
    //    incrementally under A before appending `pb` splits cleanly.
    setCommits([cA, cWipSecond]);
    setWsId("ws_r11_3");
    await vi.waitFor(() => {
      flush();
      expect(screen.getByLabelText("Group 2 commit message")).toBeTruthy();
    });
    fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "feat: alpha\n\nwip\n\nfirst part\n\nwip\n\nsecond part\n\npb" },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
    flush();
    expectReconcileBlocked();

    fireEvent.click(screen.getByRole("button", { name: "Reset 1 per commit" }));
    flush();
    fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "feat: alpha\n\nwip\n\nfirst part\n\nwip\n\nsecond part" },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
    flush();
    expectReconcileBlocked();

    fireEvent.click(screen.getByRole("button", { name: "Reset 1 per commit" }));
    flush();
    fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
    flush();
    const taWip = screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement;
    let curWip = "feat: alpha";
    for (const ch of "\n\nwip\n\nfirst part") {
      curWip += ch;
      fireEvent.input(taWip, {
        target: { value: `${curWip}\n\nwip\n\nsecond part` },
      });
      flush();
    }
    fireEvent.input(taWip, {
      target: { value: "feat: alpha\n\nwip\n\nfirst part\n\nwip\n\nsecond part\n\npb" },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
    flush();
    expect(screen.queryByTestId("restack-reconcile-warning")).toBeNull();
    expect((screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement).value).toBe(
      "feat: alpha\n\nwip\n\nfirst part",
    );
    expect((screen.getByLabelText("Group 2 commit message") as HTMLTextAreaElement).value).toBe(
      "wip\n\nsecond part\n\npb",
    );

    // 4. Astra 2 Bob + amended C removing Carol -> asks.
    setCommits([cA, cB, cC]);
    setWsId("ws_r11_4");
    await vi.waitFor(() => {
      flush();
      expect(screen.getByLabelText("Group 3 commit message")).toBeTruthy();
    });
    fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: {
        value:
          "feat: alpha\n\nfix: beta\n\nSigned-off-by: Bob <b@example.com>\n\nchore: gamma amended",
      },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[2]!);
    flush();
    expectReconcileBlocked();

    // 5. Astra 2 trailing whitespace on duplicate B still triggers warning.
    for (let i = 0; i < 3; i += 1) {
      const suffix = [" ", "\t", " \n"][i]!;
      setCommits([cA, cB]);
      setWsId(`ws_r11_5_${i}`);
      await vi.waitFor(() => {
        flush();
        expect(screen.getByLabelText("Group 2 commit message")).toBeTruthy();
      });
      fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
      flush();
      fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
        target: { value: `feat: alpha\n\npa\n\nfix: beta\n\npb\n\nfix: beta${suffix}` },
      });
      flush();
      fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
      flush();
      expectReconcileBlocked();
    }

    // 6. Astra 3: redacted second commit edited to `alt`, merged, restored -> preserve originals.
    setCommits([cA, cRedactedCrlf]);
    setWsId("ws_r11_6");
    await vi.waitFor(() => {
      flush();
      expect(screen.getByLabelText("Group 2 commit message")).toBeTruthy();
    });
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
    expect(screen.queryByTestId("restack-reconcile-warning")).toBeNull();
    const beforeSubmit6 = submitted.length;
    fireEvent.click(screen.getByRole("button", { name: "Restack & verify tree" }));
    await vi.waitFor(() => {
      flush();
      expect(submitted).toHaveLength(beforeSubmit6 + 1);
    });
    expect(submitted[beforeSubmit6]).toEqual([
      { message: "", commits: [cA.sha], preserve_original_message: true },
      { message: "", commits: [cRedactedCrlf.sha], preserve_original_message: true },
    ]);

    // 7. Astra 4: whitespace -> merge -> extra internal newline -> undo -> split keeps warning.
    setCommits([cA, cB]);
    setWsId("ws_r11_7");
    await vi.waitFor(() => {
      flush();
      expect(screen.getByLabelText("Group 2 commit message")).toBeTruthy();
    });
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
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
    flush();
    expectReconcileBlocked();
    fireEvent.click(screen.getByRole("button", { name: "Confirm message" }));
    flush();
    const beforeSubmit7 = submitted.length;
    fireEvent.click(screen.getByRole("button", { name: "Restack & verify tree" }));
    await vi.waitFor(() => {
      flush();
      expect(submitted).toHaveLength(beforeSubmit7 + 1);
    });
    expect(submitted[beforeSubmit7]).toEqual([
      { message: "Unified AB", commits: [cA.sha] },
      { message: "", commits: [cB.sha], preserve_original_message: true },
    ]);

    // 8. Opus NB1: duplicate `wip`, edit A by 1 char, undo, split B & C -> all preserve originals.
    setCommits([cA, cWipA, cWipB]);
    setWsId("ws_r11_8");
    await vi.waitFor(() => {
      flush();
      expect(screen.getByLabelText("Group 3 commit message")).toBeTruthy();
    });
    fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "feat: alphaX\n\nwip\n\nwip" },
    });
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "feat: alpha\n\nwip\n\nwip" },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[2]!);
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
    flush();
    expect(screen.queryByTestId("restack-reconcile-warning")).toBeNull();
    const beforeSubmit8 = submitted.length;
    fireEvent.click(screen.getByRole("button", { name: "Restack & verify tree" }));
    await vi.waitFor(() => {
      flush();
      expect(submitted).toHaveLength(beforeSubmit8 + 1);
    });
    expect(submitted[beforeSubmit8]).toEqual([
      { message: "", commits: [cA.sha], preserve_original_message: true },
      { message: "", commits: [cWipA.sha], preserve_original_message: true },
      { message: "", commits: [cWipB.sha], preserve_original_message: true },
    ]);
  });

  it("never silently misassigns commits across the full original and shared-initial paste and typing matrix", () => {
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

    const wrongSamples: string[] = [];
    for (const mode of ["paste", "typed"] as const) {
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
        const gen = (cur: Array<(typeof ops)[number]>) => {
          if (cur.length === set.length) {
            combos.push(cur);
            return;
          }
          for (const op of ops) {
            gen([...cur, op]);
          }
        };
        gen([]);

        for (const combo of combos) {
          const expected = set.map(([, msg], i) => applyEdit(msg, combo[i]!));
          let group: RestackDraftGroup = {
            id: "g0",
            commits: [...commits],
            ...buildAutoGroupState(commits, bySha, {}, []),
          };
          if (mode === "paste") {
            group = applyInput(group, expected.join("\n\n"), bySha);
          } else {
            const curMsgs = set.map(([, m]) => m);
            for (let i = 0; i < set.length; i += 1) {
              if (curMsgs[i] === expected[i]) {
                continue;
              }
              let oldS = curMsgs[i]!;
              const newS = expected[i]!;
              let cp = 0;
              while (cp < oldS.length && cp < newS.length && oldS[cp] === newS[cp]) {
                cp += 1;
              }
              while (oldS.length > cp) {
                oldS = oldS.slice(0, -1);
                curMsgs[i] = oldS;
                group = applyInput(group, curMsgs.join("\n\n"), bySha);
              }
              while (oldS.length < newS.length) {
                oldS = newS.slice(0, oldS.length + 1);
                curMsgs[i] = oldS;
                group = applyInput(group, curMsgs.join("\n\n"), bySha);
              }
            }
          }
          for (let splitIdx = 0; splitIdx < set.length; splitIdx += 1) {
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
              (group.manualBlocks ?? []).filter(
                (b) => b.shas.length === 1 && b.shas[0] === splitSha,
              ),
            );
            if (remAuto.needsReconciliation || splitAuto.needsReconciliation) {
              continue;
            }
            const expRem = expected.filter((_, i) => i !== splitIdx).join("\n\n");
            const expSplit = expected[splitIdx]!;
            if (remAuto.message !== expRem || splitAuto.message !== expSplit) {
              wrongSamples.push(
                `${mode} [${combo.join(",")}] split=${splitIdx} got=(${JSON.stringify(remAuto.message)}, ${JSON.stringify(splitAuto.message)}) exp=(${JSON.stringify(expRem)}, ${JSON.stringify(expSplit)})`,
              );
            }
          }
        }
      }
    }
    expect(wrongSamples).toEqual([]);
  });

  it("closes Wave 4 Round-11 shared-first-letter paste, Unicode/internal whitespace duplicate, and NB3 findings", async () => {
    const mk = (sha: string, message: string, author_name = "Test"): GitCommitSummary => ({
      sha,
      short_sha: sha.slice(0, 7),
      subject: message.split("\n")[0]!,
      message,
      message_redacted: false,
      author_name,
      authored_at_iso: "",
    });
    const cAdd = mk("1111111111111111111111111111111111111111", "Add alpha");
    const cFix = mk("2222222222222222222222222222222222222222", "Fix beta");
    const cA = mk("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "feat: alpha");
    const cB = mk("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "fix: beta");
    const cBBody = mk("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "fix: beta\n\nbeta body");
    const cGammaBody = mk("cccccccccccccccccccccccccccccccccccccccc", "chore: gamma\n\nbody");
    const cGamma = mk("cccccccccccccccccccccccccccccccccccccccc", "chore: gamma");
    const cSupport = mk(
      "cccccccccccccccccccccccccccccccccccccccc",
      "Support retries\n\nSigned-off-by: Carol <c@example.com>",
    );
    const cRefactor = mk(
      "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
      "Refactor parser\n\nbeta body",
    );

    const [commits, setCommits] = createSignal<GitCommitSummary[]>([cAdd, cFix]);
    const [wsId, setWsId] = createSignal("ws_r12_1");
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
        workspaceName="r12"
        defaultBaseRef="main"
        onClose={() => undefined}
        onListCommits={async (id) => ({
          workspace_id: id,
          base_ref: "main",
          base_sha: "0000000000000000000000000000000000000000",
          head_sha: commits()[commits().length - 1]!.sha,
          branch: "feat/r12",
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

    // 1. Opus B1: Fixes #10 + Fix beta v2 blocks.
    await vi.waitFor(() => {
      flush();
      expect(screen.getByLabelText("Group 2 commit message")).toBeTruthy();
    });
    fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "Add alpha\n\nFixes #10\n\nFix beta v2" },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
    flush();
    expectReconcileBlocked();

    // 2. Opus B1: closes #11 under B + reworded chore: gamma body blocks.
    setCommits([cAdd, cFix, cGammaBody]);
    setWsId("ws_r12_2");
    await vi.waitFor(() => {
      flush();
      expect(screen.getByLabelText("Group 3 commit message")).toBeTruthy();
    });
    fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "Add alpha\n\nFix beta\n\ncloses #11\n\nchore: gamma\n\nbody v2" },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[2]!);
    flush();
    expectReconcileBlocked();

    // 3. Opus B1: fixes crash under A + dropped fix: beta body blocks.
    setCommits([cA, cBBody]);
    setWsId("ws_r12_3");
    await vi.waitFor(() => {
      flush();
      expect(screen.getByLabelText("Group 2 commit message")).toBeTruthy();
    });
    fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "feat: alpha\n\nfixes crash\n\nfix: beta" },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
    flush();
    expectReconcileBlocked();

    // 4. Astra 1: Bob + Support retries amended blocks in one paste; two-step keeps Bob on AB.
    setCommits([cA, cB, cSupport]);
    setWsId("ws_r12_4");
    await vi.waitFor(() => {
      flush();
      expect(screen.getByLabelText("Group 3 commit message")).toBeTruthy();
    });
    fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: {
        value:
          "feat: alpha\n\nfix: beta\n\nSigned-off-by: Bob <b@example.com>\n\nSupport retries amended\n\nSigned-off-by: Carol <c@example.com>",
      },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[2]!);
    flush();
    expectReconcileBlocked();

    fireEvent.click(screen.getByRole("button", { name: "Reset 1 per commit" }));
    flush();
    fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: {
        value:
          "feat: alpha\n\nfix: beta\n\nSigned-off-by: Bob <b@example.com>\n\nSupport retries\n\nSigned-off-by: Carol <c@example.com>",
      },
    });
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: {
        value:
          "feat: alpha\n\nfix: beta\n\nSigned-off-by: Bob <b@example.com>\n\nSupport retries amended\n\nSigned-off-by: Carol <c@example.com>",
      },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[2]!);
    flush();
    expect(screen.queryByTestId("restack-reconcile-warning")).toBeNull();
    expect((screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement).value).toBe(
      "feat: alpha\n\nfix: beta\n\nSigned-off-by: Bob <b@example.com>",
    );
    expect((screen.getByLabelText("Group 2 commit message") as HTMLTextAreaElement).value).toBe(
      "Support retries amended\n\nSigned-off-by: Carol <c@example.com>",
    );

    // 5. Astra 1: Reviewed-by: Chris + Refactor parser blocks in one paste; two-step succeeds.
    setCommits([cA, cRefactor]);
    setWsId("ws_r12_5");
    await vi.waitFor(() => {
      flush();
      expect(screen.getByLabelText("Group 2 commit message")).toBeTruthy();
    });
    fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "feat: alpha\n\nReviewed-by: Chris\n\nRefactor parser" },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
    flush();
    expectReconcileBlocked();

    fireEvent.click(screen.getByRole("button", { name: "Reset 1 per commit" }));
    flush();
    fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "feat: alpha\n\nReviewed-by: Chris\n\nRefactor parser\n\nbeta body" },
    });
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "feat: alpha\n\nReviewed-by: Chris\n\nRefactor parser" },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
    flush();
    expect(screen.queryByTestId("restack-reconcile-warning")).toBeNull();
    const beforeSubmit5 = submitted.length;
    fireEvent.click(screen.getByRole("button", { name: "Restack & verify tree" }));
    await vi.waitFor(() => {
      flush();
      expect(submitted).toHaveLength(beforeSubmit5 + 1);
    });
    expect(submitted[beforeSubmit5]).toEqual([
      { message: "feat: alpha\n\nReviewed-by: Chris", commits: [cA.sha] },
      { message: "Refactor parser", commits: [cRefactor.sha] },
    ]);

    // 6. Astra 2 + Opus NB2: Unicode spaces on duplicate B block submission.
    for (let i = 0; i < 3; i += 1) {
      const ws = ["\u00a0", "\u2003", "\u202f"][i]!;
      setCommits([cA, cB]);
      setWsId(`ws_r12_unicode_${i}`);
      await vi.waitFor(() => {
        flush();
        expect(screen.getByLabelText("Group 2 commit message")).toBeTruthy();
      });
      fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
      flush();
      fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
        target: { value: `feat: alpha\n\npa\n\nfix: beta\n\npb\n\nfix: beta${ws}` },
      });
      flush();
      fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
      flush();
      expectReconcileBlocked();
    }

    // 7. Astra 2: multi-line B with internal trailing space/tab blocks submission.
    for (let i = 0; i < 2; i += 1) {
      const ws = [" ", "\t"][i]!;
      setCommits([cA, cBBody]);
      setWsId(`ws_r12_internal_${i}`);
      await vi.waitFor(() => {
        flush();
        expect(screen.getByLabelText("Group 2 commit message")).toBeTruthy();
      });
      fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
      flush();
      fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
        target: {
          value: `feat: alpha\n\npa\n\nfix: beta${ws}\n\nbeta body\n\npb\n\nfix: beta\n\nbeta body`,
        },
      });
      flush();
      fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
      flush();
      expectReconcileBlocked();
    }

    // 8. Opus NB3: copy of B's subject inside C, then edit B + C together -> split A blocks.
    setCommits([cA, cB, cGamma]);
    setWsId("ws_r12_nb3");
    await vi.waitFor(() => {
      flush();
      expect(screen.getByLabelText("Group 3 commit message")).toBeTruthy();
    });
    fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "feat: alpha\n\nfix: beta\n\nchore: gamma\n\nfix: beta" },
    });
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "feat: alpha\n\nfix: beta v2\n\nchore: gamma amended\n\nfix: beta" },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[0]!);
    flush();
    expectReconcileBlocked();
  });

  it("closes Wave 4 Round-12 partial-collapse, whitespace-blank-line, repeated-subject, and interior-match findings", async () => {
    const mk = (sha: string, message: string): GitCommitSummary => ({
      sha,
      short_sha: sha.slice(0, 7),
      subject: message.split("\n")[0]!,
      message,
      message_redacted: false,
      author_name: "Test",
      authored_at_iso: "",
    });
    const cAdd = mk("1111111111111111111111111111111111111111", "Add alpha");
    const cFix = mk("2222222222222222222222222222222222222222", "Fix beta");
    const cAddFeat = mk("3333333333333333333333333333333333333333", "Add feature");
    const cFixParser = mk("4444444444444444444444444444444444444444", "Fix parser\n\nCloses #12");
    const cA = mk("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "feat: alpha");
    const cB = mk("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "fix: beta");
    const cBBody = mk("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "fix: beta\n\nbeta body");
    const cC = mk("cccccccccccccccccccccccccccccccccccccccc", "chore: gamma");
    const cSupport = mk(
      "cccccccccccccccccccccccccccccccccccccccc",
      "Support retries\n\nSigned-off-by: Carol <c@example.com>",
    );
    const cWipSecond = mk("5555555555555555555555555555555555555555", "wip\n\nsecond part");

    const [commits, setCommits] = createSignal<GitCommitSummary[]>([cA, cB, cC]);
    const [wsId, setWsId] = createSignal("ws_r13_1");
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
        workspaceName="r13"
        defaultBaseRef="main"
        onClose={() => undefined}
        onListCommits={async (id) => ({
          workspace_id: id,
          base_ref: "main",
          base_sha: "0000000000000000000000000000000000000000",
          head_sha: commits()[commits().length - 1]!.sha,
          branch: "feat/r13",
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

    // 1. Astra 1: two-input partial collapse blocks; three-input control keeps Chris on BC.
    await vi.waitFor(() => {
      flush();
      expect(screen.getByLabelText("Group 3 commit message")).toBeTruthy();
    });
    fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "feat: alpha\n\nfix: beta\n\nchore: gamma v2\n\nnew body" },
    });
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: {
        value:
          "feat: alpha\n\nfix: beta\n\nReviewed-by: Chris\n\nfix: beta\n\nchore: gamma v2\n\nnew body",
      },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[0]!);
    flush();
    expectReconcileBlocked();

    fireEvent.click(screen.getByRole("button", { name: "Reset 1 per commit" }));
    flush();
    fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "feat: alpha\n\nfix: beta\n\nchore: gamma v2\n\nnew body" },
    });
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: {
        value: "feat: alpha\n\nfix: beta\n\nReviewed-by: Chris\n\nchore: gamma v2\n\nnew body",
      },
    });
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: {
        value:
          "feat: alpha\n\nfix: beta\n\nReviewed-by: Chris\n\nfix: beta\n\nchore: gamma v2\n\nnew body",
      },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[0]!);
    flush();
    expect(screen.queryByTestId("restack-reconcile-warning")).toBeNull();
    const beforeSubmit1 = submitted.length;
    fireEvent.click(screen.getByRole("button", { name: "Restack & verify tree" }));
    await vi.waitFor(() => {
      flush();
      expect(submitted).toHaveLength(beforeSubmit1 + 1);
    });
    expect(submitted[beforeSubmit1]).toEqual([
      {
        message: "fix: beta\n\nReviewed-by: Chris\n\nfix: beta\n\nchore: gamma v2\n\nnew body",
        commits: [cB.sha, cC.sha],
      },
      { message: "", commits: [cA.sha], preserve_original_message: true },
    ]);

    // 2. Astra 2 + Opus NB1: whitespace-only blank lines (space, tab, NBSP) block.
    for (let i = 0; i < 3; i += 1) {
      const blank = [" ", "\t", "\u00a0"][i]!;
      setCommits([cAdd, cFix]);
      setWsId(`ws_r13_fixes_${i}`);
      await vi.waitFor(() => {
        flush();
        expect(screen.getByLabelText("Group 2 commit message")).toBeTruthy();
      });
      fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
      flush();
      fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
        target: { value: `Add alpha\n\nFixes #10\n${blank}\nFix beta v2` },
      });
      flush();
      fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
      flush();
      expectReconcileBlocked();

      setCommits([cA, cB, cSupport]);
      setWsId(`ws_r13_bob_${i}`);
      await vi.waitFor(() => {
        flush();
        expect(screen.getByLabelText("Group 3 commit message")).toBeTruthy();
      });
      fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
      flush();
      fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
        target: {
          value: `feat: alpha\n\nfix: beta\n\nSigned-off-by: Bob <b@example.com>\n${blank}\nSupport retries amended\n\nSigned-off-by: Carol <c@example.com>`,
        },
      });
      flush();
      fireEvent.click(screen.getAllByRole("button", { name: "Split" })[2]!);
      flush();
      expectReconcileBlocked();
    }

    // 3. Opus NB2: repeated subject line + amended body blocks.
    setCommits([cA, cWipSecond]);
    setWsId("ws_r13_nb2");
    await vi.waitFor(() => {
      flush();
      expect(screen.getByLabelText("Group 2 commit message")).toBeTruthy();
    });
    fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "feat: alpha\n\nwip\n\nfirst part\n\nwip\n\nsecond part v2" },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
    flush();
    expectReconcileBlocked();

    // 4. Astra 3: all four interior-match / competing-subject / single-paste NB3 cases block.
    const astra3Cases: ReadonlyArray<readonly [GitCommitSummary[], string, number]> = [
      [[cA, cBBody], "feat: alpha\n\npa\n\nfix: beta\n\nbeta body v2\n\nfix: beta\n\nbeta body", 1],
      [[cA, cBBody], "feat: alpha\n\npa\n\nfix: beta\n\n\nbeta body\n\nfix: beta\n\nbeta body", 1],
      [
        [cAddFeat, cFixParser],
        "Add feature\n\nRefs #10\n\nFix parser\n\nCloses #13\n\nFix parser\n\nCloses #12",
        1,
      ],
      [[cA, cB, cC], "feat: alpha\n\nfix: beta v2\n\nchore: gamma amended\n\nfix: beta", 0],
    ];
    for (let i = 0; i < astra3Cases.length; i += 1) {
      const [list, paste, splitIdx] = astra3Cases[i]!;
      setCommits(list);
      setWsId(`ws_r13_a3_${i}`);
      await vi.waitFor(() => {
        flush();
        expect(screen.getByLabelText(`Group ${list.length} commit message`)).toBeTruthy();
      });
      fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
      flush();
      fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
        target: { value: paste },
      });
      flush();
      fireEvent.click(screen.getAllByRole("button", { name: "Split" })[splitIdx]!);
      flush();
      expectReconcileBlocked();
    }
  });

  it("closes Wave 4 Round-13 strictly-interior suffix-slide and unaccounted-C restack findings", async () => {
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
    const cC = mk("cccccccccccccccccccccccccccccccccccccccc", "chore: gamma");
    const cASigned = mk(
      "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
      "feat: alpha\n\nSigned-off-by: Alice <a@example.com>",
    );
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
    const cWipSecond = mk("5555555555555555555555555555555555555555", "wip\n\nsecond part");
    const cBBody = mk("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "fix: beta\n\nbeta body");

    const [commits, setCommits] = createSignal<GitCommitSummary[]>([cA, cB]);
    const [wsId, setWsId] = createSignal("ws_r14_1");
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
        workspaceName="r14"
        defaultBaseRef="main"
        onClose={() => undefined}
        onListCommits={async (id) => ({
          workspace_id: id,
          base_ref: "main",
          base_sha: "0000000000000000000000000000000000000000",
          head_sha: commits()[commits().length - 1]!.sha,
          branch: "feat/r14",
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

    const blockedCases: ReadonlyArray<readonly [string, GitCommitSummary[], string, number]> = [
      ["abb", [cA, cB], "feat: alpha\n\nfix: beta\n\nfix: beta", 0],
      ["anna_a", [cA, cB], "feat: alpha\n\nfix: beta\n\nReviewed-by: Anna\n\nfix: beta", 0],
      ["anna_b", [cA, cB], "feat: alpha\n\nfix: beta\n\nReviewed-by: Anna\n\nfix: beta", 1],
      [
        "signed_chris_a",
        [cASigned, cB],
        "feat: alpha\n\nSigned-off-by: Alice <a@example.com>\n\nfix: beta\n\nReviewed-by: Chris <c@example.com>\n\nfix: beta",
        0,
      ],
      [
        "signed_chris_b",
        [cASigned, cB],
        "feat: alpha\n\nSigned-off-by: Alice <a@example.com>\n\nfix: beta\n\nReviewed-by: Chris <c@example.com>\n\nfix: beta",
        1,
      ],
      [
        "signed_morgan_a",
        [cASigned, cB],
        "feat: alpha\n\nSigned-off-by: Alice <a@example.com>\n\nfix: beta\n\nReviewed-by: Morgan <m@other.org>\n\nfix: beta",
        0,
      ],
      [
        "shared_trailer",
        [cATrailer, cBTrailer],
        "feat: alpha\n\nSigned-off-by: Alice\n\nfix: beta\n\nSigned-off-by: Alice\n\nfix: beta\n\nSigned-off-by: Alice",
        0,
      ],
      ["full_stop_abb", [cADot, cBDot], "feat: alpha.\n\nfix: beta.\n\nfix: beta.", 0],
      [
        "full_stop_note",
        [cADot, cBDot],
        "feat: alpha.\n\nfix: beta.\n\nTested by hand.\n\nfix: beta.",
        0,
      ],
      [
        "wip_big",
        [cA, cWipSecond],
        "feat: alpha\n\nwip\n\nfirst part\n\nwip\n\nsecond big part",
        1,
      ],
      [
        "wip_updated",
        [cA, cWipSecond],
        "feat: alpha\n\nwip\n\nfirst part\n\nwip\n\nupdated second part",
        1,
      ],
      [
        "wip_changed",
        [cA, cWipSecond],
        "feat: alpha\n\nwip\n\nfirst part\n\nwip\n\nchanged text",
        1,
      ],
      [
        "beta_data",
        [cA, cBBody],
        "feat: alpha\n\npa\n\nfix: beta\n\nbeta data\n\nfix: beta\n\nbeta body",
        1,
      ],
      [
        "new_gamma",
        [cA, cB, cC],
        "feat: alpha\n\nfix: beta v2\n\nchore: new gamma\n\nfix: beta",
        0,
      ],
      [
        "cap_gamma",
        [cA, cB, cC],
        "feat: alpha\n\nfix: beta v2\n\nchore: Gamma amended\n\nfix: beta",
        0,
      ],
    ];
    for (const [label, list, paste, splitIdx] of blockedCases) {
      setCommits(list);
      setWsId(`ws_r14_${label}`);
      await vi.waitFor(() => {
        flush();
        expect(screen.getByLabelText(`Group ${list.length} commit message`)).toBeTruthy();
      });
      fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
      flush();
      fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
        target: { value: paste },
      });
      flush();
      fireEvent.click(screen.getAllByRole("button", { name: "Split" })[splitIdx]!);
      flush();
      expectReconcileBlocked();
    }

    // Two-step control for signed Alice + Chris keeps Chris + both copies on B and preserves A.
    setCommits([cASigned, cB]);
    setWsId("ws_r14_alice_ctrl");
    await vi.waitFor(() => {
      flush();
      expect(screen.getByLabelText("Group 2 commit message")).toBeTruthy();
    });
    fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: {
        value:
          "feat: alpha\n\nSigned-off-by: Alice <a@example.com>\n\nfix: beta\n\nReviewed-by: Chris <c@example.com>",
      },
    });
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: {
        value:
          "feat: alpha\n\nSigned-off-by: Alice <a@example.com>\n\nfix: beta\n\nReviewed-by: Chris <c@example.com>\n\nfix: beta",
      },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[0]!);
    flush();
    expect(screen.queryByTestId("restack-reconcile-warning")).toBeNull();
    const beforeCtrl1 = submitted.length;
    fireEvent.click(screen.getByRole("button", { name: "Restack & verify tree" }));
    await vi.waitFor(() => {
      flush();
      expect(submitted).toHaveLength(beforeCtrl1 + 1);
    });
    expect(submitted[beforeCtrl1]).toEqual([
      {
        message: "fix: beta\n\nReviewed-by: Chris <c@example.com>\n\nfix: beta",
        commits: [cB.sha],
      },
      { message: "", commits: [cASigned.sha], preserve_original_message: true },
    ]);

    // Astra 1 two-input with Anna blocks; three-input control with Anna keeps whole edit on BC.
    setCommits([cA, cB, cC]);
    setWsId("ws_r14_anna_2in");
    await vi.waitFor(() => {
      flush();
      expect(screen.getByLabelText("Group 3 commit message")).toBeTruthy();
    });
    fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "feat: alpha\n\nfix: beta\n\nchore: gamma v2\n\nnew body" },
    });
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: {
        value:
          "feat: alpha\n\nfix: beta\n\nReviewed-by: Anna\n\nfix: beta\n\nchore: gamma v2\n\nnew body",
      },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[0]!);
    flush();
    expectReconcileBlocked();

    fireEvent.click(screen.getByRole("button", { name: "Reset 1 per commit" }));
    flush();
    fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "feat: alpha\n\nfix: beta\n\nchore: gamma v2\n\nnew body" },
    });
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: {
        value: "feat: alpha\n\nfix: beta\n\nReviewed-by: Anna\n\nchore: gamma v2\n\nnew body",
      },
    });
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: {
        value:
          "feat: alpha\n\nfix: beta\n\nReviewed-by: Anna\n\nfix: beta\n\nchore: gamma v2\n\nnew body",
      },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[0]!);
    flush();
    expect(screen.queryByTestId("restack-reconcile-warning")).toBeNull();
    const beforeCtrl2 = submitted.length;
    fireEvent.click(screen.getByRole("button", { name: "Restack & verify tree" }));
    await vi.waitFor(() => {
      flush();
      expect(submitted).toHaveLength(beforeCtrl2 + 1);
    });
    expect(submitted[beforeCtrl2]).toEqual([
      {
        message: "fix: beta\n\nReviewed-by: Anna\n\nfix: beta\n\nchore: gamma v2\n\nnew body",
        commits: [cB.sha, cC.sha],
      },
      { message: "", commits: [cA.sha], preserve_original_message: true },
    ]);
  });

  it("never silently misassigns duplicate-B pastes with shared endings, trailers, or punctuation", () => {
    const sets: ReadonlyArray<ReadonlyArray<readonly [string, string]>> = [
      [
        ["A", "feat: alpha"],
        ["B", "fix: beta"],
      ],
      [
        ["A", "feat: alpha."],
        ["B", "fix: beta."],
      ],
      [
        ["A", "feat: alpha\n\nSigned-off-by: Alice <a@example.com>"],
        ["B", "fix: beta"],
      ],
      [
        ["A", "feat: alpha\n\nSigned-off-by: Alice"],
        ["B", "fix: beta\n\nSigned-off-by: Alice"],
      ],
    ];
    const trailers = [
      "",
      "Reviewed-by: Anna",
      "Reviewed-by: Chris <c@example.com>",
      "Reviewed-by: Morgan <m@other.org>",
      "Tested by hand.",
      "Signed-off-by: Alice",
    ];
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
      const [shaA, msgA] = set[0]!;
      const [shaB, msgB] = set[1]!;
      const commits = [shaA, shaB];
      for (const aVariant of [msgA, `${msgA} v2`]) {
        for (const trailer of trailers) {
          const nextMsg = trailer
            ? `${aVariant}\n\n${msgB}\n\n${trailer}\n\n${msgB}`
            : `${aVariant}\n\n${msgB}\n\n${msgB}`;
          const group: RestackDraftGroup = {
            id: "g0",
            commits,
            ...buildAutoGroupState(commits, bySha, {}, []),
          };
          const { manualBlocks } = reconcileEditedGroupManualBlocks(group, nextMsg, bySha, {});
          for (const splitSha of commits) {
            const remaining = commits.filter((s) => s !== splitSha);
            const remAuto = buildAutoGroupState(
              remaining,
              bySha,
              {},
              pruneManualBlocks(manualBlocks, remaining),
            );
            const splitAuto = buildAutoGroupState(
              [splitSha],
              bySha,
              {},
              manualBlocks.filter((b) => b.shas.length === 1 && b.shas[0] === splitSha),
            );
            if (!remAuto.needsReconciliation && !splitAuto.needsReconciliation) {
              wrongSamples.push(
                `${msgA} | ${msgB} | trailer=${JSON.stringify(trailer)} | a=${JSON.stringify(aVariant)} | split=${splitSha}`,
              );
            }
          }
        }
      }
    }
    expect(wrongSamples).toEqual([]);
  });

  it("closes Wave 4 Round-14 collapsed-append, shared-subject-C, four-commit, and two-paste wip restack findings", async () => {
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
    const cC = mk("cccccccccccccccccccccccccccccccccccccccc", "chore: gamma");
    const cCBody = mk(
      "cccccccccccccccccccccccccccccccccccccccc",
      "chore: gamma\n\nSigned-off-by: Carol <c@example.com>",
    );
    const cD = mk("dddddddddddddddddddddddddddddddddddddddd", "docs: delta");
    const cWip1 = mk("1111111111111111111111111111111111111111", "wip\n\nfirst part");
    const cWip2 = mk("2222222222222222222222222222222222222222", "wip\n\nsecond part");
    const cWip3 = mk("3333333333333333333333333333333333333333", "wip\n\nthird part");

    const [commits, setCommits] = createSignal<GitCommitSummary[]>([cA, cB, cC]);
    const [wsId, setWsId] = createSignal("ws_r15_init");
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
        workspaceName="r15"
        defaultBaseRef="main"
        onClose={() => undefined}
        onListCommits={async (id) => ({
          workspace_id: id,
          base_ref: "main",
          base_sha: "0000000000000000000000000000000000000000",
          head_sha: commits()[commits().length - 1]!.sha,
          branch: "feat/r15",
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

    const loadSquashed = async (id: string, list: GitCommitSummary[]) => {
      setCommits(list);
      setWsId(id);
      await vi.waitFor(() => {
        flush();
        expect(screen.getByLabelText(`Group ${list.length} commit message`)).toBeTruthy();
      });
      fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
      flush();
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

    // Astra 1 blocked cases: appending original commit onto collapsed multi-SHA block warns.
    const a1Paste1 =
      "feat: alpha\n\nSigned-off-by: Alice\n\nfix: beta\n\nchore: gamma v2\n\nReviewed-by: Chris";
    await loadSquashed("ws_r15_a1_2in", [cA, cB, cC]);
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: a1Paste1 },
    });
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: `${a1Paste1}\n\nchore: gamma` },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[2]!);
    flush();
    expectReconcileBlocked();

    // Same second input typed character by character.
    await loadSquashed("ws_r15_a1_typed", [cA, cB, cC]);
    const taTyped = screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement;
    fireEvent.input(taTyped, { target: { value: a1Paste1 } });
    flush();
    let cur = a1Paste1;
    for (const ch of "\n\nchore: gamma") {
      cur += ch;
      fireEvent.input(taTyped, { target: { value: cur } });
      flush();
    }
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[2]!);
    flush();
    expectReconcileBlocked();

    const a1BlockedSeqs: ReadonlyArray<readonly [string, GitCommitSummary[], string[], number]> = [
      [
        "pa_no_chris",
        [cA, cB, cC],
        [
          "feat: alpha\n\npa\n\nfix: beta\n\nchore: gamma v2",
          "feat: alpha\n\npa\n\nfix: beta\n\nchore: gamma v2\n\nchore: gamma",
        ],
        2,
      ],
      [
        "new_gamma",
        [cA, cB, cC],
        [
          "feat: alpha\n\nSigned-off-by: Alice\n\nfix: beta\n\nchore: new gamma\n\nReviewed-by: Chris",
          "feat: alpha\n\nSigned-off-by: Alice\n\nfix: beta\n\nchore: new gamma\n\nReviewed-by: Chris\n\nchore: gamma",
        ],
        2,
      ],
      [
        "c_body",
        [cA, cB, cCBody],
        [
          "feat: alpha\n\nSigned-off-by: Alice\n\nfix: beta\n\nchore: gamma v2\n\nSigned-off-by: Carol <c@example.com>\n\nReviewed-by: Chris",
          `feat: alpha\n\nSigned-off-by: Alice\n\nfix: beta\n\nchore: gamma v2\n\nSigned-off-by: Carol <c@example.com>\n\nReviewed-by: Chris\n\n${cCBody.message}`,
        ],
        2,
      ],
      [
        "mutated_prefix",
        [cA, cB, cC],
        [
          a1Paste1,
          "feat: alpha\n\nSigned-off-by: Alicia\n\nfix: beta\n\nchore: gamma v2\n\nReviewed-by: Chris\n\nchore: gamma",
        ],
        2,
      ],
      [
        "two_commit_append",
        [cA, cB],
        ["feat: alpha v2\n\nfix: beta v2", "feat: alpha v2\n\nfix: beta v2\n\nfix: beta"],
        1,
      ],
    ];
    for (const [label, list, inputs, splitIdx] of a1BlockedSeqs) {
      await loadSquashed(`ws_r15_a1_${label}`, list);
      const ta = screen.getByLabelText("Group 1 commit message") as HTMLTextAreaElement;
      for (const inp of inputs) {
        fireEvent.input(ta, { target: { value: inp } });
        flush();
      }
      fireEvent.click(screen.getAllByRole("button", { name: "Split" })[splitIdx]!);
      flush();
      expectReconcileBlocked();
    }

    // Astra 1 control 1: 4 separate inputs keep Alice on AB and amendment + Chris + copy on C.
    await loadSquashed("ws_r15_a1_4in_ctrl", [cA, cB, cC]);
    for (const inp of [
      "feat: alpha\n\nSigned-off-by: Alice\n\nfix: beta\n\nchore: gamma",
      "feat: alpha\n\nSigned-off-by: Alice\n\nfix: beta\n\nchore: gamma v2",
      "feat: alpha\n\nSigned-off-by: Alice\n\nfix: beta\n\nchore: gamma v2\n\nReviewed-by: Chris",
      "feat: alpha\n\nSigned-off-by: Alice\n\nfix: beta\n\nchore: gamma v2\n\nReviewed-by: Chris\n\nchore: gamma",
    ]) {
      fireEvent.input(screen.getByLabelText("Group 1 commit message"), { target: { value: inp } });
      flush();
    }
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[2]!);
    flush();
    await submitAndExpect([
      { message: "feat: alpha\n\nSigned-off-by: Alice\n\nfix: beta", commits: [cA.sha, cB.sha] },
      { message: "chore: gamma v2\n\nReviewed-by: Chris\n\nchore: gamma", commits: [cC.sha] },
    ]);

    // Astra 1 control 2: keeping C's subject unchanged in the first input preserves boundary.
    await loadSquashed("ws_r15_a1_keep_c_ctrl", [cA, cB, cC]);
    const keepC1 =
      "feat: alpha\n\nSigned-off-by: Alice\n\nfix: beta\n\nchore: gamma\n\nReviewed-by: Chris";
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), { target: { value: keepC1 } });
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: `${keepC1}\n\nchore: gamma` },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[2]!);
    flush();
    await submitAndExpect([
      { message: "feat: alpha\n\nSigned-off-by: Alice\n\nfix: beta", commits: [cA.sha, cB.sha] },
      { message: "chore: gamma\n\nReviewed-by: Chris\n\nchore: gamma", commits: [cC.sha] },
    ]);

    // Astra 1 control 3: genuine full undo of collapsed 3-commit block restores all originals.
    await loadSquashed("ws_r15_full_undo_orig", [cA, cB, cC]);
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: a1Paste1 },
    });
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "feat: alpha\n\nfix: beta\n\nchore: gamma" },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[2]!);
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
    flush();
    await submitAndExpect([
      { message: "", commits: [cA.sha], preserve_original_message: true },
      { message: "", commits: [cB.sha], preserve_original_message: true },
      { message: "", commits: [cC.sha], preserve_original_message: true },
    ]);

    // Astra 1 control 4: genuine full undo to commitEdits baseline keeps A's edit and preserves B.
    setCommits([cA, cB]);
    setWsId("ws_r15_full_undo_edits");
    await vi.waitFor(() => {
      flush();
      expect(screen.getByLabelText("Group 2 commit message")).toBeTruthy();
    });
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

    // Astra 2 blocked cases: B's own `wip` subject must not satisfy C's `wip` evidence.
    const a2Paste =
      "feat: alpha\n\nfix: beta v2\n\nfirst part\n\nchore: new gamma\n\nsecond part\n\nReviewed-by: Chris\n\nwip\n\nfirst part";
    const a2NoChris =
      "feat: alpha\n\nfix: beta v2\n\nfirst part\n\nchore: new gamma\n\nsecond part\n\nwip\n\nfirst part";
    for (const [label, paste] of [
      ["with_chris", a2Paste],
      ["no_chris", a2NoChris],
    ] as const) {
      await loadSquashed(`ws_r15_a2_${label}`, [cA, cWip1, cWip2]);
      fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
        target: { value: paste },
      });
      flush();
      fireEvent.click(screen.getAllByRole("button", { name: "Split" })[0]!);
      flush();
      expectReconcileBlocked();
    }

    // Astra 2 control: 3 separate inputs preserve A and keep all edits on BC.
    await loadSquashed("ws_r15_a2_3in_ctrl", [cA, cWip1, cWip2]);
    for (const inp of [
      "feat: alpha\n\nfix: beta v2\n\nfirst part\n\nwip\n\nsecond part",
      "feat: alpha\n\nfix: beta v2\n\nfirst part\n\nchore: new gamma\n\nsecond part\n\nReviewed-by: Chris",
      a2Paste,
    ]) {
      fireEvent.input(screen.getByLabelText("Group 1 commit message"), { target: { value: inp } });
      flush();
    }
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[0]!);
    flush();
    await submitAndExpect([
      {
        message:
          "fix: beta v2\n\nfirst part\n\nchore: new gamma\n\nsecond part\n\nReviewed-by: Chris\n\nwip\n\nfirst part",
        commits: [cWip1.sha, cWip2.sha],
      },
      { message: "", commits: [cA.sha], preserve_original_message: true },
    ]);

    // Ordinary pa + pb + C + Chris control.
    await loadSquashed("ws_r15_pabc_ctrl", [cA, cB, cC]);
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: {
        value: "feat: alpha\n\npa\n\nfix: beta\n\npb\n\nchore: gamma\n\nReviewed-by: Chris",
      },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[2]!);
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
    flush();
    await submitAndExpect([
      { message: "feat: alpha\n\npa", commits: [cA.sha] },
      { message: "fix: beta\n\npb", commits: [cB.sha] },
      { message: "chore: gamma\n\nReviewed-by: Chris", commits: [cC.sha] },
    ]);

    // Opus NB2: 4-commit reordered paste and 4-commit shared `wip` paste warn on split A.
    await loadSquashed("ws_r15_nb2_4c", [cA, cB, cC, cD]);
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: {
        value: "feat: alpha\n\nfix: beta v2\n\ndocs: new delta\n\nfix: beta\n\nchore: gamma",
      },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[0]!);
    flush();
    expectReconcileBlocked();

    await loadSquashed("ws_r15_nb2_4wip", [cA, cWip1, cWip2, cWip3]);
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: {
        value:
          "feat: alpha\n\nfix: beta v2\n\ndocs: new delta\n\nthird part\n\nwip\n\nfirst part\n\nwip\n\nsecond part",
      },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[0]!);
    flush();
    expectReconcileBlocked();

    // 4-commit normal control keeps pa on A and everything else on BCD.
    await loadSquashed("ws_r15_nb2_4c_ctrl", [cA, cB, cC, cD]);
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: {
        value: "feat: alpha\n\npa\n\nfix: beta\n\npb\n\nchore: gamma\n\ndocs: delta\n\npd",
      },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[0]!);
    flush();
    await submitAndExpect([
      {
        message: "fix: beta\n\npb\n\nchore: gamma\n\ndocs: delta\n\npd",
        commits: [cB.sha, cC.sha, cD.sha],
      },
      { message: "feat: alpha\n\npa", commits: [cA.sha] },
    ]);

    // Opus NB3: two-paste ws_r11_3 sequence (paste competing `wip`, then append `pb`) warns.
    await loadSquashed("ws_r15_nb3_twopaste", [cA, cWip2]);
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "feat: alpha\n\nwip\n\nfirst part\n\nwip\n\nsecond part" },
    });
    flush();
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: { value: "feat: alpha\n\nwip\n\nfirst part\n\nwip\n\nsecond part\n\npb" },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[1]!);
    flush();
    expectReconcileBlocked();
  });

  it("never silently misassigns appended or prepended commit copies after multi-commit pastes", () => {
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
      const gen = (cur: Array<(typeof ops)[number]>) => {
        if (cur.length === set.length) {
          combos.push(cur);
          return;
        }
        for (const op of ops) {
          gen([...cur, op]);
        }
      };
      gen([]);

      const firstOrig = set[0]![1];
      const lastOrig = set[set.length - 1]![1];
      for (const combo of combos) {
        const expected = set.map(([, msg], i) => applyEdit(msg, combo[i]!));
        const joined = expected.join("\n\n");
        let group: RestackDraftGroup = {
          id: "g0",
          commits: [...commits],
          ...buildAutoGroupState(commits, bySha, {}, []),
        };
        group = applyInput(group, joined, bySha);

        const extensions: ReadonlyArray<readonly [string, string, string[]]> = [
          [
            "appendLast",
            `${joined}\n\n${lastOrig}`,
            expected.map((m, i) => (i === set.length - 1 ? `${m}\n\n${lastOrig}` : m)),
          ],
          [
            "prependFirst",
            `${firstOrig}\n\n${joined}`,
            expected.map((m, i) => (i === 0 ? `${firstOrig}\n\n${m}` : m)),
          ],
        ];
        for (const [dir, nextMsg, expMsgs] of extensions) {
          const g2 = applyInput(group, nextMsg, bySha);
          for (let splitIdx = 0; splitIdx < set.length; splitIdx += 1) {
            const splitSha = commits[splitIdx]!;
            const remaining = commits.filter((_, i) => i !== splitIdx);
            const remAuto = buildAutoGroupState(
              remaining,
              bySha,
              {},
              pruneManualBlocks(g2.manualBlocks, remaining),
            );
            const splitAuto = buildAutoGroupState(
              [splitSha],
              bySha,
              {},
              (g2.manualBlocks ?? []).filter((b) => b.shas.length === 1 && b.shas[0] === splitSha),
            );
            if (remAuto.needsReconciliation || splitAuto.needsReconciliation) {
              continue;
            }
            const expRem = expMsgs.filter((_, i) => i !== splitIdx).join("\n\n");
            const expSplit = expMsgs[splitIdx]!;
            if (remAuto.message !== expRem || splitAuto.message !== expSplit) {
              wrongSamples.push(
                `${dir} [${combo.join(",")}] split=${splitIdx} got=(${JSON.stringify(remAuto.message)}, ${JSON.stringify(splitAuto.message)}) exp=(${JSON.stringify(expRem)}, ${JSON.stringify(expSplit)})`,
              );
            }
          }
        }
      }
    }
    expect(wrongSamples).toEqual([]);
  });

  it("closes Wave 4 Round-15 body-line subject collision and rollback reconciliation findings", async () => {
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
    const cCPrep = mk(
      "cccccccccccccccccccccccccccccccccccccccc",
      "chore: gamma\n\nPrepares for:\ndocs: delta",
    );
    const cDBody = mk("dddddddddddddddddddddddddddddddddddddddd", "docs: delta\n\ndelta body");
    const cDWipSubj = mk("dddddddddddddddddddddddddddddddddddddddd", "wip");
    const cWip1 = mk("1111111111111111111111111111111111111111", "wip\n\nfirst part");
    const cWip2 = mk("2222222222222222222222222222222222222222", "wip\n\nsecond part");
    const cWip2Extra = mk(
      "2222222222222222222222222222222222222222",
      "wip\n\nsecond part\n\nSupported states:\nready\nwip\ndone",
    );
    const cWip3 = mk("3333333333333333333333333333333333333333", "wip\n\nthird part");

    const [commits, setCommits] = createSignal<GitCommitSummary[]>([cA, cB, cCStates, cWip3]);
    const [wsId, setWsId] = createSignal("ws_r16_init");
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
        workspaceName="r16"
        defaultBaseRef="main"
        onClose={() => undefined}
        onListCommits={async (id) => ({
          workspace_id: id,
          base_ref: "main",
          base_sha: "0000000000000000000000000000000000000000",
          head_sha: commits()[commits().length - 1]!.sha,
          branch: "feat/r16",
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

    const loadSquashed = async (id: string, list: GitCommitSummary[]) => {
      setCommits(list);
      setWsId(id);
      await vi.waitFor(() => {
        flush();
        expect(screen.getByLabelText(`Group ${list.length} commit message`)).toBeTruthy();
      });
      fireEvent.click(screen.getByRole("button", { name: "Squash all into 1 group" }));
      flush();
    };

    const p4States =
      "feat: alpha\n\ndocs: new delta\n\nthird part\n\nReviewed-by: Chris\n\nfix: beta\n\nchore: gamma\n\nSupported states:\nready\nwip\ndone";
    const blockedCases: ReadonlyArray<readonly [string, GitCommitSummary[], string]> = [
      ["4c_unchanged_states", [cA, cB, cCStates, cWip3], p4States],
      ["4c_open_to_wip", [cA, cB, cCStatesOpen, cWip3], p4States],
      ["4c_subject_only_d", [cA, cB, cCStates, cDWipSubj], p4States],
      [
        "4c_blank_line_before_wip",
        [cA, cB, cCStatesBlank, cWip3],
        "feat: alpha\n\ndocs: new delta\n\nthird part\n\nReviewed-by: Chris\n\nfix: beta\n\nchore: gamma\n\nSupported states:\nready\n\nwip\n\ndone",
      ],
      [
        "4c_indented_wip",
        [cA, cB, cCStatesIndent, cWip3],
        "feat: alpha\n\ndocs: new delta\n\nthird part\n\nReviewed-by: Chris\n\nfix: beta\n\nchore: gamma\n\nSupported states:\nready\n  wip  \ndone",
      ],
      [
        "4c_all_wip_extra_c",
        [cA, cWip1, cWip2Extra, cWip3],
        "feat: alpha\n\ndocs: new delta\n\nthird part\n\nReviewed-by: Chris\n\nwip\n\nfirst part\n\nwip\n\nsecond part\n\nSupported states:\nready\nwip\ndone",
      ],
      [
        "3c_astra2_b_cont",
        [cA, cWip1, cWip2],
        "feat: alpha\n\nfix: beta v2\n\nfirst part\n\nchore: new gamma\n\nsecond part\n\nReviewed-by: Chris\n\nwip\n\nfirst part\nSupported states:\nready\nwip\ndone",
      ],
      [
        "3c_astra2_b_blank_cont",
        [cA, cWip1, cWip2],
        "feat: alpha\n\nfix: beta v2\n\nfirst part\n\nchore: new gamma\n\nsecond part\n\nReviewed-by: Chris\n\nwip\n\nfirst part\n\nSupported states:\nready\nwip\ndone",
      ],
      [
        "opus_nb1_prepares_for",
        [cA, cB, cCPrep, cDBody],
        "feat: alpha\n\nfix: beta v2\n\ndocs: new delta\n\ndelta body\n\nfix: beta\n\nchore: gamma\n\nPrepares for:\ndocs: delta",
      ],
    ];
    for (const [label, list, paste] of blockedCases) {
      await loadSquashed(`ws_r16_${label}`, list);
      fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
        target: { value: paste },
      });
      flush();
      fireEvent.click(screen.getAllByRole("button", { name: "Split" })[0]!);
      flush();
      expect(screen.getByTestId("restack-reconcile-warning")).toBeTruthy();
      expect(
        (screen.getByRole("button", { name: "Restack & verify tree" }) as HTMLButtonElement)
          .disabled,
      ).toBe(true);
    }

    // In-place 4-commit control keeps pa on A, pb + unchanged C on BC, and pd on D.
    await loadSquashed("ws_r16_inplace_ctrl", [cA, cB, cCStates, cWip3]);
    fireEvent.input(screen.getByLabelText("Group 1 commit message"), {
      target: {
        value:
          "feat: alpha\n\npa\n\nfix: beta\n\npb\n\nchore: gamma\n\nSupported states:\nready\nwip\ndone\n\nwip\n\nthird part\n\npd",
      },
    });
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[3]!);
    flush();
    fireEvent.click(screen.getAllByRole("button", { name: "Split" })[0]!);
    flush();
    expect(screen.queryByTestId("restack-reconcile-warning")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Restack & verify tree" }));
    await vi.waitFor(() => {
      flush();
      expect(submitted).toHaveLength(1);
    });
    expect(submitted[0]).toEqual([
      {
        message: "fix: beta\n\npb\n\nchore: gamma\n\nSupported states:\nready\nwip\ndone",
        commits: [cB.sha, cCStates.sha],
      },
      { message: "feat: alpha\n\npa", commits: [cA.sha] },
      { message: "wip\n\nthird part\n\npd", commits: [cWip3.sha] },
    ]);

    // 100-commit single paste preserves exact edits for commit 50 and remaining 99 commits.
    const c100 = Array.from({ length: 100 }, (_, i) => {
      const idx = String(i).padStart(3, "0");
      return mk(`${idx.padStart(40, "0")}`, `fix: case ${idx}`);
    });
    const bySha100 = new Map(c100.map((c) => [c.sha, c]));
    const shas100 = c100.map((c) => c.sha);
    const edited100 = c100.map((c) => `${c.message}\n\nReviewed-by: Alice`);
    const group100: RestackDraftGroup = {
      id: "g0",
      commits: [...shas100],
      ...buildAutoGroupState(shas100, bySha100, {}, []),
    };
    const { manualBlocks } = reconcileEditedGroupManualBlocks(
      group100,
      edited100.join("\n\n"),
      bySha100,
      {},
    );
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
    expect(remAuto100.needsReconciliation).toBe(false);
    expect(splitAuto100.needsReconciliation).toBe(false);
    expect(splitAuto100.message).toBe("fix: case 050\n\nReviewed-by: Alice");
    expect(remAuto100.message).toBe(edited100.filter((_, i) => i !== 50).join("\n\n"));
  });
});
