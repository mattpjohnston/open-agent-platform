import { cleanup, fireEvent, render, screen } from "@solidjs/testing-library";
import { flush } from "solid-js";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "../src/App";
import { CommandPalette } from "../src/components/CommandPalette";
import { GuidanceInspectorModal } from "../src/components/GuidanceInspectorModal";
import { RestackModal } from "../src/components/RestackModal";
import { SessionImportModal } from "../src/components/SessionImportModal";
import { SessionInspectorModal } from "../src/components/SessionInspectorModal";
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
import { OapConnection, type WebSocketLike } from "../src/runtime/connection";
import {
  MAX_SESSION_IMPORT_BYTES,
  parseGuidanceInspection,
  parseSearchSnippetSegments,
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
        author_name: "A",
        authored_at_iso: "",
      },
      {
        sha: "bbb2222",
        short_sha: "bbb2222",
        subject: "c2",
        author_name: "B",
        authored_at_iso: "",
      },
    ];
    expect(
      validateRestackDraft(commits, [
        { id: "g1", message: "squash", commits: ["aaa1111", "bbb2222"] },
      ]).valid,
    ).toBe(true);
    expect(
      validateRestackDraft(commits, [{ id: "g1", message: "", commits: ["aaa1111", "bbb2222"] }])
        .valid,
    ).toBe(false);
    expect(
      validateRestackDraft(commits, [{ id: "g1", message: "only one", commits: ["aaa1111"] }])
        .valid,
    ).toBe(false);
    expect(
      validateRestackDraft(commits, [
        { id: "g1", message: "a", commits: ["aaa1111", "aaa1111"] },
        { id: "g2", message: "b", commits: ["bbb2222"] },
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
    expect(opened).toEqual([]);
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
          author_name: "Alice",
          authored_at_iso: "",
        },
        {
          sha: "2222222222222222222222222222222222222222",
          short_sha: "2222222",
          subject: "second",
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
          message: "first",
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
