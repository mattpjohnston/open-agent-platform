import { createRoot, flush } from "solid-js";
import { afterEach, describe, expect, it, vi } from "vitest";
import type {
  ClientFrame,
  DiffGetResult,
  Project,
  ServerFrame,
  Thread,
  ThreadId,
  Workspace,
  WorkspaceId,
} from "../src/generated/protocol";
import {
  EMPTY_DIFF_STATE,
  applySelectionDiffSync,
  buildPaletteItems,
  createCockpitActions,
  readSelectionDiffInput,
  updatePtySessionMap,
  wakeDueThreads,
  type PtySessionMap,
  type PtySessionState,
  type ScopedDiffState,
} from "../src/runtime/actions";
import { OapConnection, type WebSocketLike } from "../src/runtime/connection";
import { ComposerDraftStore } from "../src/runtime/drafts";
import { readPersistedPtyMap, writePersistedPtyMap } from "../src/runtime/ptyStorage";
import { createCockpitStore } from "../src/runtime/store";

class FakeWebSocket implements WebSocketLike {
  readyState = 0;
  readonly sent: ClientFrame[] = [];
  closed = false;
  onopen: ((ev: Event) => void) | null = null;
  onmessage: ((ev: MessageEvent) => void) | null = null;
  onclose: ((ev: CloseEvent) => void) | null = null;
  onerror: ((ev: Event) => void) | null = null;

  send(data: string): void {
    this.sent.push(JSON.parse(data) as ClientFrame);
  }

  close(): void {
    this.closed = true;
    this.readyState = 3;
  }

  emitOpen(): void {
    this.readyState = 1;
    this.onopen?.(new Event("open"));
  }

  emitServerFrame(frame: ServerFrame): void {
    this.onmessage?.(new MessageEvent("message", { data: JSON.stringify(frame) }));
  }

  emitClose(code = 1006): void {
    this.readyState = 3;
    this.onclose?.(new CloseEvent("close", { code }));
  }
}

const PROJECT: Project = {
  id: "proj_1",
  name: "oap",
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
  kind: "git_worktree",
  trust_mode: "native_local",
  path: "/repos/oap",
  branch: "feat/v2",
  archived: false,
  created_at_ms: 1000,
  updated_at_ms: 1000,
};

function makeThread(id: string, overrides?: Partial<Thread>): Thread {
  return {
    id,
    project_id: "proj_1",
    workspace_id: "ws_1",
    title: `Thread ${id}`,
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

function makeDiff(threadId: ThreadId, paths: readonly string[]): DiffGetResult {
  return {
    thread_id: threadId,
    workspace_id: "ws_1",
    scope: "turn",
    base_ref: "HEAD~1",
    head_ref: "HEAD",
    diff_sha256: "1".repeat(64),
    excluded_base_drift_files: [],
    truncated: false,
    files: paths.map((path) => ({
      path,
      status: "modified",
      insertions: 1,
      deletions: 0,
      patch: "@@ -1,1 +1,2 @@\n+line",
      hunks: [],
    })),
  };
}

function setupHarness(options?: { readonly url?: string; readonly threads?: Thread[] }) {
  const sockets: FakeWebSocket[] = [];
  let selectedThreadId: ThreadId | null = null;
  let diffState: ScopedDiffState = EMPTY_DIFF_STATE;
  let ptyMap: PtySessionMap = {};
  let busyGit: string | null = null;
  let redirectNotice: string | null = null;
  let drawerOpenedCount = 0;

  const ctx = createRoot((dispose) => {
    const store = createCockpitStore();
    const drafts = new ComposerDraftStore();
    const connection = new OapConnection({
      url: options?.url ?? "ws://127.0.0.1:47319/ws",
      socketFactory: () => {
        const ws = new FakeWebSocket();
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

    const actions = createCockpitActions({
      store,
      connection,
      drafts,
      getSelectedThreadId: () => selectedThreadId,
      getDiffScope: () => "turn",
      getDiffState: () => diffState,
      getPtyForWorkspace: (wsId: WorkspaceId) => ptyMap[wsId],
      onDiffState: (next) => {
        diffState = next;
      },
      onTranscriptLoading: () => undefined,
      onRedirectNotice: (notice) => {
        redirectNotice = notice;
      },
      onBusyGitAction: (action) => {
        busyGit = action;
      },
      onPtySessionChanged: (wsId, session) => {
        ptyMap = updatePtySessionMap(ptyMap, wsId, session);
      },
      onThreadSelected: (tid) => {
        selectedThreadId = tid;
      },
      onOpenPtyDrawer: () => {
        drawerOpenedCount += 1;
      },
    });

    return { store, drafts, connection, actions, dispose };
  });

  ctx.connection.connect();
  const ws = sockets[0]!;
  ws.emitOpen();
  ws.emitServerFrame({
    type: "connected",
    version: "2.0.0",
    event_log_id: "log_act",
    latest_seq: 1,
    server_time_ms: 1000,
  });
  ctx.store.applySnapshot({
    type: "snapshot",
    event_log_id: "log_act",
    latest_seq: 1,
    projects: [PROJECT],
    workspaces: [WORKSPACE],
    threads: options?.threads ?? [makeThread("thr_1")],
    approvals: [],
  });
  flush();

  const findRpcs = (method: string, socket = sockets[sockets.length - 1]!) =>
    socket.sent.filter(
      (f): f is Extract<ClientFrame, { type: "rpc" }> => f.type === "rpc" && f.method === method,
    );

  return {
    ...ctx,
    sockets,
    currentSocket: () => sockets[sockets.length - 1]!,
    findRpcs,
    getSelectedThreadId: () => selectedThreadId,
    setSelectedThreadId: (tid: ThreadId | null) => {
      selectedThreadId = tid;
    },
    getDiffState: () => diffState,
    setDiffState: (next: ScopedDiffState) => {
      diffState = next;
    },
    getPtyMap: () => ptyMap,
    getBusyGit: () => busyGit,
    getRedirectNotice: () => redirectNotice,
    getDrawerOpenedCount: () => drawerOpenedCount,
    cleanup: () => {
      ctx.connection.dispose();
      ctx.drafts.dispose();
      ctx.dispose();
    },
  };
}

async function flushMicrotasks(): Promise<void> {
  await Promise.resolve();
  await Promise.resolve();
  await Promise.resolve();
}

afterEach(() => {
  window.localStorage.clear();
  window.sessionStorage.clear();
});

describe("createCockpitActions P0/P1/P2 regressions", () => {
  it("never hardcodes stage_all: true, supports explicit paths/stageAll, catches errors, and emits commit/PR receipts (P0-06)", async () => {
    const h = setupHarness();
    try {
      h.actions.selectThread("thr_1");
      h.setDiffState({
        ...h.getDiffState(),
        data: makeDiff("thr_1", ["src/a.ts", "src/b.ts"]),
        loading: false,
        stale: false,
        error: null,
      });

      // Default stageAll: false with empty explicit paths uses visible diff paths (NEVER stage_all: true).
      const commitPromise = h.actions.commit("thr_1", {
        message: "feat: scoped commit",
        stageAll: false,
        paths: [],
        push: true,
        expectedDiffSha256: "1".repeat(64),
      });
      const commitRpc = h.findRpcs("git.commit").at(-1)!;
      expect(commitRpc.params).toMatchObject({
        expected_diff_sha256: "1".repeat(64),
        workspace_id: "ws_1",
        thread_id: "thr_1",
        message: "feat: scoped commit",
        stage_all: false,
        paths: ["src/a.ts", "src/b.ts"],
        push: true,
      });
      expect(h.getBusyGit()).toBe("commit");

      h.currentSocket().emitServerFrame({
        type: "rpc_result",
        id: commitRpc.id,
        result: {
          workspace_id: "ws_1",
          branch: "feat/v2",
          commit_sha: "1234567890abcdef",
          pushed: true,
          remote_ref: "origin/feat/v2",
        },
      });
      expect(await commitPromise).toBe(true);
      expect(h.getBusyGit()).toBeNull();
      expect(h.actions.threadNotice("thr_1")).toEqual({
        kind: "info",
        source: "git",
        text: "Committed 1234567 on feat/v2 and pushed to origin/feat/v2.",
      });

      // Empty diff + stageAll: false fails closed without sending git.commit.
      h.setDiffState({
        ...h.getDiffState(),
        data: makeDiff("thr_1", []),
        loading: false,
        stale: false,
        error: null,
      });
      const countBeforeEmpty = h.findRpcs("git.commit").length;
      expect(
        await h.actions.commit("thr_1", {
          message: "should not stage all",
          stageAll: false,
          paths: [],
          push: false,
          expectedDiffSha256: "1".repeat(64),
        }),
      ).toBe(false);
      expect(h.findRpcs("git.commit")).toHaveLength(countBeforeEmpty);
      expect(h.actions.threadNotice("thr_1")?.kind).toBe("warn");

      // Explicit stageAll: true sends stage_all: true and catches RPC error cleanly into per-thread notice.
      h.setDiffState({
        ...h.getDiffState(),
        data: {
          ...makeDiff("thr_1", ["src/a.ts"]),
          scope: "uncommitted",
          diff_sha256: "2".repeat(64),
        },
      });
      const failCommit = h.actions.commit("thr_1", {
        message: "feat: all changes",
        stageAll: true,
        paths: [],
        push: true,
        expectedDiffSha256: "2".repeat(64),
      });
      const failRpc = h.findRpcs("git.commit").at(-1)!;
      expect((failRpc.params as { stage_all?: boolean }).stage_all).toBe(true);
      h.currentSocket().emitServerFrame({
        type: "rpc_error",
        id: failRpc.id,
        code: "conflict",
        message: "Commit created locally (deadbee), but push failed: remote rejected",
      });
      expect(await failCommit).toBe(false);
      expect(h.actions.threadNotice("thr_1")).toEqual({
        kind: "error",
        source: "git",
        text: "Commit created locally (deadbee), but push failed: remote rejected",
      });

      // openPr records PR receipt and catches failures cleanly.
      const prPromise = h.actions.openPr("thr_1", {
        title: "Add safe commit scope",
        body: "Details",
      });
      const prRpc = h.findRpcs("git.open_pr").at(-1)!;
      h.currentSocket().emitServerFrame({
        type: "rpc_result",
        id: prRpc.id,
        result: {
          workspace_id: "ws_1",
          branch: "feat/v2",
          base_branch: "main",
          pr_number: 99,
          pr_url: "https://github.com/org/repo/pull/99",
          draft: false,
        },
      });
      expect(await prPromise).toBe(true);
      expect(h.actions.threadNotice("thr_1")).toEqual({
        kind: "info",
        source: "git",
        text: "Opened PR #99 (feat/v2 -> main): https://github.com/org/repo/pull/99",
      });
    } finally {
      h.cleanup();
    }
  });

  it("never sends git.commit without the reviewed hash, or Stage all with another diff's hash (P0-2, N6)", async () => {
    const h = setupHarness();
    try {
      h.actions.selectThread("thr_1");
      h.setDiffState({
        ...h.getDiffState(),
        data: makeDiff("thr_1", ["src/a.ts"]),
        loading: false,
        stale: false,
        error: null,
      });
      const base = { message: "feat: x", stageAll: false, paths: ["src/a.ts"], push: false };
      for (const expectedDiffSha256 of [undefined, "", "  ", "oops", "9".repeat(64)]) {
        expect(await h.actions.commit("thr_1", { ...base, expectedDiffSha256 })).toBe(false);
        expect(h.actions.threadNotice("thr_1")).toMatchObject({ kind: "warn", source: "git" });
      }
      expect(
        await h.actions.commit("thr_1", {
          ...base,
          stageAll: true,
          expectedDiffSha256: "1".repeat(64),
        }),
      ).toBe(false);
      expect(h.actions.threadNotice("thr_1")?.text).toContain("Uncommitted diff");

      // Without a displayed diff there is nothing the hash could have been reviewed against.
      h.setDiffState({ ...h.getDiffState(), data: null });
      expect(await h.actions.commit("thr_1", { ...base, expectedDiffSha256: "1".repeat(64) })).toBe(
        false,
      );
      expect(h.findRpcs("git.commit")).toHaveLength(0);
    } finally {
      h.cleanup();
    }
  });

  it("asks the host where HEAD and the branch base are, and leaves failures unknown (N5, N16)", async () => {
    const h = setupHarness({ threads: [makeThread("thr_1", { latest_turn_id: "trn_1" })] });
    const settle = async () => {
      for (let i = 0; i < 5; i += 1) {
        await flushMicrotasks();
      }
      flush();
    };
    try {
      h.actions.selectThread("thr_1");
      const turnRpc = h.findRpcs("diff.get").at(-1)!;
      h.currentSocket().emitServerFrame({
        type: "rpc_result",
        id: turnRpc.id,
        result: { ...makeDiff("thr_1", ["src/a.ts"]), turn_id: "trn_1" },
      });
      await settle();
      expect(h.getDiffState().data).not.toBeNull();
      expect(h.getDiffState().gitBase).toBeUndefined();

      const lookups = h
        .findRpcs("diff.get")
        .filter((rpc) => (rpc.params as { include_patch?: boolean }).include_patch === false);
      expect(lookups.map((rpc) => (rpc.params as { scope: string }).scope)).toEqual([
        "uncommitted",
        "branch",
      ]);
      h.currentSocket().emitServerFrame({
        type: "rpc_result",
        id: lookups[0]!.id,
        result: {
          ...makeDiff("thr_1", ["src/a.ts"]),
          scope: "uncommitted",
          base_ref: "head_sha",
        },
      });
      h.currentSocket().emitServerFrame({
        type: "rpc_error",
        id: lookups[1]!.id,
        code: "internal_error",
        message: "no merge base",
      });
      await settle();
      expect(h.getDiffState().gitBase).toEqual({
        headRef: "head_sha",
        branchBaseRef: undefined,
        hasUncommittedChanges: true,
      });
      expect(h.getDiffState().data?.scope).toBe("turn");
      expect(h.getDiffState().error).toBeNull();
    } finally {
      h.cleanup();
    }
  });

  it("uses pending interactionMode immediately so rapid Build -> Plan + Enter sends Plan (P0-07)", async () => {
    const h = setupHarness();
    try {
      h.actions.selectThread("thr_1");
      h.drafts.patch("thr_1", { text: "Inspect architecture safely" }, true);

      // Switch Build -> Plan, do NOT resolve thread.set_triage yet!
      const modePromise = h.actions.setInteractionMode("thr_1", "plan");
      expect(h.actions.getEffectiveInteractionMode("thr_1")).toBe("plan");

      // Immediately hit Enter while thread.interaction_mode on server snapshot is still "build"!
      const sendPromise = h.actions.sendPrompt(h.drafts.get("thr_1"));
      const sendRpc = h.findRpcs("thread.send").at(-1)!;
      expect((sendRpc.params as { interaction_mode?: string }).interaction_mode).toBe("plan");

      const triageRpc = h.findRpcs("thread.set_triage").at(-1)!;
      h.currentSocket().emitServerFrame({
        type: "rpc_result",
        id: triageRpc.id,
        result: { thread: makeThread("thr_1", { interaction_mode: "plan" }) },
      });
      h.currentSocket().emitServerFrame({
        type: "rpc_result",
        id: sendRpc.id,
        result: { thread_id: "thr_1", turn_id: "trn_2", disposition: "started" },
      });
      expect(await modePromise).toBe(true);
      await sendPromise;
      flush();
      expect(h.drafts.get("thr_1").text).toBe("");
      expect(h.store.state.pendingInteractionMode["thr_1"]).toBeUndefined();
    } finally {
      h.cleanup();
    }
  });

  it("surfaces offline, conflict, and uncertain transport send errors per thread and deduplicates rapid Enter (P0-05, P1-02, P1-14, P1-15)", async () => {
    const h = setupHarness({
      url: "wss://oap.example.com/ws",
      threads: [makeThread("thr_1"), makeThread("thr_2")],
    });
    try {
      h.actions.selectThread("thr_1");
      h.drafts.patch("thr_1", { text: "First prompt" }, true);

      // Duplicate Enter while first thread.send is in flight sends only ONE RPC (P1-14).
      const send1 = h.actions.sendPrompt(h.drafts.get("thr_1"));
      await h.actions.sendPrompt(h.drafts.get("thr_1"));
      expect(h.findRpcs("thread.send")).toHaveLength(1);

      // Switch to thr_2 before thr_1's send rejects with conflict -> error stays scoped to thr_1 (P1-15)!
      h.actions.selectThread("thr_2");
      const firstSendRpc = h.findRpcs("thread.send")[0]!;
      h.currentSocket().emitServerFrame({
        type: "rpc_error",
        id: firstSendRpc.id,
        code: "conflict",
        message: "turn-end checkpoint barrier is still pending",
      });
      await send1;
      expect(h.actions.threadNotice("thr_1")).toEqual({
        kind: "warn",
        text: "turn-end checkpoint barrier is still pending",
      });
      expect(h.actions.threadNotice("thr_2")).toBeNull();
      expect(h.getRedirectNotice()).toBeNull();
      expect(h.drafts.get("thr_1").text).toBe("First prompt");

      // Go offline on remote transport -> sendPrompt fails closed with per-thread offline notice & zero frame!
      window.dispatchEvent(new Event("offline"));
      h.drafts.patch("thr_2", { text: "Offline prompt" }, true);
      const sentBeforeOffline = h.findRpcs("thread.send").length;
      const offlineDisposition = await h.actions.sendPrompt(h.drafts.get("thr_2"));
      expect(offlineDisposition).toBeUndefined();
      expect(h.findRpcs("thread.send")).toHaveLength(sentBeforeOffline);
      expect(h.actions.threadNotice("thr_2")?.kind).toBe("error");
      expect(h.actions.threadNotice("thr_2")?.text).toContain("Offline");
      expect(h.drafts.get("thr_2").text).toBe("Offline prompt");
    } finally {
      h.cleanup();
    }
  });

  it("reuses the exact same command_id when retrying after RpcTransportError uncertain and mints a new one on draft change or ack", async () => {
    const h = setupHarness({
      url: "wss://oap.example.com/ws",
      threads: [makeThread("thr_1")],
    });
    try {
      h.actions.selectThread("thr_1");
      h.drafts.patch("thr_1", { text: "Deploy patch safely" }, true);

      // First send is in flight when the socket drops -> uncertain transport failure.
      const firstAttempt = h.actions.sendPrompt(h.drafts.get("thr_1"));
      const firstRpc = h.findRpcs("thread.send")[0]!;
      const firstCmdId = (firstRpc.params as { command_id: string }).command_id;
      window.dispatchEvent(new Event("offline"));
      await firstAttempt;

      expect(h.actions.threadNotice("thr_1")?.kind).toBe("warn");
      expect(h.drafts.get("thr_1").text).toBe("Deploy patch safely");

      // Reconnect and retry the exact unchanged draft -> MUST reuse firstCmdId!
      h.connection.connect();
      h.currentSocket().emitOpen();
      h.currentSocket().emitServerFrame({
        type: "connected",
        version: "2.0.0",
        event_log_id: "log_act",
        latest_seq: 1,
        server_time_ms: 1000,
      });
      const retryAttempt = h.actions.sendPrompt(h.drafts.get("thr_1"));
      const retryRpc = h.findRpcs("thread.send")[0]!;
      expect((retryRpc.params as { command_id: string }).command_id).toBe(firstCmdId);

      // Another uncertain drop followed by editing the draft -> MUST mint a NEW command_id!
      window.dispatchEvent(new Event("offline"));
      await retryAttempt;
      h.connection.connect();
      h.currentSocket().emitOpen();
      h.currentSocket().emitServerFrame({
        type: "connected",
        version: "2.0.0",
        event_log_id: "log_act",
        latest_seq: 1,
        server_time_ms: 1000,
      });
      h.drafts.patch("thr_1", { text: "Deploy patch safely (edited)" }, true);
      const editedAttempt = h.actions.sendPrompt(h.drafts.get("thr_1"));
      const editedRpc = h.findRpcs("thread.send")[0]!;
      const editedCmdId = (editedRpc.params as { command_id: string }).command_id;
      expect(editedCmdId).not.toBe(firstCmdId);

      // Ack clears the pending command_id so sending the same text again later mints a fresh ID.
      h.currentSocket().emitServerFrame({
        type: "rpc_result",
        id: editedRpc.id,
        result: {
          thread_id: "thr_1",
          turn_id: "trn_9",
          disposition: "started",
        },
      });
      await editedAttempt;
      h.drafts.patch("thr_1", { text: "Deploy patch safely (edited)" }, true);
      const freshAttempt = h.actions.sendPrompt(h.drafts.get("thr_1"));
      const freshRpc = h.findRpcs("thread.send")[1]!;
      expect((freshRpc.params as { command_id: string }).command_id).not.toBe(editedCmdId);
      h.currentSocket().emitServerFrame({
        type: "rpc_result",
        id: freshRpc.id,
        result: {
          thread_id: "thr_1",
          turn_id: "trn_10",
          disposition: "started",
        },
      });
      await freshAttempt;
    } finally {
      h.cleanup();
    }
  });

  it("mints a new command_id when switching harnessId after an uncertain send retry (R1)", async () => {
    const h = setupHarness({
      url: "wss://oap.example.com/ws",
      threads: [makeThread("thr_1")],
    });
    try {
      h.actions.selectThread("thr_1");
      h.drafts.patch("thr_1", { text: "Same prompt" }, true);

      const first = h.actions.sendPrompt(h.drafts.get("thr_1"), undefined, {
        harness: "claude",
        harnessId: "claude-stock",
      });
      const firstRpc = h.findRpcs("thread.send")[0]!;
      const firstCmdId = (firstRpc.params as { command_id: string }).command_id;
      window.dispatchEvent(new Event("offline"));
      await first;

      h.connection.connect();
      h.currentSocket().emitOpen();
      h.currentSocket().emitServerFrame({
        type: "connected",
        version: "2.0.0",
        event_log_id: "log_act",
        latest_seq: 1,
        server_time_ms: 1000,
      });

      const switched = h.actions.sendPrompt(h.drafts.get("thr_1"), undefined, {
        harness: "codex",
        harnessId: "codex-stock",
        model: "gpt-5",
      });
      const switchedRpc = h.findRpcs("thread.send")[0]!;
      expect((switchedRpc.params as { command_id: string }).command_id).not.toBe(firstCmdId);
      expect(switchedRpc.params).toMatchObject({
        harness: "codex",
        harness_id: "codex-stock",
        model: "gpt-5",
      });
      h.currentSocket().emitServerFrame({
        type: "rpc_result",
        id: switchedRpc.id,
        result: { thread_id: "thr_1", turn_id: "trn_sw", disposition: "started" },
      });
      expect(await switched).toBe("started");

      // B1: clearModel sends clear_model: true and uses a fresh command_id distinct from setting a model.
      h.drafts.patch("thr_1", { text: "Back to CLI default" }, true);
      const clearedFirst = h.actions.sendPrompt(h.drafts.get("thr_1"), undefined, {
        model: "gpt-5",
      });
      const clearedFirstRpc = h.findRpcs("thread.send").at(-1)!;
      const setModelCmdId = (clearedFirstRpc.params as { command_id: string }).command_id;
      window.dispatchEvent(new Event("offline"));
      expect(await clearedFirst).toBeUndefined();

      h.connection.connect();
      h.currentSocket().emitOpen();
      h.currentSocket().emitServerFrame({
        type: "connected",
        version: "2.0.0",
        event_log_id: "log_act",
        latest_seq: 2,
        server_time_ms: 1001,
      });

      const clearedRetry = h.actions.sendPrompt(h.drafts.get("thr_1"), undefined, {
        clearModel: true,
      });
      const clearedRpc = h.findRpcs("thread.send").at(-1)!;
      expect((clearedRpc.params as { command_id: string }).command_id).not.toBe(setModelCmdId);
      expect(clearedRpc.params).toMatchObject({ clear_model: true });
      expect((clearedRpc.params as { model?: string }).model).toBeUndefined();
      h.currentSocket().emitServerFrame({
        type: "rpc_result",
        id: clearedRpc.id,
        result: { thread_id: "thr_1", turn_id: "trn_clr", disposition: "steered" },
      });
      expect(await clearedRetry).toBe("steered");
    } finally {
      h.cleanup();
    }
  });

  it("separates agent PTYs from workspace shells and closes superseded/replaced agent PTYs (R1)", async () => {
    const sentInputs: Array<{ ptyId: string; data: string }> = [];
    const agentPtys = new Map<
      string,
      {
        ptyId: string;
        workspaceId: string;
        workspaceName: string;
        purpose?: "shell" | "agent";
        threadId?: string;
      }
    >();
    const shellPtys = new Map<
      string,
      {
        ptyId: string;
        workspaceId: string;
        workspaceName: string;
        purpose?: "shell" | "agent";
        threadId?: string;
      }
    >();

    const h = setupHarness({ threads: [makeThread("thr_1", { workspace_id: "ws_1" })] });
    const origSendPtyInput = h.connection.sendPtyInput.bind(h.connection);
    h.connection.sendPtyInput = (ptyId, data) => {
      sentInputs.push({ ptyId, data });
      return origSendPtyInput(ptyId, data);
    };
    const r1Actions = createCockpitActions({
      store: h.store,
      connection: h.connection,
      drafts: h.drafts,
      getSelectedThreadId: () => "thr_1",
      getDiffScope: () => "turn",
      getDiffState: () => h.getDiffState(),
      getPtyForWorkspace: (wsId) => shellPtys.get(wsId),
      getAgentPtyForThread: (tid) => agentPtys.get(tid),
      onDiffState: h.setDiffState,
      onTranscriptLoading: () => undefined,
      onBusyGitAction: () => undefined,
      onPtySessionChanged: (wsId, session) => {
        if (session) shellPtys.set(wsId, session);
        else shellPtys.delete(wsId);
      },
      onAgentPtySessionChanged: (tid, session) => {
        if (session) agentPtys.set(tid, session);
        else agentPtys.delete(tid);
      },
      onThreadSelected: () => undefined,
    });

    try {
      // Double-click Open in terminal -> deduplicated to ONE pty.open RPC.
      const attachA = r1Actions.openThreadInTerminal("thr_1", "ws_1", "main-ws");
      const attachB = r1Actions.openThreadInTerminal("thr_1", "ws_1", "main-ws");
      const agentOpens = h.findRpcs("pty.open");
      expect(agentOpens).toHaveLength(1);
      h.currentSocket().emitServerFrame({
        type: "rpc_result",
        id: agentOpens[0]!.id,
        result: {
          pty_id: "pty_agent_1",
          workspace_id: "ws_1",
          cols: 100,
          rows: 24,
          scrollback_seq: 0,
        },
      });
      expect((await attachA)?.ptyId).toBe("pty_agent_1");
      expect((await attachB)?.ptyId).toBe("pty_agent_1");
      expect(shellPtys.size).toBe(0);
      expect(agentPtys.get("thr_1")?.purpose).toBe("agent");

      // Composer shell command MUST open a separate workspace shell instead of typing into pty_agent_1!
      const shellCmd = r1Actions.runComposerShell("ws_1", "pwd", false);
      const shellOpenRpc = h.findRpcs("pty.open").at(-1)!;
      expect(shellOpenRpc.params).not.toHaveProperty("attach_thread_id");
      h.currentSocket().emitServerFrame({
        type: "rpc_result",
        id: shellOpenRpc.id,
        result: {
          pty_id: "pty_shell_1",
          workspace_id: "ws_1",
          cols: 100,
          rows: 24,
          scrollback_seq: 0,
        },
      });
      await shellCmd;
      expect(sentInputs).toEqual([{ ptyId: "pty_shell_1", data: "pwd\r" }]);

      // Replacing the agent PTY closes pty_agent_1 FIRST; on real close error it aborts
      // replacement so pty_agent_1 stays reachable and warns the operator.
      const opensBeforeFailedReplace = h.findRpcs("pty.open").length;
      const reopenAgentFail = r1Actions.openThreadInTerminal("thr_1", "ws_1", "main-ws");
      await vi.waitFor(() => {
        expect(
          h
            .findRpcs("pty.close")
            .some((r) => (r.params as { pty_id: string }).pty_id === "pty_agent_1"),
        ).toBe(true);
      });
      expect(h.findRpcs("pty.open")).toHaveLength(opensBeforeFailedReplace);
      const prevCloseFailRpc = h
        .findRpcs("pty.close")
        .find((r) => (r.params as { pty_id: string }).pty_id === "pty_agent_1")!;
      h.currentSocket().emitServerFrame({
        type: "rpc_error",
        id: prevCloseFailRpc.id,
        code: "internal_error",
        message: "busy",
      });
      expect((await reopenAgentFail)?.ptyId).toBe("pty_agent_1");
      expect(agentPtys.get("thr_1")?.ptyId).toBe("pty_agent_1");
      expect(h.findRpcs("pty.open")).toHaveLength(opensBeforeFailedReplace);
      expect(h.store.threadNotice("thr_1")?.kind).toBe("warn");
      expect(h.store.threadNotice("thr_1")?.text).toContain(
        "Could not close previous attached terminal",
      );

      // Clear prior notice; `{ closed: false }` means already exited (no warning) and opens replacement.
      h.store.setThreadNotice("thr_1", null);
      const reopenAgent = r1Actions.openThreadInTerminal("thr_1", "ws_1", "main-ws");
      await vi.waitFor(() => {
        expect(
          h
            .findRpcs("pty.close")
            .filter((r) => (r.params as { pty_id: string }).pty_id === "pty_agent_1"),
        ).toHaveLength(2);
      });
      const prevCloseOkRpc = h
        .findRpcs("pty.close")
        .filter((r) => (r.params as { pty_id: string }).pty_id === "pty_agent_1")
        .at(-1)!;
      h.currentSocket().emitServerFrame({
        type: "rpc_result",
        id: prevCloseOkRpc.id,
        result: { pty_id: "pty_agent_1", closed: false },
      });
      await vi.waitFor(() => {
        expect(h.findRpcs("pty.open")).toHaveLength(opensBeforeFailedReplace + 1);
      });
      const reopenRpc = h.findRpcs("pty.open").at(-1)!;
      h.currentSocket().emitServerFrame({
        type: "rpc_result",
        id: reopenRpc.id,
        result: {
          pty_id: "pty_agent_2",
          workspace_id: "ws_1",
          cols: 100,
          rows: 24,
          scrollback_seq: 0,
        },
      });
      expect((await reopenAgent)?.ptyId).toBe("pty_agent_2");
      expect(h.store.threadNotice("thr_1")).toBeNull();

      // Superseded in-flight agent open awaits closing its late-arriving PTY immediately.
      const lateAttach = r1Actions.openThreadInTerminal("thr_1", "ws_1", "main-ws");
      await vi.waitFor(() => {
        expect(
          h
            .findRpcs("pty.close")
            .some((r) => (r.params as { pty_id: string }).pty_id === "pty_agent_2"),
        ).toBe(true);
      });
      const closeOldBeforeLateRpc = h
        .findRpcs("pty.close")
        .find((r) => (r.params as { pty_id: string }).pty_id === "pty_agent_2")!;
      h.currentSocket().emitServerFrame({
        type: "rpc_result",
        id: closeOldBeforeLateRpc.id,
        result: { pty_id: "pty_agent_2", closed: true },
      });
      await vi.waitFor(() => {
        expect(h.findRpcs("pty.open")).toHaveLength(opensBeforeFailedReplace + 2);
      });
      const lateRpc = h.findRpcs("pty.open").at(-1)!;
      const closeReq = r1Actions.closeAgentPty("thr_1");
      await closeReq;
      h.currentSocket().emitServerFrame({
        type: "rpc_result",
        id: lateRpc.id,
        result: {
          pty_id: "pty_agent_late",
          workspace_id: "ws_1",
          cols: 100,
          rows: 24,
          scrollback_seq: 0,
        },
      });
      await vi.waitFor(() => {
        expect(
          h
            .findRpcs("pty.close")
            .some((r) => (r.params as { pty_id: string }).pty_id === "pty_agent_late"),
        ).toBe(true);
      });
      const lateCloseRpc = h
        .findRpcs("pty.close")
        .find((r) => (r.params as { pty_id: string }).pty_id === "pty_agent_late")!;
      h.currentSocket().emitServerFrame({
        type: "rpc_result",
        id: lateCloseRpc.id,
        result: { pty_id: "pty_agent_late", closed: true },
      });
      expect(await lateAttach).toBeNull();
    } finally {
      h.cleanup();
    }
  });

  it("restores workspace shell and multiple agent PTYs separately without cross-routing (R2)", async () => {
    const sentInputs: Array<{ ptyId: string; data: string }> = [];
    const shellPtys = new Map<
      string,
      { ptyId: string; workspaceId: string; workspaceName: string; purpose?: "shell" | "agent" }
    >();
    const agentPtys = new Map<
      string,
      {
        ptyId: string;
        workspaceId: string;
        workspaceName: string;
        purpose?: "shell" | "agent";
        threadId?: string;
      }
    >();

    const h = setupHarness({
      threads: [
        makeThread("thr_1", { workspace_id: "ws_1" }),
        makeThread("thr_2", { workspace_id: "ws_1" }),
      ],
    });
    const origSendPtyInput = h.connection.sendPtyInput.bind(h.connection);
    h.connection.sendPtyInput = (ptyId, data) => {
      sentInputs.push({ ptyId, data });
      return origSendPtyInput(ptyId, data);
    };
    const r2Actions = createCockpitActions({
      store: h.store,
      connection: h.connection,
      drafts: h.drafts,
      getSelectedThreadId: () => "thr_1",
      getDiffScope: () => "turn",
      getDiffState: () => h.getDiffState(),
      getPtyForWorkspace: (wsId) => shellPtys.get(wsId),
      getAgentPtyForThread: (tid) => agentPtys.get(tid),
      onDiffState: h.setDiffState,
      onTranscriptLoading: () => undefined,
      onBusyGitAction: () => undefined,
      onPtySessionChanged: (wsId, session) => {
        if (session) shellPtys.set(wsId, session);
        else shellPtys.delete(wsId);
      },
      onAgentPtySessionChanged: (tid, session) => {
        if (session) agentPtys.set(tid, session);
        else agentPtys.delete(tid);
      },
      onThreadSelected: () => undefined,
    });

    try {
      r2Actions.restorePtys();
      await vi.waitFor(() => {
        expect(h.findRpcs("pty.list")).toHaveLength(1);
      });
      const listRpc = h.findRpcs("pty.list")[0]!;
      h.currentSocket().emitServerFrame({
        type: "rpc_result",
        id: listRpc.id,
        result: {
          sessions: [
            { pty_id: "pty_shell_1", workspace_id: "ws_1", closed: false, purpose: "shell" },
            {
              pty_id: "pty_agent_a",
              workspace_id: "ws_1",
              closed: false,
              purpose: "agent",
              thread_id: "thr_1",
            },
            {
              pty_id: "pty_agent_b",
              workspace_id: "ws_1",
              closed: false,
              purpose: "agent",
              thread_id: "thr_2",
            },
          ],
        },
      });

      const respondAttach = async (
        expectedPtyId: string,
        purpose: "shell" | "agent",
        threadId?: string,
      ) => {
        await vi.waitFor(() => {
          expect(
            h
              .findRpcs("pty.attach")
              .some((r) => (r.params as { pty_id: string }).pty_id === expectedPtyId),
          ).toBe(true);
        });
        const rpc = h
          .findRpcs("pty.attach")
          .filter((r) => (r.params as { pty_id: string }).pty_id === expectedPtyId)
          .at(-1)!;
        h.currentSocket().emitServerFrame({
          type: "rpc_result",
          id: rpc.id,
          result: {
            pty_id: expectedPtyId,
            workspace_id: "ws_1",
            cols: 100,
            rows: 24,
            scrollback: "",
            scrollback_seq: 0,
            closed: false,
            purpose,
            ...(threadId ? { thread_id: threadId } : {}),
          },
        });
      };

      await respondAttach("pty_shell_1", "shell");
      await respondAttach("pty_agent_a", "agent", "thr_1");
      await respondAttach("pty_agent_b", "agent", "thr_2");

      await vi.waitFor(() => {
        expect(shellPtys.get("ws_1")?.ptyId).toBe("pty_shell_1");
        expect(agentPtys.get("thr_1")?.ptyId).toBe("pty_agent_a");
        expect(agentPtys.get("thr_2")?.ptyId).toBe("pty_agent_b");
      });

      // Lag reattach of an agent PTY routes strictly into agentPtys, never overwriting shellPtys.
      r2Actions.reattachPty("pty_agent_a");
      await respondAttach("pty_agent_a", "agent", "thr_1");
      await Promise.resolve();
      expect(shellPtys.get("ws_1")?.ptyId).toBe("pty_shell_1");
      expect(agentPtys.get("thr_1")?.ptyId).toBe("pty_agent_a");

      // Composer shell command routes strictly to shellPtys, never to either agent PTY.
      await r2Actions.runComposerShell("ws_1", "pwd", false);
      expect(sentInputs).toEqual([{ ptyId: "pty_shell_1", data: "pwd\r" }]);

      // Even with no shell PTY present, runComposerShell opens a fresh shell instead of using agent PTYs.
      shellPtys.delete("ws_1");
      const freshShell = r2Actions.runComposerShell("ws_1", "ls", false);
      const openRpc = h.findRpcs("pty.open").at(-1)!;
      expect(openRpc.params).not.toHaveProperty("attach_thread_id");
      h.currentSocket().emitServerFrame({
        type: "rpc_result",
        id: openRpc.id,
        result: {
          pty_id: "pty_shell_2",
          workspace_id: "ws_1",
          cols: 100,
          rows: 24,
          scrollback_seq: 0,
        },
      });
      await freshShell;
      expect(sentInputs).toEqual([
        { ptyId: "pty_shell_1", data: "pwd\r" },
        { ptyId: "pty_shell_2", data: "ls\r" },
      ]);
    } finally {
      h.cleanup();
    }
  });

  it("wires Stage 1 parity actions: worktree thread, fork, revert, openThreadInTerminal, trust, and harness.list", async () => {
    const h = setupHarness({
      threads: [makeThread("thr_1", { workspace_id: "ws_1" })],
    });
    try {
      const ws1 = h.store.getWorkspace("ws_1")!;

      const listPromise = h.actions.listHarnesses();
      const listRpc = h.findRpcs("harness.list" as never)[0]!;
      h.currentSocket().emitServerFrame({
        type: "rpc_result",
        id: listRpc.id,
        result: { harnesses: [] },
      });
      expect(await listPromise).toEqual([]);

      const trustPromise = h.actions.getWorkspaceTrustStatus("ws_1");
      const trustRpc = h.findRpcs("workspace.trust_status")[0]!;
      h.currentSocket().emitServerFrame({
        type: "rpc_result",
        id: trustRpc.id,
        result: {
          workspace_id: "ws_1",
          trust_mode: "native_local",
          detected_configs: [".oap.yaml"],
          config_digest: "abc123",
          trusted: false,
        },
      });
      expect((await trustPromise).config_digest).toBe("abc123");

      const grantPromise = h.actions.grantWorkspaceTrust("ws_1", "abc123");
      const grantRpc = h.findRpcs("workspace.grant_trust")[0]!;
      expect(grantRpc.params).toMatchObject({ workspace_id: "ws_1", expected_digest: "abc123" });
      h.currentSocket().emitServerFrame({
        type: "rpc_result",
        id: grantRpc.id,
        result: {
          workspace_id: "ws_1",
          trust_mode: "native_local",
          config_digest: "abc123",
          trusted: true,
          granted_at_ms: 9999,
        },
      });
      expect((await grantPromise).trusted).toBe(true);

      const termPromise = h.actions.openThreadInTerminal("thr_1", "ws_1", "main-ws", 120, 32);
      const ptyRpc = h.findRpcs("pty.open").at(-1)!;
      expect(ptyRpc.params).toMatchObject({
        workspace_id: "ws_1",
        attach_thread_id: "thr_1",
        resume_native_session: true,
      });
      h.currentSocket().emitServerFrame({
        type: "rpc_result",
        id: ptyRpc.id,
        result: {
          pty_id: "pty_attach_1",
          workspace_id: "ws_1",
          cols: 120,
          rows: 32,
          scrollback_seq: 0,
        },
      });
      expect((await termPromise)?.ptyId).toBe("pty_attach_1");

      const wtPromise = h.actions.createWorktreeThread("proj_1", ws1, {
        name: "feat-wt",
        harness: "codex",
        harnessId: "codex-cli",
      });
      const wsCreateRpc = h.findRpcs("workspace.create").at(-1)!;
      expect(wsCreateRpc.params).toMatchObject({ kind: "git_worktree", name: "feat-wt" });
      h.currentSocket().emitServerFrame({
        type: "rpc_result",
        id: wsCreateRpc.id,
        result: {
          workspace: { ...ws1, id: "ws_wt", kind: "git_worktree", name: "feat-wt" },
        },
      });
      await flushMicrotasks();
      const thrCreateRpc = h.findRpcs("thread.create").at(-1)!;
      expect(thrCreateRpc.params).toMatchObject({
        workspace_id: "ws_wt",
        harness: "codex",
        harness_id: "codex-cli",
      });
      h.currentSocket().emitServerFrame({
        type: "rpc_result",
        id: thrCreateRpc.id,
        result: { thread: makeThread("thr_wt", { workspace_id: "ws_wt", harness: "codex" }) },
      });
      expect((await wtPromise)?.id).toBe("thr_wt");
    } finally {
      h.cleanup();
    }
  });

  it("tracks diffError, supports retryDiff, and auto-retries failed diffs on reconnect (P1-13)", async () => {
    const h = setupHarness();
    try {
      h.actions.selectThread("thr_1");
      const diff1 = h.findRpcs("diff.get").at(-1)!;
      h.currentSocket().emitServerFrame({
        type: "rpc_error",
        id: diff1.id,
        code: "internal_error",
        message: "git diff timed out",
      });
      await flushMicrotasks();
      flush();

      expect(h.actions.diffError("thr_1")).toBe("git diff timed out");
      expect(h.getDiffState().error).toBe("git diff timed out");
      expect(h.getDiffState().stale).toBe(true);

      // Re-running sync on the SAME connectedVersion must NOT spin infinite retries.
      const diffCountBefore = h.findRpcs("diff.get").length;
      applySelectionDiffSync(
        h.actions,
        readSelectionDiffInput(h.store, "thr_1", h.store.getThread("thr_1"), "turn"),
      );
      expect(h.findRpcs("diff.get")).toHaveLength(diffCountBefore);

      // Manual retryDiff immediately re-fetches and clears error on success.
      h.actions.retryDiff("thr_1");
      const diffRetry = h.findRpcs("diff.get").at(-1)!;
      expect(diffRetry.id).not.toBe(diff1.id);
      h.currentSocket().emitServerFrame({
        type: "rpc_result",
        id: diffRetry.id,
        result: makeDiff("thr_1", ["src/recovered.ts"]),
      });
      await flushMicrotasks();
      flush();
      expect(h.actions.diffError("thr_1")).toBeNull();
      expect(h.getDiffState().data?.files[0]?.path).toBe("src/recovered.ts");

      // After disconnect + reconnect (connectedVersion increments), applySelectionDiffSync auto-retries!
      h.store.setConnectionState("reconnecting");
      h.store.setConnectionState("connected");
      flush();
      const beforeReconnectCount = h.findRpcs("diff.get").length;
      applySelectionDiffSync(
        h.actions,
        readSelectionDiffInput(h.store, "thr_1", h.store.getThread("thr_1"), "turn"),
      );
      expect(h.findRpcs("diff.get")).toHaveLength(beforeReconnectCount + 1);
    } finally {
      h.cleanup();
    }
  });

  it("keeps live PTY visible on failed pty.close and preserves persisted PTY on transient attach failure (P1-18)", async () => {
    const h = setupHarness();
    try {
      h.actions.selectThread("thr_1");
      h.actions.openPty("ws_1", "main", 100, 24);
      const openRpc = h.findRpcs("pty.open").at(-1)!;
      h.currentSocket().emitServerFrame({
        type: "rpc_result",
        id: openRpc.id,
        result: {
          pty_id: "pty_keep",
          workspace_id: "ws_1",
          cols: 100,
          rows: 24,
          scrollback_seq: 0,
        },
      });
      await Promise.resolve();
      flush();
      expect(h.getPtyMap()["ws_1"]?.ptyId).toBe("pty_keep");
      expect(readPersistedPtyMap()).toEqual({ ws_1: "pty_keep" });

      // Failed pty.close keeps session visible, preserves localStorage, and surfaces error!
      const closePromise = h.actions.closePty("ws_1");
      const closeRpc = h.findRpcs("pty.close").at(-1)!;
      h.currentSocket().emitServerFrame({
        type: "rpc_error",
        id: closeRpc.id,
        code: "internal_error",
        message: "process kill permission denied",
      });
      expect(await closePromise).toBe(false);
      expect(h.getPtyMap()["ws_1"]?.ptyId).toBe("pty_keep");
      expect(readPersistedPtyMap()).toEqual({ ws_1: "pty_keep" });
      expect(h.store.state.ptyOutput["pty_keep"]?.error?.message).toContain(
        "process kill permission denied",
      );

      // Transient pty.attach failure during restorePtys MUST NOT wipe localStorage!
      writePersistedPtyMap({ ws_1: "pty_keep" });
      h.actions.restorePtys();
      const listRpc = h.findRpcs("pty.list").at(-1)!;
      h.currentSocket().emitServerFrame({
        type: "rpc_result",
        id: listRpc.id,
        result: {
          sessions: [
            { pty_id: "pty_keep", workspace_id: "ws_1", cols: 100, rows: 24, closed: false },
          ],
        },
      });
      await Promise.resolve();
      await Promise.resolve();
      const attachRpc = h.findRpcs("pty.attach").at(-1)!;
      h.currentSocket().emitServerFrame({
        type: "rpc_error",
        id: attachRpc.id,
        code: "rate_limited",
        message: "temporarily busy",
      });
      await Promise.resolve();
      await Promise.resolve();
      expect(readPersistedPtyMap()).toEqual({ ws_1: "pty_keep" });
      expect(h.getPtyMap()["ws_1"]?.ptyId).toBe("pty_keep");

      // Closing an already-exited shell PTY (`closed: false`) succeeds, clears persisted ID & state, and emits zero errors.
      h.store.setThreadNotice("thr_1", null);
      const exitedClosePromise = h.actions.closePty("ws_1");
      const exitedCloseRpc = h.findRpcs("pty.close").at(-1)!;
      h.currentSocket().emitServerFrame({
        type: "rpc_result",
        id: exitedCloseRpc.id,
        result: { pty_id: "pty_keep", closed: false },
      });
      expect(await exitedClosePromise).toBe(true);
      expect(h.getPtyMap()["ws_1"]).toBeUndefined();
      expect(readPersistedPtyMap()).toEqual({});
      expect(h.store.threadNotice("thr_1")).toBeNull();
    } finally {
      h.cleanup();
    }
  });

  it("closes an already-exited agent PTY cleanly when host returns closed: false (R5)", async () => {
    const h = setupHarness();
    const agentPtys = new Map<
      string,
      {
        ptyId: string;
        workspaceId: string;
        workspaceName: string;
        purpose?: "shell" | "agent";
        threadId?: string;
      }
    >();
    const r5Actions = createCockpitActions({
      connection: h.connection,
      store: h.store,
      drafts: h.drafts,
      getSelectedThreadId: () => "thr_1",
      getDiffScope: () => "turn",
      getDiffState: () => h.getDiffState(),
      getPtyForWorkspace: () => undefined,
      getAgentPtyForThread: (tid) => agentPtys.get(tid),
      onDiffState: h.setDiffState,
      onTranscriptLoading: () => undefined,
      onBusyGitAction: () => undefined,
      onOpenPtyDrawer: () => undefined,
      onPtyDrawerMode: () => undefined,
      onPtySessionChanged: () => undefined,
      onAgentPtySessionChanged: (tid, session) => {
        if (session) {
          agentPtys.set(tid, session);
        } else {
          agentPtys.delete(tid);
        }
      },
      onThreadSelected: () => undefined,
    });
    try {
      agentPtys.set("thr_1", {
        ptyId: "pty_agent_exited",
        workspaceId: "ws_1",
        workspaceName: "main-ws",
        purpose: "agent",
        threadId: "thr_1",
      });
      const closePromise = r5Actions.closeAgentPty("thr_1");
      const closeRpc = h.findRpcs("pty.close").at(-1)!;
      h.currentSocket().emitServerFrame({
        type: "rpc_result",
        id: closeRpc.id,
        result: { pty_id: "pty_agent_exited", closed: false },
      });
      expect(await closePromise).toBe(true);
      expect(agentPtys.get("thr_1")).toBeUndefined();
      expect(h.store.threadNotice("thr_1")).toBeNull();
    } finally {
      h.cleanup();
    }
  });

  it("opens/reuses workspace PTY in runComposerShell with CR input and never invents RPCs", async () => {
    const h = setupHarness();
    try {
      h.actions.selectThread("thr_1");

      // !cmd opens a new workspace PTY, sends command + \r, opens drawer, and posts clear notice.
      const run1 = h.actions.runComposerShell("ws_1", "git status -s", true);
      const openRpc = h.findRpcs("pty.open").at(-1)!;
      h.currentSocket().emitServerFrame({
        type: "rpc_result",
        id: openRpc.id,
        result: {
          pty_id: "pty_shell_1",
          workspace_id: "ws_1",
          cols: 100,
          rows: 24,
          scrollback_seq: 0,
        },
      });
      const res1 = await run1;
      expect(res1.ok).toBe(true);
      expect(res1.openedNewPty).toBe(true);
      expect(res1.ptyId).toBe("pty_shell_1");
      expect(h.getDrawerOpenedCount()).toBe(1);
      expect(h.currentSocket().sent).toContainEqual({
        type: "pty_input",
        pty_id: "pty_shell_1",
        data: "git status -s\r",
      });

      // !!cmd reuses existing open PTY without opening a second one.
      const openCountBefore = h.findRpcs("pty.open").length;
      const res2 = await h.actions.runComposerShell("ws_1", "pwd", false);
      expect(res2.ok).toBe(true);
      expect(res2.openedNewPty).toBe(false);
      expect(h.findRpcs("pty.open")).toHaveLength(openCountBefore);
      expect(h.currentSocket().sent).toContainEqual({
        type: "pty_input",
        pty_id: "pty_shell_1",
        data: "pwd\r",
      });
      flush();
      expect(h.actions.threadNotice("thr_1")?.text).toContain("Sent command to workspace terminal");
      expect(res1.notice).toContain("Output is not automatically attached to agent context yet");
      expect(res1.notice).not.toContain("pty_shell_1");
    } finally {
      h.cleanup();
    }
  });

  it("upserts thread before selection, guards delayed thread.create navigation, excludes archived threads, and reconciles failed triage (P1-12, P1-15, P2-#6, P2-#10)", async () => {
    const h = setupHarness({
      url: "wss://oap.example.com/ws",
      threads: [
        makeThread("thr_arch", { archived: true }),
        makeThread("thr_1", { has_unseen_failure: true, status: "failed" }),
        makeThread("thr_2", { snoozed: true, snoozed_until_ms: 50_000, section: "snoozed" }),
      ],
    });
    try {
      // Archived threads are excluded from initial selection and palette (P2-#6).
      const selInput = readSelectionDiffInput(h.store, null, undefined, "turn");
      expect(selInput.firstId).toBe("thr_1");
      const palette = buildPaletteItems({
        diffOpen: true,
        ptyOpen: false,
        threads: h.store.state.threads,
        onToggleDiff: () => undefined,
        onTogglePty: () => undefined,
        onToggleMode: () => undefined,
        onSelectThread: () => undefined,
      });
      expect(palette.some((item) => item.id === "thread-thr_arch")).toBe(false);
      expect(palette.find((item) => item.id === "cmd-toggle-mode")?.shortcut).toBe("Alt+M");

      // Delayed thread.create upserts res.thread into store but does NOT hijack newer selection (P1-12, P1-15).
      h.actions.selectThread("thr_1");
      h.actions.createThread("ws_1");
      const createRpc = h.findRpcs("thread.create").at(-1)!;
      h.actions.selectThread("thr_2");
      expect(h.getSelectedThreadId()).toBe("thr_2");
      h.currentSocket().emitServerFrame({
        type: "rpc_result",
        id: createRpc.id,
        result: { thread: makeThread("thr_created") },
      });
      await Promise.resolve();
      flush();
      expect(h.store.getThread("thr_created")?.id).toBe("thr_created");
      expect(h.getSelectedThreadId()).toBe("thr_2");

      // Server rejection of wakeDueThreads rolls back original snooze state cleanly (P2-#10).
      wakeDueThreads(h.store, h.connection, ["thr_2"]);
      flush();
      expect(h.store.getThread("thr_2")?.snoozed).toBe(false);
      const wakeRpc = h.findRpcs("thread.set_triage").at(-1)!;
      h.currentSocket().emitServerFrame({
        type: "rpc_error",
        id: wakeRpc.id,
        code: "forbidden",
        message: "snooze locked by policy",
      });
      await flushMicrotasks();
      flush();
      expect(h.store.getThread("thr_2")?.snoozed).toBe(true);
      expect(h.store.getThread("thr_2")?.snoozed_until_ms).toBe(50_000);

      // Transient offline mark_visited replays automatically upon reconcilePendingTriage on reconnect (P2-#10).
      window.dispatchEvent(new Event("offline"));
      h.actions.selectThread("thr_1");
      await flushMicrotasks();

      // Reconnect and verify reconcilePendingTriage replays mark_visited for thr_1!
      h.connection.resync(true);
      const ws2 = h.currentSocket();
      ws2.emitOpen();
      ws2.emitServerFrame({
        type: "connected",
        version: "2.0.0",
        event_log_id: "log_act",
        latest_seq: 2,
        server_time_ms: 2000,
      });
      h.actions.reconcilePendingTriage();
      const replayedVisits = h
        .findRpcs("thread.set_triage", ws2)
        .filter((r) => (r.params as { mark_visited?: boolean }).mark_visited === true);
      expect(replayedVisits.length).toBeGreaterThanOrEqual(1);
      expect((replayedVisits[0]!.params as { thread_id: string }).thread_id).toBe("thr_1");
    } finally {
      h.cleanup();
    }
  });

  it("deduplicates resolveApproval double-clicks, tracks per-approval busy/error, and rethrows editQueued/promoteQueued errors (Opus P1-5, P1-11)", async () => {
    const h = setupHarness();
    try {
      h.store.applyEventBatch([
        {
          seq: 2,
          event_log_id: "log_act",
          event: {
            kind: "approval.requested",
            approval: {
              id: "apr_1",
              thread_id: "thr_1",
              kind: "command",
              status: "pending",
              title: "Run command",
              summary: "Run command",
              created_at_ms: 1500,
            },
          },
        },
      ]);
      flush();
      h.actions.selectThread("thr_1");

      // Double-clicking resolveApproval sends only ONE RPC while busy.
      const r1 = h.actions.resolveApproval("apr_1", "allow_once");
      expect(h.actions.isApprovalBusy("apr_1")).toBe(true);
      const r2 = h.actions.resolveApproval("apr_1", "allow_once");
      expect(await r2).toBe(false);
      expect(h.findRpcs("approval.resolve")).toHaveLength(1);

      const aprRpc = h.findRpcs("approval.resolve")[0]!;
      h.currentSocket().emitServerFrame({
        type: "rpc_error",
        id: aprRpc.id,
        code: "conflict",
        message: "approval already expired",
      });
      expect(await r1).toBe(false);
      flush();
      expect(h.actions.isApprovalBusy("apr_1")).toBe(false);
      expect(h.actions.approvalError("apr_1")).toBe("approval already expired");
      expect(h.actions.threadNotice("thr_1")?.text).toBe("approval already expired");

      // editQueued and promoteQueued rethrow on RPC error while recording per-thread notice (Opus P1-11).
      const editP = h.actions.editQueued("q_1", "updated text");
      const editRpc = h.findRpcs("thread.queue").at(-1)!;
      h.currentSocket().emitServerFrame({
        type: "rpc_error",
        id: editRpc.id,
        code: "conflict",
        message: "queue item already running",
      });
      await expect(editP).rejects.toThrow("queue item already running");
      flush();
      expect(h.actions.threadNotice("thr_1")?.text).toBe("queue item already running");

      const promoteP = h.actions.promoteQueued("q_1", "steer text");
      const steerRpc = h.findRpcs("thread.steer").at(-1)!;
      h.currentSocket().emitServerFrame({
        type: "rpc_error",
        id: steerRpc.id,
        code: "invalid_params",
        message: "harness does not support steer",
      });
      await expect(promoteP).rejects.toThrow("harness does not support steer");
      flush();
      expect(h.actions.threadNotice("thr_1")?.text).toBe("harness does not support steer");
    } finally {
      h.cleanup();
    }
  });

  it("preserves exact untrimmed paths & renames, guards expectedDiffSha256, deduplicates openPty, and fails closed on missing turn_id (Opus P1-15, Astra P0-2/P1-5/P1-8/P1-9)", async () => {
    const h = setupHarness({
      threads: [makeThread("thr_1", { latest_turn_id: "trn_7" })],
    });
    try {
      h.actions.selectThread("thr_1");

      // Astra P1-9: turn-scoped diff response missing turn_id while latest_turn_id exists MUST fail closed!
      const turnDiffRpc = h.findRpcs("diff.get").at(-1)!;
      h.currentSocket().emitServerFrame({
        type: "rpc_result",
        id: turnDiffRpc.id,
        result: makeDiff("thr_1", ["src/unverified.ts"]), // turn_id omitted!
      });
      await flushMicrotasks();
      flush();
      expect(h.getDiffState().data).toBeNull();
      expect(h.getDiffState().stale).toBe(true);
      expect(h.actions.diffError("thr_1")).toContain("turn_id");

      // Rename + leading/trailing whitespace filename preservation + expectedDiffSha256 mismatch guard.
      const renamedDiff: DiffGetResult = {
        thread_id: "thr_1",
        workspace_id: "ws_1",
        scope: "turn",
        turn_id: "trn_7",
        base_ref: "HEAD~1",
        head_ref: "HEAD",
        diff_sha256: "3".repeat(64),
        excluded_base_drift_files: [],
        truncated: false,
        files: [
          {
            old_path: "src/old name .ts",
            path: " src/new name .ts ",
            status: "renamed",
            insertions: 1,
            deletions: 1,
            hunks: [],
          },
        ],
      };
      h.setDiffState({
        ...h.getDiffState(),
        data: renamedDiff,
        loading: false,
        stale: false,
        error: null,
      });

      // Stale expectedDiffSha256 fails closed without sending git.commit.
      const commitsBefore = h.findRpcs("git.commit").length;
      expect(
        await h.actions.commit("thr_1", {
          message: "feat: rename",
          stageAll: false,
          paths: [],
          push: false,
          expectedDiffSha256: "4".repeat(64),
        }),
      ).toBe(false);
      expect(h.findRpcs("git.commit")).toHaveLength(commitsBefore);

      // Matching expectedDiffSha256 sends exact untrimmed old_path + path!
      const commitP = h.actions.commit("thr_1", {
        message: "feat: rename",
        stageAll: false,
        paths: [],
        push: false,
        expectedDiffSha256: "3".repeat(64),
      });
      const commitRpc = h.findRpcs("git.commit").at(-1)!;
      expect((commitRpc.params as { paths?: string[] }).paths).toEqual([
        "src/old name .ts",
        " src/new name .ts ",
      ]);
      h.currentSocket().emitServerFrame({
        type: "rpc_result",
        id: commitRpc.id,
        result: {
          workspace_id: "ws_1",
          branch: "feat/v2",
          commit_sha: "fedcba987654",
          pushed: false,
        },
      });
      expect(await commitP).toBe(true);

      // Astra P1-8: concurrent openPty deduplicates to ONE pty.open RPC and ignores late response superseded by closePty.
      const open1 = h.actions.openPty("ws_1", "main", 100, 24);
      const open2 = h.actions.openPty("ws_1", "main", 100, 24);
      expect(open1).toBe(open2);
      expect(h.findRpcs("pty.open")).toHaveLength(1);

      // Close supersedes the in-flight open before its RPC resolves -> late response MUST NOT bind a zombie session.
      await h.actions.closePty("ws_1");
      const openRpc = h.findRpcs("pty.open")[0]!;
      h.currentSocket().emitServerFrame({
        type: "rpc_result",
        id: openRpc.id,
        result: {
          pty_id: "pty_late_superseded",
          workspace_id: "ws_1",
          cols: 100,
          rows: 24,
          scrollback_seq: 0,
        },
      });
      expect(await open1).toBeNull();
      expect(h.getPtyMap()["ws_1"]).toBeUndefined();
    } finally {
      h.cleanup();
    }
  });

  it("reuses command_id for resolveApproval and launchHandoff retries after uncertain drops", async () => {
    const h = setupHarness({
      url: "wss://oap.example.com/ws",
      threads: [makeThread("thr_1")],
    });
    try {
      h.actions.selectThread("thr_1");
      h.store.applyEventBatch([
        {
          seq: 2,
          event_log_id: "log_act",
          event: {
            kind: "approval.requested",
            approval: {
              id: "apr_retry",
              thread_id: "thr_1",
              kind: "command",
              status: "pending",
              title: "Run tests",
              summary: "Run tests",
              created_at_ms: 1500,
            },
          },
        },
      ]);
      flush();

      const reconnect = () => {
        h.connection.connect();
        h.currentSocket().emitOpen();
        h.currentSocket().emitServerFrame({
          type: "connected",
          version: "2.0.0",
          event_log_id: "log_act",
          latest_seq: 2,
          server_time_ms: 2000,
        });
      };

      // 1. resolveApproval uncertain drop -> error notice shown, offline not_sent keeps the same
      // command_id, and successful retry reuses command_id and clears the stale notice.
      const apr1 = h.actions.resolveApproval("apr_retry", "allow_once", "ship it");
      const aprRpc1 = h.findRpcs("approval.resolve").at(-1)!;
      const aprCmdId1 = (aprRpc1.params as { command_id: string }).command_id;
      window.dispatchEvent(new Event("offline"));
      expect(await apr1).toBe(false);
      flush();
      expect(h.actions.threadNotice("thr_1")?.kind).toBe("error");

      // Offline not_sent right after uncertain drop MUST NOT discard the uncertain command_id.
      expect(await h.actions.resolveApproval("apr_retry", "allow_once", "ship it")).toBe(false);

      reconnect();
      const apr2 = h.actions.resolveApproval("apr_retry", "allow_once", "ship it");
      const aprRpc2 = h.findRpcs("approval.resolve").at(-1)!;
      expect((aprRpc2.params as { command_id: string }).command_id).toBe(aprCmdId1);
      h.currentSocket().emitServerFrame({
        type: "rpc_result",
        id: aprRpc2.id,
        result: {
          approval: {
            id: "apr_retry",
            thread_id: "thr_1",
            kind: "command",
            status: "allowed_once",
            title: "Run tests",
            summary: "Run tests",
            created_at_ms: 1500,
            resolved_at_ms: 2001,
          },
        },
      });
      expect(await apr2).toBe(true);
      flush();
      expect(h.actions.threadNotice("thr_1")).toBeNull();

      // approval.resolved over WebSocket without a retry clears its matching error notice
      // while preserving any unrelated notice on the same thread.
      h.store.applyEventBatch([
        {
          seq: 3,
          event_log_id: "log_act",
          event: {
            kind: "approval.requested",
            approval: {
              id: "apr_ws_clear",
              thread_id: "thr_1",
              kind: "command",
              status: "pending",
              title: "Clear me",
              summary: "Clear me",
              created_at_ms: 2100,
            },
          },
        },
        {
          seq: 4,
          event_log_id: "log_act",
          event: {
            kind: "approval.requested",
            approval: {
              id: "apr_ws_keep",
              thread_id: "thr_1",
              kind: "command",
              status: "pending",
              title: "Keep unrelated",
              summary: "Keep unrelated",
              created_at_ms: 2101,
            },
          },
        },
      ]);
      flush();
      const wsClearP = h.actions.resolveApproval("apr_ws_clear", "allow_once");
      window.dispatchEvent(new Event("offline"));
      expect(await wsClearP).toBe(false);
      flush();
      expect(h.actions.threadNotice("thr_1")?.kind).toBe("error");
      h.store.applyEventBatch([
        {
          seq: 5,
          event_log_id: "log_act",
          event: {
            kind: "approval.resolved",
            approval_id: "apr_ws_clear",
            thread_id: "thr_1",
            decision: "allow_once",
            resolved_at_ms: 2110,
          },
        },
      ]);
      flush();
      expect(h.actions.threadNotice("thr_1")).toBeNull();

      const wsKeepP = h.actions.resolveApproval("apr_ws_keep", "allow_once");
      expect(await wsKeepP).toBe(false);
      h.store.setThreadNotice("thr_1", { kind: "info", text: "Unrelated notice" });
      h.store.applyEventBatch([
        {
          seq: 6,
          event_log_id: "log_act",
          event: {
            kind: "approval.resolved",
            approval_id: "apr_ws_keep",
            thread_id: "thr_1",
            decision: "allow_once",
            resolved_at_ms: 2120,
          },
        },
      ]);
      flush();
      expect(h.actions.threadNotice("thr_1")?.text).toBe("Unrelated notice");
      h.store.setThreadNotice("thr_1", null);

      // Disconnected not_sent attempt mints a fresh command_id on the next connected call.
      reconnect();
      const apr3 = h.actions.resolveApproval("apr_retry", "allow_once", "ship it");
      const aprRpc3 = h.findRpcs("approval.resolve").at(-1)!;
      expect((aprRpc3.params as { command_id: string }).command_id).not.toBe(aprCmdId1);
      h.currentSocket().emitServerFrame({
        type: "rpc_result",
        id: aprRpc3.id,
        result: {
          approval: {
            id: "apr_retry",
            thread_id: "thr_1",
            kind: "command",
            status: "allowed_once",
            title: "Run tests",
            summary: "Run tests",
            created_at_ms: 1500,
            resolved_at_ms: 2002,
          },
        },
      });
      expect(await apr3).toBe(true);

      // 2. launchHandoff uncertain drop -> error notice shown, retry reuses command_id, clears
      // stale origin notice, does not downgrade fresher store state with a replayed creation
      // receipt, and mints a fresh command_id for a new handoff after success.
      const ho1 = h.actions.launchHandoff("ws_1", {
        originThreadId: "thr_1",
        title: "Handoff (Codex): Auth",
        harness: "codex",
        initialPrompt: "Continue cookie auth work",
      });
      const hoRpc1 = h.findRpcs("thread.create").at(-1)!;
      const hoCmdId1 = (hoRpc1.params as { command_id: string }).command_id;
      window.dispatchEvent(new Event("offline"));
      await expect(ho1).rejects.toThrow("Could not launch handoff thread");
      flush();
      expect(h.actions.threadNotice("thr_1")?.kind).toBe("error");

      // Simulate newer live thread state already arriving before the replayed receipt returns.
      h.store.upsertThread(
        makeThread("thr_handoff_1", {
          title: "Handoff (Codex): Auth",
          harness: "codex",
          status: "working",
          latest_turn_id: "trn_live",
          updated_at_ms: 9999,
        }),
      );

      reconnect();
      const ho2 = h.actions.launchHandoff("ws_1", {
        originThreadId: "thr_1",
        title: "Handoff (Codex): Auth",
        harness: "codex",
        initialPrompt: "Continue cookie auth work",
      });
      const hoRpc2 = h.findRpcs("thread.create").at(-1)!;
      expect((hoRpc2.params as { command_id: string }).command_id).toBe(hoCmdId1);
      h.currentSocket().emitServerFrame({
        type: "rpc_result",
        id: hoRpc2.id,
        result: {
          thread: makeThread("thr_handoff_1", {
            title: "Handoff (Codex): Auth",
            harness: "codex",
            status: "ready",
            updated_at_ms: 1000,
          }),
        },
      });
      const created = await ho2;
      flush();
      expect(created.id).toBe("thr_handoff_1");
      expect(h.actions.threadNotice("thr_1")).toBeNull();
      expect(h.store.getThread("thr_handoff_1")?.status).toBe("working");
      expect(h.store.getThread("thr_handoff_1")?.updated_at_ms).toBe(9999);

      const ho3 = h.actions.launchHandoff("ws_1", {
        originThreadId: "thr_1",
        title: "Handoff (Codex): Auth",
        harness: "codex",
        initialPrompt: "Continue cookie auth work",
      });
      const hoRpc3 = h.findRpcs("thread.create").at(-1)!;
      expect((hoRpc3.params as { command_id: string }).command_id).not.toBe(hoCmdId1);
      h.currentSocket().emitServerFrame({
        type: "rpc_result",
        id: hoRpc3.id,
        result: {
          thread: makeThread("thr_handoff_2", {
            title: "Handoff (Codex): Auth",
            harness: "codex",
          }),
        },
      });
      expect((await ho3).id).toBe("thr_handoff_2");
    } finally {
      h.cleanup();
    }
  });

  it("maps setThreadTriage precedence flags, advances selection on archive, clears when empty, and surfaces errors", async () => {
    const h = setupHarness({
      threads: [
        makeThread("thr_1", { workspace_id: "ws_1" }),
        makeThread("thr_2", { workspace_id: "ws_1" }),
      ],
    });
    try {
      h.actions.selectThread("thr_1");

      // Pin clears snoozed, settled, and archived.
      const pinP = h.actions.setThreadTriage("thr_1", { action: "pin" });
      const pinRpc = h.findRpcs("thread.set_triage").at(-1)!;
      expect(pinRpc.params).toMatchObject({
        thread_id: "thr_1",
        pinned: true,
        snoozed: false,
        settled: false,
        archived: false,
      });
      h.currentSocket().emitServerFrame({
        type: "rpc_result",
        id: pinRpc.id,
        result: { thread: makeThread("thr_1", { pinned: true, section: "pinned" }) },
      });
      expect(await pinP).toBe(true);
      expect(h.store.getThread("thr_1")?.pinned).toBe(true);

      // Snooze passes snoozed_until_ms and clears archived.
      const snoozeP = h.actions.setThreadTriage("thr_1", { action: "snooze", untilMs: 9_999_000 });
      const snoozeRpc = h.findRpcs("thread.set_triage").at(-1)!;
      expect(snoozeRpc.params).toMatchObject({
        thread_id: "thr_1",
        snoozed: true,
        snoozed_until_ms: 9_999_000,
        archived: false,
      });
      h.currentSocket().emitServerFrame({
        type: "rpc_result",
        id: snoozeRpc.id,
        result: {
          thread: makeThread("thr_1", {
            snoozed: true,
            snoozed_until_ms: 9_999_000,
            section: "snoozed",
          }),
        },
      });
      expect(await snoozeP).toBe(true);

      // Unsnooze clears snoozed and marks the selected thread visited.
      const unsnoozeP = h.actions.setThreadTriage("thr_1", { action: "unsnooze" });
      const unsnoozeRpc = h.findRpcs("thread.set_triage").at(-1)!;
      expect(unsnoozeRpc.params).toMatchObject({
        thread_id: "thr_1",
        snoozed: false,
        mark_visited: true,
      });
      h.currentSocket().emitServerFrame({
        type: "rpc_result",
        id: unsnoozeRpc.id,
        result: { thread: makeThread("thr_1", { snoozed: false, woke: false }) },
      });
      expect(await unsnoozeP).toBe(true);

      // Settle clears snoozed and archived.
      const settleP = h.actions.setThreadTriage("thr_1", { action: "settle" });
      const settleRpc = h.findRpcs("thread.set_triage").at(-1)!;
      expect(settleRpc.params).toMatchObject({
        thread_id: "thr_1",
        settled: true,
        snoozed: false,
        archived: false,
      });
      h.currentSocket().emitServerFrame({
        type: "rpc_result",
        id: settleRpc.id,
        result: { thread: makeThread("thr_1", { settled: true, section: "settled" }) },
      });
      expect(await settleP).toBe(true);

      // Archiving the active thread advances selection to sibling non-archived thread.
      const arch1P = h.actions.setThreadTriage("thr_1", { action: "archive" });
      const arch1Rpc = h.findRpcs("thread.set_triage").at(-1)!;
      h.currentSocket().emitServerFrame({
        type: "rpc_result",
        id: arch1Rpc.id,
        result: { thread: makeThread("thr_1", { archived: true, section: "archived" }) },
      });
      expect(await arch1P).toBe(true);
      flush();
      expect(h.getSelectedThreadId()).toBe("thr_2");
      const pendingDiffRpc = h.findRpcs("diff.get").at(-1)!;
      expect(pendingDiffRpc).toBeDefined();

      // Archiving the last visible thread clears selection and diff state.
      h.setDiffState({
        ...h.getDiffState(),
        data: makeDiff("thr_2", ["src/last.ts"]),
      });
      const arch2P = h.actions.setThreadTriage("thr_2", { action: "archive" });
      const arch2Rpc = h.findRpcs("thread.set_triage").at(-1)!;
      h.currentSocket().emitServerFrame({
        type: "rpc_result",
        id: arch2Rpc.id,
        result: { thread: makeThread("thr_2", { archived: true, section: "archived" }) },
      });
      expect(await arch2P).toBe(true);
      flush();
      expect(h.getSelectedThreadId()).toBeNull();
      expect(h.getDiffState().target).toBeNull();
      expect(h.getDiffState().data).toBeNull();

      // Late diff.get error from the archived thread must not reappear with no selection.
      h.currentSocket().emitServerFrame({
        type: "rpc_error",
        id: pendingDiffRpc.id,
        code: "internal_error",
        message: "late diff failure",
      });
      await Promise.resolve();
      await Promise.resolve();
      flush();
      expect(h.getDiffState().error).toBeNull();
      expect(h.getDiffState().data).toBeNull();

      // Unarchive sends archived: false; RPC error surfaces a thread error notice.
      const errP = h.actions.setThreadTriage("thr_1", { action: "unarchive" });
      const errRpc = h.findRpcs("thread.set_triage").at(-1)!;
      expect(errRpc.params).toMatchObject({ thread_id: "thr_1", archived: false });
      h.currentSocket().emitServerFrame({
        type: "rpc_error",
        id: errRpc.id,
        code: "internal_error",
        message: "storage unavailable",
      });
      expect(await errP).toBe(false);
      flush();
      expect(h.actions.threadNotice("thr_1")?.kind).toBe("error");
      expect(h.actions.threadNotice("thr_1")?.text).toContain("storage unavailable");
    } finally {
      h.cleanup();
    }
  });

  it("clears stale in-memory agent PTY bindings on reconnect when the restarted daemon reports them closed or absent", async () => {
    const h = setupHarness();
    try {
      const agentPtys = new Map<string, PtySessionState>();
      agentPtys.set("thr_1", {
        ptyId: "pty_agent_dead_listed",
        workspaceId: "ws_1",
        workspaceName: "main",
        purpose: "agent",
        threadId: "thr_1",
      });
      agentPtys.set("thr_2", {
        ptyId: "pty_agent_dead_evicted",
        workspaceId: "ws_1",
        workspaceName: "main",
        purpose: "agent",
        threadId: "thr_2",
      });

      const restoreActions = createCockpitActions({
        store: h.store,
        connection: h.connection,
        drafts: h.drafts,
        getSelectedThreadId: () => "thr_1",
        getDiffScope: () => "turn",
        getDiffState: () => h.getDiffState(),
        getPtyForWorkspace: () => undefined,
        getAgentPtyForThread: (tid) => agentPtys.get(tid),
        listAgentPtys: () => [...agentPtys.values()],
        onDiffState: h.setDiffState,
        onTranscriptLoading: () => undefined,
        onBusyGitAction: () => undefined,
        onPtySessionChanged: () => undefined,
        onAgentPtySessionChanged: (tid, session) => {
          if (session) agentPtys.set(tid, session);
          else agentPtys.delete(tid);
        },
        onThreadSelected: () => undefined,
      });

      restoreActions.restorePtys();
      await flushMicrotasks();

      const listRpc = h.findRpcs("pty.list").at(-1)!;
      h.currentSocket().emitServerFrame({
        type: "rpc_result",
        id: listRpc.id,
        result: {
          sessions: [
            {
              pty_id: "pty_agent_dead_listed",
              workspace_id: "ws_1",
              thread_id: "thr_1",
              purpose: "agent",
              cols: 80,
              rows: 24,
              closed: true,
              exit_code: 0,
            },
          ],
        },
      });
      await flushMicrotasks();

      // First attach hydrates closed metadata and clears thr_1's stale agent binding.
      const attach1 = h.findRpcs("pty.attach").at(-1)!;
      expect(attach1.params).toEqual({ pty_id: "pty_agent_dead_listed" });
      h.currentSocket().emitServerFrame({
        type: "rpc_result",
        id: attach1.id,
        result: {
          pty_id: "pty_agent_dead_listed",
          workspace_id: "ws_1",
          thread_id: "thr_1",
          purpose: "agent",
          scrollback: "",
          scrollback_seq: 0,
          closed: true,
          exit_code: 0,
        },
      });
      await flushMicrotasks();

      // Second attach checks thr_2's evicted agent binding; not_found clears it too.
      const attach2 = h.findRpcs("pty.attach").at(-1)!;
      expect(attach2.params).toEqual({ pty_id: "pty_agent_dead_evicted" });
      h.currentSocket().emitServerFrame({
        type: "rpc_error",
        id: attach2.id,
        code: "not_found",
        message: "pty session not found",
      });
      await flushMicrotasks();
      flush();

      expect(agentPtys.has("thr_1")).toBe(false);
      expect(agentPtys.has("thr_2")).toBe(false);
      expect(h.store.state.ptyOutput["pty_agent_dead_listed"]?.closed).toBe(true);
      expect(h.store.state.ptyOutput["pty_agent_dead_listed"]?.exitCode).toBe(0);
    } finally {
      h.cleanup();
    }
  });
});
