import { cleanup, fireEvent, render, screen, waitFor } from "@solidjs/testing-library";
import { createSignal, flush } from "solid-js";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "../src/App";
import type {
  DiffScope,
  RunEventRecord,
  SecretPromptRequestRecord,
  SessionDiffResponse,
  SessionReviewCommentRecord,
  ToolPermissionRequestRecord,
  UnifiedSessionRecord,
} from "../src/api";
import { DiffWorkspace } from "../src/components/DiffWorkspace";
import { SessionHeader } from "../src/components/SessionHeader";
import { SessionRail } from "../src/components/SessionRail";
import { ThreadPane } from "../src/components/ThreadPane";

afterEach(() => {
  cleanup();
});

const SAMPLE_SESSION: UnifiedSessionRecord = {
  id: "craft-abc123",
  kind: "craft",
  triage_bucket: "needs_approval",
  status: "active",
  mode: "craft",
  trust_mode: "vault_sandbox",
  billing_source: "vault_proxy",
  repo: "mattpjohnston/open-agent-platform",
  worktree_path: ".oap-worktrees/craft-abc123",
  harness: "native",
  model: "claude-sonnet",
  summary: "Implement Solid 2.0 cockpit",
  pinned_skills: ["frontend-craft", "go-craft"],
  pending_approvals: 1,
  pending_secrets: 1,
  pending_gates: 0,
  turn_count: 2,
  created_at: "2026-12-24T15:00:00Z",
  updated_at: "2026-12-24T15:05:00Z",
};

describe("Solid 2.0 cockpit components", () => {
  it("renders triage rail groups, trust badge, and pinned skills", () => {
    const onSelect = vi.fn();
    render(() => (
      <div>
        <SessionRail
          sessions={[SAMPLE_SESSION]}
          counts={{ needs_approval: 1, working: 0, verified: 0, snoozed: 0, archived: 0 }}
          selectedId={SAMPLE_SESSION.id}
          searchQuery=""
          onSearchChange={() => undefined}
          onSelectSession={onSelect}
          onOpenNewSession={() => undefined}
          canMutate={true}
          mobileVisible={true}
        />
        <SessionHeader
          session={SAMPLE_SESSION}
          canMutate={true}
          onUpdateTriage={() => undefined}
          onUpdateSkills={() => undefined}
          onOpenHandoff={() => undefined}
          onOpenBaroModal={() => undefined}
        />
      </div>
    ));

    expect(screen.getByTestId("trust-mode-badge").textContent).toBe(
      "Credential-Free Sandbox · Zero Egress",
    );
    expect(screen.getByTestId("billing-source-badge").textContent).toContain("vault_proxy");
    expect(screen.getByText("frontend-craft")).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: /mattpjohnston\/open-agent-platform/i }));
    expect(onSelect).toHaveBeenCalledWith("craft-abc123");
  });

  it("filters activity verbosity and clears secret input immediately on submit", async () => {
    const events: RunEventRecord[] = [
      {
        id: "e1",
        run_id: SAMPLE_SESSION.id,
        seq: 1,
        type: "user",
        timestamp: "2026-12-24T15:00:00Z",
        summary: "Start cockpit build",
      },
      {
        id: "e2",
        run_id: SAMPLE_SESSION.id,
        seq: 2,
        type: "tool_result",
        timestamp: "2026-12-24T15:01:00Z",
        summary: "go test passed",
        metadata: { tool_name: "bash", status: "passed", output: "ok ./internal/domain" },
      },
      {
        id: "e3",
        run_id: SAMPLE_SESSION.id,
        seq: 3,
        type: "assistant",
        timestamp: "2026-12-24T15:02:00Z",
        summary: "Ready for review",
      },
    ];
    const perms: ToolPermissionRequestRecord[] = [
      {
        id: "perm-1",
        session_id: SAMPLE_SESSION.id,
        tool_name: "git_push",
        summary: "Push verified branch",
        decision: "pending",
        created_at: "2026-12-24T15:02:30Z",
      },
    ];
    const secrets: SecretPromptRequestRecord[] = [
      {
        id: "sec-1",
        session_id: SAMPLE_SESSION.id,
        key_name: "STAGING_TOKEN",
        purpose: "Verify dry-run auth",
        status: "pending",
        created_at: "2026-12-24T15:03:00Z",
      },
    ];
    const onResolveSecret = vi.fn(async () => true);
    const onResolvePermission = vi.fn(async () => true);
    const onSendTurn = vi.fn(async () => false);

    render(() => (
      <ThreadPane
        sessionId={SAMPLE_SESSION.id}
        events={events}
        permissions={perms}
        secretPrompts={secrets}
        gates={[]}
        comments={[]}
        attachedCommentIds={[]}
        canMutate={true}
        busy={false}
        onToggleAttachedComment={() => undefined}
        onSendTurn={onSendTurn}
        onResolvePermission={onResolvePermission}
        onResolveSecret={onResolveSecret}
        onResolveGate={async () => true}
        onOpenHandoff={() => undefined}
        hasNextApproval={false}
      />
    ));

    expect(screen.getByText(/go test passed/)).toBeTruthy();

    // Switching to "Hide successful" hides routine passed tool cards.
    fireEvent.click(screen.getByRole("tab", { name: "Hide successful" }));
    flush();
    await waitFor(() => {
      expect(screen.queryByText(/go test passed/)).toBeNull();
    });
    expect(screen.getByText("Ready for review")).toBeTruthy();

    // Approve tool card calls callback.
    fireEvent.click(screen.getByRole("button", { name: "Approve Tool" }));
    expect(onResolvePermission).toHaveBeenCalledWith("perm-1", "approve");

    // Host secret input clears immediately after cancel AND submit.
    const secretInput = screen.getByLabelText("Secret value for STAGING_TOKEN") as HTMLInputElement;
    fireEvent.input(secretInput, { target: { value: "cancelled-secret" } });
    flush();
    fireEvent.click(screen.getByRole("button", { name: "Cancel" }));
    flush();
    expect(secretInput.value).toBe("");

    fireEvent.input(secretInput, { target: { value: "ephemeral-secret-value" } });
    flush();
    fireEvent.click(screen.getByRole("button", { name: "Provide Privately" }));
    flush();
    expect(onResolveSecret).toHaveBeenCalledWith("sec-1", "ephemeral-secret-value");
    expect(secretInput.value).toBe("");

    // Failed turn preserves operator draft text (Finding 13).
    const composer = screen.getByLabelText(
      "Send message or steer active session",
    ) as HTMLTextAreaElement;
    fireEvent.input(composer, { target: { value: "Keep this draft on failure" } });
    flush();
    fireEvent.click(screen.getByTestId("send-turn-btn"));
    await waitFor(() => {
      expect(onSendTurn).toHaveBeenCalled();
    });
    expect(composer.value).toBe("Keep this draft on failure");
  });

  it("toggles unified/split diff and opens inline comment editor on line click", async () => {
    const diff: SessionDiffResponse = {
      session_id: SAMPLE_SESSION.id,
      scope: "turn",
      base_commit: "abc123",
      verify_status: "passed",
      patch: [
        "diff --git a/src/app.ts b/src/app.ts",
        "--- a/src/app.ts",
        "+++ b/src/app.ts",
        "@@ -1,2 +1,3 @@",
        " const a = 1;",
        "-const b = 2;",
        "+const b = 3;",
        "+const c = 4;",
        "",
      ].join("\n"),
      excluded_base_drift_files: ["rebase-noise.txt"],
      review_guide: [{ file_path: "src/app.ts", added: 2, removed: 1, hunks: 1, category: "core" }],
    };
    const comments: SessionReviewCommentRecord[] = [];
    const onAddComment = vi.fn(async () => true);

    render(() => (
      <DiffWorkspace
        sessionId={SAMPLE_SESSION.id}
        diff={diff}
        diffBlocked={false}
        scope="turn"
        onScopeChange={() => undefined}
        comments={comments}
        publications={[]}
        canMutate={true}
        busy={false}
        onAddComment={onAddComment}
        onDeleteComment={async () => true}
        onPublish={async () => true}
        mobileVisible={true}
      />
    ));

    expect(screen.getByTestId("excluded-drift-badge").textContent).toContain("rebase-noise.txt");
    expect(screen.getByTestId("unified-diff-table")).toBeTruthy();

    fireEvent.click(screen.getByRole("tab", { name: "Split" }));
    flush();
    expect(await screen.findByTestId("split-diff-table")).toBeTruthy();

    fireEvent.click(screen.getByRole("tab", { name: "Unified" }));
    flush();
    const lineBtn = await screen.findByLabelText("Comment on src/app.ts new line 2");
    fireEvent.click(lineBtn);
    flush();
    const textarea = await screen.findByLabelText("Review comment body");
    fireEvent.input(textarea, { target: { value: "Keep b immutable." } });
    flush();
    fireEvent.click(screen.getByRole("button", { name: "Attach Comment" }));

    expect(onAddComment).toHaveBeenCalledWith(
      expect.objectContaining({
        file_path: "src/app.ts",
        line_start: 2,
        body: "Keep b immutable.",
      }),
    );
  });

  it("clears inline comment anchor and hides stale review guide when diff scope changes", async () => {
    const diff: SessionDiffResponse = {
      session_id: SAMPLE_SESSION.id,
      scope: "turn",
      base_commit: "abc123",
      verify_status: "passed",
      patch: [
        "diff --git a/src/app.ts b/src/app.ts",
        "--- a/src/app.ts",
        "+++ b/src/app.ts",
        "@@ -1,1 +1,2 @@",
        " const a = 1;",
        "+const b = 2;",
        "",
      ].join("\n"),
      excluded_base_drift_files: [],
      review_guide: [{ file_path: "src/app.ts", added: 1, removed: 0, hunks: 1, category: "core" }],
    };
    const [scope, setScope] = createSignal<DiffScope>("turn");

    render(() => (
      <DiffWorkspace
        sessionId={SAMPLE_SESSION.id}
        diff={diff}
        diffBlocked={false}
        scope={scope()}
        onScopeChange={setScope}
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

    expect(screen.getByTestId("review-guide")).toBeTruthy();
    fireEvent.click(await screen.findByLabelText("Comment on src/app.ts new line 2"));
    flush();
    expect(await screen.findByLabelText("Review comment body")).toBeTruthy();

    // Switching scope while diff prop still carries scope="turn" must clear anchor and hide stale review guide.
    setScope("branch");
    flush();
    await waitFor(() => {
      expect(screen.queryByLabelText("Review comment body")).toBeNull();
      expect(screen.queryByTestId("review-guide")).toBeNull();
    });
  });

  it("mounts and unmounts full App cleanly in Solid 2.0 dev mode and skips SSE on terminal runs", async () => {
    const terminalRun: UnifiedSessionRecord = {
      id: "run-terminal-1",
      kind: "run",
      triage_bucket: "verified",
      status: "succeeded",
      mode: "chore",
      trust_mode: "vault_sandbox",
      billing_source: "vault_proxy",
      repo: "org/completed-run",
      harness: "exec",
      summary: "Finished verification run",
      pending_approvals: 0,
      pending_secrets: 0,
      pending_gates: 0,
      turn_count: 1,
      created_at: "2026-12-24T15:00:00Z",
      updated_at: "2026-12-24T15:01:00Z",
    };

    const requestedUrls: string[] = [];
    const mockFetch = vi.fn(async (input: RequestInfo | URL) => {
      const url =
        typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      requestedUrls.push(url);
      const jsonResp = (body: unknown) =>
        new Response(JSON.stringify(body), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      if (url.endsWith("/api/v1/health")) {
        return jsonResp({
          status: "ok",
          workers_online: 1,
          queue: { craft_queued: 0, chore_queued: 0, active_runs: 0 },
        });
      }
      if (url.endsWith("/api/v1/auth/me")) {
        return jsonResp({ authenticated: true, role: "operator", auth_method: "bearer" });
      }
      if (url.endsWith("/api/v1/system/status")) {
        return jsonResp({
          pace: { status: "unavailable" },
          baro: { status: "unavailable" },
          cede: { status: "unavailable" },
        });
      }
      if (url.endsWith("/api/v1/routing/status")) {
        return jsonResp({ providers: [] });
      }
      if (url.endsWith("/api/v1/sessions")) {
        return jsonResp({
          sessions: [terminalRun],
          counts: { needs_approval: 0, working: 0, verified: 1, snoozed: 0, archived: 0 },
        });
      }
      if (url.endsWith(`/api/v1/sessions/${terminalRun.id}`)) {
        return jsonResp({
          session: terminalRun,
          comments: [],
          permissions: [],
          secret_prompts: [],
          gates: [],
          publications: [],
          ephemeral_secrets_present: 0,
        });
      }
      if (url.includes(`/api/v1/sessions/${terminalRun.id}/events`)) {
        return jsonResp([]);
      }
      if (url.includes(`/api/v1/sessions/${terminalRun.id}/diff`)) {
        return jsonResp({
          session_id: terminalRun.id,
          scope: "turn",
          patch: "",
          review_guide: [],
        });
      }
      return jsonResp({});
    });

    vi.stubGlobal("fetch", mockFetch);
    try {
      const { unmount } = render(() => <App />);
      await waitFor(() => {
        expect(screen.getByTestId("auth-role-pill").textContent).toContain("operator");
      });
      await waitFor(() => {
        expect(screen.getByTestId("session-rail").textContent).toContain("org/completed-run");
      });
      // Terminal legacy runs must NOT open a live SSE stream (?stream=1).
      expect(requestedUrls.some((u) => u.includes("stream=1"))).toBe(false);
      unmount();
    } finally {
      vi.unstubAllGlobals();
    }
  });
});
