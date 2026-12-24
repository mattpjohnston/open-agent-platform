import { cleanup, fireEvent, render, screen, waitFor } from "@solidjs/testing-library";
import { createSignal, flush } from "solid-js";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "../src/App";
import { ThreadPane } from "../src/components/ThreadPane";
import type { SessionDetailResponse, UnifiedSessionRecord } from "../src/api";

const BASE_SESSION: UnifiedSessionRecord = {
  id: "craft-review-1",
  kind: "craft",
  triage_bucket: "needs_approval",
  status: "active",
  mode: "craft",
  interaction_mode: "build",
  effort: "high",
  trust_mode: "native_local",
  billing_source: "local_auth",
  repo: "org/review-repo",
  harness: "native",
  model: "claude-sonnet-4-6",
  summary: "Review regression test",
  pending_approvals: 1,
  pending_secrets: 0,
  pending_gates: 0,
  turn_count: 1,
  created_at: "2026-12-24T16:00:00Z",
  updated_at: "2026-12-24T16:05:00Z",
};

const BASE_DETAIL: SessionDetailResponse = {
  session: BASE_SESSION,
  entries: [],
  checkpoints: [],
  comments: [],
  permissions: [
    {
      id: "perm-1",
      session_id: BASE_SESSION.id,
      tool_name: "bash",
      summary: "Run deployment command",
      decision: "pending",
      created_at: "2026-12-24T16:00:00Z",
    },
  ],
  secret_prompts: [],
  gates: [],
  publications: [],
};

function makeSSEStreamResponse(
  onController: (ctrl: ReadableStreamDefaultController<Uint8Array>) => void,
): Response {
  const stream = new ReadableStream<Uint8Array>({
    start(controller) {
      onController(controller);
    },
  });
  return new Response(stream, {
    status: 200,
    headers: { "Content-Type": "text/event-stream" },
  });
}

function mockAuxiliaryEndpoint(url: string): Response | null {
  if (url.includes("/api/v1/system/status")) {
    return new Response(
      JSON.stringify({
        checked_at: "2026-12-24T16:00:00Z",
        pace: { status: "unavailable" },
        baro: { status: "unavailable" },
        cede: { status: "unavailable" },
      }),
      { status: 200 },
    );
  }
  if (url.includes("/api/v1/routing/status")) {
    return new Response(
      JSON.stringify({
        checked_at: "2026-12-24T16:00:00Z",
        pace: { available: false, checked_at: "2026-12-24T16:00:00Z", max_age_sec: 300 },
        active_claims: [],
        roles: [],
      }),
      { status: 200 },
    );
  }
  if (url.includes("/api/v1/routing/options")) {
    return new Response(
      JSON.stringify({
        checked_at: "2026-12-24T16:00:00Z",
        effort_levels: ["low", "medium", "high", "xhigh"],
        trust_modes: [],
        harnesses: [],
        roles: [],
        pace: { available: false, checked_at: "2026-12-24T16:00:00Z", max_age_sec: 300 },
        cache_invalidation_warning: "Switching invalidates prompt cache.",
      }),
      { status: 200 },
    );
  }
  if (url.includes("/api/v1/push/subscriptions")) {
    return new Response(JSON.stringify({ count: 0, subscriptions: [] }), { status: 200 });
  }
  return null;
}

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
  window.localStorage.clear();
  window.sessionStorage.clear();
  delete (window as unknown as { __TAURI_INTERNALS__?: unknown }).__TAURI_INTERNALS__;
});

describe("Adversarial review fixes (Findings #3, #6, #10)", () => {
  it("Finding #3: server.connected SSE handshake refreshes BOTH session list and active session detail/diff", async () => {
    let globalCtrl: ReadableStreamDefaultController<Uint8Array> | null = null;
    const encoder = new TextEncoder();

    let listCalls = 0;
    let detailCalls = 0;
    let diffCalls = 0;

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input: RequestInfo | URL) => {
      const url =
        typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url.includes("/api/v1/auth/me")) {
        return new Response(
          JSON.stringify({ authenticated: true, role: "operator", subject: "op" }),
          { status: 200 },
        );
      }
      if (url.includes("/api/v1/health")) {
        return new Response(
          JSON.stringify({ status: "ok", workers_online: 0, workers_draining: 0 }),
          { status: 200 },
        );
      }
      if (url.includes("/api/v1/events/stream")) {
        return makeSSEStreamResponse((ctrl) => {
          globalCtrl = ctrl;
        });
      }
      if (url.includes(`/api/v1/sessions/${BASE_SESSION.id}/events?stream=1`)) {
        return makeSSEStreamResponse(() => {});
      }
      if (url.includes(`/api/v1/sessions/${BASE_SESSION.id}/events`)) {
        return new Response(JSON.stringify([]), { status: 200 });
      }
      if (url.includes(`/api/v1/sessions/${BASE_SESSION.id}/diff`)) {
        diffCalls++;
        return new Response(
          JSON.stringify({
            session_id: BASE_SESSION.id,
            scope: "turn",
            base_commit: "abc",
            verify_status: "passed",
            patch: "",
            excluded_base_drift_files: [],
            review_guide: [],
          }),
          { status: 200 },
        );
      }
      if (url.endsWith(`/api/v1/sessions/${BASE_SESSION.id}`)) {
        detailCalls++;
        return new Response(JSON.stringify(BASE_DETAIL), { status: 200 });
      }
      if (url.endsWith("/api/v1/sessions")) {
        listCalls++;
        return new Response(
          JSON.stringify({
            sessions: [BASE_SESSION],
            counts: { needs_approval: 1, working: 0, verified: 0, snoozed: 0, archived: 0 },
          }),
          { status: 200 },
        );
      }
      const aux = mockAuxiliaryEndpoint(url);
      if (aux) return aux;
      return new Response(JSON.stringify({}), { status: 200 });
    });

    render(() => <App />);
    await waitFor(() => {
      expect(detailCalls).toBeGreaterThanOrEqual(1);
      expect(diffCalls).toBeGreaterThanOrEqual(1);
      expect(globalCtrl).not.toBeNull();
    });

    const beforeList = listCalls;
    const beforeDetail = detailCalls;
    const beforeDiff = diffCalls;

    // Emit a reconnect server.connected SSE frame -> must refresh list + active detail + active diff!
    globalCtrl!.enqueue(
      encoder.encode(
        `event: oap-event\ndata: ${JSON.stringify({
          type: "server.connected",
          connected_at: "2026-12-24T16:10:00Z",
          counts: { needs_approval: 1, working: 0, verified: 0, snoozed: 0, archived: 0 },
        })}\n\n`,
      ),
    );

    await waitFor(() => {
      expect(listCalls).toBeGreaterThan(beforeList);
      expect(detailCalls).toBeGreaterThan(beforeDetail);
      expect(diffCalls).toBeGreaterThan(beforeDiff);
    });
  });

  it("Finding #6: ignores repeat & document.body digit keys, approves only when approval container is focused, and restores composer focus after send", async () => {
    let approveCalls = 0;

    vi.spyOn(globalThis, "fetch").mockImplementation(
      async (input: RequestInfo | URL, init?: RequestInit) => {
        const url =
          typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
        if (url.includes("/permissions/perm-1/approve") && init?.method === "POST") {
          approveCalls++;
          return new Response(
            JSON.stringify({ ...BASE_DETAIL.permissions[0], decision: "approved" }),
            { status: 200 },
          );
        }
        if (url.includes("/api/v1/auth/me")) {
          return new Response(
            JSON.stringify({ authenticated: true, role: "operator", subject: "op" }),
            { status: 200 },
          );
        }
        if (url.includes("/api/v1/health")) {
          return new Response(
            JSON.stringify({ status: "ok", workers_online: 0, workers_draining: 0 }),
            { status: 200 },
          );
        }
        if (url.includes("/api/v1/events/stream") || url.includes("stream=1")) {
          return makeSSEStreamResponse(() => {});
        }
        if (url.includes(`/api/v1/sessions/${BASE_SESSION.id}/events`)) {
          return new Response(JSON.stringify([]), { status: 200 });
        }
        if (url.includes(`/api/v1/sessions/${BASE_SESSION.id}/diff`)) {
          return new Response(
            JSON.stringify({
              session_id: BASE_SESSION.id,
              scope: "turn",
              base_commit: "abc",
              verify_status: "passed",
              patch: "",
              excluded_base_drift_files: [],
              review_guide: [],
            }),
            { status: 200 },
          );
        }
        if (url.endsWith(`/api/v1/sessions/${BASE_SESSION.id}`)) {
          return new Response(JSON.stringify(BASE_DETAIL), { status: 200 });
        }
        if (url.endsWith("/api/v1/sessions")) {
          return new Response(
            JSON.stringify({
              sessions: [BASE_SESSION],
              counts: { needs_approval: 1, working: 0, verified: 0, snoozed: 0, archived: 0 },
            }),
            { status: 200 },
          );
        }
        const aux = mockAuxiliaryEndpoint(url);
        if (aux) return aux;
        return new Response(JSON.stringify({}), { status: 200 });
      },
    );

    render(() => <App />);
    const permCard = await screen.findByTestId("permission-card-perm-1");

    // 1. Bare "1" dispatched from document.body MUST NOT approve!
    document.body.focus();
    fireEvent.keyDown(document.body, { key: "1" });
    flush();
    expect(approveCalls).toBe(0);

    // 2. Held repeat "1" (repeat: true) even inside approval container MUST NOT approve!
    permCard.focus();
    fireEvent.keyDown(permCard, { key: "1", repeat: true });
    flush();
    expect(approveCalls).toBe(0);

    // 3. Explicit non-repeating "1" while focused inside approval container approves cleanly!
    fireEvent.keyDown(permCard, { key: "1", repeat: false });
    await waitFor(() => {
      expect(approveCalls).toBe(1);
    });
    cleanup();

    // 4. Composer regains focus automatically once busy clears after submitting a turn.
    const [busySig, setBusySig] = createSignal(false);
    const onSendTurn = vi.fn(async () => {
      setBusySig(true);
      flush();
      // Simulate browser dropping focus to document.body when disabled.
      (document.activeElement as HTMLElement | null)?.blur?.();
      await Promise.resolve();
      setBusySig(false);
      flush();
      return true;
    });

    render(() => (
      <ThreadPane
        sessionId={BASE_SESSION.id}
        session={BASE_SESSION}
        events={[]}
        permissions={[]}
        secretPrompts={[]}
        gates={[]}
        comments={[]}
        attachedCommentIds={[]}
        canMutate={true}
        busy={busySig()}
        onToggleAttachedComment={() => undefined}
        onSendTurn={onSendTurn}
        onResolvePermission={async () => true}
        onResolveSecret={async () => true}
        onResolveGate={async () => true}
        onOpenHandoff={() => undefined}
        hasNextApproval={false}
      />
    ));

    const composer = screen.getByLabelText(
      "Send message or steer active session",
    ) as HTMLTextAreaElement;
    composer.focus();
    expect(document.activeElement).toBe(composer);
    fireEvent.input(composer, { target: { value: "Keep focus here" } });
    flush();
    fireEvent.keyDown(composer, { key: "Enter" });

    await waitFor(() => {
      expect(onSendTurn).toHaveBeenCalledTimes(1);
      expect(document.activeElement).toBe(composer);
    });
  });

  it("Finding #10: prefills New Session repo from oap://open?dir=/repo/foo even when queued before auth completes", async () => {
    let resolveAuth!: (res: Response) => void;
    const authPromise = new Promise<Response>((resolve) => {
      resolveAuth = resolve;
    });

    // Also test Tauri cockpit_ready command draining a cold-start dir deep link!
    const invokeMock = vi.fn(async (cmd: string) => {
      if (cmd === "cockpit_ready") {
        return [{ kind: "new-session", dir: "/repo/foo" }];
      }
      return [];
    });
    (
      window as unknown as { __TAURI_INTERNALS__: { invoke: typeof invokeMock } }
    ).__TAURI_INTERNALS__ = {
      invoke: invokeMock,
    };

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input: RequestInfo | URL) => {
      const url =
        typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url.includes("/api/v1/auth/me")) {
        return authPromise;
      }
      if (url.includes("/api/v1/health")) {
        return new Response(
          JSON.stringify({ status: "ok", workers_online: 0, workers_draining: 0 }),
          { status: 200 },
        );
      }
      if (url.includes("/api/v1/events/stream") || url.includes("stream=1")) {
        return makeSSEStreamResponse(() => {});
      }
      if (url.endsWith("/api/v1/sessions")) {
        return new Response(
          JSON.stringify({
            sessions: [],
            counts: { needs_approval: 0, working: 0, verified: 0, snoozed: 0, archived: 0 },
          }),
          { status: 200 },
        );
      }
      const aux = mockAuxiliaryEndpoint(url);
      if (aux) return aux;
      return new Response(JSON.stringify({}), { status: 200 });
    });

    render(() => <App />);

    // Deep link arrives via cockpit_ready BEFORE auth finishes -> modal must not open prematurely.
    await waitFor(() => {
      expect(invokeMock).toHaveBeenCalledWith("cockpit_ready");
    });
    expect(screen.queryByTestId("new-session-modal")).toBeNull();

    // Now auth resolves as operator -> buffered deep link drains and prefills /repo/foo!
    resolveAuth(
      new Response(JSON.stringify({ authenticated: true, role: "operator", subject: "op" }), {
        status: 200,
      }),
    );

    const modal = await screen.findByTestId("new-session-modal");
    expect(modal).toBeTruthy();
    const repoInput = screen.getByLabelText("Repository") as HTMLInputElement;
    expect(repoInput.value).toBe("/repo/foo");

    // Live CustomEvent with a new dir while authenticated also updates the repo input.
    fireEvent.click(screen.getByRole("button", { name: "Close" }));
    flush();
    window.dispatchEvent(new CustomEvent("oap:new-session", { detail: { dir: "/repo/live-bar" } }));
    await waitFor(() => {
      expect((screen.getByLabelText("Repository") as HTMLInputElement).value).toBe(
        "/repo/live-bar",
      );
    });
  });

  it("Round 2 Finding #7: defers cold-start oap://needs-approval until listSessions resolves without flashing empty notice", async () => {
    const workingSession: UnifiedSessionRecord = {
      ...BASE_SESSION,
      id: "craft-working-first",
      triage_bucket: "working",
      pending_approvals: 0,
      summary: "Working session first in list",
    };
    const approvalSession: UnifiedSessionRecord = {
      ...BASE_SESSION,
      id: "craft-needs-approval-target",
      triage_bucket: "needs_approval",
      pending_approvals: 1,
      summary: "Awaiting operator approval",
    };
    const approvalDetail: SessionDetailResponse = {
      ...BASE_DETAIL,
      session: approvalSession,
      permissions: [
        {
          id: "perm-target-1",
          session_id: approvalSession.id,
          tool_name: "bash",
          summary: "Approve target deployment",
          decision: "pending",
          created_at: "2026-12-24T16:00:00Z",
        },
      ],
    };
    const workingDetail: SessionDetailResponse = {
      ...BASE_DETAIL,
      session: workingSession,
      permissions: [],
    };

    let resolveSessions!: (res: Response) => void;
    const sessionsPromise = new Promise<Response>((resolve) => {
      resolveSessions = resolve;
    });

    const invokeMock = vi.fn(async (cmd: string) => {
      if (cmd === "cockpit_ready") {
        return [{ kind: "next-approval" }];
      }
      return [];
    });
    (
      window as unknown as { __TAURI_INTERNALS__: { invoke: typeof invokeMock } }
    ).__TAURI_INTERNALS__ = {
      invoke: invokeMock,
    };

    vi.spyOn(globalThis, "fetch").mockImplementation(async (input: RequestInfo | URL) => {
      const url =
        typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (url.includes("/api/v1/auth/me")) {
        return new Response(
          JSON.stringify({ authenticated: true, role: "operator", subject: "op" }),
          { status: 200 },
        );
      }
      if (url.includes("/api/v1/health")) {
        return new Response(
          JSON.stringify({ status: "ok", workers_online: 0, workers_draining: 0 }),
          { status: 200 },
        );
      }
      if (url.includes("/api/v1/events/stream") || url.includes("stream=1")) {
        return makeSSEStreamResponse(() => {});
      }
      if (url.endsWith("/api/v1/sessions")) {
        return sessionsPromise;
      }
      if (url.endsWith(`/api/v1/sessions/${approvalSession.id}`)) {
        return new Response(JSON.stringify(approvalDetail), { status: 200 });
      }
      if (url.endsWith(`/api/v1/sessions/${workingSession.id}`)) {
        return new Response(JSON.stringify(workingDetail), { status: 200 });
      }
      if (url.includes("/events")) {
        return new Response(JSON.stringify([]), { status: 200 });
      }
      if (url.includes("/diff")) {
        return new Response(
          JSON.stringify({
            session_id: approvalSession.id,
            scope: "turn",
            base_commit: "abc",
            verify_status: "passed",
            patch: "",
            excluded_base_drift_files: [],
            review_guide: [],
          }),
          { status: 200 },
        );
      }
      const aux = mockAuxiliaryEndpoint(url);
      if (aux) return aux;
      return new Response(JSON.stringify({}), { status: 200 });
    });

    render(() => <App />);

    // Auth resolves immediately while listSessions is still pending; deep link MUST stay queued
    // and MUST NOT prematurely flash "No sessions awaiting approval.".
    await waitFor(() => {
      expect(invokeMock).toHaveBeenCalledWith("cockpit_ready");
    });
    await Promise.resolve();
    flush();
    expect(screen.queryByText("No sessions awaiting approval.")).toBeNull();

    // Resolve listSessions -> queued oap://needs-approval drains and selects the approval session!
    resolveSessions(
      new Response(
        JSON.stringify({
          sessions: [workingSession, approvalSession],
          counts: { needs_approval: 1, working: 1, verified: 0, snoozed: 0, archived: 0 },
        }),
        { status: 200 },
      ),
    );

    const permCard = await screen.findByTestId("permission-card-perm-target-1");
    expect(permCard).toBeTruthy();
    expect(screen.queryByText("No sessions awaiting approval.")).toBeNull();
  });
});
