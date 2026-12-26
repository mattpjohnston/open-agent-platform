import { cleanup, fireEvent, render, screen } from "@solidjs/testing-library";
import { createSignal, flush } from "solid-js";
import { afterEach, describe, expect, it, vi } from "vitest";
import type {
  HumanPromptRequestRecord,
  SessionArtifactRecord,
  UnifiedSessionRecord,
} from "../src/api";
import { ArtifactsWorkspace } from "../src/components/ArtifactsWorkspace";
import { MermaidView, parseMermaidDiagram } from "../src/components/MermaidView";
import { HandoffModal } from "../src/components/Modals";
import { PortalsWorkspace } from "../src/components/PortalsWorkspace";
import {
  PrototypeFrame,
  SANDBOXED_PROTOTYPE_CSP,
  buildSandboxedPrototypeDoc,
} from "../src/components/PrototypeFrame";
import { ThreadPane } from "../src/components/ThreadPane";

afterEach(() => {
  cleanup();
});

describe("Wave 2 Authoring Components (#123)", () => {
  it("parses and renders clickable Mermaid flowcharts and sequence diagrams without innerHTML", () => {
    const flow = parseMermaidDiagram(
      "flowchart LR\n  A[Control Plane] -->|proxy| B[Loopback App]\n  B -.-> C(Widget)",
    );
    expect(flow.kind).toBe("flow");
    if (flow.kind === "flow") {
      expect(flow.nodes.map((n) => n.id)).toEqual(["A", "B", "C"]);
      expect(flow.edges).toHaveLength(2);
    }

    const onSelect = vi.fn();
    render(() => (
      <MermaidView
        source={"flowchart TD\n  Plan[Plan Step] --> Verify[Offline Verify]"}
        onSelectNode={onSelect}
      />
    ));
    expect(document.querySelector('svg[role="group"]')).not.toBeNull();
    const node = document.querySelector('[data-mermaid-node="Verify"]') as HTMLElement | null;
    expect(node).not.toBeNull();
    fireEvent.click(node!);
    flush();
    expect(onSelect).toHaveBeenCalledWith({ id: "Verify", label: "Offline Verify" });
    expect(screen.getByTestId("mermaid-selected-node").textContent).toContain("Verify");
  });

  it("blocks saving unresolved merge conflict markers in ArtifactsWorkspace", async () => {
    const art: SessionArtifactRecord = {
      id: "art-conflict",
      session_id: "craft-1",
      title: "Conflict Doc",
      kind: "markdown",
      content: "line 1",
      revision: 1,
      created_at: "2026-12-24T00:00:00Z",
      updated_at: "2026-12-24T00:00:00Z",
    };
    const onSave = vi.fn();
    render(() => (
      <ArtifactsWorkspace
        sessionId="craft-1"
        artifacts={[art]}
        commentsByArtifact={{}}
        canMutate={true}
        busy={false}
        onRefreshArtifacts={vi.fn().mockResolvedValue(undefined)}
        onSelectArtifact={vi.fn().mockResolvedValue(undefined)}
        onCreateArtifact={vi.fn().mockResolvedValue(null)}
        onSaveArtifactCAS={onSave}
        onAddArtifactComment={vi.fn().mockResolvedValue(true)}
        onAttachComposerChip={vi.fn()}
      />
    ));
    const editor = screen.getByTestId("artifact-editor") as HTMLTextAreaElement;
    fireEvent.input(editor, {
      target: { value: "<<<<<<< yours\nmine\n=======\ntheirs\n>>>>>>> server" },
    });
    flush();
    expect((screen.getByTestId("save-artifact-btn") as HTMLButtonElement).disabled).toBe(true);
    expect(onSave).not.toHaveBeenCalled();
  });

  it("enforces strict sandbox='allow-scripts' (NO allow-same-origin) and zero-egress CSP in PrototypeFrame", () => {
    const doc = buildSandboxedPrototypeDoc("<h1>Demo</h1><script>1+1</script>");
    expect(doc).toContain(SANDBOXED_PROTOTYPE_CSP);
    expect(doc).toContain("connect-src 'none'");

    // <header> fragment must NOT be confused with <head>
    const hdrDoc = buildSandboxedPrototypeDoc("<header><h1>Pricing €10</h1></header>");
    expect(hdrDoc.startsWith("<!doctype html><html><head>")).toBe(true);
    expect(hdrDoc).toContain("<body><header><h1>Pricing €10</h1></header></body>");

    render(() => <PrototypeFrame title="Checkout Mockup" html="<div>Mock</div>" />);
    const badge = screen.getByTestId("prototype-security-badge");
    expect(badge.textContent).toContain("Sandboxed · No network · No origin access");

    const frame = screen.getByTestId("prototype-iframe") as HTMLIFrameElement;
    expect(frame.getAttribute("sandbox")).toBe("allow-scripts");
    expect(frame.getAttribute("sandbox")).not.toContain("allow-same-origin");
    expect(frame.getAttribute("srcdoc")).toContain("connect-src 'none'");
  });

  it("handles collaborative artifact CAS conflict bar and selection comment chip attachment", async () => {
    const art: SessionArtifactRecord = {
      id: "art-1",
      session_id: "craft-1",
      title: "Architecture Notes",
      kind: "markdown",
      content: "# Intro\nline A\nline B",
      revision: 1,
      created_at: "2026-12-24T00:00:00Z",
      updated_at: "2026-12-24T00:00:00Z",
    };
    const onSaveCAS = vi.fn().mockResolvedValue({
      ok: false,
      conflict: {
        error: "revision_conflict",
        artifact_id: "art-1",
        expected_revision: 1,
        server_revision: 2,
        server_content: "# Intro\nline A server\nline B",
        base_content: "# Intro\nline A\nline B",
        merged_content: "# Intro\nline A server\nline B mine",
        has_conflict: false,
        conflict_blocks: 0,
      },
    });
    const onAttachChip = vi.fn();

    render(() => (
      <ArtifactsWorkspace
        sessionId="craft-1"
        artifacts={[art]}
        commentsByArtifact={{
          "art-1": [
            {
              id: "ac-1",
              artifact_id: "art-1",
              session_id: "craft-1",
              start_line: 2,
              end_line: 2,
              quote: "line A",
              body: "Tighten invariant",
              resolved: false,
              created_at: "2026-12-24T00:00:00Z",
            },
          ],
        }}
        canMutate={true}
        busy={false}
        onRefreshArtifacts={vi.fn().mockResolvedValue(undefined)}
        onSelectArtifact={vi.fn().mockResolvedValue(undefined)}
        onCreateArtifact={vi.fn().mockResolvedValue(null)}
        onSaveArtifactCAS={onSaveCAS}
        onAddArtifactComment={vi.fn().mockResolvedValue(true)}
        onAttachComposerChip={onAttachChip}
      />
    ));

    fireEvent.click(screen.getByTestId("save-artifact-btn"));
    await Promise.resolve();
    flush();
    expect(await screen.findByTestId("artifact-conflict-bar")).toBeTruthy();

    fireEvent.click(screen.getByTestId("artifact-apply-merge-btn"));
    flush();
    expect((screen.getByTestId("artifact-editor") as HTMLTextAreaElement).value).toBe(
      "# Intro\nline A server\nline B mine",
    );

    fireEvent.click(screen.getByTestId("attach-art-comment-ac-1"));
    expect(onAttachChip).toHaveBeenCalledWith(
      expect.objectContaining({ kind: "artifact_comment", id: "artc-ac-1" }),
    );
  });

  it("renders interactive HumanPromptRequest ask_user_choice card and submits structured answer", async () => {
    const onRespond = vi.fn().mockResolvedValue(true);
    const prompt: HumanPromptRequestRecord = {
      id: "hp-1",
      session_id: "craft-1",
      kind: "ask_user_choice",
      title: "Select migration strategy",
      allow_other: true,
      options: [
        { id: "safe", label: "Expand & contract", description: "Zero downtime" },
        { id: "direct", label: "Direct alter", description: "Fast local dev" },
      ],
      status: "pending",
      created_at: "2026-12-24T00:00:00Z",
    };

    render(() => (
      <ThreadPane
        sessionId="craft-1"
        events={[]}
        permissions={[]}
        secretPrompts={[]}
        humanPrompts={[prompt]}
        gates={[]}
        comments={[]}
        attachedCommentIds={[]}
        canMutate={true}
        busy={false}
        onToggleAttachedComment={vi.fn()}
        onSendTurn={vi.fn().mockResolvedValue(true)}
        onResolvePermission={vi.fn().mockResolvedValue(true)}
        onResolveSecret={vi.fn().mockResolvedValue(true)}
        onResolveGate={vi.fn().mockResolvedValue(true)}
        onRespondHumanPrompt={onRespond}
        onOpenHandoff={vi.fn()}
        hasNextApproval={false}
      />
    ));

    expect(screen.getByTestId("human-prompt-card")).toBeTruthy();
    const radio = screen.getByLabelText(/Expand & contract/i);
    fireEvent.change(radio);
    flush();
    // Typing in Other on single-select clears radio; selecting radio again clears Other.
    const otherInput = screen.getByLabelText("Other response") as HTMLInputElement;
    fireEvent.input(otherInput, { target: { value: "Custom plan" } });
    flush();
    fireEvent.change(radio);
    flush();
    expect(otherInput.value).toBe("");
    fireEvent.click(screen.getByTestId("prompt-submit-hp-1"));
    await Promise.resolve();
    expect(onRespond).toHaveBeenCalledWith("hp-1", { selected: ["safe"], other_text: undefined });
  });

  it("supports two-step editable /handoff Draft -> Edit -> Launch with graceful fallback", async () => {
    const onDraft = vi.fn().mockResolvedValue(null);
    const onHandoff = vi.fn().mockResolvedValue(true);
    render(() => (
      <HandoffModal
        open={true}
        busy={false}
        session={{
          id: "craft-src-1",
          kind: "craft",
          triage_bucket: "working",
          status: "active",
          mode: "craft",
          trust_mode: "native_local",
          billing_source: "local_auth",
          repo: "org/repo",
          harness: "claude",
          pinned_skills: ["go-craft"],
          pending_approvals: 0,
          pending_secrets: 0,
          pending_gates: 0,
          turn_count: 2,
          created_at: "2026-12-24T00:00:00Z",
          updated_at: "2026-12-24T00:00:00Z",
        }}
        onClose={vi.fn()}
        onDraftHandoff={onDraft}
        onHandoff={onHandoff}
      />
    ));

    fireEvent.click(screen.getByTestId("generate-handoff-draft-btn"));
    await Promise.resolve();
    flush();
    const brief = screen.getByLabelText("Handoff Brief") as HTMLTextAreaElement;
    expect(brief.value).toContain("Handoff from craft-src-1");
    fireEvent.click(screen.getByTestId("confirm-handoff-btn"));
    await Promise.resolve();
    expect(onHandoff).toHaveBeenCalled();
  });

  it("preserves edited /handoff brief when props.session updates with a fresh object reference for the same session ID", () => {
    const baseSession: UnifiedSessionRecord = {
      id: "craft-sse-1",
      kind: "craft",
      triage_bucket: "working",
      status: "active",
      mode: "craft",
      trust_mode: "native_local",
      billing_source: "local_auth",
      repo: "org/repo",
      harness: "claude",
      pinned_skills: ["go-craft"],
      pending_approvals: 0,
      pending_secrets: 0,
      pending_gates: 0,
      turn_count: 1,
      created_at: "2026-12-24T00:00:00Z",
      updated_at: "2026-12-24T00:00:00Z",
    };
    const [sess, setSess] = createSignal<UnifiedSessionRecord | null>(baseSession);
    render(() => (
      <HandoffModal
        open={true}
        busy={false}
        session={sess()}
        onClose={vi.fn()}
        onHandoff={vi.fn().mockResolvedValue(true)}
      />
    ));
    const brief = screen.getByLabelText("Handoff Brief") as HTMLTextAreaElement;
    fireEvent.input(brief, { target: { value: "Operator edited brief text" } });
    flush();
    // Simulate SSE session/updated replacing props.session with a new object for the same ID.
    setSess({ ...baseSession, turn_count: 2 });
    flush();
    expect(brief.value).toBe("Operator edited brief text");
  });

  it("rejects unsolicited portal visual feedback messages when Annotate is off and scrubs /_cap/ tokens", async () => {
    const onAttach = vi.fn();
    vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(
        JSON.stringify({
          service: "web",
          proxy_path: "/api/v1/sessions/craft-1/portals/web/_cap/secretcap123456/",
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      ),
    );
    try {
      render(() => (
        <PortalsWorkspace
          sessionId="craft-1"
          active={true}
          services={[
            {
              name: "web",
              target_url: "http://127.0.0.1:3000",
              proxy_path: "/api/v1/sessions/craft-1/portals/web/",
            },
          ]}
          configPresent={true}
          onRefreshPortals={vi.fn().mockResolvedValue(undefined)}
          onAttachComposerChip={onAttach}
        />
      ));
      flush();
      const frame = (await screen.findByTestId("portal-iframe")) as HTMLIFrameElement;
      expect(frame.getAttribute("sandbox")).toBe("allow-scripts allow-forms");

      // Forged oap.visual_feedback.state(enabled: true) from untrusted iframe MUST NOT enable annotating!
      window.dispatchEvent(
        new MessageEvent("message", {
          origin: "null",
          source: frame.contentWindow,
          data: { type: "oap.visual_feedback.state", enabled: true },
        }),
      );
      flush();
      window.dispatchEvent(
        new MessageEvent("message", {
          origin: "null",
          source: frame.contentWindow,
          data: {
            type: "oap.visual_feedback.v1",
            selector: "#forged",
            note: "injected without operator enabling annotate",
          },
        }),
      );
      expect(onAttach).not.toHaveBeenCalled();

      // Unsolicited message while annotating=false MUST be ignored (no chip attached, no crash on non-string note).
      window.dispatchEvent(
        new MessageEvent("message", {
          origin: "null",
          source: frame.contentWindow,
          data: {
            type: "oap.visual_feedback.v1",
            selector: "#unsolicited",
            note: 12345,
          },
        }),
      );
      expect(onAttach).not.toHaveBeenCalled();

      // Enable Annotate, then verify /_cap/ capability token is scrubbed from text & path!
      fireEvent.click(screen.getByTestId("portal-annotate-toggle"));
      flush();
      window.dispatchEvent(
        new MessageEvent("message", {
          origin: "null",
          source: frame.contentWindow,
          data: {
            type: "oap.visual_feedback.v1",
            selector: "#err",
            tag: "div",
            text: "Error at http://127.0.0.1:4242/api/v1/sessions/craft-1/portals/web/_cap/secretcap123456/app.js",
            path: "/api/v1/sessions/craft-1/portals/web/_cap/secretcap123456/dashboard",
            note: "Fix error",
            bbox: { x: 1, y: 2, w: 30, h: 40 },
          },
        }),
      );
      expect(onAttach).toHaveBeenCalledTimes(1);
      const chip = onAttach.mock.calls[0][0] as { detail: string; label: string };
      expect(chip.detail).not.toContain("secretcap123456");
      expect(chip.detail).toContain("/dashboard");
    } finally {
      vi.restoreAllMocks();
    }
  });

  it("defers PrototypeFrame preview-session initialization while ArtifactsWorkspace is hidden (active=false)", () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch");
    try {
      const protoArt: SessionArtifactRecord = {
        id: "art-proto-hidden",
        session_id: "craft-hidden-1",
        title: "Hidden Prototype",
        kind: "html_prototype",
        content: "<main>Hidden</main><script>1</script>",
        revision: 1,
        created_at: "2026-12-24T00:00:00Z",
        updated_at: "2026-12-24T00:00:00Z",
      };
      render(() => (
        <ArtifactsWorkspace
          sessionId="craft-hidden-1"
          active={false}
          artifacts={[protoArt]}
          commentsByArtifact={{}}
          canMutate={true}
          busy={false}
          onRefreshArtifacts={vi.fn().mockResolvedValue(undefined)}
          onSelectArtifact={vi.fn().mockResolvedValue(undefined)}
          onCreateArtifact={vi.fn().mockResolvedValue(null)}
          onSaveArtifactCAS={vi.fn().mockResolvedValue(null)}
          onAddArtifactComment={vi.fn().mockResolvedValue(true)}
          onAttachComposerChip={vi.fn()}
        />
      ));
      flush();
      expect(screen.queryByTestId("prototype-iframe")).toBeNull();
      expect(fetchSpy).not.toHaveBeenCalled();
    } finally {
      vi.restoreAllMocks();
    }
  });

  it("clears pinned_skills with [] and surfaces /handoff/draft errors without local fallback", async () => {
    const onDraftErr = vi.fn().mockRejectedValue(new Error("HTTP 403: canary_leak"));
    const onHandoff = vi.fn().mockResolvedValue(true);
    render(() => (
      <HandoffModal
        open={true}
        busy={false}
        session={{
          id: "craft-err-1",
          kind: "craft",
          triage_bucket: "working",
          status: "active",
          mode: "craft",
          trust_mode: "native_local",
          billing_source: "local_auth",
          repo: "org/repo",
          harness: "claude",
          pinned_skills: ["go-craft"],
          pending_approvals: 0,
          pending_secrets: 0,
          pending_gates: 0,
          turn_count: 1,
          created_at: "2026-12-24T00:00:00Z",
          updated_at: "2026-12-24T00:00:00Z",
        }}
        onClose={vi.fn()}
        onDraftHandoff={onDraftErr}
        onHandoff={onHandoff}
      />
    ));

    fireEvent.click(screen.getByTestId("generate-handoff-draft-btn"));
    await Promise.resolve();
    await Promise.resolve();
    flush();
    expect((await screen.findByTestId("handoff-draft-error")).textContent).toContain(
      "HTTP 403: canary_leak",
    );
    const brief = screen.getByLabelText("Handoff Brief") as HTMLTextAreaElement;
    expect(brief.value).toBe("");

    // Clearing pinned skills sends [] (never undefined, which inherits parent pins).
    const skillsInput = screen.getByLabelText(/Pinned Skills/i) as HTMLInputElement;
    fireEvent.input(skillsInput, { target: { value: "" } });
    flush();
    fireEvent.click(screen.getByTestId("confirm-handoff-btn"));
    await Promise.resolve();
    expect(onHandoff).toHaveBeenCalledWith(expect.objectContaining({ pinned_skills: [] }));
  });

  it("preserves unsaved artifact drafts across artifact switch, session switch, and token refresh, and supports Discard", () => {
    const artA1: SessionArtifactRecord = {
      id: "art-a",
      session_id: "sess-1",
      title: "Doc A",
      kind: "markdown",
      content: "server A",
      revision: 1,
      created_at: "2026-12-24T00:00:00Z",
      updated_at: "2026-12-24T00:00:00Z",
    };
    const artB1: SessionArtifactRecord = {
      id: "art-b",
      session_id: "sess-1",
      title: "Doc B",
      kind: "markdown",
      content: "server B",
      revision: 1,
      created_at: "2026-12-24T00:00:00Z",
      updated_at: "2026-12-24T00:00:00Z",
    };
    const artS2: SessionArtifactRecord = {
      id: "art-c",
      session_id: "sess-2",
      title: "Doc C",
      kind: "markdown",
      content: "server C",
      revision: 1,
      created_at: "2026-12-24T00:00:00Z",
      updated_at: "2026-12-24T00:00:00Z",
    };

    const [sid, setSid] = createSignal("sess-1");
    const [arts, setArts] = createSignal<SessionArtifactRecord[]>([artA1, artB1]);
    const [tok, setTok] = createSignal("tok-1");

    render(() => (
      <ArtifactsWorkspace
        sessionId={sid()}
        artifacts={arts()}
        commentsByArtifact={{}}
        canMutate={true}
        busy={false}
        bearerToken={tok()}
        onRefreshArtifacts={vi.fn().mockResolvedValue(undefined)}
        onSelectArtifact={vi.fn().mockResolvedValue(undefined)}
        onCreateArtifact={vi.fn().mockResolvedValue(null)}
        onSaveArtifactCAS={vi.fn().mockResolvedValue(null)}
        onAddArtifactComment={vi.fn().mockResolvedValue(true)}
        onAttachComposerChip={vi.fn()}
      />
    ));
    flush();

    const editor = () => screen.getByTestId("artifact-editor") as HTMLTextAreaElement;
    const select = () => screen.getByTestId("artifact-select") as HTMLSelectElement;

    // 1. Edit A, switch to B (clean), switch back to A (unsaved draft restored).
    fireEvent.input(editor(), { target: { value: "unsaved A draft" } });
    flush();
    expect(screen.getByTestId("artifact-dirty-pill")).toBeTruthy();

    fireEvent.change(select(), { target: { value: "art-b" } });
    flush();
    expect(editor().value).toBe("server B");
    expect(screen.queryByTestId("artifact-dirty-pill")).toBeNull();

    fireEvent.change(select(), { target: { value: "art-a" } });
    flush();
    expect(editor().value).toBe("unsaved A draft");
    expect(screen.getByTestId("artifact-dirty-pill")).toBeTruthy();

    // 2. Switch session to sess-2 and back to sess-1 -> unsaved A draft preserved.
    setSid("sess-2");
    setArts([artS2]);
    flush();
    expect(editor().value).toBe("server C");

    setSid("sess-1");
    setArts([artA1, artB1]);
    flush();
    expect(editor().value).toBe("unsaved A draft");

    // 3. Transient empty artifacts + bearer token change -> repopulating restores unsaved A draft.
    setTok("tok-2");
    setArts([]);
    flush();
    setArts([artA1, artB1]);
    flush();
    expect(editor().value).toBe("unsaved A draft");
    expect(screen.getByTestId("artifact-dirty-pill")).toBeTruthy();

    // 4. Explicit Discard reverts to server content and clears Unsaved pill.
    fireEvent.click(screen.getByTestId("discard-artifact-draft-btn"));
    flush();
    expect(editor().value).toBe("server A");
    expect(screen.queryByTestId("artifact-dirty-pill")).toBeNull();
  });
});
