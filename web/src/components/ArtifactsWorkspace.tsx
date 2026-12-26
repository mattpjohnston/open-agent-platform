import { For, Show, createEffect, createMemo, createSignal, untrack } from "solid-js";
import type {
  ArtifactCommentRecord,
  ArtifactConflictResponse,
  ArtifactKind,
  ComposerContextChip,
  SessionArtifactRecord,
} from "../api";
import { MermaidView } from "./MermaidView";
import { PrototypeFrame } from "./PrototypeFrame";

export interface ArtifactsWorkspaceProps {
  sessionId: string;
  active?: boolean;
  artifacts: SessionArtifactRecord[];
  commentsByArtifact: Record<string, ArtifactCommentRecord[]>;
  canMutate: boolean;
  busy: boolean;
  bearerToken?: string;
  onRefreshArtifacts: () => Promise<void>;
  onSelectArtifact: (artifactId: string) => Promise<void>;
  onCreateArtifact: (payload: {
    title: string;
    kind: ArtifactKind;
    content: string;
  }) => Promise<SessionArtifactRecord | null>;
  onSaveArtifactCAS: (
    artifactId: string,
    payload: { title?: string; content: string; expected_revision: number },
  ) => Promise<
    | { ok: true; artifact: SessionArtifactRecord }
    | { ok: false; conflict: ArtifactConflictResponse }
    | null
  >;
  onAddArtifactComment: (
    artifactId: string,
    payload: { start_line: number; end_line: number; quote: string; body: string },
  ) => Promise<boolean>;
  onAttachComposerChip: (chip: ComposerContextChip) => void;
}

type MarkdownBlock =
  | { kind: "heading"; level: number; text: string }
  | { kind: "mermaid"; code: string }
  | { kind: "code"; lang: string; code: string }
  | { kind: "list"; items: string[] }
  | { kind: "paragraph"; text: string };

function parseMarkdownBlocks(raw: string): MarkdownBlock[] {
  const lines = raw.replace(/\r\n/g, "\n").split("\n");
  const blocks: MarkdownBlock[] = [];
  let i = 0;

  while (i < lines.length) {
    const line = lines[i];
    const trimmed = line.trim();
    if (!trimmed) {
      i++;
      continue;
    }
    if (trimmed.startsWith("```")) {
      const lang = trimmed.slice(3).trim().toLowerCase();
      i++;
      const codeLines: string[] = [];
      while (i < lines.length && !lines[i].trim().startsWith("```")) {
        codeLines.push(lines[i]);
        i++;
      }
      if (i < lines.length) i++;
      if (lang === "mermaid") {
        blocks.push({ kind: "mermaid", code: codeLines.join("\n") });
      } else {
        blocks.push({ kind: "code", lang, code: codeLines.join("\n") });
      }
      continue;
    }
    const hMatch = /^(#{1,4})\s+(.+)$/.exec(trimmed);
    if (hMatch) {
      blocks.push({ kind: "heading", level: hMatch[1].length, text: hMatch[2].trim() });
      i++;
      continue;
    }
    if (/^[-*+]\s+/.test(trimmed)) {
      const items: string[] = [];
      while (i < lines.length && /^[-*+]\s+/.test(lines[i].trim())) {
        items.push(lines[i].trim().replace(/^[-*+]\s+/, ""));
        i++;
      }
      blocks.push({ kind: "list", items });
      continue;
    }
    const para: string[] = [];
    while (
      i < lines.length &&
      lines[i].trim() !== "" &&
      !lines[i].trim().startsWith("```") &&
      !/^#{1,4}\s+/.test(lines[i].trim()) &&
      !/^[-*+]\s+/.test(lines[i].trim())
    ) {
      para.push(lines[i]);
      i++;
    }
    blocks.push({ kind: "paragraph", text: para.join(" ") });
  }
  return blocks;
}

export function ArtifactsWorkspace(props: ArtifactsWorkspaceProps) {
  const [selectedId, setSelectedId] = createSignal("");
  const [viewTab, setViewTab] = createSignal<"split" | "edit" | "preview">("split");
  const [creating, setCreating] = createSignal(false);
  const [newTitle, setNewTitle] = createSignal("");
  const [newKind, setNewKind] = createSignal<ArtifactKind>("markdown");
  const [newContent, setNewContent] = createSignal("");

  const [draftTitle, setDraftTitle] = createSignal("");
  const [draftContent, setDraftContent] = createSignal("");
  const [expectedRev, setExpectedRev] = createSignal(1);
  const [dirty, setDirty] = createSignal(false);
  const [conflict, setConflict] = createSignal<ArtifactConflictResponse | null>(null);
  const [statusNote, setStatusNote] = createSignal("");

  const [commentStartLine, setCommentStartLine] = createSignal(1);
  const [commentEndLine, setCommentEndLine] = createSignal(1);
  const [commentQuote, setCommentQuote] = createSignal("");
  const [commentBody, setCommentBody] = createSignal("");
  const [activatedForSession, setActivatedForSession] = createSignal("");

  let editorEl: HTMLTextAreaElement | undefined;
  const draftsByKey = new Map<string, { title: string; content: string; expectedRev: number }>();
  const selectedBySession = new Map<string, string>();

  const draftKey = (sid: string, artId: string): string => `${sid}\0${artId}`;
  const saveLocalDraft = (
    sid: string,
    artId: string,
    title: string,
    content: string,
    rev: number,
  ): void => {
    if (!sid || !artId) return;
    draftsByKey.set(draftKey(sid, artId), { title, content, expectedRev: rev });
  };
  const clearLocalDraft = (sid: string, artId: string): void => {
    if (!sid || !artId) return;
    draftsByKey.delete(draftKey(sid, artId));
  };
  const loadArtifactIntoEditor = (sid: string, art: SessionArtifactRecord): void => {
    const saved = draftsByKey.get(draftKey(sid, art.id));
    if (saved) {
      setDraftTitle(saved.title);
      setDraftContent(saved.content);
      setExpectedRev(saved.expectedRev);
      setDirty(true);
      return;
    }
    setDraftTitle(art.title);
    setDraftContent(art.content);
    setExpectedRev(art.revision);
    setDirty(false);
  };

  const isActive = createMemo(() => props.active ?? true);

  createEffect(
    () => `${props.sessionId}\0${isActive() ? "1" : "0"}`,
    () => {
      const sid = untrack(() => props.sessionId);
      if (!sid) {
        setActivatedForSession("");
        return;
      }
      if (untrack(() => isActive())) {
        setActivatedForSession(sid);
      }
    },
  );

  const activeArtifact = createMemo(() => {
    const id = selectedId();
    const direct = props.artifacts.find((a) => a.id === id);
    if (direct) return direct;
    const remembered = selectedBySession.get(props.sessionId);
    if (remembered) {
      const hit = props.artifacts.find((a) => a.id === remembered);
      if (hit) return hit;
    }
    return props.artifacts[0] ?? null;
  });

  const activeComments = createMemo(() => {
    const art = activeArtifact();
    if (!art) return [];
    return props.commentsByArtifact[art.id] ?? [];
  });

  const mdBlocks = createMemo(() => {
    const art = activeArtifact();
    if (!art || art.kind !== "markdown") return [];
    return parseMarkdownBlocks(draftContent());
  });

  const hasConflictMarkers = createMemo(() => {
    const txt = draftContent();
    return (
      txt.includes("<<<<<<< yours") && txt.includes("=======") && txt.includes(">>>>>>> server")
    );
  });

  const resetArtifactAuxiliaryState = (): void => {
    setStatusNote("");
    setCommentStartLine(1);
    setCommentEndLine(1);
    setCommentQuote("");
    setCommentBody("");
  };

  // Reset creation form when switching sessions so drafts never bleed across sessions.
  createEffect(
    () => props.sessionId,
    () => {
      setCreating(false);
      setNewTitle("");
      setNewContent("");
      resetArtifactAuxiliaryState();
    },
  );

  // Sync local editor when switching sessions, artifacts, or rehydrating after token changes
  // without ever discarding unsaved per-(session, artifact) drafts.
  createEffect(
    () => [props.sessionId, activeArtifact()] as const,
    ([sid, art]) => {
      if (!art) {
        setSelectedId("");
        setDraftTitle("");
        setDraftContent("");
        setExpectedRev(1);
        setDirty(false);
        setConflict(null);
        resetArtifactAuxiliaryState();
        return;
      }
      if (sid) {
        selectedBySession.set(sid, art.id);
      }
      const curSelected = untrack(() => selectedId());
      if (curSelected !== art.id) {
        setSelectedId(art.id);
        loadArtifactIntoEditor(sid, art);
        setConflict(null);
        resetArtifactAuxiliaryState();
        void props.onSelectArtifact(art.id);
        return;
      }
      const saved = draftsByKey.get(draftKey(sid, art.id));
      if (!saved && !untrack(() => dirty())) {
        setDraftTitle(art.title);
        setDraftContent(art.content);
        setExpectedRev(art.revision);
      }
    },
  );

  const handleCreate = async (ev: SubmitEvent): Promise<void> => {
    ev.preventDefault();
    const title = newTitle().trim();
    if (!title || props.busy) return;
    const createSid = props.sessionId;
    const created = await props.onCreateArtifact({
      title,
      kind: newKind(),
      content:
        newContent() ||
        (newKind() === "mermaid"
          ? "flowchart TD\n  A[Start] --> B[Verify]\n  B --> C[Done]"
          : newKind() === "html_prototype"
            ? "<main><h1>UI Prototype</h1><button id='btn'>Click</button></main>"
            : `# ${title}\n\nDraft notes…`),
    });
    if (created && props.sessionId === createSid) {
      setCreating(false);
      setNewTitle("");
      setNewContent("");
      selectedBySession.set(createSid, created.id);
      clearLocalDraft(createSid, created.id);
      setSelectedId(created.id);
      setDraftTitle(created.title);
      setDraftContent(created.content);
      setExpectedRev(created.revision);
      setDirty(false);
      setConflict(null);
      resetArtifactAuxiliaryState();
    }
  };

  const handleSave = async (overrideExpectedRev?: number): Promise<void> => {
    const art = activeArtifact();
    if (!art || props.busy) return;
    if (hasConflictMarkers()) {
      setStatusNote(
        "Resolve conflict markers (<<<<<<< yours / ======= / >>>>>>> server) before saving.",
      );
      return;
    }
    setStatusNote("");
    const saveSid = props.sessionId;
    const saveArtId = art.id;
    const sentContent = draftContent();
    const sentTitle = draftTitle().trim() || art.title;
    const revToUse = overrideExpectedRev ?? expectedRev();
    const res = await props.onSaveArtifactCAS(saveArtId, {
      title: sentTitle,
      content: sentContent,
      expected_revision: revToUse,
    });
    if (!res) return;
    if (res.ok) {
      const savedDraft = draftsByKey.get(draftKey(saveSid, saveArtId));
      if (!savedDraft || savedDraft.content === sentContent) {
        clearLocalDraft(saveSid, saveArtId);
      } else {
        saveLocalDraft(
          saveSid,
          saveArtId,
          savedDraft.title,
          savedDraft.content,
          res.artifact.revision,
        );
      }
    }
    if (props.sessionId !== saveSid || untrack(() => selectedId()) !== saveArtId) {
      return;
    }
    if (res.ok) {
      setExpectedRev(res.artifact.revision);
      if (untrack(() => draftContent()) === sentContent) {
        clearLocalDraft(saveSid, saveArtId);
        setDraftContent(res.artifact.content);
        setDraftTitle(res.artifact.title);
        setDirty(false);
      }
      setConflict(null);
      setStatusNote(`Saved revision v${res.artifact.revision}`);
    } else {
      setConflict(res.conflict);
      setStatusNote(
        `Conflict: server is at v${res.conflict.server_revision} (you edited v${res.conflict.expected_revision})`,
      );
    }
  };

  const captureEditorSelection = (): void => {
    if (!editorEl) return;
    const start = editorEl.selectionStart ?? 0;
    const end = editorEl.selectionEnd ?? start;
    if (end <= start) return;
    const text = draftContent();
    const startLine = text.slice(0, start).split("\n").length;
    const endLine = text.slice(0, end).split("\n").length;
    const quote = text.slice(start, end).trim().slice(0, 240);
    setCommentStartLine(startLine);
    setCommentEndLine(Math.max(startLine, endLine));
    setCommentQuote(quote);
  };

  const handleAddComment = async (ev: SubmitEvent): Promise<void> => {
    ev.preventDefault();
    const art = activeArtifact();
    if (!art || !commentBody().trim() || props.busy) return;
    const ok = await props.onAddArtifactComment(art.id, {
      start_line: Math.max(1, commentStartLine()),
      end_line: Math.max(commentStartLine(), commentEndLine()),
      quote: commentQuote().trim(),
      body: commentBody().trim(),
    });
    if (ok) {
      setCommentBody("");
      setCommentQuote("");
    }
  };

  return (
    <div class="artifacts-workspace" data-testid="artifacts-workspace">
      <div class="diff-header">
        <div class="topbar-group">
          <select
            aria-label="Select session artifact"
            class="field-select"
            disabled={props.busy}
            value={activeArtifact()?.id ?? ""}
            onChange={(ev) => {
              const id = ev.currentTarget.value;
              const target = props.artifacts.find((a) => a.id === id);
              if (target) {
                selectedBySession.set(props.sessionId, id);
                setSelectedId(id);
                loadArtifactIntoEditor(props.sessionId, target);
                setConflict(null);
                resetArtifactAuxiliaryState();
                void props.onSelectArtifact(id);
              }
            }}
            data-testid="artifact-select"
          >
            <Show
              when={props.artifacts.length > 0}
              fallback={<option value="">No artifacts yet</option>}
            >
              <For each={props.artifacts}>
                {(art) => (
                  <option value={art.id}>
                    {art.title} ({art.kind} · v{art.revision})
                  </option>
                )}
              </For>
            </Show>
          </select>

          <Show when={props.canMutate}>
            <button
              type="button"
              class="btn btn-compact btn-primary"
              onClick={() => setCreating((v) => !v)}
              data-testid="new-artifact-btn"
            >
              {creating() ? "Close" : "+ New"}
            </button>
          </Show>
          <button
            type="button"
            class="btn btn-compact"
            onClick={() => void props.onRefreshArtifacts()}
          >
            Refresh
          </button>
        </div>

        <Show when={activeArtifact()}>
          {(art) => (
            <div class="topbar-group">
              <div class="nav-tabs" role="tablist" aria-label="Artifact view mode">
                {(["split", "edit", "preview"] as const).map((m) => (
                  <button
                    type="button"
                    role="tab"
                    aria-selected={viewTab() === m ? "true" : "false"}
                    class="nav-tab"
                    onClick={() => setViewTab(m)}
                  >
                    {m}
                  </button>
                ))}
              </div>
              <span class="pill pill-mono" data-testid="artifact-revision-pill">
                v{expectedRev()} (server v{art().revision})
              </span>
              <Show when={dirty()}>
                <span class="pill pill-warn" data-testid="artifact-dirty-pill">
                  Unsaved
                </span>
                <button
                  type="button"
                  class="btn btn-compact"
                  disabled={props.busy}
                  onClick={() => {
                    clearLocalDraft(props.sessionId, art().id);
                    setDraftTitle(art().title);
                    setDraftContent(art().content);
                    setExpectedRev(art().revision);
                    setDirty(false);
                    setConflict(null);
                    setStatusNote("Discarded unsaved draft.");
                  }}
                  data-testid="discard-artifact-draft-btn"
                >
                  Discard
                </button>
              </Show>
              <Show when={props.canMutate}>
                <button
                  type="button"
                  class="btn btn-compact btn-primary"
                  disabled={props.busy || hasConflictMarkers()}
                  onClick={() => void handleSave()}
                  data-testid="save-artifact-btn"
                >
                  Save
                </button>
              </Show>
            </div>
          )}
        </Show>
      </div>

      <Show when={creating()}>
        <form
          class="section-box artifact-create-form"
          onSubmit={(ev) => void handleCreate(ev)}
          data-testid="create-artifact-form"
        >
          <div class="form-grid">
            <div class="field-group">
              <label class="field-label" for="new-artifact-title">
                Artifact Title
              </label>
              <input
                id="new-artifact-title"
                class="field-input"
                type="text"
                required
                placeholder="Design Spec / Flow Diagram / Prototype"
                value={newTitle()}
                onInput={(ev) => setNewTitle(ev.currentTarget.value)}
              />
            </div>
            <div class="field-group">
              <label class="field-label" for="new-artifact-kind">
                Kind
              </label>
              <select
                id="new-artifact-kind"
                class="field-select"
                value={newKind()}
                onChange={(ev) => setNewKind(ev.currentTarget.value as ArtifactKind)}
              >
                <option value="markdown">Markdown Document</option>
                <option value="mermaid">Clickable Mermaid Diagram</option>
                <option value="html_prototype">Sandboxed HTML UI Prototype</option>
              </select>
            </div>
          </div>
          <div class="field-group">
            <label class="field-label" for="new-artifact-content">
              Initial Content
            </label>
            <textarea
              id="new-artifact-content"
              class="field-textarea mono"
              rows={4}
              value={newContent()}
              onInput={(ev) => setNewContent(ev.currentTarget.value)}
              placeholder="Markdown, Mermaid syntax, or HTML prototype markup…"
            />
          </div>
          <div class="topbar-group">
            <button
              type="submit"
              class="btn btn-compact btn-primary"
              disabled={props.busy || !newTitle().trim()}
              data-testid="create-artifact-submit"
            >
              Create Artifact
            </button>
          </div>
        </form>
      </Show>

      <Show when={conflict()}>
        {(c) => (
          <div class="attention-card" role="alert" data-testid="artifact-conflict-bar">
            <div class="attention-header">
              <strong>
                Revision Conflict (server v{c().server_revision} vs base v{c().expected_revision})
              </strong>
              <span class={`pill pill-mono ${c().has_conflict ? "pill-warn" : "pill-ok"}`}>
                {c().has_conflict
                  ? `${c().conflict_blocks} overlapping conflict(s)`
                  : "Clean 3-way auto-merge available"}
              </span>
            </div>
            <div class="topbar-group">
              <button
                type="button"
                class="btn btn-compact btn-primary"
                onClick={() => {
                  const curArt = activeArtifact();
                  setDraftContent(c().merged_content);
                  setExpectedRev(c().server_revision);
                  setConflict(null);
                  setDirty(true);
                  if (curArt) {
                    saveLocalDraft(
                      props.sessionId,
                      curArt.id,
                      draftTitle(),
                      c().merged_content,
                      c().server_revision,
                    );
                  }
                  setStatusNote("Applied 3-way merge into editor — review and Save.");
                }}
                data-testid="artifact-apply-merge-btn"
              >
                Apply 3-Way Merge
              </button>
              <button
                type="button"
                class="btn btn-compact"
                onClick={() => {
                  const curArt = activeArtifact();
                  if (curArt) {
                    clearLocalDraft(props.sessionId, curArt.id);
                  }
                  setDraftContent(c().server_content);
                  setExpectedRev(c().server_revision);
                  setConflict(null);
                  setDirty(false);
                }}
                data-testid="artifact-accept-server-btn"
              >
                Accept Server
              </button>
              <button
                type="button"
                class="btn btn-compact btn-danger"
                disabled={props.busy || hasConflictMarkers()}
                onClick={() => void handleSave(c().server_revision)}
                data-testid="artifact-keep-mine-btn"
              >
                Keep Mine (Overwrite v{c().server_revision})
              </button>
            </div>
          </div>
        )}
      </Show>

      <Show when={hasConflictMarkers()}>
        <div class="pill pill-warn artifact-status-note" role="alert">
          Unresolved merge conflict markers in editor — remove &lt;&lt;&lt;&lt;&lt;&lt;&lt; /
          ======= / &gt;&gt;&gt;&gt;&gt;&gt;&gt; lines before saving.
        </div>
      </Show>

      <Show when={statusNote()}>
        <div class="pill pill-mono artifact-status-note" data-testid="artifact-status-note">
          {statusNote()}
        </div>
      </Show>

      <Show
        when={activeArtifact()}
        fallback={
          <div class="secondary-shell">
            <p class="empty-note">
              No collaborative artifacts yet. Create a revisioned Markdown document, clickable
              Mermaid diagram, or strictly sandboxed HTML prototype.
            </p>
          </div>
        }
      >
        {(art) => (
          <div class="artifact-body-scroll">
            <div class={`artifact-panes artifact-panes-${viewTab()}`}>
              <Show when={viewTab() !== "preview"}>
                <div class="artifact-editor-col">
                  <label class="sr-only" for="artifact-editor-textarea">
                    Artifact content editor
                  </label>
                  <textarea
                    ref={(el) => {
                      editorEl = el;
                    }}
                    id="artifact-editor-textarea"
                    class="field-textarea mono artifact-editor-textarea"
                    value={draftContent()}
                    disabled={!props.canMutate}
                    onInput={(ev) => {
                      const val = ev.currentTarget.value;
                      setDraftContent(val);
                      setDirty(true);
                      saveLocalDraft(props.sessionId, art().id, draftTitle(), val, expectedRev());
                    }}
                    onSelect={captureEditorSelection}
                    data-testid="artifact-editor"
                  />
                </div>
              </Show>

              <Show when={viewTab() !== "edit"}>
                <div class="artifact-preview-col" data-testid="artifact-preview">
                  <Show when={art().kind === "html_prototype"}>
                    <Show
                      when={activatedForSession() === props.sessionId}
                      fallback={
                        <p class="empty-note">
                          Open the Artifacts tab to load this sandboxed HTML UI prototype.
                        </p>
                      }
                    >
                      <PrototypeFrame
                        title={art().title}
                        html={draftContent()}
                        sessionId={props.sessionId}
                        artifactId={art().id}
                        revision={art().revision}
                        bearerToken={props.bearerToken}
                      />
                    </Show>
                  </Show>

                  <Show when={art().kind === "mermaid"}>
                    <MermaidView
                      source={draftContent()}
                      onSelectNode={(node) =>
                        props.onAttachComposerChip({
                          id: `mermaid-${art().id}-${node.id}`,
                          kind: "mermaid",
                          label: `Mermaid ${node.id}: ${node.label}`,
                          detail: `Mermaid diagram "${art().title}" node ${node.id} (${node.label})`,
                        })
                      }
                    />
                  </Show>

                  <Show when={art().kind === "markdown"}>
                    <div class="markdown-preview">
                      <For each={mdBlocks()}>
                        {(blk) => {
                          if (blk.kind === "heading") {
                            return <h3 class={`md-h${blk.level}`}>{blk.text}</h3>;
                          }
                          if (blk.kind === "mermaid") {
                            return (
                              <MermaidView
                                source={blk.code}
                                onSelectNode={(node) =>
                                  props.onAttachComposerChip({
                                    id: `mermaid-${art().id}-${node.id}`,
                                    kind: "mermaid",
                                    label: `Mermaid ${node.id}: ${node.label}`,
                                    detail: `Mermaid diagram in "${art().title}" node ${node.id} (${node.label})`,
                                  })
                                }
                              />
                            );
                          }
                          if (blk.kind === "code") {
                            return <pre class="mono-pre">{blk.code}</pre>;
                          }
                          if (blk.kind === "list") {
                            return (
                              <ul class="md-list">
                                <For each={blk.items}>{(it) => <li>{it}</li>}</For>
                              </ul>
                            );
                          }
                          return <p class="md-p">{blk.text}</p>;
                        }}
                      </For>
                    </div>
                  </Show>
                </div>
              </Show>
            </div>

            <section class="section-box" aria-label="Artifact selection comments">
              <div class="rail-header-row">
                <strong>Selection Comments ({activeComments().length})</strong>
                <span class="mono muted">
                  Select text in editor to capture line range &amp; quote
                </span>
              </div>

              <Show when={props.canMutate}>
                <form
                  class="artifact-comment-form"
                  onSubmit={(ev) => void handleAddComment(ev)}
                  data-testid="artifact-comment-form"
                >
                  <div class="topbar-group">
                    <label class="field-label" for="art-comment-start">
                      Line
                    </label>
                    <input
                      id="art-comment-start"
                      class="field-input field-num"
                      type="number"
                      min={1}
                      value={commentStartLine()}
                      onInput={(ev) =>
                        setCommentStartLine(Math.max(1, Number(ev.currentTarget.value) || 1))
                      }
                    />
                    <span class="muted">–</span>
                    <input
                      aria-label="End line"
                      class="field-input field-num"
                      type="number"
                      min={1}
                      value={commentEndLine()}
                      onInput={(ev) =>
                        setCommentEndLine(Math.max(1, Number(ev.currentTarget.value) || 1))
                      }
                    />
                    <input
                      aria-label="Selected quote"
                      class="field-input"
                      type="text"
                      placeholder="Selected quote (optional)"
                      value={commentQuote()}
                      onInput={(ev) => setCommentQuote(ev.currentTarget.value)}
                    />
                  </div>
                  <div class="topbar-group">
                    <input
                      aria-label="Artifact comment body"
                      class="field-input"
                      type="text"
                      required
                      placeholder="Add selection comment…"
                      value={commentBody()}
                      onInput={(ev) => setCommentBody(ev.currentTarget.value)}
                      data-testid="artifact-comment-input"
                    />
                    <button
                      type="submit"
                      class="btn btn-compact btn-primary"
                      disabled={props.busy || !commentBody().trim()}
                      data-testid="artifact-comment-submit"
                    >
                      Comment
                    </button>
                  </div>
                </form>
              </Show>

              <div class="row-list" data-testid="artifact-comments-list">
                <For
                  each={activeComments()}
                  fallback={<p class="empty-note">No selection comments on this artifact.</p>}
                >
                  {(c) => (
                    <div class="row-item">
                      <div>
                        <span class="mono muted">
                          L{c.start_line}
                          {c.end_line > c.start_line ? `–${c.end_line}` : ""}
                        </span>{" "}
                        <Show when={c.quote}>
                          <code class="mono">&ldquo;{c.quote}&rdquo;</code>{" "}
                        </Show>
                        <span>{c.body}</span>
                      </div>
                      <button
                        type="button"
                        class="btn btn-compact"
                        onClick={() =>
                          props.onAttachComposerChip({
                            id: `artc-${c.id}`,
                            kind: "artifact_comment",
                            label: `${art().title} L${c.start_line}: ${c.body.slice(0, 32)}`,
                            detail: `Artifact "${art().title}" L${c.start_line}-${c.end_line}${c.quote ? ` ("${c.quote}")` : ""}: ${c.body}`,
                          })
                        }
                        data-testid={`attach-art-comment-${c.id}`}
                      >
                        Attach to Composer
                      </button>
                    </div>
                  )}
                </For>
              </div>
            </section>
          </div>
        )}
      </Show>
    </div>
  );
}
