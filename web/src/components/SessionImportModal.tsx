import { For, Show, createEffect, createMemo, createSignal, untrack } from "solid-js";
import type {
  ForeignSessionFormatWire,
  HarnessDescriptor,
  HarnessKind,
  SessionAttachParams,
  SessionAttachResult,
  SessionImportParams,
  SessionImportResult,
  ThreadId,
  Workspace,
  WorkspaceId,
} from "../generated/protocol";
import {
  MAX_IMPORT_JSON_FRAME_BYTES,
  MAX_SESSION_IMPORT_BYTES,
  utf8ByteLength,
} from "../runtime/phase2";

const FOCUSABLE_SELECTOR =
  'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

const FALLBACK_CLI_HARNESSES: ReadonlyArray<{
  readonly id: string;
  readonly kind: HarnessKind;
  readonly label: string;
  readonly models: readonly string[];
}> = [
  { id: "claude", kind: "claude", label: "Claude Code", models: [] },
  { id: "codex", kind: "codex", label: "Codex", models: [] },
  { id: "pi", kind: "pi", label: "Pi", models: [] },
  { id: "opencode", kind: "acp", label: "OpenCode", models: [] },
];

export interface SessionImportModalProps {
  readonly open: boolean;
  readonly workspaces: readonly Workspace[];
  readonly activeWorkspaceId: WorkspaceId | null;
  readonly harnesses: readonly HarnessDescriptor[];
  readonly onClose: () => void;
  readonly onImport: (
    params: Omit<SessionImportParams, "command_id">,
  ) => Promise<SessionImportResult>;
  readonly onAttach: (
    params: Omit<SessionAttachParams, "command_id">,
  ) => Promise<SessionAttachResult>;
  readonly onOpenThread: (threadId: ThreadId) => void;
}

type ModalTab = "import" | "attach";

function formatToAttachKind(format: ForeignSessionFormatWire): HarnessKind {
  if (format === "claude" || format === "codex" || format === "pi") {
    return format;
  }
  return "claude";
}

export function SessionImportModal(props: SessionImportModalProps) {
  const [activeTab, setActiveTab] = createSignal<ModalTab>("import");
  const [workspaceId, setWorkspaceId] = createSignal<WorkspaceId>("");
  const [format, setFormat] = createSignal<"auto" | ForeignSessionFormatWire>("auto");
  const [rawJsonl, setRawJsonl] = createSignal("");
  const [importTitle, setImportTitle] = createSignal("");
  const [importBusy, setImportBusy] = createSignal(false);
  const [importError, setImportError] = createSignal<string | null>(null);
  const [importResult, setImportResult] = createSignal<SessionImportResult | null>(null);

  const [attachHarnessId, setAttachHarnessId] = createSignal("");
  const [attachSessionId, setAttachSessionId] = createSignal("");
  const [attachModel, setAttachModel] = createSignal("");
  const [attachTitle, setAttachTitle] = createSignal("");
  const [attachBusy, setAttachBusy] = createSignal(false);
  const [attachError, setAttachError] = createSignal<string | null>(null);
  const [readingFile, setReadingFile] = createSignal(false);

  let dialogEl: HTMLDivElement | undefined;
  let closeBtnEl: HTMLButtonElement | undefined;
  let previousFocus: HTMLElement | null = null;
  let wasOpen = false;
  let modalGen = 0;
  let fileReadGen = 0;

  const cliHarnessOptions = createMemo(() => {
    const filtered = props.harnesses.filter((h) => h.kind !== "mock" && h.kind !== "native");
    if (filtered.length > 0) {
      return filtered.map((h) => ({
        id: h.id,
        kind: h.kind,
        label: h.available ? h.display_name : `${h.display_name} (unavailable)`,
        models: h.models,
      }));
    }
    return FALLBACK_CLI_HARNESSES;
  });

  const selectedHarness = createMemo(
    () => cliHarnessOptions().find((h) => h.id === attachHarnessId()) ?? cliHarnessOptions()[0],
  );

  const rawBytes = createMemo(() => utf8ByteLength(rawJsonl()));
  const rawTooLarge = createMemo(() => rawBytes() > MAX_SESSION_IMPORT_BYTES);
  const frameTooLarge = createMemo(
    () =>
      rawJsonl().length > 0 &&
      utf8ByteLength(JSON.stringify({ raw_jsonl: rawJsonl(), title: importTitle() })) >
        MAX_IMPORT_JSON_FRAME_BYTES,
  );
  const tooLarge = () => rawTooLarge() || frameTooLarge();

  createEffect(
    () => selectedHarness()?.id,
    (id, prev) => {
      if (prev !== undefined && id !== prev) {
        setAttachModel("");
      }
    },
  );

  createEffect(
    () => props.open,
    (isOpen) => {
      if (isOpen && !wasOpen) {
        wasOpen = true;
        modalGen += 1;
        fileReadGen += 1;
        previousFocus =
          document.activeElement instanceof HTMLElement ? document.activeElement : null;
        setImportError(null);
        setAttachError(null);
        setImportResult(null);
        setImportBusy(false);
        setAttachBusy(false);
        setReadingFile(false);
        const fallbackWs = untrack(() => props.activeWorkspaceId ?? props.workspaces[0]?.id ?? "");
        setWorkspaceId(fallbackWs);
        const opts = untrack(cliHarnessOptions);
        if (!untrack(attachHarnessId) && opts[0]) {
          setAttachHarnessId(opts[0].id);
        }
        if (closeBtnEl) {
          closeBtnEl.focus();
        } else {
          queueMicrotask(() => closeBtnEl?.focus());
        }
      } else if (!isOpen && wasOpen) {
        wasOpen = false;
        modalGen += 1;
        fileReadGen += 1;
        setImportBusy(false);
        setAttachBusy(false);
        setReadingFile(false);
        const restore = previousFocus;
        previousFocus = null;
        if (restore?.isConnected) {
          restore.focus();
        }
      }
    },
  );

  createEffect(
    () => props.open,
    (open) => {
      if (!open || typeof window === "undefined") {
        return;
      }
      const onWindowKeyDown = (ev: KeyboardEvent): void => {
        if (ev.defaultPrevented) {
          return;
        }
        if (ev.key === "Escape") {
          ev.preventDefault();
          ev.stopPropagation();
          props.onClose();
          return;
        }
        if (ev.key === "Tab" && dialogEl && !dialogEl.contains(document.activeElement)) {
          const items = Array.from(dialogEl.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR));
          if (items.length === 0) {
            ev.preventDefault();
            return;
          }
          ev.preventDefault();
          (ev.shiftKey ? items[items.length - 1] : items[0])?.focus();
        }
      };
      window.addEventListener("keydown", onWindowKeyDown);
      return () => {
        window.removeEventListener("keydown", onWindowKeyDown);
      };
    },
  );

  const handleKeyDown = (ev: KeyboardEvent): void => {
    if (ev.key === "Escape") {
      ev.preventDefault();
      ev.stopPropagation();
      props.onClose();
      return;
    }
    if (ev.key === "Tab" && dialogEl) {
      const items = Array.from(dialogEl.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR));
      if (items.length === 0) {
        ev.preventDefault();
        return;
      }
      const active = document.activeElement instanceof HTMLElement ? document.activeElement : null;
      const idx = active ? items.indexOf(active) : -1;
      const next = ev.shiftKey
        ? idx <= 0
          ? items.length - 1
          : idx - 1
        : idx < 0 || idx >= items.length - 1
          ? 0
          : idx + 1;
      ev.preventDefault();
      items[next]?.focus();
    }
  };

  const handleFilePicked = (ev: Event): void => {
    const input = ev.currentTarget as HTMLInputElement;
    const file = input.files?.[0];
    if (!file) {
      return;
    }
    const readGen = ++fileReadGen;
    const mGen = modalGen;
    setRawJsonl("");
    if (file.size > MAX_SESSION_IMPORT_BYTES) {
      setReadingFile(false);
      setImportError(
        `Selected file is ${file.size} bytes (exceeds ${MAX_SESSION_IMPORT_BYTES} byte limit).`,
      );
      return;
    }
    setReadingFile(true);
    setImportError(null);
    void file
      .text()
      .then((text) => {
        if (wasOpen && readGen === fileReadGen && mGen === modalGen) {
          setRawJsonl(text);
          setImportError(null);
        }
      })
      .catch(() => {
        if (wasOpen && readGen === fileReadGen && mGen === modalGen) {
          setImportError("Could not read selected file.");
        }
      })
      .finally(() => {
        if (wasOpen && readGen === fileReadGen && mGen === modalGen) {
          setReadingFile(false);
        }
      });
  };

  const handleImportSubmit = async (ev: SubmitEvent): Promise<void> => {
    ev.preventDefault();
    const wsId = workspaceId();
    if (!wsId || rawJsonl().trim().length === 0 || tooLarge() || importBusy() || readingFile()) {
      return;
    }
    setImportBusy(true);
    setImportError(null);
    setImportResult(null);
    const gen = modalGen;
    try {
      const res = await props.onImport({
        workspace_id: wsId,
        ...(format() !== "auto" ? { format: format() as ForeignSessionFormatWire } : {}),
        raw_jsonl: rawJsonl(),
        ...(importTitle().trim() ? { title: importTitle().trim() } : {}),
      });
      if (wasOpen && gen === modalGen) {
        setImportResult(res);
      }
    } catch (err: unknown) {
      if (wasOpen && gen === modalGen) {
        setImportError(
          err instanceof Error && err.message ? err.message : "Could not import session.",
        );
      }
    } finally {
      if (wasOpen && gen === modalGen) {
        setImportBusy(false);
      }
    }
  };

  const handleAttachSubmit = async (ev: SubmitEvent): Promise<void> => {
    ev.preventDefault();
    const wsId = workspaceId();
    const opt = selectedHarness();
    const sid = attachSessionId().trim();
    if (!wsId || !opt || !sid || attachBusy()) {
      return;
    }
    setAttachBusy(true);
    setAttachError(null);
    const gen = modalGen;
    const trimmedModel = attachModel().trim();
    const safeModel =
      trimmedModel && (opt.models.length === 0 || opt.models.includes(trimmedModel))
        ? trimmedModel
        : undefined;
    try {
      const res = await props.onAttach({
        workspace_id: wsId,
        harness: opt.kind,
        ...(props.harnesses.length > 0 || opt.kind === "acp" ? { harness_id: opt.id } : {}),
        native_session_id: sid,
        ...(safeModel ? { model: safeModel } : {}),
        ...(attachTitle().trim() ? { title: attachTitle().trim() } : {}),
      });
      if (wasOpen && gen === modalGen) {
        setAttachSessionId("");
        setAttachModel("");
        setAttachTitle("");
        props.onOpenThread(res.thread.id);
        props.onClose();
      }
    } catch (err: unknown) {
      if (wasOpen && gen === modalGen) {
        setAttachError(
          err instanceof Error && err.message ? err.message : "Could not attach CLI session.",
        );
      }
    } finally {
      if (wasOpen && gen === modalGen) {
        setAttachBusy(false);
      }
    }
  };

  const prefillAttachFromImport = (res: SessionImportResult): void => {
    if (importBusy() || attachBusy()) {
      return;
    }
    modalGen += 1;
    const targetKind = formatToAttachKind(res.source_format);
    const matching = cliHarnessOptions().find((h) => h.kind === targetKind);
    if (matching) {
      setAttachHarnessId(matching.id);
    }
    setAttachModel("");
    setAttachSessionId(res.source_session_id ?? "");
    setAttachTitle(res.thread.title);
    setAttachError(null);
    setActiveTab("attach");
  };

  return (
    <Show when={props.open}>
      <div
        class="palette-backdrop"
        role="presentation"
        onClick={(ev) => {
          if (ev.target === ev.currentTarget) {
            props.onClose();
          }
        }}
      >
        <div
          ref={(el) => {
            dialogEl = el;
          }}
          class="palette-dialog modal-card modal-card-wide"
          role="dialog"
          aria-modal="true"
          aria-label="Import or attach CLI session"
          onKeyDown={handleKeyDown}
        >
          <header class="pane-header">
            <h2 class="pane-title">Import / attach session</h2>
            <button
              ref={(el) => {
                closeBtnEl = el;
              }}
              type="button"
              class="btn btn-ghost btn-sm"
              aria-label="Close session import modal"
              onClick={() => props.onClose()}
            >
              Esc
            </button>
          </header>

          <div class="modal-body">
            <div class="phase2-tabs" role="tablist" aria-label="Import or attach mode">
              <button
                type="button"
                role="tab"
                aria-selected={activeTab() === "import" ? "true" : "false"}
                class={["phase2-tab-btn", { active: activeTab() === "import" }]}
                disabled={importBusy() || attachBusy()}
                onClick={() => setActiveTab("import")}
              >
                Import JSONL
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={activeTab() === "attach" ? "true" : "false"}
                class={["phase2-tab-btn", { active: activeTab() === "attach" }]}
                disabled={importBusy() || attachBusy()}
                onClick={() => setActiveTab("attach")}
              >
                Attach CLI session
              </button>
            </div>

            <div class="form-field">
              <label class="form-label" for="oap-import-workspace">
                Target workspace
              </label>
              <select
                id="oap-import-workspace"
                class="text-input"
                value={workspaceId()}
                disabled={importBusy() || attachBusy()}
                onChange={(ev) => setWorkspaceId(ev.currentTarget.value)}
              >
                <For each={props.workspaces} keyed={(ws) => ws.id}>
                  {(ws) => (
                    <option value={ws().id}>
                      {ws().name}
                      {ws().branch ? ` (${ws().branch})` : ""}
                    </option>
                  )}
                </For>
              </select>
            </div>

            <Show when={activeTab() === "import"}>
              <form class="modal-section" onSubmit={(ev) => void handleImportSubmit(ev)}>
                <Show when={importError()}>
                  {(err) => (
                    <div class="onboarding-error" role="alert" data-testid="session-import-error">
                      {err()}
                    </div>
                  )}
                </Show>

                <div class="modal-grid-2">
                  <div class="form-field">
                    <label class="form-label" for="oap-import-format">
                      Rollout format
                    </label>
                    <select
                      id="oap-import-format"
                      class="text-input"
                      value={format()}
                      disabled={importBusy()}
                      onChange={(ev) =>
                        setFormat(ev.currentTarget.value as "auto" | ForeignSessionFormatWire)
                      }
                    >
                      <option value="auto">Auto-detect</option>
                      <option value="claude">Claude Code</option>
                      <option value="codex">Codex</option>
                      <option value="pi">Pi</option>
                    </select>
                  </div>
                  <div class="form-field">
                    <label class="form-label" for="oap-import-title">
                      Title override (optional)
                    </label>
                    <input
                      id="oap-import-title"
                      type="text"
                      class="text-input"
                      placeholder="Derived from rollout if blank"
                      value={importTitle()}
                      disabled={importBusy()}
                      onInput={(ev) => setImportTitle(ev.currentTarget.value)}
                    />
                  </div>
                </div>

                <div class="form-field">
                  <label class="form-label" for="oap-import-file">
                    Pick JSONL rollout file (optional)
                  </label>
                  <input
                    id="oap-import-file"
                    type="file"
                    accept=".jsonl,.json,.txt"
                    class="text-input"
                    disabled={importBusy()}
                    onChange={handleFilePicked}
                  />
                </div>

                <div class="form-field">
                  <div class="modal-kv-row">
                    <label class="form-label" for="oap-import-jsonl">
                      Raw JSONL rollout
                    </label>
                    <span
                      class={["text-xs mono", tooLarge() ? "badge badge-danger" : "text-muted"]}
                      data-testid="session-import-bytes"
                    >
                      {rawBytes()} / {MAX_SESSION_IMPORT_BYTES} bytes (512 KiB max)
                    </span>
                  </div>
                  <textarea
                    id="oap-import-jsonl"
                    class="composer-input phase2-jsonl-editor"
                    placeholder='{"type":"user","message":{"role":"user","content":"..."}}'
                    value={rawJsonl()}
                    disabled={importBusy()}
                    onInput={(ev) => {
                      fileReadGen += 1;
                      setReadingFile(false);
                      setImportError(null);
                      setRawJsonl(ev.currentTarget.value);
                    }}
                  />
                </div>

                <Show when={tooLarge()}>
                  <div class="onboarding-error" role="alert">
                    {frameTooLarge() && !rawTooLarge()
                      ? "Serialized JSON-RPC payload exceeds the transport frame limit. Trim lines or escape-heavy content before importing."
                      : "Rollout exceeds the 512 KiB import limit. Trim older lines before importing."}
                  </div>
                </Show>

                <div class="modal-actions">
                  <button
                    type="submit"
                    class="btn btn-primary btn-sm"
                    disabled={
                      !workspaceId() ||
                      rawJsonl().trim().length === 0 ||
                      tooLarge() ||
                      importBusy() ||
                      readingFile()
                    }
                  >
                    {readingFile()
                      ? "Reading file…"
                      : importBusy()
                        ? "Importing…"
                        : "Import session"}
                  </button>
                </div>

                <Show when={importResult()}>
                  {(res) => (
                    <div class="phase2-card" data-testid="session-import-receipt">
                      <div class="modal-meta-strip">
                        <span class="badge mono">{res().source_format}</span>
                        <span class="badge mono">{res().imported_message_count} messages</span>
                        <Show when={res().already_imported}>
                          <span class="badge badge-warn">Already imported</span>
                        </Show>
                      </div>
                      <Show when={res().touched_files.length > 0}>
                        <ul class="modal-file-list">
                          <For each={res().touched_files}>{(p) => <li class="mono">{p}</li>}</For>
                        </ul>
                      </Show>
                      <div class="modal-actions">
                        <Show when={res().source_session_id}>
                          <button
                            type="button"
                            class="btn btn-sm"
                            disabled={importBusy() || attachBusy()}
                            onClick={() => prefillAttachFromImport(res())}
                          >
                            Attach this CLI session ID
                          </button>
                        </Show>
                        <button
                          type="button"
                          class="btn btn-primary btn-sm"
                          onClick={() => {
                            props.onOpenThread(res().thread.id);
                            props.onClose();
                          }}
                        >
                          Open thread
                        </button>
                      </div>
                    </div>
                  )}
                </Show>
              </form>
            </Show>

            <Show when={activeTab() === "attach"}>
              <form class="modal-section" onSubmit={(ev) => void handleAttachSubmit(ev)}>
                <p class="modal-lead">
                  Bind an existing native CLI session ID to a new OAP thread so future turns (and
                  Open in terminal for supported CLIs) resume it directly. ACP agents must advertise
                  loadSession to resume an attached ID; otherwise OAP fails instead of starting a
                  new session.
                </p>

                <Show when={attachError()}>
                  {(err) => (
                    <div class="onboarding-error" role="alert" data-testid="session-attach-error">
                      {err()}
                    </div>
                  )}
                </Show>

                <div class="modal-grid-2">
                  <div class="form-field">
                    <label class="form-label" for="oap-attach-harness">
                      CLI harness
                    </label>
                    <select
                      id="oap-attach-harness"
                      class="text-input"
                      value={selectedHarness()?.id ?? ""}
                      disabled={attachBusy()}
                      onChange={(ev) => {
                        setAttachHarnessId(ev.currentTarget.value);
                        setAttachModel("");
                      }}
                    >
                      <For each={cliHarnessOptions()} keyed={(opt) => opt.id}>
                        {(opt) => <option value={opt().id}>{opt().label}</option>}
                      </For>
                    </select>
                  </div>
                  <div class="form-field">
                    <label class="form-label" for="oap-attach-model">
                      Model (optional)
                    </label>
                    <Show
                      when={(selectedHarness()?.models.length ?? 0) > 0}
                      fallback={
                        <input
                          id="oap-attach-model"
                          type="text"
                          class="text-input mono"
                          placeholder="Harness default"
                          value={attachModel()}
                          disabled={attachBusy()}
                          onInput={(ev) => setAttachModel(ev.currentTarget.value)}
                        />
                      }
                    >
                      <select
                        id="oap-attach-model"
                        class="text-input mono"
                        value={attachModel()}
                        disabled={attachBusy()}
                        onChange={(ev) => setAttachModel(ev.currentTarget.value)}
                      >
                        <option value="">Default</option>
                        <For each={selectedHarness()?.models ?? []} keyed={(m) => m}>
                          {(m) => <option value={m()}>{m()}</option>}
                        </For>
                      </select>
                    </Show>
                  </div>
                </div>

                <div class="form-field">
                  <label class="form-label" for="oap-attach-sid">
                    Native CLI session ID
                  </label>
                  <input
                    id="oap-attach-sid"
                    type="text"
                    class="text-input mono"
                    placeholder="claude-sess-..."
                    autocomplete="off"
                    spellcheck="false"
                    value={attachSessionId()}
                    disabled={attachBusy()}
                    onInput={(ev) => setAttachSessionId(ev.currentTarget.value)}
                  />
                </div>

                <div class="form-field">
                  <label class="form-label" for="oap-attach-title">
                    Thread title (optional)
                  </label>
                  <input
                    id="oap-attach-title"
                    type="text"
                    class="text-input"
                    placeholder="Attached session"
                    value={attachTitle()}
                    disabled={attachBusy()}
                    onInput={(ev) => setAttachTitle(ev.currentTarget.value)}
                  />
                </div>

                <div class="modal-actions">
                  <button
                    type="submit"
                    class="btn btn-primary btn-sm"
                    disabled={
                      !workspaceId() || attachSessionId().trim().length === 0 || attachBusy()
                    }
                  >
                    {attachBusy() ? "Attaching…" : "Attach session"}
                  </button>
                </div>
              </form>
            </Show>
          </div>
        </div>
      </div>
    </Show>
  );
}
