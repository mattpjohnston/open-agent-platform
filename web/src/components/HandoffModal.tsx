import { For, Show, createEffect, createMemo, createSignal } from "solid-js";
import type {
  HarnessKind,
  SessionHandoffDraftParams,
  SessionHandoffDraftResult,
  Thread,
} from "../generated/protocol";
import type { HarnessDescriptor } from "../runtime/stage1Types";

const FOCUSABLE_SELECTOR =
  'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

const STOCK_HARNESS_KINDS: ReadonlyArray<{ readonly kind: HarnessKind; readonly label: string }> = [
  { kind: "claude", label: "Claude Code" },
  { kind: "codex", label: "Codex" },
  { kind: "pi", label: "Pi" },
  { kind: "acp", label: "ACP" },
];

export interface HandoffLaunchOptions {
  readonly targetHarness: HarnessKind;
  readonly targetHarnessId?: string;
  readonly targetModel?: string;
  readonly prompt: string;
  readonly title: string;
}

export interface HandoffModalProps {
  readonly open: boolean;
  readonly thread: Thread | undefined;
  readonly harnesses: readonly HarnessDescriptor[];
  readonly relevantFiles: readonly string[];
  readonly onClose: () => void;
  readonly onGenerateDraft: (
    params: SessionHandoffDraftParams,
  ) => Promise<SessionHandoffDraftResult>;
  readonly onLaunch: (opts: HandoffLaunchOptions) => Promise<boolean> | void;
}

export function HandoffModal(props: HandoffModalProps) {
  const [goal, setGoal] = createSignal("");
  const [targetHarnessId, setTargetHarnessId] = createSignal("");
  const [targetModel, setTargetModel] = createSignal("");
  const [draft, setDraft] = createSignal<SessionHandoffDraftResult | null>(null);
  const [editedPrompt, setEditedPrompt] = createSignal("");
  const [generating, setGenerating] = createSignal(false);
  const [launching, setLaunching] = createSignal(false);
  const [error, setError] = createSignal<string | null>(null);

  let dialogEl: HTMLDivElement | undefined;
  let goalInputEl: HTMLTextAreaElement | undefined;
  let previousFocus: HTMLElement | null = null;
  let wasOpen = false;

  const harnessOptions = createMemo(() => {
    if (props.harnesses.length > 0) {
      return props.harnesses.map((h) => ({
        id: h.id,
        kind: h.kind,
        label: h.available ? h.display_name : `${h.display_name} (unavailable)`,
        models: h.models,
        defaultModel: h.default_model ?? "",
        available: h.available,
      }));
    }
    return STOCK_HARNESS_KINDS.map((item) => ({
      id: item.kind,
      kind: item.kind,
      label: item.label,
      models: [] as readonly string[],
      defaultModel: "",
      available: true,
    }));
  });

  const selectedOption = createMemo(
    () => harnessOptions().find((o) => o.id === targetHarnessId()) ?? harnessOptions()[0],
  );

  createEffect(
    () => props.open,
    (isOpen) => {
      if (isOpen && !wasOpen) {
        wasOpen = true;
        previousFocus =
          document.activeElement instanceof HTMLElement ? document.activeElement : null;
        setError(null);
        setDraft(null);
        setEditedPrompt("");
        const opts = harnessOptions();
        const alternate = opts.find((o) => o.kind !== props.thread?.harness && o.available);
        const initial = alternate ?? opts[0];
        if (initial) {
          setTargetHarnessId(initial.id);
          setTargetModel(initial.defaultModel);
        }
        if (goalInputEl) {
          goalInputEl.focus();
        } else {
          queueMicrotask(() => goalInputEl?.focus());
        }
      } else if (!isOpen && wasOpen) {
        wasOpen = false;
        const restore = previousFocus;
        previousFocus = null;
        if (restore?.isConnected) {
          restore.focus();
        }
      }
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

  const handleGenerate = async (): Promise<void> => {
    const thread = props.thread;
    const trimmedGoal = goal().trim();
    const opt = selectedOption();
    if (!thread || !trimmedGoal || !opt || generating()) {
      return;
    }
    setGenerating(true);
    setError(null);
    try {
      const res = await props.onGenerateDraft({
        thread_id: thread.id,
        goal: trimmedGoal,
        target_harness: opt.kind,
        ...(targetModel().trim() ? { target_model: targetModel().trim() } : {}),
        ...(props.relevantFiles.length > 0 ? { relevant_files: [...props.relevantFiles] } : {}),
      });
      setDraft(res);
      setEditedPrompt(res.prompt);
    } catch (err: unknown) {
      setError(err instanceof Error && err.message ? err.message : "Could not draft handoff.");
    } finally {
      setGenerating(false);
    }
  };

  const handleLaunch = async (): Promise<void> => {
    const opt = selectedOption();
    const prompt = editedPrompt().trim();
    if (!opt || !prompt || launching()) {
      return;
    }
    setLaunching(true);
    setError(null);
    try {
      const baseTitle = props.thread?.title ?? "Session";
      const ok = await Promise.resolve(
        props.onLaunch({
          targetHarness: opt.kind,
          targetHarnessId: props.harnesses.length > 0 ? opt.id : undefined,
          targetModel: targetModel().trim() || undefined,
          prompt,
          title: `Handoff (${opt.label}): ${baseTitle}`.slice(0, 80),
        }),
      );
      if (ok !== false) {
        setGoal("");
        setDraft(null);
        setEditedPrompt("");
        props.onClose();
      }
    } catch (err: unknown) {
      setError(
        err instanceof Error && err.message ? err.message : "Could not launch handoff thread.",
      );
    } finally {
      setLaunching(false);
    }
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
          aria-label="Cross-provider handoff"
          onKeyDown={handleKeyDown}
        >
          <header class="pane-header">
            <h2 class="pane-title">Handoff to another harness</h2>
            <button
              type="button"
              class="btn btn-ghost btn-sm"
              aria-label="Close handoff modal"
              onClick={() => props.onClose()}
            >
              Esc
            </button>
          </header>

          <div class="modal-body">
            <Show when={error()}>
              {(err) => (
                <div class="onboarding-error" role="alert" data-testid="handoff-error">
                  {err()}
                </div>
              )}
            </Show>

            <div class="modal-grid-2">
              <div class="form-field">
                <label class="form-label" for="oap-handoff-harness">
                  Target harness
                </label>
                <select
                  id="oap-handoff-harness"
                  class="text-input"
                  value={selectedOption()?.id ?? ""}
                  onChange={(ev) => {
                    const nextId = ev.currentTarget.value;
                    setTargetHarnessId(nextId);
                    const found = harnessOptions().find((o) => o.id === nextId);
                    setTargetModel(found?.defaultModel ?? "");
                  }}
                >
                  <For each={harnessOptions()}>
                    {(opt) => <option value={opt.id}>{opt.label}</option>}
                  </For>
                </select>
              </div>
              <div class="form-field">
                <label class="form-label" for="oap-handoff-model">
                  Target model (optional)
                </label>
                <Show
                  when={(selectedOption()?.models.length ?? 0) > 0}
                  fallback={
                    <input
                      id="oap-handoff-model"
                      type="text"
                      class="text-input mono"
                      placeholder="Harness default"
                      value={targetModel()}
                      onInput={(ev) => setTargetModel(ev.currentTarget.value)}
                    />
                  }
                >
                  <select
                    id="oap-handoff-model"
                    class="text-input mono"
                    value={targetModel()}
                    onChange={(ev) => setTargetModel(ev.currentTarget.value)}
                  >
                    <option value="">Default</option>
                    <For each={selectedOption()?.models ?? []}>
                      {(m) => <option value={m}>{m}</option>}
                    </For>
                  </select>
                </Show>
              </div>
            </div>

            <div class="form-field">
              <label class="form-label" for="oap-handoff-goal">
                Goal for the next session
              </label>
              <textarea
                ref={(el) => {
                  goalInputEl = el;
                }}
                id="oap-handoff-goal"
                class="composer-input"
                placeholder="What should the next provider focus on?"
                value={goal()}
                onInput={(ev) => setGoal(ev.currentTarget.value)}
              />
            </div>

            <div class="modal-actions">
              <button
                type="button"
                class="btn btn-sm"
                disabled={!props.thread || goal().trim().length === 0 || generating()}
                onClick={() => void handleGenerate()}
              >
                {generating() ? "Drafting…" : draft() ? "Regenerate draft" : "Generate draft"}
              </button>
            </div>

            <Show when={draft()}>
              {(d) => (
                <div class="modal-section" data-testid="handoff-draft-preview">
                  <div class="modal-meta-strip">
                    <span class="badge mono">
                      {d().included_messages} included · {d().omitted_messages} omitted
                    </span>
                    <span class="badge mono">
                      {d().estimated_tokens} / {d().token_budget} tok
                    </span>
                    <Show when={d().context_truncated}>
                      <span class="badge badge-warn">Context truncated</span>
                    </Show>
                  </div>

                  <Show when={d().relevant_files.length > 0}>
                    <div class="form-field">
                      <span class="form-label">Changed / relevant files</span>
                      <ul class="modal-file-list" data-testid="handoff-files">
                        <For each={d().relevant_files}>
                          {(path) => <li class="mono">{path}</li>}
                        </For>
                      </ul>
                    </div>
                  </Show>

                  <div class="form-field">
                    <label class="form-label" for="oap-handoff-prompt">
                      Editable handoff brief
                    </label>
                    <textarea
                      id="oap-handoff-prompt"
                      class="composer-input handoff-prompt-editor"
                      value={editedPrompt()}
                      onInput={(ev) => setEditedPrompt(ev.currentTarget.value)}
                    />
                  </div>

                  <div class="modal-actions">
                    <button
                      type="button"
                      class="btn btn-primary btn-sm"
                      disabled={editedPrompt().trim().length === 0 || launching()}
                      onClick={() => void handleLaunch()}
                    >
                      {launching() ? "Launching…" : "Launch handoff thread"}
                    </button>
                  </div>
                </div>
              )}
            </Show>
          </div>
        </div>
      </div>
    </Show>
  );
}
