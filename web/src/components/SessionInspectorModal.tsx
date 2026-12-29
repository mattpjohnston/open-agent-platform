import { For, Show, createEffect, createMemo, createSignal, untrack } from "solid-js";
import type {
  ReadSessionResult,
  SessionContextEditItem,
  SessionRecordItem,
  ThreadId,
} from "../generated/protocol";
import { formatSessionRecordSummary } from "../runtime/phase2";

const FOCUSABLE_SELECTOR =
  'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

export interface SessionInspectorModalProps {
  readonly open: boolean;
  readonly threadId: ThreadId | null;
  readonly threadTitle: string;
  readonly onClose: () => void;
  readonly onLoad: (threadId: ThreadId, branchId?: string) => Promise<ReadSessionResult>;
}

type InspectorTab = "turns" | "records" | "edits";
type TranscriptViewMode = "audit" | "effective";

export function SessionInspectorModal(props: SessionInspectorModalProps) {
  const [branchFilter, setBranchFilter] = createSignal("");
  const [activeTab, setActiveTab] = createSignal<InspectorTab>("records");
  const [viewMode, setViewMode] = createSignal<TranscriptViewMode>("audit");
  const [data, setData] = createSignal<ReadSessionResult | null>(null);
  const [loading, setLoading] = createSignal(false);
  const [error, setError] = createSignal<string | null>(null);

  let dialogEl: HTMLDivElement | undefined;
  let closeBtnEl: HTMLButtonElement | undefined;
  let branchInputEl: HTMLInputElement | undefined;
  let previousFocus: HTMLElement | null = null;
  let wasOpen = false;
  let lastThreadId: ThreadId | null = null;
  let loadGen = 0;

  const loadSession = (threadId: ThreadId, branchId?: string): void => {
    const gen = ++loadGen;
    setLoading(true);
    setError(null);
    void props
      .onLoad(threadId, branchId?.trim() || undefined)
      .then((res) => {
        if (gen !== loadGen) {
          return;
        }
        setData(res);
      })
      .catch((err: unknown) => {
        if (gen !== loadGen) {
          return;
        }
        setData(null);
        setError(err instanceof Error && err.message ? err.message : "Could not read session.");
      })
      .finally(() => {
        if (gen === loadGen) {
          setLoading(false);
        }
      });
  };

  createEffect(
    () => ({ open: props.open, tid: props.threadId }),
    ({ open, tid }) => {
      if (open && !wasOpen) {
        wasOpen = true;
        previousFocus =
          document.activeElement instanceof HTMLElement ? document.activeElement : null;
        if (closeBtnEl) {
          closeBtnEl.focus();
        } else {
          queueMicrotask(() => closeBtnEl?.focus());
        }
      } else if (!open && wasOpen) {
        wasOpen = false;
        loadGen += 1;
        const restore = previousFocus;
        previousFocus = null;
        if (restore?.isConnected) {
          restore.focus();
        }
      }
      if (open && tid) {
        let nextBranch = untrack(branchFilter);
        if (tid !== lastThreadId) {
          lastThreadId = tid;
          nextBranch = "";
          setBranchFilter("");
          setData(null);
          setError(null);
        }
        loadSession(tid, nextBranch);
      } else {
        loadGen += 1;
        lastThreadId = null;
        setData(null);
        setError(null);
        setLoading(false);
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

  const editsById = createMemo(() => {
    const map = new Map<string, SessionContextEditItem>();
    for (const edit of data()?.context_edits ?? []) {
      map.set(edit.edit_id, edit);
    }
    return map;
  });

  const supersededCount = createMemo(
    () => (data()?.records ?? []).filter((r) => Boolean(r.superseded_by_edit_id)).length,
  );

  const visibleRecords = createMemo<readonly SessionRecordItem[]>(() => {
    const records = data()?.records ?? [];
    if (viewMode() === "audit") {
      return records;
    }
    const edits = editsById();
    return records.filter((rec) => {
      if (!rec.superseded_by_edit_id) {
        return true;
      }
      const edit = edits.get(rec.superseded_by_edit_id);
      return edit?.op !== "omit";
    });
  });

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
          aria-label="Session history and context edits"
          onKeyDown={handleKeyDown}
        >
          <header class="pane-header">
            <div class="row-inline">
              <h2 class="pane-title">Session history &amp; edits</h2>
              <Show when={props.threadTitle}>
                <span class="text-xs text-muted">{props.threadTitle}</span>
              </Show>
            </div>
            <button
              ref={(el) => {
                closeBtnEl = el;
              }}
              type="button"
              class="btn btn-ghost btn-sm"
              aria-label="Close session inspector"
              onClick={() => props.onClose()}
            >
              Esc
            </button>
          </header>

          <div class="modal-body">
            <form
              class="phase2-toolbar"
              onSubmit={(ev) => {
                ev.preventDefault();
                if (props.threadId) {
                  const nextBranch = branchInputEl?.value ?? untrack(branchFilter);
                  setBranchFilter(nextBranch);
                  loadSession(props.threadId, nextBranch);
                }
              }}
            >
              <label class="sr-only" for="oap-session-branch-filter">
                Branch ID filter
              </label>
              <input
                ref={(el) => {
                  branchInputEl = el;
                }}
                id="oap-session-branch-filter"
                type="text"
                class="text-input mono"
                placeholder="Optional branch_id filter..."
                value={branchFilter()}
                onInput={(ev) => setBranchFilter(ev.currentTarget.value)}
              />
              <button type="submit" class="btn btn-sm" disabled={!props.threadId || loading()}>
                {loading() ? "Loading…" : "Refresh"}
              </button>
            </form>

            <Show when={error()}>
              {(err) => (
                <div class="onboarding-error" role="alert" data-testid="session-inspector-error">
                  {err()}
                </div>
              )}
            </Show>

            <Show when={data()}>
              {(res) => (
                <>
                  <div class="modal-meta-strip" data-testid="session-inspector-summary">
                    <span class="badge mono">
                      {res().turns.length} {res().turns.length === 1 ? "turn" : "turns"}
                    </span>
                    <span class="badge mono">
                      {res().records.length} {res().records.length === 1 ? "record" : "records"}
                    </span>
                    <span class="badge mono">
                      {res().context_edits.length}{" "}
                      {res().context_edits.length === 1 ? "edit" : "edits"}
                    </span>
                    <span class="badge mono">{supersededCount()} superseded</span>
                  </div>

                  <div class="phase2-tabs" role="tablist" aria-label="Session inspector views">
                    <button
                      type="button"
                      role="tab"
                      aria-selected={activeTab() === "turns" ? "true" : "false"}
                      class={["phase2-tab-btn", { active: activeTab() === "turns" }]}
                      onClick={() => setActiveTab("turns")}
                    >
                      Turns ({res().turns.length})
                    </button>
                    <button
                      type="button"
                      role="tab"
                      aria-selected={activeTab() === "records" ? "true" : "false"}
                      class={["phase2-tab-btn", { active: activeTab() === "records" }]}
                      onClick={() => setActiveTab("records")}
                    >
                      Transcript &amp; edits ({res().records.length})
                    </button>
                    <button
                      type="button"
                      role="tab"
                      aria-selected={activeTab() === "edits" ? "true" : "false"}
                      class={["phase2-tab-btn", { active: activeTab() === "edits" }]}
                      onClick={() => setActiveTab("edits")}
                    >
                      Context edits ({res().context_edits.length})
                    </button>
                  </div>

                  <Show when={activeTab() === "turns"}>
                    <div class="phase2-card-list" data-testid="session-inspector-turns">
                      <For
                        each={res().turns}
                        fallback={
                          <div class="empty-state">No turns recorded for this session.</div>
                        }
                      >
                        {(turn) => (
                          <article class="phase2-card">
                            <div class="modal-kv-row">
                              <span class="row-inline">
                                <span class="badge mono">{turn.id}</span>
                                <span class="badge mono">{turn.harness}</span>
                                <Show when={turn.model}>
                                  {(m) => <span class="badge mono">{m()}</span>}
                                </Show>
                              </span>
                              <span class="badge mono">{turn.status}</span>
                            </div>
                            <p class="phase2-card-body">{turn.prompt}</p>
                            <Show when={turn.summary}>
                              {(summary) => (
                                <p class="text-xs text-muted phase2-card-body">{summary()}</p>
                              )}
                            </Show>
                            <Show when={turn.checkpoint_git_ref}>
                              {(gitRef) => (
                                <span class="text-xs text-muted mono">
                                  Checkpoint: {gitRef()}
                                  {turn.checkpoint_diff_sha256
                                    ? ` (${turn.checkpoint_diff_sha256.slice(0, 12)})`
                                    : ""}
                                </span>
                              )}
                            </Show>
                          </article>
                        )}
                      </For>
                    </div>
                  </Show>

                  <Show when={activeTab() === "records"}>
                    <div class="phase2-toolbar">
                      <button
                        type="button"
                        class={["phase2-tab-btn", { active: viewMode() === "audit" }]}
                        aria-pressed={viewMode() === "audit" ? "true" : "false"}
                        onClick={() => setViewMode("audit")}
                      >
                        Original + audit
                      </button>
                      <button
                        type="button"
                        class={["phase2-tab-btn", { active: viewMode() === "effective" }]}
                        aria-pressed={viewMode() === "effective" ? "true" : "false"}
                        onClick={() => setViewMode("effective")}
                      >
                        Effective view
                      </button>
                    </div>

                    <div class="phase2-card-list" data-testid="session-inspector-records">
                      <For
                        each={visibleRecords()}
                        fallback={<div class="empty-state">No transcript records visible.</div>}
                      >
                        {(rec) => {
                          const summary = formatSessionRecordSummary(rec);
                          const edit = () =>
                            rec.superseded_by_edit_id
                              ? editsById().get(rec.superseded_by_edit_id)
                              : undefined;
                          const body = () => {
                            const linked = edit();
                            return viewMode() === "effective" && linked?.op === "replace"
                              ? (linked.replacement_text ?? summary.body)
                              : summary.body;
                          };
                          return (
                            <article
                              class={[
                                "phase2-card",
                                { "phase2-card-superseded": Boolean(rec.superseded_by_edit_id) },
                              ]}
                              data-record-seq={rec.seq}
                            >
                              <div class="modal-kv-row">
                                <span class="row-inline">
                                  <span class="badge mono">#{rec.seq}</span>
                                  <span>{summary.kindLabel}</span>
                                  <Show when={summary.itemId}>
                                    {(id) => <span class="text-xs text-muted mono">{id()}</span>}
                                  </Show>
                                </span>
                                <Show when={rec.superseded_by_edit_id}>
                                  <span class="badge badge-warn">
                                    {viewMode() === "effective" && edit()?.op === "replace"
                                      ? "Replaced"
                                      : "Superseded"}
                                  </span>
                                </Show>
                              </div>
                              <Show when={body()}>
                                <p class="phase2-card-body">{body()}</p>
                              </Show>
                              <Show when={viewMode() === "audit" ? edit() : undefined}>
                                {(linked) => (
                                  <div class="text-xs text-muted">
                                    Edit <span class="mono">{linked().edit_id}</span> ({linked().op}
                                    )
                                    {linked().op === "replace" && linked().replacement_text
                                      ? `: ${linked().replacement_text}`
                                      : ""}
                                  </div>
                                )}
                              </Show>
                            </article>
                          );
                        }}
                      </For>
                    </div>
                  </Show>

                  <Show when={activeTab() === "edits"}>
                    <div class="phase2-card-list" data-testid="session-inspector-edits">
                      <For
                        each={res().context_edits}
                        fallback={
                          <div class="empty-state">No append-only context edits recorded.</div>
                        }
                      >
                        {(edit) => (
                          <article class="phase2-card">
                            <div class="modal-kv-row">
                              <span class="row-inline">
                                <span class="badge mono">{edit.edit_id}</span>
                                <span class="badge badge-accent mono">{edit.op}</span>
                                <Show when={edit.branch_id}>
                                  {(b) => <span class="badge mono">{b()}</span>}
                                </Show>
                              </span>
                              <span class="text-xs text-muted mono">
                                target: {edit.target_item_id}
                              </span>
                            </div>
                            <p class="phase2-card-body">
                              {edit.replacement_text ?? "Item omitted from effective context."}
                            </p>
                          </article>
                        )}
                      </For>
                    </div>
                  </Show>
                </>
              )}
            </Show>

            <Show when={loading() && !data()}>
              <div class="text-xs text-muted" role="status">
                Loading session history…
              </div>
            </Show>
          </div>
        </div>
      </div>
    </Show>
  );
}
