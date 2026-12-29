import { For, Show, createEffect, createMemo, createSignal, untrack } from "solid-js";
import type {
  GuidanceInspectParams,
  GuidanceInspectResult,
  WorkspaceId,
} from "../generated/protocol";
import { parseGuidanceInspection } from "../runtime/phase2";

const FOCUSABLE_SELECTOR =
  'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

export interface GuidanceInspectorModalProps {
  readonly open: boolean;
  readonly workspaceId: WorkspaceId | null;
  readonly workspaceName: string;
  readonly onClose: () => void;
  readonly onInspect: (params: GuidanceInspectParams) => Promise<GuidanceInspectResult>;
}

type EntryFilter = "all" | "loaded" | "lazy" | "skills" | "dedup";

const FILTERS: ReadonlyArray<{ readonly id: EntryFilter; readonly label: string }> = [
  { id: "all", label: "All" },
  { id: "loaded", label: "Loaded" },
  { id: "lazy", label: "Lazy" },
  { id: "skills", label: "Skills" },
  { id: "dedup", label: "Deduplicated" },
];

export function GuidanceInspectorModal(props: GuidanceInspectorModalProps) {
  const [subpath, setSubpath] = createSignal("");
  const [filter, setFilter] = createSignal<EntryFilter>("all");
  const [result, setResult] = createSignal<GuidanceInspectResult | null>(null);
  const [loading, setLoading] = createSignal(false);
  const [error, setError] = createSignal<string | null>(null);

  let dialogEl: HTMLDivElement | undefined;
  let closeBtnEl: HTMLButtonElement | undefined;
  let previousFocus: HTMLElement | null = null;
  let wasOpen = false;
  let lastWorkspaceId: WorkspaceId | null = null;
  let loadGen = 0;

  const runInspect = (wsId: WorkspaceId, relPath?: string): void => {
    const gen = ++loadGen;
    setLoading(true);
    setError(null);
    void props
      .onInspect({
        workspace_id: wsId,
        ...(relPath?.trim() ? { path: relPath.trim() } : {}),
      })
      .then((res) => {
        if (gen !== loadGen) {
          return;
        }
        setResult(res);
      })
      .catch((err: unknown) => {
        if (gen !== loadGen) {
          return;
        }
        setResult(null);
        setError(err instanceof Error && err.message ? err.message : "Could not inspect guidance.");
      })
      .finally(() => {
        if (gen === loadGen) {
          setLoading(false);
        }
      });
  };

  createEffect(
    () => ({ open: props.open, wsId: props.workspaceId }),
    ({ open, wsId }) => {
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
      if (open && wsId) {
        let nextSubpath = untrack(subpath);
        if (wsId !== lastWorkspaceId) {
          lastWorkspaceId = wsId;
          nextSubpath = "";
          setSubpath("");
          setResult(null);
          setError(null);
        }
        runInspect(wsId, nextSubpath);
      } else {
        loadGen += 1;
        lastWorkspaceId = null;
        setResult(null);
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

  const parsed = createMemo(() => {
    const res = result();
    return res ? parseGuidanceInspection(res.inspection) : null;
  });

  const loadedView = createMemo(() => {
    const res = result();
    const report = parsed();
    return res && report ? { res, report } : null;
  });

  const filteredEntries = createMemo(() => {
    const entries = parsed()?.entries ?? [];
    switch (filter()) {
      case "all":
        return entries;
      case "loaded":
        return entries.filter((e) => e.loaded);
      case "lazy":
        return entries.filter((e) => e.trigger === "glob" || e.trigger === "subtree");
      case "skills":
        return entries.filter((e) => e.trigger === "skill");
      case "dedup":
        return entries.filter((e) => e.deduplicated);
    }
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
          aria-label="Guidance and skills provenance"
          onKeyDown={handleKeyDown}
        >
          <header class="pane-header">
            <div class="row-inline">
              <h2 class="pane-title">Guidance &amp; skills</h2>
              <span class="text-xs text-muted mono">{props.workspaceName}</span>
            </div>
            <button
              ref={(el) => {
                closeBtnEl = el;
              }}
              type="button"
              class="btn btn-ghost btn-sm"
              aria-label="Close guidance inspector"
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
                if (props.workspaceId) {
                  runInspect(props.workspaceId, subpath());
                }
              }}
            >
              <label class="sr-only" for="oap-guidance-subpath">
                Relative subdirectory path
              </label>
              <input
                id="oap-guidance-subpath"
                type="text"
                class="text-input mono"
                placeholder="Optional relative subdirectory..."
                value={subpath()}
                onInput={(ev) => setSubpath(ev.currentTarget.value)}
              />
              <button type="submit" class="btn btn-sm" disabled={!props.workspaceId || loading()}>
                {loading() ? "Inspecting…" : "Inspect"}
              </button>
            </form>

            <Show when={error()}>
              {(err) => (
                <div class="onboarding-error" role="alert" data-testid="guidance-inspector-error">
                  {err()}
                </div>
              )}
            </Show>

            <Show when={loadedView()}>
              {(view) => (
                <>
                  <div class="phase2-card">
                    <div class="modal-kv-row">
                      <span class="form-label">Repo root</span>
                      <span class="text-xs mono">{view().res.repo_root}</span>
                    </div>
                    <div class="modal-kv-row">
                      <span class="form-label">Target path</span>
                      <span class="text-xs mono">{view().res.target_path}</span>
                    </div>
                    <div class="modal-kv-row">
                      <span class="form-label">Repo .mcp.json policy</span>
                      <span
                        class={[
                          "badge mono",
                          view().report.mcpDetected ? "badge-warn" : "badge-ok",
                        ]}
                        data-testid="guidance-mcp-policy"
                      >
                        {view().report.mcpPolicy}
                      </span>
                    </div>
                  </div>

                  <Show when={view().report.isolated}>
                    <div class="onboarding-error" role="status">
                      Guidance discovery isolated via{" "}
                      <span class="mono">{view().report.isolationEnv}</span>
                      {view().report.isolationReason ? ` (${view().report.isolationReason})` : ""}.
                    </div>
                  </Show>

                  <div class="phase2-metrics" data-testid="guidance-metrics">
                    <div class="phase2-metric-card">
                      <span class="text-xs text-muted">Base prompt</span>
                      <span class="mono">
                        {view().report.basePromptProjectedTokens} tok ·{" "}
                        {view().report.basePromptBytes} B
                      </span>
                    </div>
                    <div class="phase2-metric-card">
                      <span class="text-xs text-muted">Lazy emitted</span>
                      <span class="mono">
                        {view().report.lazyEmittedProjectedTokens} tok ·{" "}
                        {view().report.lazyEmittedBytes} B
                      </span>
                    </div>
                    <div class="phase2-metric-card">
                      <span class="text-xs text-muted">Skill index</span>
                      <span class="mono">
                        {view().report.skillIndexProjectedTokens} tok ·{" "}
                        {view().report.skillIndexBytes} B
                      </span>
                    </div>
                    <div class="phase2-metric-card">
                      <span class="text-xs text-muted">Loaded skills</span>
                      <span class="mono">
                        {view().report.skillBodyLoadedProjectedTokens} tok ·{" "}
                        {view().report.skillBodyLoadedBytes} B
                      </span>
                    </div>
                  </div>

                  <div class="phase2-tabs" role="group" aria-label="Filter guidance entries">
                    <For each={FILTERS}>
                      {(item) => (
                        <button
                          type="button"
                          class={["phase2-tab-btn", { active: filter() === item.id }]}
                          aria-pressed={filter() === item.id ? "true" : "false"}
                          onClick={() => setFilter(item.id)}
                        >
                          {item.label}
                        </button>
                      )}
                    </For>
                  </div>

                  <div class="phase2-card-list" data-testid="guidance-entries">
                    <For
                      each={filteredEntries()}
                      fallback={
                        <div class="empty-state">No guidance entries match this filter.</div>
                      }
                    >
                      {(entry) => (
                        <article
                          class={["phase2-card", { "phase2-card-superseded": entry.deduplicated }]}
                        >
                          <div class="modal-kv-row">
                            <span class="mono text-xs">{entry.source}</span>
                            <span class="row-inline">
                              <span class="badge mono">{entry.trigger}</span>
                              <span class="badge mono">{entry.tier}</span>
                              <span class={["badge", entry.loaded ? "badge-ok" : ""]}>
                                {entry.deduplicated
                                  ? "Deduplicated"
                                  : entry.loaded
                                    ? "Loaded"
                                    : "Unloaded"}
                              </span>
                            </span>
                          </div>
                          <div class="text-xs text-muted mono">
                            {entry.projectedTokens} tok · {entry.bytes} B
                            {entry.matchedBy ? ` · matched: ${entry.matchedBy}` : ""}
                            {entry.shadowedBy ? ` · shadowed by: ${entry.shadowedBy}` : ""}
                          </div>
                        </article>
                      )}
                    </For>
                  </div>

                  <Show when={view().report.skipped.length > 0}>
                    <div class="modal-section" data-testid="guidance-skipped">
                      <span class="form-label">
                        Skipped / excluded ({view().report.skipped.length})
                      </span>
                      <ul class="modal-file-list">
                        <For each={view().report.skipped}>
                          {(item) => (
                            <li class="mono">
                              {item.source} — {item.reason}
                            </li>
                          )}
                        </For>
                      </ul>
                    </div>
                  </Show>
                </>
              )}
            </Show>

            <Show when={loading() && !result()}>
              <div class="text-xs text-muted" role="status">
                Discovering guidance and skills…
              </div>
            </Show>
          </div>
        </div>
      </div>
    </Show>
  );
}
