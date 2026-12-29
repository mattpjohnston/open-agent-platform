import { For, Show, createEffect, createMemo, createSignal, onSettled } from "solid-js";
import type { SessionSearchHitItem } from "../generated/protocol";
import { parseSearchSnippetSegments } from "../runtime/phase2";

const LISTBOX_ID = "oap-command-palette-listbox";
const FOCUSABLE_SELECTOR =
  'input:not([disabled]), button:not([disabled]), [href], select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

export interface PaletteItem {
  readonly id: string;
  readonly label: string;
  readonly group: string;
  readonly shortcut?: string;
  readonly detail?: string;
  readonly onSelect: () => void;
}

export interface CommandPaletteProps {
  readonly open: boolean;
  readonly items: readonly PaletteItem[];
  readonly onClose: () => void;
  readonly onSearchSessions?: (query: string) => Promise<readonly SessionSearchHitItem[]>;
  readonly onSelectSearchHit?: (hit: SessionSearchHitItem) => void;
}

const HISTORY_FILTER_RE = /(?:^|\s)(?:project|repo|commit|pr|after|file):|(?:^|\s)--file(?:\s|$)/;
const HISTORY_DEBOUNCE_MS = 150;

function shouldSearchHistory(raw: string): boolean {
  const trimmed = raw.trim();
  return trimmed.length >= 2 || HISTORY_FILTER_RE.test(trimmed);
}

interface UnifiedPaletteEntry {
  readonly key: string;
  readonly kind: "local" | "history";
  readonly local?: PaletteItem;
  readonly hit?: SessionSearchHitItem;
}

function optionId(index: number): string {
  return `oap-palette-opt-${index}`;
}

export function CommandPalette(props: CommandPaletteProps) {
  const [query, setQuery] = createSignal("");
  const [activeIndex, setActiveIndex] = createSignal(0);
  const [historyHits, setHistoryHits] = createSignal<readonly SessionSearchHitItem[]>([]);
  const [historyQuery, setHistoryQuery] = createSignal("");
  const [historyLoading, setHistoryLoading] = createSignal(false);
  const [historyError, setHistoryError] = createSignal<string | null>(null);
  let dialogEl: HTMLDivElement | undefined;
  let inputEl: HTMLInputElement | undefined;
  let previousFocus: HTMLElement | null = null;
  let wasOpen = false;
  let searchTimer: ReturnType<typeof setTimeout> | undefined;
  let searchGen = 0;

  const clearPendingSearch = (): void => {
    if (searchTimer !== undefined) {
      clearTimeout(searchTimer);
      searchTimer = undefined;
    }
    searchGen += 1;
  };

  onSettled(() => () => {
    clearPendingSearch();
  });

  const filteredLocal = createMemo(() => {
    const q = query().trim().toLowerCase();
    if (!q) {
      return props.items;
    }
    return props.items.filter((item) => {
      const hay = `${item.group} ${item.label} ${item.detail ?? ""} ${item.id}`.toLowerCase();
      return hay.includes(q);
    });
  });

  const entries = createMemo<readonly UnifiedPaletteEntry[]>(() => {
    const out: UnifiedPaletteEntry[] = filteredLocal().map((item) => ({
      key: item.id,
      kind: "local",
      local: item,
    }));
    if (
      props.onSearchSessions &&
      shouldSearchHistory(query()) &&
      historyQuery() === query().trim()
    ) {
      for (const hit of historyHits()) {
        out.push({
          key: `history-${hit.thread_id}`,
          kind: "history",
          hit,
        });
      }
    }
    return out;
  });

  const clampedIndex = createMemo(() => {
    const len = entries().length;
    if (len === 0) {
      return 0;
    }
    return Math.min(Math.max(0, activeIndex()), len - 1);
  });

  const activeOptionId = createMemo(() =>
    entries().length > 0 ? optionId(clampedIndex()) : undefined,
  );

  createEffect(
    () => props.open,
    (isOpen) => {
      if (isOpen && !wasOpen) {
        wasOpen = true;
        previousFocus =
          document.activeElement instanceof HTMLElement ? document.activeElement : null;
        setQuery("");
        setActiveIndex(0);
        setHistoryHits([]);
        setHistoryQuery("");
        setHistoryError(null);
        setHistoryLoading(false);
        if (inputEl) {
          inputEl.focus();
        } else {
          queueMicrotask(() => inputEl?.focus());
        }
      } else if (!isOpen && wasOpen) {
        wasOpen = false;
        clearPendingSearch();
        setHistoryLoading(false);
        const toRestore = previousFocus;
        previousFocus = null;
        if (
          toRestore &&
          toRestore.isConnected &&
          (!document.activeElement ||
            document.activeElement === document.body ||
            dialogEl?.contains(document.activeElement))
        ) {
          toRestore.focus();
        }
      }
    },
  );

  createEffect(
    () => ({
      open: props.open,
      raw: query(),
      hasSearcher: Boolean(props.onSearchSessions),
    }),
    ({ open, raw, hasSearcher }) => {
      clearPendingSearch();
      setHistoryHits([]);
      setHistoryQuery("");
      if (!open || !hasSearcher || !shouldSearchHistory(raw)) {
        setHistoryLoading(false);
        setHistoryError(null);
        return;
      }
      const trimmed = raw.trim();
      const gen = searchGen;
      setHistoryLoading(true);
      setHistoryError(null);
      searchTimer = setTimeout(() => {
        searchTimer = undefined;
        const searcher = props.onSearchSessions;
        if (!searcher || gen !== searchGen) {
          return;
        }
        void searcher(trimmed)
          .then((hits) => {
            if (gen !== searchGen) {
              return;
            }
            setHistoryHits(hits);
            setHistoryQuery(trimmed);
            setHistoryError(null);
          })
          .catch((err: unknown) => {
            if (gen !== searchGen) {
              return;
            }
            setHistoryHits([]);
            setHistoryQuery("");
            setHistoryError(
              err instanceof Error && err.message ? err.message : "Could not search history.",
            );
          })
          .finally(() => {
            if (gen === searchGen) {
              setHistoryLoading(false);
            }
          });
      }, HISTORY_DEBOUNCE_MS);
    },
  );

  createEffect(
    () => ({ len: entries().length, idx: activeIndex() }),
    ({ len, idx }) => {
      const maxIndex = Math.max(0, len - 1);
      if (idx > maxIndex) {
        setActiveIndex(maxIndex);
      } else if (idx < 0) {
        setActiveIndex(0);
      }
    },
  );

  createEffect(
    () => ({ open: props.open, idx: clampedIndex(), len: entries().length }),
    ({ open, idx, len }) => {
      if (!open || len === 0 || !dialogEl) {
        return;
      }
      const opt = dialogEl.querySelector<HTMLElement>(`#${optionId(idx)}`);
      opt?.scrollIntoView?.({ block: "nearest" });
    },
  );

  const runEntry = (entry: UnifiedPaletteEntry | undefined): void => {
    if (!entry) {
      return;
    }
    props.onClose();
    if (entry.kind === "local" && entry.local) {
      entry.local.onSelect();
    } else if (entry.kind === "history" && entry.hit) {
      props.onSelectSearchHit?.(entry.hit);
    }
  };

  const trapTab = (ev: KeyboardEvent): void => {
    if (!dialogEl) {
      return;
    }
    const focusables = Array.from(dialogEl.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR));
    if (focusables.length === 0) {
      ev.preventDefault();
      return;
    }
    const active = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    const currentIdx = active ? focusables.indexOf(active) : -1;
    let nextIdx: number;
    if (ev.shiftKey) {
      nextIdx = currentIdx <= 0 ? focusables.length - 1 : currentIdx - 1;
    } else {
      nextIdx = currentIdx < 0 || currentIdx >= focusables.length - 1 ? 0 : currentIdx + 1;
    }
    ev.preventDefault();
    focusables[nextIdx]?.focus();
  };

  const handleKeyDown = (ev: KeyboardEvent): void => {
    const list = entries();
    if (ev.key === "Escape") {
      ev.preventDefault();
      ev.stopPropagation();
      props.onClose();
      return;
    }
    if (ev.key === "Tab") {
      trapTab(ev);
      return;
    }
    if (ev.key === "ArrowDown" || (ev.ctrlKey && ev.key === "n")) {
      ev.preventDefault();
      if (list.length > 0) {
        setActiveIndex((idx) => (Math.min(idx, list.length - 1) + 1) % list.length);
      }
      return;
    }
    if (ev.key === "ArrowUp" || (ev.ctrlKey && ev.key === "p")) {
      ev.preventDefault();
      if (list.length > 0) {
        setActiveIndex((idx) => (Math.min(idx, list.length - 1) - 1 + list.length) % list.length);
      }
      return;
    }
    if (ev.key === "Home" && ev.target !== inputEl) {
      ev.preventDefault();
      if (list.length > 0) {
        setActiveIndex(0);
      }
      return;
    }
    if (ev.key === "End" && ev.target !== inputEl) {
      ev.preventDefault();
      if (list.length > 0) {
        setActiveIndex(list.length - 1);
      }
      return;
    }
    if (ev.key === "Enter") {
      const targetEl = ev.target instanceof HTMLElement ? ev.target : null;
      const optionEl = targetEl?.closest<HTMLElement>("[data-option-index]");
      if (optionEl) {
        ev.preventDefault();
        const optIndex = Number.parseInt(optionEl.dataset.optionIndex ?? "", 10);
        if (!Number.isNaN(optIndex)) {
          runEntry(list[optIndex]);
        }
        return;
      }
      if (targetEl === inputEl) {
        ev.preventDefault();
        runEntry(list[clampedIndex()]);
      }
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
          class="palette-dialog"
          role="dialog"
          aria-modal="true"
          aria-label="Command palette"
          onKeyDown={handleKeyDown}
        >
          <div class="palette-input-row">
            <input
              ref={(el) => {
                inputEl = el;
              }}
              type="search"
              role="combobox"
              aria-autocomplete="list"
              aria-expanded="true"
              aria-controls={LISTBOX_ID}
              aria-activedescendant={activeOptionId()}
              class="palette-input"
              placeholder={
                props.onSearchSessions
                  ? "Jump to thread, run command, or search history (file:, commit:, pr:)..."
                  : "Jump to thread or run command..."
              }
              aria-label="Filter commands and threads"
              value={query()}
              onInput={(ev) => {
                setQuery(ev.currentTarget.value);
                setActiveIndex(0);
              }}
            />
            <button
              type="button"
              class="btn btn-ghost btn-sm"
              aria-label="Close command palette"
              onClick={() => props.onClose()}
            >
              Esc
            </button>
          </div>
          <Show when={props.onSearchSessions && (historyLoading() || historyError())}>
            <div class="palette-search-status" role="status" data-testid="palette-search-status">
              {historyError() ? `History search failed: ${historyError()}` : "Searching history..."}
            </div>
          </Show>
          <div id={LISTBOX_ID} class="palette-list" role="listbox" aria-label="Command results">
            <For
              each={entries()}
              keyed={(entry) => entry.key}
              fallback={<div class="empty-state">No matching commands or threads.</div>}
            >
              {(entry, idx) => (
                <button
                  type="button"
                  id={optionId(idx())}
                  data-option-index={idx()}
                  data-history-thread-id={entry().hit?.thread_id}
                  role="option"
                  aria-selected={idx() === clampedIndex() ? "true" : "false"}
                  class={["palette-item", { active: idx() === clampedIndex() }]}
                  onFocus={() => setActiveIndex(idx())}
                  onMouseEnter={() => setActiveIndex(idx())}
                  onClick={() => runEntry(entry())}
                >
                  <Show
                    when={entry().kind === "history" && entry().hit}
                    fallback={
                      <>
                        <span class="palette-item-main">
                          <span class="text-xs text-muted">{entry().local?.group} · </span>
                          <span>{entry().local?.label}</span>
                          <Show when={entry().local?.detail}>
                            {(detail) => <span class="text-xs text-muted mono"> {detail()}</span>}
                          </Show>
                        </span>
                        <Show when={entry().local?.shortcut}>
                          {(shortcut) => <kbd class="badge mono">{shortcut()}</kbd>}
                        </Show>
                      </>
                    }
                  >
                    {(hit) => (
                      <span class="palette-item-main">
                        <span class="text-xs text-muted">History · </span>
                        <span>{hit().title}</span>
                        <Show when={hit().snippet}>
                          {(snippet) => (
                            <span class="palette-hit-snippet">
                              <For each={parseSearchSnippetSegments(snippet())}>
                                {(seg) => (
                                  <Show when={seg.highlight} fallback={seg.text}>
                                    <mark class="palette-hit-mark">{seg.text}</mark>
                                  </Show>
                                )}
                              </For>
                            </span>
                          )}
                        </Show>
                        <Show when={hit().matched_paths.length > 0}>
                          <span class="palette-hit-paths mono">
                            {hit().matched_paths.slice(0, 2).join(", ")}
                          </span>
                        </Show>
                      </span>
                    )}
                  </Show>
                </button>
              )}
            </For>
          </div>
        </div>
      </div>
    </Show>
  );
}
