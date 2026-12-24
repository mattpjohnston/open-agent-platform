import { For, Show, createEffect, createMemo, createSignal } from "solid-js";
import type { UnifiedSessionRecord } from "../api";

export interface PaletteActionItem {
  id: string;
  label: string;
  group: "Actions" | "Sessions";
  detail?: string;
  shortcut?: string;
  keywords?: string;
  disabled?: boolean;
  onSelect: () => void;
}

export interface CommandPaletteProps {
  open: boolean;
  sessions: UnifiedSessionRecord[];
  actions: PaletteActionItem[];
  onSelectSession: (id: string) => void;
  onClose: () => void;
}

function fuzzyScore(haystack: string, needle: string): number {
  const q = needle.trim().toLowerCase();
  if (!q) {
    return 1;
  }
  const h = haystack.toLowerCase();
  const exactIdx = h.indexOf(q);
  if (exactIdx >= 0) {
    return 1000 - exactIdx;
  }
  let hi = 0;
  let score = 0;
  let streak = 0;
  for (let qi = 0; qi < q.length; qi++) {
    const ch = q[qi];
    const found = h.indexOf(ch, hi);
    if (found < 0) {
      return -1;
    }
    if (found === hi) {
      streak++;
      score += 10 + streak * 4;
    } else {
      streak = 0;
      score += 2;
    }
    hi = found + 1;
  }
  return score;
}

const PALETTE_FOCUSABLE_SELECTOR =
  'input:not([disabled]):not([type="hidden"]), button:not([disabled]), [tabindex]:not([tabindex="-1"])';

export function CommandPalette(props: CommandPaletteProps) {
  const [query, setQuery] = createSignal("");
  const [activeIndex, setActiveIndex] = createSignal(0);
  let inputEl: HTMLInputElement | undefined;
  let panelEl: HTMLDivElement | undefined;

  const items = createMemo<PaletteActionItem[]>(() => {
    const q = query().trim();
    const commandsOnly = q.startsWith(">");
    const effectiveQuery = commandsOnly ? q.slice(1).trim() : q;

    const sessionItems: PaletteActionItem[] = commandsOnly
      ? []
      : props.sessions.map((sess, idx) => ({
          id: `session:${sess.id}`,
          label: `${sess.repo} · ${sess.harness_alias || sess.harness}`,
          group: "Sessions",
          detail: sess.summary || sess.id,
          shortcut: idx < 9 ? `Mod+${idx + 1}` : sess.triage_bucket,
          keywords: `${sess.id} ${sess.repo} ${sess.harness} ${sess.harness_alias ?? ""} ${sess.model ?? ""} ${sess.summary ?? ""} ${(sess.pinned_skills ?? []).join(" ")}`,
          onSelect: () => props.onSelectSession(sess.id),
        }));

    const pool = [...props.actions.filter((a) => !a.disabled), ...sessionItems];
    if (!effectiveQuery) {
      return pool.slice(0, 24);
    }
    return pool
      .map((item) => ({
        item,
        score: fuzzyScore(
          `${item.label} ${item.detail ?? ""} ${item.keywords ?? ""} ${item.group}`,
          effectiveQuery,
        ),
      }))
      .filter((entry) => entry.score >= 0)
      .sort((a, b) => b.score - a.score)
      .slice(0, 24)
      .map((entry) => entry.item);
  });

  createEffect(
    () => props.open,
    (isOpen) => {
      if (!isOpen) return;
      const previousActive = document.activeElement as HTMLElement | null;
      setQuery("");
      setActiveIndex(0);
      queueMicrotask(() => {
        inputEl?.focus();
      });
      const onWindowKeyDown = (ev: KeyboardEvent): void => {
        if (ev.isComposing) return;
        if (ev.key === "Escape") {
          ev.preventDefault();
          ev.stopPropagation();
          props.onClose();
          return;
        }
        if (ev.key === "Tab" && panelEl) {
          const focusables = Array.from(
            panelEl.querySelectorAll<HTMLElement>(PALETTE_FOCUSABLE_SELECTOR),
          );
          if (focusables.length === 0) return;
          const first = focusables[0];
          const last = focusables[focusables.length - 1];
          const active = document.activeElement as HTMLElement | null;
          if (ev.shiftKey) {
            if (!active || active === first || !panelEl.contains(active)) {
              ev.preventDefault();
              last.focus();
            }
          } else if (!active || active === last || !panelEl.contains(active)) {
            ev.preventDefault();
            first.focus();
          }
        }
      };
      window.addEventListener("keydown", onWindowKeyDown, true);
      return () => {
        window.removeEventListener("keydown", onWindowKeyDown, true);
        if (previousActive && previousActive.isConnected) {
          previousActive.focus();
        }
      };
    },
  );

  createEffect(
    () => items().length,
    (len) => {
      setActiveIndex((cur) => (cur >= len ? Math.max(0, len - 1) : cur));
    },
  );

  const runItem = (item: PaletteActionItem | undefined): void => {
    if (!item || item.disabled) {
      return;
    }
    props.onClose();
    item.onSelect();
  };

  const onKeyDown = (ev: KeyboardEvent): void => {
    if (ev.isComposing) {
      return;
    }
    const list = items();
    if (ev.key === "Escape") {
      ev.preventDefault();
      ev.stopPropagation();
      props.onClose();
      return;
    }
    if (ev.key === "ArrowDown") {
      ev.preventDefault();
      if (list.length > 0) {
        setActiveIndex((idx) => (idx + 1) % list.length);
      }
      return;
    }
    if (ev.key === "ArrowUp") {
      ev.preventDefault();
      if (list.length > 0) {
        setActiveIndex((idx) => (idx - 1 + list.length) % list.length);
      }
      return;
    }
    if (ev.key === "Enter") {
      ev.preventDefault();
      runItem(list[activeIndex()]);
    }
  };

  return (
    <Show when={props.open}>
      <div
        class="modal-backdrop palette-backdrop"
        role="dialog"
        aria-modal="true"
        aria-label="Command Palette"
        data-testid="command-palette"
        onClick={(ev) => {
          if (ev.target === ev.currentTarget) {
            props.onClose();
          }
        }}
        onKeyDown={onKeyDown}
      >
        <div
          ref={(el) => {
            panelEl = el;
          }}
          class="modal-panel palette-panel"
        >
          <div class="rail-header-row">
            <label class="sr-only" for="command-palette-input">
              Search sessions and cockpit commands
            </label>
            <input
              ref={(el) => {
                inputEl = el;
              }}
              id="command-palette-input"
              class="field-input palette-input"
              type="search"
              role="combobox"
              aria-expanded="true"
              aria-controls="command-palette-list"
              placeholder="Jump to session or run action… (prefix > for actions only)"
              value={query()}
              onInput={(ev) => {
                setQuery(ev.currentTarget.value);
                setActiveIndex(0);
              }}
              data-testid="command-palette-input"
            />
            <button type="button" class="btn btn-compact" onClick={() => props.onClose()}>
              Esc
            </button>
          </div>

          <div
            id="command-palette-list"
            class="palette-list"
            role="listbox"
            aria-label="Matching commands and sessions"
          >
            <Show
              when={items().length > 0}
              fallback={<p class="empty-note">No matching commands or sessions.</p>}
            >
              <For each={items()}>
                {(item, idx) => (
                  <button
                    type="button"
                    role="option"
                    aria-selected={activeIndex() === idx() ? "true" : "false"}
                    class={`palette-item${activeIndex() === idx() ? " active" : ""}`}
                    data-palette-id={item.id}
                    onMouseEnter={() => setActiveIndex(idx())}
                    onClick={() => runItem(item)}
                  >
                    <div class="palette-item-main">
                      <span class="pill">{item.group}</span>
                      <strong>{item.label}</strong>
                      <Show when={item.detail}>
                        <span class="muted palette-item-detail">{item.detail}</span>
                      </Show>
                    </div>
                    <Show when={item.shortcut}>
                      <kbd class="kbd-hint">{item.shortcut}</kbd>
                    </Show>
                  </button>
                )}
              </For>
            </Show>
          </div>
        </div>
      </div>
    </Show>
  );
}
