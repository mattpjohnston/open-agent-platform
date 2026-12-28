import { For, Show, createEffect, createMemo, createSignal } from "solid-js";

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
}

function optionId(index: number): string {
  return `oap-palette-opt-${index}`;
}

export function CommandPalette(props: CommandPaletteProps) {
  const [query, setQuery] = createSignal("");
  const [activeIndex, setActiveIndex] = createSignal(0);
  let dialogEl: HTMLDivElement | undefined;
  let inputEl: HTMLInputElement | undefined;
  let previousFocus: HTMLElement | null = null;
  let wasOpen = false;

  const filtered = createMemo(() => {
    const q = query().trim().toLowerCase();
    if (!q) {
      return props.items;
    }
    return props.items.filter((item) => {
      const hay = `${item.group} ${item.label} ${item.detail ?? ""} ${item.id}`.toLowerCase();
      return hay.includes(q);
    });
  });

  const clampedIndex = createMemo(() => {
    const len = filtered().length;
    if (len === 0) {
      return 0;
    }
    return Math.min(Math.max(0, activeIndex()), len - 1);
  });

  const activeOptionId = createMemo(() =>
    filtered().length > 0 ? optionId(clampedIndex()) : undefined,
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
        if (inputEl) {
          inputEl.focus();
        } else {
          queueMicrotask(() => inputEl?.focus());
        }
      } else if (!isOpen && wasOpen) {
        wasOpen = false;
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
    () => ({ len: filtered().length, idx: activeIndex() }),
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
    () => ({ open: props.open, idx: clampedIndex(), len: filtered().length }),
    ({ open, idx, len }) => {
      if (!open || len === 0 || !dialogEl) {
        return;
      }
      const opt = dialogEl.querySelector<HTMLElement>(`#${optionId(idx)}`);
      opt?.scrollIntoView?.({ block: "nearest" });
    },
  );

  const runItem = (item: PaletteItem | undefined): void => {
    if (!item) {
      return;
    }
    props.onClose();
    item.onSelect();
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
    const list = filtered();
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
          runItem(list[optIndex]);
        }
        return;
      }
      if (targetEl === inputEl) {
        ev.preventDefault();
        runItem(list[clampedIndex()]);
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
              placeholder="Jump to thread or run command..."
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
          <div id={LISTBOX_ID} class="palette-list" role="listbox" aria-label="Command results">
            <For
              each={filtered()}
              fallback={<div class="empty-state">No matching commands or threads.</div>}
            >
              {(item, idx) => (
                <button
                  type="button"
                  id={optionId(idx())}
                  data-option-index={idx()}
                  role="option"
                  aria-selected={idx() === clampedIndex() ? "true" : "false"}
                  class={["palette-item", { active: idx() === clampedIndex() }]}
                  onFocus={() => setActiveIndex(idx())}
                  onMouseEnter={() => setActiveIndex(idx())}
                  onClick={() => runItem(item)}
                >
                  <span class="palette-item-main">
                    <span class="text-xs text-muted">{item.group} · </span>
                    <span>{item.label}</span>
                    <Show when={item.detail}>
                      {(detail) => <span class="text-xs text-muted mono"> {detail()}</span>}
                    </Show>
                  </span>
                  <Show when={item.shortcut}>
                    {(shortcut) => <kbd class="badge mono">{shortcut()}</kbd>}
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
