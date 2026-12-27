import { For, Show, createEffect, createMemo, createSignal } from "solid-js";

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

export function CommandPalette(props: CommandPaletteProps) {
  const [query, setQuery] = createSignal("");
  const [activeIndex, setActiveIndex] = createSignal(0);
  let inputEl: HTMLInputElement | undefined;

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

  createEffect(
    () => props.open,
    (isOpen) => {
      if (isOpen) {
        setQuery("");
        setActiveIndex(0);
        queueMicrotask(() => inputEl?.focus());
      }
    },
  );

  createEffect(
    () => ({ len: filtered().length, idx: activeIndex() }),
    ({ len, idx }) => {
      if (idx >= len && idx !== 0) {
        setActiveIndex(0);
      }
    },
  );

  const runItem = (item: PaletteItem | undefined): void => {
    if (!item) {
      return;
    }
    props.onClose();
    item.onSelect();
  };

  const handleKeyDown = (ev: KeyboardEvent): void => {
    const list = filtered();
    if (ev.key === "Escape") {
      ev.preventDefault();
      props.onClose();
      return;
    }
    if (ev.key === "ArrowDown" || (ev.ctrlKey && ev.key === "n")) {
      ev.preventDefault();
      if (list.length > 0) {
        setActiveIndex((idx) => (idx + 1) % list.length);
      }
      return;
    }
    if (ev.key === "ArrowUp" || (ev.ctrlKey && ev.key === "p")) {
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
        class="palette-backdrop"
        role="presentation"
        onClick={(ev) => {
          if (ev.target === ev.currentTarget) {
            props.onClose();
          }
        }}
      >
        <div
          class="palette-dialog"
          role="dialog"
          aria-modal="true"
          aria-label="Command palette"
          onKeyDown={handleKeyDown}
        >
          <input
            ref={(el) => {
              inputEl = el;
            }}
            type="search"
            class="palette-input"
            placeholder="Jump to thread, workspace, or run command..."
            aria-label="Filter commands and threads"
            value={query()}
            onInput={(ev) => {
              setQuery(ev.currentTarget.value);
              setActiveIndex(0);
            }}
          />
          <div class="palette-list" role="listbox" aria-label="Command results">
            <For
              each={filtered()}
              fallback={<div class="empty-state">No matching commands or threads.</div>}
            >
              {(item, idx) => (
                <button
                  type="button"
                  role="option"
                  aria-selected={idx() === activeIndex() ? "true" : "false"}
                  class={["palette-item", { active: idx() === activeIndex() }]}
                  onMouseEnter={() => setActiveIndex(idx())}
                  onClick={() => runItem(item)}
                >
                  <span>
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
