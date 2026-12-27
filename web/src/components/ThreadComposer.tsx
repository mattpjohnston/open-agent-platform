import { For, Show, createSignal, onSettled } from "solid-js";
import type { InteractionMode, QueuedTurn } from "../generated/protocol";
import type { ThreadDraft } from "../runtime/drafts";

export interface ThreadComposerProps {
  readonly interactionMode: InteractionMode;
  readonly isActiveTurn: boolean;
  readonly queue: readonly QueuedTurn[];
  readonly draft: ThreadDraft;
  readonly approvalRedirectNotice: string | null;
  readonly onDismissRedirectNotice: () => void;
  readonly onDraftChange: (partial: Partial<ThreadDraft>) => void;
  readonly onSend: () => void;
  readonly onInterrupt: () => void;
  readonly onToggleMode: () => void;
  readonly onEditQueued: (queueItemId: string, prompt: string) => void;
  readonly onPromoteQueued: (queueItemId: string, prompt: string) => void;
  readonly onRemoveQueued: (queueItemId: string) => void;
}

export function ThreadComposer(props: ThreadComposerProps) {
  const [escArmed, setEscArmed] = createSignal(false);
  const [editingQueueId, setEditingQueueId] = createSignal<string | null>(null);
  const [editingQueueText, setEditingQueueText] = createSignal("");
  let lastEscAt: number | null = null;
  let escResetTimer: ReturnType<typeof setTimeout> | undefined;

  const disarmEsc = (): void => {
    lastEscAt = null;
    if (escResetTimer !== undefined) {
      clearTimeout(escResetTimer);
      escResetTimer = undefined;
    }
    setEscArmed(false);
  };

  onSettled(() => () => {
    if (escResetTimer !== undefined) {
      clearTimeout(escResetTimer);
      escResetTimer = undefined;
    }
  });

  const handleKeyDown = (ev: KeyboardEvent): void => {
    if (ev.key === "Tab" && ev.shiftKey) {
      ev.preventDefault();
      props.onToggleMode();
      return;
    }
    if (ev.key === "Escape" && props.isActiveTurn) {
      const now = Date.now();
      if (lastEscAt !== null && now - lastEscAt <= 600) {
        ev.preventDefault();
        disarmEsc();
        props.onInterrupt();
      } else {
        lastEscAt = now;
        setEscArmed(true);
        if (escResetTimer !== undefined) {
          clearTimeout(escResetTimer);
        }
        escResetTimer = setTimeout(disarmEsc, 600);
      }
      return;
    }
    if (ev.key === "Enter" && !ev.shiftKey) {
      ev.preventDefault();
      props.onSend();
    }
  };

  return (
    <>
      <Show when={props.queue.length > 0}>
        <div class="queue-strip" aria-label="Queued follow-ups">
          <For each={props.queue}>
            {(chip) => (
              <div class="queue-chip" data-queue-id={chip.queue_item_id}>
                <span class="badge">{chip.state}</span>
                <Show
                  when={editingQueueId() === chip.queue_item_id}
                  fallback={<span>{chip.prompt}</span>}
                >
                  <input
                    type="text"
                    class="pty-input"
                    aria-label="Edit queued prompt"
                    value={editingQueueText()}
                    onInput={(ev) => setEditingQueueText(ev.currentTarget.value)}
                    onKeyDown={(ev) => {
                      if (ev.key === "Enter") {
                        props.onEditQueued(chip.queue_item_id, editingQueueText());
                        setEditingQueueId(null);
                      } else if (ev.key === "Escape") {
                        setEditingQueueId(null);
                      }
                    }}
                  />
                </Show>
                <button
                  type="button"
                  class="btn btn-ghost btn-sm"
                  onClick={() => {
                    if (editingQueueId() === chip.queue_item_id) {
                      props.onEditQueued(chip.queue_item_id, editingQueueText());
                      setEditingQueueId(null);
                    } else {
                      setEditingQueueId(chip.queue_item_id);
                      setEditingQueueText(chip.prompt);
                    }
                  }}
                >
                  {editingQueueId() === chip.queue_item_id ? "Save" : "Edit"}
                </button>
                <button
                  type="button"
                  class="btn btn-ghost btn-sm"
                  onClick={() => props.onPromoteQueued(chip.queue_item_id, chip.prompt)}
                >
                  Steer now
                </button>
                <button
                  type="button"
                  class="btn btn-ghost btn-sm"
                  aria-label="Remove queued turn"
                  onClick={() => props.onRemoveQueued(chip.queue_item_id)}
                >
                  ×
                </button>
              </div>
            )}
          </For>
        </div>
      </Show>

      <div class="composer-shell">
        <Show when={props.approvalRedirectNotice}>
          {(notice) => (
            <div class="redirect-notice" role="alert">
              <span>{notice()}</span>
              <button
                type="button"
                class="btn btn-ghost btn-sm"
                onClick={() => props.onDismissRedirectNotice()}
              >
                Dismiss
              </button>
            </div>
          )}
        </Show>

        <div class="composer-controls">
          <div class="row-inline">
            <button
              type="button"
              class={["badge", props.interactionMode === "plan" ? "badge-accent" : "badge-ok"]}
              aria-label="Toggle Build or Plan mode"
              onClick={() => props.onToggleMode()}
            >
              Mode: {props.interactionMode === "plan" ? "Plan" : "Build"} (Shift+Tab)
            </button>
            <button
              type="button"
              class="btn btn-sm"
              onClick={() =>
                props.onDraftChange({
                  delivery: props.draft.delivery === "steer" ? "queue" : "steer",
                })
              }
            >
              Follow-up: {props.draft.delivery === "steer" ? "Steer" : "Queue"}
            </button>
          </div>
          <div class="row-inline">
            <Show when={escArmed() && props.isActiveTurn}>
              <span class="text-xs text-muted">Press Esc again to interrupt</span>
            </Show>
            <Show when={props.isActiveTurn}>
              <button
                type="button"
                class="btn btn-danger btn-sm"
                onClick={() => props.onInterrupt()}
              >
                Interrupt (Esc Esc)
              </button>
            </Show>
            <button
              type="button"
              class="btn btn-primary btn-sm"
              disabled={!props.draft.text.trim()}
              onClick={() => props.onSend()}
            >
              {props.isActiveTurn ? (props.draft.delivery === "steer" ? "Steer" : "Queue") : "Send"}
            </button>
          </div>
        </div>

        <textarea
          class="composer-input"
          placeholder="Write a prompt (Enter to send, Shift+Tab to toggle Build/Plan, Esc Esc to interrupt)..."
          aria-label="Thread composer"
          value={props.draft.text}
          onInput={(ev) => props.onDraftChange({ text: ev.currentTarget.value })}
          onKeyDown={handleKeyDown}
        />
      </div>
    </>
  );
}
