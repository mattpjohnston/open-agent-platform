import { Show, createEffect, createSignal } from "solid-js";
import type { TurnId } from "../generated/protocol";

export interface RevertDialogProps {
  readonly open: boolean;
  readonly targetTurnId: TurnId | null;
  readonly busy?: boolean;
  readonly onCancel: () => void;
  readonly onConfirm: (targetTurnId: TurnId, restoreFiles: boolean) => void;
}

export function RevertDialog(props: RevertDialogProps) {
  const [restoreFiles, setRestoreFiles] = createSignal(false);
  let cancelBtnEl: HTMLButtonElement | undefined;

  createEffect(
    () => props.open,
    (isOpen) => {
      if (isOpen) {
        setRestoreFiles(false);
        if (cancelBtnEl) {
          cancelBtnEl.focus();
        } else {
          queueMicrotask(() => cancelBtnEl?.focus());
        }
      }
    },
  );

  return (
    <Show when={props.open && props.targetTurnId}>
      {(turnId) => (
        <div
          class="palette-backdrop"
          role="presentation"
          onClick={(ev) => {
            if (ev.target === ev.currentTarget && !props.busy) {
              props.onCancel();
            }
          }}
        >
          <div
            class="palette-dialog modal-card"
            role="dialog"
            aria-modal="true"
            aria-label="Revert thread"
            onKeyDown={(ev) => {
              if (ev.key === "Escape" && !props.busy) {
                ev.preventDefault();
                ev.stopPropagation();
                props.onCancel();
              }
            }}
          >
            <header class="pane-header">
              <h2 class="pane-title">Revert to turn</h2>
              <span class="badge mono">{turnId().slice(0, 12)}</span>
            </header>
            <div class="modal-body">
              <p class="modal-lead">
                Choose whether to rewind only the thread transcript or also restore workspace files
                from the hidden Git checkpoint ref for this turn.
              </p>

              <fieldset class="modal-fieldset">
                <legend class="form-label">Revert scope</legend>
                <label class="modal-radio-option">
                  <input
                    type="radio"
                    name="oap-revert-mode"
                    checked={!restoreFiles()}
                    onChange={() => setRestoreFiles(false)}
                  />
                  <span>
                    <strong>Chat only</strong> — keep current workspace files untouched.
                  </span>
                </label>
                <label class="modal-radio-option">
                  <input
                    type="radio"
                    name="oap-revert-mode"
                    checked={restoreFiles()}
                    onChange={() => setRestoreFiles(true)}
                  />
                  <span>
                    <strong>Restore files</strong> — rewind tracked/authored files to the checkpoint
                    snapshot (keeps <span class="mono">.gitignore</span>d files).
                  </span>
                </label>
              </fieldset>

              <div class="modal-actions">
                <button
                  ref={(el) => {
                    cancelBtnEl = el;
                  }}
                  type="button"
                  class="btn btn-sm"
                  disabled={Boolean(props.busy)}
                  onClick={() => props.onCancel()}
                >
                  Cancel
                </button>
                <button
                  type="button"
                  class={["btn btn-sm", restoreFiles() ? "btn-danger" : "btn-primary"]}
                  disabled={Boolean(props.busy)}
                  onClick={() => props.onConfirm(turnId(), restoreFiles())}
                >
                  {props.busy
                    ? "Reverting…"
                    : restoreFiles()
                      ? "Revert & restore files"
                      : "Revert chat only"}
                </button>
              </div>
            </div>
          </div>
        </div>
      )}
    </Show>
  );
}
