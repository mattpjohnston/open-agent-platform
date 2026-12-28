import { Show, createEffect, createSignal, untrack } from "solid-js";

export interface TauriConnectCardProps {
  readonly open: boolean;
  readonly initialUrl?: string;
  readonly busy?: boolean;
  readonly error?: string | null;
  readonly onConnect: (url: string) => Promise<boolean> | boolean | void;
}

export function TauriConnectCard(props: TauriConnectCardProps) {
  const [url, setUrl] = createSignal("");
  let inputEl: HTMLInputElement | undefined;

  createEffect(
    () => ({ isOpen: props.open, initialUrl: props.initialUrl ?? "" }),
    ({ isOpen, initialUrl }) => {
      if (isOpen) {
        if (!untrack(url) && initialUrl) {
          setUrl(initialUrl);
        }
        if (inputEl) {
          inputEl.focus();
        } else {
          queueMicrotask(() => inputEl?.focus());
        }
      }
    },
  );

  const handleSubmit = (ev: SubmitEvent): void => {
    ev.preventDefault();
    const trimmed = url().trim();
    if (!trimmed || props.busy) {
      return;
    }
    void Promise.resolve(props.onConnect(trimmed));
  };

  return (
    <Show when={props.open}>
      <div class="palette-backdrop" role="presentation">
        <div
          class="palette-dialog modal-card"
          role="dialog"
          aria-modal="true"
          aria-label="Connect to OAP Host"
        >
          <header class="pane-header">
            <h2 class="pane-title">Connect to OAP Host</h2>
            <span class="badge">Remote</span>
          </header>
          <form class="modal-body" onSubmit={handleSubmit}>
            <p class="modal-lead">
              Use an HTTPS URL (recommended, for example{" "}
              <span class="mono">https://my-host.tailnet.ts.net</span> via{" "}
              <span class="mono">tailscale serve</span>) for full native Tauri lifecycle and
              deep-link integration. Plaintext <span class="mono">http://</span> works in a browser
              or PWA without remote Tauri IPC.
            </p>
            <Show when={props.error}>
              {(err) => (
                <div class="onboarding-error" role="alert" data-testid="tauri-connect-error">
                  {err()}
                </div>
              )}
            </Show>
            <div class="form-field">
              <label class="form-label" for="oap-remote-host-input">
                Host URL
              </label>
              <input
                ref={(el) => {
                  inputEl = el;
                }}
                id="oap-remote-host-input"
                type="url"
                class="text-input mono"
                autocomplete="off"
                spellcheck="false"
                required
                placeholder="https://oap-host.ts.net"
                disabled={Boolean(props.busy)}
                value={url()}
                onInput={(ev) => setUrl(ev.currentTarget.value)}
              />
            </div>
            <div class="modal-actions">
              <button
                type="submit"
                class="btn btn-primary"
                disabled={Boolean(props.busy) || url().trim().length === 0}
              >
                {props.busy ? "Connecting…" : "Connect"}
              </button>
            </div>
          </form>
        </div>
      </div>
    </Show>
  );
}

export interface QuitGuardDialogProps {
  readonly open: boolean;
  readonly activeRuns: number;
  readonly onStayOpen: () => void;
  readonly onQuitAnyway: () => void;
}

export function QuitGuardDialog(props: QuitGuardDialogProps) {
  let stayBtnEl: HTMLButtonElement | undefined;

  createEffect(
    () => props.open,
    (isOpen) => {
      if (isOpen) {
        if (stayBtnEl) {
          stayBtnEl.focus();
        } else {
          queueMicrotask(() => stayBtnEl?.focus());
        }
      }
    },
  );

  return (
    <Show when={props.open}>
      <div class="palette-backdrop" role="presentation">
        <div
          class="palette-dialog modal-card"
          role="dialog"
          aria-modal="true"
          aria-label="Active runs in progress"
          onKeyDown={(ev) => {
            if (ev.key === "Escape") {
              ev.preventDefault();
              ev.stopPropagation();
              props.onStayOpen();
            }
          }}
        >
          <header class="pane-header">
            <h2 class="pane-title">Quit while runs are active?</h2>
            <span class="badge badge-warn mono">{props.activeRuns}</span>
          </header>
          <div class="modal-body">
            <p class="modal-lead">
              {props.activeRuns === 1
                ? "1 agent turn is still running."
                : `${props.activeRuns} agent turns are still running.`}{" "}
              Quitting now will stop the managed local server and interrupt active work.
            </p>
            <div class="modal-actions">
              <button
                ref={(el) => {
                  stayBtnEl = el;
                }}
                type="button"
                class="btn btn-primary btn-sm"
                onClick={() => props.onStayOpen()}
              >
                Keep running
              </button>
              <button
                type="button"
                class="btn btn-danger btn-sm"
                onClick={() => props.onQuitAnyway()}
              >
                Quit anyway
              </button>
            </div>
          </div>
        </div>
      </div>
    </Show>
  );
}
