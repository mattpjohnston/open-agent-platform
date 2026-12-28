import { Show, createEffect, createSignal } from "solid-js";

export interface AuthModalProps {
  readonly open: boolean;
  readonly busy?: boolean;
  readonly error?: string | null;
  readonly onSubmit: (token: string) => Promise<boolean> | void;
}

export function AuthModal(props: AuthModalProps) {
  const [token, setToken] = createSignal("");
  let inputEl: HTMLInputElement | undefined;

  createEffect(
    () => props.open,
    (isOpen) => {
      if (isOpen) {
        if (inputEl) {
          inputEl.focus();
        } else {
          queueMicrotask(() => inputEl?.focus());
        }
      } else {
        setToken("");
      }
    },
  );

  const handleSubmit = (ev: SubmitEvent): void => {
    ev.preventDefault();
    const trimmed = token().trim();
    if (!trimmed || props.busy) {
      return;
    }
    void Promise.resolve(props.onSubmit(trimmed)).then((ok) => {
      if (ok) {
        setToken("");
      }
    });
  };

  return (
    <Show when={props.open}>
      <div class="palette-backdrop" role="presentation">
        <div
          class="palette-dialog modal-card"
          role="dialog"
          aria-modal="true"
          aria-label="Sign in to Open Agent Platform"
        >
          <header class="pane-header">
            <h2 class="pane-title">Sign in</h2>
            <span class="badge">Cookie session</span>
          </header>
          <form class="modal-body" onSubmit={handleSubmit}>
            <p class="modal-lead">
              Enter the access token configured via <span class="mono">--token</span> /{" "}
              <span class="mono">OAP_AUTH_TOKEN</span> for <span class="mono">oap server</span>. It
              is exchanged for an <span class="mono">HttpOnly; SameSite=Strict</span> cookie and
              never stored in the URL or browser storage.
            </p>
            <Show when={props.error}>
              {(err) => (
                <div class="onboarding-error" role="alert" data-testid="auth-modal-error">
                  {err()}
                </div>
              )}
            </Show>
            <div class="form-field">
              <label class="form-label" for="oap-auth-token-input">
                Access token
              </label>
              <input
                ref={(el) => {
                  inputEl = el;
                }}
                id="oap-auth-token-input"
                type="password"
                class="text-input mono"
                autocomplete="current-password"
                spellcheck="false"
                required
                placeholder="Paste server token"
                disabled={Boolean(props.busy)}
                value={token()}
                onInput={(ev) => setToken(ev.currentTarget.value)}
              />
            </div>
            <div class="modal-actions">
              <button
                type="submit"
                class="btn btn-primary"
                disabled={Boolean(props.busy) || token().trim().length === 0}
              >
                {props.busy ? "Signing in…" : "Sign in"}
              </button>
            </div>
          </form>
        </div>
      </div>
    </Show>
  );
}
