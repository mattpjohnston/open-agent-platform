import { For, Show, createEffect } from "solid-js";
import type { WorkspaceId, WorkspaceTrustStatusResult } from "../generated/protocol";

const FOCUSABLE_SELECTOR =
  'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

export interface TrustConfigModalProps {
  readonly open: boolean;
  readonly workspaceName: string;
  readonly workspaceId: WorkspaceId | null;
  readonly status: WorkspaceTrustStatusResult | null;
  readonly loading?: boolean;
  readonly busy?: boolean;
  readonly error?: string | null;
  readonly onClose: () => void;
  readonly onRefresh?: (workspaceId: WorkspaceId) => void;
  readonly onGrantTrust: (workspaceId: WorkspaceId, expectedDigest: string) => void;
}

function formatGrantedAt(timestampMs: number | undefined): string {
  if (timestampMs === undefined || !Number.isFinite(timestampMs)) {
    return "";
  }
  const date = new Date(timestampMs);
  return Number.isNaN(date.getTime()) ? "" : date.toLocaleString();
}

function isTrustStatusTruncated(status: WorkspaceTrustStatusResult | null): boolean {
  if (!status || typeof status !== "object") {
    return false;
  }
  return (
    (status as WorkspaceTrustStatusResult & { readonly truncated?: boolean }).truncated === true
  );
}

export function TrustConfigModal(props: TrustConfigModalProps) {
  let dialogEl: HTMLDivElement | undefined;
  let closeBtnEl: HTMLButtonElement | undefined;
  let previousFocus: HTMLElement | null = null;
  let wasOpen = false;

  createEffect(
    () => props.open,
    (isOpen) => {
      if (isOpen && !wasOpen) {
        wasOpen = true;
        previousFocus =
          document.activeElement instanceof HTMLElement ? document.activeElement : null;
        if (closeBtnEl) {
          closeBtnEl.focus();
        } else {
          queueMicrotask(() => closeBtnEl?.focus());
        }
      } else if (!isOpen && wasOpen) {
        wasOpen = false;
        const restore = previousFocus;
        previousFocus = null;
        if (restore?.isConnected) {
          restore.focus();
        }
      }
    },
  );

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

  const truncated = () => isTrustStatusTruncated(props.status);

  const canGrant = () =>
    Boolean(
      props.workspaceId &&
      props.status &&
      !props.status.trusted &&
      !truncated() &&
      props.status.config_digest.length > 0 &&
      !props.busy &&
      !props.loading,
    );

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
          class="palette-dialog modal-card"
          role="dialog"
          aria-modal="true"
          aria-label="Inspect and trust repository configuration"
          onKeyDown={handleKeyDown}
        >
          <header class="pane-header">
            <div class="row-inline">
              <h2 class="pane-title">Repository config trust</h2>
              <Show when={props.status}>
                {(st) => (
                  <>
                    <span class={["badge", st().trusted ? "badge-ok" : "badge-warn"]}>
                      {st().trusted ? "Trusted" : "Untrusted"}
                    </span>
                    <Show when={truncated()}>
                      <span class="badge badge-danger" data-testid="trust-config-truncated-badge">
                        Incomplete
                      </span>
                    </Show>
                  </>
                )}
              </Show>
            </div>
            <button
              ref={(el) => {
                closeBtnEl = el;
              }}
              type="button"
              class="btn btn-ghost btn-sm"
              aria-label="Close trust configuration modal"
              onClick={() => props.onClose()}
            >
              Esc
            </button>
          </header>

          <div class="modal-body">
            <p class="modal-lead">
              Review detected config files in <span class="mono">{props.workspaceName}</span> before
              granting trust. Trust is bound to the exact SHA-256 digest below and revokes
              automatically if any config changes.
            </p>

            <Show when={truncated()}>
              <div class="onboarding-error" role="alert" data-testid="trust-config-truncated">
                Config scan exceeded the 4,096-entry / 16 MiB verification cap and cannot be trusted
                safely. Remove oversized files or directories (such as{" "}
                <span class="mono">node_modules</span>) inside repo config paths and re-inspect.
              </div>
            </Show>

            <Show when={props.error}>
              {(err) => (
                <div class="onboarding-error" role="alert" data-testid="trust-modal-error">
                  {err()}
                </div>
              )}
            </Show>

            <Show when={props.loading}>
              <div class="text-xs text-muted" role="status">
                Inspecting workspace configuration…
              </div>
            </Show>

            <Show when={props.status}>
              {(st) => (
                <div class="modal-section">
                  <div class="modal-kv-row">
                    <span class="form-label">Trust mode</span>
                    <span class="badge mono">{st().trust_mode}</span>
                  </div>
                  <Show when={st().trusted && st().granted_at_ms !== undefined}>
                    <div class="modal-kv-row">
                      <span class="form-label">Trusted at</span>
                      <span class="text-xs mono">{formatGrantedAt(st().granted_at_ms)}</span>
                    </div>
                  </Show>
                  <div class="form-field">
                    <span class="form-label">SHA-256 config digest</span>
                    <pre class="onboarding-code modal-digest" data-testid="trust-config-digest">
                      {st().config_digest || "(none)"}
                    </pre>
                  </div>
                  <div class="form-field">
                    <span class="form-label">
                      Detected config files ({st().detected_configs.length})
                    </span>
                    <Show
                      when={st().detected_configs.length > 0}
                      fallback={
                        <div class="text-xs text-muted">
                          No repository config files detected in this workspace.
                        </div>
                      }
                    >
                      <ul class="modal-file-list" data-testid="trust-config-files">
                        <For each={st().detected_configs}>
                          {(path) => <li class="mono">{path}</li>}
                        </For>
                      </ul>
                    </Show>
                  </div>
                </div>
              )}
            </Show>

            <div class="modal-actions">
              <Show when={props.workspaceId && props.onRefresh}>
                <button
                  type="button"
                  class="btn btn-sm"
                  disabled={Boolean(props.loading || props.busy)}
                  onClick={() => props.workspaceId && props.onRefresh?.(props.workspaceId)}
                >
                  Re-inspect
                </button>
              </Show>
              <button
                type="button"
                class="btn btn-primary btn-sm"
                disabled={!canGrant()}
                onClick={() => {
                  if (props.workspaceId && props.status) {
                    props.onGrantTrust(props.workspaceId, props.status.config_digest);
                  }
                }}
              >
                {props.busy
                  ? "Granting trust…"
                  : props.status?.trusted
                    ? "Config trusted"
                    : "Trust repo config"}
              </button>
            </div>
          </div>
        </div>
      </div>
    </Show>
  );
}
