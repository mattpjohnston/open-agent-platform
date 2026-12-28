import { Show, createEffect, createSignal } from "solid-js";
import type { ConnectionState } from "../runtime/connection";
import { isMacPlatform } from "../runtime/platform";

export { isMacPlatform };

const MODAL_FOCUSABLE_SELECTOR =
  'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

export function formatModShortcut(key: string, mac: boolean = isMacPlatform()): string {
  const upper = key.toUpperCase();
  return mac ? `⌘${upper}` : `Ctrl+${upper}`;
}

function connectionStatusLabel(state: ConnectionState): string {
  if (state === "connected") {
    return "Connected";
  }
  if (state === "offline") {
    return "Offline";
  }
  if (state === "disconnected") {
    return "Disconnected";
  }
  if (state === "reconnecting") {
    return "Reconnecting…";
  }
  return "Connecting…";
}

function connectionStatusClass(state: ConnectionState): string {
  if (state === "connected") {
    return "status-pill status-connected";
  }
  if (state === "offline" || state === "disconnected") {
    return "badge badge-danger";
  }
  return "badge badge-warn";
}

export interface TopBarProps {
  readonly connectionState: ConnectionState;
  readonly diffOpen: boolean;
  readonly ptyOpen: boolean;
  readonly railExpanded?: boolean;
  readonly brandHeading?: boolean;
  /** False until a project exists, when there is no rail, diff or terminal to show. */
  readonly showPaneControls?: boolean;
  readonly theme?: "dark" | "light";
  readonly showSignOut?: boolean;
  readonly onSignOut?: () => void;
  readonly onToggleRail: () => void;
  readonly onOpenPalette: () => void;
  readonly onToggleDiff: () => void;
  readonly onTogglePty: () => void;
  readonly onToggleTheme?: () => void;
  readonly onOpenHotkeys?: () => void;
}

export function TopBar(props: TopBarProps) {
  const paletteShortcut = () => formatModShortcut("K");
  const railShortcut = () => formatModShortcut("B");
  const useHeading = () => props.brandHeading ?? true;
  const showPaneControls = () => props.showPaneControls ?? true;

  return (
    <header class="topbar">
      <div class="topbar-group">
        <Show when={showPaneControls()}>
          <button
            type="button"
            class="btn btn-ghost btn-sm topbar-desktop-only"
            aria-expanded={props.railExpanded === false ? "false" : "true"}
            aria-controls="oap-workspace-rail"
            title={`Toggle workspace rail (${railShortcut()})`}
            onClick={() => props.onToggleRail()}
          >
            Rail
          </button>
        </Show>
        <Show when={useHeading()} fallback={<span class="brand-title">Open Agent Platform</span>}>
          <h1 class="brand-title">Open Agent Platform</h1>
        </Show>
        <span
          class={connectionStatusClass(props.connectionState)}
          role="status"
          aria-live="polite"
          data-connection-state={props.connectionState}
        >
          {connectionStatusLabel(props.connectionState)}
        </span>
      </div>
      <div class="topbar-group">
        <button type="button" class="btn btn-sm" onClick={() => props.onOpenPalette()}>
          Commands <kbd class="mono shortcut-hint">{paletteShortcut()}</kbd>
        </button>
        <Show when={showPaneControls()}>
          <button
            type="button"
            class="btn btn-sm topbar-desktop-only"
            aria-pressed={props.diffOpen ? "true" : "false"}
            onClick={() => props.onToggleDiff()}
          >
            {props.diffOpen ? "Hide Diff" : "Show Diff"}
          </button>
          <button
            type="button"
            class="btn btn-sm topbar-desktop-only"
            aria-pressed={props.ptyOpen ? "true" : "false"}
            onClick={() => props.onTogglePty()}
          >
            {props.ptyOpen ? "Hide Terminal" : "Terminal"}
          </button>
        </Show>
        <Show when={props.onToggleTheme}>
          <button
            type="button"
            class="btn btn-ghost btn-sm"
            aria-label={props.theme === "dark" ? "Switch to light theme" : "Switch to dark theme"}
            onClick={() => props.onToggleTheme?.()}
          >
            {props.theme === "dark" ? "Light" : "Dark"}
          </button>
        </Show>
        <Show when={props.showSignOut && props.onSignOut}>
          <button type="button" class="btn btn-ghost btn-sm" onClick={() => props.onSignOut?.()}>
            Sign out
          </button>
        </Show>
        <Show when={props.onOpenHotkeys}>
          <button
            type="button"
            class="btn btn-ghost btn-sm"
            aria-label="Keyboard shortcuts"
            title="Keyboard shortcuts"
            onClick={() => props.onOpenHotkeys?.()}
          >
            ?
          </button>
        </Show>
      </div>
    </header>
  );
}

export interface MobileTabBarProps {
  readonly activeTab: "rail" | "thread" | "diff";
  readonly ptyOpen: boolean;
  readonly attentionCount?: number;
  readonly onSelectTab: (tab: "rail" | "thread" | "diff") => void;
  readonly onTogglePty: () => void;
}

export function MobileTabBar(props: MobileTabBarProps) {
  return (
    <nav class="mobile-tabbar" aria-label="Mobile view switcher">
      <button
        type="button"
        class={["mobile-tab-btn", { active: props.activeTab === "rail" }]}
        aria-pressed={props.activeTab === "rail" ? "true" : "false"}
        onClick={() => props.onSelectTab("rail")}
      >
        <span>Rail</span>
        <Show when={(props.attentionCount ?? 0) > 0}>
          <span class="badge badge-warn mono">{props.attentionCount}</span>
        </Show>
      </button>
      <button
        type="button"
        class={["mobile-tab-btn", { active: props.activeTab === "thread" }]}
        aria-pressed={props.activeTab === "thread" ? "true" : "false"}
        onClick={() => props.onSelectTab("thread")}
      >
        Thread
      </button>
      <button
        type="button"
        class={["mobile-tab-btn", { active: props.activeTab === "diff" }]}
        aria-pressed={props.activeTab === "diff" ? "true" : "false"}
        onClick={() => props.onSelectTab("diff")}
      >
        Diff
      </button>
      <button
        type="button"
        class={["mobile-tab-btn", { active: props.ptyOpen }]}
        aria-pressed={props.ptyOpen ? "true" : "false"}
        onClick={() => props.onTogglePty()}
      >
        Terminal
      </button>
    </nav>
  );
}

export interface OnboardingEmptyStateProps {
  readonly connectionState: ConnectionState;
  readonly busy?: boolean;
  readonly error?: string | null;
  readonly onRegisterProject: (rootPath: string, name?: string) => Promise<boolean> | void;
}

export function OnboardingEmptyState(props: OnboardingEmptyStateProps) {
  const [rootPath, setRootPath] = createSignal("");
  const [name, setName] = createSignal("");

  const isConnected = () => props.connectionState === "connected";
  const canSubmit = () => isConnected() && !props.busy && rootPath().trim().length > 0;

  const handleSubmit = (ev: SubmitEvent): void => {
    ev.preventDefault();
    const trimmedPath = rootPath().trim();
    if (!trimmedPath || !isConnected() || props.busy) {
      return;
    }
    const trimmedName = name().trim();
    void Promise.resolve(props.onRegisterProject(trimmedPath, trimmedName || undefined)).then(
      (ok) => {
        if (ok) {
          setRootPath("");
          setName("");
        }
      },
    );
  };

  return (
    <section class="onboarding-shell" aria-label="Get started">
      <div class="onboarding-card">
        <h1 class="onboarding-title">Open Agent Platform</h1>
        <p class="onboarding-lead">
          Add a local repository or folder to start coding sessions, review their changes, approve
          actions and use the terminal.
        </p>

        <Show when={!isConnected()}>
          <div class="redirect-notice" role="status" data-testid="onboarding-connection-notice">
            <span>
              {props.connectionState === "offline" || props.connectionState === "disconnected"
                ? "Daemon is offline. Start oap server locally before registering a project."
                : "Connecting to local daemon…"}
            </span>
          </div>
        </Show>

        <Show when={props.error}>
          {(err) => (
            <div class="onboarding-error" role="alert" data-testid="onboarding-error">
              {err()}
            </div>
          )}
        </Show>

        <form class="onboarding-form" onSubmit={handleSubmit}>
          <div class="form-field">
            <label class="form-label" for="oap-register-path">
              Repository or directory path
            </label>
            <input
              id="oap-register-path"
              type="text"
              class="text-input mono"
              placeholder="/path/to/your/repo"
              autocomplete="off"
              spellcheck="false"
              required
              aria-invalid={props.error ? "true" : undefined}
              value={rootPath()}
              onInput={(ev) => setRootPath(ev.currentTarget.value)}
            />
          </div>
          <div class="form-field">
            <label class="form-label" for="oap-register-name">
              Display name (optional)
            </label>
            <input
              id="oap-register-name"
              type="text"
              class="text-input"
              placeholder="Derived from directory name if blank"
              autocomplete="off"
              value={name()}
              onInput={(ev) => setName(ev.currentTarget.value)}
            />
          </div>
          <div class="onboarding-actions">
            <button type="submit" class="btn btn-primary" disabled={!canSubmit()}>
              {props.busy ? "Registering…" : "Register project"}
            </button>
          </div>
        </form>

        <div class="onboarding-cli-hint">
          <span class="text-xs text-muted">Or launch directly from a project directory:</span>
          <pre class="onboarding-code">oap up</pre>
        </div>
      </div>
    </section>
  );
}

export interface HotkeysModalProps {
  readonly open: boolean;
  readonly onClose: () => void;
}

export function HotkeysModal(props: HotkeysModalProps) {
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

  const handleKeyDown = (ev: KeyboardEvent): void => {
    if (ev.key === "Escape") {
      ev.preventDefault();
      ev.stopPropagation();
      props.onClose();
      return;
    }
    if (ev.key === "Tab" && dialogEl) {
      const focusables = Array.from(
        dialogEl.querySelectorAll<HTMLElement>(MODAL_FOCUSABLE_SELECTOR),
      );
      if (focusables.length === 0) {
        ev.preventDefault();
        return;
      }
      const active = document.activeElement instanceof HTMLElement ? document.activeElement : null;
      const idx = active ? focusables.indexOf(active) : -1;
      const next = ev.shiftKey
        ? idx <= 0
          ? focusables.length - 1
          : idx - 1
        : idx < 0 || idx >= focusables.length - 1
          ? 0
          : idx + 1;
      ev.preventDefault();
      focusables[next]?.focus();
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
          class="palette-dialog hotkeys-dialog"
          role="dialog"
          aria-modal="true"
          aria-label="Keyboard shortcuts"
          onKeyDown={handleKeyDown}
        >
          <header class="pane-header">
            <h2 class="pane-title">Keyboard shortcuts</h2>
            <button
              ref={(el) => {
                closeBtnEl = el;
              }}
              type="button"
              class="btn btn-ghost btn-sm"
              aria-label="Close keyboard shortcuts"
              onClick={() => props.onClose()}
            >
              Esc
            </button>
          </header>
          <div class="hotkeys-body">
            <dl class="hotkeys-list">
              <div class="hotkey-row">
                <dt>Open command palette</dt>
                <dd>
                  <kbd class="badge mono">{formatModShortcut("K")}</kbd>
                </dd>
              </div>
              <div class="hotkey-row">
                <dt>Toggle workspace rail</dt>
                <dd>
                  <kbd class="badge mono">{formatModShortcut("B")}</kbd>
                </dd>
              </div>
              <Show when={!isMacPlatform()}>
                <div class="hotkey-row">
                  <dt>Commands or rail from the terminal</dt>
                  <dd>
                    <kbd class="badge mono">Ctrl+Shift+K / B</kbd>
                  </dd>
                </div>
              </Show>
              <div class="hotkey-row">
                <dt>Jump to visible thread 1–9</dt>
                <dd>
                  <kbd class="badge mono">{formatModShortcut("1")}–9</kbd>
                </dd>
              </div>
              <div class="hotkey-row">
                <dt>Toggle Build / Plan mode</dt>
                <dd>
                  <kbd class="badge mono">Alt+M</kbd>
                </dd>
              </div>
              <div class="hotkey-row">
                <dt>Interrupt active turn</dt>
                <dd>
                  <kbd class="badge mono">Esc Esc</kbd>
                </dd>
              </div>
              <div class="hotkey-row">
                <dt>Focus pending approval card</dt>
                <dd>
                  <kbd class="badge mono">Alt+A</kbd>
                </dd>
              </div>
              <div class="hotkey-row">
                <dt>Resolve focused approval</dt>
                <dd>
                  <kbd class="badge mono">1 / 2 / 3</kbd>
                </dd>
              </div>
              <div class="hotkey-row">
                <dt>Composer helpers</dt>
                <dd>
                  <kbd class="badge mono">@file</kbd> <kbd class="badge mono">!cmd</kbd>{" "}
                  <kbd class="badge mono">/copy</kbd> <kbd class="badge mono">/hotkeys</kbd>
                </dd>
              </div>
            </dl>
          </div>
        </div>
      </div>
    </Show>
  );
}
