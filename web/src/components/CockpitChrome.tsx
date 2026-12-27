import type { ConnectionState } from "../runtime/connection";

function connectionBadgeClass(state: ConnectionState): string {
  if (state === "connected") {
    return "badge badge-ok";
  }
  if (state === "offline") {
    return "badge badge-danger";
  }
  return "badge badge-warn";
}

export interface TopBarProps {
  readonly connectionState: ConnectionState;
  readonly diffOpen: boolean;
  readonly ptyOpen: boolean;
  readonly onToggleRail: () => void;
  readonly onOpenPalette: () => void;
  readonly onToggleDiff: () => void;
  readonly onTogglePty: () => void;
}

export function TopBar(props: TopBarProps) {
  return (
    <header class="topbar">
      <div class="topbar-group">
        <button type="button" class="btn btn-sm" onClick={() => props.onToggleRail()}>
          Rail
        </button>
        <span class="brand-title">Open Agent Platform</span>
        <span class={connectionBadgeClass(props.connectionState)}>{props.connectionState}</span>
      </div>
      <div class="topbar-group">
        <button type="button" class="btn btn-sm" onClick={() => props.onOpenPalette()}>
          Commands <kbd class="mono">⌘K</kbd>
        </button>
        <button type="button" class="btn btn-sm" onClick={() => props.onToggleDiff()}>
          {props.diffOpen ? "Hide Diff" : "Show Diff"}
        </button>
        <button type="button" class="btn btn-sm" onClick={() => props.onTogglePty()}>
          {props.ptyOpen ? "Hide Terminal" : "Terminal"}
        </button>
      </div>
    </header>
  );
}

export interface MobileTabBarProps {
  readonly activeTab: "rail" | "thread" | "diff";
  readonly ptyOpen: boolean;
  readonly onSelectTab: (tab: "rail" | "thread" | "diff") => void;
  readonly onTogglePty: () => void;
}

export function MobileTabBar(props: MobileTabBarProps) {
  return (
    <nav class="mobile-tabbar" aria-label="Mobile view switcher">
      <button
        type="button"
        class={["mobile-tab-btn", { active: props.activeTab === "rail" }]}
        onClick={() => props.onSelectTab("rail")}
      >
        Rail
      </button>
      <button
        type="button"
        class={["mobile-tab-btn", { active: props.activeTab === "thread" }]}
        onClick={() => props.onSelectTab("thread")}
      >
        Thread
      </button>
      <button
        type="button"
        class={["mobile-tab-btn", { active: props.activeTab === "diff" }]}
        onClick={() => props.onSelectTab("diff")}
      >
        Diff
      </button>
      <button
        type="button"
        class={["mobile-tab-btn", { active: props.ptyOpen }]}
        onClick={() => props.onTogglePty()}
      >
        Terminal
      </button>
    </nav>
  );
}
