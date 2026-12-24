import { Show } from "solid-js";
import type {
  AuthMeRecord,
  HealthRecord,
  RoutingStatusResponse,
  SystemCompanionStatusRecord,
} from "../api";

export type PrimarySection = "cockpit" | "fleet" | "benchmarks" | "pairing" | "auth";
export type ThemeChoice = "system" | "light" | "dark";
export type TabletMainPane = "thread" | "diff" | "split";

export interface TopBarProps {
  section: PrimarySection;
  onSelectSection: (s: PrimarySection) => void;
  auth: AuthMeRecord | null;
  health: HealthRecord | null;
  systemStatus: SystemCompanionStatusRecord | null;
  routingStatus: RoutingStatusResponse | null;
  needsApprovalCount: number;
  theme: ThemeChoice;
  onCycleTheme: () => void;
  onLogout: () => void;
  onOpenNewSession: () => void;
  onOpenCommandPalette?: () => void;
  tabletRailOpen?: boolean;
  onToggleTabletRail?: () => void;
  tabletPane?: TabletMainPane;
  onSelectTabletPane?: (pane: TabletMainPane) => void;
  canMutate: boolean;
}

function summarizePaceHeadroom(
  sys: SystemCompanionStatusRecord | null,
  routing: RoutingStatusResponse | null,
): { label: string; tone: "ok" | "warn" | "muted" } | null {
  const snap = routing?.pace ?? sys?.pace_allowance;
  if (!sys && !snap) {
    return null;
  }
  if (sys?.pace.status === "unavailable" && !snap?.available) {
    return { label: "Pace: unavailable", tone: "muted" };
  }
  if (!snap || !snap.available) {
    return { label: "Pace: unknown", tone: "muted" };
  }
  const providers = Object.values(snap.providers ?? {});
  if (providers.length === 0) {
    return { label: "Pace: live (0 providers)", tone: "muted" };
  }
  const exhausted = providers.filter((p) => p.exhausted || p.status === "exhausted").length;
  const stale = providers.some((p) => p.stale);
  let minRem: number | null = null;
  for (const p of providers) {
    if (typeof p.min_remaining === "number") {
      minRem = minRem === null ? p.min_remaining : Math.min(minRem, p.min_remaining);
    }
  }
  if (exhausted > 0) {
    return { label: `Pace: ${exhausted} exhausted`, tone: "warn" };
  }
  if (minRem !== null) {
    const pct = Math.round(minRem * 100);
    return {
      label: `Pace: ${pct}% min headroom${stale ? " (stale)" : ""}`,
      tone: pct <= 15 || stale ? "warn" : "ok",
    };
  }
  return {
    label: `Pace: ${providers.length} live${stale ? " (stale)" : ""}`,
    tone: stale ? "warn" : "ok",
  };
}

export function TopBar(props: TopBarProps) {
  const paceSummary = () => summarizePaceHeadroom(props.systemStatus, props.routingStatus);

  return (
    <header class="topbar">
      <div class="topbar-group">
        <Show when={props.section === "cockpit" && props.onToggleTabletRail}>
          <button
            type="button"
            class="btn btn-compact tablet-only-ctrl"
            aria-expanded={props.tabletRailOpen ? "true" : "false"}
            onClick={() => props.onToggleTabletRail?.()}
            data-testid="tablet-rail-toggle"
          >
            {props.tabletRailOpen ? "Hide Rail" : "Sessions"}
          </button>
        </Show>

        <div class="brand">
          <span class="brand-mark">OAP</span>
          <span>Open Agent Platform</span>
        </div>
        <nav class="nav-tabs desktop-nav" role="tablist" aria-label="Workspace sections">
          {(
            [
              ["cockpit", "Cockpit"],
              ["fleet", "Fleet & Schedules"],
              ["benchmarks", "Benchmarks"],
              ["pairing", "Pairing & Alerts"],
              ["auth", "Auth"],
            ] as const
          ).map(([id, label]) => (
            <button
              type="button"
              role="tab"
              aria-selected={props.section === id ? "true" : "false"}
              class="nav-tab"
              onClick={() => props.onSelectSection(id)}
            >
              {label}
            </button>
          ))}
        </nav>

        <Show when={props.section === "cockpit" && props.onSelectTabletPane}>
          <div
            class="nav-tabs tablet-only-ctrl"
            role="tablist"
            aria-label="Tablet split pane view"
            data-testid="tablet-pane-toggle"
          >
            {(
              [
                ["thread", "Thread"],
                ["diff", "Diff"],
                ["split", "Split"],
              ] as const
            ).map(([mode, label]) => (
              <button
                type="button"
                role="tab"
                aria-selected={(props.tabletPane ?? "split") === mode ? "true" : "false"}
                class="nav-tab"
                onClick={() => props.onSelectTabletPane?.(mode)}
                data-tablet-pane={mode}
              >
                {label}
              </button>
            ))}
          </div>
        </Show>
      </div>

      <div class="topbar-group">
        <Show when={props.onOpenCommandPalette}>
          <button
            type="button"
            class="btn btn-compact"
            onClick={() => props.onOpenCommandPalette?.()}
            title="Open Command Palette (Cmd/Ctrl+K)"
            data-testid="open-palette-btn"
          >
            Command <kbd class="kbd-hint">⌘K</kbd>
          </button>
        </Show>

        <Show when={props.needsApprovalCount > 0}>
          <span class="pill pill-warn pill-mono" data-testid="topbar-approval-count">
            Needs Approval: {props.needsApprovalCount}
          </span>
        </Show>

        <Show when={paceSummary()}>
          {(pace) => (
            <span
              class={`pill pill-mono ${
                pace().tone === "ok" ? "pill-ok" : pace().tone === "warn" ? "pill-warn" : ""
              }`}
              title="Read-only Pace allowance headroom"
              data-testid="companion-pace-pill"
            >
              {pace().label}
            </span>
          )}
        </Show>

        <Show when={props.systemStatus?.baro?.status === "available"}>
          <span
            class="pill pill-mono"
            title={props.systemStatus?.baro?.version ?? "Baro available"}
          >
            Baro: ready
          </span>
        </Show>

        <Show when={props.systemStatus?.cede?.status === "available"}>
          <span
            class="pill pill-mono"
            title={props.systemStatus?.cede?.version ?? "Cede available"}
          >
            Cede: ceiling active
          </span>
        </Show>

        <Show when={props.health}>
          {(h) => (
            <span class="pill pill-mono" title="Control plane queue and online workers">
              Workers {h().workers_online ?? 0} · Q {h().queue?.craft_queued ?? 0}/
              {h().queue?.chore_queued ?? 0}
            </span>
          )}
        </Show>

        <Show when={props.auth?.authenticated}>
          <span class="pill pill-mono" data-testid="auth-role-pill">
            {props.auth?.role ?? "operator"} · {props.auth?.subject ?? "local"}
          </span>
        </Show>

        <Show when={props.auth?.auth_method === "session"}>
          <button type="button" class="btn btn-compact" onClick={() => props.onLogout()}>
            Sign out
          </button>
        </Show>

        <Show when={props.auth?.oidc_login_enabled && !props.auth?.authenticated}>
          <a class="btn btn-primary btn-compact" href="/auth/login">
            Sign in with OIDC
          </a>
        </Show>

        <button
          type="button"
          class="btn btn-compact"
          onClick={() => props.onCycleTheme()}
          aria-label={`Color theme: ${props.theme}`}
        >
          Theme: {props.theme}
        </button>

        <button
          type="button"
          class="btn btn-primary btn-compact"
          disabled={!props.canMutate}
          onClick={() => props.onOpenNewSession()}
          data-testid="new-session-btn"
        >
          + New Session
        </button>
      </div>
    </header>
  );
}
