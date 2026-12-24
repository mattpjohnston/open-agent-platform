import { For, Show, createEffect, createSignal } from "solid-js";
import type { CraftTrustMode, UnifiedSessionRecord } from "../api";
import { computeSnoozeUntilISO, formatSnoozeLabel, type SnoozePreset } from "../store/attention";

export interface SessionHeaderProps {
  session: UnifiedSessionRecord;
  canMutate: boolean;
  onUpdateTriage: (bucket: "auto" | "snoozed" | "archived", snoozeUntil?: string) => void;
  onUpdateSkills: (skills: string[]) => void;
  onToggleInteractionMode?: () => void;
  onOpenRoutingPicker?: () => void;
  onOpenHandoff: () => void;
  onOpenBaroModal: () => void;
}

export function trustModeLabel(mode: CraftTrustMode): string {
  return mode === "native_local"
    ? "Local Auth · Offline Verify"
    : "Credential-Free Sandbox · Zero Egress";
}

export function SessionHeader(props: SessionHeaderProps) {
  const [skillDraft, setSkillDraft] = createSignal("");
  const [editingSkills, setEditingSkills] = createSignal(false);
  const [snoozeMenuOpen, setSnoozeMenuOpen] = createSignal(false);
  let snoozeAnchorEl: HTMLDivElement | undefined;

  createEffect(
    () => snoozeMenuOpen(),
    (isOpen) => {
      if (!isOpen) return;
      const onPointerDown = (ev: MouseEvent): void => {
        if (snoozeAnchorEl && !snoozeAnchorEl.contains(ev.target as Node | null)) {
          setSnoozeMenuOpen(false);
        }
      };
      const onKeyDown = (ev: KeyboardEvent): void => {
        if (ev.key === "Escape" && !ev.isComposing) {
          ev.preventDefault();
          ev.stopPropagation();
          setSnoozeMenuOpen(false);
        }
      };
      document.addEventListener("mousedown", onPointerDown);
      window.addEventListener("keydown", onKeyDown, true);
      return () => {
        document.removeEventListener("mousedown", onPointerDown);
        window.removeEventListener("keydown", onKeyDown, true);
      };
    },
  );

  const addSkill = (ev: SubmitEvent): void => {
    ev.preventDefault();
    const next = skillDraft().trim();
    if (!next) {
      return;
    }
    const cur = props.session.pinned_skills ?? [];
    if (!cur.includes(next)) {
      props.onUpdateSkills([...cur, next]);
    }
    setSkillDraft("");
  };

  const removeSkill = (target: string): void => {
    const cur = props.session.pinned_skills ?? [];
    props.onUpdateSkills(cur.filter((s) => s !== target));
  };

  const triggerSnoozePreset = (preset: SnoozePreset): void => {
    setSnoozeMenuOpen(false);
    props.onUpdateTriage("snoozed", computeSnoozeUntilISO(preset));
  };

  const harnessDisplay = () => props.session.harness_alias || props.session.harness;

  return (
    <header class="session-header" data-testid="session-header">
      <div class="session-header-row">
        <div>
          <h1 class="session-heading">{props.session.repo}</h1>
          <span class="mono muted">
            {props.session.id} · {props.session.kind} · {props.session.status}
          </span>
        </div>

        <div class="topbar-group">
          <button
            type="button"
            class="btn btn-compact"
            disabled={!props.canMutate}
            onClick={() => props.onOpenHandoff()}
            data-testid="open-handoff-btn"
          >
            /handoff
          </button>
          <button
            type="button"
            class="btn btn-compact"
            disabled={!props.canMutate}
            onClick={() => props.onOpenBaroModal()}
          >
            Attach Baro
          </button>
          <Show
            when={props.session.manual_triage}
            fallback={
              <>
                <div
                  ref={(el) => {
                    snoozeAnchorEl = el;
                  }}
                  class="popover-anchor"
                >
                  <button
                    type="button"
                    class="btn btn-compact"
                    disabled={!props.canMutate}
                    aria-expanded={snoozeMenuOpen() ? "true" : "false"}
                    onClick={() => setSnoozeMenuOpen((v) => !v)}
                    data-testid="snooze-menu-btn"
                  >
                    Snooze ▾
                  </button>
                  <Show when={snoozeMenuOpen()}>
                    <div class="popover-menu" role="menu" data-testid="snooze-presets-menu">
                      <button
                        type="button"
                        role="menuitem"
                        class="popover-item"
                        onClick={() => triggerSnoozePreset("1h")}
                      >
                        1 hour
                      </button>
                      <button
                        type="button"
                        role="menuitem"
                        class="popover-item"
                        onClick={() => triggerSnoozePreset("tomorrow")}
                      >
                        Tomorrow (9:00)
                      </button>
                      <button
                        type="button"
                        role="menuitem"
                        class="popover-item"
                        onClick={() => triggerSnoozePreset("until_needed")}
                      >
                        Until needed
                      </button>
                    </div>
                  </Show>
                </div>
                <button
                  type="button"
                  class="btn btn-compact"
                  disabled={!props.canMutate}
                  onClick={() => props.onUpdateTriage("archived")}
                >
                  Archive
                </button>
              </>
            }
          >
            <button
              type="button"
              class="btn btn-compact btn-primary"
              disabled={!props.canMutate}
              onClick={() => props.onUpdateTriage("auto", "")}
            >
              Resume Auto
            </button>
          </Show>
        </div>
      </div>

      <div class="meta-strip">
        <span
          class={`pill ${props.session.trust_mode === "vault_sandbox" ? "pill-ok" : "pill-accent"}`}
          data-testid="trust-mode-badge"
        >
          {trustModeLabel(props.session.trust_mode)}
        </span>
        <button
          type="button"
          class="pill pill-mono pill-interactive"
          data-testid="harness-model-badge"
          title="Open Harness, Model & Effort Selector (Ctrl/Cmd+S)"
          onClick={() => props.onOpenRoutingPicker?.()}
        >
          {harnessDisplay()}
          {props.session.model ? ` · ${props.session.model}` : ""}
          {props.session.effort ? ` · ${props.session.effort}` : ""}
        </button>
        <button
          type="button"
          class={`pill pill-mono pill-interactive ${
            props.session.interaction_mode === "plan" ? "pill-accent" : ""
          }`}
          title="Toggle Build / Plan mode (Shift+Tab)"
          data-testid="interaction-mode-badge"
          onClick={() => props.onToggleInteractionMode?.()}
        >
          Mode: {props.session.interaction_mode === "plan" ? "Plan" : "Build"}
        </button>
        <span class="pill pill-mono" data-testid="billing-source-badge">
          Billing: {props.session.billing_source}
        </span>
        <Show when={props.session.snooze_until}>
          <span class="pill pill-mono">
            Snoozed: {formatSnoozeLabel(props.session.snooze_until)}
          </span>
        </Show>
        <Show when={props.session.worktree_path}>
          <span class="pill pill-mono" title={props.session.worktree_path}>
            Worktree: {props.session.worktree_path}
          </span>
        </Show>
        <Show when={props.session.source_session_id}>
          <span class="pill pill-mono">From: {props.session.source_session_id}</span>
        </Show>
        <Show when={props.session.baro_report_summary}>
          {(rep) => (
            <span class="pill pill-warn" title={rep().summary} data-testid="baro-attached-badge">
              Baro: {rep().incident_id || rep().host || "incident attached"}
            </span>
          )}
        </Show>
      </div>

      <Show when={props.session.routing_decision}>
        {(dec) => (
          <details class="tool-details">
            <summary>
              <span>
                Routing: role <strong class="mono">{dec().role}</strong> →{" "}
                <span class="mono">{dec().selected.id}</span> (Pace: {dec().pace_status})
              </span>
              <span class="mono muted">{(dec().skipped ?? []).length} skipped</span>
            </summary>
            <pre class="mono-pre">{JSON.stringify(dec(), null, 2)}</pre>
          </details>
        )}
      </Show>

      <div class="meta-strip">
        <span class="muted">Skills:</span>
        <For each={props.session.pinned_skills ?? []} fallback={<span class="muted">none</span>}>
          {(sk) => (
            <span class="pill pill-mono">
              {sk}
              <Show when={props.canMutate && editingSkills()}>
                <button
                  type="button"
                  class="btn btn-compact"
                  aria-label={`Remove skill ${sk}`}
                  onClick={() => removeSkill(sk)}
                >
                  ×
                </button>
              </Show>
            </span>
          )}
        </For>
        <Show when={props.canMutate}>
          <button type="button" class="btn btn-compact" onClick={() => setEditingSkills((v) => !v)}>
            {editingSkills() ? "Done" : "Edit skills"}
          </button>
        </Show>
      </div>

      <Show when={props.canMutate && editingSkills()}>
        <form class="topbar-group" onSubmit={addSkill}>
          <label class="sr-only" for="add-skill-input">
            Pin skill name
          </label>
          <input
            id="add-skill-input"
            class="field-input"
            type="text"
            value={skillDraft()}
            onInput={(ev) => setSkillDraft(ev.currentTarget.value)}
            placeholder="Add skill (e.g. go-craft)…"
          />
          <button type="submit" class="btn btn-compact btn-primary">
            Pin
          </button>
        </form>
      </Show>
    </header>
  );
}
