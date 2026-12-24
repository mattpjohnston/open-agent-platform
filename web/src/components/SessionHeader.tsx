import { For, Show, createSignal } from "solid-js";
import type { CraftTrustMode, UnifiedSessionRecord } from "../api";

export interface SessionHeaderProps {
  session: UnifiedSessionRecord;
  canMutate: boolean;
  onUpdateTriage: (bucket: "auto" | "snoozed" | "archived") => void;
  onUpdateSkills: (skills: string[]) => void;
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
                <button
                  type="button"
                  class="btn btn-compact"
                  disabled={!props.canMutate}
                  onClick={() => props.onUpdateTriage("snoozed")}
                >
                  Snooze
                </button>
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
              onClick={() => props.onUpdateTriage("auto")}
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
        <span class="pill pill-mono" data-testid="harness-model-badge">
          {props.session.harness}
          {props.session.model ? ` · ${props.session.model}` : ""}
        </span>
        <span class="pill pill-mono" data-testid="billing-source-badge">
          Billing: {props.session.billing_source}
        </span>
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
