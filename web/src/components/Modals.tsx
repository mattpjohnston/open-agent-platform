import { Show, createSignal } from "solid-js";
import type {
  BaroIncidentSummaryRecord,
  CraftTrustMode,
  CreateSessionRequest,
  HandoffRequest,
  UnifiedSessionRecord,
} from "../api";

export interface NewSessionModalProps {
  open: boolean;
  busy: boolean;
  onClose: () => void;
  onCreate: (req: CreateSessionRequest) => Promise<boolean>;
}

export function NewSessionModal(props: NewSessionModalProps) {
  const [repo, setRepo] = createSignal("");
  const [prompt, setPrompt] = createSignal("");
  const [harness, setHarness] = createSignal("native");
  const [model, setModel] = createSignal("");
  const [role, setRole] = createSignal("");
  const [trustMode, setTrustMode] = createSignal<CraftTrustMode>("native_local");
  const [worktreeIsolate, setWorktreeIsolate] = createSignal(true);
  const [skillsRaw, setSkillsRaw] = createSignal("");

  const submit = async (ev?: SubmitEvent): Promise<void> => {
    ev?.preventDefault();
    if (!repo().trim() || props.busy) {
      return;
    }
    const pinned = skillsRaw()
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    const ok = await props.onCreate({
      kind: "craft",
      repo: repo().trim(),
      prompt: prompt().trim() || undefined,
      harness: harness().trim() || undefined,
      model: model().trim() || undefined,
      role: role().trim() || undefined,
      trust_mode: trustMode(),
      worktree_isolate: worktreeIsolate(),
      pinned_skills: pinned.length > 0 ? pinned : undefined,
    });
    if (ok) {
      setPrompt("");
      props.onClose();
    }
  };

  const onKeyDown = (ev: KeyboardEvent): void => {
    if (ev.key === "Escape") {
      props.onClose();
    } else if ((ev.metaKey || ev.ctrlKey) && ev.key === "Enter") {
      ev.preventDefault();
      void submit();
    }
  };

  return (
    <Show when={props.open}>
      <div
        class="modal-backdrop"
        role="dialog"
        aria-modal="true"
        aria-labelledby="new-session-title"
        onKeyDown={onKeyDown}
        data-testid="new-session-modal"
      >
        <form class="modal-panel" onSubmit={(ev) => void submit(ev)}>
          <div class="rail-header-row">
            <h2 id="new-session-title" class="session-heading">
              New Session
            </h2>
            <button type="button" class="btn btn-compact" onClick={() => props.onClose()}>
              Close
            </button>
          </div>

          <div class="field-group">
            <label class="field-label" for="new-session-repo">
              Repository
            </label>
            <input
              id="new-session-repo"
              class="field-input"
              type="text"
              required
              placeholder="org/repo or /path/to/repo"
              value={repo()}
              onInput={(ev) => setRepo(ev.currentTarget.value)}
            />
          </div>

          <div class="field-group">
            <label class="field-label" for="new-session-prompt">
              Initial Prompt
            </label>
            <textarea
              id="new-session-prompt"
              class="field-textarea"
              placeholder="Describe the task… (Cmd/Ctrl+Enter launches)"
              value={prompt()}
              onInput={(ev) => setPrompt(ev.currentTarget.value)}
            />
          </div>

          <div class="form-grid">
            <div class="field-group">
              <label class="field-label" for="new-session-trust">
                Trust Mode
              </label>
              <select
                id="new-session-trust"
                class="field-select"
                value={trustMode()}
                onChange={(ev) => setTrustMode(ev.currentTarget.value as CraftTrustMode)}
              >
                <option value="native_local">Local Auth · Offline Verify</option>
                <option value="vault_sandbox">Credential-Free Sandbox · Zero Egress</option>
              </select>
            </div>

            <div class="field-group">
              <label class="field-label" for="new-session-harness">
                Harness
              </label>
              <select
                id="new-session-harness"
                class="field-select"
                value={harness()}
                onChange={(ev) => setHarness(ev.currentTarget.value)}
              >
                <option value="native">native</option>
                <option value="claude">claude</option>
                <option value="codex">codex</option>
                <option value="pi">pi</option>
                <option value="acp">acp</option>
                <option value="exec">exec</option>
              </select>
            </div>

            <div class="field-group">
              <label class="field-label" for="new-session-model">
                Model (optional)
              </label>
              <input
                id="new-session-model"
                class="field-input"
                type="text"
                placeholder="e.g. claude-sonnet"
                value={model()}
                onInput={(ev) => setModel(ev.currentTarget.value)}
              />
            </div>

            <div class="field-group">
              <label class="field-label" for="new-session-role">
                Routing Role (optional)
              </label>
              <input
                id="new-session-role"
                class="field-input"
                type="text"
                placeholder="author / reviewer / planner"
                value={role()}
                onInput={(ev) => setRole(ev.currentTarget.value)}
              />
            </div>
          </div>

          <div class="field-group">
            <label class="field-label" for="new-session-skills">
              Pinned Skills (comma-separated)
            </label>
            <input
              id="new-session-skills"
              class="field-input"
              type="text"
              placeholder="go-craft, frontend-craft"
              value={skillsRaw()}
              onInput={(ev) => setSkillsRaw(ev.currentTarget.value)}
            />
          </div>

          <label class="topbar-group">
            <input
              type="checkbox"
              checked={worktreeIsolate()}
              onChange={(ev) => setWorktreeIsolate(ev.currentTarget.checked)}
            />
            <span>Isolate in dedicated git worktree</span>
          </label>

          <div class="composer-footer">
            <span class="muted">Cmd/Ctrl+Enter starts immediately</span>
            <div class="topbar-group">
              <button type="button" class="btn" onClick={() => props.onClose()}>
                Cancel
              </button>
              <button
                type="submit"
                class="btn btn-primary"
                disabled={!repo().trim() || props.busy}
                data-testid="launch-session-submit"
              >
                Start Session
              </button>
            </div>
          </div>
        </form>
      </div>
    </Show>
  );
}

export interface HandoffModalProps {
  open: boolean;
  session: UnifiedSessionRecord | null;
  busy: boolean;
  onClose: () => void;
  onHandoff: (req: HandoffRequest) => Promise<boolean>;
}

export function HandoffModal(props: HandoffModalProps) {
  const [harness, setHarness] = createSignal("codex");
  const [model, setModel] = createSignal("gpt-5-codex");
  const [trustMode, setTrustMode] = createSignal<CraftTrustMode>("vault_sandbox");
  const [summary, setSummary] = createSignal("");

  const submit = async (ev: SubmitEvent): Promise<void> => {
    ev.preventDefault();
    if (props.busy) {
      return;
    }
    const ok = await props.onHandoff({
      harness: harness(),
      model: model().trim() || undefined,
      trust_mode: trustMode(),
      summary: summary().trim() || undefined,
    });
    if (ok) {
      setSummary("");
      props.onClose();
    }
  };

  return (
    <Show when={props.open && props.session}>
      <div
        class="modal-backdrop"
        role="dialog"
        aria-modal="true"
        aria-labelledby="handoff-modal-title"
        onKeyDown={(ev) => {
          if (ev.key === "Escape") props.onClose();
        }}
        data-testid="handoff-modal"
      >
        <form class="modal-panel" onSubmit={(ev) => void submit(ev)}>
          <div class="rail-header-row">
            <h2 id="handoff-modal-title" class="session-heading">
              Curated /handoff
            </h2>
            <button type="button" class="btn btn-compact" onClick={() => props.onClose()}>
              Close
            </button>
          </div>
          <p class="empty-note">
            Forks <span class="mono">{props.session?.id}</span> into a clean child session with the
            selected harness, model, and trust mode while preserving parent history untouched.
          </p>

          <div class="form-grid">
            <div class="field-group">
              <label class="field-label" for="handoff-harness">
                Target Harness
              </label>
              <select
                id="handoff-harness"
                class="field-select"
                value={harness()}
                onChange={(ev) => setHarness(ev.currentTarget.value)}
              >
                <option value="codex">codex</option>
                <option value="claude">claude</option>
                <option value="native">native</option>
                <option value="pi">pi</option>
                <option value="acp">acp</option>
              </select>
            </div>

            <div class="field-group">
              <label class="field-label" for="handoff-model">
                Target Model
              </label>
              <input
                id="handoff-model"
                class="field-input"
                type="text"
                value={model()}
                onInput={(ev) => setModel(ev.currentTarget.value)}
              />
            </div>

            <div class="field-group">
              <label class="field-label" for="handoff-trust">
                Target Trust Mode
              </label>
              <select
                id="handoff-trust"
                class="field-select"
                value={trustMode()}
                onChange={(ev) => setTrustMode(ev.currentTarget.value as CraftTrustMode)}
              >
                <option value="native_local">Local Auth · Offline Verify</option>
                <option value="vault_sandbox">Credential-Free Sandbox · Zero Egress</option>
              </select>
            </div>
          </div>

          <div class="field-group">
            <label class="field-label" for="handoff-summary">
              Handoff Brief
            </label>
            <textarea
              id="handoff-summary"
              class="field-textarea"
              placeholder="Summarize verified state and remaining review items…"
              value={summary()}
              onInput={(ev) => setSummary(ev.currentTarget.value)}
            />
          </div>

          <div class="composer-footer">
            <span class="muted">Parent history remains immutable</span>
            <div class="topbar-group">
              <button type="button" class="btn" onClick={() => props.onClose()}>
                Cancel
              </button>
              <button
                type="submit"
                class="btn btn-primary"
                disabled={props.busy}
                data-testid="confirm-handoff-btn"
              >
                Create Handoff Child
              </button>
            </div>
          </div>
        </form>
      </div>
    </Show>
  );
}

export interface BaroAttachModalProps {
  open: boolean;
  busy: boolean;
  onClose: () => void;
  onAttach: (report: BaroIncidentSummaryRecord) => Promise<boolean>;
}

const BARO_PLACEHOLDER = JSON.stringify(
  {
    schema: "baro.incident_report.v1",
    incident_id: "inc-001",
    host: "build-host",
    workload: "service-name",
    summary: "Paste redacted incident summary here",
  },
  null,
  2,
);

export function BaroAttachModal(props: BaroAttachModalProps) {
  const [rawJSON, setRawJSON] = createSignal("");
  const [parseErr, setParseErr] = createSignal("");

  const submit = async (ev: SubmitEvent): Promise<void> => {
    ev.preventDefault();
    setParseErr("");
    if (!rawJSON().trim()) {
      setParseErr("Paste a redacted baro.incident_report.v1 JSON payload first.");
      return;
    }
    try {
      const parsed = JSON.parse(rawJSON()) as BaroIncidentSummaryRecord;
      if (parsed.schema !== "baro.incident_report.v1") {
        setParseErr("Report schema must equal baro.incident_report.v1");
        return;
      }
      const ok = await props.onAttach(parsed);
      if (ok) {
        setRawJSON("");
        props.onClose();
      }
    } catch (err) {
      setParseErr(err instanceof Error ? err.message : "Invalid JSON");
    }
  };

  return (
    <Show when={props.open}>
      <div
        class="modal-backdrop"
        role="dialog"
        aria-modal="true"
        aria-labelledby="baro-modal-title"
        onKeyDown={(ev) => {
          if (ev.key === "Escape") props.onClose();
        }}
      >
        <form class="modal-panel" onSubmit={(ev) => void submit(ev)}>
          <div class="rail-header-row">
            <h2 id="baro-modal-title" class="session-heading">
              Attach Redacted Baro Report
            </h2>
            <button type="button" class="btn btn-compact" onClick={() => props.onClose()}>
              Close
            </button>
          </div>
          <p class="empty-note">
            Paste a redacted <span class="mono">baro.incident_report.v1</span> JSON summary.
            SecretBackstop rejects unredacted credentials fail-closed.
          </p>
          <label class="sr-only" for="baro-json-input">
            Baro report JSON
          </label>
          <textarea
            id="baro-json-input"
            class="field-textarea mono"
            rows={8}
            placeholder={BARO_PLACEHOLDER}
            value={rawJSON()}
            onInput={(ev) => setRawJSON(ev.currentTarget.value)}
          />
          <Show when={parseErr()}>
            <div class="pill pill-danger">{parseErr()}</div>
          </Show>
          <div class="topbar-group">
            <button type="submit" class="btn btn-primary" disabled={props.busy}>
              Attach Report
            </button>
            <button type="button" class="btn" onClick={() => props.onClose()}>
              Cancel
            </button>
          </div>
        </form>
      </div>
    </Show>
  );
}
