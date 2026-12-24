import { For, Show, createEffect, createMemo, createSignal, untrack } from "solid-js";
import type {
  EffortLevel,
  RoutingHarnessOptionRecord,
  RoutingOptionsResponse,
  SessionConfigUpdateRequest,
  UnifiedSessionRecord,
} from "../api";

export interface RoutingPickerProps {
  open: boolean;
  session: UnifiedSessionRecord;
  options: RoutingOptionsResponse | null;
  canMutate: boolean;
  busy: boolean;
  onApply: (req: SessionConfigUpdateRequest) => Promise<boolean>;
  onClose: () => void;
}

const FALLBACK_HARNESSES: RoutingHarnessOptionRecord[] = [
  {
    id: "agy",
    label: "Antigravity (agy)",
    adapter: "acp",
    available: true,
    models: ["gemini-4-neon", "gemini-4-helium"],
    default_model: "gemini-4-neon",
    efforts: ["low", "medium", "high", "xhigh"],
    default_effort: "high",
    trust_modes: ["native_local", "vault_sandbox"],
    billing_source: "local_auth",
  },
  {
    id: "claude",
    label: "Claude Code",
    adapter: "claude",
    available: true,
    models: ["claude-opus-4-6", "claude-sonnet-4-6", "claude-haiku-4-5"],
    default_model: "claude-sonnet-4-6",
    efforts: ["low", "medium", "high", "xhigh"],
    default_effort: "high",
    trust_modes: ["native_local", "vault_sandbox"],
    billing_source: "local_auth",
  },
  {
    id: "codex",
    label: "Codex CLI",
    adapter: "codex",
    available: true,
    models: ["gpt-5.4-codex", "gpt-5-codex", "o3"],
    default_model: "gpt-5-codex",
    efforts: ["low", "medium", "high", "xhigh"],
    default_effort: "high",
    trust_modes: ["native_local", "vault_sandbox"],
    billing_source: "local_auth",
  },
  {
    id: "pi",
    label: "Pi",
    adapter: "pi",
    available: true,
    models: ["claude-sonnet-4-6", "gpt-5-codex"],
    default_model: "claude-sonnet-4-6",
    efforts: ["low", "medium", "high"],
    default_effort: "medium",
    trust_modes: ["native_local", "vault_sandbox"],
    billing_source: "local_auth",
  },
  {
    id: "opencode",
    label: "OpenCode",
    adapter: "acp",
    available: true,
    models: ["claude-sonnet-4-6", "gpt-5-codex"],
    default_model: "claude-sonnet-4-6",
    efforts: ["low", "medium", "high", "xhigh"],
    default_effort: "medium",
    trust_modes: ["native_local", "vault_sandbox"],
    billing_source: "local_auth",
  },
  {
    id: "native",
    label: "OAP Native",
    adapter: "native",
    available: true,
    models: ["claude-sonnet-4-6", "gpt-5-codex", "gemini-4-neon"],
    default_model: "claude-sonnet-4-6",
    efforts: ["low", "medium", "high", "xhigh"],
    default_effort: "high",
    trust_modes: ["native_local", "vault_sandbox"],
    billing_source: "vault_proxy",
  },
];

function formatPaceChip(opt: RoutingHarnessOptionRecord): string {
  const p = opt.pace;
  if (!p) {
    return opt.billing_source === "vault_proxy" ? "Vault API" : "Local auth";
  }
  if (p.exhausted || p.status === "exhausted") {
    return `${p.display_name || p.provider_id} · exhausted`;
  }
  if (typeof p.min_remaining === "number") {
    return `${p.display_name || p.provider_id} · ${Math.round(p.min_remaining * 100)}% left`;
  }
  return `${p.display_name || p.provider_id} · ${p.status}`;
}

export function RoutingPicker(props: RoutingPickerProps) {
  const harnesses = createMemo(() =>
    props.options?.harnesses?.length ? props.options.harnesses : FALLBACK_HARNESSES,
  );
  const currentDisplayHarness = () =>
    props.session.harness_alias || props.session.harness || "native";

  const [selectedHarness, setSelectedHarness] = createSignal(
    untrack(() => currentDisplayHarness()),
  );
  const [selectedModel, setSelectedModel] = createSignal(untrack(() => props.session.model ?? ""));
  const [selectedEffort, setSelectedEffort] = createSignal<EffortLevel>(
    untrack(() => ((props.session.effort as EffortLevel) || "high") as EffortLevel),
  );

  // Seed picker selections ONLY when opened or when switching sessions so background SSE
  // refreshes never overwrite unapplied user edits.
  const openSessionKey = createMemo(() => (props.open ? props.session.id : ""));
  createEffect(
    () => openSessionKey(),
    (key) => {
      if (key) {
        untrack(() => {
          setSelectedHarness(currentDisplayHarness());
          setSelectedModel(props.session.model ?? "");
          setSelectedEffort(((props.session.effort as EffortLevel) || "high") as EffortLevel);
        });
      }
    },
  );

  const activeHarnessOption = createMemo(
    () => harnesses().find((h) => h.id === selectedHarness()) ?? harnesses()[0],
  );

  const willInvalidateCache = createMemo(() => {
    const hChanged = selectedHarness() !== currentDisplayHarness();
    const mChanged = selectedModel().trim() !== (props.session.model ?? "").trim();
    return props.session.turn_count > 0 && (hChanged || mChanged);
  });

  const handleSelectHarness = (opt: RoutingHarnessOptionRecord): void => {
    setSelectedHarness(opt.id);
    if (!opt.models.includes(selectedModel())) {
      setSelectedModel(opt.default_model);
    }
    if (!opt.efforts.includes(selectedEffort())) {
      setSelectedEffort(opt.default_effort);
    }
  };

  const applySelection = async (): Promise<void> => {
    if (!props.canMutate || props.busy) {
      return;
    }
    const ok = await props.onApply({
      harness: selectedHarness(),
      model: selectedModel().trim() || activeHarnessOption()?.default_model,
      effort: selectedEffort(),
    });
    if (ok) {
      props.onClose();
    }
  };

  return (
    <Show when={props.open}>
      <section
        class="routing-picker"
        role="dialog"
        aria-label="Model, Harness, Effort and Billing Selector"
        data-testid="routing-picker"
        onKeyDown={(ev) => {
          if (ev.key === "Escape" && !ev.isComposing) {
            ev.preventDefault();
            ev.stopPropagation();
            props.onClose();
          }
        }}
      >
        <div class="rail-header-row">
          <div>
            <strong>Harness, Model &amp; Billing</strong>{" "}
            <span class="mono muted">(Ctrl/Cmd+S)</span>
          </div>
          <button type="button" class="btn btn-compact" onClick={() => props.onClose()}>
            Close
          </button>
        </div>

        <div class="routing-harness-grid" role="listbox" aria-label="Selectable harnesses">
          <For each={harnesses()}>
            {(opt) => {
              const isSelected = () => selectedHarness() === opt.id;
              return (
                <button
                  type="button"
                  role="option"
                  aria-selected={isSelected() ? "true" : "false"}
                  class={`routing-harness-card${isSelected() ? " selected" : ""}`}
                  data-routing-harness={opt.id}
                  onClick={() => handleSelectHarness(opt)}
                >
                  <div class="session-row-top">
                    <strong class="mono">{opt.id}</strong>
                    <span class={`pill pill-mono ${opt.available ? "pill-ok" : ""}`}>
                      {opt.available ? "ready" : "cli missing"}
                    </span>
                  </div>
                  <div class="session-sub">{opt.label}</div>
                  <div class="meta-strip">
                    <span
                      class={`pill pill-mono ${
                        opt.pace?.exhausted ? "pill-warn" : opt.pace ? "pill-ok" : ""
                      }`}
                    >
                      {formatPaceChip(opt)}
                    </span>
                  </div>
                </button>
              );
            }}
          </For>
        </div>

        <div class="form-grid">
          <div class="field-group">
            <label class="field-label" for="routing-picker-model">
              Model
            </label>
            <input
              id="routing-picker-model"
              class="field-input mono"
              type="text"
              list="routing-picker-models"
              value={selectedModel()}
              onInput={(ev) => setSelectedModel(ev.currentTarget.value)}
            />
            <datalist id="routing-picker-models">
              <For each={activeHarnessOption()?.models ?? []}>{(m) => <option value={m} />}</For>
            </datalist>
          </div>

          <div class="field-group">
            <span class="field-label">
              Trust &amp; Billing (Immutable — use /handoff to switch)
            </span>
            <div class="pill pill-mono" data-testid="routing-picker-trust">
              {props.session.trust_mode === "vault_sandbox"
                ? "Vault Sandbox (vault_proxy)"
                : "Local Auth (local_auth)"}
            </div>
          </div>
        </div>

        <div class="composer-footer">
          <div class="topbar-group">
            <span class="field-label">Effort:</span>
            <div class="nav-tabs" role="radiogroup" aria-label="Reasoning effort">
              {(activeHarnessOption()?.efforts ?? ["low", "medium", "high", "xhigh"]).map((eff) => (
                <button
                  type="button"
                  role="radio"
                  aria-checked={selectedEffort() === eff ? "true" : "false"}
                  class={`nav-tab${selectedEffort() === eff ? " active" : ""}`}
                  data-routing-effort={eff}
                  onClick={() => setSelectedEffort(eff)}
                >
                  {eff}
                </button>
              ))}
            </div>
          </div>

          <button
            type="button"
            class="btn btn-primary btn-compact"
            disabled={!props.canMutate || props.busy}
            onClick={() => void applySelection()}
            data-testid="routing-picker-apply"
          >
            Apply to Session
          </button>
        </div>

        <div
          class={`routing-cache-warning ${willInvalidateCache() ? "pill-warn" : ""}`}
          role="note"
          data-testid="routing-cache-warning"
        >
          {props.options?.cache_invalidation_warning ||
            "Switching harness or model mid-thread invalidates the provider prompt cache on the next turn."}{" "}
          Changes made while a turn is already running take effect on the next turn or resume.
        </div>
      </section>
    </Show>
  );
}
