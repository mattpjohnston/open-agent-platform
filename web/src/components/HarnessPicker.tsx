import { For, Show, createEffect, createMemo, createSignal } from "solid-js";
import type { HarnessDescriptor } from "../generated/protocol";

const CUSTOM_MODEL_OPTION = "__oap_custom_model__";

export interface HarnessPickerProps {
  readonly threadId?: string;
  readonly harnesses: readonly HarnessDescriptor[];
  readonly selectedHarnessId: string;
  readonly selectedModel: string;
  readonly disabled?: boolean;
  readonly onSelectHarness: (harness: HarnessDescriptor) => void;
  readonly onSelectModel: (model: string) => void;
}

function modelPlaceholder(h: HarnessDescriptor | undefined): string {
  if (!h) {
    return "Model (CLI default)";
  }
  if (h.id === "pi" || h.id === "opencode") {
    return "Model (e.g. provider/model)";
  }
  if (h.is_custom) {
    return "Model (custom ACP default)";
  }
  return "Model (CLI default)";
}

function capabilityTags(h: HarnessDescriptor): readonly string[] {
  const tags: string[] = [];
  if (h.capabilities.supports_steer) {
    tags.push("steer");
  }
  if (h.capabilities.supports_resume) {
    tags.push("resume");
  }
  if (h.capabilities.supports_fork) {
    tags.push("fork");
  }
  if (h.capabilities.supports_plan_mode) {
    tags.push("plan");
  }
  if (h.capabilities.supports_permission_mediation) {
    tags.push("mediation");
  }
  return tags;
}

export function HarnessPicker(props: HarnessPickerProps) {
  const [customModeScopeKey, setCustomModeScopeKey] = createSignal<string | null>(null);
  const [lastListedModelByScope, setLastListedModelByScope] = createSignal<
    Readonly<Record<string, string | undefined>>
  >({});
  let modelSelectEl: HTMLSelectElement | undefined;
  let modelInputEl: HTMLInputElement | undefined;
  let pendingFocusTarget: "input" | "select" | null = null;

  const activeHarness = createMemo<HarnessDescriptor | undefined>(
    () => props.harnesses.find((h) => h.id === props.selectedHarnessId) ?? props.harnesses[0],
  );

  const pickerScopeKey = createMemo(
    () => `${props.threadId ?? "__new__"}::${activeHarness()?.id ?? ""}`,
  );

  const isCustomModelMode = createMemo(() => {
    const h = activeHarness();
    if (!h || h.kind === "mock") {
      return false;
    }
    const current = props.selectedModel.trim();
    return (
      h.models.length === 0 ||
      customModeScopeKey() === pickerScopeKey() ||
      (current.length > 0 && !h.models.includes(current))
    );
  });

  createEffect(
    () => isCustomModelMode(),
    (customMode) => {
      const target = pendingFocusTarget;
      pendingFocusTarget = null;
      if (!target) {
        return;
      }
      const focusTarget = () => {
        if (target === "input" && customMode) {
          modelInputEl?.focus();
        } else if (target === "select" && !customMode) {
          modelSelectEl?.focus();
        }
      };
      if ((target === "input" && modelInputEl) || (target === "select" && modelSelectEl)) {
        focusTarget();
      } else {
        queueMicrotask(focusTarget);
      }
    },
  );

  const caps = createMemo(() => {
    const h = activeHarness();
    return h ? capabilityTags(h) : [];
  });

  return (
    <Show when={props.harnesses.length > 0}>
      <div class="harness-picker" data-testid="harness-picker">
        <select
          class="harness-select"
          aria-label="Harness"
          disabled={Boolean(props.disabled)}
          value={activeHarness()?.id ?? ""}
          onChange={(ev) => {
            const next = props.harnesses.find((h) => h.id === ev.currentTarget.value);
            if (next) {
              pendingFocusTarget = null;
              setCustomModeScopeKey(null);
              props.onSelectHarness(next);
            }
          }}
        >
          <For each={props.harnesses}>
            {(h) => (
              <option value={h.id}>
                {h.display_name}
                {h.is_custom ? " [custom]" : ""}
                {h.available ? "" : " (unavailable)"}
              </option>
            )}
          </For>
        </select>

        <Show when={activeHarness()?.kind !== "mock"}>
          <Show
            when={isCustomModelMode()}
            fallback={
              <select
                ref={(el) => {
                  modelSelectEl = el;
                }}
                class="harness-select mono"
                aria-label="Model"
                disabled={Boolean(props.disabled)}
                value={props.selectedModel || activeHarness()?.default_model || ""}
                onChange={(ev) => {
                  const h = activeHarness();
                  const scopeKey = pickerScopeKey();
                  const next = ev.currentTarget.value;
                  if (next === CUSTOM_MODEL_OPTION) {
                    const cur = props.selectedModel.trim() || h?.default_model || "";
                    if (cur && h?.models.includes(cur)) {
                      setLastListedModelByScope((prev) => ({ ...prev, [scopeKey]: cur }));
                    }
                    pendingFocusTarget = "input";
                    setCustomModeScopeKey(scopeKey);
                  } else {
                    setLastListedModelByScope((prev) => ({ ...prev, [scopeKey]: next }));
                    pendingFocusTarget = null;
                    setCustomModeScopeKey(null);
                    props.onSelectModel(next);
                  }
                }}
              >
                <For each={activeHarness()?.models ?? []}>
                  {(model) => <option value={model}>{model}</option>}
                </For>
                <option value={CUSTOM_MODEL_OPTION}>Custom model...</option>
              </select>
            }
          >
            <input
              ref={(el) => {
                modelInputEl = el;
              }}
              type="text"
              class="harness-select harness-model-input mono"
              aria-label="Model"
              data-testid="harness-model-input"
              placeholder={modelPlaceholder(activeHarness())}
              disabled={Boolean(props.disabled)}
              value={props.selectedModel}
              onInput={(ev) => {
                const h = activeHarness();
                const scopeKey = pickerScopeKey();
                if (h && h.models.length > 0 && customModeScopeKey() !== scopeKey) {
                  setCustomModeScopeKey(scopeKey);
                }
                props.onSelectModel(ev.currentTarget.value);
              }}
            />
            <Show when={(activeHarness()?.models.length ?? 0) > 0}>
              <button
                type="button"
                class="btn btn-sm"
                aria-label="Choose listed model"
                disabled={Boolean(props.disabled)}
                onClick={() => {
                  const h = activeHarness();
                  const scopeKey = pickerScopeKey();
                  const saved = lastListedModelByScope()[scopeKey];
                  const restore =
                    saved && h?.models.includes(saved)
                      ? saved
                      : (h?.default_model ?? h?.models[0] ?? "");
                  pendingFocusTarget = "select";
                  setCustomModeScopeKey(null);
                  props.onSelectModel(restore);
                }}
              >
                List
              </button>
            </Show>
          </Show>
        </Show>

        <Show when={activeHarness()}>
          {(h) => (
            <div class="harness-meta" data-testid="harness-meta">
              <span class={["badge", h().available ? "badge-ok" : "badge-warn"]}>
                {h().available ? "Available" : "Unavailable"}
              </span>
              <Show when={h().is_custom}>
                <span class="badge badge-accent">Custom ACP</span>
              </Show>
              <For each={caps()}>
                {(cap) => <span class="badge mono harness-cap-badge">{cap}</span>}
              </For>
            </div>
          )}
        </Show>
      </div>
    </Show>
  );
}
