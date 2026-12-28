import { For, Show, createMemo } from "solid-js";
import type { HarnessDescriptor } from "../runtime/stage1Types";

export interface HarnessPickerProps {
  readonly harnesses: readonly HarnessDescriptor[];
  readonly selectedHarnessId: string;
  readonly selectedModel: string;
  readonly disabled?: boolean;
  readonly onSelectHarness: (harness: HarnessDescriptor) => void;
  readonly onSelectModel: (model: string) => void;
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
  const activeHarness = createMemo<HarnessDescriptor | undefined>(
    () => props.harnesses.find((h) => h.id === props.selectedHarnessId) ?? props.harnesses[0],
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

        <Show when={(activeHarness()?.models.length ?? 0) > 0}>
          <select
            class="harness-select mono"
            aria-label="Model"
            disabled={Boolean(props.disabled)}
            value={props.selectedModel || activeHarness()?.default_model || ""}
            onChange={(ev) => props.onSelectModel(ev.currentTarget.value)}
          >
            <For each={activeHarness()?.models ?? []}>
              {(model) => <option value={model}>{model}</option>}
            </For>
          </select>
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
