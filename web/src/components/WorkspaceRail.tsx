import { For, Show, createMemo, createSignal, onSettled } from "solid-js";
import type {
  ApprovalRequest,
  Project,
  Thread,
  ThreadId,
  Workspace,
  WorkspaceId,
} from "../generated/protocol";
import { buildRailModel, statusBadgeClass } from "../runtime/railModel";
import { formatThreadStatusLabel } from "../runtime/store";

const JUMP_HINT_SHOW_DELAY_MS = 200;

export interface WorkspaceRailProps {
  readonly projects: readonly Project[];
  readonly workspaces: readonly Workspace[];
  readonly threads: readonly Thread[];
  readonly approvals: readonly ApprovalRequest[];
  readonly selectedThreadId: ThreadId | null;
  readonly drawerOpen?: boolean;
  readonly jumpHintDelayMs?: number;
  readonly onSelectThread: (threadId: ThreadId) => void;
  readonly onCreateThread?: (workspaceId: WorkspaceId) => void;
}

export function WorkspaceRail(props: WorkspaceRailProps) {
  const [frozenJumpIds, setFrozenJumpIds] = createSignal<readonly ThreadId[] | null>(null);

  const model = createMemo(() =>
    buildRailModel(
      props.projects,
      props.workspaces,
      props.threads,
      props.approvals,
      props.selectedThreadId,
    ),
  );

  const jumpSlotByThread = createMemo(() => {
    const slots = new Map<ThreadId, number>();
    const frozen = frozenJumpIds();
    if (!frozen) {
      return slots;
    }
    frozen.forEach((id, idx) => slots.set(id, idx + 1));
    return slots;
  });

  onSettled(() => {
    let holdTimer: ReturnType<typeof setTimeout> | undefined;

    const clearOverlay = (): void => {
      if (holdTimer !== undefined) {
        clearTimeout(holdTimer);
        holdTimer = undefined;
      }
      setFrozenJumpIds(null);
    };

    const onKeyDown = (ev: KeyboardEvent): void => {
      const isModKey = ev.key === "Meta" || ev.key === "Control";
      if (isModKey && !ev.repeat && holdTimer === undefined && frozenJumpIds() === null) {
        const delay = props.jumpHintDelayMs ?? JUMP_HINT_SHOW_DELAY_MS;
        holdTimer = setTimeout(() => {
          holdTimer = undefined;
          setFrozenJumpIds(model().visibleThreadIds.slice(0, 9));
        }, delay);
        return;
      }

      if ((ev.metaKey || ev.ctrlKey) && !ev.altKey && !ev.shiftKey && /^[1-9]$/.test(ev.key)) {
        const slot = Number.parseInt(ev.key, 10) - 1;
        const targets = frozenJumpIds() ?? model().visibleThreadIds.slice(0, 9);
        const targetId = targets[slot];
        if (targetId) {
          ev.preventDefault();
          props.onSelectThread(targetId);
        }
      }
    };

    const onKeyUp = (ev: KeyboardEvent): void => {
      if (ev.key === "Meta" || ev.key === "Control") {
        clearOverlay();
      }
    };

    window.addEventListener("keydown", onKeyDown);
    window.addEventListener("keyup", onKeyUp);
    window.addEventListener("blur", clearOverlay);

    return () => {
      clearOverlay();
      window.removeEventListener("keydown", onKeyDown);
      window.removeEventListener("keyup", onKeyUp);
      window.removeEventListener("blur", clearOverlay);
    };
  });

  return (
    <aside
      class={["rail-pane", { "drawer-open": Boolean(props.drawerOpen) }]}
      aria-label="Workspaces and threads"
    >
      <Show when={model().attentionThreads.length > 0}>
        <section class="attention-strip" aria-label="Needs Attention">
          <div class="attention-strip-header">
            <span>Needs Attention</span>
            <span class="mono">{model().attentionThreads.length}</span>
          </div>
          <For each={model().attentionThreads.slice(0, 4)}>
            {(item) => (
              <button
                type="button"
                class="attention-chip"
                onClick={() => props.onSelectThread(item.thread.id)}
              >
                <span class="thread-row-title">{item.thread.title}</span>
                <span class={statusBadgeClass(item.rowStatus)}>
                  {formatThreadStatusLabel(item.rowStatus)}
                </span>
              </button>
            )}
          </For>
        </section>
      </Show>

      <div class="pane-scroll">
        <Show
          when={props.projects.length > 0}
          fallback={<div class="empty-state">No projects registered yet.</div>}
        >
          <For each={props.projects}>
            {(project) => (
              <div class="project-group" data-project-id={project.id}>
                <div class="project-header">
                  <span>{project.name}</span>
                  <span class="text-xs text-muted mono">{project.default_branch ?? "main"}</span>
                </div>
                <For each={model().workspacesByProject.get(project.id) ?? []}>
                  {(workspace) => (
                    <div class="workspace-group" data-workspace-id={workspace.id}>
                      <div class="workspace-label">
                        <span class="mono">
                          {workspace.branch ?? workspace.name}
                          {workspace.kind === "git_worktree" ? " (wt)" : ""}
                        </span>
                        <Show when={props.onCreateThread}>
                          <button
                            type="button"
                            class="btn btn-ghost btn-sm"
                            aria-label={`New thread in ${workspace.name}`}
                            onClick={() => props.onCreateThread?.(workspace.id)}
                          >
                            +
                          </button>
                        </Show>
                      </div>
                      <For each={model().viewsByWorkspace.get(workspace.id) ?? []}>
                        {(item) => {
                          const isSelected = () => item.thread.id === props.selectedThreadId;
                          const jumpSlot = () => jumpSlotByThread().get(item.thread.id);
                          return (
                            <button
                              type="button"
                              data-thread-id={item.thread.id}
                              data-section={item.section}
                              data-status={item.rowStatus}
                              aria-current={isSelected() ? "true" : undefined}
                              class={[
                                "thread-row",
                                { selected: isSelected(), "row-receded": item.receded },
                              ]}
                              onClick={() => props.onSelectThread(item.thread.id)}
                            >
                              <div class="thread-row-top">
                                <span class="row-inline">
                                  <Show when={jumpSlot()}>
                                    {(slot) => (
                                      <span class="jump-hint" data-jump-slot={slot()}>
                                        {slot()}
                                      </span>
                                    )}
                                  </Show>
                                  <Show when={item.thread.has_unseen_completion}>
                                    <span
                                      class="unread-dot"
                                      role="img"
                                      aria-label="Unread completion"
                                    />
                                  </Show>
                                  <span class="thread-row-title">{item.thread.title}</span>
                                </span>
                                <span class={statusBadgeClass(item.rowStatus)}>
                                  {formatThreadStatusLabel(item.rowStatus)}
                                </span>
                              </div>
                              <div class="thread-row-meta">
                                <span class="mono">{item.thread.harness}</span>
                                <Show when={item.section !== "active"}>
                                  <span class="badge">{item.section}</span>
                                </Show>
                                <Show when={item.thread.interaction_mode === "plan"}>
                                  <span class="badge badge-accent">Plan</span>
                                </Show>
                              </div>
                            </button>
                          );
                        }}
                      </For>
                    </div>
                  )}
                </For>
              </div>
            )}
          </For>
        </Show>
      </div>
    </aside>
  );
}
