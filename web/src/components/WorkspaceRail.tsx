import { For, Show, createEffect, createMemo, createSignal, onSettled } from "solid-js";
import type {
  ApprovalRequest,
  Project,
  ProjectId,
  Thread,
  ThreadId,
  Workspace,
  WorkspaceId,
} from "../generated/protocol";
import type { ConnectionState } from "../runtime/connection";
import { isShellControlKey } from "../runtime/platform";
import { buildRailModel, statusBadgeClass } from "../runtime/railModel";

const JUMP_HINT_SHOW_DELAY_MS = 200;

function hasOpenModalDialog(): boolean {
  if (typeof document === "undefined") {
    return false;
  }
  return document.querySelector('[role="dialog"][aria-modal="true"]') !== null;
}

function railConnectionBannerText(state: ConnectionState): string {
  if (state === "offline" || state === "disconnected") {
    return "Offline — remote actions paused";
  }
  if (state === "reconnecting") {
    return "Reconnecting to daemon…";
  }
  return "Connecting to daemon…";
}

export interface WorkspaceRailProps {
  readonly projects: readonly Project[];
  readonly workspaces: readonly Workspace[];
  readonly threads: readonly Thread[];
  readonly approvals: readonly ApprovalRequest[];
  readonly selectedThreadId: ThreadId | null;
  readonly connectionState?: ConnectionState;
  readonly collapsed?: boolean;
  readonly drawerOpen?: boolean;
  readonly shortcutsDisabled?: boolean;
  readonly jumpHintDelayMs?: number;
  readonly onSelectThread: (threadId: ThreadId) => void;
  readonly onCreateThread?: (workspaceId: WorkspaceId) => void;
  readonly onCreateWorktreeThread?: (projectId: ProjectId, workspace: Workspace) => void;
  readonly onUnarchiveThread?: (threadId: ThreadId) => void;
  readonly onCloseDrawer?: () => void;
}

export function WorkspaceRail(props: WorkspaceRailProps) {
  const [frozenJumpIds, setFrozenJumpIds] = createSignal<readonly ThreadId[] | null>(null);
  const [showArchived, setShowArchived] = createSignal(false);
  let railEl: HTMLElement | undefined;
  let previousDrawerFocus: HTMLElement | null = null;
  let wasDrawerOpen = false;

  const resolvedConnectionState = createMemo<ConnectionState>(
    () => props.connectionState ?? "connected",
  );

  const model = createMemo(() =>
    buildRailModel(
      props.projects,
      props.workspaces,
      props.threads,
      props.approvals,
      props.selectedThreadId,
      resolvedConnectionState(),
    ),
  );

  const archivedThreads = createMemo(() => props.threads.filter((t) => t.archived));

  createEffect(
    () => model().archivedCount,
    (count) => {
      if (count === 0) {
        setShowArchived(false);
      }
    },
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

  createEffect(
    () => Boolean(props.shortcutsDisabled),
    (disabled) => {
      if (disabled) {
        setFrozenJumpIds(null);
      }
    },
  );

  createEffect(
    () => Boolean(props.drawerOpen),
    (isOpen) => {
      if (isOpen && !wasDrawerOpen) {
        wasDrawerOpen = true;
        previousDrawerFocus =
          document.activeElement instanceof HTMLElement ? document.activeElement : null;
        const focusTarget =
          railEl?.querySelector<HTMLElement>(
            'button:not([disabled]), [href], input:not([disabled]), [tabindex]:not([tabindex="-1"])',
          ) ?? railEl;
        if (focusTarget) {
          focusTarget.focus();
        } else {
          queueMicrotask(() => railEl?.focus());
        }
      } else if (!isOpen && wasDrawerOpen) {
        wasDrawerOpen = false;
        const toRestore = previousDrawerFocus;
        previousDrawerFocus = null;
        if (
          toRestore &&
          toRestore.isConnected &&
          (!document.activeElement ||
            document.activeElement === document.body ||
            railEl?.contains(document.activeElement))
        ) {
          toRestore.focus();
        }
      }
    },
  );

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
      if (ev.key === "Escape" && props.drawerOpen && !hasOpenModalDialog()) {
        ev.preventDefault();
        props.onCloseDrawer?.();
        return;
      }

      if (props.shortcutsDisabled || hasOpenModalDialog()) {
        clearOverlay();
        return;
      }

      const isModKey = ev.key === "Meta" || ev.key === "Control";
      if (isModKey && !ev.repeat && holdTimer === undefined && frozenJumpIds() === null) {
        const delay = props.jumpHintDelayMs ?? JUMP_HINT_SHOW_DELAY_MS;
        holdTimer = setTimeout(() => {
          holdTimer = undefined;
          if (!props.shortcutsDisabled && !hasOpenModalDialog()) {
            setFrozenJumpIds(model().visibleThreadIds.slice(0, 9));
          }
        }, delay);
        return;
      }

      if (
        (ev.metaKey || ev.ctrlKey) &&
        !ev.altKey &&
        !ev.shiftKey &&
        !isShellControlKey(ev) &&
        /^[1-9]$/.test(ev.key)
      ) {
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
    <>
      <Show when={props.drawerOpen}>
        <div
          class="rail-scrim"
          data-testid="rail-scrim"
          aria-hidden="true"
          onClick={() => props.onCloseDrawer?.()}
        />
      </Show>
      <aside
        id="oap-workspace-rail"
        ref={(el) => {
          railEl = el;
        }}
        tabindex={-1}
        class={[
          "rail-pane",
          {
            "drawer-open": Boolean(props.drawerOpen),
            "rail-collapsed": Boolean(props.collapsed),
          },
        ]}
        aria-label="Workspaces and threads"
      >
        <div class="rail-drawer-header">
          <span class="rail-drawer-title">Workspaces</span>
          <button
            type="button"
            class="btn btn-ghost btn-sm rail-drawer-close"
            aria-label="Close workspace rail"
            onClick={() => props.onCloseDrawer?.()}
          >
            Close
          </button>
        </div>

        <Show when={resolvedConnectionState() !== "connected"}>
          <div
            class={[
              "rail-connection-banner",
              resolvedConnectionState() === "offline" ||
              resolvedConnectionState() === "disconnected"
                ? "banner-danger"
                : "banner-warn",
            ]}
            role="status"
            data-testid="rail-connection-banner"
          >
            {railConnectionBannerText(resolvedConnectionState())}
          </div>
        </Show>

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
                  <span class={statusBadgeClass(item.rowStatus, item.isSeenFailure)}>
                    {item.statusLabel}
                  </span>
                </button>
              )}
            </For>
            <Show when={model().attentionThreads.length > 4}>
              <div class="text-xs text-muted">
                +{model().attentionThreads.length - 4} more awaiting review
              </div>
            </Show>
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
                    <span class="project-name">{project.name}</span>
                    <span class="text-xs text-muted mono shrink-0">
                      {project.default_branch ?? "main"}
                    </span>
                  </div>
                  <For each={model().workspacesByProject.get(project.id) ?? []}>
                    {(workspace) => (
                      <div class="workspace-group" data-workspace-id={workspace.id}>
                        <div class="workspace-label">
                          <span class="workspace-branch mono">
                            {workspace.branch ?? workspace.name}
                            {workspace.kind === "git_worktree" ? " (wt)" : ""}
                          </span>
                          <div class="row-inline shrink-0">
                            <Show
                              when={
                                props.onCreateWorktreeThread &&
                                workspace.kind !== "container_sandbox" &&
                                workspace.kind !== "cloud_orb"
                              }
                            >
                              <button
                                type="button"
                                class="btn btn-ghost btn-sm"
                                title="New isolated Git worktree thread"
                                aria-label={`New worktree thread in ${workspace.name}`}
                                onClick={() =>
                                  props.onCreateWorktreeThread?.(project.id, workspace)
                                }
                              >
                                +wt
                              </button>
                            </Show>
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
                        </div>
                        <For each={model().sectionsByWorkspace.get(workspace.id) ?? []}>
                          {(group) => (
                            <div class="rail-section" data-rail-section={group.section}>
                              <div class="rail-section-label">
                                <span>{group.label}</span>
                                <span class="mono">{group.views.length}</span>
                              </div>
                              <For each={group.views}>
                                {(item) => {
                                  const isSelected = () =>
                                    item.thread.id === props.selectedThreadId;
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
                                        <Show when={item.rowStatus !== "ready"}>
                                          <span
                                            class={statusBadgeClass(
                                              item.rowStatus,
                                              item.isSeenFailure,
                                            )}
                                            title={
                                              item.isSeenFailure
                                                ? "Previous turn failed (seen)"
                                                : undefined
                                            }
                                          >
                                            {item.statusLabel}
                                          </span>
                                        </Show>
                                      </div>
                                      <div class="thread-row-meta">
                                        <span class="mono">{item.thread.harness}</span>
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
                </div>
              )}
            </For>
            <Show when={model().archivedCount > 0}>
              <div class="rail-archived-note">
                <button
                  type="button"
                  class="btn btn-ghost btn-sm rail-archived-toggle text-xs text-muted"
                  data-testid="rail-archived-count"
                  aria-expanded={showArchived() ? "true" : "false"}
                  onClick={() => setShowArchived((prev) => !prev)}
                >
                  {showArchived()
                    ? `Hide archived (${model().archivedCount})`
                    : `${model().archivedCount} archived hidden`}
                </button>
                <Show when={showArchived()}>
                  <div class="rail-archived-list" data-testid="rail-archived-list">
                    <For each={archivedThreads()}>
                      {(archived) => (
                        <div class="rail-archived-row" data-archived-thread-id={archived.id}>
                          <button
                            type="button"
                            class={[
                              "btn",
                              "btn-ghost",
                              "btn-sm",
                              "rail-archived-select",
                              { selected: archived.id === props.selectedThreadId },
                            ]}
                            aria-current={
                              archived.id === props.selectedThreadId ? "true" : undefined
                            }
                            onClick={() => props.onSelectThread(archived.id)}
                          >
                            <span class="thread-row-title">{archived.title}</span>
                          </button>
                          <Show when={props.onUnarchiveThread}>
                            <button
                              type="button"
                              class="btn btn-ghost btn-sm"
                              aria-label={`Unarchive ${archived.title}`}
                              onClick={() => props.onUnarchiveThread?.(archived.id)}
                            >
                              Unarchive
                            </button>
                          </Show>
                        </div>
                      )}
                    </For>
                  </div>
                </Show>
              </div>
            </Show>
          </Show>
        </div>
      </aside>
    </>
  );
}
