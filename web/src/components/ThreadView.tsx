import { For, Show, createEffect, createMemo, createSignal } from "solid-js";
import type {
  ActivityVerbosity,
  ApprovalDecision,
  ApprovalId,
  ApprovalRequest,
  SequencedEvent,
  Thread,
  TurnId,
  Workspace,
} from "../generated/protocol";
import type { ThreadDraft } from "../runtime/drafts";
import type { CommandOutputBuffer } from "../runtime/store";
import { VERBOSITY_OPTIONS, deriveVisibleTimelineItems } from "../runtime/timeline";
import { ApprovalCard } from "./ApprovalCard";
import { ThreadComposer } from "./ThreadComposer";

export { deriveVisibleTimelineItems, type TimelineItem } from "../runtime/timeline";

export interface ThreadViewProps {
  readonly thread: Thread | undefined;
  readonly workspace: Workspace | undefined;
  readonly events: readonly SequencedEvent[];
  readonly loadingTranscript?: boolean;
  readonly hasEarlierEvents?: boolean;
  readonly loadingEarlierEvents?: boolean;
  readonly onLoadEarlierEvents?: () => void;
  readonly onRetryCheckpoint?: (turnId?: TurnId) => void;
  readonly approvals: readonly ApprovalRequest[];
  readonly commandOutput: CommandOutputBuffer | undefined;
  readonly draft: ThreadDraft;
  readonly approvalRedirectNotice: string | null;
  readonly onDismissRedirectNotice: () => void;
  readonly onDraftChange: (partial: Partial<ThreadDraft>) => void;
  readonly onSend: () => void;
  readonly onInterrupt: () => void;
  readonly onToggleMode: () => void;
  readonly onVerbosityChange: (mode: ActivityVerbosity) => void;
  readonly onResolveApproval: (
    approvalId: ApprovalId,
    decision: ApprovalDecision,
    feedback?: string,
  ) => void;
  readonly onEditQueued: (queueItemId: string, prompt: string) => void;
  readonly onPromoteQueued: (queueItemId: string, prompt: string) => void;
  readonly onRemoveQueued: (queueItemId: string) => void;
}

export function ThreadView(props: ThreadViewProps) {
  const [stickToBottom, setStickToBottom] = createSignal(true);
  let scrollEl: HTMLDivElement | undefined;

  const verbosity = createMemo<ActivityVerbosity>(
    () => props.thread?.activity_verbosity ?? "hide_successful",
  );
  const interactionMode = createMemo(
    () => props.thread?.interaction_mode ?? props.draft.interactionMode,
  );
  const isActiveTurn = createMemo(() => {
    const st = props.thread?.status;
    return st === "working" || st === "preparing" || st === "waiting";
  });
  const pendingApprovals = createMemo(() => props.approvals.filter((a) => a.status === "pending"));
  const items = createMemo(() => deriveVisibleTimelineItems(props.events, verbosity()));

  createEffect(
    () => ({ count: items().length, stick: stickToBottom() }),
    ({ stick }) => {
      if (stick && scrollEl) {
        scrollEl.scrollTop = scrollEl.scrollHeight;
      }
    },
  );

  const handleScroll = (): void => {
    if (!scrollEl) {
      return;
    }
    const distance = scrollEl.scrollHeight - scrollEl.scrollTop - scrollEl.clientHeight;
    setStickToBottom(distance < 48);
  };

  return (
    <section class="thread-pane" aria-label="Active thread">
      <Show
        when={props.thread}
        fallback={<div class="empty-state">Select or create a thread to inspect output.</div>}
      >
        {(thread) => (
          <>
            <header class="pane-header">
              <div class="row-inline">
                <h2 class="pane-title">{thread().title}</h2>
                <span
                  class={[
                    "badge",
                    thread().trust_mode === "vault_sandbox" ? "badge-ok" : "badge-accent",
                  ]}
                >
                  {thread().trust_mode === "vault_sandbox" ? "Vault Sandbox" : "Native Local"}
                </span>
                <span class="badge mono">{thread().harness}</span>
                <Show when={props.workspace?.branch}>
                  {(branch) => <span class="text-xs text-muted mono">{branch()}</span>}
                </Show>
              </div>
              <div class="verbosity-bar" role="group" aria-label="Activity verbosity">
                <For each={VERBOSITY_OPTIONS}>
                  {(opt) => (
                    <button
                      type="button"
                      class={["verbosity-btn", { active: verbosity() === opt.id }]}
                      aria-pressed={verbosity() === opt.id ? "true" : "false"}
                      onClick={() => props.onVerbosityChange(opt.id)}
                    >
                      {opt.label}
                    </button>
                  )}
                </For>
              </div>
            </header>

            <div
              ref={(el) => {
                scrollEl = el;
              }}
              class="pane-scroll event-list"
              onScroll={handleScroll}
            >
              <Show when={props.hasEarlierEvents}>
                <div class="row-inline">
                  <button
                    type="button"
                    class="btn btn-ghost btn-sm"
                    disabled={Boolean(props.loadingEarlierEvents)}
                    onClick={() => {
                      setStickToBottom(false);
                      props.onLoadEarlierEvents?.();
                    }}
                  >
                    {props.loadingEarlierEvents
                      ? "Loading earlier events..."
                      : "Load earlier events"}
                  </button>
                </div>
              </Show>
              <Show when={props.loadingTranscript && items().length === 0}>
                <div class="empty-state" role="status">
                  Loading transcript...
                </div>
              </Show>
              <For each={items()}>
                {(item) => (
                  <>
                    <Show when={item.kind === "message" ? item : undefined}>
                      {(msg) => (
                        <article
                          class={["event-card", { "event-user": msg().role === "user" }]}
                          data-item-kind="message"
                          data-role={msg().role}
                        >
                          <div class="event-header">
                            <span>{msg().role === "user" ? "You" : msg().role}</span>
                            <span class="mono">{msg().turnId}</span>
                          </div>
                          <p class="event-body">{msg().content}</p>
                        </article>
                      )}
                    </Show>
                    <Show when={item.kind === "tool" ? item : undefined}>
                      {(tool) => (
                        <article
                          class={[
                            "event-card",
                            "event-tool",
                            {
                              "event-error":
                                tool().status === "failed" || tool().status === "blocked",
                            },
                          ]}
                          data-item-kind="tool"
                          data-tool-status={tool().status}
                        >
                          <div class="event-header">
                            <span class="mono">{tool().toolName}</span>
                            <span
                              class={[
                                "badge",
                                {
                                  "badge-accent": tool().status === "running",
                                  "badge-ok": tool().status === "succeeded",
                                  "badge-danger":
                                    tool().status === "failed" || tool().status === "blocked",
                                },
                              ]}
                            >
                              {tool().status}
                            </span>
                          </div>
                          <p class="event-body">{tool().summary}</p>
                          <Show when={tool().outputPreview}>
                            {(out) => <pre class="event-output">{out()}</pre>}
                          </Show>
                        </article>
                      )}
                    </Show>
                    <Show when={item.kind === "notice" ? item : undefined}>
                      {(notice) => (
                        <article
                          class={["event-card", { "event-error": notice().tone === "danger" }]}
                          data-item-kind="notice"
                        >
                          <div class="event-header">
                            <span>{notice().label}</span>
                            <div class="row-inline">
                              <Show when={notice().meta}>
                                {(meta) => <span class="mono">{meta()}</span>}
                              </Show>
                              <Show
                                when={notice().retryCheckpointTurnId && props.onRetryCheckpoint}
                              >
                                <button
                                  type="button"
                                  class="btn btn-sm"
                                  onClick={() =>
                                    props.onRetryCheckpoint?.(notice().retryCheckpointTurnId)
                                  }
                                >
                                  Retry checkpoint
                                </button>
                              </Show>
                            </div>
                          </div>
                          <p class="event-body">{notice().body}</p>
                        </article>
                      )}
                    </Show>
                  </>
                )}
              </For>

              <Show when={verbosity() === "hide_all" && isActiveTurn()}>
                <div class="badge badge-accent" role="status">
                  Thinking...
                </div>
              </Show>

              <Show
                when={
                  props.commandOutput && (props.commandOutput.stdout || props.commandOutput.stderr)
                }
              >
                <div class="event-card event-tool" aria-label="Live command output">
                  <div class="event-header">
                    <span>Live command output</span>
                    <span class="mono">{props.commandOutput?.turnId}</span>
                  </div>
                  <pre class="event-output">
                    {(props.commandOutput?.stdout ?? "") + (props.commandOutput?.stderr ?? "")}
                  </pre>
                </div>
              </Show>

              <For each={pendingApprovals()}>
                {(approval) => (
                  <ApprovalCard approval={approval} onResolve={props.onResolveApproval} />
                )}
              </For>
            </div>

            <ThreadComposer
              interactionMode={interactionMode()}
              isActiveTurn={isActiveTurn()}
              queue={thread().queue}
              draft={props.draft}
              approvalRedirectNotice={props.approvalRedirectNotice}
              onDismissRedirectNotice={props.onDismissRedirectNotice}
              onDraftChange={props.onDraftChange}
              onSend={props.onSend}
              onInterrupt={props.onInterrupt}
              onToggleMode={props.onToggleMode}
              onEditQueued={props.onEditQueued}
              onPromoteQueued={props.onPromoteQueued}
              onRemoveQueued={props.onRemoveQueued}
            />
          </>
        )}
      </Show>
    </section>
  );
}
