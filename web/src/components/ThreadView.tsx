import { For, Show, createEffect, createMemo, createSignal, onSettled, untrack } from "solid-js";
import type {
  ActivityVerbosity,
  ApprovalDecision,
  ApprovalId,
  ApprovalRequest,
  HarnessDescriptor,
  InteractionMode,
  SequencedEvent,
  Thread,
  TurnId,
  Workspace,
  WorkspaceTrustStatusResult,
} from "../generated/protocol";
import type { ThreadTriageAction } from "../runtime/actions";
import type { ThreadDraft } from "../runtime/drafts";
import { renderCachedMarkdownBlocks } from "../runtime/markdown";
import type { CommandOutputBuffer, EphemeralTurnDeltaEntry } from "../runtime/store";
import {
  BACKFILL_MOUNT_STEP,
  INITIAL_MOUNT_BUDGET,
  SERVER_PAGE_MOUNT_STEP,
  VERBOSITY_OPTIONS,
  deriveVisibleTimelineItems,
  formatDurationMs,
  formatTimestampShort,
  mergeEphemeralDeltas,
  sliceTimelineByMountBudget,
  type TimelineItem,
} from "../runtime/timeline";
import "../styles/thread-md.css";
import { ApprovalCard } from "./ApprovalCard";
import { ThreadComposer } from "./ThreadComposer";

export { deriveVisibleTimelineItems, type TimelineItem } from "../runtime/timeline";

export interface ThreadInlineNotice {
  readonly kind: "info" | "warn" | "error";
  readonly text: string;
}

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
  readonly onSend: () => boolean | void | Promise<boolean | void>;
  readonly onInterrupt: () => void;
  readonly onToggleMode: () => void;
  readonly onTriage?: (op: ThreadTriageAction) => boolean | void | Promise<boolean | void>;
  readonly onVerbosityChange: (mode: ActivityVerbosity) => void;
  readonly onResolveApproval: (
    approvalId: ApprovalId,
    decision: ApprovalDecision,
    feedback?: string,
  ) => boolean | void | Promise<boolean | void>;
  readonly onEditQueued: (
    queueItemId: string,
    prompt: string,
  ) => boolean | void | Promise<boolean | void>;
  readonly onPromoteQueued: (
    queueItemId: string,
    prompt: string,
  ) => boolean | void | Promise<boolean | void>;
  readonly onRemoveQueued: (queueItemId: string) => void;
  readonly threadNotice?: ThreadInlineNotice | null;
  readonly onDismissThreadNotice?: () => void;
  readonly approvalError?: string | null;
  readonly approvalBusyById?: Readonly<Record<string, boolean | undefined>>;
  readonly approvalErrorById?: Readonly<Record<string, string | null | undefined>>;
  readonly sending?: boolean;
  readonly composerDisabled?: boolean;
  readonly availablePaths?: readonly string[];
  readonly onOpenHotkeys?: () => void;
  readonly onRunShell?: (command: string, attachToContext: boolean) => void;
  readonly ephemeralDeltas?: readonly EphemeralTurnDeltaEntry[];
  readonly harnesses?: readonly HarnessDescriptor[];
  readonly selectedHarnessId?: string;
  readonly selectedModel?: string;
  readonly onSelectHarness?: (harness: HarnessDescriptor) => void;
  readonly onSelectModel?: (model: string) => void;
  readonly onSetInteractionMode?: (mode: InteractionMode) => void;
  readonly trustStatus?: WorkspaceTrustStatusResult | null;
  readonly onInspectTrust?: () => void;
  readonly onOpenInTerminal?: () => void;
  readonly onForkThread?: (atTurnId?: TurnId) => void;
  readonly onRequestRevert?: (turnId: TurnId) => void;
  readonly onOpenHandoff?: () => void;
  readonly onOpenSessionInspector?: () => void;
  readonly onOpenGuidanceInspector?: () => void;
  readonly onOpenSessionImport?: () => void;
  readonly onOpenRestack?: () => void;
  readonly pendingCommentCount?: number;
  readonly onInsertReviewComments?: () => void;
}

type MessageTimelineItem = Extract<TimelineItem, { readonly kind: "message" }>;
type ToolTimelineItem = Extract<TimelineItem, { readonly kind: "tool" }>;
type NoticeTimelineItem = Extract<TimelineItem, { readonly kind: "notice" }>;

interface ThreadScrollState {
  readonly scrollTop: number;
  readonly stickToBottom: boolean;
  readonly anchorItemId: string | null;
  readonly anchorOffsetPx: number;
  readonly mountBudget: number;
  readonly pinnedFirstItemId: string | null;
}

interface PendingPrependAnchor {
  readonly threadId: string;
  readonly prevItemCount: number;
  readonly prevScrollHeight: number;
  readonly prevScrollTop: number;
}

const DEFAULT_SCROLL_STATE: ThreadScrollState = {
  scrollTop: 0,
  stickToBottom: true,
  anchorItemId: null,
  anchorOffsetPx: 0,
  mountBudget: INITIAL_MOUNT_BUDGET,
  pinnedFirstItemId: null,
};

const MAX_SAVED_SCROLL_THREADS = 100;
const TAIL_STICK_THRESHOLD_PX = 48;
const SNOOZE_15M_MS = 15 * 60 * 1000;
const SNOOZE_1H_MS = 60 * 60 * 1000;
const SNOOZE_4H_MS = 4 * 60 * 60 * 1000;

function snoozeTomorrowMorningMs(nowMs = Date.now()): number {
  const next = new Date(nowMs);
  next.setDate(next.getDate() + 1);
  next.setHours(9, 0, 0, 0);
  return next.getTime();
}

function formatSnoozeUntil(untilMs: number, nowMs = Date.now()): string {
  const target = new Date(untilMs);
  const now = new Date(nowMs);
  const sameDay =
    target.getFullYear() === now.getFullYear() &&
    target.getMonth() === now.getMonth() &&
    target.getDate() === now.getDate();
  if (sameDay) {
    return formatTimestampShort(untilMs);
  }
  const yyyy = String(target.getFullYear()).padStart(4, "0");
  const mm = String(target.getMonth() + 1).padStart(2, "0");
  const dd = String(target.getDate()).padStart(2, "0");
  return `${yyyy}-${mm}-${dd} ${formatTimestampShort(untilMs)}`;
}

function asMessageItem(item: TimelineItem): MessageTimelineItem | undefined {
  return item.kind === "message" ? item : undefined;
}

function asToolItem(item: TimelineItem): ToolTimelineItem | undefined {
  return item.kind === "tool" ? item : undefined;
}

function asNoticeItem(item: TimelineItem): NoticeTimelineItem | undefined {
  return item.kind === "notice" ? item : undefined;
}

function formatRoleLabel(role: MessageTimelineItem["role"]): string {
  if (role === "user") {
    return "You";
  }
  if (role === "assistant") {
    return "Assistant";
  }
  return "System";
}

function toolDetailsLabel(tool: ToolTimelineItem, expanded: boolean): string {
  if (expanded) {
    return "Hide details";
  }
  if (tool.argumentsRedacted && tool.outputPreview) {
    return "Show arguments & output";
  }
  if (tool.argumentsRedacted) {
    return "Show arguments";
  }
  return "Show output";
}

function captureAnchorInViewport(scrollEl: HTMLDivElement): {
  readonly itemId: string | null;
  readonly offsetPx: number;
} {
  const containerRect = scrollEl.getBoundingClientRect();
  if (containerRect.height <= 0) {
    return { itemId: null, offsetPx: 0 };
  }
  const cards = scrollEl.querySelectorAll<HTMLElement>("[data-item-id]");
  for (const card of cards) {
    const rect = card.getBoundingClientRect();
    if (rect.height > 0 && rect.bottom > containerRect.top) {
      return {
        itemId: card.getAttribute("data-item-id"),
        offsetPx: rect.top - containerRect.top,
      };
    }
  }
  return { itemId: null, offsetPx: 0 };
}

function restoreScrollFromState(scrollEl: HTMLDivElement, state: ThreadScrollState): void {
  if (state.stickToBottom) {
    scrollEl.scrollTop = scrollEl.scrollHeight;
    return;
  }
  scrollEl.scrollTop = state.scrollTop;
  if (!state.anchorItemId) {
    return;
  }
  const containerRect = scrollEl.getBoundingClientRect();
  if (containerRect.height <= 0) {
    return;
  }
  const cards = scrollEl.querySelectorAll<HTMLElement>("[data-item-id]");
  for (const card of cards) {
    if (card.getAttribute("data-item-id") === state.anchorItemId) {
      const rect = card.getBoundingClientRect();
      if (rect.height > 0) {
        const currentOffset = rect.top - containerRect.top;
        const drift = currentOffset - state.anchorOffsetPx;
        if (Math.abs(drift) > 1) {
          scrollEl.scrollTop += drift;
        }
      }
      break;
    }
  }
}

async function copyTextWithFallback(text: string): Promise<boolean> {
  if (
    typeof navigator !== "undefined" &&
    navigator.clipboard &&
    typeof navigator.clipboard.writeText === "function"
  ) {
    try {
      await navigator.clipboard.writeText(text);
      return true;
    } catch {
      // Fall through to execCommand fallback below.
    }
  }
  if (typeof document !== "undefined" && typeof document.execCommand === "function") {
    const el = document.createElement("textarea");
    el.value = text;
    el.className = "sr-only";
    el.setAttribute("readonly", "");
    document.body.appendChild(el);
    el.select();
    try {
      return document.execCommand("copy");
    } catch {
      return false;
    } finally {
      el.remove();
    }
  }
  return false;
}

interface AssistantMarkdownProps {
  readonly messageId: string;
  readonly content: string;
  readonly onClick: (ev: MouseEvent) => void;
}

/**
 * Splits streaming assistant Markdown into frozen completed blocks + a live tail
 * block so streaming deltas never disturb selection, code scroll, or button focus
 * in already-completed blocks.
 */
function AssistantMarkdown(props: AssistantMarkdownProps) {
  const blocks = createMemo(() => renderCachedMarkdownBlocks(props.messageId, props.content));

  return (
    <div class="event-body md-prose" onClick={(ev) => props.onClick(ev)}>
      <For each={blocks().completedBlocks} keyed={false}>
        {(blockHtml) => <div class="md-block" innerHTML={blockHtml()} />}
      </For>
      <Show when={blocks().tailBlock}>
        {(tailHtml) => <div class="md-block md-block-tail" innerHTML={tailHtml()} />}
      </Show>
    </div>
  );
}

export function ThreadView(props: ThreadViewProps) {
  const [scrollStateMap, setScrollStateMap] = createSignal<ReadonlyMap<string, ThreadScrollState>>(
    new Map(),
  );
  const [expandedToolIds, setExpandedToolIds] = createSignal<ReadonlySet<string>>(new Set());
  const [collapsedErrorToolIds, setCollapsedErrorToolIds] = createSignal<ReadonlySet<string>>(
    new Set(),
  );
  const [workingElapsedSec, setWorkingElapsedSec] = createSignal<number | null>(null);
  const [clipboardFeedback, setClipboardFeedback] = createSignal<string | null>(null);

  let scrollEl: HTMLDivElement | undefined;
  let moreMenuEl: HTMLDetailsElement | undefined;
  let lastAppliedThreadId: string | null = null;
  let pendingPrepend: PendingPrependAnchor | null = null;
  let workingTimer: ReturnType<typeof setInterval> | undefined;
  let clipboardTimer: ReturnType<typeof setTimeout> | undefined;

  const updateThreadScrollState = (
    threadId: string,
    updater: (prev: ThreadScrollState) => ThreadScrollState,
  ): void => {
    setScrollStateMap((prev) => {
      const next = new Map(prev);
      const current = next.get(threadId) ?? DEFAULT_SCROLL_STATE;
      next.delete(threadId);
      next.set(threadId, updater(current));
      if (next.size > MAX_SAVED_SCROLL_THREADS) {
        const oldest = next.keys().next().value;
        if (oldest !== undefined) {
          next.delete(oldest);
        }
      }
      return next;
    });
  };

  const currentThreadId = createMemo(() => props.thread?.id ?? null);
  const currentScrollState = createMemo<ThreadScrollState>(() => {
    const tid = currentThreadId();
    if (!tid) {
      return DEFAULT_SCROLL_STATE;
    }
    return scrollStateMap().get(tid) ?? DEFAULT_SCROLL_STATE;
  });
  const stickToBottom = createMemo(() => currentScrollState().stickToBottom);
  const mountBudget = createMemo(() => currentScrollState().mountBudget);
  const pinnedFirstItemId = createMemo(() => currentScrollState().pinnedFirstItemId);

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
  const items = createMemo(() =>
    mergeEphemeralDeltas(
      deriveVisibleTimelineItems(props.events, verbosity()),
      props.ephemeralDeltas,
    ),
  );

  const mountedWindow = createMemo(() =>
    sliceTimelineByMountBudget(items(), mountBudget(), pinnedFirstItemId()),
  );

  const showLiveCommandOutput = createMemo(
    () =>
      isActiveTurn() &&
      verbosity() !== "hide_all" &&
      verbosity() !== "zen" &&
      Boolean(props.commandOutput && (props.commandOutput.stdout || props.commandOutput.stderr)),
  );

  const lastAssistantReply = createMemo<string | undefined>(() => {
    const all = items();
    for (let i = all.length - 1; i >= 0; i -= 1) {
      const item = all[i]!;
      if (item.kind === "message" && item.role === "assistant" && item.content.trim().length > 0) {
        return item.content;
      }
    }
    return undefined;
  });

  const visibleThreadNotice = createMemo<ThreadInlineNotice | null>(() => {
    const notice = props.threadNotice;
    if (notice) {
      if (props.approvalRedirectNotice && props.approvalRedirectNotice === notice.text) {
        return null;
      }
      return notice;
    }
    const clip = clipboardFeedback();
    return clip ? { kind: "warn", text: clip } : null;
  });

  // Track content growth (not just array length) so streaming deltas keep tail pinned.
  const tailRevision = createMemo(() => {
    const list = mountedWindow().items;
    const last = list[list.length - 1];
    let lastSig = "";
    if (last) {
      if (last.kind === "message") {
        lastSig = `${last.id}:${last.content.length}`;
      } else if (last.kind === "tool") {
        const argsLen = last.argumentsRedacted?.length ?? 0;
        const outLen = last.outputPreview?.length ?? 0;
        lastSig = `${last.id}:${last.status}:${argsLen}:${outLen}`;
      } else {
        lastSig = `${last.id}:${last.body.length}`;
      }
    }
    const liveLen =
      showLiveCommandOutput() && props.commandOutput
        ? props.commandOutput.stdout.length + props.commandOutput.stderr.length
        : 0;
    const tid = currentThreadId() ?? "";
    return `${tid}|${list.length}|${lastSig}|${liveLen}|${pendingApprovals().length}`;
  });

  const activeTurnStartedAtMs = createMemo<number | null>(() => {
    const turnId = props.thread?.latest_turn_id;
    if (!isActiveTurn() || !turnId) {
      return null;
    }
    for (let i = props.events.length - 1; i >= 0; i -= 1) {
      const ev = props.events[i]!.event;
      if (ev.kind === "turn.started" && ev.turn_id === turnId) {
        return ev.started_at_ms;
      }
    }
    return null;
  });

  // Elapsed time comes from the turn itself, so leaving the thread and returning never resets it.
  createEffect(
    () => activeTurnStartedAtMs(),
    (startedAtMs) => {
      if (workingTimer !== undefined) {
        clearInterval(workingTimer);
        workingTimer = undefined;
      }
      if (startedAtMs === null) {
        setWorkingElapsedSec(null);
        return;
      }
      const tick = (): void => {
        setWorkingElapsedSec(Math.max(0, Math.floor((Date.now() - startedAtMs) / 1000)));
      };
      tick();
      workingTimer = setInterval(tick, 1000);
    },
  );

  onSettled(() => () => {
    if (workingTimer !== undefined) {
      clearInterval(workingTimer);
      workingTimer = undefined;
    }
    if (clipboardTimer !== undefined) {
      clearTimeout(clipboardTimer);
      clipboardTimer = undefined;
    }
  });

  // Unified scroll controller: handles thread switches, server-prepend anchor restoration,
  // and live tail-follow without any post-DOM scroll save race.
  createEffect(
    () => ({
      threadId: currentThreadId(),
      state: currentScrollState(),
      rev: tailRevision(),
      itemCount: items().length,
    }),
    ({ threadId, state, itemCount }) => {
      if (threadId !== lastAppliedThreadId) {
        lastAppliedThreadId = threadId;
        pendingPrepend = null;
        setExpandedToolIds(new Set<string>());
        setCollapsedErrorToolIds(new Set<string>());
        if (threadId === null) {
          scrollEl = undefined;
          return;
        }
        const applyRestore = (): void => {
          if (lastAppliedThreadId !== threadId || !scrollEl) {
            return;
          }
          restoreScrollFromState(scrollEl, state);
        };
        applyRestore();
        queueMicrotask(applyRestore);
        return;
      }

      if (threadId === null || !scrollEl) {
        return;
      }

      // Preserve scroll anchor after server "Load earlier events" prepends older events.
      if (
        pendingPrepend &&
        pendingPrepend.threadId === threadId &&
        itemCount > pendingPrepend.prevItemCount
      ) {
        const anchor = pendingPrepend;
        pendingPrepend = null;
        const delta = scrollEl.scrollHeight - anchor.prevScrollHeight;
        const targetTop = delta > 0 ? anchor.prevScrollTop + delta : anchor.prevScrollTop;
        scrollEl.scrollTop = targetTop;
        const captured = captureAnchorInViewport(scrollEl);
        const firstMountedId = untrack(mountedWindow).items[0]?.id ?? null;
        updateThreadScrollState(threadId, (prev) => ({
          ...prev,
          scrollTop: targetTop,
          stickToBottom: false,
          anchorItemId: captured.itemId,
          anchorOffsetPx: captured.offsetPx,
          pinnedFirstItemId: firstMountedId,
        }));
        return;
      }

      if (state.stickToBottom) {
        scrollEl.scrollTop = scrollEl.scrollHeight;
      }
    },
  );

  const handleScroll = (): void => {
    const tid = currentThreadId();
    if (!scrollEl || !tid) {
      return;
    }
    const distance = scrollEl.scrollHeight - scrollEl.scrollTop - scrollEl.clientHeight;
    const atBottom = distance < TAIL_STICK_THRESHOLD_PX;
    const captured = atBottom ? { itemId: null, offsetPx: 0 } : captureAnchorInViewport(scrollEl);
    const firstMountedId = atBottom ? null : (mountedWindow().items[0]?.id ?? null);
    const currentTop = scrollEl.scrollTop;

    updateThreadScrollState(tid, (prev) => ({
      ...prev,
      scrollTop: currentTop,
      stickToBottom: atBottom,
      anchorItemId: captured.itemId,
      anchorOffsetPx: captured.offsetPx,
      pinnedFirstItemId: atBottom ? null : (prev.pinnedFirstItemId ?? firstMountedId),
    }));
  };

  const isToolExpanded = (tool: ToolTimelineItem): boolean => {
    if (tool.status === "failed" || tool.status === "blocked") {
      return !collapsedErrorToolIds().has(tool.id);
    }
    return expandedToolIds().has(tool.id);
  };

  const toggleToolDisclosure = (tool: ToolTimelineItem): void => {
    if (tool.status === "failed" || tool.status === "blocked") {
      setCollapsedErrorToolIds((prev) => {
        const next = new Set(prev);
        if (next.has(tool.id)) {
          next.delete(tool.id);
        } else {
          next.add(tool.id);
        }
        return next;
      });
      return;
    }
    setExpandedToolIds((prev) => {
      const next = new Set(prev);
      if (next.has(tool.id)) {
        next.delete(tool.id);
      } else {
        next.add(tool.id);
      }
      return next;
    });
  };

  const handleLoadEarlierLocal = (): void => {
    const tid = currentThreadId();
    if (!tid) {
      return;
    }
    const prevHeight = scrollEl?.scrollHeight ?? 0;
    const prevTop = scrollEl?.scrollTop ?? 0;
    const currentWeight = mountedWindow().mountedWeight;
    updateThreadScrollState(tid, (prev) => ({
      ...prev,
      stickToBottom: false,
      mountBudget: Math.max(prev.mountBudget, currentWeight) + BACKFILL_MOUNT_STEP,
      pinnedFirstItemId: null,
    }));
    queueMicrotask(() => {
      if (!scrollEl || currentThreadId() !== tid) {
        return;
      }
      const delta = scrollEl.scrollHeight - prevHeight;
      const targetTop = delta > 0 ? prevTop + delta : prevTop;
      scrollEl.scrollTop = targetTop;
      const captured = captureAnchorInViewport(scrollEl);
      const firstMountedId = mountedWindow().items[0]?.id ?? null;
      updateThreadScrollState(tid, (prev) => ({
        ...prev,
        scrollTop: targetTop,
        stickToBottom: false,
        anchorItemId: captured.itemId,
        anchorOffsetPx: captured.offsetPx,
        pinnedFirstItemId: firstMountedId,
      }));
    });
  };

  const handleLoadEarlierServer = (): void => {
    const tid = currentThreadId();
    if (tid) {
      pendingPrepend = {
        threadId: tid,
        prevItemCount: items().length,
        prevScrollHeight: scrollEl?.scrollHeight ?? 0,
        prevScrollTop: scrollEl?.scrollTop ?? 0,
      };
      const currentWeight = mountedWindow().mountedWeight;
      updateThreadScrollState(tid, (prev) => ({
        ...prev,
        stickToBottom: false,
        mountBudget: Math.max(prev.mountBudget, currentWeight) + SERVER_PAGE_MOUNT_STEP,
        pinnedFirstItemId: null,
      }));
    }
    props.onLoadEarlierEvents?.();
  };

  const showClipboardUnavailable = (): void => {
    setClipboardFeedback("Clipboard unavailable over HTTP — select text and copy manually.");
    if (clipboardTimer !== undefined) {
      clearTimeout(clipboardTimer);
    }
    clipboardTimer = setTimeout(() => {
      clipboardTimer = undefined;
      setClipboardFeedback(null);
    }, 4000);
  };

  const handleMarkdownClick = (ev: MouseEvent): void => {
    const target = ev.target;
    if (!(target instanceof Element)) {
      return;
    }

    const copyBtn = target.closest<HTMLButtonElement>("[data-copy-code]");
    if (copyBtn) {
      const block = copyBtn.closest("[data-md-code-block]");
      const codeText = block?.querySelector("code")?.textContent ?? "";
      if (!codeText) {
        return;
      }
      void copyTextWithFallback(codeText).then((ok) => {
        if (!ok) {
          showClipboardUnavailable();
          return;
        }
        copyBtn.textContent = "Copied";
        copyBtn.dataset.copied = "true";
        setTimeout(() => {
          copyBtn.textContent = "Copy";
          delete copyBtn.dataset.copied;
        }, 1500);
      });
      return;
    }

    const pathBtn = target.closest<HTMLButtonElement>("[data-copy-path]");
    if (pathBtn) {
      const pathValue = pathBtn.dataset.copyPath ?? "";
      if (!pathValue) {
        return;
      }
      void copyTextWithFallback(pathValue).then((ok) => {
        if (!ok) {
          showClipboardUnavailable();
          return;
        }
        const originalLabel = pathBtn.textContent ?? pathValue;
        pathBtn.dataset.copied = "true";
        pathBtn.textContent = "Copied path";
        setTimeout(() => {
          pathBtn.textContent = originalLabel;
          delete pathBtn.dataset.copied;
        }, 1200);
      });
    }
  };

  const jumpToLatest = (): void => {
    const tid = currentThreadId();
    if (!tid) {
      return;
    }
    const targetTop = scrollEl?.scrollHeight ?? 0;
    if (scrollEl) {
      scrollEl.scrollTop = targetTop;
    }
    updateThreadScrollState(tid, (prev) => ({
      ...prev,
      scrollTop: targetTop,
      stickToBottom: true,
      anchorItemId: null,
      anchorOffsetPx: 0,
      pinnedFirstItemId: null,
    }));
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
                <h2 class="pane-title" title={thread().title}>
                  {thread().title}
                </h2>
                <span class={["badge", { "badge-ok": thread().trust_mode === "vault_sandbox" }]}>
                  {thread().trust_mode === "vault_sandbox" ? "Vault Sandbox" : "Native Local"}
                </span>
                <span class="badge mono">{thread().harness}</span>
                <Show when={props.workspace?.branch}>
                  {(branch) => (
                    <span class="text-xs text-muted mono thread-branch" title={branch()}>
                      {branch()}
                    </span>
                  )}
                </Show>
              </div>
              <div class="row-inline thread-header-actions">
                <Show when={props.onOpenInTerminal}>
                  <button
                    type="button"
                    class="btn btn-sm"
                    onClick={() => props.onOpenInTerminal?.()}
                  >
                    Open in terminal
                  </button>
                </Show>
                <Show when={props.onInspectTrust}>
                  <button
                    type="button"
                    class={[
                      "btn",
                      "btn-sm",
                      props.trustStatus?.trusted === false ? "badge-warn" : "",
                    ]}
                    onClick={() => props.onInspectTrust?.()}
                  >
                    {props.trustStatus?.trusted ? "Config trusted" : "Trust config"}
                  </button>
                </Show>
                <Show when={props.onForkThread}>
                  <button
                    type="button"
                    class="btn btn-ghost btn-sm"
                    onClick={() => props.onForkThread?.(undefined)}
                  >
                    Fork
                  </button>
                </Show>
                <Show when={props.onOpenHandoff}>
                  <button
                    type="button"
                    class="btn btn-ghost btn-sm"
                    onClick={() => props.onOpenHandoff?.()}
                  >
                    Handoff
                  </button>
                </Show>
                <Show when={props.onTriage && !thread().archived}>
                  <button
                    type="button"
                    class={["btn", "btn-ghost", "btn-sm", { "btn-active": thread().pinned }]}
                    aria-pressed={thread().pinned ? "true" : "false"}
                    onClick={() => props.onTriage?.({ action: thread().pinned ? "unpin" : "pin" })}
                  >
                    Pin
                  </button>
                </Show>
                <Show
                  when={
                    props.onTriage ||
                    props.onOpenSessionInspector ||
                    props.onOpenGuidanceInspector ||
                    props.onOpenSessionImport ||
                    props.onOpenRestack
                  }
                >
                  <details
                    ref={(el) => {
                      moreMenuEl = el;
                    }}
                    class="thread-more-menu"
                    data-testid="thread-more-menu"
                    onKeyDown={(ev) => {
                      if (ev.key === "Escape" && moreMenuEl?.open) {
                        ev.preventDefault();
                        ev.stopPropagation();
                        moreMenuEl.open = false;
                        moreMenuEl.querySelector("summary")?.focus();
                      }
                    }}
                  >
                    <summary class="btn btn-ghost btn-sm">More</summary>
                    <div class="thread-more-popover" role="menu" aria-label="More thread tools">
                      <Show when={props.onTriage}>
                        {(onTriage) => {
                          const closeAndRun = (op: ThreadTriageAction) => {
                            if (moreMenuEl) {
                              moreMenuEl.open = false;
                              moreMenuEl.querySelector("summary")?.focus();
                            }
                            onTriage()(op);
                          };
                          return (
                            <>
                              <Show when={!thread().archived}>
                                <button
                                  type="button"
                                  role="menuitem"
                                  class="btn btn-ghost btn-sm thread-more-item"
                                  onClick={() =>
                                    closeAndRun({ action: thread().pinned ? "unpin" : "pin" })
                                  }
                                >
                                  {thread().pinned ? "Unpin thread" : "Pin thread"}
                                </button>
                                <Show
                                  when={thread().snoozed}
                                  fallback={
                                    <>
                                      <button
                                        type="button"
                                        role="menuitem"
                                        class="btn btn-ghost btn-sm thread-more-item"
                                        onClick={() =>
                                          closeAndRun({
                                            action: "snooze",
                                            untilMs: Date.now() + SNOOZE_15M_MS,
                                          })
                                        }
                                      >
                                        Snooze 15m
                                      </button>
                                      <button
                                        type="button"
                                        role="menuitem"
                                        class="btn btn-ghost btn-sm thread-more-item"
                                        onClick={() =>
                                          closeAndRun({
                                            action: "snooze",
                                            untilMs: Date.now() + SNOOZE_1H_MS,
                                          })
                                        }
                                      >
                                        Snooze 1h
                                      </button>
                                      <button
                                        type="button"
                                        role="menuitem"
                                        class="btn btn-ghost btn-sm thread-more-item"
                                        onClick={() =>
                                          closeAndRun({
                                            action: "snooze",
                                            untilMs: Date.now() + SNOOZE_4H_MS,
                                          })
                                        }
                                      >
                                        Snooze 4h
                                      </button>
                                      <button
                                        type="button"
                                        role="menuitem"
                                        class="btn btn-ghost btn-sm thread-more-item"
                                        onClick={() =>
                                          closeAndRun({
                                            action: "snooze",
                                            untilMs: snoozeTomorrowMorningMs(),
                                          })
                                        }
                                      >
                                        Snooze until tomorrow
                                      </button>
                                    </>
                                  }
                                >
                                  <button
                                    type="button"
                                    role="menuitem"
                                    class="btn btn-ghost btn-sm thread-more-item"
                                    onClick={() => closeAndRun({ action: "unsnooze" })}
                                  >
                                    Unsnooze thread
                                  </button>
                                </Show>
                                <button
                                  type="button"
                                  role="menuitem"
                                  class="btn btn-ghost btn-sm thread-more-item"
                                  onClick={() =>
                                    closeAndRun({
                                      action: thread().settled ? "unsettle" : "settle",
                                    })
                                  }
                                >
                                  {thread().settled ? "Unsettle thread" : "Settle thread"}
                                </button>
                              </Show>
                              <button
                                type="button"
                                role="menuitem"
                                class="btn btn-ghost btn-sm thread-more-item"
                                onClick={() =>
                                  closeAndRun({
                                    action: thread().archived ? "unarchive" : "archive",
                                  })
                                }
                              >
                                {thread().archived ? "Unarchive thread" : "Archive thread"}
                              </button>
                            </>
                          );
                        }}
                      </Show>
                      <Show
                        when={
                          props.onTriage &&
                          (props.onOpenSessionInspector ||
                            props.onOpenGuidanceInspector ||
                            props.onOpenSessionImport ||
                            props.onOpenRestack)
                        }
                      >
                        <div class="thread-more-divider" role="separator" />
                      </Show>
                      <Show when={props.onOpenSessionInspector}>
                        <button
                          type="button"
                          role="menuitem"
                          class="btn btn-ghost btn-sm thread-more-item"
                          onClick={() => {
                            if (moreMenuEl) {
                              moreMenuEl.open = false;
                              moreMenuEl.querySelector("summary")?.focus();
                            }
                            props.onOpenSessionInspector?.();
                          }}
                        >
                          Thread history &amp; edits
                        </button>
                      </Show>
                      <Show when={props.onOpenGuidanceInspector}>
                        <button
                          type="button"
                          role="menuitem"
                          class="btn btn-ghost btn-sm thread-more-item"
                          onClick={() => {
                            if (moreMenuEl) {
                              moreMenuEl.open = false;
                              moreMenuEl.querySelector("summary")?.focus();
                            }
                            props.onOpenGuidanceInspector?.();
                          }}
                        >
                          Guidance &amp; skills
                        </button>
                      </Show>
                      <Show when={props.onOpenSessionImport}>
                        <button
                          type="button"
                          role="menuitem"
                          class="btn btn-ghost btn-sm thread-more-item"
                          onClick={() => {
                            if (moreMenuEl) {
                              moreMenuEl.open = false;
                              moreMenuEl.querySelector("summary")?.focus();
                            }
                            props.onOpenSessionImport?.();
                          }}
                        >
                          Import / attach CLI session
                        </button>
                      </Show>
                      <Show when={props.onOpenRestack}>
                        <button
                          type="button"
                          role="menuitem"
                          class="btn btn-ghost btn-sm thread-more-item"
                          onClick={() => {
                            if (moreMenuEl) {
                              moreMenuEl.open = false;
                              moreMenuEl.querySelector("summary")?.focus();
                            }
                            props.onOpenRestack?.();
                          }}
                        >
                          Restack commits (Advanced)
                        </button>
                      </Show>
                    </div>
                  </details>
                </Show>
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
              </div>
            </header>

            <Show when={thread().archived}>
              <div class="triage-banner" role="status" data-testid="archived-thread-banner">
                <span>This thread is archived.</span>
                <Show when={props.onTriage}>
                  <button
                    type="button"
                    class="btn btn-sm"
                    onClick={() => {
                      moreMenuEl?.querySelector("summary")?.focus();
                      props.onTriage?.({ action: "unarchive" });
                    }}
                  >
                    Unarchive
                  </button>
                </Show>
              </div>
            </Show>

            <Show when={!thread().archived && thread().snoozed}>
              <div class="triage-banner" role="status" data-testid="snoozed-thread-banner">
                <span>
                  {thread().snoozed_until_ms !== undefined
                    ? `Snoozed until ${formatSnoozeUntil(thread().snoozed_until_ms!)}`
                    : "Snoozed"}
                </span>
                <Show when={props.onTriage}>
                  <button
                    type="button"
                    class="btn btn-sm"
                    onClick={() => {
                      moreMenuEl?.querySelector("summary")?.focus();
                      props.onTriage?.({ action: "unsnooze" });
                    }}
                  >
                    Unsnooze
                  </button>
                </Show>
              </div>
            </Show>

            <Show when={visibleThreadNotice()}>
              {(notice) => (
                <div
                  class={[
                    "composer-notice",
                    {
                      "composer-notice-warn": notice().kind === "warn",
                      "composer-notice-error": notice().kind === "error",
                    },
                  ]}
                  role={notice().kind === "info" ? "status" : "alert"}
                >
                  <span>{notice().text}</span>
                  <Show when={props.threadNotice ? props.onDismissThreadNotice : true}>
                    <button
                      type="button"
                      class="btn btn-ghost btn-sm"
                      onClick={() => {
                        if (props.threadNotice && props.onDismissThreadNotice) {
                          props.onDismissThreadNotice();
                        } else {
                          setClipboardFeedback(null);
                        }
                      }}
                    >
                      Dismiss
                    </button>
                  </Show>
                </div>
              )}
            </Show>

            <div
              ref={(el) => {
                scrollEl = el;
              }}
              class="pane-scroll event-list"
              onScroll={handleScroll}
            >
              <Show when={mountedWindow().hiddenCount > 0}>
                <div class="thread-earlier-bar">
                  <button
                    type="button"
                    class="btn btn-ghost btn-sm"
                    data-testid="load-earlier-local"
                    onClick={handleLoadEarlierLocal}
                  >
                    Load earlier ({mountedWindow().hiddenCount} hidden)
                  </button>
                </div>
              </Show>

              <Show when={mountedWindow().hiddenCount === 0 && props.hasEarlierEvents}>
                <div class="thread-earlier-bar">
                  <button
                    type="button"
                    class="btn btn-ghost btn-sm"
                    disabled={Boolean(props.loadingEarlierEvents)}
                    onClick={handleLoadEarlierServer}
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

              <For each={mountedWindow().items} keyed={(item) => item.id}>
                {(item) => (
                  <>
                    <Show when={asMessageItem(item())}>
                      {(msg) => (
                        <article
                          class={["event-card", { "event-user": msg().role === "user" }]}
                          data-item-id={msg().id}
                          data-item-kind="message"
                          data-role={msg().role}
                        >
                          <div class="event-header" title={`Turn ${msg().turnId}`}>
                            <span class="event-role-label">{formatRoleLabel(msg().role)}</span>
                            <div class="event-meta-group">
                              <Show when={msg().role === "assistant" && props.onForkThread}>
                                <button
                                  type="button"
                                  class="btn btn-ghost btn-sm turn-action-btn"
                                  aria-label={`Fork from turn ${msg().turnId}`}
                                  onClick={() => props.onForkThread?.(msg().turnId)}
                                >
                                  Fork
                                </button>
                              </Show>
                              <Show when={msg().role === "assistant" && props.onRequestRevert}>
                                <button
                                  type="button"
                                  class="btn btn-ghost btn-sm turn-action-btn"
                                  aria-label={`Revert to turn ${msg().turnId}`}
                                  onClick={() => props.onRequestRevert?.(msg().turnId)}
                                >
                                  Revert
                                </button>
                              </Show>
                              <Show when={formatTimestampShort(msg().createdAtMs)}>
                                {(ts) => <span class="event-time">{ts()}</span>}
                              </Show>
                            </div>
                          </div>
                          <Show
                            when={msg().role === "assistant"}
                            fallback={<p class="event-body">{msg().content}</p>}
                          >
                            <AssistantMarkdown
                              messageId={msg().id}
                              content={msg().content}
                              onClick={handleMarkdownClick}
                            />
                          </Show>
                        </article>
                      )}
                    </Show>

                    <Show when={asToolItem(item())}>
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
                          data-item-id={tool().id}
                          data-item-kind="tool"
                          data-tool-status={tool().status}
                        >
                          <div class="event-header">
                            <span class="tool-name-label" title={tool().toolName}>
                              {tool().toolName}
                            </span>
                            <div class="event-meta-group">
                              <Show when={tool().durationMs !== undefined}>
                                <span class="tool-duration" data-testid="tool-duration">
                                  {formatDurationMs(tool().durationMs!)}
                                </span>
                              </Show>
                              <span
                                class={[
                                  "badge",
                                  {
                                    "badge-accent": tool().status === "running",
                                    "badge-danger":
                                      tool().status === "failed" || tool().status === "blocked",
                                  },
                                ]}
                              >
                                {tool().status}
                              </span>
                            </div>
                          </div>
                          <p class="event-body">{tool().summary}</p>
                          <Show when={tool().argumentsRedacted || tool().outputPreview}>
                            <div class="tool-disclosure">
                              <button
                                type="button"
                                class="tool-disclosure-toggle"
                                aria-expanded={isToolExpanded(tool()) ? "true" : "false"}
                                onClick={() => toggleToolDisclosure(tool())}
                              >
                                {toolDetailsLabel(tool(), isToolExpanded(tool()))}
                              </button>
                              <Show when={isToolExpanded(tool())}>
                                <div class="tool-disclosure-body">
                                  <Show when={tool().argumentsRedacted}>
                                    {(args) => (
                                      <div>
                                        <div class="tool-section-label">Arguments</div>
                                        <pre class="event-output" data-testid="tool-args">
                                          {args()}
                                        </pre>
                                      </div>
                                    )}
                                  </Show>
                                  <Show when={tool().outputPreview}>
                                    {(out) => (
                                      <div>
                                        <div class="tool-section-label">Output</div>
                                        <pre class="event-output" data-testid="tool-output">
                                          {out()}
                                        </pre>
                                      </div>
                                    )}
                                  </Show>
                                </div>
                              </Show>
                            </div>
                          </Show>
                        </article>
                      )}
                    </Show>

                    <Show when={asNoticeItem(item())}>
                      {(notice) => (
                        <article
                          class={["event-card", { "event-error": notice().tone === "danger" }]}
                          data-item-id={notice().id}
                          data-item-kind="notice"
                        >
                          <div class="event-header" title={notice().detail}>
                            <span>{notice().label}</span>
                            <div class="event-meta-group">
                              <Show when={notice().meta}>
                                {(meta) => (
                                  <span class="event-id-subtle" title={meta()}>
                                    {meta()}
                                  </span>
                                )}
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

              <Show when={isActiveTurn()}>
                <div class="thread-working-indicator" role="status" data-testid="working-indicator">
                  <Show when={workingElapsedSec() !== null} fallback={<span>Working</span>}>
                    <span>Working ·</span>
                    <span class="thread-working-elapsed">{workingElapsedSec()}s</span>
                  </Show>
                </div>
              </Show>

              <Show when={showLiveCommandOutput()}>
                <div class="event-card event-tool" aria-label="Live command output">
                  <div class="event-header" title={`Turn ${props.commandOutput?.turnId ?? ""}`}>
                    <span>Live command output</span>
                  </div>
                  <pre class="event-output">
                    {(props.commandOutput?.stdout ?? "") + (props.commandOutput?.stderr ?? "")}
                  </pre>
                </div>
              </Show>

              <For each={pendingApprovals()} keyed={(approval) => approval.id}>
                {(approval) => (
                  <ApprovalCard
                    approval={approval()}
                    busy={Boolean(props.approvalBusyById?.[approval().id])}
                    error={props.approvalErrorById?.[approval().id] ?? props.approvalError}
                    onResolve={props.onResolveApproval}
                  />
                )}
              </For>

              <Show when={!stickToBottom() && mountedWindow().items.length > 0}>
                <div class="thread-tail-bar">
                  <button type="button" class="btn btn-sm thread-tail-btn" onClick={jumpToLatest}>
                    Jump to latest
                  </button>
                </div>
              </Show>
            </div>

            <ThreadComposer
              threadId={thread().id}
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
              sending={props.sending}
              disabled={props.composerDisabled}
              lastAssistantReply={lastAssistantReply()}
              availablePaths={props.availablePaths}
              onOpenHotkeys={props.onOpenHotkeys}
              onRunShell={props.onRunShell}
              harnesses={props.harnesses}
              selectedHarnessId={props.selectedHarnessId}
              selectedModel={props.selectedModel}
              onSelectHarness={props.onSelectHarness}
              onSelectModel={props.onSelectModel}
              onSetInteractionMode={props.onSetInteractionMode}
              onOpenHandoff={props.onOpenHandoff}
              pendingCommentCount={props.pendingCommentCount}
              onInsertReviewComments={props.onInsertReviewComments}
            />
          </>
        )}
      </Show>
    </section>
  );
}
