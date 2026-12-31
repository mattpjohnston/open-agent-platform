import { For, Show, createEffect, createMemo, createSignal, onSettled, untrack } from "solid-js";
import type { HarnessDescriptor, InteractionMode, QueuedTurn } from "../generated/protocol";
import type { ThreadDraft } from "../runtime/drafts";
import {
  WORKFLOW_DEFINITIONS,
  matchSlashEntries,
  type SlashMenuEntry,
  type WorkflowDefinition,
} from "../runtime/workflows";
import { HarnessPicker } from "./HarnessPicker";

export interface ThreadComposerProps {
  readonly threadId?: string;
  readonly interactionMode: InteractionMode;
  readonly isActiveTurn: boolean;
  readonly queue: readonly QueuedTurn[];
  readonly draft: ThreadDraft;
  readonly approvalRedirectNotice: string | null;
  readonly onDismissRedirectNotice: () => void;
  readonly onDraftChange: (partial: Partial<ThreadDraft>) => void;
  readonly onSend: () => boolean | void | Promise<boolean | void>;
  readonly onInterrupt: () => void;
  readonly onToggleMode: () => void;
  readonly onEditQueued: (
    queueItemId: string,
    prompt: string,
  ) => boolean | void | Promise<boolean | void>;
  readonly onPromoteQueued: (
    queueItemId: string,
    prompt: string,
  ) => boolean | void | Promise<boolean | void>;
  readonly onRemoveQueued: (queueItemId: string) => void;
  readonly sending?: boolean;
  readonly disabled?: boolean;
  readonly lastAssistantReply?: string;
  readonly availablePaths?: readonly string[];
  readonly onOpenHotkeys?: () => void;
  readonly onRunShell?: (command: string, attachToContext: boolean) => void;
  readonly harnesses?: readonly HarnessDescriptor[];
  readonly selectedHarnessId?: string;
  readonly selectedModel?: string;
  readonly onSelectHarness?: (harness: HarnessDescriptor) => void;
  readonly onSelectModel?: (model: string) => void;
  readonly onSetInteractionMode?: (mode: InteractionMode) => void;
  readonly onOpenHandoff?: () => void;
  readonly pendingCommentCount?: number;
  readonly onInsertReviewComments?: () => void;
}

interface ShellCommandSpec {
  readonly command: string;
  readonly attachToContext: boolean;
}

interface MentionToken {
  readonly start: number;
  readonly end: number;
  readonly query: string;
}

interface ComposerNotice {
  readonly kind: "info" | "warn";
  readonly text: string;
}

interface QueueEditState {
  readonly id: string;
  readonly text: string;
}

const SYNC_SUBMIT_LOCK_MS = 400;
const MAX_MENTION_RESULTS = 8;
let composerInstanceCounter = 0;

function isPromiseLike(value: unknown): value is PromiseLike<boolean | void> {
  return (
    typeof value === "object" &&
    value !== null &&
    "then" in value &&
    typeof (value as { then?: unknown }).then === "function"
  );
}

function parseShellPrefix(text: string): ShellCommandSpec | null {
  const trimmed = text.trim();
  if (trimmed.startsWith("!!")) {
    return { command: trimmed.slice(2).trim(), attachToContext: false };
  }
  if (trimmed.startsWith("!")) {
    return { command: trimmed.slice(1).trim(), attachToContext: true };
  }
  return null;
}

function findActiveMention(text: string, cursor: number): MentionToken | null {
  const clamped = Math.max(0, Math.min(cursor, text.length));
  const prefix = text.slice(0, clamped);
  const match = /(?:^|\s)@([^\s@]*)$/.exec(prefix);
  if (!match) {
    return null;
  }
  const query = match[1] ?? "";
  const atIndex = clamped - query.length - 1;
  return { start: atIndex, end: clamped, query };
}

function scoreFuzzyPath(path: string, queryLower: string): number {
  if (!queryLower) {
    return 1;
  }
  const pathLower = path.toLowerCase();
  const baseStart = pathLower.lastIndexOf("/") + 1;
  const baseLower = pathLower.slice(baseStart);

  if (baseLower === queryLower) {
    return 10_000;
  }
  if (baseLower.startsWith(queryLower)) {
    return 8_000 - baseLower.length;
  }
  const baseIdx = baseLower.indexOf(queryLower);
  if (baseIdx !== -1) {
    return 6_000 - baseIdx * 10 - pathLower.length;
  }
  const fullIdx = pathLower.indexOf(queryLower);
  if (fullIdx !== -1) {
    return 4_000 - fullIdx * 5 - pathLower.length;
  }

  let qi = 0;
  let firstHit = -1;
  let lastHit = -1;
  for (let i = 0; i < pathLower.length && qi < queryLower.length; i += 1) {
    if (pathLower[i] === queryLower[qi]) {
      if (firstHit === -1) {
        firstHit = i;
      }
      lastHit = i;
      qi += 1;
    }
  }
  if (qi < queryLower.length) {
    return 0;
  }
  const span = Math.max(1, lastHit - firstHit + 1);
  return 2_000 - span * 8 - pathLower.length;
}

function fuzzyMatchPaths(paths: readonly string[], query: string): readonly string[] {
  if (paths.length === 0) {
    return [];
  }
  const q = query.trim().toLowerCase();
  if (!q) {
    return paths.slice(0, MAX_MENTION_RESULTS);
  }
  const scored: Array<{ readonly path: string; readonly score: number }> = [];
  for (const path of paths) {
    const score = scoreFuzzyPath(path, q);
    if (score > 0) {
      scored.push({ path, score });
    }
  }
  scored.sort((a, b) => {
    if (b.score !== a.score) {
      return b.score - a.score;
    }
    if (a.path.length !== b.path.length) {
      return a.path.length - b.path.length;
    }
    return a.path.localeCompare(b.path);
  });
  return scored.slice(0, MAX_MENTION_RESULTS).map((entry) => entry.path);
}

async function copyToClipboard(text: string): Promise<boolean> {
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

export function ThreadComposer(props: ThreadComposerProps) {
  composerInstanceCounter += 1;
  const mentionListId = `composer-mentions-${composerInstanceCounter}`;

  const [escArmed, setEscArmed] = createSignal(false);
  const [hotkeysOpen, setHotkeysOpen] = createSignal(false);
  const [mentionIndex, setMentionIndex] = createSignal(0);
  const [slashIndex, setSlashIndex] = createSignal(0);
  const [dismissedSlash, setDismissedSlash] = createSignal<string | null>(null);
  const [previewWorkflow, setPreviewWorkflow] = createSignal<WorkflowDefinition | null>(null);

  // Key all transient composer state by threadId so switching threads never leaks locks or edits.
  const [submittingByThread, setSubmittingByThread] = createSignal<
    Readonly<Record<string, boolean>>
  >({});
  const [noticeByThread, setNoticeByThread] = createSignal<
    Readonly<Record<string, ComposerNotice | undefined>>
  >({});
  const [editingQueueByThread, setEditingQueueByThread] = createSignal<
    Readonly<Record<string, QueueEditState | undefined>>
  >({});
  const [cursorPosByThread, setCursorPosByThread] = createSignal<
    Readonly<Record<string, number | undefined>>
  >({});
  const [dismissedMentionByThread, setDismissedMentionByThread] = createSignal<
    Readonly<Record<string, string | undefined>>
  >({});

  let textareaEl: HTMLTextAreaElement | undefined;
  let lastEscAt: number | null = null;
  let escResetTimer: ReturnType<typeof setTimeout> | undefined;
  const syncLockTimersByThread = new Map<string, ReturnType<typeof setTimeout>>();
  const awaitingPromiseByThread = new Set<string>();

  const threadKey = createMemo(() => props.threadId ?? "__default__");
  const localSubmitting = createMemo(() => Boolean(submittingByThread()[threadKey()]));
  const isSending = createMemo(() => Boolean(props.sending) || localSubmitting());
  const composerNotice = createMemo(() => noticeByThread()[threadKey()] ?? null);
  const activeQueueEdit = createMemo(() => editingQueueByThread()[threadKey()] ?? null);
  const editingQueueId = createMemo(() => activeQueueEdit()?.id ?? null);
  const editingQueueText = createMemo(() => activeQueueEdit()?.text ?? "");
  const shellSpec = createMemo(() => parseShellPrefix(props.draft.text));

  const setThreadSubmitting = (tid: string, active: boolean): void => {
    setSubmittingByThread((prev) => {
      if (Boolean(prev[tid]) === active) {
        return prev;
      }
      const next = { ...prev };
      if (active) {
        next[tid] = true;
      } else {
        delete next[tid];
      }
      return next;
    });
  };

  const setThreadNotice = (tid: string, notice: ComposerNotice | null): void => {
    setNoticeByThread((prev) => {
      const next = { ...prev };
      if (notice) {
        next[tid] = notice;
      } else {
        delete next[tid];
      }
      return next;
    });
  };

  const setThreadQueueEdit = (tid: string, edit: QueueEditState | null): void => {
    setEditingQueueByThread((prev) => {
      const next = { ...prev };
      if (edit) {
        next[tid] = edit;
      } else {
        delete next[tid];
      }
      return next;
    });
  };

  const setThreadCursorPos = (tid: string, pos: number): void => {
    setCursorPosByThread((prev) => ({ ...prev, [tid]: pos }));
  };

  const setThreadDismissedMention = (tid: string, key: string | null): void => {
    setDismissedMentionByThread((prev) => {
      const next = { ...prev };
      if (key) {
        next[tid] = key;
      } else {
        delete next[tid];
      }
      return next;
    });
  };

  const activeMention = createMemo<MentionToken | null>(() => {
    const paths = props.availablePaths;
    if (!paths || paths.length === 0) {
      return null;
    }
    const text = props.draft.text;
    const pos = cursorPosByThread()[threadKey()] ?? text.length;
    return findActiveMention(text, pos);
  });

  const mentionKey = createMemo(() => {
    const token = activeMention();
    return token ? `${token.start}:${token.query}` : null;
  });

  const mentionMatches = createMemo<readonly string[]>(() => {
    const token = activeMention();
    if (!token || !props.availablePaths || props.availablePaths.length === 0) {
      return [];
    }
    if (dismissedMentionByThread()[threadKey()] === mentionKey()) {
      return [];
    }
    return fuzzyMatchPaths(props.availablePaths, token.query);
  });

  const mentionMenuOpen = createMemo(() => mentionMatches().length > 0);
  const slashMatches = createMemo<readonly SlashMenuEntry[]>(() => {
    const text = props.draft.text;
    if (dismissedSlash() === text) {
      return [];
    }
    return matchSlashEntries(text);
  });
  const slashMenuOpen = createMemo(() => !mentionMenuOpen() && slashMatches().length > 0);

  const disarmEsc = (): void => {
    lastEscAt = null;
    if (escResetTimer !== undefined) {
      clearTimeout(escResetTimer);
      escResetTimer = undefined;
    }
    setEscArmed(false);
  };

  // Disarm pending double-Esc, reset mention highlight, and restore saved caret without stealing focus.
  createEffect(
    () => threadKey(),
    (tid) => {
      disarmEsc();
      setMentionIndex(0);
      setSlashIndex(0);
      setDismissedSlash(null);
      setPreviewWorkflow(null);
      queueMicrotask(() => {
        if (!textareaEl || untrack(threadKey) !== tid) {
          return;
        }
        const savedPos = untrack(cursorPosByThread)[tid];
        const targetPos =
          savedPos === undefined
            ? textareaEl.value.length
            : Math.max(0, Math.min(savedPos, textareaEl.value.length));
        textareaEl.setSelectionRange(targetPos, targetPos);
      });
    },
  );

  createEffect(
    () => mentionMatches().length,
    (len) => {
      if (len === 0 || untrack(mentionIndex) >= len) {
        setMentionIndex(0);
      }
    },
  );

  createEffect(
    () => slashMatches().length,
    (len) => {
      if (len === 0 || untrack(slashIndex) >= len) {
        setSlashIndex(0);
      }
    },
  );

  // Release sync submit lock for active thread when draft text or redirect notice changes.
  createEffect(
    () => ({
      tid: threadKey(),
      text: props.draft.text,
      notice: props.approvalRedirectNotice,
    }),
    ({ tid }) => {
      if (!awaitingPromiseByThread.has(tid) && untrack(submittingByThread)[tid]) {
        const timer = syncLockTimersByThread.get(tid);
        if (timer !== undefined) {
          clearTimeout(timer);
          syncLockTimersByThread.delete(tid);
        }
        setThreadSubmitting(tid, false);
      }
    },
  );

  onSettled(() => () => {
    if (escResetTimer !== undefined) {
      clearTimeout(escResetTimer);
      escResetTimer = undefined;
    }
    for (const timer of syncLockTimersByThread.values()) {
      clearTimeout(timer);
    }
    syncLockTimersByThread.clear();
  });

  const applyMentionSelection = (selectedPath: string): void => {
    const token = activeMention();
    if (!token) {
      return;
    }
    const tid = threadKey();
    const text = props.draft.text;
    const replacement = `@${selectedPath} `;
    const nextText = text.slice(0, token.start) + replacement + text.slice(token.end);
    const nextCursor = token.start + replacement.length;
    props.onDraftChange({ text: nextText });
    setThreadCursorPos(tid, nextCursor);
    setThreadDismissedMention(tid, null);
    setMentionIndex(0);
    queueMicrotask(() => {
      if (textareaEl) {
        textareaEl.focus();
        textareaEl.setSelectionRange(nextCursor, nextCursor);
      }
    });
  };

  const selectWorkflow = (workflow: WorkflowDefinition): void => {
    setDismissedSlash(null);
    if (workflow.opensHandoffModal) {
      setPreviewWorkflow(null);
      if (props.draft.text.trim().toLowerCase() === workflow.slashCommand) {
        props.onDraftChange({ text: "" });
      }
      props.onOpenHandoff?.();
      return;
    }
    setPreviewWorkflow(workflow);
  };

  const applyPreviewWorkflow = (workflow: WorkflowDefinition): void => {
    const existing = props.draft.text.trim();
    const isOnlySlash = existing.startsWith("/") && !/\s/.test(existing);
    const nextText =
      !existing || isOnlySlash ? workflow.template : `${workflow.template}${existing}`;
    props.onDraftChange({ text: nextText, interactionMode: workflow.mode });
    if (props.onSetInteractionMode && props.interactionMode !== workflow.mode) {
      props.onSetInteractionMode(workflow.mode);
    } else if (!props.onSetInteractionMode && props.interactionMode !== workflow.mode) {
      props.onToggleMode();
    }
    setPreviewWorkflow(null);
    setThreadCursorPos(threadKey(), nextText.length);
    queueMicrotask(() => {
      if (textareaEl) {
        textareaEl.focus();
        textareaEl.setSelectionRange(nextText.length, nextText.length);
      }
    });
  };

  const applySlashEntry = (entry: SlashMenuEntry): void => {
    if (entry.workflow) {
      selectWorkflow(entry.workflow);
      return;
    }
    const tid = threadKey();
    if (entry.builtIn === "copy") {
      if (props.lastAssistantReply) {
        props.onDraftChange({ text: "" });
        void copyToClipboard(props.lastAssistantReply).then((ok) => {
          setThreadNotice(tid, {
            kind: ok ? "info" : "warn",
            text: ok
              ? "Copied last assistant reply to clipboard."
              : "Clipboard unavailable over HTTP — select the reply and copy manually.",
          });
        });
      } else {
        setThreadNotice(tid, { kind: "warn", text: "No assistant reply to copy yet." });
      }
      return;
    }
    if (entry.builtIn === "hotkeys") {
      props.onDraftChange({ text: "" });
      setThreadNotice(tid, null);
      if (props.onOpenHotkeys) {
        props.onOpenHotkeys();
      } else {
        setHotkeysOpen((open) => !open);
      }
    }
  };

  const handleSubmit = (): void => {
    const tid = threadKey();
    if (props.disabled || isSending()) {
      return;
    }
    const raw = props.draft.text;
    const trimmed = raw.trim();
    if (!trimmed) {
      return;
    }

    if (trimmed === "/copy") {
      if (props.lastAssistantReply) {
        props.onDraftChange({ text: "" });
        void copyToClipboard(props.lastAssistantReply).then((ok) => {
          setThreadNotice(tid, {
            kind: ok ? "info" : "warn",
            text: ok
              ? "Copied last assistant reply to clipboard."
              : "Clipboard unavailable over HTTP — select the reply and copy manually.",
          });
        });
      } else {
        setThreadNotice(tid, { kind: "warn", text: "No assistant reply to copy yet." });
      }
      return;
    }

    if (trimmed === "/hotkeys") {
      props.onDraftChange({ text: "" });
      setThreadNotice(tid, null);
      if (props.onOpenHotkeys) {
        props.onOpenHotkeys();
      } else {
        setHotkeysOpen((open) => !open);
      }
      return;
    }

    if (trimmed === "/handoff") {
      props.onDraftChange({ text: "" });
      props.onOpenHandoff?.();
      return;
    }

    const shell = parseShellPrefix(raw);
    if (shell !== null) {
      if (!shell.command) {
        setThreadNotice(tid, { kind: "warn", text: "Enter a shell command after ! or !!" });
        return;
      }
      if (props.onRunShell) {
        props.onDraftChange({ text: "" });
        setThreadNotice(tid, null);
        props.onRunShell(shell.command, shell.attachToContext);
      } else {
        setThreadNotice(tid, {
          kind: "warn",
          text: "Workspace terminal dispatch is not wired in this view.",
        });
      }
      return;
    }

    setThreadNotice(tid, null);
    setThreadSubmitting(tid, true);
    const oldTimer = syncLockTimersByThread.get(tid);
    if (oldTimer !== undefined) {
      clearTimeout(oldTimer);
      syncLockTimersByThread.delete(tid);
    }

    try {
      const result: unknown = props.onSend();
      if (isPromiseLike(result)) {
        awaitingPromiseByThread.add(tid);
        void Promise.resolve(result)
          .catch((err: unknown) => {
            setThreadNotice(tid, {
              kind: "warn",
              text: err instanceof Error ? err.message : "Failed to send prompt.",
            });
          })
          .finally(() => {
            awaitingPromiseByThread.delete(tid);
            setThreadSubmitting(tid, false);
          });
      } else {
        const timer = setTimeout(() => {
          syncLockTimersByThread.delete(tid);
          setThreadSubmitting(tid, false);
        }, SYNC_SUBMIT_LOCK_MS);
        syncLockTimersByThread.set(tid, timer);
      }
    } catch (err: unknown) {
      awaitingPromiseByThread.delete(tid);
      setThreadSubmitting(tid, false);
      setThreadNotice(tid, {
        kind: "warn",
        text: err instanceof Error ? err.message : "Failed to send prompt.",
      });
    }
  };

  const closeQueueEditIfStillActive = (tid: string, queueItemId: string): void => {
    const current = editingQueueByThread()[tid];
    if (current && current.id === queueItemId) {
      setThreadQueueEdit(tid, null);
    }
  };

  const commitQueueEdit = (queueItemId: string): void => {
    const tid = threadKey();
    const nextPrompt = editingQueueText().trim();
    if (!nextPrompt) {
      return;
    }
    try {
      const result: unknown = props.onEditQueued(queueItemId, nextPrompt);
      if (isPromiseLike(result)) {
        void Promise.resolve(result)
          .then((ok) => {
            if (ok === false) {
              setThreadNotice(tid, { kind: "warn", text: "Failed to save queued prompt." });
              return;
            }
            closeQueueEditIfStillActive(tid, queueItemId);
          })
          .catch((err: unknown) => {
            setThreadNotice(tid, {
              kind: "warn",
              text: err instanceof Error ? err.message : "Failed to save queued prompt.",
            });
          });
      } else if (result !== false) {
        closeQueueEditIfStillActive(tid, queueItemId);
      }
    } catch (err: unknown) {
      setThreadNotice(tid, {
        kind: "warn",
        text: err instanceof Error ? err.message : "Failed to save queued prompt.",
      });
    }
  };

  const promoteQueueChip = (chip: QueuedTurn): void => {
    const tid = threadKey();
    const isEditing = editingQueueId() === chip.queue_item_id;
    const promptToSend = isEditing ? editingQueueText().trim() : chip.prompt;
    if (!promptToSend) {
      return;
    }
    try {
      const result: unknown = props.onPromoteQueued(chip.queue_item_id, promptToSend);
      if (isPromiseLike(result)) {
        void Promise.resolve(result)
          .then((ok) => {
            if (ok === false) {
              setThreadNotice(tid, { kind: "warn", text: "Failed to steer queued prompt." });
              return;
            }
            if (isEditing) {
              closeQueueEditIfStillActive(tid, chip.queue_item_id);
            }
          })
          .catch((err: unknown) => {
            setThreadNotice(tid, {
              kind: "warn",
              text: err instanceof Error ? err.message : "Failed to steer queued prompt.",
            });
          });
      } else if (isEditing && result !== false) {
        closeQueueEditIfStillActive(tid, chip.queue_item_id);
      }
    } catch (err: unknown) {
      setThreadNotice(tid, {
        kind: "warn",
        text: err instanceof Error ? err.message : "Failed to steer queued prompt.",
      });
    }
  };

  const handleKeyDown = (ev: KeyboardEvent): void => {
    if (ev.isComposing || ev.keyCode === 229) {
      return;
    }

    // Non-trapping Alt+M toggles Build/Plan mode; Tab and Shift+Tab navigate normally.
    if (
      ev.altKey &&
      !ev.ctrlKey &&
      !ev.metaKey &&
      !ev.repeat &&
      (ev.key.toLowerCase() === "m" || ev.code === "KeyM")
    ) {
      ev.preventDefault();
      props.onToggleMode();
      return;
    }

    // @file suggestion menu keyboard navigation (never traps Shift+Tab).
    if (mentionMenuOpen()) {
      const list = mentionMatches();
      if (ev.key === "ArrowDown") {
        ev.preventDefault();
        setMentionIndex((idx) => (idx + 1) % list.length);
        return;
      }
      if (ev.key === "ArrowUp") {
        ev.preventDefault();
        setMentionIndex((idx) => (idx - 1 + list.length) % list.length);
        return;
      }
      if ((ev.key === "Enter" || ev.key === "Tab") && !ev.shiftKey) {
        ev.preventDefault();
        const chosen = list[mentionIndex()];
        if (chosen) {
          applyMentionSelection(chosen);
        }
        return;
      }
      if (ev.key === "Escape") {
        ev.preventDefault();
        setThreadDismissedMention(threadKey(), mentionKey());
        return;
      }
    }

    if (slashMenuOpen()) {
      const list = slashMatches();
      if (ev.key === "ArrowDown") {
        ev.preventDefault();
        setSlashIndex((idx) => (idx + 1) % list.length);
        return;
      }
      if (ev.key === "ArrowUp") {
        ev.preventDefault();
        setSlashIndex((idx) => (idx - 1 + list.length) % list.length);
        return;
      }
      if (ev.key === "Tab" && !ev.shiftKey) {
        ev.preventDefault();
        const chosen = list[slashIndex()];
        if (chosen) {
          applySlashEntry(chosen);
        }
        return;
      }
      if (ev.key === "Enter" && !ev.shiftKey) {
        const chosen = list[slashIndex()];
        if (chosen?.workflow) {
          ev.preventDefault();
          applySlashEntry(chosen);
          return;
        }
      }
      if (ev.key === "Escape") {
        ev.preventDefault();
        setDismissedSlash(props.draft.text);
        return;
      }
    }

    if (ev.key === "Escape" && previewWorkflow()) {
      ev.preventDefault();
      setPreviewWorkflow(null);
      return;
    }

    if (ev.key === "Escape" && hotkeysOpen()) {
      ev.preventDefault();
      setHotkeysOpen(false);
      return;
    }

    if (ev.key === "Escape" && props.isActiveTurn) {
      if (ev.repeat) {
        return;
      }
      const now = Date.now();
      if (lastEscAt !== null && now - lastEscAt <= 600) {
        ev.preventDefault();
        disarmEsc();
        props.onInterrupt();
      } else {
        lastEscAt = now;
        setEscArmed(true);
        if (escResetTimer !== undefined) {
          clearTimeout(escResetTimer);
        }
        escResetTimer = setTimeout(disarmEsc, 600);
      }
      return;
    }

    if (ev.key === "Enter" && !ev.shiftKey) {
      ev.preventDefault();
      if (ev.repeat) {
        return;
      }
      handleSubmit();
    }
  };

  const modeAriaLabel = createMemo(() =>
    props.interactionMode === "plan"
      ? "Mode: Plan — switch to Build (Alt+M)"
      : "Mode: Build — switch to Plan (Alt+M)",
  );

  const primaryButtonLabel = createMemo(() => {
    if (isSending()) {
      return "Sending...";
    }
    if (shellSpec() !== null) {
      return "Run in terminal";
    }
    if (props.isActiveTurn) {
      return props.draft.delivery === "steer" ? "Steer" : "Queue";
    }
    return "Send";
  });

  const activeDescendantId = createMemo(() =>
    mentionMenuOpen() ? `${mentionListId}-opt-${mentionIndex()}` : undefined,
  );

  return (
    <>
      <Show when={props.queue.length > 0}>
        <div class="queue-strip" aria-label="Queued follow-ups">
          <For each={props.queue} keyed={(chip) => chip.queue_item_id}>
            {(chip) => (
              <div class="queue-chip" data-queue-id={chip().queue_item_id}>
                <span class="badge">{chip().state}</span>
                <Show
                  when={editingQueueId() === chip().queue_item_id}
                  fallback={
                    <span class="queue-chip-prompt" title={chip().prompt}>
                      {chip().prompt}
                    </span>
                  }
                >
                  <input
                    type="text"
                    class="thread-text-input"
                    aria-label="Edit queued prompt"
                    value={editingQueueText()}
                    onInput={(ev) =>
                      setThreadQueueEdit(threadKey(), {
                        id: chip().queue_item_id,
                        text: ev.currentTarget.value,
                      })
                    }
                    onKeyDown={(ev) => {
                      if (ev.isComposing || ev.keyCode === 229) {
                        return;
                      }
                      if (ev.key === "Enter") {
                        ev.preventDefault();
                        if (!ev.repeat) {
                          commitQueueEdit(chip().queue_item_id);
                        }
                      } else if (ev.key === "Escape") {
                        ev.preventDefault();
                        setThreadQueueEdit(threadKey(), null);
                      }
                    }}
                  />
                </Show>
                <div class="queue-chip-actions">
                  <button
                    type="button"
                    class="btn btn-ghost btn-sm"
                    onClick={() => {
                      if (editingQueueId() === chip().queue_item_id) {
                        commitQueueEdit(chip().queue_item_id);
                      } else {
                        setThreadQueueEdit(threadKey(), {
                          id: chip().queue_item_id,
                          text: chip().prompt,
                        });
                      }
                    }}
                  >
                    {editingQueueId() === chip().queue_item_id ? "Save" : "Edit"}
                  </button>
                  <button
                    type="button"
                    class="btn btn-ghost btn-sm"
                    onClick={() => promoteQueueChip(chip())}
                  >
                    Steer now
                  </button>
                  <button
                    type="button"
                    class="btn btn-ghost btn-sm"
                    aria-label="Remove queued turn"
                    onClick={() => props.onRemoveQueued(chip().queue_item_id)}
                  >
                    ×
                  </button>
                </div>
              </div>
            )}
          </For>
        </div>
      </Show>

      <div class="composer-shell">
        <Show when={props.approvalRedirectNotice}>
          {(notice) => (
            <div class="redirect-notice" role="alert">
              <span>{notice()}</span>
              <button
                type="button"
                class="btn btn-ghost btn-sm"
                onClick={() => props.onDismissRedirectNotice()}
              >
                Dismiss
              </button>
            </div>
          )}
        </Show>

        <Show when={composerNotice()}>
          {(notice) => (
            <div
              class={["composer-notice", { "composer-notice-warn": notice().kind === "warn" }]}
              role="status"
            >
              <span>{notice().text}</span>
              <button
                type="button"
                class="btn btn-ghost btn-sm"
                onClick={() => setThreadNotice(threadKey(), null)}
              >
                Dismiss
              </button>
            </div>
          )}
        </Show>

        <Show when={hotkeysOpen()}>
          <div class="composer-hotkeys-card" role="region" aria-label="Keyboard shortcuts">
            <div class="event-header">
              <strong>Shortcuts</strong>
              <button
                type="button"
                class="btn btn-ghost btn-sm"
                onClick={() => setHotkeysOpen(false)}
              >
                Close
              </button>
            </div>
            <div class="composer-hotkeys-grid">
              <div class="composer-hotkey-row">
                <span>Send / Newline</span>
                <span class="mono">Enter / Shift+Enter</span>
              </div>
              <div class="composer-hotkey-row">
                <span>Toggle Build / Plan</span>
                <span class="mono">Alt+M</span>
              </div>
              <div class="composer-hotkey-row">
                <span>Interrupt active turn</span>
                <span class="mono">Esc Esc</span>
              </div>
              <div class="composer-hotkey-row">
                <span>Focus / resolve approval</span>
                <span class="mono">Alt+A · 1 / 2 / 3</span>
              </div>
              <div class="composer-hotkey-row">
                <span>Copy last reply</span>
                <span class="mono">/copy</span>
              </div>
              <div class="composer-hotkey-row">
                <span>Workspace terminal</span>
                <span class="mono">!cmd / !!cmd</span>
              </div>
            </div>
          </div>
        </Show>

        <Show when={shellSpec()}>
          {(spec) => (
            <div
              class="composer-shell-banner"
              data-shell-mode={spec().attachToContext ? "context" : "local"}
            >
              <span>
                <span class="composer-shell-tag">{spec().attachToContext ? "!cmd" : "!!cmd"}</span>{" "}
                {spec().attachToContext
                  ? "Run in workspace terminal"
                  : "Run in workspace terminal (local)"}
              </span>
              <span class="mono">{spec().command || "…"}</span>
            </div>
          )}
        </Show>

        <Show when={mentionMenuOpen()}>
          <div
            id={mentionListId}
            class="composer-mention-menu"
            role="listbox"
            aria-label="Workspace file suggestions"
          >
            <For each={mentionMatches()}>
              {(path, idx) => (
                <button
                  id={`${mentionListId}-opt-${idx()}`}
                  type="button"
                  role="option"
                  aria-selected={idx() === mentionIndex() ? "true" : "false"}
                  class={["composer-mention-item", { active: idx() === mentionIndex() }]}
                  onMouseEnter={() => setMentionIndex(idx())}
                  onClick={() => applyMentionSelection(path)}
                >
                  <span>@{path}</span>
                </button>
              )}
            </For>
          </div>
        </Show>

        <Show when={slashMenuOpen()}>
          <div
            class="composer-mention-menu"
            role="listbox"
            aria-label="Workflow and slash commands"
            data-testid="composer-slash-menu"
          >
            <For each={slashMatches()}>
              {(entry, idx) => (
                <button
                  type="button"
                  role="option"
                  aria-selected={idx() === slashIndex() ? "true" : "false"}
                  class={["composer-mention-item", { active: idx() === slashIndex() }]}
                  onMouseEnter={() => setSlashIndex(idx())}
                  onClick={() => applySlashEntry(entry)}
                >
                  <span class="mono">{entry.command}</span>
                  <span class="text-xs text-muted">{entry.label}</span>
                </button>
              )}
            </For>
          </div>
        </Show>

        <Show when={previewWorkflow()}>
          {(wf) => (
            <div
              class="workflow-preview-card"
              role="region"
              aria-label={`${wf().label} workflow preview`}
              data-testid="workflow-preview-card"
            >
              <div class="event-header">
                <span class="row-inline">
                  <strong>{wf().label}</strong>
                  <span class={["badge", wf().mode === "plan" ? "badge-accent" : ""]}>
                    Mode: {wf().mode === "plan" ? "Plan" : "Build"}
                  </span>
                </span>
                <button
                  type="button"
                  class="btn btn-ghost btn-sm"
                  onClick={() => setPreviewWorkflow(null)}
                >
                  Cancel
                </button>
              </div>
              <pre class="event-output workflow-preview-text">{wf().template}</pre>
              <div class="row-inline">
                <button
                  type="button"
                  class="btn btn-primary btn-sm"
                  onClick={() => applyPreviewWorkflow(wf())}
                >
                  Insert into composer
                </button>
                <span class="text-xs text-muted">{wf().summary}</span>
              </div>
            </div>
          )}
        </Show>

        <div class="workflow-chips" role="group" aria-label="Workflows">
          <For each={WORKFLOW_DEFINITIONS}>
            {(wf) => (
              <button
                type="button"
                class={["workflow-chip", { active: previewWorkflow()?.id === wf.id }]}
                disabled={Boolean(props.disabled)}
                title={wf.summary}
                onClick={() => selectWorkflow(wf)}
              >
                {wf.label}
              </button>
            )}
          </For>
          <Show when={(props.pendingCommentCount ?? 0) > 0 && props.onInsertReviewComments}>
            <button
              type="button"
              class="workflow-chip workflow-chip-accent"
              data-testid="insert-review-comments-btn"
              onClick={() => props.onInsertReviewComments?.()}
            >
              Insert {props.pendingCommentCount}{" "}
              {props.pendingCommentCount === 1 ? "review note" : "review notes"}
            </button>
          </Show>
        </div>

        <Show
          when={
            props.harnesses &&
            props.harnesses.length > 0 &&
            props.onSelectHarness &&
            props.onSelectModel
          }
        >
          <HarnessPicker
            threadId={props.threadId}
            harnesses={props.harnesses!}
            selectedHarnessId={props.selectedHarnessId ?? ""}
            selectedModel={props.selectedModel ?? ""}
            disabled={props.disabled}
            onSelectHarness={props.onSelectHarness!}
            onSelectModel={props.onSelectModel!}
          />
        </Show>

        <div class="composer-controls">
          <div class="row-inline">
            <button
              type="button"
              class="mode-toggle"
              aria-label={modeAriaLabel()}
              aria-pressed={props.interactionMode === "plan" ? "true" : "false"}
              aria-keyshortcuts="Alt+M"
              title={modeAriaLabel()}
              onClick={() => props.onToggleMode()}
            >
              <span class="sr-only">
                Mode: {props.interactionMode === "plan" ? "Plan" : "Build"}
              </span>
              <span class={["mode-seg", { active: props.interactionMode === "build" }]}>Build</span>
              <span
                class={["mode-seg", "mode-seg-plan", { active: props.interactionMode === "plan" }]}
              >
                Plan
              </span>
              <kbd class="mode-shortcut mono shortcut-hint" aria-hidden="true">
                Alt+M
              </kbd>
            </button>
            <Show when={props.isActiveTurn}>
              <button
                type="button"
                class="btn btn-sm"
                onClick={() =>
                  props.onDraftChange({
                    delivery: props.draft.delivery === "steer" ? "queue" : "steer",
                  })
                }
              >
                Follow-up: {props.draft.delivery === "steer" ? "Steer" : "Queue"}
              </button>
            </Show>
          </div>
          <div class="row-inline">
            <Show when={escArmed() && props.isActiveTurn}>
              <span class="text-xs text-muted">Press Esc again to interrupt</span>
            </Show>
            <Show when={props.isActiveTurn}>
              <button
                type="button"
                class="btn btn-danger btn-sm"
                onClick={() => props.onInterrupt()}
              >
                Interrupt <span class="shortcut-hint">(Esc Esc)</span>
              </button>
            </Show>
            <button
              type="button"
              class="btn btn-primary btn-sm"
              disabled={Boolean(props.disabled) || isSending() || !props.draft.text.trim()}
              onClick={() => handleSubmit()}
            >
              {primaryButtonLabel()}
            </button>
          </div>
        </div>

        <textarea
          ref={(el) => {
            textareaEl = el;
          }}
          class="composer-input"
          placeholder="Write a prompt"
          aria-label="Thread composer"
          aria-autocomplete="list"
          aria-expanded={mentionMenuOpen() ? "true" : undefined}
          aria-controls={mentionMenuOpen() ? mentionListId : undefined}
          aria-activedescendant={activeDescendantId()}
          disabled={Boolean(props.disabled)}
          value={props.draft.text}
          onInput={(ev) => {
            const el = ev.currentTarget;
            const rawPos = el.selectionStart;
            const nextPos =
              rawPos !== null && (rawPos > 0 || document.activeElement === el)
                ? rawPos
                : el.value.length;
            const tid = threadKey();
            setThreadDismissedMention(tid, null);
            setDismissedSlash(null);
            setThreadCursorPos(tid, nextPos);
            props.onDraftChange({ text: el.value });
          }}
          onClick={(ev) => {
            setThreadCursorPos(
              threadKey(),
              ev.currentTarget.selectionStart ?? ev.currentTarget.value.length,
            );
          }}
          onKeyUp={(ev) => {
            setThreadCursorPos(
              threadKey(),
              ev.currentTarget.selectionStart ?? ev.currentTarget.value.length,
            );
          }}
          onKeyDown={handleKeyDown}
        />
      </div>
    </>
  );
}
