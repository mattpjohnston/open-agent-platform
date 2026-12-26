import { For, Show, createEffect, createMemo, createSignal, onSettled, untrack } from "solid-js";
import type {
  ComposerContextChip,
  CraftCheckpointRecord,
  FanOutSessionArmRequest,
  GateRecord,
  HumanPromptRequestRecord,
  InteractionMode,
  QueuedTurnSummaryRecord,
  RoutingOptionsResponse,
  RunEventRecord,
  SecretPromptRequestRecord,
  SessionConfigUpdateRequest,
  SessionDiffResponse,
  SessionReviewCommentRecord,
  ToolPermissionRequestRecord,
  UnifiedSessionRecord,
} from "../api";
import {
  emptyApprovalKeyMap,
  getApprovalKeyPair,
  reconcileApprovalKeyMap,
  summarizeGateEvidence,
  type ApprovalKeyMapState,
} from "../approvalBindings";
import { foldToolOutput } from "../diffRelocate";
import { matchesQuery, stripAnsi } from "../text";
import { RoutingPicker } from "./RoutingPicker";

export type ActivityVerbosity = "all" | "hide_successful" | "zen";

export interface ThreadPaneProps {
  sessionId: string;
  session?: UnifiedSessionRecord;
  events: RunEventRecord[];
  permissions: ToolPermissionRequestRecord[];
  secretPrompts: SecretPromptRequestRecord[];
  humanPrompts?: HumanPromptRequestRecord[];
  gates: GateRecord[];
  checkpoints?: CraftCheckpointRecord[];
  diff?: SessionDiffResponse | null;
  diffBlocked?: boolean;
  approvalKeyMap?: ApprovalKeyMapState;
  gateNotes?: Readonly<Record<string, string>>;
  onGateNoteChange?: (gateId: string, note: string) => void;
  comments: SessionReviewCommentRecord[];
  attachedCommentIds: string[];
  contextChips?: ComposerContextChip[];
  onRemoveContextChip?: (chipId: string) => void;
  onRespondHumanPrompt?: (
    promptId: string,
    payload: {
      action?: "respond" | "cancel";
      selected?: string[];
      other_text?: string;
      values?: Record<string, string>;
    },
  ) => Promise<boolean>;
  queuedTurns?: QueuedTurnSummaryRecord[];
  interactionMode?: InteractionMode;
  routingOptions?: RoutingOptionsResponse | null;
  routingPickerOpen?: boolean;
  onSetRoutingPickerOpen?: (open: boolean) => void;
  draftText?: string;
  deliveryMode?: "steer" | "queue";
  promptHistory?: string[];
  onDraftChange?: (text: string) => void;
  onDeliveryChange?: (mode: "steer" | "queue") => void;
  onToggleInteractionMode?: () => void;
  onUpdateConfig?: (req: SessionConfigUpdateRequest) => Promise<boolean>;
  onInterrupt?: () => Promise<boolean>;
  onQueueAction?: (
    queueId: string,
    action: "steer" | "edit" | "cancel",
    content?: string,
  ) => Promise<boolean>;
  onFanOut?: (prompt: string, arms: FanOutSessionArmRequest[]) => Promise<boolean>;
  canMutate: boolean;
  busy: boolean;
  onToggleAttachedComment: (id: string) => void;
  onSendTurn: (
    delivery: "steer" | "queue",
    content: string,
    goNextApproval: boolean,
  ) => Promise<boolean>;
  onResolvePermission: (permId: string, action: "approve" | "reject") => Promise<boolean>;
  onResolveSecret: (secretId: string, value: string | null) => Promise<boolean>;
  onResolveGate: (gateId: string, action: "approve" | "reject", note: string) => Promise<boolean>;
  onOpenHandoff: () => void;
  hasNextApproval: boolean;
}

const FANOUT_HARNESS_OPTIONS: ReadonlyArray<{ readonly id: string; readonly model: string }> = [
  { id: "agy", model: "gemini-4-neon" },
  { id: "claude", model: "claude-sonnet-4-6" },
  { id: "codex", model: "gpt-5-codex" },
  { id: "pi", model: "claude-sonnet-4-6" },
  { id: "opencode", model: "claude-sonnet-4-6" },
  { id: "native", model: "claude-sonnet-4-6" },
];

function isRunningToolEvent(ev: RunEventRecord): boolean {
  const status = (ev.metadata?.status ?? "").toLowerCase();
  return (
    status === "running" ||
    status === "starting" ||
    status === "in_progress" ||
    status === "pending"
  );
}

function isSuccessfulRoutineEvent(ev: RunEventRecord): boolean {
  const status = (ev.metadata?.status ?? "").toLowerCase();
  const kind = ev.type.toLowerCase();
  if (isRunningToolEvent(ev)) {
    // T3 rule: show tool calls while running, collapse only once they succeed.
    return false;
  }
  if (
    kind === "tool_result" ||
    kind === "tool_call" ||
    kind === "verify" ||
    kind === "checkpoint"
  ) {
    return status === "" || status === "ok" || status === "passed" || status === "succeeded";
  }
  return false;
}

function isZenVisibleEvent(ev: RunEventRecord): boolean {
  const kind = ev.type.toLowerCase();
  return (
    kind === "user" ||
    kind === "assistant" ||
    kind === "handoff" ||
    kind === "steer" ||
    kind === "review" ||
    kind === "hook_block" ||
    (ev.metadata?.status ?? "").toLowerCase() === "failed"
  );
}

function isShellOrVerifyEvent(ev: RunEventRecord): boolean {
  const tool = (ev.metadata?.tool_name ?? "").toLowerCase();
  const kind = ev.type.toLowerCase();
  return (
    kind === "verify" ||
    tool.includes("bash") ||
    tool.includes("shell") ||
    tool.includes("exec") ||
    tool.includes("test") ||
    tool.includes("verify")
  );
}

export function ThreadPane(props: ThreadPaneProps) {
  const [verbosity, setVerbosity] = createSignal<ActivityVerbosity>("all");
  const [filterQuery, setFilterQuery] = createSignal("");
  const [localDelivery, setLocalDelivery] = createSignal<"steer" | "queue">("steer");
  const [localDraft, setLocalDraft] = createSignal("");
  const [atTail, setAtTail] = createSignal(true);
  const [unseenCount, setUnseenCount] = createSignal(0);
  const [secretInputs, setSecretInputs] = createSignal<Record<string, string>>({});
  const [localGateNotes, setLocalGateNotes] = createSignal<Record<string, string>>({});
  const currentGateNotes = () => props.gateNotes ?? localGateNotes();
  const updateGateNote = (gateId: string, note: string): void => {
    if (props.onGateNoteChange) {
      props.onGateNoteChange(gateId, note);
    } else {
      setLocalGateNotes((prev) => ({ ...prev, [gateId]: note }));
    }
  };
  const [promptChoices, setPromptChoices] = createSignal<Record<string, string[]>>({});
  const [promptOther, setPromptOther] = createSignal<Record<string, string>>({});
  const [promptFields, setPromptFields] = createSignal<Record<string, Record<string, string>>>({});
  const [expandedOutputs, setExpandedOutputs] = createSignal<Record<string, boolean>>({});
  const [historyCursor, setHistoryCursor] = createSignal(-1);
  const [editingQueueId, setEditingQueueId] = createSignal<string | null>(null);
  const [editingQueueText, setEditingQueueText] = createSignal("");
  const [fanoutOpen, setFanoutOpen] = createSignal(false);
  const [fanoutArms, setFanoutArms] = createSignal<string[]>(["claude", "codex"]);
  const [localRoutingOpen, setLocalRoutingOpen] = createSignal(false);
  const [escHintVisible, setEscHintVisible] = createSignal(false);

  let streamEl: HTMLDivElement | undefined;
  let composerEl: HTMLTextAreaElement | undefined;
  let lastSessionId = "";
  let prevEventCount = 0;
  let lastEscAt = 0;
  let escHintTimer: ReturnType<typeof setTimeout> | undefined;
  let restoreComposerFocus = false;
  let prevBusy = false;

  const currentDraft = () => (props.draftText !== undefined ? props.draftText : localDraft());
  const setCurrentDraft = (next: string): void => {
    if (props.onDraftChange) {
      props.onDraftChange(next);
    } else {
      setLocalDraft(next);
    }
  };
  const currentDelivery = () =>
    props.deliveryMode !== undefined ? props.deliveryMode : localDelivery();
  const setCurrentDelivery = (next: "steer" | "queue"): void => {
    if (props.onDeliveryChange) {
      props.onDeliveryChange(next);
    } else {
      setLocalDelivery(next);
    }
  };
  const routingOpen = () =>
    props.routingPickerOpen !== undefined ? props.routingPickerOpen : localRoutingOpen();
  const setRoutingOpen = (next: boolean): void => {
    if (props.onSetRoutingPickerOpen) {
      props.onSetRoutingPickerOpen(next);
    } else {
      setLocalRoutingOpen(next);
    }
  };
  const currentMode = (): InteractionMode =>
    props.interactionMode ?? props.session?.interaction_mode ?? "build";
  const queuedList = () => props.queuedTurns ?? props.session?.queued_turns ?? [];

  const visibleEvents = createMemo(() => {
    const mode = verbosity();
    const q = filterQuery().trim();
    return props.events.filter((ev) => {
      if (mode === "hide_successful" && isSuccessfulRoutineEvent(ev)) {
        return false;
      }
      if (mode === "zen" && !isZenVisibleEvent(ev)) {
        return false;
      }
      if (!q) {
        return true;
      }
      const combined = `${ev.type} ${ev.summary ?? ""} ${ev.metadata?.tool_name ?? ""} ${ev.metadata?.output ?? ""}`;
      return matchesQuery(combined, q);
    });
  });

  const pendingPermissions = createMemo(() =>
    props.permissions.filter((p) => p.decision === "pending"),
  );
  const pendingSecrets = createMemo(() =>
    props.secretPrompts.filter((s) => s.status === "pending"),
  );
  const pendingHumanPrompts = createMemo(() =>
    (props.humanPrompts ?? []).filter((p) => p.status === "pending"),
  );
  const pendingGates = createMemo(() => props.gates.filter((g) => g.decision === "pending"));
  const fallbackApprovalKeyMap = createMemo<ApprovalKeyMapState>((prev) =>
    reconcileApprovalKeyMap(
      prev ?? emptyApprovalKeyMap(),
      props.sessionId,
      pendingPermissions().map((p) => p.id),
      pendingGates().map((g) => g.id),
    ),
  );
  const activeApprovalKeyMap = () => props.approvalKeyMap ?? fallbackApprovalKeyMap();
  const attachedComments = createMemo(() =>
    props.comments.filter(
      (c) => !c.consumed_by_entry_id && props.attachedCommentIds.includes(c.id),
    ),
  );

  // Reading-position stability: follow tail ONLY when reader is already at tail.
  createEffect(
    () => [props.sessionId, props.events.length] as const,
    ([sid, count]) => {
      if (sid !== lastSessionId) {
        lastSessionId = sid;
        prevEventCount = count;
        // Clear any unsent typed secrets immediately on session switch so plaintext never lingers.
        setSecretInputs({});
        setHistoryCursor(-1);
        setEditingQueueId(null);
        setFanoutOpen(false);
        setAtTail(true);
        setUnseenCount(0);
        if (streamEl) {
          streamEl.scrollTop = streamEl.scrollHeight;
        }
        return;
      }
      if (count > prevEventCount) {
        const delta = count - prevEventCount;
        prevEventCount = count;
        if (untrack(() => atTail()) && streamEl) {
          streamEl.scrollTop = streamEl.scrollHeight;
          setUnseenCount(0);
        } else {
          setUnseenCount((n) => n + delta);
        }
      } else {
        prevEventCount = count;
      }
    },
  );

  // Restore composer focus when busy clears after submitting a turn if focus was on the
  // composer and fell back to document.body while the textarea was disabled.
  createEffect(
    () => props.busy,
    (isBusy) => {
      if (prevBusy && !isBusy && restoreComposerFocus) {
        restoreComposerFocus = false;
        queueMicrotask(() => {
          if (!composerEl || composerEl.disabled) {
            return;
          }
          if (document.querySelector('[role="dialog"][aria-modal="true"], dialog[open]')) {
            return;
          }
          const active = document.activeElement;
          if (!active || active === document.body || active === document.documentElement) {
            composerEl.focus();
          }
        });
      }
      prevBusy = isBusy;
    },
  );

  // Prune any typed secret buffer as soon as its prompt card is resolved/cancelled
  // (including remote cross-device dismissal via serverRequest/resolved).
  createEffect(
    () =>
      pendingSecrets()
        .map((s) => s.id)
        .join("\0"),
    (joined) => {
      const activeIds = new Set(joined ? joined.split("\0") : []);
      setSecretInputs((prev) => {
        const keys = Object.keys(prev);
        let changed = false;
        const next: Record<string, string> = {};
        for (const k of keys) {
          if (activeIds.has(k)) {
            next[k] = prev[k];
          } else {
            changed = true;
          }
        }
        return changed ? next : prev;
      });
    },
  );

  onSettled(() => {
    if (untrack(() => atTail()) && streamEl) {
      streamEl.scrollTop = streamEl.scrollHeight;
    }
    const onWindowKeyDown = (ev: KeyboardEvent): void => {
      if (ev.key !== "Escape" || ev.defaultPrevented || ev.isComposing) {
        return;
      }
      if (document.querySelector('[role="dialog"][aria-modal="true"], dialog[open]')) {
        return;
      }
      const target = ev.target as HTMLElement | null;
      const tag = target?.tagName ?? "";
      const inOtherInput =
        target !== composerEl &&
        (tag === "INPUT" ||
          tag === "TEXTAREA" ||
          tag === "SELECT" ||
          Boolean(target?.isContentEditable));
      if (inOtherInput) {
        return;
      }
      if (
        untrack(() => routingOpen()) ||
        untrack(() => fanoutOpen()) ||
        lastEscAt > 0 ||
        (props.onInterrupt && props.canMutate)
      ) {
        ev.preventDefault();
        triggerEscLogic();
      }
    };
    window.addEventListener("keydown", onWindowKeyDown);
    return () => {
      window.removeEventListener("keydown", onWindowKeyDown);
      setSecretInputs({});
      if (escHintTimer !== undefined) {
        clearTimeout(escHintTimer);
      }
    };
  });

  const handleScroll = (): void => {
    if (!streamEl) {
      return;
    }
    const distanceFromBottom = streamEl.scrollHeight - streamEl.scrollTop - streamEl.clientHeight;
    const nowAtTail = distanceFromBottom <= 24;
    setAtTail(nowAtTail);
    if (nowAtTail) {
      setUnseenCount(0);
    }
  };

  const jumpToLatest = (): void => {
    if (streamEl) {
      streamEl.scrollTop = streamEl.scrollHeight;
    }
    setAtTail(true);
    setUnseenCount(0);
  };

  const submitTurn = async (
    goNextApproval: boolean,
    overrideDelivery?: "steer" | "queue",
  ): Promise<void> => {
    const text = currentDraft().trim();
    if (!text || !props.canMutate || props.busy) {
      return;
    }
    if (composerEl && document.activeElement === composerEl) {
      restoreComposerFocus = true;
    }
    const originSid = props.sessionId;
    const deliv = overrideDelivery ?? currentDelivery();
    const ok = await props.onSendTurn(deliv, text, goNextApproval);
    if (ok) {
      // Only clear controlled draft if still on the originating session so Send & Next Approval
      // never wipes the destination session's unsent draft.
      if (!props.onDraftChange || props.sessionId === originSid) {
        setCurrentDraft("");
      }
      setHistoryCursor(-1);
    }
    // Also handle synchronous/mocked sends where props.busy did not toggle true -> false.
    if (restoreComposerFocus && !props.busy) {
      restoreComposerFocus = false;
      queueMicrotask(() => {
        if (!composerEl || composerEl.disabled) {
          return;
        }
        if (document.querySelector('[role="dialog"][aria-modal="true"], dialog[open]')) {
          return;
        }
        const active = document.activeElement;
        if (!active || active === document.body || active === document.documentElement) {
          composerEl.focus();
        }
      });
    }
  };

  const triggerEscLogic = (): void => {
    if (routingOpen()) {
      lastEscAt = 0;
      setEscHintVisible(false);
      setRoutingOpen(false);
      return;
    }
    if (fanoutOpen()) {
      lastEscAt = 0;
      setEscHintVisible(false);
      setFanoutOpen(false);
      return;
    }
    const now = Date.now();
    if (lastEscAt > 0 && now - lastEscAt <= 800 && props.onInterrupt && props.canMutate) {
      lastEscAt = 0;
      setEscHintVisible(false);
      if (escHintTimer !== undefined) {
        clearTimeout(escHintTimer);
        escHintTimer = undefined;
      }
      void props.onInterrupt();
      return;
    }
    lastEscAt = now;
    composerEl?.blur();
    setEscHintVisible(true);
    if (escHintTimer !== undefined) {
      clearTimeout(escHintTimer);
    }
    escHintTimer = setTimeout(() => {
      lastEscAt = 0;
      setEscHintVisible(false);
      escHintTimer = undefined;
    }, 850);
  };

  const handleComposerKeyDown = (ev: KeyboardEvent): void => {
    if (ev.isComposing) {
      return;
    }
    // Shift+Tab toggles Build / Plan mode cleanly when operator can mutate.
    if (ev.key === "Tab" && ev.shiftKey) {
      if (props.canMutate && props.onToggleInteractionMode) {
        ev.preventDefault();
        ev.stopPropagation();
        props.onToggleInteractionMode();
      }
      return;
    }
    // Cmd/Ctrl+S opens inline Harness / Model / Effort / Billing / Pace Selector
    // (stopPropagation prevents App's global Ctrl+S listener from double-toggling).
    if ((ev.metaKey || ev.ctrlKey) && ev.key.toLowerCase() === "s") {
      ev.preventDefault();
      ev.stopPropagation();
      setRoutingOpen(!routingOpen());
      return;
    }
    // Single Esc parks focus / closes popovers; Esc Esc interrupts active turn.
    if (ev.key === "Escape") {
      ev.preventDefault();
      triggerEscLogic();
      return;
    }
    // ArrowUp on empty composer (or while stepping through recalled history) recalls previous prompts.
    if (ev.key === "ArrowUp" && (currentDraft() === "" || historyCursor() >= 0)) {
      const hist = props.promptHistory ?? [];
      const canStep =
        historyCursor() >= 0 || (composerEl !== undefined && composerEl.selectionStart === 0);
      if (hist.length > 0 && canStep) {
        ev.preventDefault();
        const nextIdx = historyCursor() < 0 ? hist.length - 1 : Math.max(0, historyCursor() - 1);
        setHistoryCursor(nextIdx);
        setCurrentDraft(hist[nextIdx] ?? "");
        queueMicrotask(() => {
          composerEl?.setSelectionRange(0, 0);
        });
        return;
      }
    }
    if (ev.key === "ArrowDown" && historyCursor() >= 0) {
      const hist = props.promptHistory ?? [];
      ev.preventDefault();
      const nextIdx = historyCursor() + 1;
      if (nextIdx >= hist.length) {
        setHistoryCursor(-1);
        setCurrentDraft("");
      } else {
        setHistoryCursor(nextIdx);
        setCurrentDraft(hist[nextIdx] ?? "");
        queueMicrotask(() => {
          composerEl?.setSelectionRange(0, 0);
        });
      }
      return;
    }
    // Amp Sep-2026 default: Enter sends Steer; Shift+Enter inserts newline;
    // Cmd/Ctrl+Enter sends Queued; Cmd/Ctrl+Shift+Enter sends & jumps to Next Approval.
    if (ev.key === "Enter") {
      if (ev.metaKey || ev.ctrlKey) {
        ev.preventDefault();
        if (ev.shiftKey) {
          void submitTurn(true, currentDelivery());
        } else {
          void submitTurn(false, "queue");
        }
        return;
      }
      if (!ev.shiftKey) {
        ev.preventDefault();
        void submitTurn(false, "steer");
      }
    }
  };

  const handleSecretSubmit = async (secretId: string, ev: SubmitEvent): Promise<void> => {
    ev.preventDefault();
    const raw = secretInputs()[secretId] ?? "";
    if (!raw) {
      return;
    }
    // Clear DOM state immediately so secret never lingers in component state or inputs.
    setSecretInputs((prev) => ({ ...prev, [secretId]: "" }));
    await props.onResolveSecret(secretId, raw);
  };

  const copyText = (value: string): void => {
    void navigator.clipboard?.writeText(value).catch(() => undefined);
  };

  const toggleFanoutArm = (id: string): void => {
    setFanoutArms((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id],
    );
  };

  const launchFanout = async (): Promise<void> => {
    const prompt = currentDraft().trim();
    const chosen = fanoutArms();
    if (!prompt || chosen.length < 2 || !props.onFanOut) {
      return;
    }
    const arms: FanOutSessionArmRequest[] = chosen.map((id) => {
      const opt =
        props.routingOptions?.harnesses?.find((h) => h.id === id) ??
        FANOUT_HARNESS_OPTIONS.find((h) => h.id === id);
      return {
        harness: id,
        model: opt && "default_model" in opt ? opt.default_model : opt?.model,
        effort: "high",
      };
    });
    const originSid = props.sessionId;
    const ok = await props.onFanOut(prompt, arms);
    if (ok) {
      if (!props.onDraftChange || props.sessionId === originSid) {
        setCurrentDraft("");
      }
      setFanoutOpen(false);
    }
  };

  const displayHarness = () =>
    props.session ? props.session.harness_alias || props.session.harness : "native";

  return (
    <>
      <div class="thread-toolbar">
        <div class="nav-tabs" role="tablist" aria-label="Activity verbosity">
          {(
            [
              ["all", "Show all"],
              ["hide_successful", "Hide successful"],
              ["zen", "Zen"],
            ] as const
          ).map(([mode, label]) => (
            <button
              type="button"
              role="tab"
              aria-selected={verbosity() === mode ? "true" : "false"}
              class="nav-tab"
              onClick={() => setVerbosity(mode)}
              data-verbosity={mode}
            >
              {label}
            </button>
          ))}
        </div>

        <div class="topbar-group">
          <label class="sr-only" for="thread-filter-input">
            Filter activity stream
          </label>
          <input
            id="thread-filter-input"
            class="field-input"
            type="search"
            value={filterQuery()}
            onInput={(ev) => setFilterQuery(ev.currentTarget.value)}
            placeholder="Filter thread…"
          />
          <span class="mono muted">{visibleEvents().length} items</span>
        </div>
      </div>

      <div
        ref={(el) => {
          streamEl = el;
        }}
        class="thread-stream"
        tabindex="0"
        aria-label="Session activity stream"
        onScroll={handleScroll}
        data-testid="thread-stream"
      >
        <Show when={pendingPermissions().length > 0 || pendingGates().length > 0}>
          <div
            class="approval-queue"
            data-approval-container="true"
            data-testid="approval-queue"
            tabindex="-1"
          >
            <For each={pendingPermissions()}>
              {(perm) => {
                const keyPair = () =>
                  getApprovalKeyPair(activeApprovalKeyMap(), "permission", perm.id);
                const approveKey = () => keyPair()?.approveKey ?? null;
                const rejectKey = () => keyPair()?.rejectKey ?? null;
                return (
                  <section
                    class="attention-card"
                    aria-label={`Tool permission request: ${perm.tool_name}`}
                    data-testid={`permission-card-${perm.id}`}
                    data-approval-container="true"
                    tabindex="-1"
                  >
                    <div class="attention-header">
                      <div>
                        <span class="pill pill-warn">Permission Required</span>{" "}
                        <strong class="mono">{perm.tool_name}</strong>
                      </div>
                      <span class="mono muted">{perm.id}</span>
                    </div>
                    <p class="event-body">{perm.summary}</p>
                    <Show when={perm.arguments_redacted}>
                      <pre class="mono-pre">{perm.arguments_redacted}</pre>
                    </Show>
                    <div class="topbar-group">
                      <button
                        type="button"
                        class="btn btn-approve btn-compact"
                        disabled={!props.canMutate || props.busy}
                        onClick={() => void props.onResolvePermission(perm.id, "approve")}
                      >
                        <Show when={approveKey() !== null}>
                          <kbd
                            class="kbd-hint"
                            aria-hidden="true"
                            data-testid={`permission-approve-key-${perm.id}`}
                          >
                            {approveKey()}
                          </kbd>
                        </Show>
                        Approve Tool
                      </button>
                      <button
                        type="button"
                        class="btn btn-danger btn-compact"
                        disabled={!props.canMutate || props.busy}
                        onClick={() => void props.onResolvePermission(perm.id, "reject")}
                      >
                        <Show when={rejectKey() !== null}>
                          <kbd
                            class="kbd-hint"
                            aria-hidden="true"
                            data-testid={`permission-reject-key-${perm.id}`}
                          >
                            {rejectKey()}
                          </kbd>
                        </Show>
                        Reject Tool
                      </button>
                      <Show when={!props.canMutate}>
                        <span class="muted">Read-only viewer role</span>
                      </Show>
                    </div>
                  </section>
                );
              }}
            </For>

            <For each={pendingGates()}>
              {(gate) => {
                const keyPair = () => getApprovalKeyPair(activeApprovalKeyMap(), "gate", gate.id);
                const approveKey = () => keyPair()?.approveKey ?? null;
                const rejectKey = () => keyPair()?.rejectKey ?? null;
                const evidence = createMemo(() =>
                  summarizeGateEvidence(
                    gate,
                    props.diff,
                    props.checkpoints,
                    props.session,
                    props.diffBlocked,
                  ),
                );
                return (
                  <section
                    class="attention-card"
                    aria-label={`Governance gate ${gate.id}`}
                    data-testid={`gate-card-${gate.id}`}
                    data-approval-container="true"
                    tabindex="-1"
                  >
                    <div class="attention-header">
                      <div>
                        <span class="pill pill-warn">Gate: {gate.kind}</span>{" "}
                        <span class="mono muted">{gate.id}</span>
                      </div>
                      <span class="muted">{gate.assignee || "unassigned"}</span>
                    </div>
                    <p class="event-body">{gate.reason || "Human adjudication requested"}</p>
                    <dl class="gate-evidence" data-testid={`gate-evidence-${gate.id}`}>
                      <div class="gate-evidence-row">
                        <dt>Permits</dt>
                        <dd>{evidence().consequence}</dd>
                      </div>
                      <div class="gate-evidence-row">
                        <dt>Diff</dt>
                        <dd class="mono">{evidence().diffSummary}</dd>
                      </div>
                      <div class="gate-evidence-row">
                        <dt>Verification</dt>
                        <dd>
                          <span
                            class={
                              evidence().verifyState === "passed"
                                ? "pill pill-ok"
                                : evidence().verifyState === "failed"
                                  ? "pill pill-danger"
                                  : "pill pill-warn"
                            }
                          >
                            {evidence().verifyLabel}
                          </span>
                        </dd>
                      </div>
                      <Show when={evidence().caveats.length > 0}>
                        <div class="gate-evidence-row">
                          <dt>Scope &amp; caveats</dt>
                          <dd class="gate-evidence-caveats mono">
                            {evidence().caveats.join(" · ")}
                          </dd>
                        </div>
                      </Show>
                    </dl>
                    <div class="topbar-group">
                      <label class="sr-only" for={`gate-note-${gate.id}`}>
                        Resolution note
                      </label>
                      <input
                        id={`gate-note-${gate.id}`}
                        class="field-input"
                        type="text"
                        placeholder="Optional note…"
                        value={currentGateNotes()[gate.id] ?? ""}
                        onInput={(ev) => updateGateNote(gate.id, ev.currentTarget.value)}
                      />
                      <button
                        type="button"
                        class="btn btn-approve btn-compact"
                        disabled={!props.canMutate || props.busy}
                        onClick={() =>
                          void props.onResolveGate(
                            gate.id,
                            "approve",
                            currentGateNotes()[gate.id] ?? "",
                          )
                        }
                      >
                        <Show when={approveKey() !== null}>
                          <kbd
                            class="kbd-hint"
                            aria-hidden="true"
                            data-testid={`gate-approve-key-${gate.id}`}
                          >
                            {approveKey()}
                          </kbd>
                        </Show>
                        Approve
                      </button>
                      <button
                        type="button"
                        class="btn btn-danger btn-compact"
                        disabled={!props.canMutate || props.busy}
                        onClick={() =>
                          void props.onResolveGate(
                            gate.id,
                            "reject",
                            currentGateNotes()[gate.id] ?? "",
                          )
                        }
                      >
                        <Show when={rejectKey() !== null}>
                          <kbd
                            class="kbd-hint"
                            aria-hidden="true"
                            data-testid={`gate-reject-key-${gate.id}`}
                          >
                            {rejectKey()}
                          </kbd>
                        </Show>
                        Reject
                      </button>
                    </div>
                  </section>
                );
              }}
            </For>
          </div>
        </Show>

        <For each={pendingSecrets()}>
          {(sp) => (
            <section
              class="attention-card attention-card-secret"
              aria-label={`Private host secret prompt: ${sp.key_name}`}
              data-testid={`secret-card-${sp.id}`}
            >
              <div class="attention-header">
                <div>
                  <span class="pill pill-accent">Host Secret Request</span>{" "}
                  <strong class="mono">{sp.key_name}</strong>
                </div>
                <span class="mono muted">{sp.id}</span>
              </div>
              <p class="event-body">{sp.purpose}</p>
              <p class="empty-note">
                Host memory only — never persisted to transcript, SQLite, or audit logs.
              </p>
              <form
                class="topbar-group"
                autocomplete="off"
                onSubmit={(ev) => void handleSecretSubmit(sp.id, ev)}
              >
                <label class="sr-only" for={`secret-input-${sp.id}`}>
                  Secret value for {sp.key_name}
                </label>
                <input
                  id={`secret-input-${sp.id}`}
                  class="field-input"
                  type="password"
                  autocomplete="off"
                  placeholder={`Enter ${sp.key_name}…`}
                  disabled={!props.canMutate || props.busy}
                  value={secretInputs()[sp.id] ?? ""}
                  onInput={(ev) => {
                    const val = ev.currentTarget.value;
                    setSecretInputs((prev) => ({ ...prev, [sp.id]: val }));
                  }}
                />
                <button
                  type="submit"
                  class="btn btn-primary btn-compact"
                  disabled={!props.canMutate || props.busy || !(secretInputs()[sp.id] ?? "")}
                >
                  Provide Privately
                </button>
                <button
                  type="button"
                  class="btn btn-compact"
                  disabled={!props.canMutate || props.busy}
                  onClick={() => {
                    setSecretInputs((prev) => ({ ...prev, [sp.id]: "" }));
                    void props.onResolveSecret(sp.id, null);
                  }}
                >
                  Cancel
                </button>
              </form>
            </section>
          )}
        </For>

        <For each={pendingHumanPrompts()}>
          {(hp) => {
            const selected = () => promptChoices()[hp.id] ?? [];
            const otherVal = () => promptOther()[hp.id] ?? "";
            const fieldVals = () => promptFields()[hp.id] ?? {};
            const setFieldVal = (fid: string, val: string): void => {
              setPromptFields((prev) => ({
                ...prev,
                [hp.id]: { ...prev[hp.id], [fid]: val },
              }));
            };
            const toggleChoice = (optId: string): void => {
              if (!hp.multi_select) {
                setPromptOther((prev) => ({ ...prev, [hp.id]: "" }));
              }
              setPromptChoices((prev) => {
                const cur = prev[hp.id] ?? [];
                if (hp.multi_select) {
                  return {
                    ...prev,
                    [hp.id]: cur.includes(optId) ? cur.filter((x) => x !== optId) : [...cur, optId],
                  };
                }
                return { ...prev, [hp.id]: [optId] };
              });
            };
            const submitPrompt = async (ev: SubmitEvent): Promise<void> => {
              ev.preventDefault();
              if (!props.onRespondHumanPrompt) return;
              if (hp.kind === "ask_user_choice") {
                await props.onRespondHumanPrompt(hp.id, {
                  selected: selected(),
                  other_text: otherVal().trim() || undefined,
                });
                return;
              }
              const merged: Record<string, string> = {};
              for (const f of hp.fields ?? []) {
                const v =
                  fieldVals()[f.id] ?? f.default_value ?? (f.type === "boolean" ? "false" : "");
                if (v !== "") merged[f.id] = v;
              }
              await props.onRespondHumanPrompt(hp.id, { values: merged });
            };
            return (
              <section
                class="attention-card attention-card-prompt"
                aria-label={`Human prompt: ${hp.title}`}
                data-testid="human-prompt-card"
                data-prompt-id={hp.id}
              >
                <div class="attention-header">
                  <div>
                    <span class="pill pill-accent">
                      {hp.kind === "mcp_elicitation"
                        ? "MCP Elicitation"
                        : hp.kind === "confirm_form"
                          ? "Confirmation Form"
                          : "Choice Requested"}
                    </span>{" "}
                    <strong>{hp.title}</strong>
                  </div>
                  <span class="mono muted">{hp.source || hp.id}</span>
                </div>
                <Show when={hp.description}>
                  <p class="event-body">{hp.description}</p>
                </Show>

                <form class="human-prompt-form" onSubmit={(ev) => void submitPrompt(ev)}>
                  <Show when={hp.kind === "ask_user_choice"}>
                    <div class="human-prompt-options">
                      <For each={hp.options ?? []}>
                        {(opt) => (
                          <label class="human-prompt-option">
                            <input
                              type={hp.multi_select ? "checkbox" : "radio"}
                              name={`hp-choice-${hp.id}`}
                              checked={selected().includes(opt.id)}
                              disabled={!props.canMutate || props.busy}
                              onChange={() => toggleChoice(opt.id)}
                            />
                            <span>
                              <strong>{opt.label}</strong>
                              <Show when={opt.description}>
                                <span class="muted"> — {opt.description}</span>
                              </Show>
                            </span>
                          </label>
                        )}
                      </For>
                      <Show when={hp.allow_other}>
                        <input
                          class="field-input"
                          type="text"
                          aria-label="Other response"
                          placeholder="Other (free-text)…"
                          disabled={!props.canMutate || props.busy}
                          value={otherVal()}
                          onInput={(ev) => {
                            const v = ev.currentTarget.value;
                            setPromptOther((prev) => ({ ...prev, [hp.id]: v }));
                            if (!hp.multi_select && v.trim() !== "") {
                              setPromptChoices((prev) => ({ ...prev, [hp.id]: [] }));
                            }
                          }}
                        />
                      </Show>
                    </div>
                  </Show>

                  <Show when={hp.kind !== "ask_user_choice"}>
                    <div class="form-grid">
                      <For each={hp.fields ?? []}>
                        {(f) => (
                          <div class="field-group">
                            <label class="field-label" for={`hp-field-${hp.id}-${f.id}`}>
                              {f.label}
                              {f.required ? " *" : ""}
                            </label>
                            <Show when={f.type === "select"}>
                              <select
                                id={`hp-field-${hp.id}-${f.id}`}
                                class="field-select"
                                required={f.required}
                                disabled={!props.canMutate || props.busy}
                                value={fieldVals()[f.id] ?? f.default_value ?? ""}
                                onChange={(ev) => setFieldVal(f.id, ev.currentTarget.value)}
                              >
                                <option value="">Select…</option>
                                <For each={f.options ?? []}>
                                  {(o) => <option value={o}>{o}</option>}
                                </For>
                              </select>
                            </Show>
                            <Show when={f.type === "boolean"}>
                              <label class="topbar-group">
                                <input
                                  id={`hp-field-${hp.id}-${f.id}`}
                                  type="checkbox"
                                  disabled={!props.canMutate || props.busy}
                                  checked={(fieldVals()[f.id] ?? f.default_value) === "true"}
                                  onChange={(ev) =>
                                    setFieldVal(f.id, ev.currentTarget.checked ? "true" : "false")
                                  }
                                />
                                <span>{f.description || "Enabled"}</span>
                              </label>
                            </Show>
                            <Show when={f.type === "text" || f.type === "number"}>
                              <input
                                id={`hp-field-${hp.id}-${f.id}`}
                                class="field-input"
                                type={f.type === "number" ? "number" : "text"}
                                step={f.type === "number" ? "any" : undefined}
                                required={f.required}
                                disabled={!props.canMutate || props.busy}
                                placeholder={f.description || ""}
                                value={fieldVals()[f.id] ?? f.default_value ?? ""}
                                onInput={(ev) => setFieldVal(f.id, ev.currentTarget.value)}
                              />
                            </Show>
                          </div>
                        )}
                      </For>
                    </div>
                  </Show>

                  <div class="topbar-group">
                    <button
                      type="submit"
                      class="btn btn-primary btn-compact"
                      disabled={!props.canMutate || props.busy}
                      data-testid={`prompt-submit-${hp.id}`}
                    >
                      Submit Response
                    </button>
                    <button
                      type="button"
                      class="btn btn-compact"
                      disabled={!props.canMutate || props.busy}
                      onClick={() => void props.onRespondHumanPrompt?.(hp.id, { action: "cancel" })}
                    >
                      Cancel
                    </button>
                  </div>
                </form>
              </section>
            );
          }}
        </For>

        <Show
          when={visibleEvents().length > 0}
          fallback={<p class="empty-note">No activity items match the current verbosity filter.</p>}
        >
          <For each={visibleEvents()}>
            {(ev) => {
              const isTool = () =>
                ev.type === "tool_call" || ev.type === "tool_result" || ev.type === "verify";
              const outputText = () => stripAnsi(ev.metadata?.output ?? "");
              const cleanSummary = () => stripAnsi(ev.summary ?? "");
              const isShell = () => isShellOrVerifyEvent(ev);
              const folded = () => foldToolOutput(outputText(), isShell());
              const isExpanded = () => Boolean(expandedOutputs()[`${ev.id}:${ev.seq}`]);
              const isFailed = () =>
                (ev.metadata?.status ?? "").toLowerCase() === "failed" ||
                (ev.metadata?.status ?? "").toLowerCase() === "rejected";
              return (
                <article class="event-row" data-event-seq={ev.seq} data-event-type={ev.type}>
                  <div class="event-meta">
                    <span class="mono">#{ev.seq}</span>
                    <span class="pill pill-mono">{ev.type}</span>
                    <Show when={ev.metadata?.delivery}>
                      <span class="pill pill-mono">{ev.metadata?.delivery}</span>
                    </Show>
                    <Show when={ev.metadata?.status}>
                      <span
                        class={`pill pill-mono ${
                          isFailed() ? "pill-danger" : isRunningToolEvent(ev) ? "pill-accent" : ""
                        }`}
                      >
                        {ev.metadata?.status}
                      </span>
                    </Show>
                    <span class="mono">{new Date(ev.timestamp).toLocaleTimeString()}</span>
                  </div>

                  <Show when={isTool()} fallback={<p class="event-body">{cleanSummary()}</p>}>
                    <details class="tool-details" open={isFailed() || isRunningToolEvent(ev)}>
                      <summary>
                        <span>
                          <strong class="mono">{ev.metadata?.tool_name || ev.type}</strong>{" "}
                          {cleanSummary()}
                        </span>
                        <Show when={outputText()}>
                          <button
                            type="button"
                            class="btn btn-compact"
                            onClick={(e) => {
                              e.preventDefault();
                              copyText(outputText());
                            }}
                          >
                            Copy
                          </button>
                        </Show>
                      </summary>
                      <Show when={outputText()}>
                        <pre class="mono-pre" data-fold-mode={folded().mode}>
                          {isExpanded() || !folded().truncated ? outputText() : folded().preview}
                        </pre>
                        <Show when={folded().truncated}>
                          <button
                            type="button"
                            class="btn btn-compact"
                            onClick={() =>
                              setExpandedOutputs((prev) => ({
                                ...prev,
                                [`${ev.id}:${ev.seq}`]: !isExpanded(),
                              }))
                            }
                          >
                            {isExpanded()
                              ? `Fold (${folded().mode === "tail" ? "keep tail" : "keep head"})`
                              : `Show all (+${folded().hiddenLines} lines)`}
                          </button>
                        </Show>
                      </Show>
                    </details>
                  </Show>
                </article>
              );
            }}
          </For>
        </Show>
      </div>

      <Show when={!atTail()}>
        <div class="banner banner-info">
          <span>
            Scroll locked while reading
            {unseenCount() > 0 ? ` · ${unseenCount()} new event(s)` : ""}
          </span>
          <button
            type="button"
            class="btn btn-primary btn-compact"
            onClick={jumpToLatest}
            data-testid="jump-latest-btn"
          >
            Jump to latest
          </button>
        </div>
      </Show>

      <Show when={props.session}>
        {(sess) => (
          <RoutingPicker
            open={routingOpen()}
            session={sess()}
            options={props.routingOptions ?? null}
            canMutate={props.canMutate}
            busy={props.busy}
            onApply={(req) =>
              props.onUpdateConfig ? props.onUpdateConfig(req) : Promise.resolve(false)
            }
            onClose={() => setRoutingOpen(false)}
          />
        )}
      </Show>

      <form
        class="composer"
        onSubmit={(ev) => {
          ev.preventDefault();
          void submitTurn(false);
        }}
      >
        <Show when={escHintVisible()}>
          <div class="pill pill-warn" role="status" data-testid="esc-interrupt-hint">
            Press Esc again to interrupt active turn
          </div>
        </Show>

        <Show when={queuedList().length > 0}>
          <div
            class="queued-strip"
            aria-label="Queued follow-up turns"
            data-testid="queued-chips-strip"
          >
            <For each={queuedList()}>
              {(item) => (
                <div class="queued-chip" data-queued-id={item.id}>
                  <span class="pill pill-accent pill-mono">Queued</span>
                  <Show
                    when={editingQueueId() === item.id}
                    fallback={<span class="queued-chip-text">{item.content}</span>}
                  >
                    <input
                      class="field-input queued-edit-input"
                      type="text"
                      aria-label="Edit queued turn"
                      value={editingQueueText()}
                      onInput={(ev) => setEditingQueueText(ev.currentTarget.value)}
                      onKeyDown={(ev) => {
                        if (ev.key === "Enter") {
                          ev.preventDefault();
                          const next = editingQueueText().trim();
                          if (next && props.onQueueAction) {
                            void props.onQueueAction(item.id, "edit", next).then((ok) => {
                              if (ok) setEditingQueueId(null);
                            });
                          }
                        } else if (ev.key === "Escape") {
                          ev.preventDefault();
                          setEditingQueueId(null);
                        }
                      }}
                    />
                  </Show>
                  <div class="topbar-group">
                    <Show
                      when={editingQueueId() === item.id}
                      fallback={
                        <>
                          <button
                            type="button"
                            class="btn btn-compact btn-primary"
                            disabled={!props.canMutate || props.busy}
                            onClick={() => void props.onQueueAction?.(item.id, "steer")}
                          >
                            Steer now
                          </button>
                          <button
                            type="button"
                            class="btn btn-compact"
                            disabled={!props.canMutate || props.busy}
                            onClick={() => {
                              setEditingQueueId(item.id);
                              setEditingQueueText(item.content);
                            }}
                          >
                            Edit
                          </button>
                          <button
                            type="button"
                            class="btn btn-compact btn-danger"
                            disabled={!props.canMutate || props.busy}
                            onClick={() => void props.onQueueAction?.(item.id, "cancel")}
                          >
                            Cancel
                          </button>
                        </>
                      }
                    >
                      <button
                        type="button"
                        class="btn btn-compact btn-primary"
                        onClick={() => {
                          const next = editingQueueText().trim();
                          if (next && props.onQueueAction) {
                            void props.onQueueAction(item.id, "edit", next).then((ok) => {
                              if (ok) setEditingQueueId(null);
                            });
                          }
                        }}
                      >
                        Save
                      </button>
                      <button
                        type="button"
                        class="btn btn-compact"
                        onClick={() => setEditingQueueId(null)}
                      >
                        Cancel
                      </button>
                    </Show>
                  </div>
                </div>
              )}
            </For>
          </div>
        </Show>

        <Show when={(props.contextChips?.length ?? 0) > 0}>
          <div
            class="chip-row"
            aria-label="Attached workspace context chips"
            data-testid="composer-context-chips"
          >
            <For each={props.contextChips ?? []}>
              {(chip) => (
                <span class="comment-chip context-chip" data-chip-kind={chip.kind}>
                  <span class="pill pill-accent pill-mono">{chip.kind}</span>
                  <span class="mono">{chip.label}</span>
                  <button
                    type="button"
                    class="btn btn-compact"
                    aria-label={`Remove context chip ${chip.label}`}
                    onClick={() => props.onRemoveContextChip?.(chip.id)}
                  >
                    ×
                  </button>
                </span>
              )}
            </For>
          </div>
        </Show>

        <Show when={attachedComments().length > 0}>
          <div
            class="chip-row"
            aria-label="Attached diff review comments"
            data-testid="composer-comment-chips"
          >
            <For each={attachedComments()}>
              {(c) => (
                <span class="comment-chip">
                  <span class="mono">
                    {c.file_path}:{c.line_start}
                  </span>
                  <span>{c.body.slice(0, 48)}</span>
                  <button
                    type="button"
                    class="btn btn-compact"
                    aria-label={`Detach review comment on ${c.file_path}`}
                    onClick={() => props.onToggleAttachedComment(c.id)}
                  >
                    ×
                  </button>
                </span>
              )}
            </For>
          </div>
        </Show>

        <Show when={fanoutOpen()}>
          <div class="fanout-panel" data-testid="fanout-picker">
            <div class="rail-header-row">
              <strong>Multi-Harness Fan-Out (2–8 parallel arms → Benchmarks)</strong>
              <button type="button" class="btn btn-compact" onClick={() => setFanoutOpen(false)}>
                Close
              </button>
            </div>
            <div class="chip-row">
              <For each={FANOUT_HARNESS_OPTIONS}>
                {(arm) => (
                  <label class="pill pill-mono pill-interactive">
                    <input
                      type="checkbox"
                      checked={fanoutArms().includes(arm.id)}
                      onChange={() => toggleFanoutArm(arm.id)}
                    />
                    <span>{arm.id}</span>
                  </label>
                )}
              </For>
            </div>
            <div class="composer-footer">
              <span class="muted">{fanoutArms().length} harness(es) selected</span>
              <button
                type="button"
                class="btn btn-primary btn-compact"
                disabled={
                  !props.canMutate ||
                  props.busy ||
                  !currentDraft().trim() ||
                  fanoutArms().length < 2
                }
                onClick={() => void launchFanout()}
                data-testid="launch-fanout-btn"
              >
                Launch {fanoutArms().length} Arms
              </button>
            </div>
          </div>
        </Show>

        <label class="sr-only" for="turn-composer-input">
          Send message or steer active session
        </label>
        <textarea
          ref={(el) => {
            composerEl = el;
          }}
          id="turn-composer-input"
          class="field-textarea"
          placeholder={
            props.canMutate
              ? "Enter steers · Cmd/Ctrl+Enter queues · Shift+Tab Build/Plan · Ctrl+S model · Esc Esc interrupts"
              : "Sign in as an operator to send turns"
          }
          disabled={!props.canMutate || props.busy}
          value={currentDraft()}
          onInput={(ev) => {
            setHistoryCursor(-1);
            setCurrentDraft(ev.currentTarget.value);
          }}
          onKeyDown={handleComposerKeyDown}
        />

        <div class="composer-footer">
          <div class="topbar-group">
            <button
              type="button"
              class={`btn btn-compact ${currentMode() === "plan" ? "btn-primary" : ""}`}
              disabled={!props.canMutate || props.busy}
              onClick={() => props.onToggleInteractionMode?.()}
              title="Toggle Build / Plan (read-only) mode (Shift+Tab; applies on next turn or resume if a turn is already running)"
              data-testid="composer-mode-toggle"
            >
              {currentMode() === "plan" ? "Plan (Read-Only)" : "Build"}
            </button>

            <Show when={props.session}>
              <button
                type="button"
                class="btn btn-compact mono"
                onClick={() => setRoutingOpen(!routingOpen())}
                title="Model / Harness / Effort / Pace Selector (Ctrl/Cmd+S)"
                data-testid="composer-routing-btn"
              >
                {displayHarness()}
                {props.session?.effort ? ` · ${props.session.effort}` : ""} ▾
              </button>
            </Show>

            <div class="nav-tabs" role="radiogroup" aria-label="Delivery mode">
              <button
                type="button"
                role="radio"
                aria-checked={currentDelivery() === "steer" ? "true" : "false"}
                class={`nav-tab${currentDelivery() === "steer" ? " active" : ""}`}
                onClick={() => setCurrentDelivery("steer")}
              >
                Steer
              </button>
              <button
                type="button"
                role="radio"
                aria-checked={currentDelivery() === "queue" ? "true" : "false"}
                class={`nav-tab${currentDelivery() === "queue" ? " active" : ""}`}
                onClick={() => setCurrentDelivery("queue")}
              >
                Queue
              </button>
            </div>
            <button
              type="button"
              class="btn btn-compact"
              disabled={!props.canMutate}
              onClick={() => props.onOpenHandoff()}
            >
              /handoff
            </button>
          </div>

          <div class="topbar-group">
            <Show when={props.onFanOut}>
              <button
                type="button"
                class="btn btn-compact"
                disabled={!props.canMutate || props.busy}
                onClick={() => setFanoutOpen((v) => !v)}
                title="Multi-harness fan-out comparison (or Shift-click Send)"
                data-testid="toggle-fanout-btn"
              >
                Fan-out
              </button>
            </Show>
            <Show when={props.hasNextApproval}>
              <button
                type="button"
                class="btn btn-compact"
                disabled={!props.canMutate || props.busy || !currentDraft().trim()}
                onClick={() => void submitTurn(true)}
              >
                Send &amp; Next Approval
              </button>
            </Show>
            <button
              type="submit"
              class="btn btn-primary btn-compact"
              disabled={!props.canMutate || props.busy || !currentDraft().trim()}
              onClick={(ev) => {
                if (ev.shiftKey && props.onFanOut) {
                  ev.preventDefault();
                  setFanoutOpen(true);
                }
              }}
              data-testid="send-turn-btn"
            >
              Send {currentDelivery() === "steer" ? "Steer" : "Queued"}
            </button>
          </div>
        </div>
      </form>
    </>
  );
}
