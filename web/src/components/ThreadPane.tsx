import { For, Show, createEffect, createMemo, createSignal, onSettled, untrack } from "solid-js";
import type {
  GateRecord,
  RunEventRecord,
  SecretPromptRequestRecord,
  SessionReviewCommentRecord,
  ToolPermissionRequestRecord,
} from "../api";
import { matchesQuery, stripAnsi } from "../text";

export type ActivityVerbosity = "all" | "hide_successful" | "zen";

export interface ThreadPaneProps {
  sessionId: string;
  events: RunEventRecord[];
  permissions: ToolPermissionRequestRecord[];
  secretPrompts: SecretPromptRequestRecord[];
  gates: GateRecord[];
  comments: SessionReviewCommentRecord[];
  attachedCommentIds: string[];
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

function isSuccessfulRoutineEvent(ev: RunEventRecord): boolean {
  const status = (ev.metadata?.status ?? "").toLowerCase();
  const kind = ev.type.toLowerCase();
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

export function ThreadPane(props: ThreadPaneProps) {
  const [verbosity, setVerbosity] = createSignal<ActivityVerbosity>("all");
  const [filterQuery, setFilterQuery] = createSignal("");
  const [delivery, setDelivery] = createSignal<"steer" | "queue">("steer");
  const [draft, setDraft] = createSignal("");
  const [atTail, setAtTail] = createSignal(true);
  const [unseenCount, setUnseenCount] = createSignal(0);
  const [secretInputs, setSecretInputs] = createSignal<Record<string, string>>({});
  const [gateNotes, setGateNotes] = createSignal<Record<string, string>>({});

  let streamEl: HTMLDivElement | undefined;
  let lastSessionId = "";
  let prevEventCount = 0;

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
  const pendingGates = createMemo(() => props.gates.filter((g) => g.decision === "pending"));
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

  onSettled(() => {
    if (untrack(() => atTail()) && streamEl) {
      streamEl.scrollTop = streamEl.scrollHeight;
    }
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

  const submitTurn = async (goNextApproval: boolean): Promise<void> => {
    const text = draft().trim();
    if (!text || !props.canMutate || props.busy) {
      return;
    }
    const ok = await props.onSendTurn(delivery(), text, goNextApproval);
    if (ok) {
      setDraft("");
    }
  };

  const handleComposerKeyDown = (ev: KeyboardEvent): void => {
    if ((ev.metaKey || ev.ctrlKey) && ev.key === "Enter") {
      ev.preventDefault();
      void submitTurn(ev.shiftKey);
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
        <For each={pendingPermissions()}>
          {(perm) => (
            <section
              class="attention-card"
              aria-label={`Tool permission request: ${perm.tool_name}`}
              data-testid={`permission-card-${perm.id}`}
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
                  Approve Tool
                </button>
                <button
                  type="button"
                  class="btn btn-danger btn-compact"
                  disabled={!props.canMutate || props.busy}
                  onClick={() => void props.onResolvePermission(perm.id, "reject")}
                >
                  Reject Tool
                </button>
                <Show when={!props.canMutate}>
                  <span class="muted">Read-only viewer role</span>
                </Show>
              </div>
            </section>
          )}
        </For>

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

        <For each={pendingGates()}>
          {(gate) => (
            <section class="attention-card" aria-label={`Governance gate ${gate.id}`}>
              <div class="attention-header">
                <div>
                  <span class="pill pill-warn">Gate: {gate.kind}</span>{" "}
                  <span class="mono muted">{gate.id}</span>
                </div>
                <span class="muted">{gate.assignee || "unassigned"}</span>
              </div>
              <p class="event-body">{gate.reason || "Human adjudication requested"}</p>
              <div class="topbar-group">
                <label class="sr-only" for={`gate-note-${gate.id}`}>
                  Resolution note
                </label>
                <input
                  id={`gate-note-${gate.id}`}
                  class="field-input"
                  type="text"
                  placeholder="Optional note…"
                  value={gateNotes()[gate.id] ?? ""}
                  onInput={(ev) => {
                    const val = ev.currentTarget.value;
                    setGateNotes((prev) => ({ ...prev, [gate.id]: val }));
                  }}
                />
                <button
                  type="button"
                  class="btn btn-approve btn-compact"
                  disabled={!props.canMutate || props.busy}
                  onClick={() =>
                    void props.onResolveGate(gate.id, "approve", gateNotes()[gate.id] ?? "")
                  }
                >
                  Approve
                </button>
                <button
                  type="button"
                  class="btn btn-danger btn-compact"
                  disabled={!props.canMutate || props.busy}
                  onClick={() =>
                    void props.onResolveGate(gate.id, "reject", gateNotes()[gate.id] ?? "")
                  }
                >
                  Reject
                </button>
              </div>
            </section>
          )}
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
                          ev.metadata?.status === "failed" || ev.metadata?.status === "rejected"
                            ? "pill-danger"
                            : ""
                        }`}
                      >
                        {ev.metadata?.status}
                      </span>
                    </Show>
                    <span class="mono">{new Date(ev.timestamp).toLocaleTimeString()}</span>
                  </div>

                  <Show when={isTool()} fallback={<p class="event-body">{cleanSummary()}</p>}>
                    <details class="tool-details">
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
                        <pre class="mono-pre">{outputText()}</pre>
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

      <form
        class="composer"
        onSubmit={(ev) => {
          ev.preventDefault();
          void submitTurn(false);
        }}
      >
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

        <label class="sr-only" for="turn-composer-input">
          Send message or steer active session
        </label>
        <textarea
          id="turn-composer-input"
          class="field-textarea"
          placeholder={
            props.canMutate
              ? "Steer or queue next turn… (Cmd/Ctrl+Enter sends; Shift adds Go Next Approval)"
              : "Sign in as an operator to send turns"
          }
          disabled={!props.canMutate || props.busy}
          value={draft()}
          onInput={(ev) => setDraft(ev.currentTarget.value)}
          onKeyDown={handleComposerKeyDown}
        />

        <div class="composer-footer">
          <div class="topbar-group">
            <div class="nav-tabs" role="radiogroup" aria-label="Delivery mode">
              <button
                type="button"
                role="radio"
                aria-checked={delivery() === "steer" ? "true" : "false"}
                class={`nav-tab${delivery() === "steer" ? " active" : ""}`}
                onClick={() => setDelivery("steer")}
              >
                Steer
              </button>
              <button
                type="button"
                role="radio"
                aria-checked={delivery() === "queue" ? "true" : "false"}
                class={`nav-tab${delivery() === "queue" ? " active" : ""}`}
                onClick={() => setDelivery("queue")}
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
            <Show when={props.hasNextApproval}>
              <button
                type="button"
                class="btn btn-compact"
                disabled={!props.canMutate || props.busy || !draft().trim()}
                onClick={() => void submitTurn(true)}
              >
                Send &amp; Next Approval
              </button>
            </Show>
            <button
              type="submit"
              class="btn btn-primary btn-compact"
              disabled={!props.canMutate || props.busy || !draft().trim()}
              data-testid="send-turn-btn"
            >
              Send {delivery() === "steer" ? "Steer" : "Queued"}
            </button>
          </div>
        </div>
      </form>
    </>
  );
}
