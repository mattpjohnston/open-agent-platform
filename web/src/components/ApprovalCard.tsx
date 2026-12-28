import { Show, createMemo, createSignal } from "solid-js";
import type { ApprovalDecision, ApprovalId, ApprovalRequest } from "../generated/protocol";

export interface ApprovalCardProps {
  readonly approval: ApprovalRequest;
  readonly onResolve: (
    approvalId: ApprovalId,
    decision: ApprovalDecision,
    feedback?: string,
  ) => boolean | void | Promise<boolean | void>;
  readonly error?: string | null;
  readonly busy?: boolean;
}

function isEditableElement(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) {
    return false;
  }
  const tag = target.tagName;
  if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") {
    return true;
  }
  return target.isContentEditable || target.getAttribute("contenteditable") === "true";
}

function hasOpenModalDialog(): boolean {
  return (
    typeof document !== "undefined" &&
    document.querySelector('[role="dialog"][aria-modal="true"]') !== null
  );
}

function isPromiseLike(value: unknown): value is PromiseLike<boolean | void> {
  return (
    typeof value === "object" &&
    value !== null &&
    "then" in value &&
    typeof (value as { then?: unknown }).then === "function"
  );
}

export function ApprovalCard(props: ApprovalCardProps) {
  const [feedback, setFeedback] = createSignal("");
  const [localBusy, setLocalBusy] = createSignal(false);
  const [localError, setLocalError] = createSignal<string | null>(null);
  let cardEl: HTMLDivElement | undefined;

  const isBusy = createMemo(() => Boolean(props.busy) || localBusy());
  const displayError = createMemo(() => props.error ?? localError());
  const alwaysScope = createMemo<string | null>(() => {
    const patterns = props.approval.proposed_always_patterns;
    return patterns && patterns.length > 0 ? patterns.join(", ") : null;
  });

  const scopeId = () => `approval-scope-${props.approval.id}`;

  const triggerResolve = (decision: ApprovalDecision): void => {
    if (isBusy()) {
      return;
    }
    setLocalError(null);
    const fb = decision === "reject" ? feedback().trim() || undefined : undefined;
    try {
      const result: unknown = props.onResolve(props.approval.id, decision, fb);
      if (isPromiseLike(result)) {
        setLocalBusy(true);
        void Promise.resolve(result)
          .catch((err: unknown) => {
            setLocalError(err instanceof Error ? err.message : "Failed to resolve approval.");
          })
          .finally(() => {
            setLocalBusy(false);
          });
      }
    } catch (err: unknown) {
      setLocalError(err instanceof Error ? err.message : "Failed to resolve approval.");
    }
  };

  const handleCardKeyDown = (ev: KeyboardEvent): void => {
    // WCAG 2.1.4: bare single-character shortcuts fire ONLY when this card contains focus.
    if (!cardEl || !cardEl.contains(document.activeElement)) {
      return;
    }
    if (ev.metaKey || ev.ctrlKey || ev.altKey || ev.repeat || ev.isComposing) {
      return;
    }
    if (isEditableElement(ev.target) || hasOpenModalDialog()) {
      return;
    }
    if (ev.key === "1") {
      ev.preventDefault();
      ev.stopPropagation();
      triggerResolve("allow_once");
      return;
    }
    if (ev.key === "2") {
      ev.preventDefault();
      ev.stopPropagation();
      triggerResolve("allow_always");
      return;
    }
    if (ev.key === "3") {
      ev.preventDefault();
      ev.stopPropagation();
      triggerResolve("reject");
    }
  };

  return (
    <div
      ref={(el) => {
        cardEl = el;
      }}
      class="approval-card"
      role="region"
      tabindex={-1}
      aria-label={`Approval required: ${props.approval.title}`}
      aria-busy={isBusy() ? "true" : undefined}
      data-approval-card="true"
      data-approval-id={props.approval.id}
      onKeyDown={handleCardKeyDown}
    >
      <div class="approval-header">
        <h3 class="approval-title">{props.approval.title}</h3>
        <span class="badge badge-warn">{props.approval.kind}</span>
      </div>
      <p class="event-body">{props.approval.summary}</p>
      <Show when={props.approval.arguments_redacted}>
        {(args) => <pre class="event-output">{args()}</pre>}
      </Show>
      <Show when={props.approval.patch_preview}>
        {(patch) => <pre class="event-output">{patch()}</pre>}
      </Show>
      <Show when={alwaysScope()}>
        {(scope) => (
          <div id={scopeId()} class="approval-rule-scope" data-testid="approval-always-rules">
            Allow always covers <span class="mono">{scope()}</span>
          </div>
        )}
      </Show>
      <Show when={displayError()}>
        {(err) => (
          <div class="approval-error" role="alert">
            {err()}
          </div>
        )}
      </Show>
      <input
        type="text"
        class="thread-text-input"
        placeholder="Optional feedback when rejecting..."
        aria-label={`Feedback for ${props.approval.title}`}
        value={feedback()}
        disabled={isBusy()}
        onInput={(ev) => setFeedback(ev.currentTarget.value)}
      />
      <div class="approval-actions">
        <button
          type="button"
          class="btn btn-primary btn-sm"
          aria-label="Allow once"
          aria-keyshortcuts="1"
          disabled={isBusy()}
          onClick={() => triggerResolve("allow_once")}
        >
          <span>{isBusy() ? "Resolving..." : "Allow once"}</span>
          <kbd class="kbd-hint mono shortcut-hint" aria-hidden="true">
            1
          </kbd>
        </button>
        <button
          type="button"
          class="btn btn-sm"
          aria-keyshortcuts="2"
          aria-describedby={alwaysScope() ? scopeId() : undefined}
          disabled={isBusy()}
          onClick={() => triggerResolve("allow_always")}
        >
          <Show
            when={alwaysScope()}
            fallback={
              <>
                <span>Allow always</span>
                <span class="approval-always-scope">(Scope set by agent)</span>
              </>
            }
          >
            <span>Allow always</span>
          </Show>
          <kbd class="kbd-hint mono shortcut-hint" aria-hidden="true">
            2
          </kbd>
        </button>
        <button
          type="button"
          class="btn btn-danger btn-sm"
          aria-label="Reject"
          aria-keyshortcuts="3"
          disabled={isBusy()}
          onClick={() => triggerResolve("reject")}
        >
          <span>Reject</span>
          <kbd class="kbd-hint mono shortcut-hint" aria-hidden="true">
            3
          </kbd>
        </button>
      </div>
    </div>
  );
}
