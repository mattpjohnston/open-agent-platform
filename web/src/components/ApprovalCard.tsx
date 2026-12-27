import { Show, createSignal } from "solid-js";
import type { ApprovalDecision, ApprovalId, ApprovalRequest } from "../generated/protocol";

export interface ApprovalCardProps {
  readonly approval: ApprovalRequest;
  readonly onResolve: (
    approvalId: ApprovalId,
    decision: ApprovalDecision,
    feedback?: string,
  ) => void;
}

export function ApprovalCard(props: ApprovalCardProps) {
  const [feedback, setFeedback] = createSignal("");

  return (
    <div
      class="approval-card"
      role="region"
      aria-label={`Approval required: ${props.approval.title}`}
      data-approval-id={props.approval.id}
    >
      <div class="event-header">
        <strong>{props.approval.title}</strong>
        <span class="badge badge-warn">{props.approval.kind}</span>
      </div>
      <p class="event-body">{props.approval.summary}</p>
      <Show when={props.approval.arguments_redacted}>
        {(args) => <pre class="event-output">{args()}</pre>}
      </Show>
      <Show when={props.approval.patch_preview}>
        {(patch) => <pre class="event-output">{patch()}</pre>}
      </Show>
      <Show when={props.approval.proposed_always_patterns?.length}>
        <div class="text-xs text-muted mono">
          Always rules: {props.approval.proposed_always_patterns?.join(", ")}
        </div>
      </Show>
      <input
        type="text"
        class="pty-input"
        placeholder="Optional feedback when rejecting..."
        aria-label={`Feedback for ${props.approval.title}`}
        value={feedback()}
        onInput={(ev) => setFeedback(ev.currentTarget.value)}
      />
      <div class="approval-actions">
        <button
          type="button"
          class="btn btn-ok btn-sm"
          onClick={() => props.onResolve(props.approval.id, "allow_once")}
        >
          Allow once
        </button>
        <button
          type="button"
          class="btn btn-primary btn-sm"
          onClick={() => props.onResolve(props.approval.id, "allow_always")}
        >
          Allow always
        </button>
        <button
          type="button"
          class="btn btn-danger btn-sm"
          onClick={() =>
            props.onResolve(props.approval.id, "reject", feedback().trim() || undefined)
          }
        >
          Reject
        </button>
      </div>
    </div>
  );
}
