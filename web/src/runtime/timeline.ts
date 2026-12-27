import type { ActivityVerbosity, SequencedEvent } from "../generated/protocol";

export const VERBOSITY_OPTIONS: ReadonlyArray<{
  readonly id: ActivityVerbosity;
  readonly label: string;
}> = [
  { id: "all", label: "Show all" },
  { id: "hide_successful", label: "Hide successful" },
  { id: "hide_all", label: "Hide all" },
  { id: "zen", label: "Zen" },
];

export type TimelineItem =
  | {
      readonly kind: "message";
      readonly id: string;
      readonly turnId: string;
      readonly role: "user" | "assistant" | "system";
      readonly content: string;
      readonly isFinalAssistant: boolean;
    }
  | {
      readonly kind: "tool";
      readonly id: string;
      readonly turnId: string;
      readonly toolName: string;
      readonly summary: string;
      readonly status: "running" | "succeeded" | "failed" | "blocked";
      readonly outputPreview?: string;
      readonly durationMs?: number;
    }
  | {
      readonly kind: "notice";
      readonly id: string;
      readonly tone: "neutral" | "danger" | "warn";
      readonly label: string;
      readonly body: string;
      readonly meta?: string;
      readonly retryCheckpointTurnId?: string;
    };

/**
 * Pure projection from durable `SequencedEvent[]` to visible timeline cards under
 * the active `ActivityVerbosity` mode (`all`, `hide_successful`, `hide_all`, `zen`).
 */
export function deriveVisibleTimelineItems(
  events: readonly SequencedEvent[],
  verbosity: ActivityVerbosity,
): readonly TimelineItem[] {
  const raw: TimelineItem[] = [];
  const messageIndex = new Map<string, number>();
  const toolIndex = new Map<string, number>();
  const lastAssistantByTurn = new Map<string, string>();
  const capturedCheckpointTurns = new Set<string>();

  for (const sequenced of events) {
    const ev = sequenced.event;
    switch (ev.kind) {
      case "turn.delta": {
        if (ev.channel !== "text") {
          break;
        }
        const existingIdx = messageIndex.get(ev.item_id);
        if (existingIdx !== undefined) {
          const prev = raw[existingIdx];
          if (prev && prev.kind === "message") {
            raw[existingIdx] = { ...prev, content: prev.content + ev.delta };
          }
        } else {
          messageIndex.set(ev.item_id, raw.length);
          raw.push({
            kind: "message",
            id: ev.item_id,
            turnId: ev.turn_id,
            role: "assistant",
            content: ev.delta,
            isFinalAssistant: false,
          });
        }
        lastAssistantByTurn.set(ev.turn_id, ev.item_id);
        break;
      }
      case "turn.message": {
        const existingIdx = messageIndex.get(ev.item_id);
        const item: TimelineItem = {
          kind: "message",
          id: ev.item_id,
          turnId: ev.turn_id,
          role: ev.role,
          content: ev.content,
          isFinalAssistant: false,
        };
        if (existingIdx !== undefined) {
          raw[existingIdx] = item;
        } else {
          messageIndex.set(ev.item_id, raw.length);
          raw.push(item);
        }
        if (ev.role === "assistant") {
          lastAssistantByTurn.set(ev.turn_id, ev.item_id);
        }
        break;
      }
      case "tool.started": {
        const idx = toolIndex.get(ev.item_id);
        const toolItem: TimelineItem = {
          kind: "tool",
          id: ev.item_id,
          turnId: ev.turn_id,
          toolName: ev.tool_name,
          summary: ev.summary,
          status: "running",
        };
        if (idx !== undefined) {
          raw[idx] = toolItem;
        } else {
          toolIndex.set(ev.item_id, raw.length);
          raw.push(toolItem);
        }
        break;
      }
      case "tool.completed": {
        const idx = toolIndex.get(ev.item_id);
        const toolItem: TimelineItem = {
          kind: "tool",
          id: ev.item_id,
          turnId: ev.turn_id,
          toolName: ev.tool_name,
          summary: ev.summary,
          status: ev.status,
          outputPreview: ev.output_preview,
          durationMs: ev.duration_ms,
        };
        if (idx !== undefined) {
          raw[idx] = toolItem;
        } else {
          toolIndex.set(ev.item_id, raw.length);
          raw.push(toolItem);
        }
        break;
      }
      case "turn.completed": {
        if (ev.status === "failed" || ev.status === "blocked" || ev.status === "limited") {
          raw.push({
            kind: "notice",
            id: `turn-end-${ev.turn_id}-${sequenced.seq}`,
            tone: ev.status === "limited" ? "warn" : "danger",
            label: `Turn ${ev.status}`,
            body: ev.summary ?? `Turn ended with status: ${ev.status}`,
            meta: ev.error_code,
          });
        }
        break;
      }
      case "security.redacted":
      case "security.blocked":
        raw.push({
          kind: "notice",
          id: `sec-${sequenced.seq}`,
          tone: ev.kind === "security.blocked" ? "danger" : "warn",
          label: ev.kind === "security.blocked" ? "Security blocked" : "Output redacted",
          body: ev.detail_summary,
          meta: ev.reason_code,
        });
        break;
      case "checkpoint.captured":
        capturedCheckpointTurns.add(ev.turn_id);
        if (ev.skipped_non_git) {
          raw.push({
            kind: "notice",
            id: `ckpt-skip-${sequenced.seq}`,
            tone: "neutral",
            label: "Checkpoint skipped",
            body: "Non-Git workspace (no Git checkpoint created)",
            meta: ev.turn_id,
          });
        } else {
          raw.push({
            kind: "notice",
            id: `ckpt-${sequenced.seq}`,
            tone: "neutral",
            label: "Checkpoint",
            body: `${ev.files_changed} files (+${ev.insertions} -${ev.deletions})`,
            meta: ev.git_ref,
          });
        }
        break;
      case "checkpoint.failed":
        raw.push({
          kind: "notice",
          id: `ckpt-fail-${ev.turn_id}-${sequenced.seq}`,
          tone: "danger",
          label: "Checkpoint failed",
          body: ev.message,
          meta: ev.error_code,
          retryCheckpointTurnId: ev.turn_id,
        });
        break;
      case "project.registered":
      case "workspace.created":
      case "workspace.updated":
      case "thread.created":
      case "thread.updated":
      case "turn.started":
      case "turn.queued":
      case "turn.queue_updated":
      case "approval.requested":
      case "approval.resolved":
      case "context_edit.appended":
      case "git.committed":
      case "git.pr_opened":
        break;
      default: {
        const _exhaustive: never = ev;
        void _exhaustive;
        break;
      }
    }
  }

  const annotated = raw.map((item): TimelineItem => {
    if (item.kind === "message" && item.role === "assistant") {
      return {
        ...item,
        isFinalAssistant: lastAssistantByTurn.get(item.turnId) === item.id,
      };
    }
    if (
      item.kind === "notice" &&
      item.retryCheckpointTurnId &&
      capturedCheckpointTurns.has(item.retryCheckpointTurnId)
    ) {
      return {
        kind: item.kind,
        id: item.id,
        tone: item.tone,
        label: item.label,
        body: item.body,
        meta: item.meta,
      };
    }
    return item;
  });

  return annotated.filter((item) => {
    if (verbosity === "all") {
      return true;
    }
    if (verbosity === "hide_successful") {
      return item.kind !== "tool" || item.status !== "succeeded";
    }
    if (verbosity === "hide_all") {
      return item.kind !== "tool";
    }
    if (item.kind === "tool") {
      return false;
    }
    if (item.kind === "notice") {
      return item.tone !== "neutral";
    }
    return item.role === "user" || (item.role === "assistant" && item.isFinalAssistant);
  });
}
