import type { ActivityVerbosity, SequencedEvent } from "../generated/protocol";
import type { EphemeralTurnDeltaEntry } from "./store";

export const VERBOSITY_OPTIONS: ReadonlyArray<{
  readonly id: ActivityVerbosity;
  readonly label: string;
}> = [
  { id: "all", label: "Show all" },
  { id: "hide_successful", label: "Hide successful" },
  { id: "hide_all", label: "Hide all" },
  { id: "zen", label: "Zen" },
];

export const INITIAL_MOUNT_BUDGET = 40;
export const BACKFILL_MOUNT_STEP = 60;
export const SERVER_PAGE_MOUNT_STEP = 200;

export type TimelineItem =
  | {
      readonly kind: "message";
      readonly id: string;
      readonly turnId: string;
      readonly role: "user" | "assistant" | "system";
      readonly content: string;
      readonly isFinalAssistant: boolean;
      readonly createdAtMs?: number;
    }
  | {
      readonly kind: "tool";
      readonly id: string;
      readonly turnId: string;
      readonly toolName: string;
      readonly summary: string;
      readonly status: "running" | "succeeded" | "failed" | "blocked";
      readonly argumentsRedacted?: string;
      readonly outputPreview?: string;
      readonly durationMs?: number;
      readonly startedAtMs?: number;
      readonly completedAtMs?: number;
    }
  | {
      readonly kind: "notice";
      readonly id: string;
      readonly tone: "neutral" | "danger" | "warn";
      readonly label: string;
      readonly body: string;
      readonly meta?: string;
      /** Raw identifier for hover text only. */
      readonly detail?: string;
      readonly retryCheckpointTurnId?: string;
    };

export interface MountBudgetWindow {
  readonly items: readonly TimelineItem[];
  readonly hiddenCount: number;
  readonly mountedWeight: number;
  readonly totalWeight: number;
}

/**
 * Formats a tool or turn duration in milliseconds into a compact mono-friendly label.
 */
export function formatDurationMs(durationMs: number): string {
  if (!Number.isFinite(durationMs) || durationMs < 0) {
    return "0ms";
  }
  if (durationMs < 1000) {
    return `${Math.round(durationMs)}ms`;
  }
  if (durationMs < 60_000) {
    const secs = durationMs / 1000;
    return secs < 10 ? `${secs.toFixed(1)}s` : `${Math.round(secs)}s`;
  }
  const totalSeconds = Math.round(durationMs / 1000);
  const minutes = Math.floor(totalSeconds / 60);
  const seconds = totalSeconds % 60;
  return seconds > 0 ? `${minutes}m ${seconds}s` : `${minutes}m`;
}

/**
 * Formats a Unix millisecond timestamp as a short 24-hour clock string (`HH:MM:SS`).
 */
export function formatTimestampShort(timestampMs: number | undefined): string {
  if (timestampMs === undefined || !Number.isFinite(timestampMs)) {
    return "";
  }
  const date = new Date(timestampMs);
  if (Number.isNaN(date.getTime())) {
    return "";
  }
  const hh = String(date.getHours()).padStart(2, "0");
  const mm = String(date.getMinutes()).padStart(2, "0");
  const ss = String(date.getSeconds()).padStart(2, "0");
  return `${hh}:${mm}:${ss}`;
}

/**
 * Computes the static mount-budget weight of a single timeline item.
 * Intentionally independent of transient UI disclosure state so expanding a tool
 * card never shifts the mounted window or evicts items while reading.
 */
export function getTimelineItemWeight(item: TimelineItem): number {
  if (item.kind === "message") {
    if (item.content.length > 6000) {
      return 3;
    }
    if (item.content.length > 2000) {
      return 2;
    }
    return 1;
  }
  return 1;
}

/**
 * Slices a timeline array from its newest tail to stay within an entry-weighted
 * mount budget, always keeping at least the newest item mounted. When
 * `pinnedFirstItemId` is provided (e.g. while scrolled up inspecting scrollback),
 * the window never trims past that item so cards never vanish while reading.
 */
export function sliceTimelineByMountBudget(
  items: readonly TimelineItem[],
  budget: number,
  pinnedFirstItemId?: string | null,
): MountBudgetWindow {
  if (items.length === 0) {
    return { items: [], hiddenCount: 0, mountedWeight: 0, totalWeight: 0 };
  }
  const effectiveBudget = Math.max(1, Math.floor(budget));
  let totalWeight = 0;
  for (const item of items) {
    totalWeight += getTimelineItemWeight(item);
  }

  let mountedWeight = 0;
  let startIndex = items.length;
  for (let i = items.length - 1; i >= 0; i -= 1) {
    const weight = getTimelineItemWeight(items[i]!);
    if (startIndex < items.length && mountedWeight + weight > effectiveBudget) {
      break;
    }
    mountedWeight += weight;
    startIndex = i;
  }

  if (pinnedFirstItemId) {
    const pinnedIdx = items.findIndex((item) => item.id === pinnedFirstItemId);
    if (pinnedIdx !== -1 && pinnedIdx < startIndex) {
      for (let i = pinnedIdx; i < startIndex; i += 1) {
        mountedWeight += getTimelineItemWeight(items[i]!);
      }
      startIndex = pinnedIdx;
    }
  }

  return {
    items: startIndex === 0 ? items : items.slice(startIndex),
    hiddenCount: startIndex,
    mountedWeight,
    totalWeight,
  };
}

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
  const userPromptFromTurnStart = new Map<string, number>();
  const explicitUserContentsByTurn = new Map<string, Set<string>>();
  const toolIndex = new Map<string, number>();
  const lastAssistantByTurn = new Map<string, string>();
  const capturedCheckpointTurns = new Set<string>();

  for (const sequenced of events) {
    const ev = sequenced.event;
    switch (ev.kind) {
      case "turn.started": {
        const trimmedPrompt = ev.prompt.trim();
        const seenExplicit = explicitUserContentsByTurn.get(ev.turn_id);
        if (
          trimmedPrompt.length > 0 &&
          !userPromptFromTurnStart.has(ev.turn_id) &&
          !(seenExplicit && seenExplicit.has(trimmedPrompt))
        ) {
          const id = `user-turn:${ev.turn_id}`;
          const idx = raw.length;
          messageIndex.set(id, idx);
          userPromptFromTurnStart.set(ev.turn_id, idx);
          raw.push({
            kind: "message",
            id,
            turnId: ev.turn_id,
            role: "user",
            content: ev.prompt,
            isFinalAssistant: false,
            createdAtMs: ev.started_at_ms,
          });
        }
        break;
      }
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
        // A steer is always a new message, even when it repeats the opening prompt word for word.
        const isSteer = ev.item_id.startsWith("steer_");
        const turnStartIdx =
          ev.role === "user" && !isSteer ? userPromptFromTurnStart.get(ev.turn_id) : undefined;
        const turnStartItem = turnStartIdx !== undefined ? raw[turnStartIdx] : undefined;
        const matchesInitialPrompt =
          turnStartItem !== undefined &&
          turnStartItem.kind === "message" &&
          turnStartItem.content.trim() === ev.content.trim();
        let canonicalId = ev.item_id;

        if (existingIdx !== undefined) {
          const prev = raw[existingIdx];
          canonicalId = prev && prev.kind === "message" ? prev.id : ev.item_id;
          raw[existingIdx] = {
            kind: "message",
            id: canonicalId,
            turnId: ev.turn_id,
            role: ev.role,
            content: ev.content,
            isFinalAssistant: false,
            createdAtMs: ev.created_at_ms,
          };
        } else if (turnStartIdx !== undefined && matchesInitialPrompt) {
          // Deduplicate exact echo of the initial turn.started prompt in place.
          canonicalId = turnStartItem.id;
          raw[turnStartIdx] = {
            kind: "message",
            id: canonicalId,
            turnId: ev.turn_id,
            role: ev.role,
            content: ev.content,
            isFinalAssistant: false,
            createdAtMs: ev.created_at_ms,
          };
          messageIndex.set(ev.item_id, turnStartIdx);
          userPromptFromTurnStart.delete(ev.turn_id);
        } else {
          // Append distinct messages, including mid-turn steered user prompts.
          messageIndex.set(ev.item_id, raw.length);
          raw.push({
            kind: "message",
            id: ev.item_id,
            turnId: ev.turn_id,
            role: ev.role,
            content: ev.content,
            isFinalAssistant: false,
            createdAtMs: ev.created_at_ms,
          });
        }

        if (ev.role === "user" && !isSteer) {
          let seen = explicitUserContentsByTurn.get(ev.turn_id);
          if (!seen) {
            seen = new Set<string>();
            explicitUserContentsByTurn.set(ev.turn_id, seen);
          }
          seen.add(ev.content.trim());
        } else if (ev.role === "assistant") {
          lastAssistantByTurn.set(ev.turn_id, canonicalId);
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
          ...(ev.arguments_redacted !== undefined
            ? { argumentsRedacted: ev.arguments_redacted }
            : {}),
          startedAtMs: ev.started_at_ms,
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
        const prev = idx !== undefined ? raw[idx] : undefined;
        const prevTool = prev && prev.kind === "tool" ? prev : undefined;
        // Some harnesses only name the tool when it starts and send plain "tool" when it ends.
        const toolName = ev.tool_name === "tool" && prevTool ? prevTool.toolName : ev.tool_name;
        const toolItem: TimelineItem = {
          kind: "tool",
          id: ev.item_id,
          turnId: ev.turn_id,
          toolName,
          summary: ev.summary,
          status: ev.status,
          ...(prevTool?.argumentsRedacted !== undefined
            ? { argumentsRedacted: prevTool.argumentsRedacted }
            : {}),
          ...(ev.output_preview !== undefined ? { outputPreview: ev.output_preview } : {}),
          durationMs: ev.duration_ms,
          ...(prevTool?.startedAtMs !== undefined ? { startedAtMs: prevTool.startedAtMs } : {}),
          completedAtMs: ev.completed_at_ms,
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
        } else if (ev.status === "interrupted") {
          raw.push({
            kind: "notice",
            id: `turn-end-${ev.turn_id}-${sequenced.seq}`,
            tone: "warn",
            label: "Turn interrupted",
            body: ev.summary ?? "Turn was interrupted.",
            ...(ev.error_code !== undefined ? { meta: ev.error_code } : {}),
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
            detail: ev.turn_id,
          });
        } else {
          raw.push({
            kind: "notice",
            id: `ckpt-${sequenced.seq}`,
            tone: "neutral",
            label: "Checkpoint",
            body: `${ev.files_changed} files (+${ev.insertions} -${ev.deletions})`,
            detail: ev.git_ref,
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
      case "git.committed":
        raw.push({
          kind: "notice",
          id: `git-commit-${sequenced.seq}`,
          tone: "neutral",
          label: "Committed",
          body: ev.summary,
          meta: `${ev.branch} · ${ev.commit_sha.slice(0, 7)}`,
        });
        break;
      case "git.pr_opened":
        raw.push({
          kind: "notice",
          id: `git-pr-${sequenced.seq}`,
          tone: "neutral",
          label: `PR #${ev.pr_number} opened`,
          body: `${ev.branch} -> ${ev.base_branch}`,
          meta: ev.pr_url,
        });
        break;
      case "project.registered":
      case "workspace.created":
      case "workspace.updated":
      case "thread.created":
      case "thread.updated":
      case "turn.queued":
      case "turn.queue_updated":
      case "approval.requested":
      case "approval.resolved":
      case "context_edit.appended":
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
      return item.kind !== "tool" || item.status === "failed" || item.status === "blocked";
    }
    // `zen`: keep user prompts, final assistant replies, system notices/errors,
    // non-neutral notices, and failed/blocked tool cards.
    if (item.kind === "tool") {
      return item.status === "failed" || item.status === "blocked";
    }
    if (item.kind === "notice") {
      return item.tone !== "neutral";
    }
    return (
      item.role === "user" ||
      item.role === "system" ||
      (item.role === "assistant" && item.isFinalAssistant)
    );
  });
}

/**
 * Overlays ephemeral streaming `turn_delta` entries onto projected durable timeline items
 * without mutating durable `SequencedEvent[]`. Skips any item already finalized in durable events.
 */
export function mergeEphemeralDeltas(
  items: readonly TimelineItem[],
  deltas: readonly EphemeralTurnDeltaEntry[] | undefined,
): readonly TimelineItem[] {
  if (!deltas || deltas.length === 0) {
    return items;
  }
  const existingIds = new Set<string>();
  for (const item of items) {
    existingIds.add(item.id);
  }
  const extras: TimelineItem[] = [];
  for (const entry of deltas) {
    if (entry.channel !== "text" || existingIds.has(entry.itemId) || entry.content.length === 0) {
      continue;
    }
    extras.push({
      kind: "message",
      id: entry.itemId,
      turnId: entry.turnId,
      role: "assistant",
      content: entry.content,
      isFinalAssistant: true,
      createdAtMs: entry.createdAtMs,
    });
  }
  return extras.length === 0 ? items : [...items, ...extras];
}
