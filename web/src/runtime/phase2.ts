import type { GitCommitSummary, SessionRecordItem } from "../generated/protocol";

export const MAX_SESSION_IMPORT_BYTES = 512 * 1024;
// Leave headroom below the 1 MiB WebSocket frame limit after JSON string escaping.
export const MAX_IMPORT_JSON_FRAME_BYTES = 900 * 1024;
export const MAX_RESTACK_JSON_PAYLOAD_BYTES = MAX_IMPORT_JSON_FRAME_BYTES;

const utf8Encoder = new TextEncoder();

export function utf8ByteLength(text: string): number {
  return utf8Encoder.encode(text).byteLength;
}

export interface SearchSnippetSegment {
  readonly text: string;
  readonly highlight: boolean;
}

/**
 * Splits FTS5 `[match]` bracket markers into plain JSX segments so search snippets
 * never rely on `innerHTML`.
 */
export function parseSearchSnippetSegments(snippet: string): readonly SearchSnippetSegment[] {
  if (!snippet) {
    return [];
  }
  const segments: SearchSnippetSegment[] = [];
  let cursor = 0;
  while (cursor < snippet.length) {
    const open = snippet.indexOf("[", cursor);
    if (open < 0) {
      segments.push({ text: snippet.slice(cursor), highlight: false });
      break;
    }
    const close = snippet.indexOf("]", open + 1);
    if (close < 0) {
      segments.push({ text: snippet.slice(cursor), highlight: false });
      break;
    }
    if (open > cursor) {
      segments.push({ text: snippet.slice(cursor, open), highlight: false });
    }
    const inner = snippet.slice(open + 1, close);
    if (inner === "REDACTED") {
      segments.push({ text: "[REDACTED]", highlight: false });
    } else if (inner.length > 0) {
      segments.push({ text: inner, highlight: true });
    } else {
      segments.push({ text: "[]", highlight: false });
    }
    cursor = close + 1;
  }
  return segments;
}

export type GuidanceTriggerKind = "always" | "glob" | "subtree" | "skill";

export interface ParsedGuidanceEntry {
  readonly source: string;
  readonly tier: string;
  readonly trigger: GuidanceTriggerKind;
  readonly bytes: number;
  readonly projectedTokens: number;
  readonly deduplicated: boolean;
  readonly loaded: boolean;
  readonly matchedBy?: string;
  readonly shadowedBy?: string;
}

export interface ParsedSkippedGuidance {
  readonly source: string;
  readonly reason: string;
}

export interface ParsedGuidanceInspection {
  readonly isolated: boolean;
  readonly isolationEnv: string;
  readonly isolationReason?: string;
  readonly basePromptBytes: number;
  readonly basePromptProjectedTokens: number;
  readonly lazyEmittedBytes: number;
  readonly lazyEmittedProjectedTokens: number;
  readonly skillIndexBytes: number;
  readonly skillIndexProjectedTokens: number;
  readonly skillBodyLoadedBytes: number;
  readonly skillBodyLoadedProjectedTokens: number;
  readonly mcpDetected: boolean;
  readonly mcpPolicy: string;
  readonly entries: readonly ParsedGuidanceEntry[];
  readonly skipped: readonly ParsedSkippedGuidance[];
}

function asString(value: unknown, fallback = ""): string {
  return typeof value === "string" ? value : fallback;
}

function asOptionalString(value: unknown): string | undefined {
  return typeof value === "string" && value.length > 0 ? value : undefined;
}

function asNumber(value: unknown): number {
  return typeof value === "number" && Number.isFinite(value) ? value : 0;
}

function asBoolean(value: unknown): boolean {
  return value === true;
}

function asRecord(value: unknown): Record<string, unknown> | null {
  return value !== null && typeof value === "object" && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : null;
}

function parseTrigger(value: unknown): GuidanceTriggerKind {
  if (value === "always" || value === "glob" || value === "subtree" || value === "skill") {
    return value;
  }
  return "always";
}

export function parseGuidanceInspection(raw: Record<string, unknown>): ParsedGuidanceInspection {
  const entriesRaw = Array.isArray(raw.entries) ? raw.entries : [];
  const entries: ParsedGuidanceEntry[] = [];
  for (const item of entriesRaw) {
    const rec = asRecord(item);
    if (!rec) {
      continue;
    }
    entries.push({
      source: asString(rec.source, "(unknown)"),
      tier: asString(rec.tier, "unknown"),
      trigger: parseTrigger(rec.trigger),
      bytes: asNumber(rec.bytes),
      projectedTokens: asNumber(rec.projected_tokens),
      deduplicated: asBoolean(rec.deduplicated),
      loaded: asBoolean(rec.loaded),
      matchedBy: asOptionalString(rec.matched_by),
      shadowedBy: asOptionalString(rec.shadowed_by),
    });
  }

  const skippedRaw = Array.isArray(raw.skipped) ? raw.skipped : [];
  const skipped: ParsedSkippedGuidance[] = [];
  for (const item of skippedRaw) {
    const rec = asRecord(item);
    if (!rec) {
      continue;
    }
    skipped.push({
      source: asString(rec.source, "(unknown)"),
      reason: asString(rec.reason, "unknown"),
    });
  }

  const mcp = asRecord(raw.mcp_policy);
  return {
    isolated: asBoolean(raw.isolated),
    isolationEnv: asString(raw.isolation_env, "OAP_IGNORE_GUIDANCE_FILES"),
    isolationReason: asOptionalString(raw.isolation_reason),
    basePromptBytes: asNumber(raw.base_prompt_bytes),
    basePromptProjectedTokens: asNumber(raw.base_prompt_projected_tokens),
    lazyEmittedBytes: asNumber(raw.lazy_emitted_bytes),
    lazyEmittedProjectedTokens: asNumber(raw.lazy_emitted_projected_tokens),
    skillIndexBytes: asNumber(raw.skill_index_bytes),
    skillIndexProjectedTokens: asNumber(raw.skill_index_projected_tokens),
    skillBodyLoadedBytes: asNumber(raw.skill_body_loaded_bytes),
    skillBodyLoadedProjectedTokens: asNumber(raw.skill_body_loaded_projected_tokens),
    mcpDetected: mcp ? asBoolean(mcp.detected) : false,
    mcpPolicy: mcp ? asString(mcp.policy, "absent") : "absent",
    entries,
    skipped,
  };
}

export interface FormattedSessionRecordSummary {
  readonly kindLabel: string;
  readonly itemId?: string;
  readonly role?: string;
  readonly body: string;
}

export function formatSessionRecordSummary(
  record: SessionRecordItem,
): FormattedSessionRecordSummary {
  const ev = record.event;
  switch (ev.kind) {
    case "turn.started":
      return {
        kindLabel: "Turn started",
        itemId: ev.turn_id,
        role: "user",
        body: ev.prompt,
      };
    case "turn.message":
      return {
        kindLabel: "Message",
        itemId: ev.item_id,
        role: ev.role,
        body: ev.content,
      };
    case "turn.delta":
      return {
        kindLabel: `Delta (${ev.channel})`,
        itemId: ev.item_id,
        body: ev.delta,
      };
    case "tool.started":
      return {
        kindLabel: `Tool started: ${ev.tool_name}`,
        itemId: ev.item_id,
        body: ev.summary,
      };
    case "tool.completed":
      return {
        kindLabel: `Tool ${ev.status}: ${ev.tool_name}`,
        itemId: ev.item_id,
        body: ev.summary,
      };
    case "turn.completed":
      return {
        kindLabel: `Turn ${ev.status}`,
        itemId: ev.turn_id,
        body: ev.summary ?? "(no summary)",
      };
    case "context_edit.appended":
      return {
        kindLabel: `Context edit (${ev.op})`,
        itemId: ev.target_item_id,
        body: ev.replacement_text ?? "Omitted from effective context.",
      };
    case "security.redacted":
      return {
        kindLabel: "Security redacted",
        body: `${ev.reason_code}: ${ev.detail_summary}`,
      };
    case "security.blocked":
      return {
        kindLabel: "Security blocked",
        body: `${ev.reason_code}: ${ev.detail_summary}`,
      };
    case "checkpoint.captured":
      return {
        kindLabel: "Checkpoint captured",
        itemId: ev.turn_id,
        body: `${ev.git_ref} (${ev.diff_sha256.slice(0, 12)})`,
      };
    case "checkpoint.failed":
      return {
        kindLabel: "Checkpoint failed",
        itemId: ev.turn_id,
        body: ev.message,
      };
    case "approval.requested":
      return {
        kindLabel: "Approval requested",
        itemId: ev.approval.id,
        body: ev.approval.title,
      };
    case "approval.resolved":
      return {
        kindLabel: `Approval ${ev.decision}`,
        itemId: ev.approval_id,
        body: ev.feedback ?? "",
      };
    case "turn.queued":
      return {
        kindLabel: `Queued (${ev.delivery_mode})`,
        itemId: ev.queue_item_id,
        body: ev.prompt,
      };
    case "turn.queue_updated":
      return {
        kindLabel: "Queue updated",
        body: `${ev.queue.length} queued`,
      };
    case "git.committed":
      return {
        kindLabel: "Git commit",
        body: `${ev.commit_sha.slice(0, 7)} on ${ev.branch}`,
      };
    case "git.pr_opened":
      return {
        kindLabel: "Pull request opened",
        body: `#${ev.pr_number} (${ev.branch} -> ${ev.base_branch})`,
      };
    case "thread.created":
      return { kindLabel: "Thread created", body: ev.thread.title };
    case "thread.updated":
      return { kindLabel: "Thread updated", body: `${ev.thread.title} (${ev.thread.status})` };
    case "project.registered":
      return { kindLabel: "Project registered", body: ev.project.name };
    case "workspace.created":
      return { kindLabel: "Workspace created", body: ev.workspace.name };
    case "workspace.updated":
      return { kindLabel: "Workspace updated", body: ev.workspace.name };
  }
}

export interface RestackManualBlock {
  readonly shas: readonly string[];
  readonly text: string;
  readonly hadRedactedPreview?: boolean;
  readonly needsReconciliation?: boolean;
  readonly disputedTexts?: readonly string[];
  readonly hasEmptyDispute?: boolean;
}

export interface RestackGroupRestorePoint {
  readonly trimmedMessage: string;
  readonly manualBlocks: readonly RestackManualBlock[];
}

export interface RestackDormantDisputes {
  readonly texts: readonly string[];
  readonly empty: boolean;
}

export interface RestackDraftGroup {
  readonly id: string;
  readonly message: string;
  readonly commits: readonly string[];
  readonly originalSha?: string;
  readonly userEdited: boolean;
  readonly hadRedactedPreview?: boolean;
  readonly manualBlocks?: readonly RestackManualBlock[];
  readonly needsReconciliation?: boolean;
  readonly restorePoint?: RestackGroupRestorePoint;
  readonly dormantDisputes?: RestackDormantDisputes;
  readonly dormantRedactedDrafts?: readonly string[];
  readonly textKey?: number;
}

export interface RestackMessageSegment {
  readonly shas: readonly string[];
  readonly text: string;
  readonly hadRedactedPreview?: boolean;
  readonly needsReconciliation?: boolean;
}

export interface RestackDraftValidation {
  readonly valid: boolean;
  readonly reason: string | null;
}

export function normalizeDisputeText(text: string): string {
  return normalizeLineEndings(text).trim().replace(/\s+/g, " ");
}

function cloneManualBlock(b: RestackManualBlock): RestackManualBlock {
  return {
    shas: [...b.shas],
    text: b.text,
    ...(b.hadRedactedPreview ? { hadRedactedPreview: true } : {}),
    ...(b.needsReconciliation ? { needsReconciliation: true } : {}),
    ...(b.disputedTexts && b.disputedTexts.length > 0
      ? { disputedTexts: [...b.disputedTexts] }
      : {}),
    ...(b.hasEmptyDispute ? { hasEmptyDispute: true } : {}),
  };
}

function blockDisputedTexts(block: RestackManualBlock): string[] {
  if (block.disputedTexts && block.disputedTexts.length > 0) {
    return [...block.disputedTexts];
  }
  const norm = normalizeDisputeText(block.text);
  return norm.length > 0 ? [norm] : [];
}

export function collectGroupDisputes(group: RestackDraftGroup): RestackDormantDisputes {
  const texts = new Set<string>(group.dormantDisputes?.texts ?? []);
  let empty = Boolean(group.dormantDisputes?.empty);
  for (const b of group.manualBlocks ?? []) {
    if (b.hasEmptyDispute) {
      empty = true;
    }
    const list =
      b.disputedTexts && b.disputedTexts.length > 0
        ? b.disputedTexts
        : b.needsReconciliation
          ? blockDisputedTexts(b)
          : [];
    for (const disputed of list) {
      if (disputed.length > 0) {
        texts.add(disputed);
      }
    }
  }
  return { texts: [...texts], empty };
}

function redactedDraftFingerprint(trimmed: string): string {
  let h1 = 0x811c9dc5;
  let h2 = 0x9e3779b1;
  let h3 = 0x85ebca77;
  let h4 = 0xc2b2ae3d;
  for (let i = 0; i < trimmed.length; i += 1) {
    const c = trimmed.charCodeAt(i);
    h1 = Math.imul(h1 ^ c, 0x01000193);
    h2 = Math.imul(h2 ^ (c + i), 0x85ebca6b);
    h3 = Math.imul((h3 << 5) - h3 + c, 0xc2b2ae35);
    h4 = Math.imul(h4 ^ ((c << 7) | (c >>> 25)) ^ i, 0x27d4eb2f);
  }
  h1 = Math.imul(h1 ^ (h1 >>> 16), 0x85ebca6b);
  h2 = Math.imul(h2 ^ (h2 >>> 15), 0xc2b2ae35);
  h3 = Math.imul(h3 ^ (h3 >>> 13), 0x27d4eb2f);
  h4 = Math.imul(h4 ^ (h4 >>> 16), 0x01000193);
  return `${trimmed.length}:${(h1 >>> 0).toString(16)}:${(h2 >>> 0).toString(16)}:${(h3 >>> 0).toString(16)}:${(h4 >>> 0).toString(16)}`;
}

export function rememberRedactedDraft(group: RestackDraftGroup): readonly string[] | undefined {
  if (!group.hadRedactedPreview) {
    return group.dormantRedactedDrafts;
  }
  const trimmed = normalizeLineEndings(group.message).trim();
  if (!trimmed.includes("[REDACTED]")) {
    return group.dormantRedactedDrafts;
  }
  const fp = redactedDraftFingerprint(trimmed);
  if (group.dormantRedactedDrafts?.includes(fp)) {
    return group.dormantRedactedDrafts;
  }
  return [...(group.dormantRedactedDrafts ?? []), fp];
}

export function matchesDormantRedactedDraft(
  group: RestackDraftGroup,
  trimmedMessage: string,
): boolean {
  if (
    !trimmedMessage.includes("[REDACTED]") ||
    !group.dormantRedactedDrafts ||
    group.dormantRedactedDrafts.length === 0
  ) {
    return false;
  }
  return group.dormantRedactedDrafts.includes(redactedDraftFingerprint(trimmedMessage));
}

export function pruneManualBlocks(
  blocks: readonly RestackManualBlock[] | undefined,
  commits: readonly string[],
): RestackManualBlock[] {
  if (!blocks || blocks.length === 0 || commits.length === 0) {
    return [];
  }
  const allowed = new Set(commits);
  const pruned: RestackManualBlock[] = [];
  for (const block of blocks) {
    const kept = block.shas.filter((sha) => allowed.has(sha));
    if (kept.length > 0) {
      const newlySplit = block.shas.length > 1 && kept.length < block.shas.length;
      const needsReconciliation = Boolean(block.needsReconciliation) || newlySplit;
      const existingDisputed = block.disputedTexts
        ? [...block.disputedTexts]
        : block.needsReconciliation
          ? blockDisputedTexts(block)
          : [];
      const currentNorm = normalizeDisputeText(block.text);
      const disputedTexts =
        newlySplit && currentNorm.length > 0
          ? Array.from(new Set([...existingDisputed, currentNorm]))
          : existingDisputed;
      const hasEmptyDispute =
        Boolean(block.hasEmptyDispute) || (newlySplit && currentNorm.length === 0);
      pruned.push({
        shas: kept,
        text: block.text,
        ...(block.hadRedactedPreview ? { hadRedactedPreview: true } : {}),
        ...(needsReconciliation ? { needsReconciliation: true } : {}),
        ...(disputedTexts.length > 0 ? { disputedTexts } : {}),
        ...(hasEmptyDispute ? { hasEmptyDispute: true } : {}),
      });
    }
  }
  return pruned;
}

export interface RestackEditReconciliation {
  readonly manualBlocks: RestackManualBlock[];
  readonly clearedCommitEdits: readonly string[];
  readonly dormantDisputes?: RestackDormantDisputes;
  readonly restoredOriginals?: boolean;
}

export function normalizeLineEndings(text: string): string {
  return text.replace(/\r\n?/g, "\n");
}

export function originalCommitText(
  sha: string,
  bySha: ReadonlyMap<string, GitCommitSummary>,
): string {
  const meta = bySha.get(sha);
  return normalizeLineEndings(meta?.message ?? meta?.subject ?? "").trim();
}

export function computeGroupMessageSegments(
  commits: readonly string[],
  bySha: ReadonlyMap<string, GitCommitSummary>,
  commitEdits?: Readonly<Record<string, string>>,
  manualBlocks?: readonly RestackManualBlock[],
  redactedCommitEdits?: Readonly<Record<string, boolean>>,
): RestackMessageSegment[] {
  const prunedBlocks = pruneManualBlocks(manualBlocks, commits);
  const blockBySha = new Map<string, RestackManualBlock>();
  for (const block of prunedBlocks) {
    for (const sha of block.shas) {
      if (!blockBySha.has(sha)) {
        blockBySha.set(sha, block);
      }
    }
  }
  const emittedBlocks = new Set<RestackManualBlock>();
  const segments: RestackMessageSegment[] = [];
  for (const sha of commits) {
    const block = blockBySha.get(sha);
    if (block) {
      if (!emittedBlocks.has(block)) {
        emittedBlocks.add(block);
        const normalized = normalizeLineEndings(block.text);
        segments.push({
          shas: [...block.shas],
          text: normalized.trim(),
          ...(block.hadRedactedPreview ? { hadRedactedPreview: true } : {}),
          ...(block.needsReconciliation ? { needsReconciliation: true } : {}),
        });
      }
      continue;
    }
    const meta = bySha.get(sha);
    const raw = normalizeLineEndings(commitEdits?.[sha] ?? meta?.message ?? meta?.subject ?? "");
    segments.push({
      shas: [sha],
      text: raw.trim(),
      ...(meta?.message_redacted || redactedCommitEdits?.[sha] ? { hadRedactedPreview: true } : {}),
    });
  }
  return segments;
}

export function reconcileEditedGroupManualBlocks(
  group: RestackDraftGroup,
  nextMessage: string,
  bySha: ReadonlyMap<string, GitCommitSummary>,
  commitEdits?: Readonly<Record<string, string>>,
  redactedCommitEdits?: Readonly<Record<string, boolean>>,
): RestackEditReconciliation {
  const collected = collectGroupDisputes(group);
  const dormantDisputes = collected.texts.length > 0 || collected.empty ? collected : undefined;
  const normalizedNext = normalizeLineEndings(nextMessage);
  const nextTrimmed = normalizedNext.trim();
  const prevTrimmed = normalizeLineEndings(group.message).trim();
  if (nextTrimmed === prevTrimmed) {
    return {
      manualBlocks: (group.manualBlocks ?? []).map(cloneManualBlock),
      clearedCommitEdits: [],
      ...(dormantDisputes ? { dormantDisputes } : {}),
    };
  }
  const matchesOriginals =
    group.commits.length > 0 &&
    group.commits.every((sha) => bySha.has(sha) && originalCommitText(sha, bySha).length > 0) &&
    nextTrimmed === group.commits.map((sha) => originalCommitText(sha, bySha)).join("\n\n");
  // Check the card's last rebuilt restore point before baseline/originals so undo preserves
  // confirmed, cleared, and merged edits even when joined text matches the original commits.
  if (group.restorePoint && nextTrimmed === group.restorePoint.trimmedMessage) {
    const hasNoCommitEdits = group.commits.every((sha) => commitEdits?.[sha] === undefined);
    const restoredOriginals =
      matchesOriginals && hasNoCommitEdits && group.restorePoint.manualBlocks.length === 0;
    return {
      manualBlocks: group.restorePoint.manualBlocks.map(cloneManualBlock),
      clearedCommitEdits: [],
      ...(dormantDisputes ? { dormantDisputes } : {}),
      ...(restoredOriginals ? { restoredOriginals: true } : {}),
    };
  }
  // Check the user's single-commit edits baseline before original commit text so moving a
  // paragraph or trailer between adjacent commits does not revert on undo.
  const baselineSegments = computeGroupMessageSegments(
    group.commits,
    bySha,
    commitEdits,
    [],
    redactedCommitEdits,
  );
  const activeBaseline = baselineSegments.filter((s) => s.text.length > 0);
  if (
    activeBaseline.length === group.commits.length &&
    nextTrimmed === activeBaseline.map((s) => s.text).join("\n\n")
  ) {
    const hasNoCommitEdits = group.commits.every((sha) => commitEdits?.[sha] === undefined);
    return {
      manualBlocks: [],
      clearedCommitEdits: [],
      ...(dormantDisputes ? { dormantDisputes } : {}),
      ...(matchesOriginals && hasNoCommitEdits ? { restoredOriginals: true } : {}),
    };
  }
  if (matchesOriginals) {
    return {
      manualBlocks: [],
      clearedCommitEdits: group.commits.filter((sha) => commitEdits?.[sha] !== undefined),
      ...(dormantDisputes ? { dormantDisputes } : {}),
      restoredOriginals: true,
    };
  }
  const revivedRedacted = matchesDormantRedactedDraft(group, nextTrimmed);
  const groupHadRedacted = Boolean(group.hadRedactedPreview || revivedRedacted);
  const allDisputed = collected.texts;
  const hasEmptyDispute = collected.empty;
  const nextDisputeNorm = normalizeDisputeText(normalizedNext);
  const stillDisputed = hasEmptyDispute || allDisputed.some((d) => nextDisputeNorm.includes(d));
  return {
    manualBlocks: [
      {
        shas: [...group.commits],
        text: normalizedNext,
        ...(groupHadRedacted ? { hadRedactedPreview: true } : {}),
        ...(stillDisputed ? { needsReconciliation: true } : {}),
        ...(allDisputed.length > 0 ? { disputedTexts: allDisputed } : {}),
        ...(hasEmptyDispute ? { hasEmptyDispute: true } : {}),
      },
    ],
    clearedCommitEdits: [],
    ...(dormantDisputes ? { dormantDisputes } : {}),
  };
}

export function buildAutoGroupState(
  commits: readonly string[],
  bySha: ReadonlyMap<string, GitCommitSummary>,
  commitEdits?: Readonly<Record<string, string>>,
  manualBlocks?: readonly RestackManualBlock[],
  redactedCommitEdits?: Readonly<Record<string, boolean>>,
): Pick<
  RestackDraftGroup,
  | "message"
  | "originalSha"
  | "hadRedactedPreview"
  | "manualBlocks"
  | "userEdited"
  | "needsReconciliation"
  | "restorePoint"
> {
  const prunedBlocks = pruneManualBlocks(manualBlocks, commits);
  if (commits.length === 1 && prunedBlocks.length === 0) {
    const sha = commits[0]!;
    const meta = bySha.get(sha);
    const editedMsg = commitEdits?.[sha];
    const message = editedMsg !== undefined ? editedMsg : (meta?.message ?? meta?.subject ?? "");
    return {
      message,
      originalSha: editedMsg !== undefined ? undefined : sha,
      hadRedactedPreview: Boolean(meta?.message_redacted || redactedCommitEdits?.[sha]),
      manualBlocks: [],
      userEdited: false,
      needsReconciliation: false,
      restorePoint: {
        trimmedMessage: normalizeLineEndings(message).trim(),
        manualBlocks: [],
      },
    };
  }
  const segments = computeGroupMessageSegments(
    commits,
    bySha,
    commitEdits,
    prunedBlocks,
    redactedCommitEdits,
  );
  const message = segments
    .map((s) => s.text)
    .filter((t) => t.length > 0)
    .join("\n\n");
  return {
    message,
    originalSha: undefined,
    hadRedactedPreview:
      commits.some((sha) =>
        Boolean(bySha.get(sha)?.message_redacted || redactedCommitEdits?.[sha]),
      ) || prunedBlocks.some((b) => Boolean(b.hadRedactedPreview)),
    manualBlocks: prunedBlocks,
    userEdited: prunedBlocks.length > 0,
    needsReconciliation: prunedBlocks.some((b) => Boolean(b.needsReconciliation)),
    restorePoint: {
      trimmedMessage: normalizeLineEndings(message).trim(),
      manualBlocks: prunedBlocks.map(cloneManualBlock),
    },
  };
}

export function isUntouchedSingleCommitGroup(group: RestackDraftGroup): boolean {
  return (
    !group.userEdited &&
    group.commits.length === 1 &&
    group.originalSha !== undefined &&
    group.originalSha === group.commits[0]
  );
}

export function validateRestackDraft(
  commits: readonly GitCommitSummary[],
  groups: readonly RestackDraftGroup[],
): RestackDraftValidation {
  if (commits.length === 0) {
    return { valid: false, reason: "No commits in range to restack." };
  }
  if (groups.length === 0) {
    return { valid: false, reason: "Add at least one commit group." };
  }
  const allowed = new Set(commits.map((c) => c.sha));
  const seen = new Set<string>();
  for (let i = 0; i < groups.length; i += 1) {
    const group = groups[i]!;
    if (group.needsReconciliation) {
      return {
        valid: false,
        reason:
          "A manually edited multi-commit message was split. Review, edit, or confirm the remaining group message before restacking.",
      };
    }
    if (!isUntouchedSingleCommitGroup(group) && group.message.trim().length === 0) {
      return { valid: false, reason: `Group ${i + 1} needs a commit message.` };
    }
    if (group.commits.length === 0) {
      return { valid: false, reason: `Group ${i + 1} must contain at least one commit.` };
    }
    for (const sha of group.commits) {
      if (!allowed.has(sha)) {
        return { valid: false, reason: `Unknown commit ${sha.slice(0, 7)} in group ${i + 1}.` };
      }
      if (seen.has(sha)) {
        return { valid: false, reason: `Duplicate commit ${sha.slice(0, 7)} across groups.` };
      }
      seen.add(sha);
    }
  }
  if (seen.size !== allowed.size) {
    return {
      valid: false,
      reason: `Every commit must appear exactly once (${seen.size}/${allowed.size} assigned).`,
    };
  }
  return { valid: true, reason: null };
}
