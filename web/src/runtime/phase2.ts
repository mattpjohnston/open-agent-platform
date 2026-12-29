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
}

export interface RestackMessageSegment {
  readonly shas: readonly string[];
  readonly text: string;
  readonly rawText: string;
  readonly isManualBlock: boolean;
  readonly hadRedactedPreview?: boolean;
  readonly needsReconciliation?: boolean;
}

export interface RestackDraftValidation {
  readonly valid: boolean;
  readonly reason: string | null;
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
      const needsReconciliation =
        Boolean(block.needsReconciliation) ||
        (block.shas.length > 1 && kept.length < block.shas.length);
      pruned.push({
        shas: kept,
        text: block.text,
        ...(block.hadRedactedPreview ? { hadRedactedPreview: true } : {}),
        ...(needsReconciliation ? { needsReconciliation: true } : {}),
      });
    }
  }
  return pruned;
}

export interface RestackEditReconciliation {
  readonly manualBlocks: RestackManualBlock[];
  readonly clearedCommitEdits: readonly string[];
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
          rawText: normalized,
          isManualBlock: true,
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
      rawText: raw,
      isManualBlock: false,
      ...(meta?.message_redacted ? { hadRedactedPreview: true } : {}),
    });
  }
  return segments;
}

function stripLeadingSegment(rem: string, seg: RestackMessageSegment): string | null {
  const trimmedStart = rem.trimStart();
  for (const text of trimmedStart === rem ? [rem] : [rem, trimmedStart]) {
    for (const candidate of [seg.rawText, seg.text]) {
      if (candidate.length > 0 && text.startsWith(`${candidate}\n\n`)) {
        return text.slice(candidate.length + 2);
      }
    }
  }
  return null;
}

function stripTrailingSegment(rem: string, seg: RestackMessageSegment): string | null {
  const trimmedEnd = rem.trimEnd();
  for (const text of trimmedEnd === rem ? [rem] : [rem, trimmedEnd]) {
    for (const candidate of [seg.rawText, seg.text]) {
      if (candidate.length > 0 && text.endsWith(`\n\n${candidate}`)) {
        return text.slice(0, text.length - candidate.length - 2);
      }
    }
  }
  return null;
}

function segmentToManualBlock(seg: RestackMessageSegment): RestackManualBlock | null {
  if (!seg.isManualBlock) {
    return null;
  }
  return {
    shas: [...seg.shas],
    text: seg.rawText,
    ...(seg.hadRedactedPreview ? { hadRedactedPreview: true } : {}),
    ...(seg.needsReconciliation ? { needsReconciliation: true } : {}),
  };
}

function baselineCommitText(
  sha: string,
  bySha: ReadonlyMap<string, GitCommitSummary>,
  commitEdits?: Readonly<Record<string, string>>,
): string {
  const meta = bySha.get(sha);
  return normalizeLineEndings(commitEdits?.[sha] ?? meta?.message ?? meta?.subject ?? "").trim();
}

function isInlineWhitespace(ch: string | undefined): boolean {
  return ch !== undefined && ch !== "\n" && /\s/.test(ch);
}

function normalizeLineEdges(text: string): string {
  return text
    .split("\n")
    .map((line) => line.trim())
    .join("\n");
}

function startsWithCleanSegment(text: string, needle: string): boolean {
  if (needle.length === 0 || !text.startsWith(needle)) {
    return false;
  }
  let r = needle.length;
  while (r < text.length && isInlineWhitespace(text[r])) {
    r += 1;
  }
  return r === text.length || text[r] === "\n";
}

function findUnambiguousInteriorBoundary(
  text: string,
  needle: string,
): number | "ambiguous" | null {
  if (needle.length === 0) {
    return null;
  }
  const marker = `\n\n${needle}`;
  let found: number | null = null;
  let pos = 0;
  while (pos <= text.length - marker.length) {
    const idx = text.indexOf(marker, pos);
    if (idx === -1) {
      break;
    }
    let r = idx + marker.length;
    while (r < text.length && isInlineWhitespace(text[r])) {
      r += 1;
    }
    if (r === text.length || text[r] === "\n") {
      if (found !== null) {
        return "ambiguous";
      }
      found = idx;
    }
    pos = idx + 1;
  }
  return found;
}

function countSegmentOccurrences(text: string, needle: string): number {
  const normNeedle = normalizeLineEdges(needle);
  if (normNeedle.length === 0) {
    return 0;
  }
  const normText = normalizeLineEdges(text);
  let count = 0;
  let pos = 0;
  while (pos <= normText.length - normNeedle.length) {
    const idx = normText.indexOf(normNeedle, pos);
    if (idx === -1) {
      break;
    }
    const before = normText[idx - 1];
    const after = normText[idx + normNeedle.length];
    if ((before === undefined || before === "\n") && (after === undefined || after === "\n")) {
      count += 1;
    }
    pos = idx + 1;
  }
  return count;
}

function firstLineOf(text: string): string {
  const nl = text.indexOf("\n");
  return nl === -1 ? text : text.slice(0, nl);
}

function hasBlankLine(text: string): boolean {
  return /\n[^\S\n]*\n/.test(text);
}

function segmentNeedles(
  seg: RestackMessageSegment,
  bySha: ReadonlyMap<string, GitCommitSummary>,
  commitEdits?: Readonly<Record<string, string>>,
): string[] {
  const needles = new Set<string>();
  if (seg.text.length > 0) {
    needles.add(seg.text);
    const first = firstLineOf(seg.text);
    if (first.length > 0) {
      needles.add(first);
    }
  }
  if (seg.shas.length > 1) {
    for (const sha of seg.shas) {
      const orig = originalCommitText(sha, bySha);
      const base = baselineCommitText(sha, bySha, commitEdits);
      if (orig.length > 0) {
        needles.add(orig);
        const origFirst = firstLineOf(orig);
        if (origFirst.length > 0) {
          needles.add(origFirst);
        }
      }
      if (base.length > 0) {
        needles.add(base);
        const baseFirst = firstLineOf(base);
        if (baseFirst.length > 0) {
          needles.add(baseFirst);
        }
      }
    }
  }
  return [...needles];
}

function activeOccurrenceCount(
  active: readonly RestackMessageSegment[],
  lo: number,
  hi: number,
  needle: string,
): number {
  if (needle.length === 0) {
    return 0;
  }
  let count = 0;
  for (let i = lo; i <= hi; i += 1) {
    count += countSegmentOccurrences(active[i]!.text, needle);
  }
  return count;
}

function activeFirstLineCount(
  active: readonly RestackMessageSegment[],
  lo: number,
  hi: number,
  line: string,
): number {
  if (line.length === 0) {
    return 0;
  }
  let count = 0;
  for (let i = lo; i <= hi; i += 1) {
    if (firstLineOf(active[i]!.text) === line) {
      count += 1;
    }
  }
  return count;
}

interface SegmentSpan {
  readonly start: number;
  readonly end: number;
}

function locateSegmentSpans(
  prev: string,
  active: readonly RestackMessageSegment[],
): SegmentSpan[] | null {
  let cursor = 0;
  const spans: SegmentSpan[] = [];
  for (let i = 0; i < active.length; i += 1) {
    if (i > 0) {
      if (!prev.startsWith("\n\n", cursor)) {
        return null;
      }
      cursor += 2;
    }
    const segStart = cursor;
    const seg = active[i]!;
    const candidates = seg.isManualBlock
      ? seg.rawText === seg.text
        ? [seg.rawText]
        : [seg.rawText, seg.text]
      : seg.text === seg.rawText
        ? [seg.text]
        : [seg.text, seg.rawText];
    let matchedEnd = -1;
    let lead = cursor;
    while (lead < prev.length && isInlineWhitespace(prev[lead])) {
      lead += 1;
    }
    const startPositions = lead === cursor ? [cursor] : [cursor, lead];
    for (const startPos of startPositions) {
      for (const candidate of candidates) {
        if (!prev.startsWith(candidate, startPos)) {
          continue;
        }
        let end = startPos + candidate.length;
        while (end < prev.length && isInlineWhitespace(prev[end])) {
          end += 1;
        }
        if (i === active.length - 1) {
          while (end < prev.length && /\s/.test(prev[end]!)) {
            end += 1;
          }
          if (end === prev.length) {
            matchedEnd = end;
            break;
          }
        } else {
          while (
            end < prev.length &&
            (isInlineWhitespace(prev[end]) ||
              (prev[end] === "\n" && prev.startsWith("\n\n", end + 1)))
          ) {
            end += 1;
          }
          if (prev.startsWith("\n\n", end)) {
            matchedEnd = end;
            break;
          }
        }
      }
      if (matchedEnd !== -1) {
        break;
      }
    }
    if (matchedEnd === -1) {
      return null;
    }
    spans.push({ start: segStart, end: matchedEnd });
    cursor = matchedEnd;
  }
  return cursor === prev.length ? spans : null;
}

function trySingleSegmentEdit(
  prev: string,
  next: string,
  active: readonly RestackMessageSegment[],
  bySha: ReadonlyMap<string, GitCommitSummary>,
  commitEdits?: Readonly<Record<string, string>>,
): RestackEditReconciliation | null {
  if (active.length < 2) {
    return null;
  }
  const spans = locateSegmentSpans(prev, active);
  if (!spans) {
    return null;
  }
  // Compute suffix first so insertions at the bottom of a commit stay on that commit.
  let s = 0;
  const minLen = Math.min(prev.length, next.length);
  while (s < minLen && prev[prev.length - 1 - s] === next[next.length - 1 - s]) {
    s += 1;
  }
  let p = 0;
  const maxP = minLen - s;
  while (p < maxP && prev[p] === next[p]) {
    p += 1;
  }
  const editStart = p;
  const editEndOld = prev.length - s;
  const editEndNew = next.length - s;

  let idx = -1;
  for (let i = 0; i < spans.length; i += 1) {
    if (editStart >= spans[i]!.start && editEndOld <= spans[i]!.end) {
      idx = i;
      break;
    }
  }
  if (idx === -1) {
    return null;
  }

  const target = active[idx]!;
  const newSegText = next.slice(spans[idx]!.start, editEndNew + (spans[idx]!.end - editEndOld));
  const inserted = next.slice(editStart, editEndNew);
  let maxPrefix = p;
  while (maxPrefix < minLen && prev[maxPrefix] === next[maxPrefix]) {
    maxPrefix += 1;
  }
  const strictlyInteriorMultiBlock =
    target.shas.length > 1 &&
    editStart === editEndOld &&
    editStart > spans[idx]!.start &&
    maxPrefix < spans[idx]!.end;
  if (hasBlankLine(inserted)) {
    const subject = firstLineOf(target.text);
    if (idx > 0 && firstLineOf(newSegText.trim()) !== subject) {
      return null;
    }
    if (
      !strictlyInteriorMultiBlock &&
      idx > 0 &&
      subject.length > 0 &&
      countSegmentOccurrences(newSegText, subject) > countSegmentOccurrences(target.text, subject)
    ) {
      return null;
    }
    for (let i = 0; i < active.length; i += 1) {
      if (i === idx && strictlyInteriorMultiBlock) {
        continue;
      }
      for (const needle of segmentNeedles(active[i]!, bySha, commitEdits)) {
        if (
          countSegmentOccurrences(inserted, needle) > 0 ||
          countSegmentOccurrences(next, needle) > countSegmentOccurrences(prev, needle)
        ) {
          return null;
        }
      }
    }
  }
  const prefixBlocks: RestackManualBlock[] = [];
  const suffixBlocks: RestackManualBlock[] = [];
  for (let i = 0; i < idx; i += 1) {
    const b = segmentToManualBlock(active[i]!);
    if (b) {
      prefixBlocks.push(b);
    }
  }
  for (let i = idx + 1; i < active.length; i += 1) {
    const b = segmentToManualBlock(active[i]!);
    if (b) {
      suffixBlocks.push(b);
    }
  }

  if (target.needsReconciliation && target.text.length > 0 && newSegText.includes(target.text)) {
    return {
      manualBlocks: [
        ...prefixBlocks,
        {
          shas: [...target.shas],
          text: newSegText,
          ...(target.hadRedactedPreview ? { hadRedactedPreview: true } : {}),
          needsReconciliation: true,
        },
        ...suffixBlocks,
      ],
      clearedCommitEdits: [],
    };
  }
  if (target.shas.length === 1 && !target.needsReconciliation) {
    const sha = target.shas[0]!;
    const newTrimmed = newSegText.trim();
    if (bySha.has(sha) && newTrimmed === originalCommitText(sha, bySha)) {
      return {
        manualBlocks: [...prefixBlocks, ...suffixBlocks],
        clearedCommitEdits: commitEdits?.[sha] !== undefined ? [sha] : [],
      };
    }
    if (newTrimmed === baselineCommitText(sha, bySha, commitEdits)) {
      return {
        manualBlocks: [...prefixBlocks, ...suffixBlocks],
        clearedCommitEdits: [],
      };
    }
  }
  return {
    manualBlocks: [
      ...prefixBlocks,
      {
        shas: [...target.shas],
        text: newSegText,
        ...(target.hadRedactedPreview ? { hadRedactedPreview: true } : {}),
      },
      ...suffixBlocks,
    ],
    clearedCommitEdits: [],
  };
}

function reconcileAgainstSegments(
  active: readonly RestackMessageSegment[],
  nextMessage: string,
  groupHadRedacted: boolean,
  bySha: ReadonlyMap<string, GitCommitSummary>,
  commitEdits?: Readonly<Record<string, string>>,
): RestackEditReconciliation {
  let lo = 0;
  let hi = active.length - 1;
  let rem = normalizeLineEndings(nextMessage);
  const prefixBlocks: RestackManualBlock[] = [];
  const suffixBlocks: RestackManualBlock[] = [];

  // Match unchanged trailing segments from the bottom FIRST so text added beneath a commit
  // (e.g. Signed-off-by or a body paragraph) stays attached to that commit rather than moving
  // onto the following commit.
  while (hi > lo) {
    const target = active[hi]!;
    const targetFirstLine = firstLineOf(target.text);
    if (
      activeOccurrenceCount(active, lo, hi, target.text) > 1 ||
      countSegmentOccurrences(rem, target.text) > 1 ||
      (targetFirstLine.length > 0 &&
        targetFirstLine !== target.text &&
        countSegmentOccurrences(rem, targetFirstLine) >
          activeFirstLineCount(active, lo, hi, targetFirstLine))
    ) {
      break;
    }
    const before = stripTrailingSegment(rem, target);
    if (before === null) {
      break;
    }
    const kept = segmentToManualBlock(target);
    if (kept) {
      suffixBlocks.unshift(kept);
    }
    rem = before;
    hi -= 1;
  }
  let interiorCheckpoint: { lo: number; rem: string; prefixLen: number } | null = null;
  while (lo < hi) {
    const seg = active[lo]!;
    if (
      activeOccurrenceCount(active, lo, hi, seg.text) > 1 ||
      countSegmentOccurrences(rem, seg.text) > 1
    ) {
      break;
    }
    const after = stripLeadingSegment(rem, seg);
    if (after === null) {
      break;
    }
    const nextNeedle = active[lo + 1]!.text;
    const nextFirstLine = firstLineOf(nextNeedle);
    if (
      activeOccurrenceCount(active, lo, hi, nextNeedle) > 1 ||
      countSegmentOccurrences(rem, nextNeedle) > 1
    ) {
      break;
    }
    if (nextNeedle.length === 0 || startsWithCleanSegment(after, nextNeedle)) {
      const kept = segmentToManualBlock(seg);
      if (kept) {
        prefixBlocks.push(kept);
      }
      rem = after;
      lo += 1;
      continue;
    }
    const boundary = findUnambiguousInteriorBoundary(after, nextNeedle);
    if (boundary === "ambiguous") {
      break;
    }
    if (typeof boundary === "number") {
      if (nextFirstLine.length > 0 && startsWithCleanSegment(after, nextFirstLine)) {
        break;
      }
      const added = after.slice(0, boundary);
      const remAfter = after.slice(boundary + 2);
      if (
        nextFirstLine.length > 0 &&
        (countSegmentOccurrences(added, nextFirstLine) > 0 ||
          countSegmentOccurrences(after, nextFirstLine) >
            activeFirstLineCount(active, lo + 1, hi, nextFirstLine))
      ) {
        break;
      }
      let crossedOther = false;
      for (let k = lo; k <= hi; k += 1) {
        if (k === lo + 1) {
          continue;
        }
        for (const other of segmentNeedles(active[k]!, bySha, commitEdits)) {
          if (countSegmentOccurrences(added, other) > 0) {
            crossedOther = true;
            break;
          }
        }
        if (crossedOther) {
          break;
        }
      }
      if (!crossedOther) {
        for (let k = lo + 2; k <= hi; k += 1) {
          const fl = firstLineOf(active[k]!.text);
          if (fl.length > 0 && added.includes(fl)) {
            crossedOther = true;
            break;
          }
        }
      }
      if (crossedOther) {
        break;
      }
      if (interiorCheckpoint === null) {
        interiorCheckpoint = { lo, rem, prefixLen: prefixBlocks.length };
      }
      prefixBlocks.push({
        shas: [...seg.shas],
        text: `${seg.text}\n\n${added}`,
        ...(seg.hadRedactedPreview ? { hadRedactedPreview: true } : {}),
        ...(seg.needsReconciliation ? { needsReconciliation: true } : {}),
      });
      rem = remAfter;
      lo += 1;
      continue;
    }
    if (
      nextFirstLine.length > 0 &&
      nextFirstLine !== nextNeedle &&
      startsWithCleanSegment(after, nextFirstLine) &&
      countSegmentOccurrences(after, nextFirstLine) <=
        activeFirstLineCount(active, lo + 1, hi, nextFirstLine)
    ) {
      const kept = segmentToManualBlock(seg);
      if (kept) {
        prefixBlocks.push(kept);
      }
      rem = after;
      lo += 1;
      continue;
    }
    break;
  }

  if (interiorCheckpoint !== null) {
    // An interior split is only safe when the forward walk accounts for every remaining
    // segment in order through `hi` and anchors `rem` to `active[hi]`; otherwise roll back
    // speculative interior splits so ambiguous ownership asks for confirmation.
    const last = active[hi]!;
    const lastText = last.text;
    const lastFirst = firstLineOf(lastText);
    const tailAnchored =
      lo === hi &&
      (lastText.length === 0 ||
        startsWithCleanSegment(rem, lastText) ||
        (lastFirst.length > 0 && startsWithCleanSegment(rem, lastFirst)));
    if (!tailAnchored) {
      lo = interiorCheckpoint.lo;
      rem = interiorCheckpoint.rem;
      prefixBlocks.length = interiorCheckpoint.prefixLen;
    }
  }

  const middle = active.slice(lo, hi + 1);
  const middleShas = middle.flatMap((s) => s.shas);
  if (middle.length === 1 && middle[0]!.isManualBlock && rem.trim() === middle[0]!.text) {
    const kept = segmentToManualBlock(middle[0]!);
    if (kept) {
      return {
        manualBlocks: [...prefixBlocks, kept, ...suffixBlocks],
        clearedCommitEdits: [],
      };
    }
  }
  if (middleShas.length === 1 && !middle[0]!.needsReconciliation) {
    const sha = middleShas[0]!;
    const remTrimmed = rem.trim();
    if (bySha.has(sha) && remTrimmed === originalCommitText(sha, bySha)) {
      return {
        manualBlocks: [...prefixBlocks, ...suffixBlocks],
        clearedCommitEdits: commitEdits?.[sha] !== undefined ? [sha] : [],
      };
    }
    if (remTrimmed === baselineCommitText(sha, bySha, commitEdits)) {
      return {
        manualBlocks: [...prefixBlocks, ...suffixBlocks],
        clearedCommitEdits: [],
      };
    }
  }
  const middleRedacted =
    middle.some((s) => Boolean(s.hadRedactedPreview)) ||
    (prefixBlocks.length === 0 && suffixBlocks.length === 0 && groupHadRedacted);
  const preservesDisputedText = middle.some(
    (s) => Boolean(s.needsReconciliation) && s.text.length > 0 && rem.includes(s.text),
  );
  const middleBlock: RestackManualBlock = {
    shas: middleShas,
    text: rem,
    ...(middleRedacted ? { hadRedactedPreview: true } : {}),
    ...(preservesDisputedText ? { needsReconciliation: true } : {}),
  };
  return {
    manualBlocks: [...prefixBlocks, middleBlock, ...suffixBlocks],
    clearedCommitEdits: [],
  };
}

export function reconcileEditedGroupManualBlocks(
  group: RestackDraftGroup,
  nextMessage: string,
  bySha: ReadonlyMap<string, GitCommitSummary>,
  commitEdits?: Readonly<Record<string, string>>,
): RestackEditReconciliation {
  const normalizedNext = normalizeLineEndings(nextMessage);
  if (
    group.needsReconciliation &&
    normalizedNext.trim() === normalizeLineEndings(group.message).trim()
  ) {
    return {
      manualBlocks: (group.manualBlocks ?? []).map((b) => ({
        shas: [...b.shas],
        text: b.text,
        ...(b.hadRedactedPreview ? { hadRedactedPreview: true } : {}),
        ...(b.needsReconciliation ? { needsReconciliation: true } : {}),
      })),
      clearedCommitEdits: [],
    };
  }
  if (
    group.commits.length > 0 &&
    group.commits.every((sha) => bySha.has(sha) && originalCommitText(sha, bySha).length > 0)
  ) {
    const origCombined = group.commits.map((sha) => originalCommitText(sha, bySha)).join("\n\n");
    if (normalizedNext.trim() === origCombined) {
      return {
        manualBlocks: [],
        clearedCommitEdits: group.commits.filter((sha) => commitEdits?.[sha] !== undefined),
      };
    }
  }
  const groupHadRedacted = Boolean(group.hadRedactedPreview);
  const segments = computeGroupMessageSegments(
    group.commits,
    bySha,
    commitEdits,
    group.manualBlocks,
  );
  const active = segments.filter((s) => s.text.length > 0 || s.isManualBlock);
  const single = trySingleSegmentEdit(
    normalizeLineEndings(group.message),
    normalizedNext,
    active,
    bySha,
    commitEdits,
  );
  if (single) {
    return single;
  }
  if (active.length > 1) {
    return reconcileAgainstSegments(active, normalizedNext, groupHadRedacted, bySha, commitEdits);
  }
  if (active.length === 1 && active[0]!.shas.length > 1) {
    // Only un-collapse a multi-commit manual block when the user restores the full baseline
    // (commitEdits + originals) verbatim; partial matches cannot prove leftover text excludes
    // the matched commit.
    const baselineSegments = computeGroupMessageSegments(group.commits, bySha, commitEdits, []);
    const activeBaseline = baselineSegments.filter((s) => s.text.length > 0);
    if (
      activeBaseline.length === group.commits.length &&
      normalizedNext.trim() === activeBaseline.map((s) => s.text).join("\n\n")
    ) {
      return {
        manualBlocks: [],
        clearedCommitEdits: [],
      };
    }
  }
  const preservesDisputedText = Boolean(
    group.needsReconciliation &&
    group.manualBlocks?.some(
      (b) =>
        Boolean(b.needsReconciliation) &&
        b.text.trim().length > 0 &&
        normalizedNext.includes(normalizeLineEndings(b.text).trim()),
    ),
  );
  return {
    manualBlocks: [
      {
        shas: [...group.commits],
        text: normalizedNext,
        ...(groupHadRedacted ? { hadRedactedPreview: true } : {}),
        ...(preservesDisputedText ? { needsReconciliation: true } : {}),
      },
    ],
    clearedCommitEdits: [],
  };
}

export function buildAutoGroupState(
  commits: readonly string[],
  bySha: ReadonlyMap<string, GitCommitSummary>,
  commitEdits?: Readonly<Record<string, string>>,
  manualBlocks?: readonly RestackManualBlock[],
): Pick<
  RestackDraftGroup,
  | "message"
  | "originalSha"
  | "hadRedactedPreview"
  | "manualBlocks"
  | "userEdited"
  | "needsReconciliation"
> {
  const prunedBlocks = pruneManualBlocks(manualBlocks, commits);
  if (commits.length === 1 && prunedBlocks.length === 0) {
    const sha = commits[0]!;
    const meta = bySha.get(sha);
    const editedMsg = commitEdits?.[sha];
    return {
      message: editedMsg !== undefined ? editedMsg : (meta?.message ?? meta?.subject ?? ""),
      originalSha: editedMsg !== undefined ? undefined : sha,
      hadRedactedPreview: Boolean(meta?.message_redacted),
      manualBlocks: [],
      userEdited: false,
      needsReconciliation: false,
    };
  }
  const segments = computeGroupMessageSegments(commits, bySha, commitEdits, prunedBlocks);
  const parts = segments.map((s) => s.text).filter((t) => t.length > 0);
  return {
    message: parts.join("\n\n"),
    originalSha: undefined,
    hadRedactedPreview:
      commits.some((sha) => Boolean(bySha.get(sha)?.message_redacted)) ||
      prunedBlocks.some((b) => Boolean(b.hadRedactedPreview)),
    manualBlocks: prunedBlocks,
    userEdited: prunedBlocks.length > 0,
    needsReconciliation: prunedBlocks.some((b) => Boolean(b.needsReconciliation)),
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
