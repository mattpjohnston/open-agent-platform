import type { ReviewCommentChip } from "../components/DiffPane";

const REVIEW_COMMENTS_STORAGE_KEY = "oap:v2:review-comments:v1";
const MAX_STORED_THREADS = 64;
const MAX_COMMENTS_PER_THREAD = 100;

export type ReviewCommentMap = Record<string, ReviewCommentChip[]>;

function getLocalStorage(): Storage | null {
  if (typeof window === "undefined") {
    return null;
  }
  try {
    return window.localStorage;
  } catch {
    return null;
  }
}

function normalizeComment(raw: unknown): ReviewCommentChip | null {
  if (!raw || typeof raw !== "object") {
    return null;
  }
  const c = raw as Record<string, unknown>;
  if (
    typeof c.id !== "string" ||
    typeof c.filePath !== "string" ||
    typeof c.line !== "number" ||
    !Number.isFinite(c.line) ||
    typeof c.body !== "string"
  ) {
    return null;
  }
  const side = c.side === "old" || c.side === "new" ? c.side : undefined;
  const diffSha256 = typeof c.diffSha256 === "string" ? c.diffSha256 : undefined;
  return {
    id: c.id,
    filePath: c.filePath,
    line: Math.max(1, Math.floor(c.line)),
    body: c.body,
    ...(side ? { side } : {}),
    ...(diffSha256 ? { diffSha256 } : {}),
  };
}

export function readPersistedReviewComments(): ReviewCommentMap {
  const storage = getLocalStorage();
  if (!storage) {
    return {};
  }
  try {
    const raw = storage.getItem(REVIEW_COMMENTS_STORAGE_KEY);
    if (!raw) {
      return {};
    }
    const parsed = JSON.parse(raw) as unknown;
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return {};
    }
    const out: ReviewCommentMap = {};
    for (const [threadId, list] of Object.entries(parsed as Record<string, unknown>)) {
      if (!Array.isArray(list)) {
        continue;
      }
      const normalized = list
        .map(normalizeComment)
        .filter((item): item is ReviewCommentChip => item !== null)
        .slice(-MAX_COMMENTS_PER_THREAD);
      if (normalized.length > 0) {
        out[threadId] = normalized;
      }
    }
    return out;
  } catch {
    return {};
  }
}

export function writePersistedReviewComments(map: ReviewCommentMap): boolean {
  const storage = getLocalStorage();
  if (!storage) {
    return false;
  }
  try {
    const entries = Object.entries(map).filter(([, list]) => list.length > 0);
    const bounded = entries.slice(-MAX_STORED_THREADS);
    const payload: ReviewCommentMap = {};
    for (const [threadId, list] of bounded) {
      payload[threadId] = list.slice(-MAX_COMMENTS_PER_THREAD);
    }
    storage.setItem(REVIEW_COMMENTS_STORAGE_KEY, JSON.stringify(payload));
    return true;
  } catch {
    return false;
  }
}

/**
 * Formats durable line-anchored review comments as quoted `path:line` feedback
 * suitable for explicit insertion into the thread composer.
 */
export function formatReviewCommentsForComposer(comments: readonly ReviewCommentChip[]): string {
  if (comments.length === 0) {
    return "";
  }
  const blocks = comments.map((comment) => {
    const sideLabel = comment.side ? ` (${comment.side})` : "";
    const bodyLines = comment.body
      .split(/\r?\n/)
      .map((line) => `> ${line}`)
      .join("\n");
    return `> ${comment.filePath}:${comment.line}${sideLabel}\n${bodyLines}`;
  });
  return `Please address these review comments:\n\n${blocks.join("\n\n")}\n`;
}
