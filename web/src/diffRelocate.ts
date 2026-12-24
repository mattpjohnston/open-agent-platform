import type { SessionReviewCommentRecord } from "./api";
import type { DiffLineEntry, ParsedDiffFile } from "./text";

export interface RelocatedComment {
  comment: SessionReviewCommentRecord;
  lineStart: number;
  lineEnd: number;
  anchorLine: number | null;
  relocated: boolean;
  originalLineStart: number;
}

const relocationCache = new WeakMap<
  DiffLineEntry[],
  Map<string, Omit<RelocatedComment, "comment">>
>();

function normalizeLineForMatch(raw: string): string {
  // Strip unified diff prefix (+ / - / space) and normalize leading/trailing whitespace.
  const body =
    raw.startsWith("+") || raw.startsWith("-") || raw.startsWith(" ") ? raw.slice(1) : raw;
  return body.trim();
}

function clampToExistingLine(target: number, available: number[]): number | null {
  if (available.length === 0) {
    return null;
  }
  if (available.includes(target)) {
    return target;
  }
  let best = available[0];
  let bestDist = Math.abs(best - target);
  for (const cand of available) {
    const dist = Math.abs(cand - target);
    if (dist < bestDist) {
      bestDist = dist;
      best = cand;
    }
  }
  return best;
}

/**
 * Relocates an inline review comment pin when a diff refreshes after agent edits:
 * 1. If the original line range still exists in `file` and (when `excerpt` is provided)
 *    matches the anchored code content, keeps it in place.
 * 2. If `excerpt` moved to a new line number (or the old line disappeared), searches the
 *    refreshed diff lines and relocates the pin to the nearest matching line.
 * 3. Always clamps `anchorLine` to a line actually present in `file.lines` so multi-line
 *    comments never vanish when their end line falls outside a hunk.
 */
export function relocateDiffReviewComment(
  comment: SessionReviewCommentRecord,
  file: ParsedDiffFile,
  excerpt?: string,
): RelocatedComment {
  const cacheKey = `${comment.id}:${comment.line_start}:${comment.line_end}:${excerpt ?? ""}`;
  let fileCache = relocationCache.get(file.lines);
  if (fileCache) {
    const cached = fileCache.get(cacheKey);
    if (cached) {
      return { ...cached, comment };
    }
  } else {
    fileCache = new Map();
    relocationCache.set(file.lines, fileCache);
  }

  const lineSpan = Math.max(0, comment.line_end - comment.line_start);
  const normExcerpt = excerpt ? normalizeLineForMatch(excerpt) : "";
  const availableLines = file.lines
    .filter((ln) => ln.kind !== "hunk" && ln.kind !== "header")
    .map((ln) => ln.newLine ?? ln.oldLine)
    .filter((n): n is number => n !== null);

  const storeAndReturn = (
    lineStart: number,
    lineEnd: number,
    relocated: boolean,
  ): RelocatedComment => {
    const anchorLine = clampToExistingLine(lineEnd, availableLines);
    const meta = {
      lineStart,
      lineEnd,
      anchorLine,
      relocated,
      originalLineStart: comment.line_start,
    };
    fileCache.set(cacheKey, meta);
    return { ...meta, comment };
  };

  const lineAt = (target: number): DiffLineEntry | undefined =>
    file.lines.find((ln) => ln.newLine === target || ln.oldLine === target);

  const direct = lineAt(comment.line_start);
  if (direct && (!normExcerpt || normalizeLineForMatch(direct.text) === normExcerpt)) {
    return storeAndReturn(comment.line_start, comment.line_end, false);
  }

  // Search for moved excerpt line, preferring closest line to original line_start.
  if (normExcerpt) {
    let bestLine: number | null = null;
    let bestDist = Number.POSITIVE_INFINITY;
    for (const ln of file.lines) {
      if (ln.kind === "hunk" || ln.kind === "header") {
        continue;
      }
      const lineNum = ln.newLine ?? ln.oldLine;
      if (lineNum === null) {
        continue;
      }
      if (normalizeLineForMatch(ln.text) === normExcerpt) {
        const dist = Math.abs(lineNum - comment.line_start);
        if (dist < bestDist) {
          bestDist = dist;
          bestLine = lineNum;
        }
      }
    }
    if (bestLine !== null) {
      return storeAndReturn(bestLine, bestLine + lineSpan, bestLine !== comment.line_start);
    }
  }

  // Fallback: clamp onto nearest available line in the file if original line was deleted.
  if (availableLines.length > 0 && !direct) {
    const nearest = clampToExistingLine(comment.line_start, availableLines) ?? comment.line_start;
    return storeAndReturn(nearest, nearest + lineSpan, nearest !== comment.line_start);
  }

  return storeAndReturn(comment.line_start, comment.line_end, false);
}

export interface FoldedToolOutput {
  preview: string;
  truncated: boolean;
  hiddenLines: number;
  mode: "head" | "tail";
}

/**
 * Asymmetric head-vs-tail tool output folding:
 * - Shell / bash / verify / test outputs keep the TAIL (last `tailLines`) so compiler errors,
 *   failed assertions, and stack traces are immediately readable.
 * - Routine read/search outputs keep the HEAD (first `headLines`).
 */
export function foldToolOutput(
  raw: string,
  isShellOrVerify: boolean,
  headLines = 8,
  tailLines = 12,
): FoldedToolOutput {
  if (!raw) {
    return {
      preview: "",
      truncated: false,
      hiddenLines: 0,
      mode: isShellOrVerify ? "tail" : "head",
    };
  }
  const lines = raw.split("\n");
  if (isShellOrVerify) {
    if (lines.length <= tailLines) {
      return { preview: raw, truncated: false, hiddenLines: 0, mode: "tail" };
    }
    const hidden = lines.length - tailLines;
    return {
      preview: `(${hidden} earlier line${hidden === 1 ? "" : "s"} hidden)\n${lines.slice(-tailLines).join("\n")}`,
      truncated: true,
      hiddenLines: hidden,
      mode: "tail",
    };
  }
  if (lines.length <= headLines) {
    return { preview: raw, truncated: false, hiddenLines: 0, mode: "head" };
  }
  const hidden = lines.length - headLines;
  return {
    preview: `${lines.slice(0, headLines).join("\n")}\n… (${hidden} more line${hidden === 1 ? "" : "s"})`,
    truncated: true,
    hiddenLines: hidden,
    mode: "head",
  };
}
