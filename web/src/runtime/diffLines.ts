import { parsePatchFiles, type FileDiffMetadata, type Hunk } from "@pierre/diffs";
import type {
  DiffFile,
  DiffFileStatus,
  DiffGetResult,
  DiffScope,
  ThreadId,
  TurnId,
  WorkspaceId,
} from "../generated/protocol";

export type DiffCommentSide = "old" | "new";

/** Repository facts needed to decide what a commit or a pull request would contain. */
export interface GitBaseEvidence {
  /** Commit HEAD points at, read from the base of an uncommitted diff. */
  readonly headRef?: string;
  /** Commit this branch is compared against, read from the base of a branch diff. */
  readonly branchBaseRef?: string;
  readonly hasUncommittedChanges?: boolean;
  /** Current checked-out branch name (`undefined` on detached HEAD or when unknown). */
  readonly currentBranch?: string;
  /** Host-evaluated PR eligibility (`false` on default branch, detached HEAD, or missing remote). */
  readonly prEligible?: boolean;
  /** Host-provided operator explanation when `prEligible === false`. */
  readonly prIneligibleReason?: string;
}

export interface DiffGuardInput {
  readonly diff: DiffGetResult | null;
  readonly activeThreadId?: ThreadId | null;
  readonly activeWorkspaceId?: WorkspaceId | null;
  readonly activeLatestTurnId?: TurnId | null;
  readonly diffLatestTurnId?: TurnId | null;
  readonly activeFreshnessKey?: string;
  readonly diffFreshnessKey?: string;
  readonly gitBase?: GitBaseEvidence;
  readonly stale?: boolean;
  readonly online?: boolean;
  readonly error?: string | null;
  readonly hasMalformedPatch?: boolean;
  readonly commitMessage?: string;
  readonly scope: DiffScope;
  readonly loading: boolean;
  readonly busyAction: string | null;
}

export function isDiffTurnStale(input: DiffGuardInput): boolean {
  if (input.stale) {
    return true;
  }
  if (!input.diff) {
    return false;
  }
  if (input.online === false) {
    return true;
  }
  if (
    input.activeFreshnessKey !== undefined &&
    input.diffFreshnessKey !== undefined &&
    input.diffFreshnessKey !== input.activeFreshnessKey
  ) {
    return true;
  }
  if (input.activeLatestTurnId === undefined) {
    return false;
  }
  const displayedTurnId =
    input.diffLatestTurnId !== undefined ? input.diffLatestTurnId : (input.diff.turn_id ?? null);
  if (displayedTurnId !== input.activeLatestTurnId) {
    return true;
  }
  if (input.scope === "turn" && input.activeLatestTurnId !== null) {
    if (!input.diff.turn_id || input.diff.turn_id !== input.activeLatestTurnId) {
      return true;
    }
  }
  return false;
}

/** A commit may only be sent with the 64-hex SHA-256 hash of the diff the operator actually reviewed. */
export function hasReviewedDiffHash(hash: string | null | undefined): hash is string {
  return typeof hash === "string" && /^[0-9a-f]{64}$/i.test(hash);
}

/**
 * The host commits against HEAD, so only a diff that starts at HEAD can match what gets committed.
 * A turn diff stops qualifying as soon as something is committed after the turn began.
 */
export function isDiffBasedOnHead(
  diff: DiffGetResult,
  gitBase: GitBaseEvidence | undefined,
): boolean {
  if (diff.scope === "uncommitted") {
    return true;
  }
  return diff.scope === "turn" && Boolean(gitBase?.headRef) && diff.base_ref === gitBase?.headRef;
}

export type BranchAheadState = "ahead" | "even" | "unknown";

export function branchAheadState(gitBase: GitBaseEvidence | undefined): BranchAheadState {
  if (!gitBase?.headRef || !gitBase.branchBaseRef) {
    return "unknown";
  }
  return gitBase.headRef === gitBase.branchBaseRef ? "even" : "ahead";
}

function hasFreshnessEvidence(input: DiffGuardInput): boolean {
  const freshnessKeysMatch =
    Boolean(input.activeFreshnessKey) && input.activeFreshnessKey === input.diffFreshnessKey;
  // `isDiffTurnStale` compares the turn ids; here we only insist that one was supplied.
  return freshnessKeysMatch || input.activeLatestTurnId !== undefined;
}

function hasVerifiedDiffContext(input: DiffGuardInput): boolean {
  const { diff } = input;
  if (
    !diff ||
    input.online === false ||
    Boolean(input.error) ||
    input.loading ||
    input.busyAction !== null ||
    diff.truncated ||
    input.hasMalformedPatch === true ||
    diff.scope !== input.scope ||
    !input.activeThreadId ||
    diff.thread_id !== input.activeThreadId ||
    !input.activeWorkspaceId ||
    diff.workspace_id !== input.activeWorkspaceId ||
    !hasFreshnessEvidence(input) ||
    isDiffTurnStale(input)
  ) {
    return false;
  }
  if (diff.scope === "turn" && (!diff.turn_id || diff.turn_id !== input.activeLatestTurnId)) {
    return false;
  }
  return input.commitMessage === undefined || input.commitMessage.trim().length > 0;
}

/** Whether the displayed diff can be committed. Missing evidence always means no. */
export function canRunDiffGitActions(input: DiffGuardInput): boolean {
  return (
    hasVerifiedDiffContext(input) &&
    input.diff !== null &&
    input.diff.files.length > 0 &&
    hasReviewedDiffHash(input.diff.diff_sha256) &&
    isDiffBasedOnHead(input.diff, input.gitBase)
  );
}

/**
 * Whether a pull request can be opened. A PR carries commits rather than the displayed diff, so an
 * empty uncommitted diff is fine as long as the branch is ahead of its base.
 */
export function canOpenPullRequest(input: DiffGuardInput): boolean {
  return (
    hasVerifiedDiffContext(input) &&
    input.gitBase?.prEligible !== false &&
    branchAheadState(input.gitBase) === "ahead"
  );
}

export interface ParsedDiffLine {
  readonly lineNumber: number;
  readonly oldLineNumber: number | null;
  readonly newLineNumber: number | null;
  readonly side: DiffCommentSide | null;
  readonly kind: "add" | "del" | "hunk" | "ctx" | "meta";
  readonly text: string;
  readonly content: string;
  readonly key: string;
}

export interface ParsedDiffHunk {
  readonly header: string;
  readonly context?: string;
  readonly oldStart: number;
  readonly oldCount: number;
  readonly newStart: number;
  readonly newCount: number;
  readonly lines: readonly ParsedDiffLine[];
}

export interface ParsedDiffFile {
  readonly path: string;
  readonly oldPath?: string;
  readonly status: DiffFileStatus;
  readonly insertions: number;
  readonly deletions: number;
  readonly isBinary: boolean;
  readonly isPureRename: boolean;
  readonly parseError?: string;
  readonly hunks: readonly ParsedDiffHunk[];
}

export function hasMalformedDiffPatches(files: readonly ParsedDiffFile[]): boolean {
  return files.some((file) => file.parseError !== undefined);
}

export function isDiffIncomplete(
  diff: DiffGetResult | null,
  files: readonly ParsedDiffFile[],
): boolean {
  return Boolean(diff?.truncated) || hasMalformedDiffPatches(files);
}

/**
 * Shared binary diff classification used by both `parseDiffFile` and `parseRawPatchText`.
 */
export function isBinaryPatch(patch: string, status?: DiffFileStatus): boolean {
  if (status === "binary") {
    return true;
  }
  if (!patch) {
    return false;
  }
  return /^Binary files .+ differ$/m.test(patch) || /^GIT binary patch$/m.test(patch);
}

function stripTrailingLineEnding(raw: string): string {
  if (raw.endsWith("\r\n")) {
    return raw.slice(0, -2);
  }
  if (raw.endsWith("\n")) {
    return raw.slice(0, -1);
  }
  return raw;
}

function formatGitDiffPath(prefix: "a/" | "b/", path: string): string {
  const full = `${prefix}${path}`;
  if (/[\s"\\\t\r\n]/.test(full)) {
    const escaped = full
      .replaceAll("\\", "\\\\")
      .replaceAll('"', '\\"')
      .replaceAll("\t", "\\t")
      .replaceAll("\n", "\\n")
      .replaceAll("\r", "\\r");
    return `"${escaped}"`;
  }
  return full;
}

function normalizePatchForFile(file: DiffFile): string {
  const raw = file.patch ?? "";
  if (!raw) {
    return "";
  }
  const hasGitHeader = /^diff --git /m.test(raw);
  const hasUnifiedHeader = /^---[ \t]+\S.*\r?\n\+\+\+[ \t]+\S/m.test(raw);
  if (hasGitHeader || hasUnifiedHeader) {
    return raw;
  }
  const oldPath = file.old_path ?? file.path;
  const newPath = file.path;
  const gitOld = formatGitDiffPath("a/", oldPath);
  const gitNew = formatGitDiffPath("b/", newPath);
  const headerLines = [`diff --git ${gitOld} ${gitNew}`];
  if (file.status === "added") {
    headerLines.push("new file mode 100644", "--- /dev/null", `+++ ${gitNew}`);
  } else if (file.status === "deleted") {
    headerLines.push("deleted file mode 100644", `--- ${gitOld}`, "+++ /dev/null");
  } else {
    headerLines.push(`--- ${gitOld}`, `+++ ${gitNew}`);
  }
  return `${headerLines.join("\n")}\n${raw}`;
}

function formatHunkHeader(hunk: Hunk): string {
  if (hunk.hunkSpecs) {
    return stripTrailingLineEnding(hunk.hunkSpecs);
  }
  const oldRange =
    hunk.deletionCount === 1
      ? `${hunk.deletionStart}`
      : `${hunk.deletionStart},${hunk.deletionCount}`;
  const newRange =
    hunk.additionCount === 1
      ? `${hunk.additionStart}`
      : `${hunk.additionStart},${hunk.additionCount}`;
  const suffix = hunk.hunkContext ? ` ${hunk.hunkContext}` : "";
  return `@@ -${oldRange} +${newRange} @@${suffix}`;
}

function convertMetadataHunks(meta: FileDiffMetadata, filePath: string): ParsedDiffHunk[] {
  return meta.hunks.map((hunk, hunkIdx): ParsedDiffHunk => {
    const lines: ParsedDiffLine[] = [];
    const header = formatHunkHeader(hunk);
    const segments = hunk.hunkContent;

    segments.forEach((segment, segIdx) => {
      const isLastSegment = segIdx === segments.length - 1;

      if (segment.type === "context") {
        for (let i = 0; i < segment.lines; i += 1) {
          const oldLineNumber =
            hunk.deletionStart + (segment.deletionLineIndex - hunk.deletionLineIndex) + i;
          const newLineNumber =
            hunk.additionStart + (segment.additionLineIndex - hunk.additionLineIndex) + i;
          const rawLine =
            meta.additionLines[segment.additionLineIndex + i] ??
            meta.deletionLines[segment.deletionLineIndex + i] ??
            "";
          const content = stripTrailingLineEnding(rawLine);
          lines.push({
            lineNumber: newLineNumber,
            oldLineNumber,
            newLineNumber,
            side: "new",
            kind: "ctx",
            text: ` ${content}`,
            content,
            key: `${filePath}:h${hunkIdx}:c${oldLineNumber}:${newLineNumber}`,
          });
        }
        if (isLastSegment && (hunk.noEOFCRAdditions || hunk.noEOFCRDeletions)) {
          lines.push({
            lineNumber: 0,
            oldLineNumber: null,
            newLineNumber: null,
            side: null,
            kind: "meta",
            text: "\\ No newline at end of file",
            content: "No newline at end of file",
            key: `${filePath}:h${hunkIdx}:eof-ctx`,
          });
        }
        return;
      }

      for (let i = 0; i < segment.deletions; i += 1) {
        const oldLineNumber =
          hunk.deletionStart + (segment.deletionLineIndex - hunk.deletionLineIndex) + i;
        const rawLine = meta.deletionLines[segment.deletionLineIndex + i] ?? "";
        const content = stripTrailingLineEnding(rawLine);
        lines.push({
          lineNumber: oldLineNumber,
          oldLineNumber,
          newLineNumber: null,
          side: "old",
          kind: "del",
          text: `-${content}`,
          content,
          key: `${filePath}:h${hunkIdx}:d${oldLineNumber}:${i}`,
        });
      }

      if (isLastSegment && hunk.noEOFCRDeletions && segment.deletions > 0) {
        lines.push({
          lineNumber: 0,
          oldLineNumber: null,
          newLineNumber: null,
          side: null,
          kind: "meta",
          text: "\\ No newline at end of file",
          content: "No newline at end of file",
          key: `${filePath}:h${hunkIdx}:eof-del`,
        });
      }

      for (let i = 0; i < segment.additions; i += 1) {
        const newLineNumber =
          hunk.additionStart + (segment.additionLineIndex - hunk.additionLineIndex) + i;
        const rawLine = meta.additionLines[segment.additionLineIndex + i] ?? "";
        const content = stripTrailingLineEnding(rawLine);
        lines.push({
          lineNumber: newLineNumber,
          oldLineNumber: null,
          newLineNumber,
          side: "new",
          kind: "add",
          text: `+${content}`,
          content,
          key: `${filePath}:h${hunkIdx}:a${newLineNumber}:${i}`,
        });
      }

      if (isLastSegment && hunk.noEOFCRAdditions && segment.additions > 0) {
        lines.push({
          lineNumber: 0,
          oldLineNumber: null,
          newLineNumber: null,
          side: null,
          kind: "meta",
          text: "\\ No newline at end of file",
          content: "No newline at end of file",
          key: `${filePath}:h${hunkIdx}:eof-add`,
        });
      }
    });

    return {
      header,
      context: hunk.hunkContext,
      oldStart: hunk.deletionStart,
      oldCount: hunk.deletionCount,
      newStart: hunk.additionStart,
      newCount: hunk.additionCount,
      lines,
    };
  });
}

function mapChangeTypeToStatus(type: FileDiffMetadata["type"]): DiffFileStatus {
  switch (type) {
    case "new":
      return "added";
    case "deleted":
      return "deleted";
    case "rename-pure":
    case "rename-changed":
      return "renamed";
    case "change":
      return "modified";
  }
}

function collectBinaryRawSections(patchText: string): Set<string> {
  const binarySections = new Set<string>();
  const sections = patchText.split(/(?=^diff --git )/m);
  for (const section of sections) {
    if (!section.startsWith("diff --git ") || !isBinaryPatch(section)) {
      continue;
    }
    const firstLine = section.split(/\r?\n/, 1)[0] ?? "";
    const parsed = parsePatchFiles(firstLine, { disableLineMatching: true });
    const name = parsed.flatMap((p) => p.files)[0]?.name;
    if (name) {
      binarySections.add(name);
    }
  }
  return binarySections;
}

const MULTIPLE_FILES_ERROR = "Patch contains more than one file.";
const COUNT_MISMATCH_ERROR = "Patch line counts do not match the reported totals.";

/** Compare raw patch filenames verbatim without trimming whitespace-distinct Git paths. */
function patchNamesFile(meta: FileDiffMetadata, file: DiffFile): boolean {
  if (meta.name !== file.path) {
    return false;
  }
  return (
    meta.prevName === undefined || file.old_path === undefined || meta.prevName === file.old_path
  );
}

/** Git emits a deletion section followed by a creation section when a path changes file type. */
function isSamePathTypeChange(metas: readonly FileDiffMetadata[], path: string): boolean {
  if (metas.length !== 2) {
    return false;
  }
  const [first, second] = metas;
  if (!first || !second || first.name !== path || second.name !== path) {
    return false;
  }
  return (
    (first.type === "deleted" && second.type === "new") ||
    (first.type === "new" && second.type === "deleted")
  );
}

/**
 * Parses a single `DiffFile` using `@pierre/diffs`'s pure-JS `parsePatchFiles` (zero DOM,
 * zero `<style>`, zero `style="..."`), stripping git plumbing headers, computing accurate
 * dual old/new line numbers, and failing closed with `parseError` on malformed/incomplete patches.
 */
export function parseDiffFile(file: DiffFile): ParsedDiffFile {
  const rawPatch = file.patch ?? "";
  const oldPath = file.old_path && file.old_path !== file.path ? file.old_path : undefined;
  const base = {
    path: file.path,
    oldPath,
    status: file.status,
    insertions: file.insertions,
    deletions: file.deletions,
    isBinary: false,
    isPureRename: false,
    hunks: [],
  } satisfies ParsedDiffFile;
  const fail = (parseError: string): ParsedDiffFile => ({ ...base, parseError });

  if (isBinaryPatch(rawPatch, file.status)) {
    // A binary marker must not hide text changes or a second file from review.
    if ((rawPatch.match(/^diff --git /gm)?.length ?? 0) > 1) {
      return fail(MULTIPLE_FILES_ERROR);
    }
    if (file.insertions > 0 || file.deletions > 0) {
      return fail(COUNT_MISMATCH_ERROR);
    }
    return { ...base, status: "binary", isBinary: true };
  }

  const expectsTextHunks = file.insertions > 0 || file.deletions > 0 || file.hunks.length > 0;

  if (!rawPatch.trim()) {
    return expectsTextHunks
      ? fail("Patch body is missing or incomplete.")
      : { ...base, isPureRename: file.status === "renamed" };
  }

  const normalized = normalizePatchForFile(file);
  let metas: FileDiffMetadata[];
  try {
    metas = parsePatchFiles(normalized, {
      disableLineMatching: true,
      throwOnError: true,
    }).flatMap((patch) => patch.files);
  } catch (err) {
    return fail(err instanceof Error ? err.message : "Malformed or incomplete patch.");
  }

  const meta = metas[0];
  if (!meta) {
    return fail("Patch could not be parsed.");
  }
  const typeChangeMetas = isSamePathTypeChange(metas, file.path) ? metas : null;
  if (metas.length > 1 && !typeChangeMetas) {
    return fail(MULTIPLE_FILES_ERROR);
  }
  // Headers we generated ourselves (normalized !== rawPatch) say nothing about the patch's origin.
  if (normalized === rawPatch && !typeChangeMetas && !patchNamesFile(meta, file)) {
    return fail("Patch is for a different file.");
  }

  const hunks = typeChangeMetas
    ? typeChangeMetas.flatMap((entry) => convertMetadataHunks(entry, file.path))
    : convertMetadataHunks(meta, file.path);
  if (expectsTextHunks && hunks.length === 0) {
    return fail("Patch hunks are missing or incomplete.");
  }

  let insertions = 0;
  let deletions = 0;
  for (const hunk of typeChangeMetas
    ? typeChangeMetas.flatMap((entry) => entry.hunks)
    : meta.hunks) {
    insertions += hunk.additionLines;
    deletions += hunk.deletionLines;
  }
  if (insertions !== file.insertions || deletions !== file.deletions) {
    return fail(COUNT_MISMATCH_ERROR);
  }

  return {
    ...base,
    oldPath: oldPath ?? (meta.prevName && meta.prevName !== file.path ? meta.prevName : undefined),
    isPureRename: meta.type === "rename-pure" || (file.status === "renamed" && hunks.length === 0),
    hunks,
  };
}

/**
 * Parses a raw multi-file unified or git patch string directly via `@pierre/diffs`'s
 * `parsePatchFiles`, sharing binary detection with `parseDiffFile`.
 */
export function parseRawPatchText(patchText: string): ParsedDiffFile[] {
  if (!patchText.trim()) {
    return [];
  }
  const binaryPaths = collectBinaryRawSections(patchText);
  const parsedPatches = parsePatchFiles(patchText, { disableLineMatching: true });
  const files: ParsedDiffFile[] = [];
  for (const patch of parsedPatches) {
    for (const meta of patch.files) {
      const binary = binaryPaths.has(meta.name);
      const hunks = binary ? [] : convertMetadataHunks(meta, meta.name);
      let insertions = 0;
      let deletions = 0;
      for (const hunk of meta.hunks) {
        insertions += hunk.additionLines;
        deletions += hunk.deletionLines;
      }
      files.push({
        path: meta.name,
        oldPath: meta.prevName && meta.prevName !== meta.name ? meta.prevName : undefined,
        status: binary ? "binary" : mapChangeTypeToStatus(meta.type),
        insertions,
        deletions,
        isBinary: binary,
        isPureRename: !binary && meta.type === "rename-pure",
        hunks,
      });
    }
  }
  return files;
}

/**
 * Returns flattened hunk headers and body lines for a `DiffFile` with raw git plumbing headers
 * (`diff --git`, `index`, `---`, `+++`) stripped and accurate dual old/new line numbers.
 */
export function parsePatchLines(file: DiffFile): ParsedDiffLine[] {
  const parsed = parseDiffFile(file);
  const out: ParsedDiffLine[] = [];
  parsed.hunks.forEach((hunk, hunkIdx) => {
    out.push({
      lineNumber: 0,
      oldLineNumber: null,
      newLineNumber: null,
      side: null,
      kind: "hunk",
      text: hunk.header,
      content: hunk.context ?? "",
      key: `${parsed.path}:h${hunkIdx}:header`,
    });
    for (const line of hunk.lines) {
      out.push(line);
    }
  });
  return out;
}
