import "../styles/diff-pty.css";
import { For, Show, createMemo, createSignal } from "solid-js";
import type {
  DiffFileStatus,
  DiffGetResult,
  DiffScope,
  ThreadId,
  TurnId,
  WorkspaceId,
} from "../generated/protocol";
import {
  branchAheadState,
  canOpenPullRequest,
  canRunDiffGitActions,
  hasMalformedDiffPatches,
  isDiffBasedOnHead,
  isDiffIncomplete,
  isDiffTurnStale,
  parseDiffFile,
  type DiffCommentSide,
  type DiffGuardInput,
  type GitBaseEvidence,
  type ParsedDiffFile,
} from "../runtime/diffLines";

export type { DiffCommentSide };

export interface ReviewCommentMeta {
  readonly side: DiffCommentSide;
  readonly diffSha256?: string;
}

export interface ReviewCommentChip {
  readonly id: string;
  readonly filePath: string;
  readonly line: number;
  readonly body: string;
  readonly side?: DiffCommentSide;
  readonly diffSha256?: string;
}

export interface DiffCommitOptions {
  readonly stageAll: boolean;
  readonly paths: readonly string[];
  readonly expectedDiffSha256?: string;
}

export interface DiffNotice {
  readonly kind: "info" | "warn" | "error";
  readonly text: string;
}

export interface DiffPaneProps {
  readonly diff: DiffGetResult | null;
  readonly activeThreadId?: ThreadId | null;
  readonly activeWorkspaceId?: WorkspaceId | null;
  readonly activeLatestTurnId?: TurnId | null;
  readonly diffLatestTurnId?: TurnId | null;
  readonly activeFreshnessKey?: string;
  readonly diffFreshnessKey?: string;
  /** Undefined while the host is still being asked. */
  readonly gitBase?: GitBaseEvidence;
  readonly stale?: boolean;
  readonly online?: boolean;
  readonly error?: string | null;
  readonly notice?: DiffNotice | null;
  readonly scope: DiffScope;
  readonly loading: boolean;
  readonly comments: readonly ReviewCommentChip[];
  readonly busyAction: string | null;
  readonly onScopeChange: (scope: DiffScope) => void;
  readonly onRefresh: () => void;
  readonly onRetry?: () => void;
  readonly onDismissNotice?: () => void;
  /** Returns the new note's id so its anchor can be remembered against that exact note. */
  readonly onAddComment: (
    filePath: string,
    line: number,
    body: string,
    meta?: ReviewCommentMeta,
  ) => string | void;
  readonly onRemoveComment: (commentId: string) => void;
  readonly onInsertCommentsToComposer?: () => void;
  readonly onCommit: (
    message: string,
    push: boolean,
    options?: DiffCommitOptions,
  ) => boolean | Promise<boolean> | void;
  readonly onOpenPr: (title: string, body: string) => boolean | Promise<boolean> | void;
}

interface DraftCommentTarget {
  readonly diffSha256: string;
  readonly filePath: string;
  readonly side: DiffCommentSide;
  readonly line: number;
  readonly lineKey: string;
}

const SCOPES: ReadonlyArray<{ readonly id: DiffScope; readonly label: string }> = [
  { id: "turn", label: "Turn" },
  { id: "uncommitted", label: "Uncommitted" },
  { id: "branch", label: "Branch" },
];

const DEFAULT_THREAD_KEY = "__default__";

function fileStatusBadgeClass(status: DiffFileStatus): string {
  switch (status) {
    case "added":
      return "badge badge-ok";
    case "deleted":
      return "badge badge-danger";
    case "renamed":
      return "badge badge-accent";
    case "modified":
    case "binary":
      return "badge";
  }
}

/** Maps every line number a note could mean to the rows showing it, by side and overall. */
function buildLineAnchors(parsed: ParsedDiffFile) {
  const bySide = new Map<string, string>();
  const byLine = new Map<number, Set<string>>();
  for (const hunk of parsed.hunks) {
    for (const line of hunk.lines) {
      if (line.side === null) {
        continue;
      }
      const sideKey = `${line.side}:${line.lineNumber}`;
      if (!bySide.has(sideKey)) {
        bySide.set(sideKey, line.key);
      }
      for (const lineNumber of [line.oldLineNumber, line.newLineNumber]) {
        if (lineNumber !== null) {
          byLine.set(lineNumber, (byLine.get(lineNumber) ?? new Set<string>()).add(line.key));
        }
      }
    }
  }
  return { bySide, byLine };
}

function collectScopedCommitPaths(diff: DiffGetResult): string[] {
  const seen = new Set<string>();
  const paths: string[] = [];
  for (const file of diff.files) {
    if (file.old_path && file.old_path !== file.path && !seen.has(file.old_path)) {
      seen.add(file.old_path);
      paths.push(file.old_path);
    }
    if (!seen.has(file.path)) {
      seen.add(file.path);
      paths.push(file.path);
    }
  }
  return paths;
}

export function DiffPane(props: DiffPaneProps) {
  const [draftTargetByThread, setDraftTargetByThread] = createSignal<
    Record<string, DraftCommentTarget | null>
  >({});
  const [commentTextByThread, setCommentTextByThread] = createSignal<Record<string, string>>({});
  const [commitMessageByThread, setCommitMessageByThread] = createSignal<Record<string, string>>(
    {},
  );
  const [stageAllByThread, setStageAllByThread] = createSignal<Record<string, boolean>>({});
  const [collapsedByThread, setCollapsedByThread] = createSignal<
    Record<string, Record<string, boolean>>
  >({});
  const [localCommentMetaByThread, setLocalCommentMetaByThread] = createSignal<
    Record<string, Record<string, ReviewCommentMeta>>
  >({});

  const threadKey = createMemo(() => props.activeThreadId ?? DEFAULT_THREAD_KEY);
  const currentDiffSha = createMemo(() => props.diff?.diff_sha256 ?? "");
  const isOffline = createMemo(() => props.online === false);

  const rawDraftTarget = createMemo(() => draftTargetByThread()[threadKey()] ?? null);
  const draftTarget = createMemo(() => {
    const target = rawDraftTarget();
    if (!target) {
      return null;
    }
    if (target.diffSha256 !== currentDiffSha()) {
      return null;
    }
    return target;
  });
  const commentText = createMemo(() => commentTextByThread()[threadKey()] ?? "");
  const commitMessage = createMemo(() => commitMessageByThread()[threadKey()] ?? "");
  // "Stage all" commits the whole working tree, which only the Uncommitted diff shows in full.
  const stageAll = createMemo(
    () => props.scope === "uncommitted" && (stageAllByThread()[threadKey()] ?? false),
  );

  const setDraftTarget = (target: DraftCommentTarget | null): void => {
    const key = threadKey();
    setDraftTargetByThread((prev) => ({ ...prev, [key]: target }));
  };

  const setCommentText = (value: string): void => {
    const key = threadKey();
    setCommentTextByThread((prev) => ({ ...prev, [key]: value }));
  };

  const setCommitMessage = (value: string): void => {
    const key = threadKey();
    setCommitMessageByThread((prev) => ({ ...prev, [key]: value }));
  };

  const setStageAll = (checked: boolean): void => {
    const key = threadKey();
    setStageAllByThread((prev) => ({ ...prev, [key]: checked }));
  };

  const changeScope = (scope: DiffScope): void => {
    if (scope !== "uncommitted") {
      setStageAll(false);
    }
    props.onScopeChange(scope);
  };

  const toggleStageAll = (checked: boolean): void => {
    setStageAll(checked);
    if (checked && props.scope !== "uncommitted") {
      props.onScopeChange("uncommitted");
    }
  };

  const isFileCollapsed = (filePath: string): boolean =>
    Boolean(collapsedByThread()[threadKey()]?.[filePath]);

  const toggleFileCollapsed = (filePath: string): void => {
    const key = threadKey();
    setCollapsedByThread((prev) => {
      const current = prev[key] ?? {};
      return {
        ...prev,
        [key]: { ...current, [filePath]: !current[filePath] },
      };
    });
  };

  const resetAfterCommitSuccess = (key: string, submitted: string): void => {
    setCommitMessageByThread((prev) => {
      if ((prev[key] ?? "") !== submitted) {
        return prev;
      }
      return { ...prev, [key]: "" };
    });
    setStageAllByThread((prev) => ({ ...prev, [key]: false }));
  };

  const clearCommitMessageIfUnchanged = (key: string, submitted: string): void => {
    setCommitMessageByThread((prev) => {
      if ((prev[key] ?? "") !== submitted) {
        return prev;
      }
      return { ...prev, [key]: "" };
    });
  };

  const resolveCommentMeta = (comment: ReviewCommentChip): Partial<ReviewCommentMeta> => {
    const fallback = localCommentMetaByThread()[threadKey()]?.[comment.id];
    return {
      side: comment.side ?? fallback?.side,
      diffSha256: comment.diffSha256 ?? fallback?.diffSha256,
    };
  };

  const parsedFiles = createMemo(() => (props.diff?.files ?? []).map((f) => parseDiffFile(f)));
  const malformedPatches = createMemo(() => hasMalformedDiffPatches(parsedFiles()));
  const incompleteDiff = createMemo(() => isDiffIncomplete(props.diff, parsedFiles()));

  const visibleFilePaths = createMemo(() => new Set(parsedFiles().map((f) => f.path)));
  const detachedOutdatedComments = createMemo(() => {
    const present = visibleFilePaths();
    return props.comments.filter((comment) => !present.has(comment.filePath));
  });

  const guardInput = createMemo<DiffGuardInput>(() => ({
    diff: props.diff,
    activeThreadId: props.activeThreadId,
    activeWorkspaceId: props.activeWorkspaceId,
    activeLatestTurnId: props.activeLatestTurnId,
    diffLatestTurnId: props.diffLatestTurnId,
    activeFreshnessKey: props.activeFreshnessKey,
    diffFreshnessKey: props.diffFreshnessKey,
    gitBase: props.gitBase,
    stale: props.stale,
    online: props.online,
    error: props.error,
    hasMalformedPatch: malformedPatches(),
    commitMessage: commitMessage(),
    scope: props.scope,
    loading: props.loading,
    busyAction: props.busyAction,
  }));
  const isTurnStale = createMemo(() => isDiffTurnStale(guardInput()));
  const canCommit = createMemo(() => canRunDiffGitActions(guardInput()));
  const canOpenPr = createMemo(() => canOpenPullRequest(guardInput()));

  const needsUncommittedReview = createMemo(
    () =>
      props.diff !== null &&
      !props.loading &&
      props.diff.scope === props.scope &&
      (props.gitBase !== undefined || props.scope === "branch") &&
      !isDiffBasedOnHead(props.diff, props.gitBase),
  );

  const prNote = createMemo<string | null>(() => {
    if (!props.diff || !props.gitBase) {
      return null;
    }
    if (props.gitBase.prEligible === false && props.gitBase.prIneligibleReason) {
      return props.gitBase.prIneligibleReason;
    }
    switch (branchAheadState(props.gitBase)) {
      case "even":
        return "No commits to open a PR with yet.";
      case "unknown":
        return "Couldn't compare this branch with its base. Refresh to enable Open PR.";
      case "ahead":
        return props.gitBase.hasUncommittedChanges
          ? "Uncommitted changes aren't included in the PR."
          : null;
    }
  });

  const scopeSummary = createMemo(() => {
    if (isOffline()) {
      return "Offline — git actions disabled until reconnected";
    }
    if (incompleteDiff()) {
      return "Diff is truncated or incomplete — git actions disabled";
    }
    const count = props.diff?.files.length ?? 0;
    if (count === 0) {
      return "No files in current diff scope";
    }
    if (needsUncommittedReview()) {
      return "This diff can't be committed as shown.";
    }
    if (stageAll()) {
      return "Stages all workspace changes (including untracked files)";
    }
    return `Scoped to ${count} ${count === 1 ? "file" : "files"} in diff`;
  });

  const submitComment = (): void => {
    const target = draftTarget();
    const body = commentText().trim();
    if (!target || !body) {
      return;
    }
    const meta: ReviewCommentMeta = {
      side: target.side,
      diffSha256: target.diffSha256 || undefined,
    };
    const key = threadKey();
    const commentId = props.onAddComment(target.filePath, target.line, body, meta);
    if (typeof commentId === "string") {
      setLocalCommentMetaByThread((prev) => ({
        ...prev,
        [key]: { ...prev[key], [commentId]: meta },
      }));
    }
    setCommentText("");
    setDraftTarget(null);
  };

  const triggerCommit = (push: boolean): void => {
    if (!canCommit() || !props.diff) {
      return;
    }
    const raw = commitMessage();
    const msg = raw.trim();
    if (!msg) {
      return;
    }
    const submitKey = threadKey();
    const paths = collectScopedCommitPaths(props.diff);
    const result = props.onCommit(msg, push, {
      stageAll: stageAll(),
      paths,
      expectedDiffSha256: props.diff.diff_sha256,
    });
    if (result instanceof Promise) {
      void result
        .then((ok) => {
          if (ok !== false) {
            resetAfterCommitSuccess(submitKey, raw);
          }
        })
        .catch(() => undefined);
    } else if (result !== false) {
      resetAfterCommitSuccess(submitKey, raw);
    }
  };

  const triggerPr = (): void => {
    if (!canOpenPr()) {
      return;
    }
    const raw = commitMessage();
    const title = raw.trim();
    if (!title) {
      return;
    }
    const submitKey = threadKey();
    const result = props.onOpenPr(title, "");
    if (result instanceof Promise) {
      void result
        .then((ok) => {
          if (ok !== false) {
            clearCommitMessageIfUnchanged(submitKey, raw);
          }
        })
        .catch(() => undefined);
    } else if (result !== false) {
      clearCommitMessageIfUnchanged(submitKey, raw);
    }
  };

  return (
    <section class="diff-pane" aria-label="Diff and review">
      <header class="pane-header">
        <div class="row-inline">
          <h2 class="pane-title">Diff</h2>
          <div class="verbosity-bar" role="group" aria-label="Diff scope">
            <For each={SCOPES}>
              {(item) => (
                <button
                  type="button"
                  class={["verbosity-btn", { active: props.scope === item.id }]}
                  aria-pressed={props.scope === item.id ? "true" : "false"}
                  onClick={() => changeScope(item.id)}
                >
                  {item.label}
                </button>
              )}
            </For>
          </div>
        </div>
        <div class="row-inline">
          <Show when={isOffline()}>
            <span class="badge badge-warn" data-testid="diff-offline-badge">
              Offline
            </span>
          </Show>
          <Show when={isTurnStale()}>
            <span class="badge badge-warn" data-testid="diff-stale-badge">
              Stale
            </span>
          </Show>
          <Show when={(props.diff?.excluded_base_drift_files.length ?? 0) > 0}>
            <span class="badge mono">
              {props.diff?.excluded_base_drift_files.length} drift excluded
            </span>
          </Show>
          <button
            type="button"
            class="btn btn-sm"
            disabled={isOffline() || props.loading}
            onClick={() => props.onRefresh()}
          >
            {props.loading ? "Loading..." : "Refresh"}
          </button>
        </div>
      </header>

      <div class="pane-scroll">
        <Show when={props.notice}>
          {(notice) => (
            <div
              class={[
                "diff-notice-banner",
                {
                  "diff-notice-info": notice().kind === "info",
                  "diff-notice-warn": notice().kind === "warn",
                  "diff-notice-error": notice().kind === "error",
                },
              ]}
              role={notice().kind === "error" ? "alert" : "status"}
              data-testid="diff-notice-banner"
            >
              <span>{notice().text}</span>
              <Show when={props.onDismissNotice}>
                <button
                  type="button"
                  class="btn btn-ghost btn-sm"
                  onClick={() => props.onDismissNotice?.()}
                >
                  Dismiss
                </button>
              </Show>
            </div>
          )}
        </Show>

        <Show when={isTurnStale()}>
          <div class="redirect-notice" role="status" data-testid="diff-stale-notice">
            <span>
              {isOffline()
                ? "Offline — diff may be stale. Reconnect and refresh before running git actions."
                : props.loading
                  ? "Thread updated — refreshing diff before git actions can run."
                  : "Diff is stale after recent thread changes. Refresh before running git actions."}
            </span>
          </div>
        </Show>

        <Show when={incompleteDiff()}>
          <div class="diff-incomplete-banner" role="alert" data-testid="diff-incomplete-banner">
            <span>
              {props.diff?.truncated
                ? "Diff output was truncated — git actions are disabled until the full diff can be inspected."
                : "One or more patches are incomplete or malformed — git actions are disabled."}
            </span>
          </div>
        </Show>

        <Show when={props.comments.length > 0}>
          <div class="diff-notes-bar" data-testid="local-comment-notice">
            <span class="diff-notes-hint">Notes stay on this device</span>
            <Show when={props.onInsertCommentsToComposer}>
              <button
                type="button"
                class="btn btn-sm"
                data-testid="diff-insert-comments-btn"
                onClick={() => props.onInsertCommentsToComposer?.()}
              >
                Insert into composer ({props.comments.length})
              </button>
            </Show>
          </div>
        </Show>

        <Show when={props.error}>
          {(errorMessage) => (
            <div class="diff-error-state" role="alert" data-testid="diff-error-state">
              <span>Failed to load diff: {errorMessage()}</span>
              <button
                type="button"
                class="btn btn-sm"
                disabled={isOffline() || props.loading}
                onClick={() => (props.onRetry ?? props.onRefresh)()}
              >
                Retry
              </button>
            </div>
          )}
        </Show>

        <Show when={!props.error}>
          <Show
            when={parsedFiles().length > 0}
            fallback={
              <div class="empty-state">
                {props.loading ? "Extracting host diff..." : "No diff files for this scope."}
              </div>
            }
          >
            <For each={parsedFiles()}>
              {(file) => {
                const collapsed = () => isFileCollapsed(file.path);
                const anchors = buildLineAnchors(file);
                const fileComments = () => props.comments.filter((c) => c.filePath === file.path);

                const resolveAnchorKey = (comment: ReviewCommentChip): string | undefined => {
                  const meta = resolveCommentMeta(comment);
                  const sha = currentDiffSha();
                  if (meta.diffSha256 && sha && meta.diffSha256 !== sha) {
                    return undefined;
                  }
                  if (meta.side) {
                    return anchors.bySide.get(`${meta.side}:${comment.line}`);
                  }
                  // Older notes did not record a side. Guessing could pin one to the wrong line.
                  const candidates = [...(anchors.byLine.get(comment.line) ?? [])];
                  return candidates.length === 1 ? candidates[0] : undefined;
                };

                const outdatedFileComments = () =>
                  fileComments().filter((comment) => resolveAnchorKey(comment) === undefined);

                const displayPath = file.oldPath ? `${file.oldPath} → ${file.path}` : file.path;

                return (
                  <article
                    class={["diff-file-card", { "is-collapsed": collapsed() }]}
                    data-diff-path={file.path}
                    data-diff-old-path={file.oldPath ?? undefined}
                  >
                    <div class="diff-file-header">
                      <button
                        type="button"
                        class="diff-file-toggle"
                        aria-expanded={collapsed() ? "false" : "true"}
                        aria-label={`Toggle ${file.path}`}
                        onClick={() => toggleFileCollapsed(file.path)}
                      >
                        <span class="diff-file-chevron" aria-hidden="true">
                          {collapsed() ? "▸" : "▾"}
                        </span>
                        <span class="diff-file-path" title={displayPath}>
                          {displayPath}
                        </span>
                      </button>
                      <span class="diff-file-meta">
                        <span class={fileStatusBadgeClass(file.status)}>{file.status}</span>
                        <span
                          class={["diff-stat", { "diff-stat-add": file.insertions > 0 }]}
                          aria-label={`${file.insertions} additions`}
                        >
                          +{file.insertions}
                        </span>
                        <span
                          class={["diff-stat", { "diff-stat-del": file.deletions > 0 }]}
                          aria-label={`${file.deletions} deletions`}
                        >
                          -{file.deletions}
                        </span>
                      </span>
                    </div>

                    <Show when={!collapsed()}>
                      <Show
                        when={!file.parseError}
                        fallback={
                          <div class="diff-file-error" data-testid="diff-file-parse-error">
                            Incomplete or malformed patch: {file.parseError}
                          </div>
                        }
                      >
                        <Show
                          when={file.hunks.length > 0}
                          fallback={
                            <div class="diff-file-empty">
                              {file.isBinary
                                ? "Binary file changed — patch preview unavailable."
                                : file.isPureRename
                                  ? "File renamed with no content changes."
                                  : "No textual hunk changes."}
                            </div>
                          }
                        >
                          <div class="diff-code-scroll">
                            <For each={file.hunks}>
                              {(hunk) => {
                                const rangeHeader =
                                  hunk.context && hunk.header.endsWith(hunk.context)
                                    ? hunk.header
                                        .slice(0, hunk.header.length - hunk.context.length)
                                        .trimEnd()
                                    : hunk.header;
                                return (
                                  <div class="diff-hunk">
                                    <div class="diff-hunk-header">
                                      <span>{rangeHeader}</span>
                                      <Show when={hunk.context}>
                                        {(ctx) => <span class="diff-hunk-context">{ctx()}</span>}
                                      </Show>
                                    </div>
                                    <For each={hunk.lines}>
                                      {(line) => {
                                        const lineSide = line.side;
                                        const commentable = lineSide !== null;
                                        const isComposerHere = () =>
                                          draftTarget()?.filePath === file.path &&
                                          draftTarget()?.lineKey === line.key;
                                        const anchoredComments = () =>
                                          commentable
                                            ? fileComments().filter(
                                                (c) => resolveAnchorKey(c) === line.key,
                                              )
                                            : [];

                                        return (
                                          <>
                                            <div
                                              class={[
                                                "diff-row",
                                                {
                                                  "diff-row-add": line.kind === "add",
                                                  "diff-row-del": line.kind === "del",
                                                  "diff-row-ctx": line.kind === "ctx",
                                                  "diff-row-meta": line.kind === "meta",
                                                },
                                              ]}
                                              data-line-kind={line.kind}
                                              data-line-side={lineSide ?? ""}
                                              data-old-line={
                                                line.oldLineNumber !== null
                                                  ? String(line.oldLineNumber)
                                                  : ""
                                              }
                                              data-new-line={
                                                line.newLineNumber !== null
                                                  ? String(line.newLineNumber)
                                                  : ""
                                              }
                                            >
                                              <span class="diff-gutter-action">
                                                <Show when={commentable}>
                                                  <button
                                                    type="button"
                                                    class="diff-comment-trigger"
                                                    aria-label={`Comment on ${file.path}:${line.lineNumber}`}
                                                    onClick={() => {
                                                      if (!lineSide) {
                                                        return;
                                                      }
                                                      setDraftTarget({
                                                        diffSha256: currentDiffSha(),
                                                        filePath: file.path,
                                                        side: lineSide,
                                                        line: line.lineNumber,
                                                        lineKey: line.key,
                                                      });
                                                      setCommentText("");
                                                    }}
                                                  >
                                                    +
                                                  </button>
                                                </Show>
                                              </span>
                                              <span class="diff-line-num">
                                                {line.oldLineNumber ?? ""}
                                              </span>
                                              <span class="diff-line-num">
                                                {line.newLineNumber ?? ""}
                                              </span>
                                              <span class="diff-line-sign" aria-hidden="true">
                                                {line.kind === "add"
                                                  ? "+"
                                                  : line.kind === "del"
                                                    ? "-"
                                                    : ""}
                                              </span>
                                              <span class="diff-line-code">{line.content}</span>
                                            </div>

                                            <Show when={isComposerHere()}>
                                              <div
                                                class="diff-inline-comment-composer"
                                                data-testid="diff-inline-comment-composer"
                                                data-comment-line={String(line.lineNumber)}
                                                data-comment-side={lineSide ?? ""}
                                              >
                                                <input
                                                  ref={(el) => {
                                                    queueMicrotask(() => el.focus());
                                                  }}
                                                  type="text"
                                                  class="diff-text-input"
                                                  placeholder={`Local note at line ${line.lineNumber}...`}
                                                  aria-label={`Local note at ${file.path}:${line.lineNumber}`}
                                                  value={commentText()}
                                                  onInput={(ev) =>
                                                    setCommentText(ev.currentTarget.value)
                                                  }
                                                  onKeyDown={(ev) => {
                                                    if (ev.key === "Enter" && !ev.isComposing) {
                                                      ev.preventDefault();
                                                      submitComment();
                                                    } else if (ev.key === "Escape") {
                                                      ev.preventDefault();
                                                      setDraftTarget(null);
                                                    }
                                                  }}
                                                />
                                                <button
                                                  type="button"
                                                  class="btn btn-primary btn-sm"
                                                  disabled={commentText().trim().length === 0}
                                                  onClick={submitComment}
                                                >
                                                  Add
                                                </button>
                                                <button
                                                  type="button"
                                                  class="btn btn-ghost btn-sm"
                                                  onClick={() => setDraftTarget(null)}
                                                >
                                                  Cancel
                                                </button>
                                              </div>
                                            </Show>

                                            <For each={anchoredComments()}>
                                              {(comment) => (
                                                <div
                                                  class="diff-inline-comment"
                                                  data-comment-id={comment.id}
                                                  data-comment-line={String(comment.line)}
                                                  data-comment-side={lineSide ?? ""}
                                                >
                                                  <span class="diff-inline-comment-body">
                                                    <span class="mono">L{comment.line}:</span>{" "}
                                                    {comment.body}{" "}
                                                    <span class="badge">local note</span>
                                                  </span>
                                                  <button
                                                    type="button"
                                                    class="btn btn-ghost btn-sm"
                                                    aria-label={`Remove comment on ${file.path}:${comment.line}`}
                                                    onClick={() =>
                                                      props.onRemoveComment(comment.id)
                                                    }
                                                  >
                                                    ×
                                                  </button>
                                                </div>
                                              )}
                                            </For>
                                          </>
                                        );
                                      }}
                                    </For>
                                  </div>
                                );
                              }}
                            </For>
                          </div>
                        </Show>
                      </Show>

                      <For each={outdatedFileComments()}>
                        {(comment) => (
                          <div
                            class="diff-inline-comment diff-inline-comment-outdated"
                            data-comment-id={comment.id}
                            data-comment-line={String(comment.line)}
                            data-comment-outdated="true"
                          >
                            <span class="diff-inline-comment-body">
                              <span class="mono">L{comment.line}:</span> {comment.body}{" "}
                              <span class="badge badge-warn" data-testid="comment-outdated-badge">
                                outdated
                              </span>
                            </span>
                            <button
                              type="button"
                              class="btn btn-ghost btn-sm"
                              aria-label={`Remove comment on ${file.path}:${comment.line}`}
                              onClick={() => props.onRemoveComment(comment.id)}
                            >
                              ×
                            </button>
                          </div>
                        )}
                      </For>
                    </Show>
                  </article>
                );
              }}
            </For>
          </Show>

          <Show when={detachedOutdatedComments().length > 0}>
            <div class="diff-outdated-notes" data-testid="diff-outdated-notes">
              <div class="diff-outdated-notes-header">Outdated notes from prior diff</div>
              <For each={detachedOutdatedComments()}>
                {(comment) => (
                  <div
                    class="diff-inline-comment diff-inline-comment-outdated"
                    data-comment-id={comment.id}
                    data-comment-line={String(comment.line)}
                    data-comment-outdated="true"
                  >
                    <span class="diff-inline-comment-body">
                      <span class="mono">
                        {comment.filePath}:{comment.line}
                      </span>{" "}
                      {comment.body}{" "}
                      <span class="badge badge-warn" data-testid="comment-outdated-badge">
                        outdated
                      </span>
                    </span>
                    <button
                      type="button"
                      class="btn btn-ghost btn-sm"
                      aria-label={`Remove comment on ${comment.filePath}:${comment.line}`}
                      onClick={() => props.onRemoveComment(comment.id)}
                    >
                      ×
                    </button>
                  </div>
                )}
              </For>
            </div>
          </Show>
        </Show>
      </div>

      <div class="diff-action-bar" aria-label="Source control actions">
        <div class="diff-action-meta">
          <label class="diff-stage-toggle">
            <input
              type="checkbox"
              checked={stageAll()}
              disabled={isOffline() || props.busyAction !== null}
              onChange={(ev) => toggleStageAll(ev.currentTarget.checked)}
            />
            <span>Stage all</span>
          </label>
          <span class="diff-scope-summary" data-testid="diff-scope-summary">
            {scopeSummary()}
          </span>
          <Show when={needsUncommittedReview()}>
            <button type="button" class="btn btn-sm" onClick={() => changeScope("uncommitted")}>
              Review uncommitted changes
            </button>
          </Show>
        </div>

        <div class="diff-action-row">
          <input
            type="text"
            class="diff-text-input"
            placeholder="Commit message or PR title (required)..."
            aria-label="Commit message or PR title"
            value={commitMessage()}
            onInput={(ev) => setCommitMessage(ev.currentTarget.value)}
          />
          <button
            type="button"
            class="btn btn-sm"
            disabled={!canCommit()}
            onClick={() => triggerCommit(false)}
          >
            Commit
          </button>
          <button
            type="button"
            class="btn btn-sm"
            disabled={!canCommit()}
            onClick={() => triggerCommit(true)}
          >
            Commit &amp; Push
          </button>
          <button
            type="button"
            class="btn btn-primary btn-sm"
            disabled={!canOpenPr()}
            aria-describedby={prNote() ? "diff-pr-note" : undefined}
            onClick={triggerPr}
          >
            Open PR
          </button>
        </div>
        <Show when={prNote()}>
          {(note) => (
            <p id="diff-pr-note" class="diff-pr-note" data-testid="diff-pr-note">
              {note()}
            </p>
          )}
        </Show>
      </div>
    </section>
  );
}
