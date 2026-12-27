import { For, Show, createMemo, createSignal } from "solid-js";
import type {
  DiffGetResult,
  DiffScope,
  ThreadId,
  TurnId,
  WorkspaceId,
} from "../generated/protocol";
import { canRunDiffGitActions, isDiffTurnStale, parsePatchLines } from "../runtime/diffLines";

export interface ReviewCommentChip {
  readonly id: string;
  readonly filePath: string;
  readonly line: number;
  readonly body: string;
}

export interface DiffPaneProps {
  readonly diff: DiffGetResult | null;
  readonly activeThreadId?: ThreadId | null;
  readonly activeWorkspaceId?: WorkspaceId | null;
  readonly activeLatestTurnId?: TurnId | null;
  readonly diffLatestTurnId?: TurnId | null;
  readonly activeFreshnessKey?: string;
  readonly diffFreshnessKey?: string;
  readonly stale?: boolean;
  readonly scope: DiffScope;
  readonly loading: boolean;
  readonly comments: readonly ReviewCommentChip[];
  readonly busyAction: string | null;
  readonly onScopeChange: (scope: DiffScope) => void;
  readonly onRefresh: () => void;
  readonly onAddComment: (filePath: string, line: number, body: string) => void;
  readonly onRemoveComment: (commentId: string) => void;
  readonly onCommit: (message: string, push: boolean) => void;
  readonly onOpenPr: (title: string, body: string) => void;
}

const SCOPES: ReadonlyArray<{ readonly id: DiffScope; readonly label: string }> = [
  { id: "turn", label: "Turn" },
  { id: "uncommitted", label: "Uncommitted" },
  { id: "branch", label: "Branch" },
];

const LOCAL_COMMENT_NOTICE =
  "Local scratch note only — durable review comments are queued for the next milestone and are not attached to prompts yet.";

export function DiffPane(props: DiffPaneProps) {
  const [draftTarget, setDraftTarget] = createSignal<{ filePath: string; line: number } | null>(
    null,
  );
  const [commentText, setCommentText] = createSignal("");
  const [commitMessage, setCommitMessage] = createSignal("");

  const isTurnStale = createMemo(() => isDiffTurnStale(props));
  const canRunGitActions = createMemo(() => canRunDiffGitActions(props));

  const submitComment = (): void => {
    const target = draftTarget();
    const body = commentText().trim();
    if (!target || !body) {
      return;
    }
    props.onAddComment(target.filePath, target.line, body);
    setCommentText("");
    setDraftTarget(null);
  };

  const triggerCommit = (push: boolean): void => {
    if (!canRunGitActions()) {
      return;
    }
    const msg = commitMessage().trim() || "Apply verified turn changes";
    props.onCommit(msg, push);
    setCommitMessage("");
  };

  const triggerPr = (): void => {
    if (!canRunGitActions()) {
      return;
    }
    const title = commitMessage().trim() || "Open pull request for thread changes";
    props.onOpenPr(title, "");
    setCommitMessage("");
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
                  onClick={() => props.onScopeChange(item.id)}
                >
                  {item.label}
                </button>
              )}
            </For>
          </div>
        </div>
        <div class="row-inline">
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
          <button type="button" class="btn btn-sm" onClick={() => props.onRefresh()}>
            {props.loading ? "Loading..." : "Refresh"}
          </button>
        </div>
      </header>

      <div class="pane-scroll">
        <Show when={isTurnStale()}>
          <div class="redirect-notice" role="status" data-testid="diff-stale-notice">
            <span>
              {props.loading
                ? "Thread updated — refreshing diff before git actions can run."
                : "Diff is stale after recent thread changes. Refresh before running git actions."}
            </span>
          </div>
        </Show>
        <Show when={draftTarget() !== null || props.comments.length > 0}>
          <div class="redirect-notice" role="status" data-testid="local-comment-notice">
            <span>{LOCAL_COMMENT_NOTICE}</span>
          </div>
        </Show>

        <Show
          when={props.diff && props.diff.files.length > 0}
          fallback={
            <div class="empty-state">
              {props.loading ? "Extracting host diff..." : "No diff files for this scope."}
            </div>
          }
        >
          <For each={props.diff?.files ?? []}>
            {(file) => {
              const fileComments = () => props.comments.filter((c) => c.filePath === file.path);
              return (
                <article class="diff-file-card" data-diff-path={file.path}>
                  <div class="diff-file-header">
                    <span>{file.path}</span>
                    <span class="row-inline">
                      <span class="badge">{file.status}</span>
                      <span class="badge badge-ok">+{file.insertions}</span>
                      <span class="badge badge-danger">-{file.deletions}</span>
                    </span>
                  </div>
                  <div class="diff-code">
                    <For each={parsePatchLines(file)}>
                      {(line) => (
                        <div
                          class={[
                            "diff-line",
                            {
                              "diff-add": line.kind === "add",
                              "diff-del": line.kind === "del",
                              "diff-hunk": line.kind === "hunk",
                            },
                          ]}
                        >
                          <span class="text-muted">{line.lineNumber}</span>
                          <span>{line.text}</span>
                          <Show when={line.kind !== "hunk"}>
                            <button
                              type="button"
                              class="btn btn-ghost btn-sm"
                              aria-label={`Comment on ${file.path}:${line.lineNumber}`}
                              onClick={() => {
                                setDraftTarget({ filePath: file.path, line: line.lineNumber });
                                setCommentText("");
                              }}
                            >
                              +
                            </button>
                          </Show>
                        </div>
                      )}
                    </For>
                  </div>
                  <Show when={draftTarget()?.filePath === file.path}>
                    <div class="review-comment-chip">
                      <input
                        type="text"
                        class="pty-input"
                        placeholder={`Local note at line ${draftTarget()?.line ?? 1}...`}
                        value={commentText()}
                        onInput={(ev) => setCommentText(ev.currentTarget.value)}
                        onKeyDown={(ev) => {
                          if (ev.key === "Enter") {
                            submitComment();
                          } else if (ev.key === "Escape") {
                            setDraftTarget(null);
                          }
                        }}
                      />
                      <button type="button" class="btn btn-primary btn-sm" onClick={submitComment}>
                        Add
                      </button>
                    </div>
                  </Show>
                  <For each={fileComments()}>
                    {(comment) => (
                      <div class="review-comment-chip" data-comment-id={comment.id}>
                        <span>
                          <span class="mono">L{comment.line}:</span> {comment.body}{" "}
                          <span class="badge">local note</span>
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
                </article>
              );
            }}
          </For>
        </Show>
      </div>

      <div class="diff-action-bar" aria-label="Source control actions">
        <input
          type="text"
          class="pty-input"
          placeholder="Commit message or PR title..."
          aria-label="Commit message or PR title"
          value={commitMessage()}
          onInput={(ev) => setCommitMessage(ev.currentTarget.value)}
        />
        <button
          type="button"
          class="btn btn-sm"
          disabled={!canRunGitActions()}
          onClick={() => triggerCommit(false)}
        >
          Commit
        </button>
        <button
          type="button"
          class="btn btn-sm"
          disabled={!canRunGitActions()}
          onClick={() => triggerCommit(true)}
        >
          Commit &amp; Push
        </button>
        <button
          type="button"
          class="btn btn-primary btn-sm"
          disabled={!canRunGitActions()}
          onClick={triggerPr}
        >
          Open PR
        </button>
      </div>
    </section>
  );
}
