import { For, Show, createEffect, createMemo, createSignal } from "solid-js";
import type {
  DiffScope,
  PublicationRecord,
  SessionDiffResponse,
  SessionReviewCommentRecord,
} from "../api";
import { buildSplitDiffRows, parseUnifiedDiff } from "../text";

export interface DiffWorkspaceProps {
  sessionId: string;
  diff: SessionDiffResponse | null;
  diffBlocked?: boolean;
  scope: DiffScope;
  onScopeChange: (scope: DiffScope) => void;
  comments: SessionReviewCommentRecord[];
  publications: PublicationRecord[];
  canMutate: boolean;
  busy: boolean;
  onAddComment: (payload: {
    file_path: string;
    line_start: number;
    line_end: number;
    hunk_header: string;
    body: string;
  }) => Promise<boolean>;
  onDeleteComment: (commentId: string) => Promise<boolean>;
  onPublish: () => Promise<boolean>;
  mobileVisible: boolean;
}

interface ActiveCommentAnchor {
  filePath: string;
  lineStart: number;
  lineEnd: number;
  hunkHeader: string;
}

export function DiffWorkspace(props: DiffWorkspaceProps) {
  const [viewMode, setViewMode] = createSignal<"unified" | "split">("unified");
  const [anchor, setAnchor] = createSignal<ActiveCommentAnchor | null>(null);
  const [commentBody, setCommentBody] = createSignal("");

  const diffMatchesActive = createMemo(
    () =>
      !props.diffBlocked &&
      props.diff !== null &&
      props.diff.session_id === props.sessionId &&
      props.diff.scope === props.scope,
  );
  const parsedFiles = createMemo(() =>
    diffMatchesActive() ? parseUnifiedDiff(props.diff?.patch ?? "") : [],
  );

  createEffect(
    () => `${props.sessionId}\0${props.scope}`,
    () => {
      setAnchor(null);
      setCommentBody("");
    },
  );

  const commentsForFile = (filePath: string): SessionReviewCommentRecord[] =>
    props.comments.filter((c) => c.file_path === filePath);

  const openLineAnchor = (filePath: string, lineNum: number, hunkHeader: string): void => {
    if (!props.canMutate || !diffMatchesActive()) {
      return;
    }
    const safeLine = lineNum > 0 ? lineNum : 1;
    setAnchor({
      filePath,
      lineStart: safeLine,
      lineEnd: safeLine,
      hunkHeader,
    });
    setCommentBody("");
  };

  const submitInlineComment = async (ev: SubmitEvent): Promise<void> => {
    ev.preventDefault();
    const cur = anchor();
    const body = commentBody().trim();
    if (!cur || !body || !diffMatchesActive()) {
      return;
    }
    const ok = await props.onAddComment({
      file_path: cur.filePath,
      line_start: cur.lineStart,
      line_end: cur.lineEnd,
      hunk_header: cur.hunkHeader,
      body,
    });
    if (ok) {
      setAnchor(null);
      setCommentBody("");
    }
  };

  const copyPatch = (): void => {
    if (!diffMatchesActive()) {
      return;
    }
    const raw = props.diff?.patch ?? "";
    if (raw) {
      void navigator.clipboard?.writeText(raw).catch(() => undefined);
    }
  };

  return (
    <section
      class={`diff-pane${props.mobileVisible ? "" : " pane-mobile-hidden"}`}
      aria-label="Diff, Review and Publish workspace"
      data-testid="diff-workspace"
    >
      <div class="diff-header">
        <div class="nav-tabs" role="tablist" aria-label="Diff scope">
          {(
            [
              ["turn", "Turn-only"],
              ["uncommitted", "Uncommitted"],
              ["branch", "Branch vs Base"],
            ] as const
          ).map(([sc, label]) => (
            <button
              type="button"
              role="tab"
              aria-selected={props.scope === sc ? "true" : "false"}
              class="nav-tab"
              onClick={() => props.onScopeChange(sc)}
              data-diff-scope={sc}
            >
              {label}
            </button>
          ))}
        </div>

        <div class="topbar-group">
          <div class="nav-tabs" role="tablist" aria-label="Diff layout">
            <button
              type="button"
              role="tab"
              aria-selected={viewMode() === "unified" ? "true" : "false"}
              class="nav-tab"
              onClick={() => setViewMode("unified")}
              data-diff-view="unified"
            >
              Unified
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={viewMode() === "split" ? "true" : "false"}
              class="nav-tab"
              onClick={() => setViewMode("split")}
              data-diff-view="split"
            >
              Split
            </button>
          </div>

          <button type="button" class="btn btn-compact" onClick={copyPatch}>
            Copy patch
          </button>

          <button
            type="button"
            class="btn btn-approve btn-compact"
            disabled={
              !props.canMutate || props.busy || !diffMatchesActive() || parsedFiles().length === 0
            }
            onClick={() => void props.onPublish()}
            data-testid="publish-session-btn"
          >
            Publish
          </button>
        </div>
      </div>

      <div class="diff-body">
        <Show when={props.diffBlocked}>
          <div class="attention-card" role="alert" data-testid="diff-blocked-notice">
            <span class="pill pill-danger">Diff Blocked</span>
            <p class="empty-note">
              This run&apos;s diff was blocked by the host security guard and cannot be displayed or
              published.
            </p>
          </div>
        </Show>

        <Show
          when={diffMatchesActive() && (props.diff?.excluded_base_drift_files?.length ?? 0) > 0}
        >
          <div class="pill pill-mono" data-testid="excluded-drift-badge">
            Excluded {props.diff?.excluded_base_drift_files.length} pull/rebase base-drift file(s):{" "}
            {props.diff?.excluded_base_drift_files.join(", ")}
          </div>
        </Show>

        <Show when={props.publications.length > 0}>
          <div class="review-guide" data-testid="publications-summary">
            <strong>Publications</strong>
            <For each={props.publications}>
              {(pub) => (
                <div class="row-item">
                  <span class="mono">
                    {pub.head_branch} → {pub.base_branch}
                  </span>
                  <div class="topbar-group">
                    <span
                      class={`pill pill-mono ${
                        pub.state === "published"
                          ? "pill-ok"
                          : pub.state === "failed"
                            ? "pill-danger"
                            : "pill-warn"
                      }`}
                    >
                      {pub.state}
                    </span>
                    <Show when={pub.pr_url}>
                      <a
                        class="btn btn-compact"
                        href={pub.pr_url}
                        target="_blank"
                        rel="noreferrer noopener"
                      >
                        PR #{pub.pr_number || ""}
                      </a>
                    </Show>
                  </div>
                </div>
              )}
            </For>
          </div>
        </Show>

        <Show when={diffMatchesActive() && (props.diff?.review_guide?.length ?? 0) > 0}>
          <div class="review-guide" data-testid="review-guide">
            <div class="rail-header-row">
              <strong>Review Guide</strong>
              <span class="mono muted">
                {props.diff?.verify_status ? `Verify: ${props.diff.verify_status}` : ""}
              </span>
            </div>
            <For each={props.diff?.review_guide ?? []}>
              {(item) => (
                <div class="row-item">
                  <span class="mono">{item.file_path}</span>
                  <div class="topbar-group">
                    <span class="pill">{item.category}</span>
                    <span class="mono muted">
                      +{item.added} / -{item.removed} ({item.hunks}h)
                    </span>
                  </div>
                </div>
              )}
            </For>
          </div>
        </Show>

        <Show
          when={parsedFiles().length > 0}
          fallback={
            <p class="empty-note" data-testid="diff-empty-note">
              No changes captured for the selected scope ({props.scope}).
            </p>
          }
        >
          <For each={parsedFiles()}>
            {(file) => {
              const splitRows = createMemo(() => buildSplitDiffRows(file));
              const fileComments = createMemo(() => commentsForFile(file.path));
              return (
                <article class="diff-file" data-diff-file={file.path}>
                  <div class="diff-file-head">
                    <span>{file.path}</span>
                    <span class="muted">
                      +{file.added} -{file.removed} · click line number to comment
                    </span>
                  </div>

                  <div class="diff-table-wrap">
                    <Show
                      when={viewMode() === "unified"}
                      fallback={
                        <table class="diff-table" data-testid="split-diff-table">
                          <tbody>
                            <For each={splitRows()}>
                              {(row) => (
                                <tr class={row.kind === "hunk" ? "diff-row-hunk" : undefined}>
                                  <td class={row.leftKind === "del" ? "diff-row-del" : undefined}>
                                    <Show when={row.leftLine !== null}>
                                      <button
                                        type="button"
                                        class="diff-line-btn"
                                        onClick={() =>
                                          openLineAnchor(
                                            file.path,
                                            row.leftLine ?? 1,
                                            row.hunkHeader,
                                          )
                                        }
                                      >
                                        {row.leftLine}
                                      </button>
                                    </Show>
                                  </td>
                                  <td
                                    class={`diff-code-cell ${
                                      row.leftKind === "del" ? "diff-row-del" : ""
                                    }`}
                                  >
                                    {row.leftText}
                                  </td>
                                  <td class={row.rightKind === "add" ? "diff-row-add" : undefined}>
                                    <Show when={row.rightLine !== null}>
                                      <button
                                        type="button"
                                        class="diff-line-btn"
                                        onClick={() =>
                                          openLineAnchor(
                                            file.path,
                                            row.rightLine ?? 1,
                                            row.hunkHeader,
                                          )
                                        }
                                      >
                                        {row.rightLine}
                                      </button>
                                    </Show>
                                  </td>
                                  <td
                                    class={`diff-code-cell ${
                                      row.rightKind === "add" ? "diff-row-add" : ""
                                    }`}
                                  >
                                    {row.rightText}
                                  </td>
                                </tr>
                              )}
                            </For>
                          </tbody>
                        </table>
                      }
                    >
                      <table class="diff-table" data-testid="unified-diff-table">
                        <tbody>
                          <For each={file.lines}>
                            {(ln) => {
                              const rowClass =
                                ln.kind === "hunk"
                                  ? "diff-row-hunk"
                                  : ln.kind === "add"
                                    ? "diff-row-add"
                                    : ln.kind === "del"
                                      ? "diff-row-del"
                                      : undefined;
                              const targetLine = ln.newLine ?? ln.oldLine ?? 1;
                              return (
                                <tr class={rowClass}>
                                  <td>
                                    <Show when={ln.oldLine !== null}>
                                      <button
                                        type="button"
                                        class="diff-line-btn"
                                        aria-label={`Comment on ${file.path} old line ${ln.oldLine}`}
                                        onClick={() =>
                                          openLineAnchor(file.path, ln.oldLine ?? 1, ln.hunkHeader)
                                        }
                                      >
                                        {ln.oldLine}
                                      </button>
                                    </Show>
                                  </td>
                                  <td>
                                    <Show
                                      when={ln.newLine !== null}
                                      fallback={
                                        <Show when={ln.kind === "hunk"}>
                                          <button
                                            type="button"
                                            class="diff-line-btn"
                                            aria-label={`Comment on ${file.path} hunk ${ln.hunkHeader}`}
                                            onClick={() =>
                                              openLineAnchor(file.path, targetLine, ln.hunkHeader)
                                            }
                                          >
                                            @@
                                          </button>
                                        </Show>
                                      }
                                    >
                                      <button
                                        type="button"
                                        class="diff-line-btn"
                                        aria-label={`Comment on ${file.path} new line ${ln.newLine}`}
                                        onClick={() =>
                                          openLineAnchor(file.path, ln.newLine ?? 1, ln.hunkHeader)
                                        }
                                      >
                                        {ln.newLine}
                                      </button>
                                    </Show>
                                  </td>
                                  <td class="diff-code-cell">{ln.text}</td>
                                </tr>
                              );
                            }}
                          </For>
                        </tbody>
                      </table>
                    </Show>
                  </div>

                  <Show when={anchor()?.filePath === file.path}>
                    <form
                      class="inline-comment-box"
                      onSubmit={(ev) => void submitInlineComment(ev)}
                      data-testid="inline-comment-form"
                    >
                      <div class="rail-header-row">
                        <span class="mono">
                          Comment on {anchor()?.filePath}:{anchor()?.lineStart}
                        </span>
                        <button
                          type="button"
                          class="btn btn-compact"
                          onClick={() => setAnchor(null)}
                        >
                          Cancel
                        </button>
                      </div>
                      <label class="sr-only" for="inline-comment-textarea">
                        Review comment body
                      </label>
                      <textarea
                        id="inline-comment-textarea"
                        class="field-textarea"
                        placeholder="Describe the requested change for this hunk…"
                        value={commentBody()}
                        onInput={(ev) => setCommentBody(ev.currentTarget.value)}
                      />
                      <div class="topbar-group">
                        <button
                          type="submit"
                          class="btn btn-primary btn-compact"
                          disabled={!commentBody().trim() || props.busy}
                        >
                          Attach Comment
                        </button>
                      </div>
                    </form>
                  </Show>

                  <Show when={fileComments().length > 0}>
                    <div class="inline-comment-box">
                      <For each={fileComments()}>
                        {(c) => (
                          <div class="row-item">
                            <div>
                              <span class="mono">
                                L{c.line_start}
                                {c.line_end > c.line_start ? `-${c.line_end}` : ""}
                              </span>{" "}
                              <span>{c.body}</span>{" "}
                              <Show when={c.consumed_by_entry_id}>
                                <span class="pill pill-ok">sent</span>
                              </Show>
                            </div>
                            <Show when={props.canMutate}>
                              <button
                                type="button"
                                class="btn btn-compact"
                                onClick={() => void props.onDeleteComment(c.id)}
                              >
                                Remove
                              </button>
                            </Show>
                          </div>
                        )}
                      </For>
                    </div>
                  </Show>
                </article>
              );
            }}
          </For>
        </Show>
      </div>
    </section>
  );
}
