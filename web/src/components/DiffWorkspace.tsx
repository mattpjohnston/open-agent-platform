import { For, Show, createEffect, createMemo, createSignal, untrack } from "solid-js";
import type {
  DiffScope,
  PublicationRecord,
  RestackResultRecord,
  SessionDiffResponse,
  SessionReviewCommentRecord,
} from "../api";
import { relocateDiffReviewComment, type RelocatedComment } from "../diffRelocate";
import { tokenizeCodeLine } from "../syntax";
import { buildSplitDiffRows, parseUnifiedDiff, type ParsedDiffFile } from "../text";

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
  onSendCommentImmediately?: (payload: {
    file_path: string;
    line_start: number;
    line_end: number;
    hunk_header: string;
    body: string;
  }) => Promise<boolean>;
  onDeleteComment: (commentId: string) => Promise<boolean>;
  onPublish: () => Promise<boolean>;
  onRestack?: () => Promise<RestackResultRecord | null>;
  viewMode?: "unified" | "split";
  onViewModeChange?: (mode: "unified" | "split") => void;
  mobileVisible: boolean;
  tabletHidden?: boolean;
}

interface ActiveCommentAnchor {
  filePath: string;
  side: "old" | "new";
  lineStart: number;
  lineEnd: number;
  hunkHeader: string;
  excerpt: string;
}

function isTestFilePath(filePath: string): boolean {
  const low = filePath.toLowerCase();
  return (
    low.endsWith("_test.go") ||
    low.includes(".test.") ||
    low.includes(".spec.") ||
    low.includes("/tests/") ||
    low.includes("/__tests__/")
  );
}

function parseHunkStartLine(hunkHeader: string): number {
  const m = /\+(\d+)/.exec(hunkHeader);
  if (m) {
    const n = Number.parseInt(m[1], 10);
    if (Number.isFinite(n) && n > 0) {
      return n;
    }
  }
  return 1;
}

function parseOldHunkStartLine(hunkHeader: string): number {
  const m = /-(\d+)/.exec(hunkHeader);
  if (m) {
    const n = Number.parseInt(m[1], 10);
    if (Number.isFinite(n) && n > 0) {
      return n;
    }
  }
  return 1;
}

function fileContentFingerprint(file: ParsedDiffFile): string {
  let hash = 2166136261;
  for (const ln of file.lines) {
    for (let i = 0; i < ln.text.length; i++) {
      hash ^= ln.text.charCodeAt(i);
      hash = Math.imul(hash, 16777619);
    }
  }
  return `${file.added}:${file.removed}:${hash >>> 0}`;
}

function filterWhitespaceOnlyLines(file: ParsedDiffFile): ParsedDiffFile {
  const lines = file.lines.filter((ln, idx, arr) => {
    if (ln.kind === "hunk" || ln.kind === "header" || ln.kind === "context") {
      return true;
    }
    const stripped = ln.text.slice(1).replace(/\s+/g, "");
    if (ln.kind === "del") {
      const next = arr[idx + 1];
      if (next && next.kind === "add" && next.text.slice(1).replace(/\s+/g, "") === stripped) {
        return false;
      }
    }
    if (ln.kind === "add") {
      const prev = arr[idx - 1];
      if (prev && prev.kind === "del" && prev.text.slice(1).replace(/\s+/g, "") === stripped) {
        return false;
      }
    }
    return true;
  });
  return { ...file, lines };
}

function CodeTokens(props: { line: string; filePath: string }) {
  const tokens = createMemo(() => {
    const raw = props.line;
    if (!raw) return [];
    const hasPrefix = raw.startsWith("+") || raw.startsWith("-") || raw.startsWith(" ");
    const prefix = hasPrefix ? raw[0] : "";
    const body = hasPrefix ? raw.slice(1) : raw;
    const bodyTokens = tokenizeCodeLine(body, props.filePath);
    if (!prefix) {
      return bodyTokens;
    }
    return [{ kind: "plain" as const, text: prefix }, ...bodyTokens];
  });
  return (
    <>
      <For each={tokens()}>
        {(tok) =>
          tok.kind === "plain" ? tok.text : <span class={`tok-${tok.kind}`}>{tok.text}</span>
        }
      </For>
    </>
  );
}

export function DiffWorkspace(props: DiffWorkspaceProps) {
  const [localViewMode, setLocalViewMode] = createSignal<"unified" | "split">("unified");
  const [scrollMode, setScrollMode] = createSignal<"all" | "single">("all");
  const [treeOpen, setTreeOpen] = createSignal(true);
  const [hideTests, setHideTests] = createSignal(false);
  const [ignoreWhitespace, setIgnoreWhitespace] = createSignal(false);
  const [activeFilePath, setActiveFilePath] = createSignal("");
  const [activeHunkIndex, setActiveHunkIndex] = createSignal(0);
  const [reviewedByPath, setReviewedByPath] = createSignal<Record<string, string>>({});
  const [collapsedByPath, setCollapsedByPath] = createSignal<Record<string, boolean>>({});
  const [lockedOrder, setLockedOrder] = createSignal<string[]>([]);
  const [pendingGuideOrder, setPendingGuideOrder] = createSignal<string[] | null>(null);
  const [anchor, setAnchor] = createSignal<ActiveCommentAnchor | null>(null);
  const [commentBody, setCommentBody] = createSignal("");
  const [commentExcerpts, setCommentExcerpts] = createSignal<Record<string, string>>({});
  const [restackStatus, setRestackStatus] = createSignal<RestackResultRecord | null>(null);

  let diffBodyEl: HTMLDivElement | undefined;

  const viewMode = () => props.viewMode ?? localViewMode();
  const setViewMode = (mode: "unified" | "split"): void => {
    if (props.onViewModeChange) {
      props.onViewModeChange(mode);
    } else {
      setLocalViewMode(mode);
    }
  };

  const diffMatchesActive = createMemo(
    () =>
      !props.diffBlocked &&
      props.diff !== null &&
      props.diff.session_id === props.sessionId &&
      props.diff.scope === props.scope,
  );

  const rawParsedFiles = createMemo(() =>
    diffMatchesActive() ? parseUnifiedDiff(props.diff?.patch ?? "") : [],
  );

  // Always hash raw (unfiltered) files so toggling Ignore WS never breaks mark-reviewed state.
  const rawFingerprintByPath = createMemo(() => {
    const m = new Map<string, string>();
    for (const f of rawParsedFiles()) {
      m.set(f.path, fileContentFingerprint(f));
    }
    return m;
  });

  const fileStateKey = (filePath: string): string =>
    `${props.sessionId}\0${props.scope}\0${filePath}`;

  // Consolidated effect avoiding Solid 2.0 cross-effect deferred-flush races on cached session/scope switch:
  // resets transient review UI when (sessionId, scope) changes, maintains locked display order,
  // surfaces the non-jarring blue-dot pill when review_guide changes on the SAME context, and
  // auto-unmarks + expands files whose patch fingerprint changed on a new turn.
  let lastContextKey = "";
  createEffect(
    () => {
      const ctxKey = `${props.sessionId}\0${props.scope}`;
      const active = diffMatchesActive();
      const guideJoined = active
        ? (props.diff?.review_guide ?? []).map((g) => g.file_path).join("\0")
        : "";
      const files = rawParsedFiles();
      return { ctxKey, active, guideJoined, files };
    },
    ({ ctxKey, active, guideJoined, files }) => {
      const nextOrder = guideJoined ? guideJoined.split("\0").filter(Boolean) : [];
      if (ctxKey !== lastContextKey) {
        lastContextKey = ctxKey;
        setAnchor(null);
        setCommentBody("");
        setLockedOrder(nextOrder);
        setPendingGuideOrder(null);
        setActiveFilePath(files[0]?.path ?? "");
        setActiveHunkIndex(0);
        setRestackStatus(null);
      } else if (active && nextOrder.length > 0) {
        const currentLocked = untrack(() => lockedOrder());
        if (currentLocked.length === 0) {
          setLockedOrder(nextOrder);
          setPendingGuideOrder(null);
        } else if (currentLocked.join("\0") !== nextOrder.join("\0")) {
          setPendingGuideOrder(nextOrder);
        } else {
          setPendingGuideOrder(null);
        }
      }

      // Auto-unmark and expand reviewed files whose raw patch fingerprint changed on a new turn.
      const reviewed = untrack(() => reviewedByPath());
      let changed = false;
      const nextReviewed: Record<string, string> = { ...reviewed };
      const toExpand: string[] = [];
      for (const f of files) {
        const key = `${ctxKey}\0${f.path}`;
        const fp = fileContentFingerprint(f);
        if (nextReviewed[key] && nextReviewed[key] !== fp) {
          delete nextReviewed[key];
          toExpand.push(key);
          changed = true;
        }
      }
      if (changed) {
        setReviewedByPath(nextReviewed);
        if (toExpand.length > 0) {
          setCollapsedByPath((prev) => {
            const next = { ...prev };
            for (const key of toExpand) {
              next[key] = false;
            }
            return next;
          });
        }
      }

      const curActive = untrack(() => activeFilePath());
      if (files.length > 0 && !files.some((f) => f.path === curActive)) {
        setActiveFilePath(files[0].path);
      }
    },
  );

  const orderedFiles = createMemo(() => {
    const base = rawParsedFiles();
    const order = lockedOrder();
    const byPath = new Map(base.map((f) => [f.path, f]));
    const ordered: ParsedDiffFile[] = [];
    for (const p of order) {
      const hit = byPath.get(p);
      if (hit) {
        ordered.push(hit);
        byPath.delete(p);
      }
    }
    for (const f of byPath.values()) {
      ordered.push(f);
    }
    return ordered
      .filter((f) => (!hideTests() ? true : !isTestFilePath(f.path)))
      .map((f) => (ignoreWhitespace() ? filterWhitespaceOnlyLines(f) : f));
  });

  const visibleFiles = createMemo(() => {
    const all = orderedFiles();
    if (scrollMode() === "single" && all.length > 0) {
      const hit = all.find((f) => f.path === activeFilePath()) ?? all[0];
      return [hit];
    }
    return all;
  });

  const isFileReviewed = (file: ParsedDiffFile): boolean => {
    const fp = rawFingerprintByPath().get(file.path) ?? fileContentFingerprint(file);
    return reviewedByPath()[fileStateKey(file.path)] === fp;
  };

  const toggleFileReviewed = (file: ParsedDiffFile): void => {
    const key = fileStateKey(file.path);
    const fp = rawFingerprintByPath().get(file.path) ?? fileContentFingerprint(file);
    setReviewedByPath((prev) => {
      const next = { ...prev };
      if (next[key] === fp) {
        delete next[key];
        setCollapsedByPath((c) => ({ ...c, [key]: false }));
      } else {
        next[key] = fp;
        setCollapsedByPath((c) => ({ ...c, [key]: true }));
      }
      return next;
    });
  };

  const relocatedCommentsForFile = (file: ParsedDiffFile): RelocatedComment[] => {
    const excerpts = commentExcerpts();
    return props.comments
      .filter((c) => c.file_path === file.path)
      .map((c) => {
        const key = `${c.file_path}:${c.line_start}:${c.body}`;
        const excerpt = excerpts[c.id] ?? excerpts[key];
        return relocateDiffReviewComment(c, file, excerpt);
      });
  };

  const openLineAnchor = (
    filePath: string,
    side: "old" | "new",
    lineNum: number,
    hunkHeader: string,
    lineText: string,
    shiftExtend: boolean,
  ): void => {
    if (!props.canMutate || !diffMatchesActive()) {
      return;
    }
    const safeLine = lineNum > 0 ? lineNum : 1;
    const prev = anchor();
    if (shiftExtend && prev && prev.filePath === filePath && prev.side === side) {
      const movedStartUp = safeLine < prev.lineStart;
      setAnchor({
        filePath,
        side,
        lineStart: Math.min(prev.lineStart, safeLine),
        lineEnd: Math.max(prev.lineEnd, safeLine),
        hunkHeader: movedStartUp ? hunkHeader || prev.hunkHeader : prev.hunkHeader || hunkHeader,
        excerpt: movedStartUp ? lineText : prev.excerpt || lineText,
      });
      return;
    }
    setAnchor({
      filePath,
      side,
      lineStart: safeLine,
      lineEnd: safeLine,
      hunkHeader,
      excerpt: lineText,
    });
    setCommentBody("");
  };

  const submitInlineComment = async (sendImmediately: boolean): Promise<void> => {
    const cur = anchor();
    const body = commentBody().trim();
    if (!cur || !body || !diffMatchesActive()) {
      return;
    }
    const payload = {
      file_path: cur.filePath,
      line_start: cur.lineStart,
      line_end: cur.lineEnd,
      hunk_header: cur.hunkHeader,
      body,
    };
    const key = `${cur.filePath}:${cur.lineStart}:${body}`;
    setCommentExcerpts((prev) => ({ ...prev, [key]: cur.excerpt }));
    const ok =
      sendImmediately && props.onSendCommentImmediately
        ? await props.onSendCommentImmediately(payload)
        : await props.onAddComment(payload);
    if (ok) {
      setAnchor(null);
      setCommentBody("");
    }
  };

  const jumpToFile = (filePath: string): void => {
    const key = fileStateKey(filePath);
    setActiveFilePath(filePath);
    setCollapsedByPath((prev) => ({ ...prev, [key]: false }));
    queueMicrotask(() => {
      const target = diffBodyEl?.querySelector(`[data-diff-file="${CSS.escape(filePath)}"]`);
      if (target && typeof target.scrollIntoView === "function") {
        target.scrollIntoView({ block: "start", behavior: "auto" });
      }
    });
  };

  const jumpToHunk = (delta: number): void => {
    if (!diffBodyEl) return;
    const hunks = Array.from(diffBodyEl.querySelectorAll(".diff-row-hunk"));
    if (hunks.length === 0) return;
    const nextIdx = (activeHunkIndex() + delta + hunks.length) % hunks.length;
    setActiveHunkIndex(nextIdx);
    const el = hunks[nextIdx];
    if (el && typeof el.scrollIntoView === "function") {
      el.scrollIntoView({ block: "center", behavior: "auto" });
    }
  };

  const handleDiffKeyDown = (ev: KeyboardEvent): void => {
    const tag = (ev.target as HTMLElement | null)?.tagName ?? "";
    if (tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT") {
      return;
    }
    if (ev.metaKey || ev.ctrlKey || ev.altKey) {
      return;
    }
    const files = orderedFiles();
    const curIdx = Math.max(
      0,
      files.findIndex((f) => f.path === activeFilePath()),
    );
    switch (ev.key) {
      case "j":
        ev.preventDefault();
        if (diffBodyEl) diffBodyEl.scrollTop += 64;
        break;
      case "k":
        ev.preventDefault();
        if (diffBodyEl) diffBodyEl.scrollTop = Math.max(0, diffBodyEl.scrollTop - 64);
        break;
      case "]":
        ev.preventDefault();
        jumpToHunk(1);
        break;
      case "[":
        ev.preventDefault();
        jumpToHunk(-1);
        break;
      case "n":
        if (files.length > 0) {
          ev.preventDefault();
          jumpToFile(files[(curIdx + 1) % files.length].path);
        }
        break;
      case "p":
        if (files.length > 0) {
          ev.preventDefault();
          jumpToFile(files[(curIdx - 1 + files.length) % files.length].path);
        }
        break;
      case "m":
        if (files[curIdx]) {
          ev.preventDefault();
          toggleFileReviewed(files[curIdx]);
        }
        break;
      case "b":
        ev.preventDefault();
        setTreeOpen((v) => !v);
        break;
      case "v":
        ev.preventDefault();
        setViewMode(viewMode() === "unified" ? "split" : "unified");
        break;
    }
  };

  const handleRestackClick = async (): Promise<void> => {
    if (!props.onRestack || !props.canMutate || props.busy) {
      return;
    }
    const res = await props.onRestack();
    if (res) {
      setRestackStatus(res);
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

  const applyPendingOrder = (): void => {
    const next = pendingGuideOrder();
    if (next) {
      setLockedOrder(next);
      setPendingGuideOrder(null);
    }
  };

  return (
    <section
      class={`diff-pane${props.mobileVisible ? "" : " pane-mobile-hidden"}${props.tabletHidden ? " tablet-pane-hidden" : ""}`}
      aria-label="Diff, Review and Publish workspace"
      data-testid="diff-workspace"
      tabindex="0"
      onKeyDown={handleDiffKeyDown}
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

          <div class="nav-tabs" role="tablist" aria-label="Multi-file scroll mode">
            <button
              type="button"
              role="tab"
              aria-selected={scrollMode() === "all" ? "true" : "false"}
              class="nav-tab"
              onClick={() => setScrollMode("all")}
              data-diff-scroll="all"
            >
              All files
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={scrollMode() === "single" ? "true" : "false"}
              class="nav-tab"
              onClick={() => setScrollMode("single")}
              data-diff-scroll="single"
            >
              Single file
            </button>
          </div>

          <button
            type="button"
            class={`btn btn-compact ${treeOpen() ? "btn-primary" : ""}`}
            onClick={() => setTreeOpen((v) => !v)}
            title="Toggle file tree (b)"
            data-testid="toggle-file-tree-btn"
          >
            Tree
          </button>

          <button
            type="button"
            class={`btn btn-compact ${hideTests() ? "btn-primary" : ""}`}
            onClick={() => setHideTests((v) => !v)}
            data-testid="toggle-hide-tests-btn"
          >
            {hideTests() ? "Tests hidden" : "Hide tests"}
          </button>

          <button
            type="button"
            class={`btn btn-compact ${ignoreWhitespace() ? "btn-primary" : ""}`}
            onClick={() => setIgnoreWhitespace((v) => !v)}
            data-testid="toggle-ignore-ws-btn"
          >
            Ignore WS
          </button>

          <Show when={props.onRestack}>
            <button
              type="button"
              class="btn btn-compact"
              disabled={!props.canMutate || props.busy}
              onClick={() => void handleRestackClick()}
              title="Host-verified commit restack"
              data-testid="restack-session-btn"
            >
              Restack
            </button>
          </Show>

          <button type="button" class="btn btn-compact" onClick={copyPatch}>
            Copy patch
          </button>

          <button
            type="button"
            class="btn btn-approve btn-compact"
            disabled={
              !props.canMutate ||
              props.busy ||
              !diffMatchesActive() ||
              rawParsedFiles().length === 0
            }
            onClick={() => void props.onPublish()}
            data-testid="publish-session-btn"
          >
            Publish
          </button>
        </div>
      </div>

      <div class="diff-workspace-split">
        <Show when={treeOpen() && orderedFiles().length > 0}>
          <aside
            class="diff-file-tree"
            aria-label="Changed files tree"
            data-testid="diff-file-tree"
          >
            <div class="triage-heading">
              <span>Files ({orderedFiles().length})</span>
              <span class="mono muted">b</span>
            </div>
            <For each={orderedFiles()}>
              {(file) => {
                const reviewed = () => isFileReviewed(file);
                return (
                  <button
                    type="button"
                    class={`diff-tree-item${activeFilePath() === file.path ? " active" : ""}${reviewed() ? " reviewed" : ""}`}
                    onClick={() => jumpToFile(file.path)}
                    data-tree-file={file.path}
                  >
                    <span class="diff-tree-name mono">{file.path}</span>
                    <span class="mono muted">
                      {reviewed() ? "✓ " : ""}+{file.added} -{file.removed}
                    </span>
                  </button>
                );
              }}
            </For>
          </aside>
        </Show>

        <div
          ref={(el) => {
            diffBodyEl = el;
          }}
          class="diff-body"
        >
          <Show when={props.diffBlocked}>
            <div class="attention-card" role="alert" data-testid="diff-blocked-notice">
              <span class="pill pill-danger">Diff Blocked</span>
              <p class="empty-note">
                This run&apos;s diff was blocked by the host security guard and cannot be displayed
                or published.
              </p>
            </div>
          </Show>

          <Show when={restackStatus()}>
            {(st) => (
              <div
                class={`banner ${st().status === "restacked" ? "banner-info" : "banner-stale"}`}
                role="status"
                data-testid="restack-status-banner"
              >
                <span>
                  <strong>Restack ({st().status}):</strong> {st().message}
                </span>
                <button
                  type="button"
                  class="btn btn-compact"
                  onClick={() => setRestackStatus(null)}
                >
                  Dismiss
                </button>
              </div>
            )}
          </Show>

          <Show when={pendingGuideOrder()}>
            <button
              type="button"
              class="btn btn-primary btn-compact order-update-pill"
              onClick={applyPendingOrder}
              data-testid="updated-order-pill"
            >
              <span class="blue-dot" aria-hidden="true" />
              Updated review order ready
            </button>
          </Show>

          <Show
            when={diffMatchesActive() && (props.diff?.excluded_base_drift_files?.length ?? 0) > 0}
          >
            <div class="pill pill-mono" data-testid="excluded-drift-badge">
              Excluded {props.diff?.excluded_base_drift_files.length} pull/rebase base-drift
              file(s): {props.diff?.excluded_base_drift_files.join(", ")}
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
                  {props.diff?.verify_status ? `Verify: ${props.diff.verify_status}` : ""} · Keys:
                  j/k [/] n/p m b v
                </span>
              </div>
              <For each={props.diff?.review_guide ?? []}>
                {(item) => (
                  <button
                    type="button"
                    class={`row-item review-guide-jump${item.muted ? " session-row-receded" : ""}`}
                    onClick={() => jumpToFile(item.file_path)}
                    data-guide-jump={item.file_path}
                  >
                    <span class="mono">{item.file_path}</span>
                    <div class="topbar-group">
                      <span class="pill">{item.category}</span>
                      <span class="mono muted">
                        +{item.added} / -{item.removed} ({item.hunks}h)
                      </span>
                    </div>
                  </button>
                )}
              </For>
            </div>
          </Show>

          <Show
            when={visibleFiles().length > 0}
            fallback={
              <p class="empty-note" data-testid="diff-empty-note">
                No changes captured for the selected scope ({props.scope}).
              </p>
            }
          >
            <For each={visibleFiles()}>
              {(file) => {
                const splitRows = createMemo(() => buildSplitDiffRows(file));
                const relocatedComments = createMemo(() => relocatedCommentsForFile(file));
                const reviewed = () => isFileReviewed(file);
                const collapsed = () => Boolean(collapsedByPath()[fileStateKey(file.path)]);
                const newLineSet = createMemo(() => {
                  const s = new Set<number>();
                  for (const ln of file.lines) {
                    if (ln.newLine !== null) s.add(ln.newLine);
                  }
                  return s;
                });
                const commentsAtUnifiedLine = (
                  oldLine: number | null,
                  newLine: number | null,
                ): RelocatedComment[] =>
                  relocatedComments().filter((rc) => {
                    const target = rc.anchorLine;
                    if (target === null) {
                      return false;
                    }
                    if (newLine !== null && target === newLine) {
                      return true;
                    }
                    return (
                      newLine === null &&
                      oldLine !== null &&
                      target === oldLine &&
                      !newLineSet().has(target)
                    );
                  });
                const unanchoredComments = createMemo(() =>
                  relocatedComments().filter((rc) => rc.anchorLine === null),
                );

                const renderInlineFormRow = (colSpan: number) => (
                  <tr class="diff-inline-row">
                    <td colspan={colSpan}>
                      <form
                        class="inline-comment-box"
                        onSubmit={(ev) => {
                          ev.preventDefault();
                          void submitInlineComment(false);
                        }}
                        data-testid="inline-comment-form"
                      >
                        <div class="rail-header-row">
                          <span class="mono">
                            Comment on {anchor()?.filePath}:L{anchor()?.lineStart}
                            {(anchor()?.lineEnd ?? 0) > (anchor()?.lineStart ?? 0)
                              ? `–${anchor()?.lineEnd}`
                              : ""}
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
                          placeholder="Describe the requested change… (Enter/Attach saves draft; Cmd/Ctrl+Enter sends immediately)"
                          value={commentBody()}
                          onInput={(ev) => setCommentBody(ev.currentTarget.value)}
                          onKeyDown={(ev) => {
                            if ((ev.metaKey || ev.ctrlKey) && ev.key === "Enter") {
                              ev.preventDefault();
                              void submitInlineComment(true);
                            } else if (ev.key === "Escape") {
                              ev.preventDefault();
                              setAnchor(null);
                            }
                          }}
                        />
                        <div class="topbar-group">
                          <button
                            type="submit"
                            class="btn btn-primary btn-compact"
                            disabled={!commentBody().trim() || props.busy}
                          >
                            Attach Comment
                          </button>
                          <Show when={props.onSendCommentImmediately}>
                            <button
                              type="button"
                              class="btn btn-approve btn-compact"
                              disabled={!commentBody().trim() || props.busy}
                              onClick={() => void submitInlineComment(true)}
                              data-testid="inline-comment-send-now"
                            >
                              Send Immediately (⌘↵)
                            </button>
                          </Show>
                        </div>
                      </form>
                    </td>
                  </tr>
                );

                return (
                  <article
                    class={`diff-file${activeFilePath() === file.path ? " diff-file-active" : ""}`}
                    data-diff-file={file.path}
                    data-file-reviewed={reviewed() ? "true" : "false"}
                  >
                    <div class="diff-file-head">
                      <div class="topbar-group">
                        <button
                          type="button"
                          class="btn btn-compact"
                          onClick={() => {
                            const key = fileStateKey(file.path);
                            setCollapsedByPath((prev) => ({
                              ...prev,
                              [key]: !collapsed(),
                            }));
                          }}
                          aria-expanded={collapsed() ? "false" : "true"}
                        >
                          {collapsed() ? "▸" : "▾"}
                        </button>
                        <span>{file.path}</span>
                      </div>
                      <div class="topbar-group">
                        <span class="muted">
                          +{file.added} -{file.removed} · click line (Shift+click range)
                        </span>
                        <button
                          type="button"
                          class={`btn btn-compact ${reviewed() ? "btn-approve" : ""}`}
                          onClick={() => toggleFileReviewed(file)}
                          data-mark-reviewed={file.path}
                        >
                          {reviewed() ? "✓ Reviewed" : "Mark reviewed (m)"}
                        </button>
                      </div>
                    </div>

                    <Show when={!collapsed()}>
                      <div class="diff-table-wrap">
                        <Show
                          when={viewMode() === "unified"}
                          fallback={
                            <table class="diff-table" data-testid="split-diff-table">
                              <tbody>
                                <For each={splitRows()}>
                                  {(row) => {
                                    const isAnchoredHere = () => {
                                      const a = anchor();
                                      if (!a || a.filePath !== file.path) return false;
                                      if (a.side === "new") {
                                        return (
                                          row.rightLine !== null && a.lineEnd === row.rightLine
                                        );
                                      }
                                      return row.leftLine !== null && a.lineEnd === row.leftLine;
                                    };
                                    return (
                                      <>
                                        <tr
                                          class={row.kind === "hunk" ? "diff-row-hunk" : undefined}
                                        >
                                          <td
                                            class={
                                              row.leftKind === "del" ? "diff-row-del" : undefined
                                            }
                                          >
                                            <Show when={row.leftLine !== null}>
                                              <button
                                                type="button"
                                                class="diff-line-btn"
                                                onClick={(ev) =>
                                                  openLineAnchor(
                                                    file.path,
                                                    "old",
                                                    row.leftLine ?? 1,
                                                    row.hunkHeader,
                                                    row.leftText,
                                                    ev.shiftKey,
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
                                            <CodeTokens line={row.leftText} filePath={file.path} />
                                          </td>
                                          <td
                                            class={
                                              row.rightKind === "add" ? "diff-row-add" : undefined
                                            }
                                          >
                                            <Show when={row.rightLine !== null}>
                                              <button
                                                type="button"
                                                class="diff-line-btn"
                                                onClick={(ev) =>
                                                  openLineAnchor(
                                                    file.path,
                                                    "new",
                                                    row.rightLine ?? 1,
                                                    row.hunkHeader,
                                                    row.rightText,
                                                    ev.shiftKey,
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
                                            <CodeTokens line={row.rightText} filePath={file.path} />
                                          </td>
                                        </tr>
                                        <Show when={isAnchoredHere()}>
                                          {renderInlineFormRow(4)}
                                        </Show>
                                      </>
                                    );
                                  }}
                                </For>
                              </tbody>
                            </table>
                          }
                        >
                          <table class="diff-table" data-testid="unified-diff-table">
                            <tbody>
                              <For each={file.lines}>
                                {(ln) => {
                                  const targetLine = ln.newLine ?? ln.oldLine;
                                  const isSelectedRange = () => {
                                    const a = anchor();
                                    if (!a || a.filePath !== file.path) return false;
                                    const num = a.side === "new" ? ln.newLine : ln.oldLine;
                                    return num !== null && num >= a.lineStart && num <= a.lineEnd;
                                  };
                                  const isAnchoredHere = () => {
                                    const a = anchor();
                                    if (!a || a.filePath !== file.path) return false;
                                    if (a.side === "new") {
                                      return ln.newLine !== null && a.lineEnd === ln.newLine;
                                    }
                                    return ln.oldLine !== null && a.lineEnd === ln.oldLine;
                                  };
                                  const rowClass = () => {
                                    const base =
                                      ln.kind === "hunk"
                                        ? "diff-row-hunk"
                                        : ln.kind === "add"
                                          ? "diff-row-add"
                                          : ln.kind === "del"
                                            ? "diff-row-del"
                                            : "";
                                    return isSelectedRange()
                                      ? `${base} diff-row-selected`.trim()
                                      : base || undefined;
                                  };
                                  const lineComments = () =>
                                    commentsAtUnifiedLine(ln.oldLine, ln.newLine);
                                  return (
                                    <>
                                      <tr class={rowClass()}>
                                        <td>
                                          <Show when={ln.oldLine !== null}>
                                            <button
                                              type="button"
                                              class="diff-line-btn"
                                              aria-label={`Comment on ${file.path} old line ${ln.oldLine}`}
                                              onClick={(ev) =>
                                                openLineAnchor(
                                                  file.path,
                                                  "old",
                                                  ln.oldLine ?? 1,
                                                  ln.hunkHeader,
                                                  ln.text,
                                                  ev.shiftKey,
                                                )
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
                                                  onClick={(ev) => {
                                                    const firstNew = file.lines.find(
                                                      (c) =>
                                                        c.hunkHeader === ln.hunkHeader &&
                                                        c.newLine !== null,
                                                    );
                                                    if (firstNew && firstNew.newLine !== null) {
                                                      openLineAnchor(
                                                        file.path,
                                                        "new",
                                                        firstNew.newLine,
                                                        ln.hunkHeader,
                                                        firstNew.text,
                                                        ev.shiftKey,
                                                      );
                                                      return;
                                                    }
                                                    const firstOld = file.lines.find(
                                                      (c) =>
                                                        c.hunkHeader === ln.hunkHeader &&
                                                        c.oldLine !== null,
                                                    );
                                                    if (firstOld && firstOld.oldLine !== null) {
                                                      openLineAnchor(
                                                        file.path,
                                                        "old",
                                                        firstOld.oldLine,
                                                        ln.hunkHeader,
                                                        firstOld.text,
                                                        ev.shiftKey,
                                                      );
                                                      return;
                                                    }
                                                    openLineAnchor(
                                                      file.path,
                                                      "new",
                                                      targetLine ??
                                                        parseHunkStartLine(ln.hunkHeader) ??
                                                        parseOldHunkStartLine(ln.hunkHeader),
                                                      ln.hunkHeader,
                                                      ln.text,
                                                      ev.shiftKey,
                                                    );
                                                  }}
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
                                              onClick={(ev) =>
                                                openLineAnchor(
                                                  file.path,
                                                  "new",
                                                  ln.newLine ?? 1,
                                                  ln.hunkHeader,
                                                  ln.text,
                                                  ev.shiftKey,
                                                )
                                              }
                                            >
                                              {ln.newLine}
                                            </button>
                                          </Show>
                                        </td>
                                        <td class="diff-code-cell">
                                          <Show when={ln.kind !== "hunk"} fallback={ln.text}>
                                            <CodeTokens line={ln.text} filePath={file.path} />
                                          </Show>
                                        </td>
                                      </tr>
                                      <Show when={isAnchoredHere()}>{renderInlineFormRow(3)}</Show>
                                      <Show when={lineComments().length > 0}>
                                        <tr class="diff-inline-row">
                                          <td colspan={3}>
                                            <div class="inline-comment-box">
                                              <For each={lineComments()}>
                                                {(rc) => (
                                                  <div class="row-item">
                                                    <div>
                                                      <span class="mono">
                                                        L{rc.lineStart}
                                                        {rc.lineEnd > rc.lineStart
                                                          ? `-${rc.lineEnd}`
                                                          : ""}
                                                      </span>{" "}
                                                      <Show when={rc.relocated}>
                                                        <span
                                                          class="pill pill-accent pill-mono"
                                                          data-testid="relocated-comment-badge"
                                                        >
                                                          relocated from L{rc.originalLineStart}
                                                        </span>{" "}
                                                      </Show>
                                                      <span>{rc.comment.body}</span>{" "}
                                                      <Show when={rc.comment.consumed_by_entry_id}>
                                                        <span class="pill pill-ok">sent</span>
                                                      </Show>
                                                    </div>
                                                    <Show when={props.canMutate}>
                                                      <button
                                                        type="button"
                                                        class="btn btn-compact"
                                                        onClick={() =>
                                                          void props.onDeleteComment(rc.comment.id)
                                                        }
                                                      >
                                                        Remove
                                                      </button>
                                                    </Show>
                                                  </div>
                                                )}
                                              </For>
                                            </div>
                                          </td>
                                        </tr>
                                      </Show>
                                    </>
                                  );
                                }}
                              </For>
                            </tbody>
                          </table>
                        </Show>
                      </div>

                      <Show
                        when={
                          (viewMode() === "split" && relocatedComments().length > 0) ||
                          (viewMode() === "unified" && unanchoredComments().length > 0)
                        }
                      >
                        <div class="inline-comment-box">
                          <For
                            each={
                              viewMode() === "split" ? relocatedComments() : unanchoredComments()
                            }
                          >
                            {(rc) => (
                              <div class="row-item">
                                <div>
                                  <span class="mono">
                                    L{rc.lineStart}
                                    {rc.lineEnd > rc.lineStart ? `-${rc.lineEnd}` : ""}
                                  </span>{" "}
                                  <Show when={rc.relocated}>
                                    <span class="pill pill-accent pill-mono">
                                      relocated from L{rc.originalLineStart}
                                    </span>{" "}
                                  </Show>
                                  <span>{rc.comment.body}</span>{" "}
                                  <Show when={rc.comment.consumed_by_entry_id}>
                                    <span class="pill pill-ok">sent</span>
                                  </Show>
                                </div>
                                <Show when={props.canMutate}>
                                  <button
                                    type="button"
                                    class="btn btn-compact"
                                    onClick={() => void props.onDeleteComment(rc.comment.id)}
                                  >
                                    Remove
                                  </button>
                                </Show>
                              </div>
                            )}
                          </For>
                        </div>
                      </Show>
                    </Show>
                  </article>
                );
              }}
            </For>
          </Show>
        </div>
      </div>
    </section>
  );
}
