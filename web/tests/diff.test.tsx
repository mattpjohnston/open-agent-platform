import { cleanup, fireEvent, render, screen } from "@solidjs/testing-library";
import { createSignal, flush } from "solid-js";
import { afterEach, describe, expect, it } from "vitest";
import {
  DiffPane,
  type DiffCommitOptions,
  type DiffNotice,
  type ReviewCommentChip,
  type ReviewCommentMeta,
} from "../src/components/DiffPane";
import type { DiffFile, DiffGetResult, DiffScope } from "../src/generated/protocol";
import {
  branchAheadState,
  canOpenPullRequest,
  canRunDiffGitActions,
  hasMalformedDiffPatches,
  isDiffTurnStale,
  parseDiffFile,
  parsePatchLines,
  parseRawPatchText,
  type DiffGuardInput,
  type GitBaseEvidence,
} from "../src/runtime/diffLines";

afterEach(() => {
  cleanup();
  window.localStorage.clear();
  window.sessionStorage.clear();
});

function makeDiff(files: DiffFile[], overrides?: Partial<DiffGetResult>): DiffGetResult {
  return {
    thread_id: "thr_1",
    workspace_id: "ws_1",
    scope: "turn",
    turn_id: "trn_1",
    base_ref: "HEAD~1",
    head_ref: "HEAD",
    diff_sha256: "a".repeat(64),
    excluded_base_drift_files: [],
    truncated: false,
    files,
    ...overrides,
  };
}

describe("parseDiffFile / parsePatchFiles edge cases (P1-07, Astra P1-4, P2-13)", () => {
  it("strips raw git plumbing headers and computes exact dual old/new line numbers and sides", () => {
    const patch = [
      "diff --git a/src/lib.rs b/src/lib.rs",
      "index 1234567..89abcdef 100644",
      "--- a/src/lib.rs",
      "+++ b/src/lib.rs",
      "@@ -7,4 +7,3 @@ fn compute()",
      " let keep = 1;",
      "-let removed_a = 2;",
      "-let removed_b = 3;",
      "+let added_a = 4;",
      " let tail = 5;",
    ].join("\n");

    const file: DiffFile = {
      path: "src/lib.rs",
      status: "modified",
      insertions: 1,
      deletions: 2,
      patch,
      hunks: [],
    };

    const parsed = parseDiffFile(file);
    expect(parsed.path).toBe("src/lib.rs");
    expect(parsed.parseError).toBeUndefined();
    expect(parsed.hunks).toHaveLength(1);
    expect(parsed.hunks[0]!.context).toBe("fn compute()");

    const lines = parsed.hunks[0]!.lines;
    expect(
      lines.map((l) => ({
        kind: l.kind,
        side: l.side,
        old: l.oldLineNumber,
        new: l.newLineNumber,
        line: l.lineNumber,
        content: l.content,
      })),
    ).toEqual([
      { kind: "ctx", side: "new", old: 7, new: 7, line: 7, content: "let keep = 1;" },
      { kind: "del", side: "old", old: 8, new: null, line: 8, content: "let removed_a = 2;" },
      { kind: "del", side: "old", old: 9, new: null, line: 9, content: "let removed_b = 3;" },
      { kind: "add", side: "new", old: null, new: 8, line: 8, content: "let added_a = 4;" },
      { kind: "ctx", side: "new", old: 10, new: 9, line: 9, content: "let tail = 5;" },
    ]);

    const flat = parsePatchLines(file);
    expect(flat.some((l) => l.text.startsWith("diff --git"))).toBe(false);
    expect(flat.some((l) => l.text.startsWith("index "))).toBe(false);
    expect(flat.some((l) => l.text.startsWith("--- "))).toBe(false);
    expect(flat.some((l) => l.text.startsWith("+++ "))).toBe(false);
  });

  it("handles pure renames, modified renames, deletions, quoted paths, binary files, and no-newline markers", () => {
    const multiPatch = [
      'diff --git "a/dir with spaces/old \\"name\\".ts" "b/dir with spaces/new \\"name\\".ts"',
      "similarity index 100%",
      'rename from "dir with spaces/old \\"name\\".ts"',
      'rename to "dir with spaces/new \\"name\\".ts"',
      "diff --git a/src/obsolete.rs b/src/obsolete.rs",
      "deleted file mode 100644",
      "index aaaaaaa..0000000",
      "--- a/src/obsolete.rs",
      "+++ /dev/null",
      "@@ -1,2 +0,0 @@",
      "-fn dead_one() {}",
      "-fn dead_two() {}",
      "\\ No newline at end of file",
      "diff --git a/src/old_mod.rs b/src/new_mod.rs",
      "similarity index 80%",
      "rename from src/old_mod.rs",
      "rename to src/new_mod.rs",
      "--- a/src/old_mod.rs",
      "+++ b/src/new_mod.rs",
      "@@ -1,2 +1,2 @@",
      " pub fn keep() {}",
      "-pub fn before() {}",
      "+pub fn after() {}",
      "\\ No newline at end of file",
      "diff --git a/assets/logo.png b/assets/logo.png",
      "index 1111111..2222222 100644",
      "Binary files a/assets/logo.png and b/assets/logo.png differ",
    ].join("\n");

    const files = parseRawPatchText(multiPatch);
    expect(files).toHaveLength(4);

    expect(files[0]!.path).toBe('dir with spaces/new "name".ts');
    expect(files[0]!.oldPath).toBe('dir with spaces/old "name".ts');
    expect(files[0]!.isPureRename).toBe(true);
    expect(files[0]!.status).toBe("renamed");
    expect(files[0]!.hunks).toHaveLength(0);

    expect(files[1]!.path).toBe("src/obsolete.rs");
    expect(files[1]!.status).toBe("deleted");
    const deletedRows = files[1]!.hunks[0]!.lines.map((l) => [
      l.kind,
      l.oldLineNumber,
      l.newLineNumber,
    ]);
    expect(deletedRows).toEqual([
      ["del", 1, null],
      ["del", 2, null],
      ["meta", null, null],
    ]);

    expect(files[2]!.path).toBe("src/new_mod.rs");
    expect(files[2]!.oldPath).toBe("src/old_mod.rs");
    expect(files[2]!.status).toBe("renamed");
    expect(files[2]!.isPureRename).toBe(false);
    const renamedRows = files[2]!.hunks[0]!.lines.map((l) => [
      l.kind,
      l.oldLineNumber,
      l.newLineNumber,
    ]);
    expect(renamedRows).toEqual([
      ["ctx", 1, 1],
      ["del", 2, null],
      ["add", null, 2],
      ["meta", null, null],
    ]);

    // Shared binary classification in parseRawPatchText matches parseDiffFile.
    expect(files[3]!.path).toBe("assets/logo.png");
    expect(files[3]!.isBinary).toBe(true);
    expect(files[3]!.status).toBe("binary");
    expect(files[3]!.hunks).toHaveLength(0);
  });

  it("supports headerless patches and fails closed on malformed or incomplete patches", () => {
    const headerless = parseDiffFile({
      path: "src/short.rs",
      status: "modified",
      insertions: 1,
      deletions: 0,
      patch: "@@ -1,1 +1,2 @@\n fn a() {}\n+fn b() {}",
      hunks: [],
    });
    expect(headerless.parseError).toBeUndefined();
    expect(headerless.hunks).toHaveLength(1);
    const headerlessRows = headerless.hunks[0]!.lines.map((l) => [
      l.kind,
      l.oldLineNumber,
      l.newLineNumber,
    ]);
    expect(headerlessRows).toEqual([
      ["ctx", 1, 1],
      ["add", null, 2],
    ]);

    const malformed = parseDiffFile({
      path: "src/broken.rs",
      status: "modified",
      insertions: 2,
      deletions: 1,
      patch: "@@ -1,3 +1,4 @@\n+truncated_only_one_line",
      hunks: [],
    });
    expect(malformed.parseError).toBeTruthy();
    expect(hasMalformedDiffPatches([malformed])).toBe(true);

    const missingBody = parseDiffFile({
      path: "src/missing.rs",
      status: "modified",
      insertions: 3,
      deletions: 0,
      patch: "",
      hunks: [],
    });
    expect(missingBody.parseError).toBeTruthy();
  });
});

describe("single-file patches and git action evidence (P0-2, P1-4, P1-9, N5, N16)", () => {
  const FILE: DiffFile = {
    path: "src/a.rs",
    status: "modified",
    insertions: 1,
    deletions: 0,
    patch: [
      "diff --git a/src/a.rs b/src/a.rs",
      "--- a/src/a.rs",
      "+++ b/src/a.rs",
      "@@ -1,1 +1,2 @@",
      " fn a() {}",
      "+fn b() {}",
      "",
    ].join("\n"),
    hunks: [],
  };

  it("rejects patches with extra files, another file's name, or mismatched totals (P1-4)", () => {
    expect(parseDiffFile(FILE).parseError).toBeUndefined();

    const second = FILE.patch!.replaceAll("src/a.rs", "src/hidden.rs");
    const twoFiles = parseDiffFile({ ...FILE, insertions: 2, patch: FILE.patch! + second });
    expect(twoFiles.parseError).toBe("Patch contains more than one file.");

    expect(parseDiffFile({ ...FILE, patch: second }).parseError).toBe(
      "Patch is for a different file.",
    );
    for (const totals of [{ insertions: 2 }, { deletions: 1 }]) {
      const mismatched = parseDiffFile({ ...FILE, ...totals });
      expect(mismatched.parseError).toBe("Patch line counts do not match the reported totals.");
      expect(hasMalformedDiffPatches([mismatched])).toBe(true);
    }

    // Whitespace-distinct filenames must never be conflated by trimming.
    expect(parseDiffFile({ ...FILE, path: " src/a.rs" }).parseError).toBe(
      "Patch is for a different file.",
    );

    // Binary-labelled files with nonzero text counts fail closed.
    const badBinary = parseDiffFile({
      path: "src/blob.bin",
      status: "binary",
      insertions: 3,
      deletions: 0,
      patch: "Binary files a/src/blob.bin and b/src/blob.bin differ\n",
      hunks: [],
    });
    expect(badBinary.parseError).toBe("Patch line counts do not match the reported totals.");

    // Regular-file to symlink typechange emits two sections for the same path and stays valid.
    const typeChange = parseDiffFile({
      path: "src/link",
      status: "modified",
      insertions: 1,
      deletions: 1,
      patch: [
        "diff --git a/src/link b/src/link",
        "deleted file mode 100644",
        "--- a/src/link",
        "+++ /dev/null",
        "@@ -1 +0,0 @@",
        "-old target",
        "diff --git a/src/link b/src/link",
        "new file mode 120000",
        "--- /dev/null",
        "+++ b/src/link",
        "@@ -0,0 +1 @@",
        "+target.txt",
        "",
      ].join("\n"),
      hunks: [],
    });
    expect(typeChange.parseError).toBeUndefined();
    expect(typeChange.hunks).toHaveLength(2);
  });

  const GIT_BASE: GitBaseEvidence = {
    headRef: "head_sha",
    branchBaseRef: "main_sha",
    hasUncommittedChanges: true,
  };
  const READY: DiffGuardInput = {
    diff: makeDiff([FILE], { base_ref: "head_sha" }),
    activeThreadId: "thr_1",
    activeWorkspaceId: "ws_1",
    activeLatestTurnId: "trn_1",
    gitBase: GIT_BASE,
    commitMessage: "feat: ok",
    scope: "turn",
    loading: false,
    busyAction: null,
  };

  it("enables Commit only when every piece of evidence is present (P0-2, P1-9)", () => {
    expect(canRunDiffGitActions(READY)).toBe(true);
    const missing: Record<string, Partial<DiffGuardInput>> = {
      thread: { activeThreadId: undefined },
      workspace: { activeWorkspaceId: null },
      freshness: { activeLatestTurnId: undefined },
      "turn id": { diff: makeDiff([FILE], { base_ref: "head_sha", turn_id: undefined }) },
      hash: { diff: makeDiff([FILE], { base_ref: "head_sha", diff_sha256: "" }) },
      "blank hash": { diff: makeDiff([FILE], { base_ref: "head_sha", diff_sha256: "  " }) },
      "invalid hash": { diff: makeDiff([FILE], { base_ref: "head_sha", diff_sha256: "oops" }) },
      scope: { scope: "uncommitted" },
      files: { diff: makeDiff([], { base_ref: "head_sha" }) },
      HEAD: { gitBase: undefined },
    };
    for (const [name, override] of Object.entries(missing)) {
      expect(canRunDiffGitActions({ ...READY, ...override }), name).toBe(false);
    }
  });

  it("commits only diffs based on HEAD (N5)", () => {
    const withDiff = (scope: DiffScope, baseRef: string): DiffGuardInput => ({
      ...READY,
      scope,
      diffLatestTurnId: "trn_1",
      diff: makeDiff([FILE], {
        scope,
        base_ref: baseRef,
        turn_id: scope === "turn" ? "trn_1" : undefined,
      }),
    });
    expect(canRunDiffGitActions(withDiff("uncommitted", "head_sha"))).toBe(true);
    expect(canRunDiffGitActions(withDiff("turn", "head_sha"))).toBe(true);
    expect(canRunDiffGitActions(withDiff("turn", "older_sha"))).toBe(false);
    expect(canRunDiffGitActions(withDiff("branch", "head_sha"))).toBe(false);
  });

  it("gates Open PR on the branch being ahead, not on the displayed files (N16)", () => {
    const committed: DiffGuardInput = {
      ...READY,
      scope: "uncommitted",
      diffLatestTurnId: "trn_1",
      diff: makeDiff([], { scope: "uncommitted", turn_id: undefined, base_ref: "head_sha" }),
    };
    expect(canRunDiffGitActions(committed)).toBe(false);
    expect(canOpenPullRequest(committed)).toBe(true);
    expect(canOpenPullRequest({ ...committed, activeThreadId: "thr_2" })).toBe(false);

    const even = { ...GIT_BASE, branchBaseRef: "head_sha" };
    expect(branchAheadState(even)).toBe("even");
    expect(canOpenPullRequest({ ...committed, gitBase: even })).toBe(false);
    expect(branchAheadState({ headRef: "head_sha" })).toBe("unknown");
    expect(canOpenPullRequest({ ...committed, gitBase: undefined })).toBe(false);

    // Host-reported default-branch / missing-remote ineligibility disables Open PR even when ahead.
    const defaultBranch: GitBaseEvidence = {
      ...GIT_BASE,
      currentBranch: "main",
      prEligible: false,
      prIneligibleReason: "On default branch — switch to a feature branch to open a PR.",
    };
    expect(canOpenPullRequest({ ...committed, gitBase: defaultBranch })).toBe(false);
  });

  function renderPane(options: {
    readonly diff: DiffGetResult;
    readonly gitBase?: GitBaseEvidence;
    readonly comments?: readonly ReviewCommentChip[];
  }) {
    const [scope, setScope] = createSignal<DiffScope>(options.diff.scope);
    const [comments, setComments] = createSignal<readonly ReviewCommentChip[]>(
      options.comments ?? [],
    );
    render(() => (
      <DiffPane
        diff={options.diff}
        activeThreadId="thr_1"
        activeWorkspaceId="ws_1"
        activeLatestTurnId="trn_1"
        diffLatestTurnId="trn_1"
        gitBase={options.gitBase}
        scope={scope()}
        loading={false}
        comments={comments()}
        busyAction={null}
        onScopeChange={(next) => {
          setScope(next);
        }}
        onRefresh={() => undefined}
        onAddComment={(filePath, line, body) => {
          // This parent drops the side, so only the pane's own record can anchor the note.
          const id = `rc_${comments().length + 1}`;
          setComments((prev) => [...prev, { id, filePath, line, body }]);
          return id;
        }}
        onRemoveComment={() => undefined}
        onCommit={() => undefined}
        onOpenPr={() => undefined}
      />
    ));
    flush();
    return { scope };
  }

  it("offers the uncommitted diff when the displayed one cannot be committed (N5)", () => {
    const { scope } = renderPane({
      diff: makeDiff([FILE], { base_ref: "older_sha" }),
      gitBase: GIT_BASE,
    });
    fireEvent.input(screen.getByLabelText("Commit message or PR title"), {
      target: { value: "feat: later" },
    });
    flush();
    const commit = screen.getByRole("button", { name: "Commit" }) as HTMLButtonElement;
    const openPr = screen.getByRole("button", { name: "Open PR" }) as HTMLButtonElement;
    expect(commit.disabled).toBe(true);
    expect(openPr.disabled).toBe(false);
    expect(screen.getByTestId("diff-pr-note").textContent).toContain(
      "Uncommitted changes aren't included in the PR.",
    );

    fireEvent.click(screen.getByRole("button", { name: "Review uncommitted changes" }));
    flush();
    expect(scope()).toBe("uncommitted");
  });

  it("does not offer the switch while HEAD is still being looked up (N5)", () => {
    renderPane({ diff: makeDiff([FILE], { base_ref: "older_sha" }) });
    expect(screen.queryByRole("button", { name: "Review uncommitted changes" })).toBeNull();
    expect(screen.queryByTestId("diff-pr-note")).toBeNull();
  });

  const REPLACED: DiffFile = {
    path: "src/swap.ts",
    status: "modified",
    insertions: 1,
    deletions: 1,
    patch: "@@ -10,3 +10,3 @@\n const a = 1;\n-const b = 2;\n+const b = 3;\n return b;",
    hunks: [],
  };

  it("marks a note without a side outdated when its line is ambiguous (P2-14)", () => {
    renderPane({
      diff: makeDiff([REPLACED]),
      comments: [
        { id: "rc_ambiguous", filePath: "src/swap.ts", line: 11, body: "Which one?" },
        { id: "rc_clear", filePath: "src/swap.ts", line: 10, body: "Only one row" },
      ],
    });
    const ambiguous = document.querySelector('[data-comment-id="rc_ambiguous"]');
    expect(ambiguous?.getAttribute("data-comment-outdated")).toBe("true");
    const clear = document.querySelector('[data-comment-id="rc_clear"]');
    expect(clear?.getAttribute("data-comment-outdated")).toBeNull();
    expect(clear?.previousElementSibling?.getAttribute("data-line-kind")).toBe("ctx");
  });

  it("anchors identical notes separately and mentions storage only once notes exist (P2-14, N24)", () => {
    renderPane({ diff: makeDiff([REPLACED]) });
    expect(screen.queryByTestId("local-comment-notice")).toBeNull();

    for (const kind of ["del", "add"]) {
      const trigger = document.querySelector<HTMLButtonElement>(
        `.diff-row[data-line-kind="${kind}"] .diff-comment-trigger`,
      )!;
      fireEvent.click(trigger);
      flush();
      fireEvent.input(screen.getByPlaceholderText("Local note at line 11..."), {
        target: { value: "Same words" },
      });
      flush();
      fireEvent.click(screen.getByRole("button", { name: "Add" }));
      flush();
    }
    const side = (id: string) =>
      document.querySelector(`[data-comment-id="${id}"]`)?.getAttribute("data-comment-side");
    expect(side("rc_1")).toBe("old");
    expect(side("rc_2")).toBe("new");

    const hint = screen.getByTestId("local-comment-notice");
    expect(hint.textContent).toBe("Notes stay on this device");
    expect(hint.classList.contains("redirect-notice")).toBe(false);
  });
});

describe("DiffPane safety gates, inline comments, error state & thread isolation", () => {
  it("disables git actions on offline, empty, stale, truncated, malformed, scope/turn mismatch, or blank message; preserves untrimmed rename paths & expectedDiffSha256; resets stageAll on commit (P0-06, Astra P1-4/5/9, Opus P1-15/P2-4)", async () => {
    const commits: Array<{ msg: string; push: boolean; opts?: DiffCommitOptions }> = [];
    const prs: Array<{ title: string; body: string }> = [];

    const renamedFile: DiffFile = {
      path: " src/new name.rs ",
      old_path: " src/old name.rs ",
      status: "renamed",
      insertions: 1,
      deletions: 0,
      patch: "@@ -1,1 +1,2 @@\n fn main() {}\n+fn extra() {}",
      hunks: [],
    };

    const [online, setOnline] = createSignal(true);
    const [diff, setDiff] = createSignal<DiffGetResult | null>(makeDiff([]));
    const [stale, setStale] = createSignal(false);
    const [notice, setNotice] = createSignal<DiffNotice | null>(null);
    const [scope, setScope] = createSignal<DiffScope>("turn");
    let nextCommitSucceeds = false;

    render(() => (
      <DiffPane
        diff={diff()}
        activeThreadId="thr_1"
        activeWorkspaceId="ws_1"
        activeLatestTurnId="trn_1"
        diffLatestTurnId="trn_1"
        gitBase={{ headRef: "HEAD~1", branchBaseRef: "main_sha", hasUncommittedChanges: true }}
        stale={stale()}
        online={online()}
        notice={notice()}
        scope={scope()}
        loading={false}
        comments={[]}
        busyAction={null}
        onScopeChange={(next) => {
          setScope(next);
        }}
        onRefresh={() => undefined}
        onDismissNotice={() => setNotice(null)}
        onAddComment={() => undefined}
        onRemoveComment={() => undefined}
        onCommit={(msg, push, opts) => {
          commits.push({ msg, push, opts });
          return Promise.resolve(nextCommitSucceeds);
        }}
        onOpenPr={(title, body) => {
          prs.push({ title, body });
          return true;
        }}
      />
    ));

    const commitBtn = screen.getByRole("button", { name: "Commit" }) as HTMLButtonElement;
    const pushBtn = screen.getByRole("button", { name: "Commit & Push" }) as HTMLButtonElement;
    const prBtn = screen.getByRole("button", { name: "Open PR" }) as HTMLButtonElement;
    const msgInput = screen.getByLabelText("Commit message or PR title") as HTMLInputElement;
    const stageAllCheckbox = screen.getByRole("checkbox", {
      name: "Stage all",
    }) as HTMLInputElement;

    expect(stageAllCheckbox.checked).toBe(false);

    // An empty diff has nothing to commit, but the branch can still have commits for a PR.
    fireEvent.input(msgInput, { target: { value: "feat: empty test" } });
    flush();
    expect(commitBtn.disabled).toBe(true);
    expect(pushBtn.disabled).toBe(true);
    expect(prBtn.disabled).toBe(false);

    // Non-empty diff + blank message -> disabled (never fabricates message).
    setDiff(makeDiff([renamedFile]));
    fireEvent.input(msgInput, { target: { value: "   " } });
    flush();
    expect(commitBtn.disabled).toBe(true);
    fireEvent.click(commitBtn);
    expect(commits).toHaveLength(0);

    // Scoped commit preserves exact untrimmed old_path + path and sends expectedDiffSha256.
    fireEvent.input(msgInput, { target: { value: "feat: add extra" } });
    flush();
    expect(commitBtn.disabled).toBe(false);

    // Failed async commit preserves typed message and stageAll state.
    fireEvent.click(commitBtn);
    await Promise.resolve();
    flush();
    expect(commits).toEqual([
      {
        msg: "feat: add extra",
        push: false,
        opts: {
          stageAll: false,
          paths: [" src/old name.rs ", " src/new name.rs "],
          expectedDiffSha256: "a".repeat(64),
        },
      },
    ]);
    expect(msgInput.value).toBe("feat: add extra");

    // Stage all switches to the Uncommitted diff and stays disabled until that diff is loaded (N6).
    nextCommitSucceeds = true;
    fireEvent.click(stageAllCheckbox);
    flush();
    expect(scope()).toBe("uncommitted");
    expect(stageAllCheckbox.checked).toBe(true);
    expect(pushBtn.disabled).toBe(true);
    fireEvent.click(pushBtn);
    expect(commits).toHaveLength(1);

    // It then sends that diff's hash; a successful commit clears the message and Stage all.
    setDiff(
      makeDiff([renamedFile], {
        scope: "uncommitted",
        turn_id: undefined,
        diff_sha256: "b".repeat(64),
      }),
    );
    flush();
    fireEvent.click(pushBtn);
    await Promise.resolve();
    flush();
    expect(commits[1]).toEqual({
      msg: "feat: add extra",
      push: true,
      opts: {
        stageAll: true,
        paths: [" src/old name.rs ", " src/new name.rs "],
        expectedDiffSha256: "b".repeat(64),
      },
    });
    expect(msgInput.value).toBe("");
    expect(stageAllCheckbox.checked).toBe(false);

    // Truncated diff fails closed with explicit incomplete banner and disabled Git actions.
    setScope("turn");
    fireEvent.input(msgInput, { target: { value: "feat: blocked truncated" } });
    setDiff(makeDiff([renamedFile], { truncated: true }));
    flush();
    expect(screen.getByTestId("diff-incomplete-banner")).toBeTruthy();
    expect(commitBtn.disabled).toBe(true);
    expect(pushBtn.disabled).toBe(true);
    expect(prBtn.disabled).toBe(true);

    // Malformed patch fails closed with file error + incomplete banner + disabled Git actions.
    setDiff(
      makeDiff([
        {
          path: "src/corrupt.rs",
          status: "modified",
          insertions: 2,
          deletions: 0,
          patch: "@@ -1,2 +1,4 @@\n+incomplete_hunk",
          hunks: [],
        },
      ]),
    );
    flush();
    expect(screen.getByTestId("diff-file-parse-error")).toBeTruthy();
    expect(screen.getByTestId("diff-incomplete-banner")).toBeTruthy();
    expect(commitBtn.disabled).toBe(true);

    // Missing turn_id on turn-scoped diff or mismatched scope fails closed in guard helpers.
    const missingTurnIdDiff = makeDiff([renamedFile], { turn_id: undefined });
    expect(
      isDiffTurnStale({
        diff: missingTurnIdDiff,
        activeLatestTurnId: "trn_1",
        scope: "turn",
        loading: false,
        busyAction: null,
      }),
    ).toBe(true);
    expect(
      canRunDiffGitActions({
        diff: makeDiff([renamedFile], { scope: "uncommitted" }),
        scope: "turn",
        commitMessage: "ok",
        loading: false,
        busyAction: null,
      }),
    ).toBe(false);

    // Offline disables git actions and surfaces Offline + Stale badges.
    setDiff(makeDiff([renamedFile]));
    setOnline(false);
    flush();
    expect(screen.getByTestId("diff-offline-badge")).toBeTruthy();
    expect(screen.getByTestId("diff-stale-badge")).toBeTruthy();
    expect(commitBtn.disabled).toBe(true);

    // Reconnect + stale still disables actions; receipt/notice banner renders & dismisses.
    setOnline(true);
    setStale(true);
    setNotice({ kind: "info", text: "Committed abc1234 to feat/v2" });
    flush();
    expect(commitBtn.disabled).toBe(true);
    expect(screen.getByTestId("diff-notice-banner").textContent).toContain("Committed abc1234");
    fireEvent.click(screen.getByRole("button", { name: "Dismiss" }));
    flush();
    expect(screen.queryByTestId("diff-notice-banner")).toBeNull();
    expect(prs).toHaveLength(0);
  });

  it("keys review notes by { diffSha256, filePath, side, line }, keeps deleted-line notes on old side, focuses input, and marks notes outdated on refresh (P1-07, Opus P1-14, Astra P2-14, Opus P2-2)", async () => {
    const added: Array<{ path: string; line: number; body: string; meta?: ReviewCommentMeta }> = [];
    const fileV1: DiffFile = {
      path: "src/app.ts",
      status: "modified",
      insertions: 1,
      deletions: 1,
      patch: [
        "diff --git a/src/app.ts b/src/app.ts",
        "index 1111111..2222222 100644",
        "--- a/src/app.ts",
        "+++ b/src/app.ts",
        "@@ -10,3 +10,3 @@ export function run()",
        " const a = 1;",
        "-const b = 2;",
        "+const b = 3;",
        " return a + b;",
      ].join("\n"),
      hunks: [],
    };
    const [diff, setDiff] = createSignal<DiffGetResult>(
      makeDiff([fileV1], { diff_sha256: "sha_v1" }),
    );
    const [comments, setComments] = createSignal<ReviewCommentChip[]>([
      {
        id: "rc_old_11",
        filePath: "src/app.ts",
        line: 11,
        side: "old",
        diffSha256: "sha_v1",
        body: "Old line 11 note",
      },
      {
        id: "rc_new_11",
        filePath: "src/app.ts",
        line: 11,
        side: "new",
        diffSha256: "sha_v1",
        body: "New line 11 note",
      },
    ]);

    render(() => (
      <DiffPane
        diff={diff()}
        activeThreadId="thr_1"
        activeWorkspaceId="ws_1"
        scope="turn"
        loading={false}
        comments={comments()}
        busyAction={null}
        onScopeChange={() => undefined}
        onRefresh={() => undefined}
        onAddComment={(path, line, body, meta) => {
          added.push({ path, line, body, meta });
          setComments((prev) => [
            ...prev,
            {
              id: `rc_${prev.length + 1}`,
              filePath: path,
              line,
              body,
              side: meta?.side,
              diffSha256: meta?.diffSha256,
            },
          ]);
        }}
        onRemoveComment={() => undefined}
        onCommit={() => undefined}
        onOpenPr={() => undefined}
      />
    ));

    // Zero raw git header plumbing and zero <style> / inline style="..." attributes (strict CSP).
    expect(document.body.textContent).not.toContain("diff --git");
    expect(document.body.textContent).not.toContain("index 1111111");
    expect(document.querySelectorAll("style")).toHaveLength(0);
    expect(document.querySelectorAll("[style]")).toHaveLength(0);

    // Deleted line 11 note stays anchored ONLY beneath the deleted row (`old` side),
    // while new line 11 note anchors beneath the added row (`new` side)!
    const oldNote = document.querySelector('[data-comment-id="rc_old_11"]')!;
    const newNote = document.querySelector('[data-comment-id="rc_new_11"]')!;
    expect(oldNote.getAttribute("data-comment-side")).toBe("old");
    expect(newNote.getAttribute("data-comment-side")).toBe("new");
    expect(oldNote.previousElementSibling?.getAttribute("data-line-kind")).toBe("del");
    expect(newNote.previousElementSibling?.getAttribute("data-line-kind")).toBe("add");

    // Left-gutter `+` on deleted line 11 opens inline composer, auto-focuses input, and submits side:"old".
    const delRow = document.querySelector('.diff-row[data-line-kind="del"]')!;
    expect(delRow.firstElementChild?.classList.contains("diff-gutter-action")).toBe(true);
    const delTrigger = delRow.querySelector(".diff-comment-trigger") as HTMLButtonElement;
    fireEvent.click(delTrigger);
    flush();
    await Promise.resolve();

    const composerInput = screen.getByPlaceholderText("Local note at line 11...");
    expect(document.activeElement).toBe(composerInput);

    fireEvent.input(composerInput, { target: { value: "Verify deletion" } });
    flush();
    fireEvent.click(screen.getByRole("button", { name: "Add" }));
    expect(added).toEqual([
      {
        path: "src/app.ts",
        line: 11,
        body: "Verify deletion",
        meta: { side: "old", diffSha256: "sha_v1" },
      },
    ]);

    // Refreshing diff to a new diff_sha256 marks prior-diff notes as outdated instead of drifting!
    setDiff(makeDiff([fileV1], { diff_sha256: "sha_v2" }));
    flush();
    expect(screen.getAllByTestId("comment-outdated-badge").length).toBeGreaterThanOrEqual(3);

    // File header collapse toggle hides hunks cleanly.
    const toggleBtn = screen.getByRole("button", { name: "Toggle src/app.ts" });
    expect(toggleBtn.getAttribute("aria-expanded")).toBe("true");
    fireEvent.click(toggleBtn);
    flush();
    expect(toggleBtn.getAttribute("aria-expanded")).toBe("false");
    expect(document.querySelectorAll(".diff-row")).toHaveLength(0);
  });

  it("renders explicit diff load error state with Retry CTA instead of empty clean state (P1-13)", () => {
    let retried = 0;
    render(() => (
      <DiffPane
        diff={null}
        error="git diff timed out on host"
        scope="turn"
        loading={false}
        comments={[]}
        busyAction={null}
        onScopeChange={() => undefined}
        onRefresh={() => undefined}
        onRetry={() => {
          retried += 1;
        }}
        onAddComment={() => undefined}
        onRemoveComment={() => undefined}
        onCommit={() => undefined}
        onOpenPr={() => undefined}
      />
    ));

    expect(screen.getByTestId("diff-error-state").textContent).toContain(
      "git diff timed out on host",
    );
    expect(screen.queryByText("No diff files for this scope.")).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: "Retry" }));
    expect(retried).toBe(1);
  });

  it("isolates comment draft target, comment text, commit message, and stageAll across threads (P1-19)", () => {
    const file: DiffFile = {
      path: "src/shared.rs",
      status: "modified",
      insertions: 1,
      deletions: 0,
      patch: "@@ -1,1 +1,2 @@\n fn one() {}\n+fn two() {}",
      hunks: [],
    };
    const [activeThreadId, setActiveThreadId] = createSignal("thr_A");
    const [scope, setScope] = createSignal<DiffScope>("turn");

    render(() => (
      <DiffPane
        diff={makeDiff([file], { thread_id: activeThreadId(), scope: scope() })}
        activeThreadId={activeThreadId()}
        activeWorkspaceId="ws_1"
        scope={scope()}
        loading={false}
        comments={[]}
        busyAction={null}
        onScopeChange={(next) => {
          setScope(next);
        }}
        onRefresh={() => undefined}
        onAddComment={() => undefined}
        onRemoveComment={() => undefined}
        onCommit={() => undefined}
        onOpenPr={() => undefined}
      />
    ));

    fireEvent.click(screen.getByRole("button", { name: "Comment on src/shared.rs:2" }));
    flush();
    fireEvent.input(screen.getByPlaceholderText("Local note at line 2..."), {
      target: { value: "Thread A private note" },
    });
    const msgInput = screen.getByLabelText("Commit message or PR title") as HTMLInputElement;
    fireEvent.input(msgInput, { target: { value: "feat(A): ship A" } });
    const stageAll = screen.getByRole("checkbox", { name: "Stage all" }) as HTMLInputElement;
    fireEvent.click(stageAll);
    flush();

    expect(msgInput.value).toBe("feat(A): ship A");
    expect(stageAll.checked).toBe(true);

    setActiveThreadId("thr_B");
    flush();
    expect(screen.queryByTestId("diff-inline-comment-composer")).toBeNull();
    expect(msgInput.value).toBe("");
    expect(stageAll.checked).toBe(false);

    setActiveThreadId("thr_A");
    flush();
    expect(screen.getByTestId("diff-inline-comment-composer")).toBeTruthy();
    expect((screen.getByPlaceholderText("Local note at line 2...") as HTMLInputElement).value).toBe(
      "Thread A private note",
    );
    expect(msgInput.value).toBe("feat(A): ship A");
    expect(stageAll.checked).toBe(true);
  });
});
