import { For, Show, createEffect, createMemo, createSignal, untrack } from "solid-js";
import type {
  GitCommitSummary,
  GitListCommitsResult,
  GitRestackParams,
  GitRestackResult,
  ThreadId,
  WorkspaceId,
} from "../generated/protocol";
import { validateRestackDraft, type RestackDraftGroup } from "../runtime/phase2";

const FOCUSABLE_SELECTOR =
  'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

export interface RestackModalProps {
  readonly open: boolean;
  readonly workspaceId: WorkspaceId | null;
  readonly workspaceName: string;
  readonly defaultBaseRef: string;
  readonly threadId?: ThreadId | null;
  readonly onClose: () => void;
  readonly onListCommits: (
    workspaceId: WorkspaceId,
    baseRef?: string,
  ) => Promise<GitListCommitsResult>;
  readonly onRestack: (params: Omit<GitRestackParams, "command_id">) => Promise<GitRestackResult>;
}

function buildOnePerCommit(commits: readonly GitCommitSummary[]): RestackDraftGroup[] {
  return commits.map((c, idx) => ({
    id: `grp_${idx}_${c.short_sha}`,
    message: c.subject,
    commits: [c.sha],
  }));
}

export function RestackModal(props: RestackModalProps) {
  const [baseRef, setBaseRef] = createSignal(untrack(() => props.defaultBaseRef) || "main");
  const [listing, setListing] = createSignal<GitListCommitsResult | null>(null);
  const [groups, setGroups] = createSignal<RestackDraftGroup[]>([]);
  const [loading, setLoading] = createSignal(false);
  const [submitting, setSubmitting] = createSignal(false);
  const [error, setError] = createSignal<string | null>(null);
  const [receipt, setReceipt] = createSignal<GitRestackResult | null>(null);

  let dialogEl: HTMLDivElement | undefined;
  let closeBtnEl: HTMLButtonElement | undefined;
  let previousFocus: HTMLElement | null = null;
  let wasOpen = false;
  let loadGen = 0;

  const loadCommits = (wsId: WorkspaceId, refName: string, preserveReceipt = false): void => {
    const gen = ++loadGen;
    setLoading(true);
    setError(null);
    if (!preserveReceipt) {
      setReceipt(null);
    }
    void props
      .onListCommits(wsId, refName.trim() || undefined)
      .then((res) => {
        if (gen !== loadGen) {
          return;
        }
        setListing(res);
        setBaseRef(res.base_ref);
        setGroups(buildOnePerCommit(res.commits));
      })
      .catch((err: unknown) => {
        if (gen !== loadGen) {
          return;
        }
        setListing(null);
        setGroups([]);
        setError(err instanceof Error && err.message ? err.message : "Could not list commits.");
      })
      .finally(() => {
        if (gen === loadGen) {
          setLoading(false);
        }
      });
  };

  createEffect(
    () => ({ open: props.open, wsId: props.workspaceId }),
    ({ open, wsId }) => {
      if (open && !wasOpen) {
        wasOpen = true;
        previousFocus =
          document.activeElement instanceof HTMLElement ? document.activeElement : null;
        const initialRef = props.defaultBaseRef || "main";
        setBaseRef(initialRef);
        if (closeBtnEl) {
          closeBtnEl.focus();
        } else {
          queueMicrotask(() => closeBtnEl?.focus());
        }
        if (wsId) {
          loadCommits(wsId, initialRef);
        }
      } else if (!open && wasOpen) {
        wasOpen = false;
        loadGen += 1;
        setReceipt(null);
        setError(null);
        const restore = previousFocus;
        previousFocus = null;
        if (restore?.isConnected) {
          restore.focus();
        }
      }
    },
  );

  createEffect(
    () => props.open,
    (open) => {
      if (!open || typeof window === "undefined") {
        return;
      }
      const onWindowKeyDown = (ev: KeyboardEvent): void => {
        if (ev.defaultPrevented) {
          return;
        }
        if (ev.key === "Escape") {
          ev.preventDefault();
          ev.stopPropagation();
          props.onClose();
          return;
        }
        if (ev.key === "Tab" && dialogEl && !dialogEl.contains(document.activeElement)) {
          const items = Array.from(dialogEl.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR));
          if (items.length === 0) {
            ev.preventDefault();
            return;
          }
          ev.preventDefault();
          (ev.shiftKey ? items[items.length - 1] : items[0])?.focus();
        }
      };
      window.addEventListener("keydown", onWindowKeyDown);
      return () => {
        window.removeEventListener("keydown", onWindowKeyDown);
      };
    },
  );

  const commitsBySha = createMemo(() => {
    const map = new Map<string, GitCommitSummary>();
    for (const c of listing()?.commits ?? []) {
      map.set(c.sha, c);
    }
    return map;
  });

  const validation = createMemo(() => validateRestackDraft(listing()?.commits ?? [], groups()));

  const blockReason = createMemo<string | null>(() => {
    const res = listing();
    if (!res) {
      return null;
    }
    if (!res.clean) {
      return "Worktree has uncommitted or untracked changes. Commit or stash before restacking.";
    }
    if (!res.linear) {
      return "Range is non-linear or truncated. Choose a narrower base ref covering a linear single-parent chain.";
    }
    if (res.commits.length === 0) {
      return "No commits found between base ref and HEAD.";
    }
    return validation().reason;
  });

  const canSubmit = createMemo(() =>
    Boolean(
      props.workspaceId &&
      listing() &&
      listing()!.clean &&
      listing()!.linear &&
      validation().valid &&
      !loading() &&
      !submitting(),
    ),
  );

  const updateGroupMessage = (groupIndex: number, message: string): void => {
    setGroups((prev) => prev.map((g, idx) => (idx === groupIndex ? { ...g, message } : g)));
  };

  const squashAll = (): void => {
    const commits = listing()?.commits ?? [];
    if (commits.length === 0) {
      return;
    }
    setGroups([
      {
        id: `grp_squash_${Date.now()}`,
        message: commits[0]!.subject,
        commits: commits.map((c) => c.sha),
      },
    ]);
  };

  const mergeWithPrevious = (groupIndex: number): void => {
    if (groupIndex <= 0) {
      return;
    }
    setGroups((prev) => {
      const target = prev[groupIndex - 1];
      const current = prev[groupIndex];
      if (!target || !current) {
        return prev;
      }
      const next = [...prev];
      next[groupIndex - 1] = {
        ...target,
        commits: [...target.commits, ...current.commits],
      };
      next.splice(groupIndex, 1);
      return next;
    });
  };

  const splitCommitOut = (groupIndex: number, commitIndex: number): void => {
    setGroups((prev) => {
      const grp = prev[groupIndex];
      if (!grp || grp.commits.length <= 1) {
        return prev;
      }
      const sha = grp.commits[commitIndex];
      if (!sha) {
        return prev;
      }
      const remaining = grp.commits.filter((_, i) => i !== commitIndex);
      const subject = commitsBySha().get(sha)?.subject ?? `Restacked ${sha.slice(0, 7)}`;
      const next = [...prev];
      next[groupIndex] = { ...grp, commits: remaining };
      next.splice(groupIndex + 1, 0, {
        id: `grp_split_${sha.slice(0, 7)}_${Date.now()}`,
        message: subject,
        commits: [sha],
      });
      return next;
    });
  };

  const moveCommit = (groupIndex: number, commitIndex: number, delta: -1 | 1): void => {
    setGroups((prev) => {
      const grp = prev[groupIndex];
      if (!grp) {
        return prev;
      }
      const sha = grp.commits[commitIndex];
      if (!sha) {
        return prev;
      }
      const targetCommitIdx = commitIndex + delta;
      if (targetCommitIdx >= 0 && targetCommitIdx < grp.commits.length) {
        const reordered = [...grp.commits];
        const swap = reordered[targetCommitIdx]!;
        reordered[targetCommitIdx] = sha;
        reordered[commitIndex] = swap;
        return prev.map((g, i) => (i === groupIndex ? { ...g, commits: reordered } : g));
      }
      const destGroupIdx = groupIndex + delta;
      const dest = prev[destGroupIdx];
      if (!dest) {
        return prev;
      }
      const srcCommits = grp.commits.filter((_, i) => i !== commitIndex);
      const destCommits = delta < 0 ? [...dest.commits, sha] : [sha, ...dest.commits];
      const next = prev.map((g, i) => {
        if (i === groupIndex) {
          return { ...g, commits: srcCommits };
        }
        if (i === destGroupIdx) {
          return { ...g, commits: destCommits };
        }
        return g;
      });
      return next.filter((g) => g.commits.length > 0);
    });
  };

  const handleSubmit = async (): Promise<void> => {
    const res = listing();
    if (!canSubmit() || !props.workspaceId || !res) {
      return;
    }
    setSubmitting(true);
    setError(null);
    setReceipt(null);
    const submitGen = loadGen;
    try {
      const done = await props.onRestack({
        workspace_id: props.workspaceId,
        ...(props.threadId ? { thread_id: props.threadId } : {}),
        base_ref: res.base_ref,
        expected_head: res.head_sha,
        groups: groups().map((g) => ({
          message: g.message.trim(),
          commits: [...g.commits],
        })),
      });
      if (wasOpen && submitGen === loadGen) {
        setReceipt(done);
        loadCommits(props.workspaceId, res.base_ref, true);
      }
    } catch (err: unknown) {
      setError(err instanceof Error && err.message ? err.message : "Restack failed.");
    } finally {
      setSubmitting(false);
      if (wasOpen && dialogEl && !dialogEl.contains(document.activeElement)) {
        closeBtnEl?.focus();
      }
    }
  };

  const handleKeyDown = (ev: KeyboardEvent): void => {
    if (ev.key === "Escape") {
      ev.preventDefault();
      ev.stopPropagation();
      props.onClose();
      return;
    }
    if (ev.key === "Tab" && dialogEl) {
      const items = Array.from(dialogEl.querySelectorAll<HTMLElement>(FOCUSABLE_SELECTOR));
      if (items.length === 0) {
        ev.preventDefault();
        return;
      }
      const active = document.activeElement instanceof HTMLElement ? document.activeElement : null;
      const idx = active ? items.indexOf(active) : -1;
      const next = ev.shiftKey
        ? idx <= 0
          ? items.length - 1
          : idx - 1
        : idx < 0 || idx >= items.length - 1
          ? 0
          : idx + 1;
      ev.preventDefault();
      items[next]?.focus();
    }
  };

  return (
    <Show when={props.open}>
      <div
        class="palette-backdrop"
        role="presentation"
        onClick={(ev) => {
          if (ev.target === ev.currentTarget) {
            props.onClose();
          }
        }}
      >
        <div
          ref={(el) => {
            dialogEl = el;
          }}
          class="palette-dialog modal-card modal-card-wide"
          role="dialog"
          aria-modal="true"
          aria-label="Restack commits (Advanced)"
          onKeyDown={handleKeyDown}
        >
          <header class="pane-header">
            <div class="row-inline">
              <h2 class="pane-title">Restack commits</h2>
              <span class="badge">Advanced</span>
              <span class="text-xs text-muted mono">{props.workspaceName}</span>
            </div>
            <button
              ref={(el) => {
                closeBtnEl = el;
              }}
              type="button"
              class="btn btn-ghost btn-sm"
              aria-label="Close restack modal"
              onClick={() => props.onClose()}
            >
              Esc
            </button>
          </header>

          <div class="modal-body">
            <p class="modal-lead">
              Reorganize linear commits inside the Git object database. OAP verifies byte-for-byte
              tree equality before atomically updating <span class="mono">HEAD</span>.
            </p>

            <form
              class="phase2-toolbar"
              onSubmit={(ev) => {
                ev.preventDefault();
                if (props.workspaceId) {
                  loadCommits(props.workspaceId, baseRef());
                }
              }}
            >
              <label class="sr-only" for="oap-restack-base-ref">
                Base ref
              </label>
              <input
                id="oap-restack-base-ref"
                type="text"
                class="text-input mono"
                placeholder="Base ref or commit SHA"
                value={baseRef()}
                onInput={(ev) => setBaseRef(ev.currentTarget.value)}
              />
              <button
                type="submit"
                class="btn btn-sm"
                disabled={!props.workspaceId || loading() || submitting()}
              >
                {loading() ? "Loading…" : "Load commits"}
              </button>
            </form>

            <Show when={error()}>
              {(err) => (
                <div class="onboarding-error" role="alert" data-testid="restack-error">
                  {err()}
                </div>
              )}
            </Show>

            <Show when={receipt()}>
              {(done) => (
                <div class="phase2-card" role="status" data-testid="restack-receipt">
                  <div class="modal-meta-strip">
                    <span class="badge badge-ok">Tree verified</span>
                    <span class="badge mono">
                      {done().original_head.slice(0, 7)} → {done().new_head.slice(0, 7)}
                    </span>
                    <span class="badge mono">tree {done().tree_sha.slice(0, 7)}</span>
                    <span class="badge mono">
                      {done().new_commits.length}{" "}
                      {done().new_commits.length === 1 ? "commit" : "commits"}
                    </span>
                  </div>
                </div>
              )}
            </Show>

            <Show when={listing()}>
              {(res) => (
                <>
                  <div class="modal-meta-strip" data-testid="restack-status">
                    <span class="badge mono">{res().branch ?? "detached HEAD"}</span>
                    <span class="badge mono">HEAD {res().head_sha.slice(0, 7)}</span>
                    <span class={["badge", res().clean ? "badge-ok" : "badge-danger"]}>
                      {res().clean ? "Clean" : "Dirty"}
                    </span>
                    <span class={["badge", res().linear ? "badge-ok" : "badge-warn"]}>
                      {res().linear ? "Linear" : "Non-linear"}
                    </span>
                  </div>

                  <Show when={blockReason()}>
                    {(reason) => (
                      <div class="onboarding-error" role="status" data-testid="restack-blocked">
                        {reason()}
                      </div>
                    )}
                  </Show>

                  <Show when={res().commits.length > 0}>
                    <div class="phase2-toolbar">
                      <button
                        type="button"
                        class="btn btn-sm"
                        disabled={submitting()}
                        onClick={squashAll}
                      >
                        Squash all into 1 group
                      </button>
                      <button
                        type="button"
                        class="btn btn-ghost btn-sm"
                        disabled={submitting()}
                        onClick={() => setGroups(buildOnePerCommit(res().commits))}
                      >
                        Reset 1 per commit
                      </button>
                    </div>

                    <div class="phase2-card-list" data-testid="restack-groups">
                      <For each={groups()}>
                        {(group, gIdx) => (
                          <article class="restack-group-card">
                            <div class="modal-kv-row">
                              <label class="form-label" for={`oap-restack-msg-${group.id}`}>
                                Group {gIdx() + 1} commit message
                              </label>
                              <Show when={gIdx() > 0}>
                                <button
                                  type="button"
                                  class="btn btn-ghost btn-sm"
                                  onClick={() => mergeWithPrevious(gIdx())}
                                >
                                  Merge with previous
                                </button>
                              </Show>
                            </div>
                            <input
                              id={`oap-restack-msg-${group.id}`}
                              type="text"
                              class="text-input"
                              value={group.message}
                              onInput={(ev) => updateGroupMessage(gIdx(), ev.currentTarget.value)}
                            />
                            <div class="phase2-card-list">
                              <For each={group.commits}>
                                {(sha, cIdx) => {
                                  const meta = () => commitsBySha().get(sha);
                                  return (
                                    <div class="restack-commit-row">
                                      <div class="restack-commit-info">
                                        <span class="badge mono">
                                          {meta()?.short_sha ?? sha.slice(0, 7)}
                                        </span>
                                        <span class="restack-commit-subject">
                                          {meta()?.subject ?? sha}
                                        </span>
                                        <Show when={meta()?.author_name}>
                                          {(author) => (
                                            <span class="text-xs text-muted">{author()}</span>
                                          )}
                                        </Show>
                                      </div>
                                      <div class="row-inline">
                                        <button
                                          type="button"
                                          class="btn btn-ghost btn-sm"
                                          aria-label={`Move commit ${meta()?.short_sha ?? sha.slice(0, 7)} up`}
                                          disabled={gIdx() === 0 && cIdx() === 0}
                                          onClick={() => moveCommit(gIdx(), cIdx(), -1)}
                                        >
                                          Up
                                        </button>
                                        <button
                                          type="button"
                                          class="btn btn-ghost btn-sm"
                                          aria-label={`Move commit ${meta()?.short_sha ?? sha.slice(0, 7)} down`}
                                          disabled={
                                            gIdx() === groups().length - 1 &&
                                            cIdx() === group.commits.length - 1
                                          }
                                          onClick={() => moveCommit(gIdx(), cIdx(), 1)}
                                        >
                                          Down
                                        </button>
                                        <Show when={group.commits.length > 1}>
                                          <button
                                            type="button"
                                            class="btn btn-ghost btn-sm"
                                            onClick={() => splitCommitOut(gIdx(), cIdx())}
                                          >
                                            Split
                                          </button>
                                        </Show>
                                      </div>
                                    </div>
                                  );
                                }}
                              </For>
                            </div>
                          </article>
                        )}
                      </For>
                    </div>
                  </Show>

                  <div class="modal-actions">
                    <button
                      type="button"
                      class="btn btn-primary btn-sm"
                      disabled={!canSubmit()}
                      onClick={() => void handleSubmit()}
                    >
                      {submitting() ? "Restacking…" : "Restack & verify tree"}
                    </button>
                  </div>
                </>
              )}
            </Show>
          </div>
        </div>
      </div>
    </Show>
  );
}
