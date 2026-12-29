import { For, Show, createEffect, createMemo, createSignal, untrack } from "solid-js";
import type {
  GitCommitSummary,
  GitListCommitsResult,
  GitRestackParams,
  GitRestackResult,
  ThreadId,
  WorkspaceId,
} from "../generated/protocol";
import {
  buildAutoGroupState,
  isUntouchedSingleCommitGroup,
  validateRestackDraft,
  type RestackDraftGroup,
} from "../runtime/phase2";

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
    limit?: number,
  ) => Promise<GitListCommitsResult>;
  readonly onRestack: (params: Omit<GitRestackParams, "command_id">) => Promise<GitRestackResult>;
}

const RESTACK_LIST_LIMIT = 100;

function buildOnePerCommit(commits: readonly GitCommitSummary[]): RestackDraftGroup[] {
  return commits.map((c, idx) => ({
    id: `grp_${idx}_${c.short_sha}`,
    message: c.message,
    commits: [c.sha],
    originalSha: c.sha,
    userEdited: false,
    hadRedactedPreview: c.message_redacted,
  }));
}

export function RestackModal(props: RestackModalProps) {
  const [baseRef, setBaseRef] = createSignal(untrack(() => props.defaultBaseRef) || "main");
  const [listing, setListing] = createSignal<GitListCommitsResult | null>(null);
  const [groups, setGroups] = createSignal<RestackDraftGroup[]>([]);
  const [commitEdits, setCommitEdits] = createSignal<Record<string, string>>({});
  const [loading, setLoading] = createSignal(false);
  const [submitting, setSubmitting] = createSignal(false);
  const [error, setError] = createSignal<string | null>(null);
  const [receipt, setReceipt] = createSignal<GitRestackResult | null>(null);

  let dialogEl: HTMLDivElement | undefined;
  let closeBtnEl: HTMLButtonElement | undefined;
  let previousFocus: HTMLElement | null = null;
  let wasOpen = false;
  let lastOpenWsId: WorkspaceId | null = null;
  let loadGen = 0;
  let submitGen = 0;

  const loadCommits = (wsId: WorkspaceId, refName: string, preserveReceipt = false): void => {
    const requestedRef = refName.trim();
    const gen = ++loadGen;
    setLoading(true);
    setError(null);
    if (!preserveReceipt) {
      setReceipt(null);
    }
    void props
      .onListCommits(wsId, requestedRef || undefined, RESTACK_LIST_LIMIT)
      .then((res) => {
        if (gen !== loadGen) {
          return;
        }
        setListing(res);
        const effectiveBaseRef = res.base_ref.includes("[REDACTED]") ? res.base_sha : res.base_ref;
        if (untrack(baseRef).trim() === requestedRef) {
          setBaseRef(effectiveBaseRef);
        }
        setCommitEdits({});
        setGroups(buildOnePerCommit(res.commits));
      })
      .catch((err: unknown) => {
        if (gen !== loadGen) {
          return;
        }
        setListing(null);
        setCommitEdits({});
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
        if (closeBtnEl) {
          closeBtnEl.focus();
        } else {
          queueMicrotask(() => closeBtnEl?.focus());
        }
      }
      if (open) {
        if (wsId !== lastOpenWsId) {
          lastOpenWsId = wsId;
          loadGen += 1;
          submitGen += 1;
          setSubmitting(false);
          setListing(null);
          setCommitEdits({});
          setGroups([]);
          setReceipt(null);
          setError(null);
          const initialRef = untrack(() => props.defaultBaseRef) || "main";
          setBaseRef(initialRef);
          if (wsId) {
            loadCommits(wsId, initialRef);
          } else {
            setLoading(false);
          }
        }
      } else if (wasOpen) {
        wasOpen = false;
        lastOpenWsId = null;
        loadGen += 1;
        submitGen += 1;
        setLoading(false);
        setSubmitting(false);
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

  const effectiveLoadedBaseRef = createMemo(() => {
    const r = listing();
    if (!r) {
      return "";
    }
    return r.base_ref.includes("[REDACTED]") ? r.base_sha : r.base_ref;
  });

  const blockReason = createMemo<string | null>(() => {
    const res = listing();
    if (!res) {
      return null;
    }
    if (res.workspace_id !== props.workspaceId) {
      return "Workspace changed. Reloading commits before restacking.";
    }
    if (res.branch?.includes("[REDACTED]")) {
      return "Current branch name was redacted by secret scrubbing. Rename the branch before restacking.";
    }
    if (baseRef().trim() !== effectiveLoadedBaseRef()) {
      return "Base ref changed. Click Load commits to refresh before restacking.";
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
      listing()!.workspace_id === props.workspaceId &&
      !listing()!.branch?.includes("[REDACTED]") &&
      baseRef().trim() === effectiveLoadedBaseRef() &&
      listing()!.clean &&
      listing()!.linear &&
      validation().valid &&
      !loading() &&
      !submitting(),
    ),
  );

  const draftControlsDisabled = () => submitting() || loading();

  const updateGroupMessage = (groupIndex: number, message: string): void => {
    const target = untrack(groups)[groupIndex];
    if (!target) {
      return;
    }
    if (target.commits.length === 1) {
      const sha = target.commits[0]!;
      setCommitEdits((prev) => ({ ...prev, [sha]: message }));
      setGroups((prev) =>
        prev.map((g, idx) =>
          idx === groupIndex ? { ...g, message, originalSha: undefined, userEdited: false } : g,
        ),
      );
      return;
    }
    setGroups((prev) =>
      prev.map((g, idx) =>
        idx === groupIndex ? { ...g, message, originalSha: undefined, userEdited: true } : g,
      ),
    );
  };

  const squashAll = (): void => {
    const currentGroups = groups();
    const shas = currentGroups.flatMap((g) => g.commits);
    if (shas.length === 0) {
      return;
    }
    const anyMultiEdited = currentGroups.some((g) => g.userEdited);
    if (!anyMultiEdited) {
      const auto = buildAutoGroupState(shas, commitsBySha(), commitEdits());
      setGroups([
        {
          id: `grp_squash_${Date.now()}`,
          message: auto.message,
          commits: shas,
          originalSha: auto.originalSha,
          userEdited: false,
          hadRedactedPreview: auto.hadRedactedPreview,
        },
      ]);
      return;
    }
    const combined = currentGroups
      .map((g) => g.message.trim())
      .filter((m) => m.length > 0)
      .join("\n\n");
    setGroups([
      {
        id: `grp_squash_${Date.now()}`,
        message: combined,
        commits: shas,
        originalSha: undefined,
        userEdited: true,
        hadRedactedPreview: currentGroups.some((g) => Boolean(g.hadRedactedPreview)),
      },
    ]);
  };

  const mergeWithPrevious = (groupIndex: number): void => {
    if (groupIndex <= 0) {
      return;
    }
    const bySha = commitsBySha();
    const edits = commitEdits();
    setGroups((prev) => {
      const target = prev[groupIndex - 1];
      const current = prev[groupIndex];
      if (!target || !current) {
        return prev;
      }
      const mergedCommits = [...target.commits, ...current.commits];
      const next = [...prev];
      if (!target.userEdited && !current.userEdited) {
        const auto = buildAutoGroupState(mergedCommits, bySha, edits);
        next[groupIndex - 1] = {
          id: target.id,
          message: auto.message,
          commits: mergedCommits,
          originalSha: auto.originalSha,
          userEdited: false,
          hadRedactedPreview: auto.hadRedactedPreview,
        };
      } else {
        const combined = [target.message.trim(), current.message.trim()]
          .filter((m) => m.length > 0)
          .join("\n\n");
        next[groupIndex - 1] = {
          id: target.id,
          message: combined,
          commits: mergedCommits,
          originalSha: undefined,
          userEdited: true,
          hadRedactedPreview: Boolean(target.hadRedactedPreview || current.hadRedactedPreview),
        };
      }
      next.splice(groupIndex, 1);
      return next;
    });
  };

  const splitCommitOut = (groupIndex: number, commitIndex: number): void => {
    const bySha = commitsBySha();
    const edits = commitEdits();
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
      const next = [...prev];
      if (!grp.userEdited) {
        const remAuto = buildAutoGroupState(remaining, bySha, edits);
        next[groupIndex] = {
          id: grp.id,
          message: remAuto.message,
          commits: remaining,
          originalSha: remAuto.originalSha,
          userEdited: false,
          hadRedactedPreview: remAuto.hadRedactedPreview,
        };
      } else {
        next[groupIndex] = {
          id: grp.id,
          message: grp.message,
          commits: remaining,
          originalSha: undefined,
          userEdited: true,
          hadRedactedPreview: grp.hadRedactedPreview,
        };
      }
      const splitAuto = buildAutoGroupState([sha], bySha, edits);
      next.splice(groupIndex + 1, 0, {
        id: `grp_split_${sha.slice(0, 7)}_${Date.now()}`,
        message: splitAuto.message || `Restacked ${sha.slice(0, 7)}`,
        commits: [sha],
        originalSha: splitAuto.originalSha,
        userEdited: false,
        hadRedactedPreview: splitAuto.hadRedactedPreview,
      });
      return next;
    });
  };

  const moveCommit = (groupIndex: number, commitIndex: number, delta: -1 | 1): void => {
    const bySha = commitsBySha();
    const edits = commitEdits();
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
        if (!grp.userEdited) {
          const auto = buildAutoGroupState(reordered, bySha, edits);
          return prev.map((g, i) =>
            i === groupIndex
              ? {
                  id: g.id,
                  message: auto.message,
                  commits: reordered,
                  originalSha: auto.originalSha,
                  userEdited: false,
                  hadRedactedPreview: auto.hadRedactedPreview,
                }
              : g,
          );
        }
        return prev.map((g, i) => (i === groupIndex ? { ...g, commits: reordered } : g));
      }
      const destGroupIdx = groupIndex + delta;
      const dest = prev[destGroupIdx];
      if (!dest) {
        return prev;
      }
      const srcCommits = grp.commits.filter((_, i) => i !== commitIndex);
      const destCommits = delta < 0 ? [...dest.commits, sha] : [sha, ...dest.commits];
      const meta = bySha.get(sha);
      const next = prev.map((g, i) => {
        if (i === groupIndex) {
          if (!g.userEdited) {
            const srcAuto = buildAutoGroupState(srcCommits, bySha, edits);
            return {
              id: g.id,
              message: srcAuto.message,
              commits: srcCommits,
              originalSha: srcAuto.originalSha,
              userEdited: false,
              hadRedactedPreview: srcAuto.hadRedactedPreview,
            };
          }
          return {
            id: g.id,
            message: g.message,
            commits: srcCommits,
            originalSha: undefined,
            userEdited: true,
            hadRedactedPreview: g.hadRedactedPreview,
          };
        }
        if (i === destGroupIdx) {
          if (!g.userEdited && (!grp.userEdited || srcCommits.length > 0)) {
            const destAuto = buildAutoGroupState(destCommits, bySha, edits);
            return {
              id: g.id,
              message: destAuto.message,
              commits: destCommits,
              originalSha: destAuto.originalSha,
              userEdited: false,
              hadRedactedPreview: destAuto.hadRedactedPreview,
            };
          }
          const movedText = (
            srcCommits.length === 0
              ? grp.message
              : (edits[sha] ?? meta?.message ?? meta?.subject ?? "")
          ).trim();
          const destText = g.message.trim();
          const orderedMsgs = delta < 0 ? [destText, movedText] : [movedText, destText];
          const combined = orderedMsgs.filter((m) => m.length > 0).join("\n\n");
          const movedRedacted = Boolean(
            srcCommits.length === 0 ? grp.hadRedactedPreview : meta?.message_redacted,
          );
          return {
            id: g.id,
            message: combined,
            commits: destCommits,
            originalSha: undefined,
            userEdited: true,
            hadRedactedPreview: Boolean(g.hadRedactedPreview || movedRedacted),
          };
        }
        return g;
      });
      return next.filter((g) => g.commits.length > 0);
    });
  };

  const handleSubmit = async (): Promise<void> => {
    const res = listing();
    if (!canSubmit() || !res) {
      return;
    }
    const baseToSend = effectiveLoadedBaseRef();
    setSubmitting(true);
    setError(null);
    setReceipt(null);
    const mySubmitGen = ++submitGen;
    const myLoadGen = loadGen;
    try {
      const done = await props.onRestack({
        workspace_id: res.workspace_id,
        ...(props.threadId ? { thread_id: props.threadId } : {}),
        base_ref: baseToSend,
        expected_head: res.head_sha,
        expected_branch: res.branch ?? "",
        groups: groups().map((g) =>
          isUntouchedSingleCommitGroup(g)
            ? {
                message: "",
                commits: [...g.commits],
                preserve_original_message: true,
              }
            : {
                message: g.message.trim(),
                commits: [...g.commits],
              },
        ),
      });
      if (wasOpen && mySubmitGen === submitGen && myLoadGen === loadGen) {
        setReceipt(done);
        loadCommits(res.workspace_id, baseToSend, true);
      }
    } catch (err: unknown) {
      if (wasOpen && mySubmitGen === submitGen) {
        setError(err instanceof Error && err.message ? err.message : "Restack failed.");
      }
    } finally {
      if (wasOpen && mySubmitGen === submitGen) {
        setSubmitting(false);
        if (dialogEl && !dialogEl.contains(document.activeElement)) {
          closeBtnEl?.focus();
        }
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
                disabled={submitting()}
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
                        disabled={draftControlsDisabled()}
                        onClick={squashAll}
                      >
                        Squash all into 1 group
                      </button>
                      <button
                        type="button"
                        class="btn btn-ghost btn-sm"
                        disabled={draftControlsDisabled()}
                        onClick={() => {
                          setCommitEdits({});
                          setGroups(buildOnePerCommit(res().commits));
                        }}
                      >
                        Reset 1 per commit
                      </button>
                    </div>

                    <div class="phase2-card-list" data-testid="restack-groups">
                      <For each={groups()} keyed={(g) => g.id}>
                        {(group, gIdx) => {
                          const hasRedactedDraft = () =>
                            !isUntouchedSingleCommitGroup(group()) &&
                            Boolean(group().hadRedactedPreview) &&
                            group().message.includes("[REDACTED]");
                          return (
                            <article class="restack-group-card">
                              <div class="modal-kv-row">
                                <label class="form-label" for={`oap-restack-msg-${group().id}`}>
                                  Group {gIdx() + 1} commit message
                                </label>
                                <Show when={gIdx() > 0}>
                                  <button
                                    type="button"
                                    class="btn btn-ghost btn-sm"
                                    disabled={draftControlsDisabled()}
                                    onClick={() => mergeWithPrevious(gIdx())}
                                  >
                                    Merge with previous
                                  </button>
                                </Show>
                              </div>
                              <textarea
                                id={`oap-restack-msg-${group().id}`}
                                rows={3}
                                class="text-input"
                                value={group().message}
                                disabled={draftControlsDisabled()}
                                onInput={(ev) => updateGroupMessage(gIdx(), ev.currentTarget.value)}
                              />
                              <Show when={hasRedactedDraft()}>
                                <div
                                  class="onboarding-error"
                                  role="status"
                                  data-testid="restack-redacted-warning"
                                >
                                  Preview text contains [REDACTED] from secret scrubbing. Review and
                                  edit this commit message before restacking.
                                </div>
                              </Show>
                              <div class="phase2-card-list">
                                <For each={group().commits}>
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
                                            disabled={
                                              draftControlsDisabled() ||
                                              (gIdx() === 0 && cIdx() === 0)
                                            }
                                            onClick={() => moveCommit(gIdx(), cIdx(), -1)}
                                          >
                                            Up
                                          </button>
                                          <button
                                            type="button"
                                            class="btn btn-ghost btn-sm"
                                            aria-label={`Move commit ${meta()?.short_sha ?? sha.slice(0, 7)} down`}
                                            disabled={
                                              draftControlsDisabled() ||
                                              (gIdx() === groups().length - 1 &&
                                                cIdx() === group().commits.length - 1)
                                            }
                                            onClick={() => moveCommit(gIdx(), cIdx(), 1)}
                                          >
                                            Down
                                          </button>
                                          <Show when={group().commits.length > 1}>
                                            <button
                                              type="button"
                                              class="btn btn-ghost btn-sm"
                                              disabled={draftControlsDisabled()}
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
                          );
                        }}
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
