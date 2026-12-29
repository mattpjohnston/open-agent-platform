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
  MAX_RESTACK_JSON_PAYLOAD_BYTES,
  buildAutoGroupState,
  collectGroupDisputes,
  isUntouchedSingleCommitGroup,
  matchesDormantRedactedDraft,
  normalizeDisputeText,
  normalizeLineEndings,
  originalCommitText,
  pruneManualBlocks,
  reconcileEditedGroupManualBlocks,
  rememberRedactedDraft,
  utf8ByteLength,
  validateRestackDraft,
  type RestackDraftGroup,
  type RestackManualBlock,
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

function buildOnePerCommit(
  commits: readonly GitCommitSummary[],
  generation: number,
): RestackDraftGroup[] {
  return commits.map((c, idx) => ({
    id: `grp_${generation}_${idx}_${c.short_sha}`,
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
  const [redactedCommitEdits, setRedactedCommitEdits] = createSignal<Record<string, true>>({});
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
  let resetGen = 0;
  let submitGen = 0;
  let focusGen = 0;
  let swallowRepeatedEnterEl: HTMLTextAreaElement | null = null;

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
        setRedactedCommitEdits({});
        setGroups(buildOnePerCommit(res.commits, ++resetGen));
      })
      .catch((err: unknown) => {
        if (gen !== loadGen) {
          return;
        }
        setListing(null);
        setCommitEdits({});
        setRedactedCommitEdits({});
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
      const wasAlreadyOpen = wasOpen;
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
          const hadDialogFocus =
            wasAlreadyOpen && Boolean(dialogEl?.contains(document.activeElement));
          lastOpenWsId = wsId;
          loadGen += 1;
          submitGen += 1;
          focusGen += 1;
          swallowRepeatedEnterEl = null;
          setSubmitting(false);
          setListing(null);
          setCommitEdits({});
          setRedactedCommitEdits({});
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
          if (hadDialogFocus) {
            restoreFocusIfLost(true, () => closeBtnEl);
          }
        }
      } else if (wasOpen) {
        wasOpen = false;
        lastOpenWsId = null;
        loadGen += 1;
        submitGen += 1;
        focusGen += 1;
        swallowRepeatedEnterEl = null;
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

  const restackPayloadTooLarge = createMemo(() => {
    const gs = groups();
    if (gs.length === 0) {
      return false;
    }
    const payload = gs.map((g) =>
      isUntouchedSingleCommitGroup(g)
        ? { message: "", commits: [...g.commits], preserve_original_message: true }
        : { message: g.message.trim(), commits: [...g.commits] },
    );
    return utf8ByteLength(JSON.stringify(payload)) > MAX_RESTACK_JSON_PAYLOAD_BYTES;
  });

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
    if (restackPayloadTooLarge()) {
      return "Restack commit messages exceed the 900 KiB RPC payload budget. Shorten commit messages before restacking.";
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
      !restackPayloadTooLarge() &&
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
    const bySha = commitsBySha();
    const nextDormantRedacted = rememberRedactedDraft(target);
    const targetWithDrafts =
      nextDormantRedacted === target.dormantRedactedDrafts
        ? target
        : { ...target, dormantRedactedDrafts: nextDormantRedacted };
    const nextTrimmed = normalizeLineEndings(message).trim();
    const revivedRedacted = matchesDormantRedactedDraft(targetWithDrafts, nextTrimmed);
    if (target.commits.length === 1) {
      const sha = target.commits[0]!;
      const meta = bySha.get(sha);
      const dormant = collectGroupDisputes(target);
      const hasDormant = dormant.texts.length > 0 || dormant.empty;
      if (
        target.needsReconciliation &&
        normalizeDisputeText(message) === normalizeDisputeText(target.message)
      ) {
        const hadRedacted = Boolean(
          target.hadRedactedPreview ||
          meta?.message_redacted ||
          redactedCommitEdits()[sha] ||
          revivedRedacted,
        );
        setGroups((prev) =>
          prev.map((g, idx) =>
            idx === groupIndex
              ? {
                  ...g,
                  message,
                  originalSha: undefined,
                  hadRedactedPreview: hadRedacted,
                  manualBlocks: g.manualBlocks?.map((b) => ({
                    ...b,
                    text: message,
                    ...(hadRedacted ? { hadRedactedPreview: true } : {}),
                  })),
                  dormantRedactedDrafts: nextDormantRedacted,
                  ...(hasDormant ? { dormantDisputes: dormant } : {}),
                }
              : g,
          ),
        );
        return;
      }
      const nextNorm = normalizeDisputeText(message);
      const matchesDispute =
        (dormant.empty && nextNorm.length === 0) || dormant.texts.includes(nextNorm);
      if (matchesDispute) {
        const hadRedacted = Boolean(
          target.hadRedactedPreview ||
          meta?.message_redacted ||
          redactedCommitEdits()[sha] ||
          revivedRedacted,
        );
        setCommitEdits((prev) => {
          if (prev[sha] === undefined) {
            return prev;
          }
          const next = { ...prev };
          delete next[sha];
          return next;
        });
        setRedactedCommitEdits((prev) => {
          if (prev[sha] === undefined) {
            return prev;
          }
          const next = { ...prev };
          delete next[sha];
          return next;
        });
        const disputedBlock: RestackManualBlock = {
          shas: [sha],
          text: message,
          ...(hadRedacted ? { hadRedactedPreview: true } : {}),
          needsReconciliation: true,
          ...(dormant.texts.length > 0 ? { disputedTexts: [...dormant.texts] } : {}),
          ...(dormant.empty ? { hasEmptyDispute: true } : {}),
        };
        setGroups((prev) =>
          prev.map((g, idx) =>
            idx === groupIndex
              ? {
                  ...g,
                  message,
                  originalSha: undefined,
                  hadRedactedPreview: hadRedacted,
                  manualBlocks: [disputedBlock],
                  userEdited: true,
                  needsReconciliation: true,
                  dormantDisputes: dormant,
                  dormantRedactedDrafts: nextDormantRedacted,
                  restorePoint: {
                    trimmedMessage: nextTrimmed,
                    manualBlocks: [disputedBlock],
                  },
                }
              : g,
          ),
        );
        return;
      }
      if (meta && nextTrimmed === originalCommitText(sha, bySha)) {
        setCommitEdits((prev) => {
          const next = { ...prev };
          delete next[sha];
          return next;
        });
        setRedactedCommitEdits((prev) => {
          if (prev[sha] === undefined) {
            return prev;
          }
          const next = { ...prev };
          delete next[sha];
          return next;
        });
        setGroups((prev) =>
          prev.map((g, idx) =>
            idx === groupIndex
              ? {
                  ...g,
                  message,
                  originalSha: sha,
                  hadRedactedPreview: Boolean(meta.message_redacted),
                  manualBlocks: [],
                  userEdited: false,
                  needsReconciliation: false,
                  dormantDisputes: hasDormant ? dormant : undefined,
                  dormantRedactedDrafts: nextDormantRedacted,
                  restorePoint: {
                    trimmedMessage: nextTrimmed,
                    manualBlocks: [],
                  },
                }
              : g,
          ),
        );
        return;
      }
      const hadRedacted = Boolean(
        target.hadRedactedPreview ||
        meta?.message_redacted ||
        redactedCommitEdits()[sha] ||
        revivedRedacted,
      );
      setCommitEdits((prev) => ({ ...prev, [sha]: message }));
      if (hadRedacted) {
        setRedactedCommitEdits((prev) => ({ ...prev, [sha]: true }));
      }
      setGroups((prev) =>
        prev.map((g, idx) =>
          idx === groupIndex
            ? {
                ...g,
                message,
                originalSha: undefined,
                hadRedactedPreview: hadRedacted,
                manualBlocks: [],
                userEdited: false,
                needsReconciliation: false,
                dormantDisputes: hasDormant ? dormant : undefined,
                dormantRedactedDrafts: nextDormantRedacted,
                restorePoint: {
                  trimmedMessage: nextTrimmed,
                  manualBlocks: [],
                },
              }
            : g,
        ),
      );
      return;
    }
    const { manualBlocks, clearedCommitEdits, dormantDisputes, restoredOriginals } =
      reconcileEditedGroupManualBlocks(
        targetWithDrafts,
        message,
        bySha,
        commitEdits(),
        redactedCommitEdits(),
      );
    let nextRedactedEdits = redactedCommitEdits();
    if (clearedCommitEdits.length > 0) {
      setCommitEdits((prev) => {
        const next = { ...prev };
        for (const sha of clearedCommitEdits) {
          delete next[sha];
        }
        return next;
      });
      const updatedRedacted = { ...nextRedactedEdits };
      let changedRedacted = false;
      for (const sha of clearedCommitEdits) {
        if (updatedRedacted[sha] !== undefined) {
          delete updatedRedacted[sha];
          changedRedacted = true;
        }
      }
      if (changedRedacted) {
        nextRedactedEdits = updatedRedacted;
        setRedactedCommitEdits(updatedRedacted);
      }
    }
    setGroups((prev) =>
      prev.map((g, idx) =>
        idx === groupIndex
          ? {
              ...g,
              message,
              originalSha: undefined,
              ...(restoredOriginals
                ? {
                    hadRedactedPreview:
                      g.commits.some((sha) =>
                        Boolean(bySha.get(sha)?.message_redacted || nextRedactedEdits[sha]),
                      ) || manualBlocks.some((b) => Boolean(b.hadRedactedPreview)),
                    restorePoint: {
                      trimmedMessage: nextTrimmed,
                      manualBlocks: [],
                    },
                  }
                : revivedRedacted
                  ? { hadRedactedPreview: true }
                  : {}),
              manualBlocks,
              userEdited: manualBlocks.length > 0,
              needsReconciliation: manualBlocks.some((b) => Boolean(b.needsReconciliation)),
              dormantDisputes,
              dormantRedactedDrafts: nextDormantRedacted,
            }
          : g,
      ),
    );
  };

  const isFocusLostForRecovery = (active: Element | null, dialog: HTMLElement): boolean =>
    active === null ||
    active === document.body ||
    active === document.documentElement ||
    !active.isConnected ||
    (active instanceof HTMLButtonElement && active.disabled && dialog.contains(active));

  const findGroupTextarea = (groupId: string): HTMLTextAreaElement | null => {
    if (!dialogEl) {
      return null;
    }
    const targetId = `oap-restack-msg-${groupId}`;
    for (const ta of dialogEl.querySelectorAll<HTMLTextAreaElement>("textarea")) {
      if (ta.id === targetId) {
        return ta;
      }
    }
    return null;
  };

  const findMoveButton = (sha: string, dir: "up" | "down"): HTMLButtonElement | null => {
    if (!dialogEl) {
      return null;
    }
    for (const btn of dialogEl.querySelectorAll<HTMLButtonElement>(
      "button[data-move-sha]:not([disabled])",
    )) {
      if (btn.dataset.moveSha === sha && btn.dataset.moveDir === dir) {
        return btn;
      }
    }
    return null;
  };

  const restoreFocusIfLost = (
    hadDialogFocus: boolean,
    pickTarget: () => HTMLElement | null | undefined,
  ): void => {
    const gen = ++focusGen;
    swallowRepeatedEnterEl = null;
    if (!hadDialogFocus) {
      return;
    }
    queueMicrotask(() => {
      if (gen !== focusGen || !dialogEl || !dialogEl.isConnected) {
        return;
      }
      if (!isFocusLostForRecovery(document.activeElement, dialogEl)) {
        return;
      }
      const next = pickTarget() ?? closeBtnEl;
      next?.focus();
      if (next instanceof HTMLTextAreaElement && document.activeElement === next) {
        swallowRepeatedEnterEl = next;
      }
    });
  };

  const confirmGroupMessage = (groupIndex: number): void => {
    const target = untrack(groups)[groupIndex];
    if (!target) {
      return;
    }
    const hadFocus = Boolean(dialogEl?.contains(document.activeElement));
    const targetId = target.id;
    if (target.commits.length === 1) {
      const sha = target.commits[0]!;
      const hadRedacted = Boolean(
        target.hadRedactedPreview ||
        commitsBySha().get(sha)?.message_redacted ||
        redactedCommitEdits()[sha],
      );
      setCommitEdits((prev) => ({ ...prev, [sha]: target.message }));
      if (hadRedacted) {
        setRedactedCommitEdits((prev) => ({ ...prev, [sha]: true }));
      }
      setGroups((prev) =>
        prev.map((g, idx) =>
          idx === groupIndex
            ? {
                ...g,
                originalSha: undefined,
                hadRedactedPreview: hadRedacted,
                manualBlocks: [],
                userEdited: false,
                needsReconciliation: false,
                dormantDisputes: undefined,
                dormantRedactedDrafts: rememberRedactedDraft(g),
                restorePoint: {
                  trimmedMessage: normalizeLineEndings(g.message).trim(),
                  manualBlocks: [],
                },
              }
            : g,
        ),
      );
      restoreFocusIfLost(hadFocus, () => findGroupTextarea(targetId));
      return;
    }
    setGroups((prev) =>
      prev.map((g, idx) => {
        if (idx !== groupIndex) {
          return g;
        }
        const cleanBlocks = (g.manualBlocks ?? []).map((b) => ({
          shas: [...b.shas],
          text: b.text,
          ...(b.hadRedactedPreview ? { hadRedactedPreview: true } : {}),
        }));
        return {
          ...g,
          manualBlocks: cleanBlocks,
          needsReconciliation: false,
          dormantDisputes: undefined,
          dormantRedactedDrafts: rememberRedactedDraft(g),
          restorePoint: {
            trimmedMessage: normalizeLineEndings(g.message).trim(),
            manualBlocks: cleanBlocks,
          },
        };
      }),
    );
    restoreFocusIfLost(hadFocus, () => findGroupTextarea(targetId));
  };

  const squashAll = (): void => {
    focusGen += 1;
    swallowRepeatedEnterEl = null;
    const currentGroups = groups();
    const shas = currentGroups.flatMap((g) => g.commits);
    if (shas.length === 0) {
      return;
    }
    const blocks = currentGroups.flatMap((g) => g.manualBlocks ?? []);
    const auto = buildAutoGroupState(
      shas,
      commitsBySha(),
      commitEdits(),
      blocks,
      redactedCommitEdits(),
    );
    setGroups([
      {
        id: `grp_squash_${++resetGen}`,
        commits: shas,
        ...auto,
      },
    ]);
  };

  const mergeWithPrevious = (groupIndex: number): void => {
    if (groupIndex <= 0) {
      return;
    }
    const hadFocus = Boolean(dialogEl?.contains(document.activeElement));
    const mergedId = untrack(groups)[groupIndex - 1]?.id;
    const bySha = commitsBySha();
    const edits = commitEdits();
    const redEdits = redactedCommitEdits();
    setGroups((prev) => {
      const target = prev[groupIndex - 1];
      const current = prev[groupIndex];
      if (!target || !current) {
        return prev;
      }
      const mergedCommits = [...target.commits, ...current.commits];
      const mergedBlocks = [...(target.manualBlocks ?? []), ...(current.manualBlocks ?? [])];
      const auto = buildAutoGroupState(mergedCommits, bySha, edits, mergedBlocks, redEdits);
      const next = [...prev];
      next[groupIndex - 1] = {
        id: target.id,
        commits: mergedCommits,
        ...auto,
        textKey: ++resetGen,
      };
      next.splice(groupIndex, 1);
      return next;
    });
    restoreFocusIfLost(hadFocus, () => (mergedId ? findGroupTextarea(mergedId) : null));
  };

  const splitCommitOut = (groupIndex: number, commitIndex: number): void => {
    const hadFocus = Boolean(dialogEl?.contains(document.activeElement));
    const remainingId = untrack(groups)[groupIndex]?.id;
    const bySha = commitsBySha();
    const edits = commitEdits();
    const redEdits = redactedCommitEdits();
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
      const remBlocks = pruneManualBlocks(grp.manualBlocks, remaining);
      const remAuto = buildAutoGroupState(remaining, bySha, edits, remBlocks, redEdits);
      const splitBlocks = (grp.manualBlocks ?? []).filter(
        (b) => b.shas.length === 1 && b.shas[0] === sha,
      );
      const splitAuto = buildAutoGroupState([sha], bySha, edits, splitBlocks, redEdits);
      const splitMessage =
        splitAuto.message === "" &&
        edits[sha] === undefined &&
        splitBlocks.length === 0 &&
        !bySha.has(sha)
          ? `Restacked ${sha.slice(0, 7)}`
          : splitAuto.message;
      const next = [...prev];
      next[groupIndex] = {
        id: grp.id,
        commits: remaining,
        ...remAuto,
        textKey: ++resetGen,
      };
      next.splice(groupIndex + 1, 0, {
        id: `grp_split_${sha.slice(0, 7)}_${++resetGen}`,
        commits: [sha],
        ...splitAuto,
        message: splitMessage,
      });
      return next;
    });
    restoreFocusIfLost(hadFocus, () => (remainingId ? findGroupTextarea(remainingId) : null));
  };

  const moveCommit = (groupIndex: number, commitIndex: number, delta: -1 | 1): void => {
    const hadFocus = Boolean(dialogEl?.contains(document.activeElement));
    const currentGroups = untrack(groups);
    const movedSha = currentGroups[groupIndex]?.commits[commitIndex];
    const fallbackCardId = currentGroups[groupIndex + delta]?.id ?? currentGroups[groupIndex]?.id;
    const bySha = commitsBySha();
    const edits = commitEdits();
    const redEdits = redactedCommitEdits();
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
        const auto = buildAutoGroupState(reordered, bySha, edits, grp.manualBlocks, redEdits);
        return prev.map((g, i) =>
          i === groupIndex
            ? {
                id: g.id,
                commits: reordered,
                ...auto,
                textKey: ++resetGen,
              }
            : g,
        );
      }
      const destGroupIdx = groupIndex + delta;
      const dest = prev[destGroupIdx];
      if (!dest) {
        return prev;
      }
      const srcCommits = grp.commits.filter((_, i) => i !== commitIndex);
      const destCommits = delta < 0 ? [...dest.commits, sha] : [sha, ...dest.commits];
      const movedBlocks =
        srcCommits.length === 0
          ? (grp.manualBlocks ?? [])
          : (grp.manualBlocks ?? []).filter((b) => b.shas.length === 1 && b.shas[0] === sha);
      const srcBlocks = pruneManualBlocks(grp.manualBlocks, srcCommits);
      const destBlocks =
        delta < 0
          ? [...(dest.manualBlocks ?? []), ...movedBlocks]
          : [...movedBlocks, ...(dest.manualBlocks ?? [])];
      const next = prev.map((g, i) => {
        if (i === groupIndex) {
          const srcAuto = buildAutoGroupState(srcCommits, bySha, edits, srcBlocks, redEdits);
          return {
            id: g.id,
            commits: srcCommits,
            ...srcAuto,
            textKey: ++resetGen,
          };
        }
        if (i === destGroupIdx) {
          const destAuto = buildAutoGroupState(destCommits, bySha, edits, destBlocks, redEdits);
          return {
            id: g.id,
            commits: destCommits,
            ...destAuto,
            textKey: ++resetGen,
          };
        }
        return g;
      });
      return next.filter((g) => g.commits.length > 0);
    });
    if (movedSha) {
      const preferredDir = delta < 0 ? "up" : "down";
      const fallbackDir = delta < 0 ? "down" : "up";
      restoreFocusIfLost(
        hadFocus,
        () =>
          findMoveButton(movedSha, preferredDir) ??
          findMoveButton(movedSha, fallbackDir) ??
          (fallbackCardId ? findGroupTextarea(fallbackCardId) : null),
      );
    }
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
                          focusGen += 1;
                          swallowRepeatedEnterEl = null;
                          setCommitEdits({});
                          setRedactedCommitEdits({});
                          setGroups(buildOnePerCommit(res().commits, ++resetGen));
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
                              {/* Keyed single-item For remounts only the textarea on regroup so browser undo cannot cross group boundaries. */}
                              <For each={[group().textKey ?? 0]}>
                                {() => (
                                  <textarea
                                    id={`oap-restack-msg-${group().id}`}
                                    rows={3}
                                    class="text-input"
                                    value={group().message}
                                    disabled={draftControlsDisabled()}
                                    onInput={(ev) =>
                                      updateGroupMessage(gIdx(), ev.currentTarget.value)
                                    }
                                    onKeyDown={(ev) => {
                                      if (swallowRepeatedEnterEl === ev.currentTarget) {
                                        if (ev.key === "Enter" && ev.repeat) {
                                          ev.preventDefault();
                                          return;
                                        }
                                        swallowRepeatedEnterEl = null;
                                      }
                                    }}
                                    onKeyUp={(ev) => {
                                      if (
                                        swallowRepeatedEnterEl === ev.currentTarget &&
                                        ev.key === "Enter"
                                      ) {
                                        swallowRepeatedEnterEl = null;
                                      }
                                    }}
                                    onBlur={(ev) => {
                                      if (swallowRepeatedEnterEl === ev.currentTarget) {
                                        swallowRepeatedEnterEl = null;
                                      }
                                    }}
                                  />
                                )}
                              </For>
                              <Show when={group().needsReconciliation}>
                                <div
                                  class="onboarding-error modal-kv-row"
                                  role="status"
                                  data-testid="restack-reconcile-warning"
                                >
                                  <span>
                                    A manually edited multi-commit message was split. Review this
                                    message before restacking.
                                  </span>
                                  <button
                                    type="button"
                                    class="btn btn-ghost btn-sm"
                                    disabled={draftControlsDisabled()}
                                    onClick={() => confirmGroupMessage(gIdx())}
                                  >
                                    Confirm message
                                  </button>
                                </div>
                              </Show>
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
                                            data-move-sha={sha}
                                            data-move-dir="up"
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
                                            data-move-sha={sha}
                                            data-move-dir="down"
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
