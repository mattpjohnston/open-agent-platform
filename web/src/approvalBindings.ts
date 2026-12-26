import type {
  CraftCheckpointRecord,
  GateRecord,
  SessionDiffResponse,
  UnifiedSessionRecord,
} from "./api";

export type ApprovalRequestKind = "permission" | "gate";

export interface ApprovalKeyPair {
  readonly approveKey: number;
  readonly rejectKey: number | null;
}

export interface ApprovalSlotAction {
  readonly kind: ApprovalRequestKind;
  readonly id: string;
  readonly action: "approve" | "reject";
}

export interface ApprovalKeyMapState {
  readonly sessionId: string;
  readonly nextKey: number;
  readonly byRequest: Readonly<Record<string, ApprovalKeyPair>>;
  readonly byKey: Readonly<Record<number, ApprovalSlotAction>>;
}

export interface GateEvidenceSummary {
  readonly consequence: string;
  readonly diffSummary: string;
  readonly verifyState: "passed" | "failed" | "unverified";
  readonly verifyLabel: string;
  readonly caveats: readonly string[];
}

function approvalRequestKey(kind: ApprovalRequestKind, id: string): string {
  return `${kind}:${id}`;
}

export function emptyApprovalKeyMap(sessionId = ""): ApprovalKeyMapState {
  return {
    sessionId,
    nextKey: 1,
    byRequest: {},
    byKey: {},
  };
}

/**
 * Reconciles sticky 1-9 approval shortcut bindings against the currently pending queue.
 * - Switching sessions or draining the pending queue to 0 resets slots to 1.
 * - While any request remains pending, existing requests retain their exact approve/reject keys.
 * - Resolved requests retire their keys (pressing a retired key is a safe no-op while the queue
 *   remains non-empty, preventing a race where cross-client resolution shifts a shortcut onto
 *   a different request).
 * - Newly arriving requests receive the next unused key pair (<= 9).
 */
export function reconcileApprovalKeyMap(
  prev: ApprovalKeyMapState,
  sessionId: string,
  pendingPermissionIds: readonly string[],
  pendingGateIds: readonly string[],
): ApprovalKeyMapState {
  const ordered: Array<{ kind: ApprovalRequestKind; id: string; reqKey: string }> = [];
  for (const id of pendingPermissionIds) {
    ordered.push({ kind: "permission", id, reqKey: approvalRequestKey("permission", id) });
  }
  for (const id of pendingGateIds) {
    ordered.push({ kind: "gate", id, reqKey: approvalRequestKey("gate", id) });
  }
  if (ordered.length === 0) {
    if (
      prev.sessionId === sessionId &&
      prev.nextKey === 1 &&
      Object.keys(prev.byKey).length === 0
    ) {
      return prev;
    }
    return emptyApprovalKeyMap(sessionId);
  }

  const base = prev.sessionId === sessionId ? prev : emptyApprovalKeyMap(sessionId);
  let nextKey = base.nextKey;
  const byRequest: Record<string, ApprovalKeyPair> = {};
  const byKey: Record<number, ApprovalSlotAction> = {};

  for (const item of ordered) {
    const existing = base.byRequest[item.reqKey];
    if (existing) {
      byRequest[item.reqKey] = existing;
      byKey[existing.approveKey] = { kind: item.kind, id: item.id, action: "approve" };
      if (existing.rejectKey !== null) {
        byKey[existing.rejectKey] = { kind: item.kind, id: item.id, action: "reject" };
      }
      continue;
    }
    if (nextKey > 9) {
      continue;
    }
    const approveKey = nextKey;
    const rejectKey = nextKey + 1 <= 9 ? nextKey + 1 : null;
    nextKey += 2;
    byRequest[item.reqKey] = { approveKey, rejectKey };
    byKey[approveKey] = { kind: item.kind, id: item.id, action: "approve" };
    if (rejectKey !== null) {
      byKey[rejectKey] = { kind: item.kind, id: item.id, action: "reject" };
    }
  }

  return {
    sessionId,
    nextKey,
    byRequest,
    byKey,
  };
}

export function lookupApprovalShortcut(
  state: ApprovalKeyMapState,
  key: string,
): ApprovalSlotAction | null {
  if (!/^[1-9]$/.test(key)) {
    return null;
  }
  return state.byKey[Number(key)] ?? null;
}

export function getApprovalKeyPair(
  state: ApprovalKeyMapState,
  kind: ApprovalRequestKind,
  id: string,
): ApprovalKeyPair | null {
  return state.byRequest[approvalRequestKey(kind, id)] ?? null;
}

function gateConsequenceText(kind: GateRecord["kind"]): string {
  switch (kind) {
    case "accountability":
      return "Authorizes this accountable action (spawn, publish, or policy boundary) under your identity.";
    case "taste":
      return "Accepts the proposed design or craft direction and allows the run to proceed.";
    case "meat_proxy":
      return "Records human sign-off for a verification gap that automated checks could not cover.";
  }
}

export function summarizeGateEvidence(
  gate: GateRecord,
  diff: SessionDiffResponse | null | undefined,
  checkpoints: readonly CraftCheckpointRecord[] | undefined,
  session: UnifiedSessionRecord | undefined,
  diffBlocked = false,
): GateEvidenceSummary {
  const consequence = gateConsequenceText(gate.kind);

  let diffSummary = "Diff not loaded yet — inspect workspace diff before approving.";
  if (diffBlocked) {
    diffSummary = "Diff blocked by security guard (HTTP 403) — cannot display patch.";
  } else if (diff) {
    const scopeTag = `[${diff.scope} scope]`;
    const guide = diff.review_guide ?? [];
    if (guide.length > 0) {
      let added = 0;
      let removed = 0;
      for (const item of guide) {
        added += item.added;
        removed += item.removed;
      }
      const previewPaths = guide.slice(0, 3).map((item) => item.file_path);
      const extra = guide.length > 3 ? ` +${guide.length - 3} more` : "";
      const fileWord = guide.length === 1 ? "file" : "files";
      diffSummary = `${scopeTag} ${guide.length} ${fileWord} (+${added} / -${removed}): ${previewPaths.join(", ")}${extra}`;
    } else if (diff.patch.trim().length > 0) {
      diffSummary = `${scopeTag} Unindexed patch present — open Diff pane to inspect.`;
    } else {
      diffSummary = `${scopeTag} No file changes in this scope.`;
    }
  }

  // API returns checkpoints newest-first (internal/store/craft.go).
  const latestCheckpoint = checkpoints && checkpoints.length > 0 ? checkpoints[0] : undefined;
  const diffVerify = (diff?.verify_status ?? "").trim().toLowerCase();
  const cpVerify = (latestCheckpoint?.verify_status ?? "").trim().toLowerCase();
  const presentStatuses = [cpVerify, diffVerify].filter((s) => s.length > 0);
  const isRun = session?.kind === "run";

  let verifyState: "passed" | "failed" | "unverified" = "unverified";
  let verifyLabel = "Unverified — no passing verification check recorded.";
  const failingStatus = presentStatuses.find((s) => s === "failed" || s === "error");
  if (failingStatus) {
    verifyState = "failed";
    verifyLabel = isRun
      ? `Run ${failingStatus} — inspect failures before approving.`
      : `Verification ${failingStatus} — inspect failures before approving.`;
  } else if (presentStatuses.length > 0 && presentStatuses.every((s) => s === "passed")) {
    verifyState = "passed";
    verifyLabel = "Verified (passed)";
  } else if (presentStatuses.includes("succeeded")) {
    verifyState = "unverified";
    verifyLabel = "Run succeeded — verification status not separately recorded.";
  } else if (presentStatuses.length > 0) {
    const nonPassing = presentStatuses.find((s) => s !== "passed") ?? presentStatuses[0];
    verifyState = "unverified";
    verifyLabel = `Verification status: ${nonPassing} (not passed).`;
  }

  const caveats: string[] = [];
  if (diff && diff.scope === "turn" && session?.kind === "craft") {
    caveats.push(
      "Turn-only diff shown; earlier checkpoint changes require switching Diff scope to branch",
    );
  }
  const excludedCount = diff?.excluded_base_drift_files?.length ?? 0;
  if (excludedCount > 0) {
    caveats.push(
      `${excludedCount} base-drift ${excludedCount === 1 ? "file" : "files"} excluded from diff`,
    );
  }
  if (session?.trust_mode === "native_local") {
    caveats.push("Native Local mode (offline verify; host workspace)");
  } else if (session?.trust_mode === "vault_sandbox") {
    caveats.push("Vault Sandbox (credential-free, zero egress)");
  }
  if (gate.metadata) {
    for (const [k, v] of Object.entries(gate.metadata)) {
      if (v.trim().length > 0) {
        caveats.push(`${k}: ${v}`);
      }
    }
  }

  return {
    consequence,
    diffSummary,
    verifyState,
    verifyLabel,
    caveats,
  };
}
