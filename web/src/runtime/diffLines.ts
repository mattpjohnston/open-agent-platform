import type {
  DiffFile,
  DiffGetResult,
  DiffScope,
  ThreadId,
  TurnId,
  WorkspaceId,
} from "../generated/protocol";

export interface DiffGuardInput {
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
  readonly busyAction: string | null;
}

export function isDiffTurnStale(input: DiffGuardInput): boolean {
  if (input.stale) {
    return true;
  }
  if (!input.diff) {
    return false;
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
  return (
    input.scope === "turn" &&
    input.activeLatestTurnId !== null &&
    input.diff.turn_id !== undefined &&
    input.diff.turn_id !== input.activeLatestTurnId
  );
}

export function canRunDiffGitActions(input: DiffGuardInput): boolean {
  if (input.loading || input.busyAction !== null || !input.diff || isDiffTurnStale(input)) {
    return false;
  }
  if (input.activeWorkspaceId !== undefined) {
    if (input.activeWorkspaceId === null || input.diff.workspace_id !== input.activeWorkspaceId) {
      return false;
    }
  }
  if (input.activeThreadId !== undefined) {
    if (input.activeThreadId === null || input.diff.thread_id !== input.activeThreadId) {
      return false;
    }
  }
  return true;
}

export interface ParsedDiffLine {
  readonly lineNumber: number;
  readonly kind: "add" | "del" | "hunk" | "ctx";
  readonly text: string;
}

export function parsePatchLines(file: DiffFile): ParsedDiffLine[] {
  if (!file.patch) {
    return [];
  }
  const lines = file.patch.split("\n");
  let currentLine = 0;
  return lines.map((text, idx): ParsedDiffLine => {
    if (text.startsWith("@@")) {
      const match = /\+(\d+)/.exec(text);
      if (match?.[1]) {
        currentLine = Number.parseInt(match[1], 10) - 1;
      }
      return { lineNumber: idx + 1, kind: "hunk", text };
    }
    if (text.startsWith("+") && !text.startsWith("+++")) {
      currentLine += 1;
      return { lineNumber: currentLine, kind: "add", text };
    }
    if (text.startsWith("-") && !text.startsWith("---")) {
      return { lineNumber: Math.max(1, currentLine), kind: "del", text };
    }
    currentLine += 1;
    return { lineNumber: currentLine, kind: "ctx", text };
  });
}
