import { cleanup, fireEvent, render, screen } from "@solidjs/testing-library";
import { afterEach, describe, expect, it, vi } from "vitest";
import type {
  CraftCheckpointRecord,
  GateRecord,
  SessionDiffResponse,
  ToolPermissionRequestRecord,
  UnifiedSessionRecord,
} from "../src/api";
import {
  emptyApprovalKeyMap,
  getApprovalKeyPair,
  lookupApprovalShortcut,
  reconcileApprovalKeyMap,
  summarizeGateEvidence,
} from "../src/approvalBindings";
import { ThreadPane } from "../src/components/ThreadPane";

afterEach(() => {
  cleanup();
});

const BASE_SESSION: UnifiedSessionRecord = {
  id: "sess-1",
  kind: "craft",
  triage_bucket: "needs_approval",
  status: "paused",
  mode: "craft",
  trust_mode: "vault_sandbox",
  billing_source: "api_key",
  repo: "org/oap",
  harness: "native",
  pending_approvals: 1,
  pending_secrets: 0,
  pending_gates: 1,
  turn_count: 2,
  created_at: "2026-12-26T12:00:00Z",
  updated_at: "2026-12-26T12:01:00Z",
};

const BASE_GATE: GateRecord = {
  id: "gate-1",
  run_id: "sess-1",
  kind: "accountability",
  decision: "pending",
  assignee: "matt",
  reason: "Approve host publish of release branch",
  created_at: "2026-12-26T12:01:00Z",
};

const BASE_PERM: ToolPermissionRequestRecord = {
  id: "perm-1",
  session_id: "sess-1",
  tool_name: "git_push",
  summary: "Push verified commits",
  decision: "pending",
  created_at: "2026-12-26T12:00:30Z",
};

describe("approvalBindings sticky key map", () => {
  it("retires resolved keys and preserves remaining request bindings when an earlier request clears", () => {
    const s0 = emptyApprovalKeyMap();
    const s1 = reconcileApprovalKeyMap(s0, "sess-1", ["perm-1"], ["gate-1"]);

    expect(getApprovalKeyPair(s1, "permission", "perm-1")).toEqual({ approveKey: 1, rejectKey: 2 });
    expect(getApprovalKeyPair(s1, "gate", "gate-1")).toEqual({ approveKey: 3, rejectKey: 4 });
    expect(lookupApprovalShortcut(s1, "1")).toEqual({
      kind: "permission",
      id: "perm-1",
      action: "approve",
    });

    // Phone resolves perm-1: keys 1 and 2 must be retired, gate-1 must keep 3 and 4.
    const s2 = reconcileApprovalKeyMap(s1, "sess-1", [], ["gate-1"]);
    expect(lookupApprovalShortcut(s2, "1")).toBeNull();
    expect(lookupApprovalShortcut(s2, "2")).toBeNull();
    expect(getApprovalKeyPair(s2, "gate", "gate-1")).toEqual({ approveKey: 3, rejectKey: 4 });
    expect(lookupApprovalShortcut(s2, "3")).toEqual({
      kind: "gate",
      id: "gate-1",
      action: "approve",
    });

    // A new permission arrives ahead of gate-1: gate-1 keeps 3/4, new perm gets 5/6.
    const s3 = reconcileApprovalKeyMap(s2, "sess-1", ["perm-2"], ["gate-1"]);
    expect(lookupApprovalShortcut(s3, "1")).toBeNull();
    expect(getApprovalKeyPair(s3, "gate", "gate-1")).toEqual({ approveKey: 3, rejectKey: 4 });
    expect(getApprovalKeyPair(s3, "permission", "perm-2")).toEqual({ approveKey: 5, rejectKey: 6 });

    // Once all requests drain to 0, slots reset cleanly to 1/2 for the next batch.
    const s4 = reconcileApprovalKeyMap(s3, "sess-1", [], []);
    const s5 = reconcileApprovalKeyMap(s4, "sess-1", ["perm-3"], []);
    expect(getApprovalKeyPair(s5, "permission", "perm-3")).toEqual({ approveKey: 1, rejectKey: 2 });
  });

  it("resets bindings when switching sessions", () => {
    const s1 = reconcileApprovalKeyMap(emptyApprovalKeyMap(), "sess-1", ["perm-1"], ["gate-1"]);
    const s2 = reconcileApprovalKeyMap(s1, "sess-2", ["perm-9"], []);
    expect(getApprovalKeyPair(s2, "permission", "perm-9")).toEqual({ approveKey: 1, rejectKey: 2 });
  });
});

describe("summarizeGateEvidence and ThreadPane gate evidence card", () => {
  it("reports consequence, diff summary, verification state, and excluded base-drift caveats", () => {
    const diff: SessionDiffResponse = {
      session_id: "sess-1",
      scope: "turn",
      base_commit: "abc123",
      verify_status: "passed",
      patch: "diff --git a/a.go b/a.go\n+ok\n",
      excluded_base_drift_files: ["go.sum"],
      review_guide: [
        { file_path: "internal/auth.go", added: 14, removed: 3, hunks: 1, category: "code" },
        { file_path: "internal/auth_test.go", added: 22, removed: 0, hunks: 1, category: "test" },
      ],
    };
    const summary = summarizeGateEvidence(BASE_GATE, diff, [], BASE_SESSION);
    expect(summary.consequence).toContain("accountable action");
    expect(summary.diffSummary).toBe(
      "[turn scope] 2 files (+36 / -3): internal/auth.go, internal/auth_test.go",
    );
    expect(summary.verifyState).toBe("passed");
    expect(summary.caveats).toContain(
      "Turn-only diff shown; earlier checkpoint changes require switching Diff scope to branch",
    );
    expect(summary.caveats).toContain("1 base-drift file excluded from diff");
    expect(summary.caveats).toContain("Vault Sandbox (credential-free, zero egress)");
  });

  it("uses newest-first checkpoints[0], separates run succeeded from verified, and reports blocked diffs", () => {
    const checkpoints: CraftCheckpointRecord[] = [
      {
        id: "cp-new",
        session_id: "sess-1",
        entry_id: "e-2",
        base_commit: "abc",
        diff_sha256: "222",
        diff_bytes: 10,
        verify_status: "failed",
        created_at: "2026-12-26T12:05:00Z",
      },
      {
        id: "cp-old",
        session_id: "sess-1",
        entry_id: "e-1",
        base_commit: "abc",
        diff_sha256: "111",
        diff_bytes: 10,
        verify_status: "passed",
        created_at: "2026-12-26T12:01:00Z",
      },
    ];
    const fromNewest = summarizeGateEvidence(BASE_GATE, null, checkpoints, BASE_SESSION);
    expect(fromNewest.verifyState).toBe("failed");
    expect(fromNewest.verifyLabel).toContain("Verification failed");

    // Stale passed diff must NOT mask a newer failed checkpoint.
    const stalePassedDiff: SessionDiffResponse = {
      session_id: "sess-1",
      scope: "branch",
      base_commit: "abc",
      verify_status: "passed",
      patch: "",
      excluded_base_drift_files: [],
      review_guide: [],
    };
    const fromDisagree = summarizeGateEvidence(
      BASE_GATE,
      stalePassedDiff,
      checkpoints,
      BASE_SESSION,
    );
    expect(fromDisagree.verifyState).toBe("failed");
    expect(fromDisagree.verifyLabel).toContain("Verification failed");

    const runSucceededDiff: SessionDiffResponse = {
      session_id: "sess-1",
      scope: "branch",
      base_commit: "abc",
      verify_status: "succeeded",
      patch: "",
      excluded_base_drift_files: [],
      review_guide: [],
    };
    const fromSucceeded = summarizeGateEvidence(BASE_GATE, runSucceededDiff, [], {
      ...BASE_SESSION,
      kind: "run",
    });
    expect(fromSucceeded.verifyState).toBe("unverified");
    expect(fromSucceeded.verifyLabel).toContain("Run succeeded");

    const fromBlocked = summarizeGateEvidence(BASE_GATE, null, [], BASE_SESSION, true);
    expect(fromBlocked.diffSummary).toContain("blocked by security guard");
  });

  it("surfaces unverified status explicitly when no diff or passing checkpoint exists", () => {
    const checkpoints: CraftCheckpointRecord[] = [];
    const summary = summarizeGateEvidence(BASE_GATE, null, checkpoints, BASE_SESSION);
    expect(summary.verifyState).toBe("unverified");
    expect(summary.verifyLabel).toContain("Unverified");
    expect(summary.diffSummary).toContain("Diff not loaded yet");
  });

  it("renders gate evidence with pill-danger on failed verification, sticky key badges, and controlled gate notes", async () => {
    const onResolveGate = vi.fn().mockResolvedValue(true);
    const onGateNoteChange = vi.fn();
    const keyMap = reconcileApprovalKeyMap(
      reconcileApprovalKeyMap(emptyApprovalKeyMap(), "sess-1", ["perm-1"], ["gate-1"]),
      "sess-1",
      [],
      ["gate-1"],
    );

    render(() => (
      <ThreadPane
        sessionId="sess-1"
        session={BASE_SESSION}
        events={[]}
        permissions={[BASE_PERM]}
        secretPrompts={[]}
        gates={[BASE_GATE]}
        checkpoints={[]}
        diff={{
          session_id: "sess-1",
          scope: "turn",
          base_commit: "abc123",
          verify_status: "failed",
          patch: "diff --git a/x.go b/x.go\n+x\n",
          excluded_base_drift_files: [],
          review_guide: [
            { file_path: "cmd/oap/main.go", added: 5, removed: 2, hunks: 1, category: "code" },
          ],
        }}
        approvalKeyMap={keyMap}
        gateNotes={{ "gate-1": "Verified with team" }}
        onGateNoteChange={onGateNoteChange}
        comments={[]}
        attachedCommentIds={[]}
        canMutate={true}
        busy={false}
        onToggleAttachedComment={vi.fn()}
        onSendTurn={vi.fn().mockResolvedValue(true)}
        onResolvePermission={vi.fn().mockResolvedValue(true)}
        onResolveSecret={vi.fn().mockResolvedValue(true)}
        onResolveGate={onResolveGate}
        onOpenHandoff={vi.fn()}
        hasNextApproval={false}
      />
    ));

    const evidence = screen.getByTestId("gate-evidence-gate-1");
    expect(evidence.textContent).toContain("cmd/oap/main.go");
    expect(evidence.textContent).toContain("Verification failed");
    expect(evidence.querySelector(".pill-danger")).not.toBeNull();
    expect(screen.getByTestId("gate-approve-key-gate-1").textContent).toBe("3");
    expect(screen.getByTestId("gate-reject-key-gate-1").textContent).toBe("4");

    const noteInput = screen.getByLabelText("Resolution note") as HTMLInputElement;
    expect(noteInput.value).toBe("Verified with team");
    await fireEvent.input(noteInput, { target: { value: "Updated note" } });
    expect(onGateNoteChange).toHaveBeenCalledWith("gate-1", "Updated note");
  });
});
