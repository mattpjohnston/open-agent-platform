import type { InteractionMode } from "../generated/protocol";

export type WorkflowId = "plan" | "implement" | "debug" | "verify" | "review" | "handoff";

export interface WorkflowDefinition {
  readonly id: WorkflowId;
  readonly label: string;
  readonly slashCommand: string;
  readonly mode: InteractionMode;
  readonly summary: string;
  readonly template: string;
  readonly opensHandoffModal?: boolean;
}

/**
 * Six explicit, operator-inspectable workflows. Selecting one always previews the exact
 * template and interaction mode before sending (never injects hidden prompt text).
 */
export const WORKFLOW_DEFINITIONS: readonly WorkflowDefinition[] = [
  {
    id: "plan",
    label: "Plan",
    slashCommand: "/plan",
    mode: "plan",
    summary: "Inspect files and propose a minimal, testable change plan before editing.",
    template:
      "Read the relevant files and propose a minimal plan with explicit acceptance checks, edge cases, and files to change. Do not edit files yet.\n\nGoal: ",
  },
  {
    id: "implement",
    label: "Implement",
    slashCommand: "/implement",
    mode: "build",
    summary: "Make the smallest complete code change with focused verification.",
    template:
      "Implement the smallest clean change that solves this task, matching existing repo patterns, and run the narrowest relevant tests.\n\nTask: ",
  },
  {
    id: "debug",
    label: "Debug",
    slashCommand: "/debug",
    mode: "build",
    summary: "Reproduce the failure, find its root cause, and fix it with a regression check.",
    template:
      "Reproduce this failure first, trace it to the root cause rather than patching symptoms, fix it cleanly, and add or run a regression check.\n\nFailure: ",
  },
  {
    id: "verify",
    label: "Verify",
    slashCommand: "/verify",
    mode: "build",
    summary: "Exercise the real entry point and failure paths; report exact command outputs.",
    template:
      "Verify the current change through its real entry point and relevant failure paths. Run the repo checks and report exact commands, results, and any remaining gaps.\n\nScope: ",
  },
  {
    id: "review",
    label: "Review",
    slashCommand: "/review",
    mode: "plan",
    summary: "Audit the diff for real user-facing bugs, security issues, and missing tests.",
    template:
      "Review the current diff for user-facing bugs, security issues, weakened checks, and missing regression tests. Cite exact file lines and do not edit files.\n\nFocus: ",
  },
  {
    id: "handoff",
    label: "Handoff",
    slashCommand: "/handoff",
    mode: "plan",
    summary: "Draft an editable cross-provider handoff brief with omitted context visible.",
    template: "",
    opensHandoffModal: true,
  },
];

export interface SlashMenuEntry {
  readonly id: string;
  readonly command: string;
  readonly label: string;
  readonly summary: string;
  readonly workflow?: WorkflowDefinition;
  readonly builtIn?: "copy" | "hotkeys";
}

const BUILT_IN_SLASH_ENTRIES: readonly SlashMenuEntry[] = [
  {
    id: "builtin-copy",
    command: "/copy",
    label: "Copy",
    summary: "Copy the last assistant reply to clipboard.",
    builtIn: "copy",
  },
  {
    id: "builtin-hotkeys",
    command: "/hotkeys",
    label: "Hotkeys",
    summary: "Show keyboard shortcuts.",
    builtIn: "hotkeys",
  },
];

export const ALL_SLASH_ENTRIES: readonly SlashMenuEntry[] = [
  ...WORKFLOW_DEFINITIONS.map((workflow): SlashMenuEntry => ({
    id: `wf-${workflow.id}`,
    command: workflow.slashCommand,
    label: workflow.label,
    summary: workflow.summary,
    workflow,
  })),
  ...BUILT_IN_SLASH_ENTRIES,
];

export function matchSlashEntries(text: string): readonly SlashMenuEntry[] {
  if (!text.startsWith("/") || /\s/.test(text)) {
    return [];
  }
  const query = text.toLowerCase();
  return ALL_SLASH_ENTRIES.filter((entry) => entry.command.startsWith(query));
}

export function findWorkflowById(id: WorkflowId): WorkflowDefinition | undefined {
  return WORKFLOW_DEFINITIONS.find((wf) => wf.id === id);
}
