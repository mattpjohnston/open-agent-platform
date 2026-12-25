// Package nativeagent implements the Host-Brain / Sandbox-Hands Go-native reference
// coding harness (--harness native) with dual capability-aware profiles (frontier and
// assisted), direct host-side provider clients, immutable append-only context_edit
// projection, live cost/cache metering, and zero container Node/Python dependencies.
package nativeagent

import (
	"strings"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
)

const (
	defaultFrontierContextWindow = 200_000
	defaultAssistedContextWindow = 128_000
	defaultAssistedReserveTokens = 24_000
)

// ToolDef describes one deterministic tool schema sent in static sorted prefix order.
type ToolDef struct {
	Name        string         `json:"name"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"input_schema"`
}

// ResolveProfile selects frontier or assisted based on explicit profile override or the
// embedded declarative model capability catalog (with optional caller overrides).
func ResolveProfile(requested domain.NativeProfile, model string, overrides ...map[string]ModelCapabilities) domain.NativeProfile {
	switch requested {
	case domain.NativeProfileFrontier:
		return domain.NativeProfileFrontier
	case domain.NativeProfileAssisted:
		return domain.NativeProfileAssisted
	case "", domain.NativeProfileAuto:
		caps := LookupModelCapabilities(model, overrides...)
		if strings.EqualFold(strings.TrimSpace(caps.Tier), "frontier") {
			return domain.NativeProfileFrontier
		}
		return domain.NativeProfileAssisted
	default:
		return domain.NativeProfileAssisted
	}
}

// DefaultContextWindow returns the context window budget for a model/profile pair
// derived from the declarative model capability catalog.
func DefaultContextWindow(profile domain.NativeProfile, model string, overrides ...map[string]ModelCapabilities) int {
	caps := LookupModelCapabilities(model, overrides...)
	if caps.ContextWindow > 0 {
		return caps.ContextWindow
	}
	if profile == domain.NativeProfileFrontier {
		return defaultFrontierContextWindow
	}
	return defaultAssistedContextWindow
}

// BuildSystemPrompt returns a strictly static, append-only-safe system prompt whose top
// bytes never mutate mid-session so provider prompt caches stay hot across turns.
func BuildSystemPrompt(profile domain.NativeProfile, hasMCP, readOnly bool) string {
	var b strings.Builder
	switch {
	case readOnly && profile == domain.NativeProfileFrontier:
		b.WriteString(frontierReadOnlyPrompt)
	case readOnly:
		b.WriteString(assistedReadOnlyPrompt)
	case profile == domain.NativeProfileFrontier:
		b.WriteString(frontierBasePrompt)
	default:
		b.WriteString(assistedBasePrompt)
	}
	if hasMCP && !readOnly {
		b.WriteString("\n\n")
		b.WriteString(mcpBridgeNote)
	}
	return b.String()
}

const frontierReadOnlyPrompt = `You are a read-only code review agent operating inside an isolated, credential-free workspace managed by Open Agent Platform (oap).

Tools:
1. read(path, offset?, limit?): Read numbered lines and a 4-hex Hashline v2 tag [PATH#TAG] from files inside the workspace without modifying anything.
2. context_edit(ops): Append non-destructive omit/replace projection edits targeting earlier [entry_id=...] observations without mutating immutable host SQLite history.
3. view_image(path, caption?): Attach a workspace PNG/JPEG/WebP image at the conversation tail for visual inspection.
4. view_media(path, goal): Summarize a workspace image or media asset in an isolated host-side vision context.

Inspect the diff and code carefully. Report real defects on separate lines prefixed with 'FINDING: ', or reply with 'VERDICT: CLEAN' when zero defects remain.`

const assistedReadOnlyPrompt = `You are a read-only code review agent operating inside an isolated, credential-free workspace managed by Open Agent Platform (oap).

Tools:
1. read(path, offset?, limit?): Read numbered lines and a 4-hex Hashline v2 tag [PATH#TAG] from files inside the workspace without modifying anything.
2. view_image(path, caption?): Attach a workspace PNG/JPEG/WebP image at the conversation tail for visual inspection.
3. view_media(path, goal): Summarize a workspace image or media asset in an isolated host-side vision context.

Inspect the diff and code carefully. Report real defects on separate lines prefixed with 'FINDING: ', or reply with 'VERDICT: CLEAN' when zero defects remain.`

// Purely descriptive static frontier prompt (~230 words, cache-stable).
const frontierBasePrompt = `You are a software engineering agent operating inside an isolated, credential-free workspace managed by Open Agent Platform (oap).

Environment and boundaries:
- The host owns inference credentials, git diff extraction, verification isolation, and immutable session logs. The container has no API keys and no external network access.
- All file modifications live inside the current working directory. Independent host verification runs after your turn completes.

Tools:
1. bash(command, timeout_s?): Run bash commands (bash --noprofile --norc -c, falling back to sh -c) in the workspace. Choose timeout_s according to the workload (default 120s, bounded by host policy). For background jobs that should keep running, detach and redirect output so pipes close: nohup CMD > LOG 2>&1 &. Outputs over 32 KiB keep head+tail inline and save a head+tail bounded log under /tmp/oap-out/<call_id>.log.
2. context_edit(ops): Manage your active context window without altering immutable host audit logs. Pass ops entries of {"op": "omit"|"replace", "entry_id": "...", "summary": "..."} referencing earlier [entry_id=...] observations.
3. view_image(path, caption?): Attach a workspace PNG/JPEG/WebP image at the conversation tail (cache-preserving append_view).
4. view_media(path, goal): Distill a workspace image in a separate host-side vision context without bloating the main transcript.

Telemetry:
- Once per turn the harness appends a single live meter line: [oap] turn N | ctx X/Y (Z% cached) | $cost | elapsed | diff +A/-D | verify: <status>.
- Produce clean, minimal, verified changes and state concrete evidence when finished.`

// Concise static structural prompt for assisted profile (mid/lower-tier/open-weights models).
const assistedBasePrompt = `You are a software engineering agent working inside an isolated, credential-free workspace managed by Open Agent Platform (oap).

Environment:
- The workspace is confined to the repository working directory. Host verification runs offline after your turn completes.
- Never attempt to access paths outside the working directory or modify .git or .mcp.json files.

Tools:
1. read(path, offset?, limit?): Read numbered lines plus a 4-hex Hashline v2 file tag [PATH#TAG] from a workspace file.
2. write(path, content): Atomically create or replace a file inside the workspace.
3. edit(script | path+edits): Apply Hashline v2 edits ([PATH#TAG] with PUT N.=M:, PUT <N:, PUT >N:, CUT N.=M [@reg], PUT @reg, REM N.=M) OR multi-edit replacements (path + edits:[{old_text,new_text}]) with exact-to-fuzzy line-widening fallback and BOM/CRLF preservation.
4. apply_patch(patch): Apply a unified diff patch (--- a/path, +++ b/path, @@ hunks) atomically with offset/fuzzy fallback across workspace files.
5. bash(command, timeout_s?): Run build, test, or inspection commands (bash --noprofile --norc -c). Detach long-running jobs with: nohup CMD > LOG 2>&1 &.
6. view_image(path, caption?) / view_media(path, goal): Inspect or distill workspace PNG/JPEG/WebP images safely.

Workflow:
- Inspect relevant files with read first (recording the [PATH#TAG] and line numbers).
- Prefer surgical edit (Hashline v2 or multi-edit) or apply_patch for existing files and write for new files.
- Run targeted local checks via bash to confirm changes compile and pass tests.
- Monitor the trailing once-per-turn [oap] meter for context usage, diff size, and verification status.`

const mcpBridgeNote = `Deferred MCP bridge:
- Host-allowlisted MCP tools are available on demand via shell commands so tool schemas do not bloat context:
  oap-mcp search <query>
  oap-mcp call <server> <tool> '<json-args>'`

// ToolDefsForSession returns ToolDefsForProfile plus host-mediated cross-session memory
// tools (find_session, read_session) in deterministic static order when hasMemoryStore is true.
func ToolDefsForSession(profile domain.NativeProfile, readOnly, hasMemoryStore bool) []ToolDef {
	base := ToolDefsForProfile(profile, readOnly)
	if !hasMemoryStore {
		return base
	}
	out := make([]ToolDef, 0, len(base)+2)
	out = append(out, base...)
	out = append(out, MemoryToolDefs()...)
	return out
}

// ToolDefsForProfile returns the deterministic static tool schema list for profile.
// Frontier exposes [bash, context_edit, view_image, view_media]; assisted exposes
// [read, write, edit, apply_patch, bash, view_image, view_media]. Read-only omits mutations.
func ToolDefsForProfile(profile domain.NativeProfile, readOnly bool) []ToolDef {
	bashTool := ToolDef{
		Name:        "bash",
		Description: "Execute a bash command (bash --noprofile --norc -c; fallback sh -c) in the isolated workspace with optional timeout_s (bounded by host policy). For background jobs that should keep running, detach and close pipes: nohup CMD > LOG 2>&1 & then inspect LOG later. Outputs >32 KiB keep head+tail inline and save a bounded head+tail log to /tmp/oap-out/<call_id>.log.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"command": map[string]any{
					"type":        "string",
					"description": "Bash command to execute in the workspace. Detach background jobs with: nohup CMD > LOG 2>&1 &.",
				},
				"timeout_s": map[string]any{
					"type":        "integer",
					"description": "Optional command timeout in seconds (1..max_cmd_timeout, default 120).",
				},
			},
			"required": []string{"command"},
		},
	}

	contextEditTool := ToolDef{
		Name:        "context_edit",
		Description: "Append non-destructive omit/replace context edits targeting earlier [entry_id=...] entries for future turns without mutating immutable host SQLite history.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"ops": map[string]any{
					"type": "array",
					"items": map[string]any{
						"type": "object",
						"properties": map[string]any{
							"op": map[string]any{
								"type": "string",
								"enum": []string{"omit", "replace"},
							},
							"entry_id": map[string]any{
								"type":        "string",
								"description": "Target entry_id from an earlier observation.",
							},
							"summary": map[string]any{
								"type":        "string",
								"description": "Concise replacement summary when op is replace.",
							},
						},
						"required": []string{"op", "entry_id"},
					},
				},
			},
			"required": []string{"ops"},
		},
	}

	readTool := ToolDef{
		Name:        "read",
		Description: "Read numbered lines plus the 4-hex Hashline v2 tag [PATH#TAG] from a file strictly inside the workspace.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"path": map[string]any{
					"type":        "string",
					"description": "Workspace-relative file path.",
				},
				"offset": map[string]any{
					"type":        "integer",
					"description": "1-indexed start line (default 1).",
				},
				"limit": map[string]any{
					"type":        "integer",
					"description": "Maximum lines to read (default 200).",
				},
			},
			"required": []string{"path"},
		},
	}

	writeTool := ToolDef{
		Name:        "write",
		Description: "Atomically write full file contents to a path strictly inside the workspace.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"path": map[string]any{
					"type":        "string",
					"description": "Workspace-relative file path.",
				},
				"content": map[string]any{
					"type":        "string",
					"description": "Complete file contents to write.",
				},
			},
			"required": []string{"path", "content"},
		},
	}

	editTool := ToolDef{
		Name:        "edit",
		Description: "Edit workspace files using Hashline v2 script ([PATH#TAG] with PUT N.=M:, PUT <N:, PUT >N:, PUT >$:, CUT N.=M [@reg], PUT @reg, REM N.=M) OR multi-edit fallback (path + edits:[{old_text, new_text}]) with exact-to-fuzzy line-widening and BOM/CRLF preservation.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"script": map[string]any{
					"type":        "string",
					"description": "Hashline v2 edit script starting with [PATH#TAG] sections.",
				},
				"path": map[string]any{
					"type":        "string",
					"description": "Workspace-relative file path for multi-edit fallback mode.",
				},
				"edits": map[string]any{
					"type":        "array",
					"description": "List of {old_text, new_text} replacements for multi-edit fallback mode.",
					"items": map[string]any{
						"type": "object",
						"properties": map[string]any{
							"old_text": map[string]any{"type": "string"},
							"new_text": map[string]any{"type": "string"},
						},
						"required": []string{"old_text", "new_text"},
					},
				},
			},
		},
	}

	applyPatchTool := ToolDef{
		Name:        "apply_patch",
		Description: "Apply a unified diff patch atomically across one or more files strictly inside the workspace with offset and fuzzy fallback.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"patch": map[string]any{
					"type":        "string",
					"description": "Unified diff text (--- a/path, +++ b/path, @@ hunks).",
				},
			},
			"required": []string{"patch"},
		},
	}

	viewImageTool := ToolDef{
		Name:        "view_image",
		Description: "Attach a workdir-confined PNG, JPEG, or WebP image (verified by binary framing) at the conversation tail so you can inspect it on the next turn without busting the cached prefix.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"path": map[string]any{
					"type":        "string",
					"description": "Workspace-relative path to a PNG, JPEG, or WebP image.",
				},
				"caption": map[string]any{
					"type":        "string",
					"description": "Optional brief caption describing what is being inspected.",
				},
			},
			"required": []string{"path"},
		},
	}

	viewMediaTool := ToolDef{
		Name:        "view_media",
		Description: "Inspect a workdir-confined image or visual artifact in a separate host-side vision context and return a concise distilled answer for goal.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"path": map[string]any{
					"type":        "string",
					"description": "Workspace-relative path to a PNG, JPEG, or WebP image.",
				},
				"goal": map[string]any{
					"type":        "string",
					"description": "Specific visual question or detail to extract from the image.",
				},
			},
			"required": []string{"path", "goal"},
		},
	}

	switch profile {
	case domain.NativeProfileFrontier:
		if readOnly {
			return []ToolDef{readTool, contextEditTool, viewImageTool, viewMediaTool}
		}
		return []ToolDef{bashTool, contextEditTool, viewImageTool, viewMediaTool}
	case domain.NativeProfileAuto, domain.NativeProfileAssisted:
		if readOnly {
			return []ToolDef{readTool, viewImageTool, viewMediaTool}
		}
		return []ToolDef{readTool, writeTool, editTool, applyPatchTool, bashTool, viewImageTool, viewMediaTool}
	default:
		if readOnly {
			return []ToolDef{readTool, viewImageTool, viewMediaTool}
		}
		return []ToolDef{readTool, writeTool, editTool, applyPatchTool, bashTool, viewImageTool, viewMediaTool}
	}
}
