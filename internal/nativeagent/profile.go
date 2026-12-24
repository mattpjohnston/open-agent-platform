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

// ResolveProfile selects frontier or assisted based on explicit profile override or model
// capability tier (implementing the capability-conditioned profile boundary).
func ResolveProfile(requested domain.NativeProfile, model string) domain.NativeProfile {
	switch requested {
	case domain.NativeProfileFrontier:
		return domain.NativeProfileFrontier
	case domain.NativeProfileAssisted:
		return domain.NativeProfileAssisted
	case "", domain.NativeProfileAuto:
		if isFrontierModel(model) {
			return domain.NativeProfileFrontier
		}
		return domain.NativeProfileAssisted
	default:
		return domain.NativeProfileAssisted
	}
}

func isFrontierModel(model string) bool {
	m := strings.ToLower(strings.TrimSpace(model))
	if m == "" {
		return false
	}
	// Strip optional provider prefix (e.g. "anthropic/claude-opus-4-6" or "openai/gpt-5.2").
	if idx := strings.LastIndexByte(m, '/'); idx >= 0 && idx+1 < len(m) {
		m = m[idx+1:]
	}
	// Tokenize on separators so e.g. "gemini" never false-matches the lower-tier token "mini".
	tokens := strings.FieldsFunc(m, func(r rune) bool {
		return r == '-' || r == '_' || r == '.' || r == ':'
	})
	lowerTierTokens := map[string]bool{
		"haiku": true, "mini": true, "nano": true, "flash": true, "lite": true,
		"small": true, "tiny": true, "micro": true,
		"7b": true, "8b": true, "9b": true, "12b": true, "14b": true, "24b": true, "32b": true,
		"llama": true, "qwen": true, "qwen2": true, "mistral": true, "gemma": true,
	}
	for _, tok := range tokens {
		if lowerTierTokens[tok] {
			return false
		}
	}
	if strings.HasPrefix(m, "claude-3") || strings.HasPrefix(m, "gpt-3.5") || strings.HasPrefix(m, "gpt-4o-mini") {
		return false
	}
	for _, frontierPrefix := range []string{
		"claude-opus-4", "claude-sonnet-4", "claude-opus-5", "claude-sonnet-5", "claude-4", "claude-5",
		"gpt-5", "gpt-6", "o3", "o4", "codex",
		"gemini-2.5-pro", "gemini-3",
	} {
		if strings.HasPrefix(m, frontierPrefix) {
			return true
		}
	}
	return false
}

// DefaultContextWindow returns the context window budget for a model/profile pair.
func DefaultContextWindow(profile domain.NativeProfile, model string) int {
	m := strings.ToLower(strings.TrimSpace(model))
	switch {
	case strings.Contains(m, "gemini-2.5"), strings.Contains(m, "gemini-3"):
		return 1_000_000
	case strings.Contains(m, "gpt-5"), strings.Contains(m, "gpt-6"):
		return 256_000
	case profile == domain.NativeProfileFrontier:
		return defaultFrontierContextWindow
	default:
		return defaultAssistedContextWindow
	}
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
1. read(path, offset?, limit?): Read numbered lines from files inside the workspace without modifying anything.
2. context_edit(ops): Append non-destructive omit/replace projection edits targeting earlier [entry_id=...] observations without mutating immutable host SQLite history.

Inspect the diff and code carefully. Report real defects on separate lines prefixed with 'FINDING: ', or reply with 'VERDICT: CLEAN' when zero defects remain.`

const assistedReadOnlyPrompt = `You are a read-only code review agent operating inside an isolated, credential-free workspace managed by Open Agent Platform (oap).

Tools:
1. read(path, offset?, limit?): Read numbered lines from files inside the workspace without modifying anything.

Inspect the diff and code carefully. Report real defects on separate lines prefixed with 'FINDING: ', or reply with 'VERDICT: CLEAN' when zero defects remain.`

// Purely descriptive ~220-word static frontier prompt (FreeHand x Pi synthesis).
const frontierBasePrompt = `You are a software engineering agent operating inside an isolated, credential-free workspace managed by Open Agent Platform (oap).

Environment and boundaries:
- The host owns inference credentials, git diff extraction, verification isolation, and immutable session logs. The container has no API keys and no external network access.
- All file modifications live inside the current working directory. Independent host verification runs after your turn completes.

Tools:
1. bash(command, timeout_s?): Run any POSIX shell command in the workspace. Choose timeout_s according to the workload (default 120s, bounded by host policy). Outputs larger than 32 KiB keep the head and tail inline and save the full log under /tmp/oap-out/<call_id>.log so you can inspect slices selectively.
2. context_edit(ops): Manage your active context window without altering immutable host audit logs. Pass ops entries of {"op": "omit"|"replace", "entry_id": "...", "summary": "..."} referencing earlier [entry_id=...] observations to drop noisy outputs or condense completed investigations into brief summaries.

Telemetry:
- Each observation ends with a single live meter line: [oap] turn N | ctx X/Y (Z% cached) | $cost | elapsed | diff +A/-D | verify: <status>.
- Use the meter to pace context size, cache hit rate, and verification status. Produce clean, minimal, verified changes and state concrete evidence when finished.`

// Concise static structural prompt for assisted profile (mid/lower-tier/open-weights models).
const assistedBasePrompt = `You are a software engineering agent working inside an isolated, credential-free workspace managed by Open Agent Platform (oap).

Environment:
- The workspace is confined to the repository working directory. Host verification runs offline after your turn completes.
- Never attempt to access paths outside the working directory or modify .git or .mcp.json files.

Tools:
1. read(path, offset?, limit?): Read numbered lines from a file inside the workspace.
2. write(path, content): Atomically create or replace a file inside the workspace.
3. apply_patch(patch): Apply a unified diff patch (--- a/path, +++ b/path, @@ hunks) atomically across one or more workspace files.
4. bash(command, timeout_s?): Run build, test, search, or inspection commands in the workspace (default timeout 120s, policy-capped; outputs over 32 KiB spill full logs to /tmp/oap-out/<call_id>.log).

Workflow:
- Inspect relevant files with read or bash before editing.
- Prefer surgical apply_patch edits for existing files and write for new files.
- Run targeted local checks via bash to confirm changes compile and pass tests.
- Monitor the trailing [oap] turn meter for context usage, diff size, and verification status. Older history auto-compacts cleanly near context capacity.`

const mcpBridgeNote = `Deferred MCP bridge:
- Host-allowlisted MCP tools are available on demand via shell commands so tool schemas do not bloat context:
  oap-mcp search <query>
  oap-mcp call <server> <tool> '<json-args>'`

// ToolDefsForProfile returns the deterministic static tool schema list for profile.
// frontier exposes exactly 2 tools (bash, context_edit); assisted exposes the 4 Pi-style
// tools (read, write, apply_patch, bash). In read-only review mode mutating tools are omitted.
func ToolDefsForProfile(profile domain.NativeProfile, readOnly bool) []ToolDef {
	bashTool := ToolDef{
		Name:        "bash",
		Description: "Execute a shell command in the isolated workspace with optional timeout_s (bounded by host policy). Large outputs (>32 KiB) keep head+tail inline and save full output to /tmp/oap-out/<call_id>.log.",
		InputSchema: map[string]any{
			"type": "object",
			"properties": map[string]any{
				"command": map[string]any{
					"type":        "string",
					"description": "POSIX shell command to execute in the workspace.",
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
		Description: "Read numbered lines from a file strictly inside the workspace.",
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

	applyPatchTool := ToolDef{
		Name:        "apply_patch",
		Description: "Apply a unified diff patch atomically across one or more files strictly inside the workspace.",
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

	switch profile {
	case domain.NativeProfileFrontier:
		if readOnly {
			return []ToolDef{readTool, contextEditTool}
		}
		return []ToolDef{bashTool, contextEditTool}
	case domain.NativeProfileAuto, domain.NativeProfileAssisted:
		if readOnly {
			return []ToolDef{readTool}
		}
		return []ToolDef{readTool, writeTool, applyPatchTool, bashTool}
	default:
		if readOnly {
			return []ToolDef{readTool}
		}
		return []ToolDef{readTool, writeTool, applyPatchTool, bashTool}
	}
}
