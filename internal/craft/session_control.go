package craft

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/harness"
)

const (
	planModePermissionReason = "blocked: session is in Plan (read-only) mode"
	planModeSystemPreamble   = "[PLAN MODE — READ-ONLY] This session is in Plan (read-only) mode. Inspect the repository and produce a concrete plan only. Do NOT write, edit, create, or delete files, and do NOT run mutating shell commands; mutating tool permission requests will be automatically denied by the host."
)

// Tunable intervals for live Craft engine heartbeats and interrupt polling (overridden in tests).
var (
	craftEngineHeartbeatInterval = 5 * time.Second
	craftInterruptPollInterval   = 100 * time.Millisecond
)

type effectiveSessionControl struct {
	InteractionMode domain.InteractionMode
	Harness         string
	HarnessAlias    string
	Model           string
	ModelSet        bool
	Effort          string
	TrustMode       domain.CraftTrustMode
}

// resolveEffectiveSessionControl replays persisted Craft entries in chronological order to
// derive the effective cockpit-configured interaction mode, harness, model, and effort.
func resolveEffectiveSessionControl(entries []domain.CraftEntry, sess domain.CraftSession) effectiveSessionControl {
	out := effectiveSessionControl{
		InteractionMode: domain.InteractionModeBuild,
		Harness:         sess.Harness,
		Model:           sess.Model,
		TrustMode:       sess.Mode,
	}
	for _, entry := range entries {
		var payload map[string]any
		if err := json.Unmarshal([]byte(entry.PayloadJSON), &payload); err != nil || payload == nil {
			continue
		}
		isControlMeta, _ := payload["control_meta"].(bool)
		delivery, _ := payload["delivery"].(string)
		isAllowedControlEntry := (isControlMeta && entry.Kind == domain.CraftEntryReview) ||
			(entry.Kind == domain.CraftEntryUser && delivery == "initial") ||
			entry.Kind == domain.CraftEntryHandoff
		if !isAllowedControlEntry {
			continue
		}
		if rawMode, ok := payload["interaction_mode"].(string); ok {
			if parsed, err := domain.ParseInteractionMode(rawMode); err == nil {
				out.InteractionMode = parsed
			}
		}
		if rawEff, ok := payload["effort"].(string); ok {
			if parsed, err := domain.ParseEffortLevel(rawEff); err == nil {
				out.Effort = parsed
			}
		}
		if rawHarness, ok := payload["harness"].(string); ok {
			if norm := strings.ToLower(strings.TrimSpace(rawHarness)); norm != "" && domain.ValidCraftHarnessName(norm) {
				out.Harness = norm
			}
		}
		if rawAlias, ok := payload["harness_alias"].(string); ok {
			out.HarnessAlias = strings.TrimSpace(rawAlias)
		}
		if rawModel, ok := payload["model"].(string); ok {
			out.Model = strings.TrimSpace(rawModel)
			out.ModelSet = true
		}
	}
	return out
}

func prependPlanModeContext(mode domain.InteractionMode, prompt string) string {
	if mode != domain.InteractionModePlan {
		return prompt
	}
	if strings.Contains(prompt, planModeSystemPreamble) {
		return prompt
	}
	return planModeSystemPreamble + "\n\n" + prompt
}

func withEffortEnv(env []string, effort string) []string {
	trimmed := strings.TrimSpace(effort)
	if trimmed == "" {
		return env
	}
	for _, kv := range env {
		if strings.HasPrefix(kv, "OAP_EFFORT=") {
			return env
		}
	}
	out := make([]string, len(env), len(env)+1)
	copy(out, env)
	return append(out, "OAP_EFFORT="+trimmed)
}

func applyPlanModePermission(mode domain.InteractionMode, req harness.PermissionRequest) (bool, harness.PermissionDecision) {
	if mode != domain.InteractionModePlan {
		return false, harness.PermissionDecision{}
	}
	if isMutatingPermissionRequest(req) {
		return true, harness.PermissionDecision{
			Allow:  false,
			Reason: planModePermissionReason,
			Scope:  "deny",
		}
	}
	return false, harness.PermissionDecision{}
}

func isMutatingPermissionRequest(req harness.PermissionRequest) bool {
	tool := strings.ToLower(strings.TrimSpace(req.Tool))
	action := strings.ToLower(strings.TrimSpace(req.Action))
	cmd := strings.TrimSpace(req.Command)

	switch action {
	case "write", "edit", "delete", "remove", "create", "patch", "apply", "apply_patch", "mutate", "rename", "move", "chmod", "chown", "mkdir", "exec", "run":
		if isShellToolName(tool) && cmd != "" {
			return !isReadOnlyShellCommand(cmd)
		}
		return true
	}

	if isShellToolName(tool) {
		return !isReadOnlyShellCommand(cmd)
	}

	switch tool {
	case "read", "read_file", "readfile", "view", "view_file", "cat",
		"glob", "find", "find_files", "list", "list_dir", "listdir", "ls",
		"grep", "rg", "search", "ripgrep", "git_status", "git_diff", "git_log",
		"inspect", "stat", "tree", "web_search", "fetch", "webfetch":
		return false
	case "write", "write_file", "writefile", "edit", "edit_file", "editfile",
		"multi_edit", "str_replace", "replace", "apply_patch", "patch",
		"create_file", "delete_file", "remove_file", "move_file", "rename_file",
		"notebook_edit", "mkdir", "chmod", "chown":
		return true
	default:
		// Fail closed in Plan (read-only) mode for any unrecognized tool.
		return true
	}
}

func isShellToolName(tool string) bool {
	switch tool {
	case "bash", "sh", "zsh", "shell", "exec", "terminal", "command", "run_command", "cmd":
		return true
	default:
		return false
	}
}

func normalizeShellArg(arg string) string {
	return strings.NewReplacer(`"`, "", `'`, "", `\`, "").Replace(arg)
}

func isReadOnlyShellCommand(cmd string) bool {
	trimmed := strings.TrimSpace(cmd)
	if trimmed == "" {
		return false
	}
	// Reject redirections, pipes, chaining, command substitution, NUL, and multiline scripts.
	for _, forbidden := range []string{">", "<", ";", "&", "|", "`", "$(", "\n", "\r", "\x00"} {
		if strings.Contains(trimmed, forbidden) {
			return false
		}
	}
	fields := strings.Fields(trimmed)
	if len(fields) == 0 {
		return false
	}
	switch fields[0] {
	case "ls", "pwd", "cat", "head", "tail", "wc", "grep", "stat", "file":
		return true
	case "rg":
		for _, rawArg := range fields[1:] {
			arg := normalizeShellArg(rawArg)
			if arg == "--pre" || strings.HasPrefix(arg, "--pre=") ||
				arg == "--pre-glob" || strings.HasPrefix(arg, "--pre-glob=") {
				return false
			}
		}
		return true
	case "tree":
		for _, rawArg := range fields[1:] {
			arg := normalizeShellArg(rawArg)
			if arg == "-o" || arg == "--output" || strings.HasPrefix(arg, "--output=") {
				return false
			}
			if strings.HasPrefix(arg, "-") && !strings.HasPrefix(arg, "--") && strings.ContainsRune(arg[1:], 'o') {
				return false
			}
		}
		return true
	case "find":
		for _, rawArg := range fields[1:] {
			lower := strings.ToLower(normalizeShellArg(rawArg))
			if lower == "-delete" ||
				lower == "-exec" || lower == "-execdir" ||
				lower == "-ok" || lower == "-okdir" ||
				lower == "-fls" || strings.HasPrefix(lower, "-fls=") ||
				lower == "-fprint" || lower == "-fprint0" || lower == "-fprintf" ||
				strings.HasPrefix(lower, "-fprint") {
				return false
			}
		}
		return true
	case "git":
		if len(fields) < 2 {
			return false
		}
		subcmd := normalizeShellArg(fields[1])
		// Reject any global git flags before the subcommand (e.g. `git -c ...`, `git --exec-path=...`, `git --config-env=...`).
		if strings.HasPrefix(subcmd, "-") {
			return false
		}
		switch subcmd {
		case "status", "diff", "log", "show", "rev-parse", "rev-list", "ls-files", "describe":
			for _, rawArg := range fields[2:] {
				arg := normalizeShellArg(rawArg)
				if arg == "--output" || strings.HasPrefix(arg, "--output=") ||
					arg == "--ext-diff" || arg == "--textconv" ||
					arg == "-c" ||
					arg == "--config-env" || strings.HasPrefix(arg, "--config-env=") ||
					arg == "--exec-path" || strings.HasPrefix(arg, "--exec-path=") ||
					arg == "--git-dir" || strings.HasPrefix(arg, "--git-dir=") ||
					arg == "--work-tree" || strings.HasPrefix(arg, "--work-tree=") {
					return false
				}
			}
			return true
		case "branch":
			return isReadOnlyGitBranchArgs(fields[2:])
		default:
			return false
		}
	default:
		return false
	}
}

func isReadOnlyGitBranchArgs(args []string) bool {
	sawList := false
	expectOptCommitArg := false
	for _, rawArg := range args {
		tok := normalizeShellArg(rawArg)
		if tok == "" {
			return false
		}
		if expectOptCommitArg && !strings.HasPrefix(tok, "-") {
			expectOptCommitArg = false
			continue
		}
		expectOptCommitArg = false
		if strings.HasPrefix(tok, "-") {
			switch {
			case tok == "-l" || tok == "--list":
				sawList = true
			case tok == "-a" || tok == "--all" ||
				tok == "-r" || tok == "--remotes" ||
				tok == "--show-current" ||
				tok == "-v" || tok == "-vv" || tok == "--verbose" ||
				tok == "--no-color" || tok == "--color" || strings.HasPrefix(tok, "--color="):
				// Pure read-only standalone flags.
			case tok == "--merged" || tok == "--no-merged" ||
				tok == "--contains" || tok == "--no-contains" ||
				tok == "--points-at":
				expectOptCommitArg = true
			case strings.HasPrefix(tok, "--merged=") ||
				strings.HasPrefix(tok, "--no-merged=") ||
				strings.HasPrefix(tok, "--contains=") ||
				strings.HasPrefix(tok, "--no-contains=") ||
				strings.HasPrefix(tok, "--points-at=") ||
				strings.HasPrefix(tok, "--sort=") ||
				strings.HasPrefix(tok, "--format="):
				// Pure read-only value flags.
			default:
				// Fail closed on all mutation/unknown/attached flags (-d, -D, -dfoo, -m, -M, -c, -C, -f, --track, --edit-description, --set-upstream*, --unset-upstream, etc.).
				return false
			}
			continue
		}
		// Positional arguments are permitted ONLY as patterns when --list / -l is explicitly set.
		if !sawList {
			return false
		}
	}
	return true
}

type sessionControlWatcher struct {
	turnCtx     context.Context
	turnCancel  context.CancelFunc
	stopCh      chan struct{}
	stopOnce    sync.Once
	wg          sync.WaitGroup
	interrupted atomic.Bool
	cleanupFn   func()
}

func (w *sessionControlWatcher) TurnContext() context.Context {
	if w == nil {
		return context.Background()
	}
	return w.turnCtx
}

func (w *sessionControlWatcher) WasInterrupted() bool {
	return w != nil && w.interrupted.Load()
}

func (w *sessionControlWatcher) Stop() {
	if w == nil {
		return
	}
	w.stopOnce.Do(func() {
		close(w.stopCh)
		w.turnCancel()
		w.wg.Wait()
		if w.cleanupFn != nil {
			w.cleanupFn()
		}
	})
}

func (e *Engine) startSessionControl(
	parentCtx context.Context,
	sessMu *sync.Mutex,
	sess *domain.CraftSession,
	hookMu *sync.Mutex,
	handleRef *harness.CraftSessionHandle,
) *sessionControlWatcher {
	turnCtx, turnCancel := context.WithCancel(parentCtx)
	w := &sessionControlWatcher{
		turnCtx:    turnCtx,
		turnCancel: turnCancel,
		stopCh:     make(chan struct{}),
	}
	if e == nil || e.Store == nil {
		return w
	}

	sessMu.Lock()
	sessionID := sess.ID
	sessMu.Unlock()

	// Snapshot already-seen / already-acknowledged interrupt request IDs before publishing heartbeat.
	seenReqIDs := make(map[string]bool)
	if existing, err := e.Store.ListCraftEntries(parentCtx, sessionID); err == nil {
		for _, entry := range existing {
			if reqID, isReq, isAck := parseInterruptEntry(entry); isReq || isAck {
				seenReqIDs[reqID] = true
			}
		}
	}

	detachedCtx := context.WithoutCancel(parentCtx)
	_ = e.Store.RecordCraftEngineHeartbeat(parentCtx, sessionID, true, e.now())
	w.cleanupFn = func() {
		_ = e.Store.RecordCraftEngineHeartbeat(detachedCtx, sessionID, false, e.now())
	}

	hbInterval := craftEngineHeartbeatInterval
	if hbInterval <= 0 {
		hbInterval = 5 * time.Second
	}
	pollInterval := craftInterruptPollInterval
	if pollInterval <= 0 {
		pollInterval = 100 * time.Millisecond
	}

	w.wg.Add(1)
	go func() {
		defer w.wg.Done()
		hbTicker := time.NewTicker(hbInterval)
		defer hbTicker.Stop()
		pollTicker := time.NewTicker(pollInterval)
		defer pollTicker.Stop()

		for {
			select {
			case <-w.stopCh:
				return
			case <-parentCtx.Done():
				return
			case <-hbTicker.C:
				_ = e.Store.RecordCraftEngineHeartbeat(parentCtx, sessionID, true, e.now())
			case <-pollTicker.C:
				entries, err := e.Store.ListCraftEntries(parentCtx, sessionID)
				if err != nil {
					continue
				}
				acked := make(map[string]bool)
				var pendingReqID string
				for _, entry := range entries {
					reqID, isReq, isAck := parseInterruptEntry(entry)
					if isAck && reqID != "" {
						acked[reqID] = true
					}
					if isReq && reqID != "" && !seenReqIDs[reqID] {
						pendingReqID = reqID
					}
				}
				if pendingReqID == "" || acked[pendingReqID] {
					continue
				}
				seenReqIDs[pendingReqID] = true
				w.interrupted.Store(true)

				// Snapshot and interrupt the live handle before cancelling turnCtx so a
				// review or author RunTurn waking on turnCtx.Done() cannot swap *handleRef
				// back or close revSess before Interrupt() is delivered.
				hookMu.Lock()
				href := *handleRef
				hookMu.Unlock()
				if href != nil {
					intCtx, intCancel := context.WithTimeout(detachedCtx, 2*time.Second)
					_ = href.Interrupt(intCtx)
					intCancel()
				}
				w.turnCancel()

				_ = e.appendJSONEntry(detachedCtx, sessMu, sess, domain.CraftEntryReview, map[string]any{
					"control_meta":           true,
					"interrupt_acknowledged": true,
					"request_id":             pendingReqID,
					"acknowledged_at":        e.now().Format(time.RFC3339Nano),
					"status":                 "interrupted",
					"text":                   "Active turn interrupted by operator",
					"author":                 "craft-engine",
				})
				return
			}
		}
	}()

	return w
}

func parseInterruptEntry(entry domain.CraftEntry) (requestID string, isRequest, isAck bool) {
	if entry.PayloadJSON == "" {
		return "", false, false
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(entry.PayloadJSON), &payload); err != nil || payload == nil {
		return "", false, false
	}
	reqID, _ := payload["request_id"].(string)
	reqID = strings.TrimSpace(reqID)
	if reqID == "" {
		reqID = entry.ID
	}
	if v, ok := payload["interrupt_request"].(bool); ok && v {
		return reqID, true, false
	}
	if v, ok := payload["interrupt_acknowledged"].(bool); ok && v {
		return reqID, false, true
	}
	return "", false, false
}
