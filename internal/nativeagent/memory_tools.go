package nativeagent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"unicode"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/guidance"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

const (
	maxFindSessionBytes = 4096
	maxReadSessionBytes = 8192
	antiFirstHitNote    = "[anti-first-hit] Historical session memory may be stale or from an abandoned branch. Verify all symbols, paths, and invariants directly against the current working tree before acting."
)

// MemoryToolDefs returns the static host-mediated read-only cross-session memory tool
// schemas appended deterministically when a host SQLite store is attached.
func MemoryToolDefs() []ToolDef {
	return []ToolDef{
		{
			Name:        "find_session",
			Description: "Search prior Craft sessions in the current repository by keyword (FTS5) and/or touched file path (file-blame). Returns compact redacted session headers, timestamps, matched files, and short snippets — never full transcripts. Verify recalled facts against the current working tree.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"keyword": map[string]any{
						"type":        "string",
						"description": "Optional keyword query matched via FTS5 BM25 across redacted session history.",
					},
					"file_path": map[string]any{
						"type":        "string",
						"description": "Optional repository-relative file or directory path for file-blame lookup.",
					},
					"limit": map[string]any{
						"type":        "integer",
						"description": "Maximum sessions to return (1..10, default 5).",
					},
				},
			},
		},
		{
			Name:        "read_session",
			Description: "Inspect immutable raw entries of a prior Craft session in the same repository (including entries that were compacted or omitted via context_edit in the source session). Supports focused question filtering, entry sequence ranges, and output line ranges. Always verify findings against the current workspace.",
			InputSchema: map[string]any{
				"type": "object",
				"properties": map[string]any{
					"session_id": map[string]any{
						"type":        "string",
						"description": "Target Craft session identifier returned by find_session.",
					},
					"question": map[string]any{
						"type":        "string",
						"description": "Optional focused question to filter/highlight relevant historical entries.",
					},
					"start_seq": map[string]any{
						"type":        "integer",
						"description": "Optional minimum entry sequence number (inclusive).",
					},
					"end_seq": map[string]any{
						"type":        "integer",
						"description": "Optional maximum entry sequence number (inclusive).",
					},
					"start_line": map[string]any{
						"type":        "integer",
						"description": "Optional 1-indexed start line of rendered output.",
					},
					"end_line": map[string]any{
						"type":        "integer",
						"description": "Optional 1-indexed end line of rendered output.",
					},
				},
				"required": []string{"session_id"},
			},
		},
	}
}

func parsePinnedSkillsCSV(raw string) []string {
	if strings.TrimSpace(raw) == "" {
		return nil
	}
	var out []string
	seen := make(map[string]bool)
	for _, part := range strings.Split(raw, ",") {
		p := strings.TrimSpace(part)
		key := strings.ToLower(p)
		if p == "" || seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, p)
	}
	return out
}

func mergeUniqueStrings(lists ...[]string) []string {
	var out []string
	seen := make(map[string]bool)
	for _, list := range lists {
		for _, item := range list {
			trimmed := strings.TrimSpace(item)
			key := strings.ToLower(trimmed)
			if trimmed == "" || seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, trimmed)
		}
	}
	sort.Strings(out)
	return out
}

func (s *NativeSession) memoryRepoRoot() string {
	s.mu.Lock()
	r := strings.TrimSpace(s.memoryRepo)
	s.mu.Unlock()
	if r != "" {
		return r
	}
	return strings.TrimSpace(s.cfg.WorkDir)
}

func (s *NativeSession) refreshGuidanceTail(ctx context.Context) error {
	repoRoot := s.memoryRepoRoot()
	if repoRoot == "" {
		return nil
	}

	s.mu.Lock()
	pinnedBase := append([]string(nil), s.pinnedSkills...)
	hostAllowlist := append([]string(nil), s.allowedMCPServers...)
	hostAllowlistExplicit := s.allowedMCPExplicit
	mcpBroker := s.mcpBroker
	mcpUnenforceable := s.mcpUnenforceable
	userSkillsDir := s.userSkillsDir
	lastDigest := s.lastGuidanceDigest
	lastWarnDigest := s.lastGuidanceWarnDigest
	s.mu.Unlock()

	if !hostAllowlistExplicit && len(hostAllowlist) == 0 && mcpBroker != nil {
		hostAllowlist = mcpBroker.ServerNames()
	}

	if userSkillsDir == "" {
		userSkillsDir = s.harnessCfg.UserSkillsDir
	}

	pinned := pinnedBase
	if s.harnessCfg.Store != nil {
		if triage, found, err := s.harnessCfg.Store.GetSessionTriage(ctx, s.sessionID); err == nil && found {
			// Persisted cockpit triage state is authoritative once present so explicit
			// unpinning (pinned_skills: []) removes previously pinned skills cleanly.
			pinned = append([]string(nil), triage.PinnedSkills...)
		}
	}
	pinned = mergeUniqueStrings(pinned)
	touched := s.transcript.TouchedPaths()

	bundle, err := guidance.Load(guidance.LoadOptions{
		RepoRoot:      repoRoot,
		TouchedPaths:  touched,
		PinnedSkills:  pinned,
		UserSkillsDir: userSkillsDir,
		Backstop:      s.backstop,
		Canary:        s.canary,
	})
	if err != nil {
		if errors.Is(err, security.ErrCanaryLeak) ||
			errors.Is(err, security.ErrMCPDenied) ||
			errors.Is(err, security.ErrSymlinkEscape) ||
			errors.Is(err, security.ErrSecretDetected) ||
			errors.Is(err, security.ErrPathDenied) {
			if mcpBroker != nil {
				mcpBroker.SetSkillMCPAllowlist(nil, true)
			} else if mcpUnenforceable {
				s.mu.Lock()
				s.effectiveMCPServers = nil
				s.mu.Unlock()
				s.managed.Emit(domain.Event{
					Type:     "security.blocked",
					Summary:  "guidance security rejection cannot enforce MCP fail-closed without an in-process MCP broker",
					Metadata: map[string]string{"reason": "mcp_broker_unavailable"},
				})
			}
			return err
		}
		return nil
	}

	if mcpUnenforceable && mcpBroker == nil && (bundle.MCPFailClosed || bundle.HasExplicitMCPScope()) {
		s.mu.Lock()
		s.effectiveMCPServers = nil
		s.mu.Unlock()
		s.managed.Emit(domain.Event{
			Type:    "security.blocked",
			Summary: "cannot enforce skill mcp_servers narrowing without an in-process MCP broker on this SELinux proxy subprocess; disable MCP servers or remove skill mcp_servers restriction",
			Metadata: map[string]string{
				"reason":             "mcp_broker_unavailable",
				"mcp_fail_closed":    strconv.FormatBool(bundle.MCPFailClosed),
				"explicit_mcp_scope": strconv.FormatBool(bundle.HasExplicitMCPScope()),
			},
		})
		return security.MCPDeniedError("cannot enforce skill mcp_servers narrowing without an in-process MCP broker on this SELinux proxy subprocess; disable MCP servers or remove skill mcp_servers restriction")
	}

	effectiveMCP := guidance.FilterBundleMCPServers(hostAllowlist, bundle)
	// Always enforce computed effective allowlist on the live MCP broker so skill-scoped
	// narrowing (including empty mcp_servers: [] and malformed-skill fail-closed) denies
	// disallowed servers at call and search time.
	if mcpBroker != nil {
		mcpBroker.SetSkillMCPAllowlist(effectiveMCP, true)
	}
	tail := guidance.FormatGuidanceTail(bundle)

	var newWarnings []string
	if len(bundle.Warnings) > 0 {
		wsum := sha256.Sum256([]byte(strings.Join(bundle.Warnings, "\n")))
		wdig := hex.EncodeToString(wsum[:])
		if wdig != lastWarnDigest {
			newWarnings = append([]string(nil), bundle.Warnings...)
			s.mu.Lock()
			s.lastGuidanceWarnDigest = wdig
			s.mu.Unlock()
		}
	}
	for _, warn := range newWarnings {
		s.managed.Emit(domain.Event{
			Type:     "guidance.warning",
			Summary:  warn,
			Metadata: map[string]string{"warning": warn},
		})
	}

	hasActiveGuidance := s.transcript.HasActiveGuidanceNote()
	s.mu.Lock()
	s.effectiveMCPServers = effectiveMCP
	if tail == "" {
		s.mu.Unlock()
		return nil
	}
	sum := sha256.Sum256([]byte(tail))
	digest := hex.EncodeToString(sum[:])
	if digest == lastDigest && hasActiveGuidance {
		s.mu.Unlock()
		return nil
	}
	s.lastGuidanceDigest = digest
	s.mu.Unlock()

	if bundle.Redacted {
		s.managed.Emit(domain.Event{
			Type:    "security.redacted",
			Summary: "guidance or skill content redacted: secret pattern detected",
		})
	}
	// Inject strictly as a tail system note AFTER the immutable static systemPrompt prefix
	// so provider prompt caches stay warm across turns.
	s.transcript.AppendSystemNote(tail)
	skillNames := make([]string, 0, len(bundle.ActiveSkills))
	for _, sk := range bundle.ActiveSkills {
		skillNames = append(skillNames, sk.Name)
	}
	s.managed.Emit(domain.Event{
		Type:    "guidance.loaded",
		Summary: fmt.Sprintf("loaded %d guidance doc(s) and %d active skill(s)", len(bundle.Docs), len(bundle.ActiveSkills)),
		Metadata: map[string]string{
			"docs":          fmt.Sprintf("%d", len(bundle.Docs)),
			"active_skills": strings.Join(skillNames, ","),
			"mcp_servers":   strings.Join(effectiveMCP, ","),
		},
	})
	return nil
}

func (s *NativeSession) scrubMemoryToolOutput(raw string, maxBytes int) (string, error) {
	if s.canary != nil {
		if err := s.canary.Scan([]byte(raw)); err != nil {
			return "", err
		}
	}
	clean, redacted, err := s.backstop.Redact(raw)
	if err != nil {
		return "", err
	}
	if redacted {
		s.managed.Emit(domain.Event{
			Type:    "security.redacted",
			Summary: "cross-session memory tool output redacted: secret pattern detected",
		})
	}
	if s.canary != nil {
		if err := s.canary.Scan([]byte(clean)); err != nil {
			return "", err
		}
	}
	if len(clean) > maxBytes {
		clean = guidance.TruncateUTF8(clean, maxBytes-32) + "\n...[truncated to byte budget]"
	}
	return clean, nil
}

func (s *NativeSession) executeFindSession(ctx context.Context, rawArgs json.RawMessage) (string, bool, error) {
	if s.harnessCfg.Store == nil {
		return "find_session unavailable: host session store is not configured", true, nil
	}
	var params struct {
		Keyword  string `json:"keyword"`
		FilePath string `json:"file_path"`
		Limit    int    `json:"limit"`
	}
	if !decodeJSON(rawArgs, &params) {
		return "invalid find_session arguments", true, nil
	}
	kw := strings.TrimSpace(params.Keyword)
	fp := strings.TrimSpace(params.FilePath)
	if kw == "" && fp == "" {
		return "find_session requires keyword or file_path", true, nil
	}
	if err := s.checkOutboundText(kw + "\n" + fp); err != nil {
		msg, ferr := classifyToolErr("find_session input blocked", err)
		return msg, true, ferr
	}

	limit := params.Limit
	if limit <= 0 {
		limit = 5
	}
	if limit > 10 {
		limit = 10
	}

	hits, err := s.harnessCfg.Store.SearchSessionMemory(ctx, store.MemorySearchQuery{
		RepoRoot:         s.memoryRepoRoot(),
		Keyword:          kw,
		FilePath:         fp,
		ExcludeSessionID: s.sessionID,
		AllowCrossRepo:   s.harnessCfg.AllowCrossRepoMemory,
		Limit:            limit,
	})
	if err != nil {
		msg, ferr := classifyToolErr("find_session failed", err)
		return msg, true, ferr
	}

	if len(hits) == 0 {
		return "no matching prior sessions found in current repository.\n" + antiFirstHitNote, false, nil
	}

	var b strings.Builder
	_, _ = fmt.Fprintf(&b, "Found %d prior session(s) in current repository:\n", len(hits))
	for _, h := range hits {
		_, _ = fmt.Fprintf(&b, "- session_id=%s updated=%s harness=%s", h.SessionID, h.UpdatedAt.UTC().Format("2006-01-02T15:04:05Z"), h.Harness)
		if h.Model != "" {
			_, _ = fmt.Fprintf(&b, " model=%s", h.Model)
		}
		_, _ = fmt.Fprintf(&b, " status=%s match=%s\n", h.Status, h.MatchReason)
		if len(h.MatchedFiles) > 0 {
			_, _ = fmt.Fprintf(&b, "  files: %s\n", strings.Join(h.MatchedFiles, ", "))
		}
		if h.Snippet != "" {
			_, _ = fmt.Fprintf(&b, "  snippet: %s\n", strings.ReplaceAll(h.Snippet, "\n", " "))
		}
	}
	b.WriteString(antiFirstHitNote)

	clean, err := s.scrubMemoryToolOutput(b.String(), maxFindSessionBytes)
	if err != nil {
		return "", true, err
	}
	return clean, false, nil
}

func (s *NativeSession) executeReadSession(ctx context.Context, rawArgs json.RawMessage) (string, bool, error) {
	if s.harnessCfg.Store == nil {
		return "read_session unavailable: host session store is not configured", true, nil
	}
	var params struct {
		SessionID string `json:"session_id"`
		Question  string `json:"question"`
		StartSeq  int64  `json:"start_seq"`
		EndSeq    int64  `json:"end_seq"`
		StartLine int    `json:"start_line"`
		EndLine   int    `json:"end_line"`
	}
	if !decodeJSON(rawArgs, &params) || strings.TrimSpace(params.SessionID) == "" {
		return "invalid read_session arguments: session_id is required", true, nil
	}
	targetID := strings.TrimSpace(params.SessionID)
	question := strings.TrimSpace(params.Question)
	if err := s.checkOutboundText(targetID + "\n" + question); err != nil {
		msg, ferr := classifyToolErr("read_session input blocked", err)
		return msg, true, ferr
	}
	if !isValidMemorySessionID(targetID) {
		return "read_session rejected: invalid session_id", true, nil
	}

	sess, found, err := s.harnessCfg.Store.GetCraftSession(ctx, targetID)
	if err != nil {
		msg, ferr := classifyToolErr("read_session failed", err)
		return msg, true, ferr
	}
	if !found {
		return "read_session: target session not found", true, nil
	}
	if !s.harnessCfg.AllowCrossRepoMemory && sess.RepoRoot != s.memoryRepoRoot() {
		return "read_session denied: target session belongs to a different repository", true, nil
	}

	// Read ALL raw immutable entries (explicitly including entries omitted/replaced via
	// context_edit or compacted in the source session).
	rawEntries, err := s.harnessCfg.Store.ListCraftEntries(ctx, targetID)
	if err != nil {
		msg, ferr := classifyToolErr("read_session failed", err)
		return msg, true, ferr
	}

	editedOpByTarget := make(map[string]string)
	for _, e := range rawEntries {
		if e.Kind == domain.CraftEntryContextEdit && e.ContextEditTargetID != "" {
			var ed struct {
				Op string `json:"op"`
			}
			_ = json.Unmarshal([]byte(e.PayloadJSON), &ed)
			if ed.Op != "" {
				editedOpByTarget[e.ContextEditTargetID] = ed.Op
			}
		}
	}

	filtered := make([]domain.CraftEntry, 0, len(rawEntries))
	for _, e := range rawEntries {
		if params.StartSeq > 0 && e.Seq < params.StartSeq {
			continue
		}
		if params.EndSeq > 0 && e.Seq > params.EndSeq {
			continue
		}
		filtered = append(filtered, e)
	}

	if question != "" && len(filtered) > 0 {
		filtered = filterEntriesByQuestion(filtered, question)
	}

	var renderedLines []string
	renderedLines = append(renderedLines,
		fmt.Sprintf("session_id=%s harness=%s model=%s status=%s entries=%d/%d",
			sess.ID, sess.Harness, sess.Model, sess.Status, len(filtered), len(rawEntries)),
		antiFirstHitNote,
	)

	for _, e := range filtered {
		if s.canary != nil {
			if err := s.canary.Scan([]byte(e.PayloadJSON)); err != nil {
				return "", true, err
			}
		}
		note := ""
		if op, wasEdited := editedOpByTarget[e.ID]; wasEdited {
			note = fmt.Sprintf(" [source_context_edit=%s; raw preserved]", op)
		}
		text, cerr := summarizeRawCraftEntry(e, s.backstop, s.canary)
		if cerr != nil {
			return "", true, cerr
		}
		if text == "" {
			continue
		}
		header := fmt.Sprintf("#%d [%s %s]%s:", e.Seq, e.ID, e.Kind, note)
		renderedLines = append(renderedLines, header)
		for _, ln := range strings.Split(text, "\n") {
			renderedLines = append(renderedLines, "  "+ln)
		}
	}

	startLine := params.StartLine
	endLine := params.EndLine
	if startLine > 0 || endLine > 0 {
		if startLine < 1 {
			startLine = 1
		}
		if endLine <= 0 || endLine > len(renderedLines) {
			endLine = len(renderedLines)
		}
		if startLine > len(renderedLines) {
			renderedLines = []string{antiFirstHitNote, "(requested line range beyond output)"}
		} else {
			if endLine < startLine {
				endLine = startLine
			}
			sliced := make([]string, 0, endLine-startLine+2)
			sliced = append(sliced, antiFirstHitNote)
			for i := startLine - 1; i < endLine; i++ {
				if renderedLines[i] == antiFirstHitNote && i > 0 {
					continue
				}
				sliced = append(sliced, renderedLines[i])
			}
			renderedLines = sliced
		}
	}

	clean, err := s.scrubMemoryToolOutput(strings.Join(renderedLines, "\n"), maxReadSessionBytes)
	if err != nil {
		return "", true, err
	}
	return clean, false, nil
}

func isValidMemorySessionID(id string) bool {
	_, err := domain.NewCraftSessionID(id)
	return err == nil
}

func filterEntriesByQuestion(entries []domain.CraftEntry, question string) []domain.CraftEntry {
	tokens := extractQueryTokens(question)
	if len(tokens) == 0 {
		return entries
	}
	matchedIdx := make(map[int]bool)
	for i, e := range entries {
		low := strings.ToLower(e.PayloadJSON)
		for _, tok := range tokens {
			if strings.Contains(low, tok) {
				matchedIdx[i] = true
				if i > 0 {
					matchedIdx[i-1] = true
				}
				if i+1 < len(entries) {
					matchedIdx[i+1] = true
				}
				break
			}
		}
	}
	if len(matchedIdx) == 0 {
		return entries
	}
	out := make([]domain.CraftEntry, 0, len(matchedIdx))
	for i, e := range entries {
		if matchedIdx[i] {
			out = append(out, e)
		}
	}
	return out
}

func extractQueryTokens(raw string) []string {
	seen := make(map[string]bool)
	var out []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() == 0 {
			return
		}
		tok := strings.ToLower(cur.String())
		cur.Reset()
		if len(tok) < 3 || seen[tok] {
			return
		}
		seen[tok] = true
		out = append(out, tok)
	}
	for _, r := range raw {
		if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '_' {
			cur.WriteRune(r)
		} else {
			flush()
		}
	}
	flush()
	return out
}

const maxMemoryDeepScrubNodes = 4096

func scrubMemoryJSONValue(v any, backstop *security.SecretBackstop, canary *security.Canary, depth int) (any, bool, error) {
	if depth > 12 {
		switch val := v.(type) {
		case string:
			// Scrub string leaves directly instead of marshalling so literal "\n<token>"
			// escapes are not double-escaped into "\\n<token>" past the boundary check.
			clean, ch, err := scrubMemoryLeaf(val, backstop, canary)
			if err != nil {
				return nil, false, err
			}
			return clean, ch, nil
		case []any, map[string]any:
			// Walk nested containers iteratively and scrub keys/string leaves directly
			// so nested literal "\n<token>" strings are never double-escaped by json.Marshal.
			return scrubMemoryDeepContainer(v, backstop, canary)
		default:
			return v, false, nil
		}
	}
	switch val := v.(type) {
	case string:
		clean, ch, err := scrubMemoryJSONOrString(val, backstop, canary, depth)
		if err != nil {
			return nil, false, err
		}
		return clean, ch, nil
	case []any:
		changed := false
		out := make([]any, len(val))
		for i, item := range val {
			c, ch, err := scrubMemoryJSONValue(item, backstop, canary, depth+1)
			if err != nil {
				return nil, false, err
			}
			out[i] = c
			if ch {
				changed = true
			}
		}
		return out, changed, nil
	case map[string]any:
		changed := false
		out := make(map[string]any, len(val))
		for k, item := range val {
			ck, kch, err := scrubMemoryJSONOrString(k, backstop, canary, depth+1)
			if err != nil {
				return nil, false, err
			}
			cv, vch, err := scrubMemoryJSONValue(item, backstop, canary, depth+1)
			if err != nil {
				return nil, false, err
			}
			out[ck] = cv
			if kch || vch {
				changed = true
			}
		}
		return out, changed, nil
	default:
		return v, false, nil
	}
}

func scrubMemoryLeaf(val string, backstop *security.SecretBackstop, canary *security.Canary) (string, bool, error) {
	if canary != nil {
		if cerr := canary.Scan([]byte(val)); cerr != nil {
			return "", false, cerr
		}
	}
	clean, red, err := backstop.Redact(val)
	if err != nil {
		return "", false, err
	}
	if canary != nil {
		if cerr := canary.Scan([]byte(clean)); cerr != nil {
			return "", false, cerr
		}
	}
	return clean, red || clean != val, nil
}

func scrubMemoryDeepContainer(root any, backstop *security.SecretBackstop, canary *security.Canary) (any, bool, error) {
	type frame struct{ val any }
	stack := []frame{{val: root}}
	nodes := 0
	changed := false
	var leaves []string
	for len(stack) > 0 {
		cur := stack[len(stack)-1].val
		stack = stack[:len(stack)-1]
		nodes++
		if nodes > maxMemoryDeepScrubNodes {
			return nil, false, security.InvalidInputError("deeply nested memory JSON exceeds node limit")
		}
		switch node := cur.(type) {
		case string:
			clean, ch, err := scrubMemoryLeaf(node, backstop, canary)
			if err != nil {
				return nil, false, err
			}
			if ch {
				changed = true
			}
			if clean != "" {
				leaves = append(leaves, clean)
			}
		case []any:
			for i := len(node) - 1; i >= 0; i-- {
				stack = append(stack, frame{val: node[i]})
			}
		case map[string]any:
			for k, item := range node {
				ck, kch, err := scrubMemoryLeaf(k, backstop, canary)
				if err != nil {
					return nil, false, err
				}
				if kch {
					changed = true
				}
				if ck != "" {
					leaves = append(leaves, ck)
				}
				stack = append(stack, frame{val: item})
			}
		}
	}
	if !changed {
		return root, false, nil
	}
	return strings.Join(leaves, " "), true, nil
}

func scrubMemoryJSONOrString(raw string, backstop *security.SecretBackstop, canary *security.Canary, depth int) (string, bool, error) {
	if canary != nil {
		if err := canary.Scan([]byte(raw)); err != nil {
			return "", false, err
		}
	}
	trimmed := strings.TrimSpace(raw)
	if depth < 6 && len(trimmed) >= 2 && (trimmed[0] == '{' || trimmed[0] == '[') && json.Valid([]byte(trimmed)) {
		dec := json.NewDecoder(strings.NewReader(trimmed))
		dec.UseNumber()
		var decoded any
		if err := dec.Decode(&decoded); err == nil {
			if _, ok := decoded.(map[string]any); ok {
				cv, ch, serr := scrubMemoryJSONValue(decoded, backstop, canary, depth+1)
				if serr != nil {
					return "", false, serr
				}
				if !ch {
					return raw, false, nil
				}
				enc, merr := json.Marshal(cv)
				if merr != nil {
					return "", false, security.InvalidInputError("cannot re-encode scrubbed memory JSON")
				}
				return string(enc), true, nil
			}
			if _, ok := decoded.([]any); ok {
				cv, ch, serr := scrubMemoryJSONValue(decoded, backstop, canary, depth+1)
				if serr != nil {
					return "", false, serr
				}
				if !ch {
					return raw, false, nil
				}
				enc, merr := json.Marshal(cv)
				if merr != nil {
					return "", false, security.InvalidInputError("cannot re-encode scrubbed memory JSON")
				}
				return string(enc), true, nil
			}
		}
	}
	clean, red, err := backstop.Redact(raw)
	if err != nil {
		return "", false, err
	}
	if canary != nil {
		if cerr := canary.Scan([]byte(clean)); cerr != nil {
			return "", false, cerr
		}
	}
	return clean, red || clean != raw, nil
}

func summarizeRawCraftEntry(e domain.CraftEntry, backstop *security.SecretBackstop, canary *security.Canary) (string, error) {
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}
	var payload map[string]any
	if err := json.Unmarshal([]byte(e.PayloadJSON), &payload); err != nil || payload == nil {
		raw, _, serr := scrubMemoryJSONOrString(strings.TrimSpace(e.PayloadJSON), backstop, canary, 0)
		return raw, serr
	}
	var parts []string
	for _, key := range []string{"text", "goal", "draft_markdown", "summary", "output", "command", "reason"} {
		if v, ok := payload[key].(string); ok && strings.TrimSpace(v) != "" {
			clean, _, serr := scrubMemoryJSONOrString(strings.TrimSpace(v), backstop, canary, 0)
			if serr != nil {
				return "", serr
			}
			parts = append(parts, clean)
		}
	}
	if args, ok := payload["arguments"].(string); ok && strings.TrimSpace(args) != "" {
		cleanArgs, _, serr := scrubMemoryJSONOrString(strings.TrimSpace(args), backstop, canary, 0)
		if serr != nil {
			return "", serr
		}
		parts = append(parts, "args="+cleanArgs)
	}
	if len(parts) == 0 {
		if tn, ok := payload["tool_name"].(string); ok && tn != "" {
			cleanTN, _, serr := scrubMemoryJSONOrString(tn, backstop, canary, 0)
			if serr != nil {
				return "", serr
			}
			parts = append(parts, "tool="+cleanTN)
		}
	}
	if len(parts) == 0 {
		raw, _, serr := scrubMemoryJSONOrString(strings.TrimSpace(e.PayloadJSON), backstop, canary, 0)
		return raw, serr
	}
	joined := strings.Join(parts, "\n")
	if canary != nil {
		if err := canary.Scan([]byte(joined)); err != nil {
			return "", err
		}
	}
	if len(joined) > 1200 {
		joined = guidance.TruncateUTF8(joined, 1200) + "..."
	}
	return joined, nil
}
