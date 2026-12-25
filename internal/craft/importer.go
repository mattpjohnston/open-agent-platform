package craft

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

// MaxImportFileBytes caps foreign transcript source files at 32 MiB.
const MaxImportFileBytes = 32 << 20

const (
	maxImportEntries      = 5000
	maxImportTouchedFiles = 512
)

var errImportEntryCapReached = errors.New("import entry cap reached")

// ImportRequest configures a strictly read-only foreign session import into host SQLite.
type ImportRequest struct {
	Format     string // "claude" | "codex" | "pi" | "agy"
	SourcePath string
	RepoDir    string
	Backstop   *security.SecretBackstop
	Canary     *security.Canary
	Now        func() time.Time
}

// ImportOutcome summarizes an imported foreign session persisted into local Craft storage.
type ImportOutcome struct {
	Session         domain.CraftSession `json:"session"`
	SourceFormat    string              `json:"source_format"`
	SourceSessionID string              `json:"source_session_id,omitempty"`
	EntriesImported int                 `json:"entries_imported"`
	TouchedFiles    []string            `json:"touched_files,omitempty"`
	RedactedCount   int                 `json:"redacted_count"`
}

type parsedForeignEntry struct {
	kind           domain.CraftEntryKind
	role           string
	text           string
	toolName       string
	toolCallID     string
	arguments      string
	sourceID       string
	sourceParentID string
	createdAt      time.Time
}

type parsedForeignSession struct {
	sourceSessionID string
	cwd             string
	model           string
	entries         []parsedForeignEntry
	touchedFiles    []string
}

func (p *parsedForeignSession) appendEntry(e parsedForeignEntry) bool {
	if len(p.entries) >= maxImportEntries {
		return false
	}
	p.entries = append(p.entries, e)
	return true
}

func (p *parsedForeignSession) addTouchedFile(raw string) {
	if len(p.touchedFiles) >= maxImportTouchedFiles {
		return
	}
	trimmed := strings.TrimSpace(raw)
	if trimmed != "" {
		p.touchedFiles = append(p.touchedFiles, trimmed)
	}
}

// ImportForeignSession reads a foreign Claude, Codex, Pi, or Agy transcript strictly
// read-only (rejecting symlinks, path traversal, and files >32 MiB), scrubs every field
// through Canary + SecretBackstop, persists a local CraftSession + entries atomically,
// and indexes searchable content into SQLite FTS5 + session_touched_files.
func ImportForeignSession(ctx context.Context, st store.Store, req ImportRequest) (ImportOutcome, error) {
	if st == nil {
		return ImportOutcome{}, security.InvalidInputError("session import requires initialized store")
	}
	format := strings.ToLower(strings.TrimSpace(req.Format))
	switch format {
	case "claude", "codex", "pi", "agy":
	default:
		return ImportOutcome{}, security.InvalidInputError("import --from must be claude, codex, pi, or agy")
	}

	backstop := req.Backstop
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}
	nowFn := req.Now
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	now := nowFn().UTC()

	raw, sourceBaseName, err := readImportSourceReadOnly(req.SourcePath)
	if err != nil {
		return ImportOutcome{}, err
	}
	if req.Canary != nil {
		if cerr := req.Canary.Scan(raw); cerr != nil {
			return ImportOutcome{}, cerr
		}
	}

	var parsed parsedForeignSession
	switch format {
	case "claude":
		parsed, err = parseClaudeTranscript(raw, now)
	case "codex":
		parsed, err = parseCodexTranscript(raw, now)
	case "pi":
		parsed, err = parsePiTranscript(raw, now)
	case "agy":
		parsed, err = parseAgyTranscript(raw, now)
	}
	if err != nil {
		return ImportOutcome{}, err
	}
	if len(parsed.entries) == 0 {
		return ImportOutcome{}, security.InvalidInputError("foreign transcript contained no importable entries")
	}

	redactedCount := 0
	scrub := func(s string) (string, error) {
		if req.Canary != nil {
			if cerr := req.Canary.Scan([]byte(s)); cerr != nil {
				return "", cerr
			}
		}
		clean, red, rerr := backstop.Redact(s)
		if rerr != nil {
			return "", rerr
		}
		if red {
			redactedCount++
		}
		if req.Canary != nil {
			if cerr := req.Canary.Scan([]byte(clean)); cerr != nil {
				return "", cerr
			}
		}
		return strings.ReplaceAll(clean, "\x00", ""), nil
	}

	rawCWD := strings.TrimSpace(parsed.cwd)
	if rawCWD != "" && !security.HasASCIIControlBytes(rawCWD) {
		if absCWD, aerr := filepath.Abs(rawCWD); aerr == nil {
			rawCWD = filepath.Clean(absCWD)
		}
	}

	explicitRepoDir := strings.TrimSpace(req.RepoDir)
	repoRoot := explicitRepoDir
	if repoRoot == "" {
		repoRoot = rawCWD
	}
	if repoRoot == "" {
		repoRoot = "."
	}
	if absRepo, aerr := filepath.Abs(repoRoot); aerr == nil {
		repoRoot = filepath.Clean(absRepo)
	}
	if explicitRepoDir == "" && rawCWD != "" && !security.HasASCIIControlBytes(rawCWD) {
		if info, serr := os.Stat(rawCWD); serr == nil && info.IsDir() {
			if top, gerr := isolatedGitOutput(ctx, "-C", rawCWD, "rev-parse", "--show-toplevel"); gerr == nil {
				top = strings.TrimSpace(top)
				if top != "" && !security.HasASCIIControlBytes(top) {
					if absTop, aerr := filepath.Abs(top); aerr == nil {
						repoRoot = filepath.Clean(absTop)
					} else {
						repoRoot = filepath.Clean(top)
					}
				}
			}
		}
	}
	if rawCWD != "" {
		rawCWD, err = scrub(rawCWD)
		if err != nil {
			return ImportOutcome{}, err
		}
	}
	repoRoot, err = scrub(repoRoot)
	if err != nil {
		return ImportOutcome{}, err
	}
	if repoRoot == "" || security.HasASCIIControlBytes(repoRoot) {
		return ImportOutcome{}, security.InvalidInputError("invalid repository root for imported session")
	}

	baseCommit := "imported"
	if sha, gerr := isolatedGitOutput(ctx, "-C", repoRoot, "rev-parse", "--verify", "HEAD^{commit}"); gerr == nil && sha != "" && !security.HasASCIIControlBytes(sha) {
		baseCommit = sha
	}

	cleanModel, err := scrub(strings.TrimSpace(parsed.model))
	if err != nil {
		return ImportOutcome{}, err
	}
	if security.HasASCIIControlBytes(cleanModel) {
		cleanModel = ""
	}
	cleanSourceSessID, err := scrub(strings.TrimSpace(parsed.sourceSessionID))
	if err != nil {
		return ImportOutcome{}, err
	}
	cleanSourceName, err := scrub(sourceBaseName)
	if err != nil {
		return ImportOutcome{}, err
	}

	sessionID, err := newCraftID("craft")
	if err != nil {
		return ImportOutcome{}, err
	}

	metaID, err := newCraftID("ent")
	if err != nil {
		return ImportOutcome{}, err
	}
	metaPayload, err := json.Marshal(map[string]any{
		"control_meta":      true,
		"imported_from":     format,
		"source_session_id": cleanSourceSessID,
		"source_file":       cleanSourceName,
		"imported_at":       now.Format(time.RFC3339Nano),
		"text":              fmt.Sprintf("Imported %s session (%s)", format, firstNonEmptyStr(cleanSourceSessID, cleanSourceName)),
	})
	if err != nil {
		return ImportOutcome{}, security.InvalidInputError("cannot encode import metadata entry")
	}
	if req.Canary != nil {
		if cerr := req.Canary.Scan(metaPayload); cerr != nil {
			return ImportOutcome{}, cerr
		}
	}
	if err := backstop.Check(metaPayload); err != nil {
		return ImportOutcome{}, err
	}

	// Scrub and construct all entries up front before persisting anything so a canary leak
	// or unredactable secret fails closed with zero partial rows written to SQLite.
	batch := make([]domain.CraftEntry, 0, len(parsed.entries)+1)
	batch = append(batch, domain.CraftEntry{
		ID:          metaID,
		SessionID:   sessionID,
		Kind:        domain.CraftEntryReview,
		PayloadJSON: string(metaPayload),
		CreatedAt:   now,
	})

	idMap := make(map[string]string, len(parsed.entries))
	lastEntryID := metaID
	for _, pe := range parsed.entries {
		if req.Canary != nil && pe.sourceParentID != "" {
			if cerr := req.Canary.Scan([]byte(pe.sourceParentID)); cerr != nil {
				return ImportOutcome{}, cerr
			}
		}
		roleClean, err := scrub(pe.role)
		if err != nil {
			return ImportOutcome{}, err
		}
		txt, err := scrubJSONOrString(pe.text, scrub, 0)
		if err != nil {
			return ImportOutcome{}, err
		}
		tName, err := scrub(pe.toolName)
		if err != nil {
			return ImportOutcome{}, err
		}
		tCallID, err := scrub(pe.toolCallID)
		if err != nil {
			return ImportOutcome{}, err
		}
		tArgs, err := scrubJSONOrString(pe.arguments, scrub, 0)
		if err != nil {
			return ImportOutcome{}, err
		}
		payloadObj := map[string]any{
			"role":          roleClean,
			"text":          txt,
			"imported_from": format,
		}
		if tName != "" {
			payloadObj["tool_name"] = tName
		}
		if tCallID != "" {
			payloadObj["tool_call_id"] = tCallID
		}
		if tArgs != "" {
			payloadObj["arguments"] = tArgs
		}
		if pe.sourceID != "" {
			sid, serr := scrub(pe.sourceID)
			if serr != nil {
				return ImportOutcome{}, serr
			}
			if sid != "" {
				payloadObj["source_entry_id"] = sid
			}
		}
		rawJSON, merr := json.Marshal(payloadObj)
		if merr != nil {
			return ImportOutcome{}, security.InvalidInputError("cannot encode imported entry payload")
		}
		if req.Canary != nil {
			if cerr := req.Canary.Scan(rawJSON); cerr != nil {
				return ImportOutcome{}, cerr
			}
		}
		if err := backstop.Check(rawJSON); err != nil {
			return ImportOutcome{}, err
		}
		eid, idErr := newCraftID("ent")
		if idErr != nil {
			return ImportOutcome{}, idErr
		}
		parentID := lastEntryID
		if pe.sourceParentID != "" {
			if mapped, ok := idMap[pe.sourceParentID]; ok {
				parentID = mapped
			}
		}
		ts := pe.createdAt
		if ts.IsZero() {
			ts = now
		}
		batch = append(batch, domain.CraftEntry{
			ID:          eid,
			SessionID:   sessionID,
			ParentID:    parentID,
			Kind:        pe.kind,
			PayloadJSON: string(rawJSON),
			CreatedAt:   ts,
		})
		lastEntryID = eid
		if pe.sourceID != "" {
			idMap[pe.sourceID] = eid
		}
	}

	// Normalize & scrub touched files relative to repoRoot.
	touchedFiles := make([]string, 0, len(parsed.touchedFiles))
	seenFiles := make(map[string]bool)
	for _, rawPath := range parsed.touchedFiles {
		cleanP, serr := scrub(strings.TrimSpace(rawPath))
		if serr != nil {
			return ImportOutcome{}, serr
		}
		rel := normalizeImportedFilePath(cleanP, repoRoot, rawCWD)
		if rel == "" {
			continue
		}
		safe, perr := domain.NewSafeRelPath(rel)
		if perr != nil {
			continue
		}
		sp := safe.String()
		if !seenFiles[sp] {
			seenFiles[sp] = true
			touchedFiles = append(touchedFiles, sp)
		}
	}
	sort.Strings(touchedFiles)

	sess := domain.CraftSession{
		ID:            sessionID,
		RepoRoot:      repoRoot,
		BaseCommit:    baseCommit,
		Mode:          domain.CraftTrustModeNativeLocal,
		Harness:       format,
		Model:         cleanModel,
		BillingSource: "imported:" + format,
		Status:        domain.CraftStatusCompleted,
		CreatedAt:     now,
		UpdatedAt:     now,
	}
	commitRef := ""
	if baseCommit != "imported" {
		commitRef = baseCommit
	}
	storedSess, _, err := st.CreateCraftSessionWithEntriesAtomic(ctx, sess, batch, nil, touchedFiles, commitRef)
	if err != nil {
		return ImportOutcome{}, err
	}

	return ImportOutcome{
		Session:         storedSess,
		SourceFormat:    format,
		SourceSessionID: cleanSourceSessID,
		EntriesImported: len(parsed.entries),
		TouchedFiles:    touchedFiles,
		RedactedCount:   redactedCount,
	}, nil
}

// readImportSourceReadOnly opens sourcePath strictly read-only via os.OpenRoot, rejecting
// traversal segments (".."), symlinks, non-regular files, and files exceeding 32 MiB.
func readImportSourceReadOnly(sourcePath string) ([]byte, string, error) {
	trimmed := strings.TrimSpace(sourcePath)
	if trimmed == "" || security.HasASCIIControlBytes(trimmed) {
		return nil, "", security.InvalidInputError("import source path must not be empty")
	}
	for _, seg := range strings.Split(strings.ReplaceAll(trimmed, "\\", "/"), "/") {
		if seg == ".." {
			return nil, "", security.PathDeniedError("import source path must not contain traversal segments")
		}
	}

	absPath, err := filepath.Abs(trimmed)
	if err != nil {
		return nil, "", security.PathDeniedError("cannot resolve import source path")
	}
	linfo, err := os.Lstat(absPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, "", security.InvalidInputError("import source file does not exist")
		}
		return nil, "", security.PathDeniedError("cannot inspect import source path")
	}
	if linfo.Mode()&os.ModeSymlink != 0 {
		return nil, "", security.SymlinkBlockedError("import source path must not be a symlink")
	}
	if !linfo.Mode().IsRegular() {
		return nil, "", security.PathDeniedError("import source path must be a regular file")
	}

	parentDir := filepath.Dir(absPath)
	baseName := filepath.Base(absPath)
	canonicalParent, err := filepath.EvalSymlinks(parentDir)
	if err != nil {
		return nil, "", security.PathDeniedError("cannot resolve import source directory")
	}
	root, err := os.OpenRoot(canonicalParent)
	if err != nil {
		return nil, "", security.SymlinkBlockedError("cannot open confined import source directory")
	}
	defer func() { _ = root.Close() }()

	rootInfo, err := root.Lstat(baseName)
	if err != nil {
		return nil, "", security.PathDeniedError("cannot stat confined import source file")
	}
	if rootInfo.Mode()&os.ModeSymlink != 0 {
		return nil, "", security.SymlinkBlockedError("import source file must not be a symlink")
	}
	if !rootInfo.Mode().IsRegular() {
		return nil, "", security.PathDeniedError("import source must be a regular file")
	}
	if rootInfo.Size() > MaxImportFileBytes {
		return nil, "", security.InvalidInputError("import source file exceeds 32 MiB size limit")
	}

	f, err := root.Open(baseName)
	if err != nil {
		return nil, "", security.PathDeniedError("cannot open import source file read-only")
	}
	defer func() { _ = f.Close() }()

	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() || !os.SameFile(rootInfo, fi) {
		return nil, "", security.SymlinkBlockedError("import source file changed during read-only open")
	}
	if fi.Size() > MaxImportFileBytes {
		return nil, "", security.InvalidInputError("import source file exceeds 32 MiB size limit")
	}

	data, err := io.ReadAll(io.LimitReader(f, MaxImportFileBytes+1))
	if err != nil {
		return nil, "", security.PathDeniedError("cannot read import source file")
	}
	if len(data) > MaxImportFileBytes {
		return nil, "", security.InvalidInputError("import source file exceeds 32 MiB size limit")
	}
	return data, baseName, nil
}

func scanJSONLLines(raw []byte, fn func(obj map[string]any) error) error {
	br := bufio.NewReaderSize(bytes.NewReader(raw), 1<<20)
	for {
		line, err := br.ReadBytes('\n')
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) > 0 {
			var obj map[string]any
			if jerr := json.Unmarshal(trimmed, &obj); jerr != nil {
				return security.InvalidInputError("malformed JSONL line in foreign session transcript")
			}
			if fnErr := fn(obj); fnErr != nil {
				if errors.Is(fnErr, errImportEntryCapReached) {
					return nil
				}
				return fnErr
			}
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return security.InvalidInputError("cannot scan foreign session transcript")
		}
	}
}

func parseTimestampField(obj map[string]any, fallback time.Time) time.Time {
	for _, k := range []string{"timestamp", "created_at", "ts", "time"} {
		if raw, ok := obj[k].(string); ok && strings.TrimSpace(raw) != "" {
			if t, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(raw)); err == nil {
				return t.UTC()
			}
			if t, err := time.Parse(time.RFC3339, strings.TrimSpace(raw)); err == nil {
				return t.UTC()
			}
		}
	}
	return fallback
}

func parseClaudeTranscript(raw []byte, fallbackTime time.Time) (parsedForeignSession, error) {
	var out parsedForeignSession
	err := scanJSONLLines(raw, func(obj map[string]any) error {
		if len(out.entries) >= maxImportEntries {
			return errImportEntryCapReached
		}
		if out.sourceSessionID == "" {
			out.sourceSessionID = firstNonEmptyStr(strField(obj, "sessionId"), strField(obj, "session_id"))
		}
		if out.cwd == "" {
			out.cwd = strField(obj, "cwd")
		}
		if out.model == "" {
			out.model = strField(obj, "model")
		}
		ts := parseTimestampField(obj, fallbackTime)
		typ := strings.ToLower(strings.TrimSpace(strField(obj, "type")))
		msgObj, _ := obj["message"].(map[string]any)
		if msgObj != nil && out.model == "" {
			out.model = strField(msgObj, "model")
		}

		switch typ {
		case "user":
			content := obj["content"]
			if msgObj != nil && msgObj["content"] != nil {
				content = msgObj["content"]
			}
			extractClaudeContentBlocks(content, "user", domain.CraftEntryUser, ts, &out)
		case "assistant":
			content := obj["content"]
			if msgObj != nil && msgObj["content"] != nil {
				content = msgObj["content"]
			}
			extractClaudeContentBlocks(content, "assistant", domain.CraftEntryAssistant, ts, &out)
		case "tool_use":
			name := strField(obj, "name")
			argsStr := encodeAnyJSON(obj["input"])
			collectFilePathsFromAny(obj["input"], &out)
			out.appendEntry(parsedForeignEntry{
				kind:       domain.CraftEntryToolCall,
				role:       "assistant",
				toolName:   name,
				toolCallID: strField(obj, "id"),
				arguments:  argsStr,
				text:       "tool_use " + name,
				createdAt:  ts,
			})
		case "tool_result":
			txt := extractAnyTextContent(obj["content"])
			out.appendEntry(parsedForeignEntry{
				kind:       domain.CraftEntryToolResult,
				role:       "tool_result",
				toolCallID: strField(obj, "tool_use_id"),
				text:       txt,
				createdAt:  ts,
			})
		}
		if len(out.entries) >= maxImportEntries {
			return errImportEntryCapReached
		}
		return nil
	})
	return out, err
}

func extractClaudeContentBlocks(content any, defaultRole string, defaultKind domain.CraftEntryKind, ts time.Time, out *parsedForeignSession) {
	switch c := content.(type) {
	case string:
		if trimmed := strings.TrimSpace(c); trimmed != "" {
			out.appendEntry(parsedForeignEntry{
				kind: defaultKind, role: defaultRole, text: trimmed, createdAt: ts,
			})
		}
	case []any:
		var textParts []string
		flushText := func() bool {
			if len(textParts) == 0 {
				return len(out.entries) < maxImportEntries
			}
			ok := out.appendEntry(parsedForeignEntry{
				kind: defaultKind, role: defaultRole, text: strings.Join(textParts, "\n"), createdAt: ts,
			})
			textParts = nil
			return ok
		}
		for _, item := range c {
			if len(out.entries) >= maxImportEntries {
				return
			}
			blk, ok := item.(map[string]any)
			if !ok {
				continue
			}
			bt := strings.ToLower(strings.TrimSpace(strField(blk, "type")))
			switch bt {
			case "text", "input_text", "output_text":
				if txt := strings.TrimSpace(strField(blk, "text")); txt != "" {
					textParts = append(textParts, txt)
				}
			case "tool_use":
				if !flushText() {
					return
				}
				name := strField(blk, "name")
				collectFilePathsFromAny(blk["input"], out)
				if !out.appendEntry(parsedForeignEntry{
					kind:       domain.CraftEntryToolCall,
					role:       "assistant",
					toolName:   name,
					toolCallID: strField(blk, "id"),
					arguments:  encodeAnyJSON(blk["input"]),
					text:       "tool_use " + name,
					createdAt:  ts,
				}) {
					return
				}
			case "tool_result":
				if !flushText() {
					return
				}
				if !out.appendEntry(parsedForeignEntry{
					kind:       domain.CraftEntryToolResult,
					role:       "tool_result",
					toolCallID: strField(blk, "tool_use_id"),
					text:       extractAnyTextContent(blk["content"]),
					createdAt:  ts,
				}) {
					return
				}
			}
		}
		flushText()
	}
}

func parseCodexTranscript(raw []byte, fallbackTime time.Time) (parsedForeignSession, error) {
	var out parsedForeignSession
	err := scanJSONLLines(raw, func(obj map[string]any) error {
		if len(out.entries) >= maxImportEntries {
			return errImportEntryCapReached
		}
		ts := parseTimestampField(obj, fallbackTime)
		typ := strings.ToLower(strings.TrimSpace(strField(obj, "type")))
		payload, _ := obj["payload"].(map[string]any)
		if payload == nil {
			payload = obj
		}

		switch typ {
		case "session_meta":
			if out.sourceSessionID == "" {
				out.sourceSessionID = strField(payload, "id")
			}
			if out.cwd == "" {
				out.cwd = strField(payload, "cwd")
			}
			if out.model == "" {
				out.model = strField(payload, "model")
			}
		case "response_item":
			subType := strings.ToLower(strings.TrimSpace(strField(payload, "type")))
			switch subType {
			case "message":
				rawRole := strings.ToLower(strings.TrimSpace(strField(payload, "role")))
				role := "assistant"
				kind := domain.CraftEntryAssistant
				if rawRole == "user" {
					role = "user"
					kind = domain.CraftEntryUser
				}
				if txt := extractAnyTextContent(payload["content"]); txt != "" {
					out.appendEntry(parsedForeignEntry{
						kind: kind, role: role, text: txt, createdAt: ts,
					})
				}
			case "function_call":
				name := strField(payload, "name")
				argsRaw := payload["arguments"]
				argsStr := encodeAnyJSON(argsRaw)
				if s, ok := argsRaw.(string); ok {
					argsStr = s
					var parsedArgs any
					if json.Unmarshal([]byte(s), &parsedArgs) == nil {
						collectFilePathsFromAny(parsedArgs, &out)
					}
				} else {
					collectFilePathsFromAny(argsRaw, &out)
				}
				out.appendEntry(parsedForeignEntry{
					kind:       domain.CraftEntryToolCall,
					role:       "assistant",
					toolName:   name,
					toolCallID: strField(payload, "call_id"),
					arguments:  argsStr,
					text:       "function_call " + name,
					createdAt:  ts,
				})
			case "function_call_output":
				out.appendEntry(parsedForeignEntry{
					kind:       domain.CraftEntryToolResult,
					role:       "tool_result",
					toolCallID: strField(payload, "call_id"),
					text:       extractAnyTextContent(payload["output"]),
					createdAt:  ts,
				})
			}
		case "event_msg":
			evType := strings.ToLower(strings.TrimSpace(strField(payload, "type")))
			msg := firstNonEmptyStr(strField(payload, "message"), strField(payload, "text"))
			if msg == "" {
				return nil
			}
			switch evType {
			case "user_message":
				out.appendEntry(parsedForeignEntry{kind: domain.CraftEntryUser, role: "user", text: msg, createdAt: ts})
			case "agent_message", "assistant_message":
				out.appendEntry(parsedForeignEntry{kind: domain.CraftEntryAssistant, role: "assistant", text: msg, createdAt: ts})
			}
		}
		if len(out.entries) >= maxImportEntries {
			return errImportEntryCapReached
		}
		return nil
	})
	return out, err
}

func parsePiTranscript(raw []byte, fallbackTime time.Time) (parsedForeignSession, error) {
	var out parsedForeignSession
	err := scanJSONLLines(raw, func(obj map[string]any) error {
		if len(out.entries) >= maxImportEntries {
			return errImportEntryCapReached
		}
		ts := parseTimestampField(obj, fallbackTime)
		typ := strings.ToLower(strings.TrimSpace(strField(obj, "type")))
		switch typ {
		case "session":
			if out.sourceSessionID == "" {
				out.sourceSessionID = strField(obj, "id")
			}
			if out.cwd == "" {
				out.cwd = strField(obj, "cwd")
			}
			if out.model == "" {
				out.model = strField(obj, "model")
			}
		case "message":
			nodeID := strField(obj, "id")
			parentID := firstNonEmptyStr(strField(obj, "parentId"), strField(obj, "parent_id"))
			msgObj, _ := obj["message"].(map[string]any)
			if msgObj == nil {
				msgObj = obj
			}
			if out.model == "" {
				out.model = strField(msgObj, "model")
			}
			role := strings.ToLower(strings.TrimSpace(strField(msgObj, "role")))
			content := msgObj["content"]
			switch role {
			case "user":
				if txt := extractAnyTextContent(content); txt != "" {
					out.appendEntry(parsedForeignEntry{
						kind: domain.CraftEntryUser, role: "user", text: txt,
						sourceID: nodeID, sourceParentID: parentID, createdAt: ts,
					})
				}
			case "toolresult", "tool_result":
				out.appendEntry(parsedForeignEntry{
					kind:       domain.CraftEntryToolResult,
					role:       "tool_result",
					toolName:   firstNonEmptyStr(strField(msgObj, "toolName"), strField(msgObj, "tool_name")),
					toolCallID: firstNonEmptyStr(strField(msgObj, "toolCallId"), strField(msgObj, "tool_call_id")),
					text:       extractAnyTextContent(content),
					sourceID:   nodeID, sourceParentID: parentID, createdAt: ts,
				})
			default:
				parsePiAssistantContent(content, nodeID, parentID, ts, &out)
			}
		}
		if len(out.entries) >= maxImportEntries {
			return errImportEntryCapReached
		}
		return nil
	})
	return out, err
}

func parsePiAssistantContent(content any, nodeID, parentID string, ts time.Time, out *parsedForeignSession) {
	switch c := content.(type) {
	case string:
		if trimmed := strings.TrimSpace(c); trimmed != "" {
			out.appendEntry(parsedForeignEntry{
				kind: domain.CraftEntryAssistant, role: "assistant", text: trimmed,
				sourceID: nodeID, sourceParentID: parentID, createdAt: ts,
			})
		}
	case []any:
		var textParts []string
		emittedFirst := false
		linkID := func() (string, string) {
			if !emittedFirst {
				emittedFirst = true
				return nodeID, parentID
			}
			return "", ""
		}
		for _, item := range c {
			if len(out.entries) >= maxImportEntries {
				return
			}
			blk, ok := item.(map[string]any)
			if !ok {
				continue
			}
			bt := strings.ToLower(strings.TrimSpace(strField(blk, "type")))
			switch bt {
			case "text":
				if txt := strings.TrimSpace(strField(blk, "text")); txt != "" {
					textParts = append(textParts, txt)
				}
			case "toolcall", "tool_call", "tool_use":
				if len(textParts) > 0 {
					sid, pid := linkID()
					if !out.appendEntry(parsedForeignEntry{
						kind: domain.CraftEntryAssistant, role: "assistant", text: strings.Join(textParts, "\n"),
						sourceID: sid, sourceParentID: pid, createdAt: ts,
					}) {
						return
					}
					textParts = nil
				}
				name := strField(blk, "name")
				rawArgs := blk["arguments"]
				if rawArgs == nil {
					rawArgs = blk["input"]
				}
				collectFilePathsFromAny(rawArgs, out)
				sid, pid := linkID()
				if !out.appendEntry(parsedForeignEntry{
					kind:       domain.CraftEntryToolCall,
					role:       "assistant",
					toolName:   name,
					toolCallID: strField(blk, "id"),
					arguments:  encodeAnyJSON(rawArgs),
					text:       "toolCall " + name,
					sourceID:   sid, sourceParentID: pid, createdAt: ts,
				}) {
					return
				}
			}
		}
		if len(textParts) > 0 {
			sid, pid := linkID()
			out.appendEntry(parsedForeignEntry{
				kind: domain.CraftEntryAssistant, role: "assistant", text: strings.Join(textParts, "\n"),
				sourceID: sid, sourceParentID: pid, createdAt: ts,
			})
		}
	}
}

func parseAgyTranscript(raw []byte, fallbackTime time.Time) (parsedForeignSession, error) {
	var out parsedForeignSession
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return out, nil
	}

	processObj := func(obj map[string]any) bool {
		if len(out.entries) >= maxImportEntries {
			return false
		}
		if out.sourceSessionID == "" {
			out.sourceSessionID = firstNonEmptyStr(strField(obj, "conversation_id"), strField(obj, "session_id"), strField(obj, "id"))
		}
		if out.cwd == "" {
			out.cwd = firstNonEmptyStr(strField(obj, "cwd"), strField(obj, "workspace"), strField(obj, "repo_root"))
		}
		if out.model == "" {
			out.model = strField(obj, "model")
		}
		ts := parseTimestampField(obj, fallbackTime)
		role := strings.ToLower(strings.TrimSpace(firstNonEmptyStr(strField(obj, "role"), strField(obj, "source"))))
		txt := firstNonEmptyStr(
			extractAnyTextContent(obj["content"]),
			strField(obj, "text"),
			extractAnyTextContent(obj["parts"]),
		)

		switch role {
		case "user", "human":
			if txt != "" && !out.appendEntry(parsedForeignEntry{kind: domain.CraftEntryUser, role: "user", text: txt, createdAt: ts}) {
				return false
			}
		case "tool", "tool_result":
			if txt != "" && !out.appendEntry(parsedForeignEntry{
				kind:       domain.CraftEntryToolResult,
				role:       "tool_result",
				toolName:   strField(obj, "tool_name"),
				toolCallID: strField(obj, "tool_call_id"),
				text:       txt,
				createdAt:  ts,
			}) {
				return false
			}
		case "assistant", "model", "agent":
			if txt != "" && !out.appendEntry(parsedForeignEntry{kind: domain.CraftEntryAssistant, role: "assistant", text: txt, createdAt: ts}) {
				return false
			}
		}

		if rawTCs, ok := obj["tool_calls"].([]any); ok {
			for _, item := range rawTCs {
				if len(out.entries) >= maxImportEntries {
					return false
				}
				tcObj, ok := item.(map[string]any)
				if !ok {
					continue
				}
				name := strField(tcObj, "name")
				args := tcObj["arguments"]
				if args == nil {
					args = tcObj["args"]
				}
				collectFilePathsFromAny(args, &out)
				if !out.appendEntry(parsedForeignEntry{
					kind:       domain.CraftEntryToolCall,
					role:       "assistant",
					toolName:   name,
					toolCallID: strField(tcObj, "id"),
					arguments:  encodeAnyJSON(args),
					text:       "tool_call " + name,
					createdAt:  ts,
				}) {
					return false
				}
			}
		}
		return len(out.entries) < maxImportEntries
	}

	// Stream top-level JSON array via json.NewDecoder so crafted arrays stop immediately at maxImportEntries.
	if trimmed[0] == '[' {
		dec := json.NewDecoder(bytes.NewReader(trimmed))
		tok, err := dec.Token()
		if err != nil || tok != json.Delim('[') {
			return out, security.InvalidInputError("malformed JSON array in agy transcript")
		}
		for dec.More() {
			if len(out.entries) >= maxImportEntries {
				break
			}
			var item map[string]any
			if err := dec.Decode(&item); err != nil {
				return out, security.InvalidInputError("malformed JSON array element in agy transcript")
			}
			if !processObj(item) {
				break
			}
		}
		return out, nil
	}

	var single map[string]any
	if err := json.Unmarshal(trimmed, &single); err == nil && single != nil {
		if out.sourceSessionID == "" {
			out.sourceSessionID = firstNonEmptyStr(strField(single, "conversation_id"), strField(single, "session_id"), strField(single, "id"))
		}
		if out.cwd == "" {
			out.cwd = firstNonEmptyStr(strField(single, "cwd"), strField(single, "workspace"), strField(single, "repo_root"))
		}
		if out.model == "" {
			out.model = strField(single, "model")
		}
		for _, listKey := range []string{"messages", "turns", "events"} {
			if arr, ok := single[listKey].([]any); ok {
				for _, el := range arr {
					if m, ok := el.(map[string]any); ok {
						if !processObj(m) {
							break
						}
					}
				}
				return out, nil
			}
		}
		processObj(single)
		return out, nil
	}

	err := scanJSONLLines(trimmed, func(obj map[string]any) error {
		if !processObj(obj) {
			return errImportEntryCapReached
		}
		return nil
	})
	return out, err
}

func strField(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	if s, ok := m[key].(string); ok {
		return strings.TrimSpace(s)
	}
	return ""
}

func encodeAnyJSON(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return strings.TrimSpace(s)
	}
	b, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return string(b)
}

func extractAnyTextContent(v any) string {
	switch val := v.(type) {
	case string:
		return strings.TrimSpace(val)
	case []any:
		var parts []string
		for _, item := range val {
			if s, ok := item.(string); ok && strings.TrimSpace(s) != "" {
				parts = append(parts, strings.TrimSpace(s))
				continue
			}
			if m, ok := item.(map[string]any); ok {
				if txt := firstNonEmptyStr(strField(m, "text"), strField(m, "content")); txt != "" {
					parts = append(parts, txt)
				}
			}
		}
		return strings.TrimSpace(strings.Join(parts, "\n"))
	case map[string]any:
		return firstNonEmptyStr(strField(val, "text"), strField(val, "content"))
	default:
		return ""
	}
}

func collectFilePathsFromAny(v any, out *parsedForeignSession) {
	m, ok := v.(map[string]any)
	if !ok {
		return
	}
	for _, k := range []string{"path", "file_path", "file", "target_file", "Path"} {
		if s, ok := m[k].(string); ok && strings.TrimSpace(s) != "" {
			out.addTouchedFile(s)
		}
	}
}

// scrubJSONOrString recursively decodes JSON objects/arrays (including JSON-encoded strings
// such as Codex function_call arguments) and runs scrub on every decoded key and string leaf
// BEFORE re-marshalling so JSON-escaped "\n<token>" and "\uXXXX" canaries never evade detection.
func scrubJSONOrString(raw string, scrub func(string) (string, error), depth int) (string, error) {
	if raw == "" {
		return "", nil
	}
	trimmed := strings.TrimSpace(raw)
	if depth < 6 && len(trimmed) >= 2 && (trimmed[0] == '{' || trimmed[0] == '[') && json.Valid([]byte(trimmed)) {
		dec := json.NewDecoder(strings.NewReader(trimmed))
		dec.UseNumber()
		var decoded any
		if err := dec.Decode(&decoded); err == nil {
			if err := dec.Decode(&struct{}{}); errors.Is(err, io.EOF) {
				switch decoded.(type) {
				case map[string]any, []any:
					cleanVal, changed, serr := scrubJSONValue(decoded, scrub, depth+1)
					if serr != nil {
						return "", serr
					}
					if !changed {
						return raw, nil
					}
					reencoded, merr := json.Marshal(cleanVal)
					if merr != nil {
						return "", security.InvalidInputError("cannot re-encode scrubbed imported JSON")
					}
					return string(reencoded), nil
				}
			}
		}
	}
	return scrub(raw)
}

const maxDeepScrubNodes = 4096

func scrubJSONValue(v any, scrub func(string) (string, error), depth int) (any, bool, error) {
	if depth > 16 {
		switch val := v.(type) {
		case string:
			// Scrub string leaves directly instead of marshalling so literal "\n<token>"
			// escapes are not double-escaped into "\\n<token>" past the boundary check.
			clean, serr := scrub(val)
			if serr != nil {
				return nil, false, serr
			}
			return clean, clean != val, nil
		case []any, map[string]any:
			// Walk nested containers iteratively and scrub keys/string leaves directly
			// so nested literal "\n<token>" strings are never double-escaped by json.Marshal.
			return scrubDeepContainerIterative(v, scrub)
		default:
			return v, false, nil
		}
	}
	switch val := v.(type) {
	case string:
		clean, err := scrubJSONOrString(val, scrub, depth)
		if err != nil {
			return nil, false, err
		}
		return clean, clean != val, nil
	case []any:
		changed := false
		out := make([]any, len(val))
		for i, item := range val {
			c, ch, err := scrubJSONValue(item, scrub, depth+1)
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
			ck, err := scrub(k)
			if err != nil {
				return nil, false, err
			}
			if ck != k {
				changed = true
			}
			cv, ch, err := scrubJSONValue(item, scrub, depth+1)
			if err != nil {
				return nil, false, err
			}
			out[ck] = cv
			if ch {
				changed = true
			}
		}
		return out, changed, nil
	default:
		return v, false, nil
	}
}

func scrubDeepContainerIterative(root any, scrub func(string) (string, error)) (any, bool, error) {
	type frame struct{ val any }
	stack := []frame{{val: root}}
	nodes := 0
	changed := false
	var leaves []string
	for len(stack) > 0 {
		cur := stack[len(stack)-1].val
		stack = stack[:len(stack)-1]
		nodes++
		if nodes > maxDeepScrubNodes {
			return nil, false, security.InvalidInputError("deeply nested imported JSON exceeds node limit")
		}
		switch node := cur.(type) {
		case string:
			clean, serr := scrub(node)
			if serr != nil {
				return nil, false, serr
			}
			if clean != node {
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
				ck, serr := scrub(k)
				if serr != nil {
					return nil, false, serr
				}
				if ck != k {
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

// resolveExistingPathSymlinks resolves symlinks on path, falling back to resolving
// its longest existing ancestor directory so non-existent leaf paths inside a
// symlinked checkout still map cleanly to the canonical repository root.
func resolveExistingPathSymlinks(path string) string {
	if path == "" {
		return ""
	}
	cleaned := filepath.Clean(path)
	if resolved, err := filepath.EvalSymlinks(cleaned); err == nil {
		return filepath.Clean(resolved)
	}
	var suffix []string
	cur := cleaned
	for {
		parent := filepath.Dir(cur)
		if parent == cur {
			return cleaned
		}
		suffix = append(suffix, filepath.Base(cur))
		if resolved, err := filepath.EvalSymlinks(parent); err == nil {
			parts := make([]string, 0, 1+len(suffix))
			parts = append(parts, filepath.Clean(resolved))
			for i := len(suffix) - 1; i >= 0; i-- {
				parts = append(parts, suffix[i])
			}
			return filepath.Clean(filepath.Join(parts...))
		}
		cur = parent
	}
}

func normalizeImportedFilePath(raw, repoRoot, rawCWD string) string {
	if raw == "" {
		return ""
	}
	cleaned := filepath.Clean(raw)
	canonRepo := resolveExistingPathSymlinks(repoRoot)
	canonCWD := resolveExistingPathSymlinks(rawCWD)
	if filepath.IsAbs(cleaned) && canonRepo != "" {
		canonAbs := resolveExistingPathSymlinks(cleaned)
		if rel, err := filepath.Rel(canonRepo, canonAbs); err == nil && !strings.HasPrefix(rel, "..") && rel != "." {
			return filepath.ToSlash(rel)
		}
		return ""
	}
	if canonCWD != "" && canonRepo != "" && canonCWD != canonRepo {
		if cwdRel, err := filepath.Rel(canonRepo, canonCWD); err == nil && cwdRel != "." && !strings.HasPrefix(cwdRel, "..") {
			fromCWD := filepath.Join(canonCWD, cleaned)
			if relFromCWD, rerr := filepath.Rel(canonRepo, fromCWD); rerr == nil && relFromCWD != "." && !strings.HasPrefix(relFromCWD, "..") {
				_, errCWD := os.Stat(fromCWD)
				_, errRoot := os.Stat(filepath.Join(canonRepo, cleaned))
				if errCWD == nil || errRoot != nil {
					return filepath.ToSlash(relFromCWD)
				}
			}
		}
	}
	return filepath.ToSlash(strings.TrimPrefix(cleaned, "./"))
}
