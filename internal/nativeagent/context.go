package nativeagent

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/harness"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

const (
	maxImageAttachmentBytes = 4 << 20
	assistedTailKeepEntries = 6
)

// ReasoningBlock carries an opaque provider-specific encrypted or signed reasoning blob.
// Foreign blocks are automatically stripped on mid-session /model or provider switches.
type ReasoningBlock struct {
	Type      string `json:"type"`
	Text      string `json:"text,omitempty"`
	Signature string `json:"signature,omitempty"`
	Encrypted string `json:"encrypted_content,omitempty"`
}

// ImageAttachment carries a validated image appended strictly at the conversation tail
// (append_view) so earlier cached prompt prefixes remain intact.
type ImageAttachment struct {
	MediaType  string `json:"media_type"`
	DataBase64 string `json:"data_base64"`
	Caption    string `json:"caption,omitempty"`
}

// ToolCall represents one model-requested tool invocation.
type ToolCall struct {
	ID        string          `json:"id"`
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

// TranscriptEntry is one immutable host-owned node in the native agent transcript.
// Raw entries are strictly append-only and never mutated or deleted by context_edit
// or assisted auto-compaction.
type TranscriptEntry struct {
	ID              string            `json:"id"`
	Role            string            `json:"role"` // "user" | "assistant" | "tool_result"
	Text            string            `json:"text,omitempty"`
	ToolCalls       []ToolCall        `json:"tool_calls,omitempty"`
	ToolCallID      string            `json:"tool_call_id,omitempty"`
	ToolName        string            `json:"tool_name,omitempty"`
	IsToolError     bool              `json:"is_tool_error,omitempty"`
	Images          []ImageAttachment `json:"images,omitempty"`
	ProviderOrigin  string            `json:"provider_origin,omitempty"`
	ModelOrigin     string            `json:"model_origin,omitempty"`
	ReasoningBlocks []ReasoningBlock  `json:"reasoning_blocks,omitempty"`
	Pinned          bool              `json:"pinned,omitempty"`
	CreatedAt       time.Time         `json:"created_at"`
}

// ContextEditRecord records one append-only projection edit over an earlier raw entry.
type ContextEditRecord struct {
	EditID    string `json:"edit_id"`
	TargetID  string `json:"target_id"`
	Op        string `json:"op"` // "omit" | "replace"
	Summary   string `json:"summary,omitempty"`
	CreatedAt time.Time
	persisted bool
}

// ContextEditSnapshot marks the edit overlay watermark before a batch so invalid API
// responses can roll back projection edits cleanly without altering raw history.
type ContextEditSnapshot struct {
	editCount int
}

// CompactionResult summarizes an assisted-profile threshold auto-compaction pass.
type CompactionResult struct {
	Applied          bool
	CompactedEntries int
	TokensBefore     int
	TokensAfter      int
	SummaryEntryID   string
}

// ProjectionResult holds the projected message stream ready for provider dispatch.
type ProjectionResult struct {
	Messages               []TranscriptEntry
	EstimatedTokens        int
	ReasoningBlocksDropped int
	OmittedEntries         int
	ReplacedEntries        int
}

// Transcript manages immutable host-owned history, append-only context_edit overlays
// with rollback snapshots, tail image attachments, assisted compaction, and cross-model
// foreign reasoning stripping.
type Transcript struct {
	mu           sync.Mutex
	sessionID    string
	recorder     harness.ContextEditRecorder
	backstop     *security.SecretBackstop
	canary       *security.Canary
	seq          int
	raw          []TranscriptEntry
	edits        []ContextEditRecord
	compactedUp  int
	compactText  string
	compactEntry string
}

// NewTranscript initializes an empty immutable Transcript optionally synced to host SQLite.
func NewTranscript(sessionID string, recorder harness.ContextEditRecorder, backstop *security.SecretBackstop, canary *security.Canary) *Transcript {
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}
	return &Transcript{sessionID: sessionID, recorder: recorder, backstop: backstop, canary: canary}
}

func (t *Transcript) nextLocalID(prefix string) string {
	t.seq++
	return fmt.Sprintf("%s-%04d", prefix, t.seq)
}

// Append persists an immutable raw entry (to host SQLite via recorder when attached).
func (t *Transcript) Append(ctx context.Context, kind domain.CraftEntryKind, entry TranscriptEntry) (TranscriptEntry, error) {
	if entry.CreatedAt.IsZero() {
		entry.CreatedAt = time.Now().UTC()
	}
	payloadObj := map[string]any{"role": entry.Role, "text": entry.Text}
	if entry.ToolCallID != "" {
		payloadObj["tool_call_id"] = entry.ToolCallID
		payloadObj["tool_name"] = entry.ToolName
	}
	if len(entry.ToolCalls) > 0 {
		payloadObj["tool_calls"] = entry.ToolCalls
	}
	if len(entry.Images) > 0 {
		payloadObj["images_count"] = len(entry.Images)
	}
	rawJSON, err := json.Marshal(payloadObj)
	if err != nil {
		return TranscriptEntry{}, security.InvalidInputError("cannot encode native transcript entry")
	}
	if t.canary != nil {
		if cerr := t.canary.Scan(rawJSON); cerr != nil {
			return TranscriptEntry{}, cerr
		}
	}
	if t.backstop.HasSecret(rawJSON) {
		rawJSON = []byte(`{"redacted":true}`)
	}

	var assignedID string
	if t.recorder != nil {
		rid, rerr := t.recorder.RecordEntry(ctx, t.sessionID, kind, string(rawJSON))
		if rerr != nil {
			return TranscriptEntry{}, rerr
		}
		assignedID = rid
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	if assignedID == "" {
		assignedID = t.nextLocalID("ent")
	}
	entry.ID = assignedID
	t.raw = append(t.raw, cloneTranscriptEntry(entry))
	return entry, nil
}

// AppendImageView validates and appends an image strictly at the conversation tail
// so earlier cached prompt prefix bytes never shift.
func (t *Transcript) AppendImageView(ctx context.Context, mediaType string, rawBytes []byte, caption string) (TranscriptEntry, error) {
	mt := strings.ToLower(strings.TrimSpace(mediaType))
	switch mt {
	case "image/png", "image/jpeg", "image/webp":
	default:
		return TranscriptEntry{}, security.InvalidInputError("append_view supports only image/png, image/jpeg, or image/webp")
	}
	if len(rawBytes) == 0 || len(rawBytes) > maxImageAttachmentBytes {
		return TranscriptEntry{}, security.InvalidInputError("append_view image payload is empty or exceeds 4 MiB limit")
	}
	if t.canary != nil {
		if err := t.canary.Scan([]byte(caption)); err != nil {
			return TranscriptEntry{}, err
		}
		if err := t.canary.Scan(rawBytes); err != nil {
			return TranscriptEntry{}, err
		}
	}
	if err := t.backstop.Check([]byte(caption)); err != nil {
		return TranscriptEntry{}, err
	}
	label := strings.TrimSpace(caption)
	if label == "" {
		label = "Attached visual observation (append_view)"
	}
	return t.Append(ctx, domain.CraftEntryUser, TranscriptEntry{
		Role:      "user",
		Text:      label,
		Images:    []ImageAttachment{{MediaType: mt, DataBase64: base64.StdEncoding.EncodeToString(rawBytes), Caption: label}},
		CreatedAt: time.Now().UTC(),
	})
}

// SnapshotContextEdits captures the active context_edit overlay length for rollback.
func (t *Transcript) SnapshotContextEdits() ContextEditSnapshot {
	t.mu.Lock()
	defer t.mu.Unlock()
	return ContextEditSnapshot{editCount: len(t.edits)}
}

// RollbackContextEdits restores the active projection overlay without touching raw entries.
func (t *Transcript) RollbackContextEdits(snap ContextEditSnapshot) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if snap.editCount >= 0 && snap.editCount <= len(t.edits) {
		t.edits = t.edits[:snap.editCount]
	}
}

// RehydrateFromBranch restores projected branch entries from host SQLite when resuming
// a persistent native Craft session across process restarts, preserving prior context_edit
// projections and guaranteeing valid assistant tool_use / tool_result pairing.
func (t *Transcript) RehydrateFromBranch(branch []domain.CraftEntry) {
	if len(branch) == 0 {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	rehydrated := make([]TranscriptEntry, 0, len(branch))
	for _, ce := range branch {
		var p struct {
			Role       string     `json:"role"`
			Text       string     `json:"text"`
			ToolCallID string     `json:"tool_call_id"`
			ToolName   string     `json:"tool_name"`
			ToolCalls  []ToolCall `json:"tool_calls"`
			Command    string     `json:"command"`
			Output     string     `json:"output"`
			Goal       string     `json:"goal"`
			Summary    string     `json:"summary"`
		}
		_ = json.Unmarshal([]byte(ce.PayloadJSON), &p)

		switch ce.Kind {
		case domain.CraftEntryUser:
			txt := firstNonEmpty(p.Text, ce.PayloadJSON)
			rehydrated = append(rehydrated, TranscriptEntry{ID: ce.ID, Role: "user", Text: txt, Pinned: len(rehydrated) == 0, CreatedAt: ce.CreatedAt})
		case domain.CraftEntryAssistant:
			rehydrated = append(rehydrated, TranscriptEntry{ID: ce.ID, Role: "assistant", Text: p.Text, ToolCalls: p.ToolCalls, CreatedAt: ce.CreatedAt})
		case domain.CraftEntryToolResult:
			txt := firstNonEmpty(p.Text, p.Summary)
			rehydrated = append(rehydrated, TranscriptEntry{ID: ce.ID, Role: "tool_result", ToolCallID: p.ToolCallID, ToolName: p.ToolName, Text: txt, CreatedAt: ce.CreatedAt})
		case domain.CraftEntryHandoff:
			txt := firstNonEmpty(p.Goal, ce.PayloadJSON)
			rehydrated = append(rehydrated, TranscriptEntry{ID: ce.ID, Role: "user", Text: "[handoff] " + txt, Pinned: len(rehydrated) == 0, CreatedAt: ce.CreatedAt})
		case domain.CraftEntryVerify:
			txt := firstNonEmpty(p.Output, p.Summary)
			if txt != "" {
				rehydrated = append(rehydrated, TranscriptEntry{ID: ce.ID, Role: "user", Text: "[verify] " + txt, CreatedAt: ce.CreatedAt})
			}
		case domain.CraftEntryToolCall, domain.CraftEntryReview, domain.CraftEntryContextEdit, domain.CraftEntryHookBlock, domain.CraftEntryCheckpoint:
			// Already projected or metadata-only on branch load.
		}
	}

	// Repair tool_use / tool_result pairing across persisted context_edit omissions/replacements
	// so providers never reject resumed branches with orphaned tool_use or tool_result blocks.
	var pendingCalls []ToolCall
	matched := make(map[string]bool)
	flushPending := func(at time.Time) {
		for _, tc := range pendingCalls {
			if !matched[tc.ID] {
				t.raw = append(t.raw, TranscriptEntry{
					ID: t.nextLocalID("omitted"), Role: "tool_result",
					ToolCallID: tc.ID, ToolName: tc.Name, Text: "[omitted entry]", CreatedAt: at,
				})
			}
		}
		pendingCalls = nil
		clear(matched)
	}

	for _, e := range rehydrated {
		if e.Role == "tool_result" {
			if len(pendingCalls) == 0 {
				if e.Text != "" {
					t.raw = append(t.raw, TranscriptEntry{ID: e.ID, Role: "user", Text: "[tool_result] " + e.Text, CreatedAt: e.CreatedAt})
				}
				continue
			}
			// Match explicitly by ToolCallID or fall back positionally when SQLite replace cleared metadata.
			callID, callName := e.ToolCallID, e.ToolName
			found := false
			if callID != "" {
				for _, tc := range pendingCalls {
					if tc.ID == callID && !matched[tc.ID] {
						callName = firstNonEmpty(callName, tc.Name)
						found = true
						break
					}
				}
			}
			if !found {
				for _, tc := range pendingCalls {
					if !matched[tc.ID] {
						callID, callName = tc.ID, tc.Name
						found = true
						break
					}
				}
			}
			if found {
				matched[callID] = true
				e.ToolCallID, e.ToolName = callID, callName
				t.raw = append(t.raw, e)
			} else if e.Text != "" {
				t.raw = append(t.raw, TranscriptEntry{ID: e.ID, Role: "user", Text: "[tool_result] " + e.Text, CreatedAt: e.CreatedAt})
			}
			continue
		}
		if len(pendingCalls) > 0 {
			flushPending(e.CreatedAt)
		}
		t.raw = append(t.raw, e)
		if e.Role == "assistant" && len(e.ToolCalls) > 0 {
			pendingCalls = append([]ToolCall(nil), e.ToolCalls...)
			clear(matched)
		}
	}
	if len(pendingCalls) > 0 {
		flushPending(time.Now().UTC())
	}
}

// ApplyContextEdits validates and stages host-owned non-destructive omit/replace edits
// into the active projection overlay. Call CommitContextEdits after provider acceptance
// so rejected/rolled-back edits never pollute host SQLite craft_entries.
func (t *Transcript) ApplyContextEdits(_ context.Context, ops []harness.ContextEditOp) ([]ContextEditRecord, error) {
	if len(ops) == 0 {
		return nil, security.InvalidInputError("context_edit requires at least one op")
	}
	t.mu.Lock()
	rawByID := make(map[string]TranscriptEntry, len(t.raw))
	for _, e := range t.raw {
		rawByID[e.ID] = e
	}
	t.mu.Unlock()

	normalized := make([]harness.ContextEditOp, 0, len(ops))
	for _, op := range ops {
		kind := strings.ToLower(strings.TrimSpace(op.Op))
		targetID := strings.TrimSpace(op.EntryID)
		summary := strings.TrimSpace(op.Summary)
		if kind != "omit" && kind != "replace" {
			return nil, security.InvalidInputError("context_edit op must be omit or replace")
		}
		target, exists := rawByID[targetID]
		if !exists {
			return nil, security.InvalidInputError("context_edit target entry_id not found")
		}
		if target.Pinned {
			return nil, security.InvalidInputError("context_edit cannot modify pinned entry")
		}
		if kind == "replace" && summary == "" {
			return nil, security.InvalidInputError("context_edit replace requires non-empty summary")
		}
		if summary != "" {
			if t.canary != nil {
				if err := t.canary.Scan([]byte(summary)); err != nil {
					return nil, err
				}
			}
			if err := t.backstop.Check([]byte(summary)); err != nil {
				return nil, err
			}
		}
		normalized = append(normalized, harness.ContextEditOp{Op: kind, EntryID: targetID, Summary: summary})
	}

	applied := make([]ContextEditRecord, 0, len(normalized))
	now := time.Now().UTC()
	t.mu.Lock()
	for _, op := range normalized {
		rec := ContextEditRecord{
			EditID:    t.nextLocalID("cedit"),
			TargetID:  op.EntryID,
			Op:        op.Op,
			Summary:   op.Summary,
			CreatedAt: now,
			persisted: false,
		}
		t.edits = append(t.edits, rec)
		applied = append(applied, rec)
	}
	t.mu.Unlock()
	return applied, nil
}

// CommitContextEdits persists all staged, provider-accepted context_edit records into
// immutable host SQLite craft_entries without ever mutating raw target rows.
func (t *Transcript) CommitContextEdits(ctx context.Context) error {
	if t.recorder == nil {
		t.mu.Lock()
		for i := range t.edits {
			t.edits[i].persisted = true
		}
		t.mu.Unlock()
		return nil
	}
	t.mu.Lock()
	var pendingIdx []int
	var pendingOps []harness.ContextEditOp
	for i, rec := range t.edits {
		if !rec.persisted {
			pendingIdx = append(pendingIdx, i)
			pendingOps = append(pendingOps, harness.ContextEditOp{Op: rec.Op, EntryID: rec.TargetID, Summary: rec.Summary})
		}
	}
	t.mu.Unlock()

	for k, op := range pendingOps {
		rid, err := t.recorder.RecordContextEdit(ctx, t.sessionID, op)
		if err != nil {
			return err
		}
		t.mu.Lock()
		idx := pendingIdx[k]
		if idx < len(t.edits) {
			if rid != "" {
				t.edits[idx].EditID = rid
			}
			t.edits[idx].persisted = true
		}
		t.mu.Unlock()
	}
	return nil
}

// CompactAssisted compacts older prefix entries into a concise projection summary when
// projected tokens exceed windowTokens - reserveTokens, preserving recent tail entries
// and NEVER splitting a tool_call assistant message from its tool_result pair(s).
func (t *Transcript) CompactAssisted(windowTokens, reserveTokens int) CompactionResult {
	if windowTokens <= 0 {
		windowTokens = defaultAssistedContextWindow
	}
	if reserveTokens <= 0 {
		reserveTokens = defaultAssistedReserveTokens
	}
	threshold := max(windowTokens-reserveTokens, 1024)

	t.mu.Lock()
	defer t.mu.Unlock()

	before := t.projectLocked("", "").EstimatedTokens
	if before <= threshold || len(t.raw) <= assistedTailKeepEntries+1 {
		return CompactionResult{Applied: false, TokensBefore: before, TokensAfter: before}
	}
	splitIdx := len(t.raw) - assistedTailKeepEntries
	for splitIdx > t.compactedUp {
		cur := t.raw[splitIdx]
		prev := t.raw[splitIdx-1]
		if cur.Role == "tool_result" || (prev.Role == "assistant" && len(prev.ToolCalls) > 0) {
			splitIdx--
			continue
		}
		break
	}
	if splitIdx <= t.compactedUp {
		return CompactionResult{Applied: false, TokensBefore: before, TokensAfter: before}
	}

	var summary strings.Builder
	summary.WriteString("[oap compacted history summary — raw audit entries preserved in host SQLite]\n")
	for i := 0; i < splitIdx; i++ {
		e := t.raw[i]
		snippet := strings.TrimSpace(e.Text)
		if len(snippet) > 160 {
			snippet = snippet[:160] + "..."
		}
		if snippet == "" && len(e.ToolCalls) > 0 {
			names := make([]string, 0, len(e.ToolCalls))
			for _, tc := range e.ToolCalls {
				names = append(names, tc.Name)
			}
			snippet = "called " + strings.Join(names, ",")
		}
		_, _ = fmt.Fprintf(&summary, "- (%s %s): %s\n", e.ID, e.Role, strings.ReplaceAll(snippet, "\n", " "))
	}

	compactedCount := splitIdx - t.compactedUp
	t.compactedUp = splitIdx
	t.compactText = strings.TrimSpace(summary.String())
	if t.compactEntry == "" {
		t.compactEntry = t.nextLocalID("compact")
	}
	after := t.projectLocked("", "").EstimatedTokens
	return CompactionResult{
		Applied:          true,
		CompactedEntries: compactedCount,
		TokensBefore:     before,
		TokensAfter:      after,
		SummaryEntryID:   t.compactEntry,
	}
}

// ProjectForModel projects entries for (targetProvider, targetModel), applying append-only
// context_edit overlays, assisted compaction, and stripping foreign opaque reasoning blocks.
func (t *Transcript) ProjectForModel(targetProvider, targetModel string) ProjectionResult {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.projectLocked(targetProvider, targetModel)
}

func (t *Transcript) projectLocked(targetProvider, targetModel string) ProjectionResult {
	omitted := make(map[string]bool)
	replaced := make(map[string]string)
	for _, ed := range t.edits {
		switch ed.Op {
		case "omit":
			omitted[ed.TargetID] = true
			delete(replaced, ed.TargetID)
		case "replace":
			delete(omitted, ed.TargetID)
			replaced[ed.TargetID] = ed.Summary
		}
	}

	normProv := strings.ToLower(strings.TrimSpace(targetProvider))
	normModel := strings.ToLower(strings.TrimSpace(targetModel))

	out := make([]TranscriptEntry, 0, len(t.raw)+1)
	if t.compactedUp > 0 && t.compactText != "" {
		out = append(out, TranscriptEntry{ID: t.compactEntry, Role: "user", Text: t.compactText})
	}

	var res ProjectionResult
	for i := t.compactedUp; i < len(t.raw); i++ {
		e := cloneTranscriptEntry(t.raw[i])
		if omitted[e.ID] {
			res.OmittedEntries++
			if e.Role == "tool_result" || (e.Role == "assistant" && len(e.ToolCalls) > 0) {
				// Keep tool_call/tool_result pairing valid while shrinking text payload.
				e.Text = fmt.Sprintf("[omitted entry %s]", e.ID)
				e.Images = nil
			} else {
				continue
			}
		} else if summary, ok := replaced[e.ID]; ok {
			res.ReplacedEntries++
			e.Text = fmt.Sprintf("[entry_id=%s summary] %s", e.ID, summary)
			e.Images = nil
		}

		if len(e.ReasoningBlocks) > 0 && normProv != "" {
			origProv := strings.ToLower(strings.TrimSpace(e.ProviderOrigin))
			origModel := strings.ToLower(strings.TrimSpace(e.ModelOrigin))
			if origProv != normProv || (normModel != "" && origModel != "" && origModel != normModel) {
				res.ReasoningBlocksDropped += len(e.ReasoningBlocks)
				e.ReasoningBlocks = nil
			}
		}
		out = append(out, e)
	}
	res.Messages = out
	res.EstimatedTokens = estimateEntriesTokens(out)
	return res
}

// RawEntries returns a deep copy of immutable raw history (never mutated by context_edit).
func (t *Transcript) RawEntries() []TranscriptEntry {
	t.mu.Lock()
	defer t.mu.Unlock()
	out := make([]TranscriptEntry, len(t.raw))
	for i, e := range t.raw {
		out[i] = cloneTranscriptEntry(e)
	}
	return out
}

func (t *Transcript) setObservationText(entryID, decorated string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	for i := len(t.raw) - 1; i >= 0; i-- {
		if t.raw[i].ID == entryID {
			t.raw[i].Text = decorated
			return
		}
	}
}

func estimateEntriesTokens(entries []TranscriptEntry) int {
	total := 0
	for _, e := range entries {
		total += (len(e.Text)+3)/4 + 6 + len(e.Images)*1024
		for _, tc := range e.ToolCalls {
			total += (len(tc.Name)+len(tc.Arguments)+3)/4 + 8
		}
		for _, rb := range e.ReasoningBlocks {
			total += (len(rb.Text)+3)/4 + 4
		}
	}
	return total
}

func cloneTranscriptEntry(e TranscriptEntry) TranscriptEntry {
	cp := e
	if len(e.ToolCalls) > 0 {
		cp.ToolCalls = make([]ToolCall, len(e.ToolCalls))
		for i, tc := range e.ToolCalls {
			cp.ToolCalls[i] = ToolCall{ID: tc.ID, Name: tc.Name, Arguments: append(json.RawMessage(nil), tc.Arguments...)}
		}
	}
	if len(e.Images) > 0 {
		cp.Images = append([]ImageAttachment(nil), e.Images...)
	}
	if len(e.ReasoningBlocks) > 0 {
		cp.ReasoningBlocks = append([]ReasoningBlock(nil), e.ReasoningBlocks...)
	}
	return cp
}
