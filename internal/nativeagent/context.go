package nativeagent

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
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
	emergencyTailKeep       = 2
)

// ReasoningBlock carries an opaque provider-specific encrypted or signed reasoning blob.
// Foreign blocks are automatically stripped on mid-session /model or provider switches.
type ReasoningBlock struct {
	Type       string `json:"type"`
	Text       string `json:"text,omitempty"`
	Signature  string `json:"signature,omitempty"`
	Encrypted  string `json:"encrypted_content,omitempty"`
	BlockOrder int    `json:"block_order,omitempty"`
}

// ImageAttachment carries a validated image appended strictly at the conversation tail
// (append_view) so earlier cached prompt prefixes remain intact.
type ImageAttachment struct {
	MediaType  string `json:"media_type"`
	DataBase64 string `json:"data_base64"`
	Caption    string `json:"caption,omitempty"`
	BlobSHA256 string `json:"blob_sha256,omitempty"`
	BlobPath   string `json:"blob_path,omitempty"`
}

// ToolCall represents one model-requested tool invocation.
type ToolCall struct {
	ID               string          `json:"id"`
	Name             string          `json:"name"`
	Arguments        json.RawMessage `json:"arguments"`
	ThoughtSignature string          `json:"thought_signature,omitempty"`
	BlockOrder       int             `json:"block_order,omitempty"`
	Truncated        bool            `json:"truncated,omitempty"`
	TruncatedReason  string          `json:"truncated_reason,omitempty"`
}

// TextBlock captures one ordered assistant text content block so interleaved
// [text1, thinking, text2, tool_use] turns replay in exact wire order without
// mutating text that precedes a signed thinking block.
type TextBlock struct {
	Text       string `json:"text"`
	BlockOrder int    `json:"block_order,omitempty"`
}

// TranscriptEntry is one immutable host-owned node in the native agent transcript.
// Raw entries are strictly append-only and never mutated or deleted by context_edit
// or compaction.
type TranscriptEntry struct {
	ID              string               `json:"id"`
	Role            string               `json:"role"` // "user" | "assistant" | "tool_result" | "system"
	Text            string               `json:"text,omitempty"`
	TextBlocks      []TextBlock          `json:"text_blocks,omitempty"`
	ToolCalls       []ToolCall           `json:"tool_calls,omitempty"`
	ToolCallID      string               `json:"tool_call_id,omitempty"`
	ToolName        string               `json:"tool_name,omitempty"`
	IsToolError     bool                 `json:"is_tool_error,omitempty"`
	Images          []ImageAttachment    `json:"images,omitempty"`
	ProviderOrigin  string               `json:"provider_origin,omitempty"`
	ModelOrigin     string               `json:"model_origin,omitempty"`
	ReasoningBlocks []ReasoningBlock     `json:"reasoning_blocks,omitempty"`
	Usage           *domain.UsageSummary `json:"usage,omitempty"`
	Pinned          bool                 `json:"pinned,omitempty"`
	Ephemeral       bool                 `json:"ephemeral,omitempty"`
	prefixGen       int
	CreatedAt       time.Time `json:"created_at"`
}

// ContextEditRecord records one append-only projection edit over an earlier raw entry.
type ContextEditRecord struct {
	EditID             string `json:"edit_id"`
	TargetID           string `json:"target_id"`
	Op                 string `json:"op"` // "omit" | "replace"
	Summary            string `json:"summary,omitempty"`
	replacementJSON    string
	appliedAfterRawLen int
	CreatedAt          time.Time
	persisted          bool
}

// ContextEditSnapshot marks the edit overlay watermark before a batch so invalid API
// responses can roll back projection edits cleanly without altering raw history.
type ContextEditSnapshot struct {
	editCount int
}

// CompactionResult summarizes a structured threshold or emergency overflow compaction pass.
type CompactionResult struct {
	Applied          bool
	CompactedEntries int
	TokensBefore     int
	TokensAfter      int
	SummaryEntryID   string
	Trigger          string // "threshold" | "overflow_413"
	UsedLLM          bool
	FatalErr         error
}

// CompactionSummarizer synthesizes a structured checkpoint summary from entries being compacted.
type CompactionSummarizer func(ctx context.Context, prevSummary string, entries []TranscriptEntry, readFiles, modifiedFiles []string) (string, error)

// ProjectionResult holds the projected message stream ready for provider dispatch.
type ProjectionResult struct {
	Messages               []TranscriptEntry
	EstimatedTokens        int
	ReasoningBlocksDropped int
	OmittedEntries         int
	ReplacedEntries        int
}

// Transcript manages immutable host-owned history, append-only context_edit overlays
// with rollback snapshots, tail image attachments, structured compaction, and cross-model
// foreign reasoning stripping.
type Transcript struct {
	mu           sync.Mutex
	sessionID    string
	recorder     harness.ContextEditRecorder
	backstop     *security.SecretBackstop
	canary       *security.Canary
	blobDir      string
	seq          int
	raw          []TranscriptEntry
	edits        []ContextEditRecord
	compactedUp  int
	prefixGen    int
	compactText  string
	compactEntry string
	readFiles    map[string]bool
	modFiles     map[string]bool
}

// NewTranscript initializes an empty immutable Transcript optionally synced to host SQLite.
func NewTranscript(sessionID string, recorder harness.ContextEditRecorder, backstop *security.SecretBackstop, canary *security.Canary) *Transcript {
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}
	return &Transcript{
		sessionID: sessionID,
		recorder:  recorder,
		backstop:  backstop,
		canary:    canary,
		readFiles: make(map[string]bool),
		modFiles:  make(map[string]bool),
	}
}

func (t *Transcript) setImageBlobDir(dir string) {
	t.mu.Lock()
	t.blobDir = strings.TrimSpace(dir)
	t.mu.Unlock()
}

func (t *Transcript) nextLocalID(prefix string) string {
	t.seq++
	return fmt.Sprintf("%s-%04d", prefix, t.seq)
}

func buildEntryPayloadObject(entry TranscriptEntry) map[string]any {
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
		if entry.Images[0].BlobSHA256 != "" {
			payloadObj["image_sha256"] = entry.Images[0].BlobSHA256
		}
	}
	if entry.Usage != nil && !entry.Usage.IsEmpty() {
		payloadObj["usage"] = *entry.Usage
	}
	return payloadObj
}

// Append persists an immutable raw entry (to host SQLite via recorder when attached),
// scrubbing any detected secret from BOTH SQLite payload and in-memory transcript while
// preserving tool_call_id/tool_name/tool_calls structure.
func (t *Transcript) Append(ctx context.Context, kind domain.CraftEntryKind, entry TranscriptEntry) (TranscriptEntry, error) {
	if entry.CreatedAt.IsZero() {
		entry.CreatedAt = time.Now().UTC()
	}
	entry = cloneTranscriptEntry(entry)

	rawJSON, err := json.Marshal(buildEntryPayloadObject(entry))
	if err != nil {
		return TranscriptEntry{}, security.InvalidInputError("cannot encode native transcript entry")
	}
	if t.canary != nil {
		if cerr := t.canary.Scan(rawJSON); cerr != nil {
			return TranscriptEntry{}, cerr
		}
	}
	if t.backstop != nil && t.backstop.HasSecret(rawJSON) {
		hasMut := false
		minMutOrder := 0
		markAppendMut := func(ord int) {
			if !hasMut || ord < minMutOrder {
				hasMut = true
				minMutOrder = ord
			}
		}
		if len(entry.TextBlocks) > 0 {
			var joined strings.Builder
			blockRedacted := false
			for i := range entry.TextBlocks {
				if t.backstop.HasSecret([]byte(entry.TextBlocks[i].Text)) {
					entry.TextBlocks[i].Text = redactLines(entry.TextBlocks[i].Text, t.backstop, "")
					blockRedacted = true
					markAppendMut(entry.TextBlocks[i].BlockOrder)
				}
				joined.WriteString(entry.TextBlocks[i].Text)
			}
			if blockRedacted {
				entry.Text = joined.String()
			}
		}
		if entry.Text != "" && t.backstop.HasSecret([]byte(entry.Text)) {
			entry.Text = redactLines(entry.Text, t.backstop, "")
			entry.TextBlocks = nil
			markAppendMut(0)
		}
		for i := range entry.ToolCalls {
			if t.backstop.HasSecret(entry.ToolCalls[i].Arguments) {
				entry.ToolCalls[i].Arguments = json.RawMessage(`{"redacted":true}`)
			}
			if entry.ToolCalls[i].ThoughtSignature != "" && t.backstop.HasSecret([]byte(entry.ToolCalls[i].ThoughtSignature)) {
				entry.ToolCalls[i].ThoughtSignature = ""
			}
		}
		rawJSON, err = json.Marshal(buildEntryPayloadObject(entry))
		if err != nil {
			return TranscriptEntry{}, security.InvalidInputError("cannot encode native transcript entry")
		}
		if t.backstop.HasSecret(rawJSON) {
			entry.Text = "[REDACTED: secret pattern detected]"
			entry.TextBlocks = nil
			markAppendMut(0)
			for i := range entry.ToolCalls {
				entry.ToolCalls[i].Arguments = json.RawMessage(`{"redacted":true}`)
				entry.ToolCalls[i].ThoughtSignature = ""
			}
			rawJSON, err = json.Marshal(buildEntryPayloadObject(entry))
			if err != nil {
				return TranscriptEntry{}, security.InvalidInputError("cannot encode native transcript entry")
			}
		}
		if hasMut && len(entry.ReasoningBlocks) > 0 {
			kept := make([]ReasoningBlock, 0, len(entry.ReasoningBlocks))
			for _, rb := range entry.ReasoningBlocks {
				if minMutOrder > 0 && rb.BlockOrder > 0 && rb.BlockOrder < minMutOrder {
					kept = append(kept, rb)
				}
			}
			entry.ReasoningBlocks = kept
		}
	}

	var assignedID string
	if t.recorder != nil && !entry.Ephemeral {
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
	entry.prefixGen = t.prefixGen
	t.raw = append(t.raw, cloneTranscriptEntry(entry))
	return entry, nil
}

// AppendSystemNote appends an ephemeral once-per-turn harness telemetry note (e.g. [oap] meter)
// without polluting immutable SQLite craft_entries.
func (t *Transcript) AppendSystemNote(text string) TranscriptEntry {
	t.mu.Lock()
	defer t.mu.Unlock()
	entry := TranscriptEntry{
		ID:        t.nextLocalID("sys"),
		Role:      "system",
		Text:      text,
		Ephemeral: true,
		CreatedAt: time.Now().UTC(),
	}
	t.raw = append(t.raw, entry)
	return entry
}

// HasActiveGuidanceNote reports whether an uncompacted, unomitted "[guidance]" system note
// is currently present in the active model projection window.
func (t *Transcript) HasActiveGuidanceNote() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	omitted := make(map[string]bool)
	for _, ed := range t.edits {
		switch ed.Op {
		case "omit":
			omitted[ed.TargetID] = true
		case "replace":
			delete(omitted, ed.TargetID)
		}
	}
	for i := t.compactedUp; i < len(t.raw); i++ {
		e := t.raw[i]
		if e.Role == "system" && strings.HasPrefix(e.Text, "[guidance]\n") && !omitted[e.ID] {
			return true
		}
	}
	return false
}

// GuidanceEditedSince reports whether any context_edit added after snap targeted a guidance note.
func (t *Transcript) GuidanceEditedSince(snap ContextEditSnapshot) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	start := snap.editCount
	if start < 0 || start >= len(t.edits) {
		return false
	}
	rawByID := make(map[string]TranscriptEntry, len(t.raw))
	for _, e := range t.raw {
		rawByID[e.ID] = e
	}
	for _, ed := range t.edits[start:] {
		if e, ok := rawByID[ed.TargetID]; ok && strings.HasPrefix(e.Text, "[guidance]\n") {
			return true
		}
	}
	return false
}

// AppendImageView validates and appends an image strictly at the conversation tail
// so earlier cached prompt prefix bytes never shift, persisting a SHA-256 content-addressed
// blob on the host when a blob directory is configured.
func (t *Transcript) AppendImageView(ctx context.Context, mediaType string, rawBytes []byte, caption string) (TranscriptEntry, error) {
	mt := strings.ToLower(strings.TrimSpace(mediaType))
	var ext string
	switch mt {
	case "image/png":
		ext = ".png"
	case "image/jpeg":
		ext = ".jpg"
	case "image/webp":
		ext = ".webp"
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
	if err := t.backstop.Check(rawBytes); err != nil {
		return TranscriptEntry{}, err
	}

	sum := sha256.Sum256(rawBytes)
	digest := hex.EncodeToString(sum[:])

	t.mu.Lock()
	blobDir := t.blobDir
	t.mu.Unlock()

	blobPath := ""
	if blobDir != "" {
		if mkErr := os.MkdirAll(blobDir, 0o700); mkErr == nil {
			if dirInfo, lerr := os.Lstat(blobDir); lerr == nil && dirInfo.Mode()&os.ModeSymlink == 0 && dirInfo.IsDir() {
				if root, rerr := os.OpenRoot(blobDir); rerr == nil {
					fileName := digest + ext
					if info, serr := root.Lstat(fileName); serr == nil && info.Mode().IsRegular() {
						blobPath = filepath.Join(blobDir, fileName)
					} else if os.IsNotExist(serr) {
						tmpName := fmt.Sprintf(".tmp-%s-%d", digest[:12], time.Now().UnixNano())
						if tf, oerr := root.OpenFile(tmpName, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600); oerr == nil {
							if _, werr := tf.Write(rawBytes); werr == nil && tf.Close() == nil {
								if rerr := root.Rename(tmpName, fileName); rerr == nil {
									blobPath = filepath.Join(blobDir, fileName)
								} else {
									_ = root.Remove(tmpName)
								}
							} else {
								_ = tf.Close()
								_ = root.Remove(tmpName)
							}
						}
					}
					_ = root.Close()
				}
			}
		}
	}

	label := strings.TrimSpace(caption)
	if label == "" {
		label = "Attached visual observation (append_view)"
	}
	return t.Append(ctx, domain.CraftEntryUser, TranscriptEntry{
		Role: "user",
		Text: label,
		Images: []ImageAttachment{{
			MediaType:  mt,
			DataBase64: base64.StdEncoding.EncodeToString(rawBytes),
			Caption:    label,
			BlobSHA256: digest,
			BlobPath:   blobPath,
		}},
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
	t.raw = append(t.raw, repairToolPairingLocked(t, rehydrated)...)
}

func repairToolPairingLocked(t *Transcript, entries []TranscriptEntry) []TranscriptEntry {
	out := make([]TranscriptEntry, 0, len(entries))
	var pendingCalls []ToolCall
	matched := make(map[string]bool)
	flushPending := func(at time.Time) {
		for _, tc := range pendingCalls {
			if !matched[tc.ID] {
				out = append(out, TranscriptEntry{
					ID: t.nextLocalID("omitted"), Role: "tool_result",
					ToolCallID: tc.ID, ToolName: tc.Name, Text: "[omitted entry]",
					Ephemeral: true, CreatedAt: at,
				})
			}
		}
		pendingCalls = nil
		clear(matched)
	}

	for _, e := range entries {
		if e.Role == "tool_result" {
			if len(pendingCalls) == 0 {
				if e.Text != "" {
					out = append(out, TranscriptEntry{ID: e.ID, Role: "user", Text: "[tool_result] " + e.Text, CreatedAt: e.CreatedAt})
				}
				continue
			}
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
				out = append(out, e)
			} else if e.Text != "" {
				out = append(out, TranscriptEntry{ID: e.ID, Role: "user", Text: "[tool_result] " + e.Text, CreatedAt: e.CreatedAt})
			}
			continue
		}
		if len(pendingCalls) > 0 && e.Role != "system" {
			flushPending(e.CreatedAt)
		}
		out = append(out, e)
		if e.Role == "assistant" && len(e.ToolCalls) > 0 {
			pendingCalls = append([]ToolCall(nil), e.ToolCalls...)
			clear(matched)
		}
	}
	if len(pendingCalls) > 0 {
		flushPending(time.Now().UTC())
	}
	return out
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
		if target.Pinned || target.Ephemeral {
			return nil, security.InvalidInputError("context_edit cannot modify pinned or ephemeral entry")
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
		var replJSON string
		if kind == "replace" {
			merged := cloneTranscriptEntry(target)
			merged.Text = summary
			if enc, merr := json.Marshal(buildEntryPayloadObject(merged)); merr == nil {
				replJSON = string(enc)
			}
		}
		normalized = append(normalized, harness.ContextEditOp{Op: kind, EntryID: targetID, Summary: summary, ReplacementJSON: replJSON})
	}

	applied := make([]ContextEditRecord, 0, len(normalized))
	now := time.Now().UTC()
	t.mu.Lock()
	curRawLen := len(t.raw)
	for _, op := range normalized {
		rec := ContextEditRecord{
			EditID:             t.nextLocalID("cedit"),
			TargetID:           op.EntryID,
			Op:                 op.Op,
			Summary:            op.Summary,
			replacementJSON:    op.ReplacementJSON,
			appliedAfterRawLen: curRawLen,
			CreatedAt:          now,
			persisted:          false,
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
			pendingOps = append(pendingOps, harness.ContextEditOp{
				Op:              rec.Op,
				EntryID:         rec.TargetID,
				Summary:         rec.Summary,
				ReplacementJSON: rec.replacementJSON,
			})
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

// CompactAssisted compacts older prefix entries into a structured checkpoint summary
// when projected tokens exceed windowTokens - reserveTokens, preserving recent tail entries
// and NEVER splitting a tool_call assistant message from its tool_result pair(s).
func (t *Transcript) CompactAssisted(windowTokens, reserveTokens int) CompactionResult {
	return t.compactStructured(context.Background(), windowTokens, reserveTokens, false, "threshold", nil)
}

// CompactStructured performs split-turn-safe structured checkpoint compaction preserving
// Goal, Constraints, Progress, Decisions, Next Steps, and cumulative Read/Modified Files.
// When force is true (e.g. HTTP 413 / context_length_exceeded emergency overflow in either
// frontier or assisted mode), it compacts aggressively even below the soft threshold.
func (t *Transcript) CompactStructured(
	ctx context.Context,
	windowTokens, reserveTokens int,
	force bool,
	trigger string,
	summarizer CompactionSummarizer,
) CompactionResult {
	return t.compactStructured(ctx, windowTokens, reserveTokens, force, trigger, summarizer)
}

func (t *Transcript) compactStructured(
	ctx context.Context,
	windowTokens, reserveTokens int,
	force bool,
	trigger string,
	summarizer CompactionSummarizer,
) CompactionResult {
	if windowTokens <= 0 {
		windowTokens = defaultAssistedContextWindow
	}
	if reserveTokens <= 0 {
		reserveTokens = defaultAssistedReserveTokens
	}
	if trigger == "" {
		trigger = "threshold"
	}
	threshold := max(windowTokens-reserveTokens, 1024)

	t.mu.Lock()
	before := t.projectLocked("", "").EstimatedTokens
	tailKeep := assistedTailKeepEntries
	if force {
		tailKeep = emergencyTailKeep
	}
	if (!force && before <= threshold) || len(t.raw) <= tailKeep+1 {
		t.mu.Unlock()
		return CompactionResult{Applied: false, TokensBefore: before, TokensAfter: before, Trigger: trigger}
	}

	splitIdx := len(t.raw) - tailKeep
	for splitIdx > t.compactedUp {
		cur := t.raw[splitIdx]
		prev := t.raw[splitIdx-1]
		if cur.Role == "tool_result" || cur.Role == "system" || (prev.Role == "assistant" && len(prev.ToolCalls) > 0) {
			splitIdx--
			continue
		}
		break
	}
	if splitIdx <= t.compactedUp {
		t.mu.Unlock()
		return CompactionResult{Applied: false, TokensBefore: before, TokensAfter: before, Trigger: trigger}
	}

	toCompact := make([]TranscriptEntry, splitIdx-t.compactedUp)
	for i := t.compactedUp; i < splitIdx; i++ {
		toCompact[i-t.compactedUp] = cloneTranscriptEntry(t.raw[i])
	}
	allUpToSplit := make([]TranscriptEntry, splitIdx)
	for i := 0; i < splitIdx; i++ {
		allUpToSplit[i] = cloneTranscriptEntry(t.raw[i])
	}
	prevSummary := t.compactText
	readSet := make(map[string]bool, len(t.readFiles))
	for f := range t.readFiles {
		readSet[f] = true
	}
	modSet := make(map[string]bool, len(t.modFiles))
	for f := range t.modFiles {
		modSet[f] = true
	}
	t.mu.Unlock()

	extractTouchedFiles(toCompact, readSet, modSet)
	readList := sortedKeys(readSet)
	modList := sortedKeys(modSet)

	var (
		checkpoint string
		usedLLM    bool
	)
	if summarizer != nil {
		llmSum, err := summarizer(ctx, prevSummary, toCompact, readList, modList)
		if err != nil {
			if errors.Is(err, security.ErrCanaryLeak) {
				return CompactionResult{Applied: false, TokensBefore: before, TokensAfter: before, Trigger: trigger, FatalErr: err}
			}
			if ctx.Err() != nil {
				return CompactionResult{Applied: false, TokensBefore: before, TokensAfter: before, Trigger: trigger, FatalErr: ctx.Err()}
			}
		} else {
			trimmed := strings.TrimSpace(llmSum)
			if t.canary != nil && trimmed != "" {
				if cerr := t.canary.Scan([]byte(trimmed)); cerr != nil {
					return CompactionResult{Applied: false, TokensBefore: before, TokensAfter: before, Trigger: trigger, FatalErr: cerr}
				}
			}
			if trimmed != "" && !t.backstop.HasSecret([]byte(trimmed)) {
				if !strings.Contains(trimmed, "## Goal") {
					trimmed = "## Goal\n" + extractGoalText(allUpToSplit) + "\n\n" + trimmed
				}
				checkpoint = "[oap structured compaction checkpoint — raw audit entries preserved in host SQLite]\n" + trimmed
				usedLLM = true
			}
		}
	}
	if ctx.Err() != nil {
		return CompactionResult{Applied: false, TokensBefore: before, TokensAfter: before, Trigger: trigger, FatalErr: ctx.Err()}
	}
	if checkpoint == "" {
		checkpoint = synthesizeDeterministicCheckpoint(prevSummary, allUpToSplit, toCompact, readList, modList)
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	if splitIdx <= t.compactedUp {
		cur := t.projectLocked("", "").EstimatedTokens
		return CompactionResult{Applied: false, TokensBefore: before, TokensAfter: cur, Trigger: trigger}
	}
	compactedCount := splitIdx - t.compactedUp
	t.compactedUp = splitIdx
	t.prefixGen++
	t.compactText = checkpoint
	t.readFiles = readSet
	t.modFiles = modSet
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
		Trigger:          trigger,
		UsedLLM:          usedLLM,
	}
}

func extractGoalText(entries []TranscriptEntry) string {
	for _, e := range entries {
		if e.Role == "user" && strings.TrimSpace(e.Text) != "" {
			goal := strings.TrimSpace(e.Text)
			if len(goal) > 800 {
				return goal[:800] + "..."
			}
			return goal
		}
	}
	return "(unspecified)"
}

func extractTouchedFiles(entries []TranscriptEntry, readSet, modSet map[string]bool) {
	for _, e := range entries {
		for _, tc := range e.ToolCalls {
			var args struct {
				Path   string `json:"path"`
				Script string `json:"script"`
				Patch  string `json:"patch"`
			}
			_ = json.Unmarshal(tc.Arguments, &args)
			switch tc.Name {
			case "read", "view_image", "view_media":
				if p := strings.TrimSpace(args.Path); p != "" {
					readSet[p] = true
				}
			case "write":
				if p := strings.TrimSpace(args.Path); p != "" {
					modSet[p] = true
				}
			case "edit":
				if p := strings.TrimSpace(args.Path); p != "" {
					modSet[p] = true
				}
				for _, ln := range strings.Split(args.Script, "\n") {
					tr := strings.TrimSpace(ln)
					if strings.HasPrefix(tr, "[") && strings.HasSuffix(tr, "]") {
						inner := tr[1 : len(tr)-1]
						if idx := strings.LastIndexByte(inner, '#'); idx > 0 {
							modSet[strings.TrimSpace(inner[:idx])] = true
						}
					}
				}
			case "apply_patch":
				for _, ln := range strings.Split(args.Patch, "\n") {
					if strings.HasPrefix(ln, "+++ ") {
						p := strings.TrimPrefix(strings.TrimSpace(ln[4:]), "b/")
						if p != "" && p != "/dev/null" {
							modSet[p] = true
						}
					}
				}
			}
		}
	}
}

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func synthesizeDeterministicCheckpoint(prevSummary string, allEntries, newlyCompacted []TranscriptEntry, readFiles, modFiles []string) string {
	var b strings.Builder
	b.WriteString("[oap structured compaction checkpoint — raw audit entries preserved in host SQLite]\n")
	b.WriteString("## Goal\n")
	b.WriteString(extractGoalText(allEntries))
	b.WriteString("\n\n## Constraints\n")
	var constraints []string
	for _, e := range allEntries {
		if e.Role == "user" && (strings.Contains(e.Text, "[steer]") || strings.Contains(e.Text, "[verify]")) {
			c := strings.TrimSpace(e.Text)
			if len(c) > 240 {
				c = c[:240] + "..."
			}
			constraints = append(constraints, "- "+strings.ReplaceAll(c, "\n", " "))
		}
	}
	if len(constraints) == 0 {
		b.WriteString("- Preserve workdir confinement, host verification, and minimal clean diffs.\n")
	} else {
		if len(constraints) > 6 {
			constraints = constraints[len(constraints)-6:]
		}
		b.WriteString(strings.Join(constraints, "\n") + "\n")
	}

	b.WriteString("\n## Progress\n")
	var progress []string
	var decisions []string
	for _, e := range newlyCompacted {
		if e.Ephemeral || e.Role == "system" {
			continue
		}
		switch e.Role {
		case "assistant":
			if len(e.ToolCalls) > 0 {
				names := make([]string, 0, len(e.ToolCalls))
				for _, tc := range e.ToolCalls {
					names = append(names, tc.Name)
				}
				progress = append(progress, fmt.Sprintf("- (%s) executed %s", e.ID, strings.Join(names, ", ")))
			}
			if txt := strings.TrimSpace(e.Text); txt != "" {
				if len(txt) > 280 {
					txt = txt[:280] + "..."
				}
				decisions = append(decisions, fmt.Sprintf("- (%s) %s", e.ID, strings.ReplaceAll(txt, "\n", " ")))
			}
		case "tool_result":
			if e.IsToolError {
				snippet := strings.TrimSpace(e.Text)
				if len(snippet) > 200 {
					snippet = snippet[:200] + "..."
				}
				progress = append(progress, fmt.Sprintf("- (%s %s error) %s", e.ID, e.ToolName, strings.ReplaceAll(snippet, "\n", " ")))
			}
		}
	}
	if len(progress) > 10 {
		progress = progress[len(progress)-10:]
	}
	if len(progress) == 0 {
		if prevSummary != "" {
			b.WriteString("- Continued from earlier compacted checkpoint.\n")
		} else {
			b.WriteString("- Completed initial exploration steps.\n")
		}
	} else {
		b.WriteString(strings.Join(progress, "\n") + "\n")
	}

	b.WriteString("\n## Decisions\n")
	if len(decisions) > 6 {
		decisions = decisions[len(decisions)-6:]
	}
	if len(decisions) == 0 {
		b.WriteString("- Continuing active workspace edits based on prior tool outputs.\n")
	} else {
		b.WriteString(strings.Join(decisions, "\n") + "\n")
	}

	b.WriteString("\n## Next Steps\n")
	b.WriteString("- Continue from the recent uncompacted tail observations and verify changes.\n")

	b.WriteString("\n## Read Files\n")
	if len(readFiles) == 0 {
		b.WriteString("- (none recorded)\n")
	} else {
		for _, f := range readFiles {
			b.WriteString("- " + f + "\n")
		}
	}

	b.WriteString("\n## Modified Files\n")
	if len(modFiles) == 0 {
		b.WriteString("- (none recorded)\n")
	} else {
		for _, f := range modFiles {
			b.WriteString("- " + f + "\n")
		}
	}
	return strings.TrimSpace(b.String())
}

// ProjectForModel projects entries for (targetProvider, targetModel), applying append-only
// context_edit overlays, deterministic [entry_id=...] observation headers, structured
// compaction, and stripping foreign opaque reasoning blocks.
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

	rawIdxByID := make(map[string]int, len(t.raw))
	for i, e := range t.raw {
		rawIdxByID[e.ID] = i
	}

	var res ProjectionResult
	for i := t.compactedUp; i < len(t.raw); i++ {
		e := cloneTranscriptEntry(t.raw[i])
		if omitted[e.ID] {
			res.OmittedEntries++
			if e.Role == "tool_result" || (e.Role == "assistant" && len(e.ToolCalls) > 0) {
				// Keep tool_call/tool_result pairing valid while shrinking text payload.
				e.Text = fmt.Sprintf("[omitted entry %s]", e.ID)
				e.TextBlocks = nil
				e.Images = nil
				e.ReasoningBlocks = nil
			} else {
				continue
			}
		} else if summary, ok := replaced[e.ID]; ok {
			res.ReplacedEntries++
			e.Text = fmt.Sprintf("[entry_id=%s summary] %s", e.ID, summary)
			e.TextBlocks = nil
			e.Images = nil
			e.ReasoningBlocks = nil
		} else if e.Role == "tool_result" && e.ID != "" && !strings.HasPrefix(e.Text, "[entry_id=") {
			// Deterministic projection of [entry_id=...] guarantees SQLite == in-memory!
			e.Text = fmt.Sprintf("[entry_id=%s]\n%s", e.ID, e.Text)
		}

		// Drop thinking blocks ONLY if they were computed BEFORE a compaction or context_edit
		// that mutated their own prefix (preserving reasoning blocks created AFTER compaction/edit!).
		if len(e.ReasoningBlocks) > 0 {
			stalePrefix := e.prefixGen < t.prefixGen
			if !stalePrefix {
				for _, rec := range t.edits {
					if tIdx, ok := rawIdxByID[rec.TargetID]; ok && tIdx <= i && rec.appliedAfterRawLen > i {
						stalePrefix = true
						break
					}
				}
			}
			if stalePrefix {
				e.ReasoningBlocks = nil
			}
		}

		if normProv != "" {
			origProv := strings.ToLower(strings.TrimSpace(e.ProviderOrigin))
			origModel := strings.ToLower(strings.TrimSpace(e.ModelOrigin))
			if origProv != normProv || (normModel != "" && origModel != "" && origModel != normModel) {
				if len(e.ReasoningBlocks) > 0 {
					res.ReasoningBlocksDropped += len(e.ReasoningBlocks)
					e.ReasoningBlocks = nil
				}
				for k := range e.ToolCalls {
					e.ToolCalls[k].ThoughtSignature = ""
				}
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

// TouchedPaths returns unique sorted safe repository-relative paths inspected or modified
// during this session for progressive subtree guidance and glob-scoped skill activation.
func (t *Transcript) TouchedPaths() []string {
	t.mu.Lock()
	readSet := make(map[string]bool, len(t.readFiles))
	modSet := make(map[string]bool, len(t.modFiles))
	for f := range t.readFiles {
		readSet[f] = true
	}
	for f := range t.modFiles {
		modSet[f] = true
	}
	extractTouchedFiles(t.raw, readSet, modSet)
	t.mu.Unlock()

	seen := make(map[string]bool, len(readSet)+len(modSet))
	var out []string
	for _, m := range []map[string]bool{readSet, modSet} {
		for raw := range m {
			safe, err := domain.NewSafeRelPath(strings.TrimSpace(raw))
			if err != nil {
				continue
			}
			p := safe.String()
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	sort.Strings(out)
	return out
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
	if len(e.TextBlocks) > 0 {
		cp.TextBlocks = append([]TextBlock(nil), e.TextBlocks...)
	}
	if len(e.ToolCalls) > 0 {
		cp.ToolCalls = make([]ToolCall, len(e.ToolCalls))
		for i, tc := range e.ToolCalls {
			cpTC := tc
			cpTC.Arguments = append(json.RawMessage(nil), tc.Arguments...)
			cp.ToolCalls[i] = cpTC
		}
	}
	if len(e.Images) > 0 {
		cp.Images = append([]ImageAttachment(nil), e.Images...)
	}
	if len(e.ReasoningBlocks) > 0 {
		cp.ReasoningBlocks = append([]ReasoningBlock(nil), e.ReasoningBlocks...)
	}
	if e.Usage != nil {
		uCopy := *e.Usage
		if len(e.Usage.Providers) > 0 {
			uCopy.Providers = append([]string(nil), e.Usage.Providers...)
		}
		cp.Usage = &uCopy
	}
	return cp
}
