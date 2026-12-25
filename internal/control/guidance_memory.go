package control

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/guidance"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

const (
	maxHandoffGoalBytes          = 4096
	maxHandoffOpenQuestionBytes  = 4096
	maxHandoffDraftMarkdownBytes = 64 << 10
	maxHandoffSummaryBytes       = 4096
	maxHandoffQuestions          = 32
	maxHandoffTouchedFiles       = 128
)

// HandoffDraft is the structured, operator-editable handoff payload returned by
// POST /api/v1/sessions/{id}/handoff/draft and accepted by .../handoff/launch.
type HandoffDraft struct {
	SourceSessionID    string   `json:"source_session_id"`
	Goal               string   `json:"goal"`
	Summary            string   `json:"summary"`
	TouchedFiles       []string `json:"touched_files"`
	OpenQuestions      []string `json:"open_questions"`
	PinnedSkills       []string `json:"pinned_skills"`
	RecommendedHarness string   `json:"recommended_harness"`
	RecommendedModel   string   `json:"recommended_model,omitempty"`
	Effort             string   `json:"effort,omitempty"`
	DraftMarkdown      string   `json:"draft_markdown"`
}

// HandoffDraftSynthesisInput supplies deterministic context to an optional LLM synthesizer.
type HandoffDraftSynthesisInput struct {
	SessionID          string
	RepoRoot           string
	DeterministicDraft HandoffDraft
}

// HandoffDraftSynthesizer optionally refines a deterministic handoff draft before operator review.
type HandoffDraftSynthesizer func(ctx context.Context, in HandoffDraftSynthesisInput) (HandoffDraft, error)

func (s *Server) scanControlCanary(vals ...string) error {
	if s == nil || s.cfg.Canary == nil {
		return nil
	}
	for _, v := range vals {
		if v == "" {
			continue
		}
		if err := s.cfg.Canary.Scan([]byte(v)); err != nil {
			return err
		}
	}
	return nil
}

func (s *Server) scrubDraftString(raw string) (string, error) {
	if err := s.scanControlCanary(raw); err != nil {
		return "", err
	}
	clean, _, err := s.backstop.Redact(strings.TrimSpace(raw))
	if err != nil {
		return "", err
	}
	if err := s.scanControlCanary(clean); err != nil {
		return "", err
	}
	return strings.ReplaceAll(clean, "\x00", ""), nil
}

func (s *Server) scrubDraftSlice(items []string, maxItems int) ([]string, error) {
	out := make([]string, 0, len(items))
	seen := make(map[string]bool, len(items))
	for _, raw := range items {
		clean, err := s.scrubDraftString(raw)
		if err != nil {
			return nil, err
		}
		if clean == "" || seen[clean] {
			continue
		}
		seen[clean] = true
		out = append(out, clean)
		if len(out) >= maxItems {
			break
		}
	}
	return out, nil
}

func (s *Server) scrubHandoffDraft(d HandoffDraft) (HandoffDraft, error) {
	var err error
	if d.Goal, err = s.scrubDraftString(d.Goal); err != nil {
		return HandoffDraft{}, err
	}
	if len(d.Goal) > maxHandoffGoalBytes {
		d.Goal = strings.TrimSpace(guidance.TruncateUTF8(d.Goal, maxHandoffGoalBytes))
	}
	if d.Summary, err = s.scrubDraftString(d.Summary); err != nil {
		return HandoffDraft{}, err
	}
	if len(d.Summary) > maxHandoffSummaryBytes {
		d.Summary = strings.TrimSpace(guidance.TruncateUTF8(d.Summary, maxHandoffSummaryBytes))
	}
	if d.RecommendedHarness, err = s.scrubDraftString(d.RecommendedHarness); err != nil {
		return HandoffDraft{}, err
	}
	if d.RecommendedModel, err = s.scrubDraftString(d.RecommendedModel); err != nil {
		return HandoffDraft{}, err
	}
	if d.Effort, err = s.scrubDraftString(d.Effort); err != nil {
		return HandoffDraft{}, err
	}
	if d.TouchedFiles, err = s.scrubDraftSlice(d.TouchedFiles, maxHandoffTouchedFiles); err != nil {
		return HandoffDraft{}, err
	}
	rawQuestions, err := s.scrubDraftSlice(d.OpenQuestions, maxHandoffQuestions)
	if err != nil {
		return HandoffDraft{}, err
	}
	d.OpenQuestions = truncateAndDedupeUTF8(rawQuestions, maxHandoffOpenQuestionBytes, maxHandoffQuestions)
	if d.PinnedSkills, err = s.scrubDraftSlice(d.PinnedSkills, 32); err != nil {
		return HandoffDraft{}, err
	}
	if d.DraftMarkdown, err = s.scrubDraftString(d.DraftMarkdown); err != nil {
		return HandoffDraft{}, err
	}
	if len(d.DraftMarkdown) > maxHandoffDraftMarkdownBytes {
		d.DraftMarkdown = strings.TrimSpace(guidance.TruncateUTF8(d.DraftMarkdown, maxHandoffDraftMarkdownBytes))
	}
	return d, nil
}

func truncateAndDedupeUTF8(items []string, maxBytes, maxItems int) []string {
	if len(items) == 0 {
		return items
	}
	out := make([]string, 0, len(items))
	seen := make(map[string]bool, len(items))
	for _, s := range items {
		t := strings.TrimSpace(guidance.TruncateUTF8(s, maxBytes))
		if t == "" || seen[t] {
			continue
		}
		seen[t] = true
		out = append(out, t)
		if len(out) >= maxItems {
			break
		}
	}
	return out
}

func (s *Server) collectSessionTouchedFiles(ctx context.Context, target sessionTarget, sessionID string) []string {
	seen := make(map[string]bool)
	addPath := func(raw string) {
		safe, err := domain.NewSafeRelPath(strings.TrimSpace(raw))
		if err != nil {
			return
		}
		seen[safe.String()] = true
	}

	if recorded, err := s.store.ListSessionTouchedFiles(ctx, sessionID); err == nil {
		for _, rec := range recorded {
			addPath(rec.FilePath)
		}
	}

	switch target.kind {
	case domain.SessionKindCraft:
		if cps, err := s.store.ListCraftCheckpoints(ctx, sessionID); err == nil {
			for _, cp := range cps {
				if len(cp.Patch) == 0 {
					continue
				}
				if files, ferr := security.ExtractSafeDiffFiles(string(cp.Patch)); ferr == nil {
					for _, f := range files {
						addPath(f)
					}
				}
				break
			}
		}
	case domain.SessionKindRun:
		if patch, found, err := s.store.GetDiff(ctx, sessionID); err == nil && found && len(patch) > 0 {
			if files, ferr := security.ExtractSafeDiffFiles(string(patch)); ferr == nil {
				for _, f := range files {
					addPath(f)
				}
			}
		}
	}

	out := make([]string, 0, len(seen))
	for f := range seen {
		out = append(out, f)
	}
	sort.Strings(out)
	return out
}

func (s *Server) handleSessionHandoffDraft(w http.ResponseWriter, r *http.Request) {
	sessionID := strings.TrimSpace(r.PathValue("id"))
	target, found, err := s.lookupSessionTarget(r.Context(), sessionID)
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	if !found {
		writeControlError(w, http.StatusNotFound, "not_found", "session not found")
		return
	}

	var req struct {
		Goal         string   `json:"goal,omitempty"`
		Harness      string   `json:"harness,omitempty"`
		Model        string   `json:"model,omitempty"`
		Effort       string   `json:"effort,omitempty"`
		PinnedSkills []string `json:"pinned_skills,omitempty"`
	}
	if err := readJSONBody(w, r, &req); err != nil && !errors.Is(err, io.EOF) {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "malformed handoff draft request")
		return
	}
	if err := s.scanControlCanary(req.Goal, req.Harness, req.Model, req.Effort); err != nil {
		writeBoundaryError(w, err)
		return
	}
	if err := s.checkStringsBackstop(req.Goal, req.Harness, req.Model, req.Effort); err != nil {
		writeBoundaryError(w, err)
		return
	}
	for _, sk := range req.PinnedSkills {
		if err := s.scanControlCanary(sk); err != nil {
			writeBoundaryError(w, err)
			return
		}
		if err := s.backstop.Check([]byte(sk)); err != nil {
			writeBoundaryError(w, err)
			return
		}
	}

	unified, err := s.assembleUnifiedSession(r.Context(), target)
	if err != nil {
		writeBoundaryError(w, err)
		return
	}

	touchedFiles := s.collectSessionTouchedFiles(r.Context(), target, sessionID)

	var (
		firstUserGoal  string
		recentProgress []string
		openQuestions  []string
		verifyNote     string
	)
	switch target.kind {
	case domain.SessionKindCraft:
		entries, eerr := s.store.ListCraftEntries(r.Context(), sessionID)
		if eerr != nil {
			writeBoundaryError(w, eerr)
			return
		}
		for _, e := range entries {
			var payload map[string]any
			if json.Unmarshal([]byte(e.PayloadJSON), &payload) != nil || payload == nil {
				continue
			}
			isControlMeta, _ := payload["control_meta"].(bool)
			switch e.Kind {
			case domain.CraftEntryUser:
				if firstUserGoal == "" {
					if txt, ok := payload["text"].(string); ok && strings.TrimSpace(txt) != "" {
						firstUserGoal = strings.TrimSpace(txt)
					}
				}
			case domain.CraftEntryHandoff:
				if firstUserGoal == "" {
					if g, ok := payload["goal"].(string); ok && strings.TrimSpace(g) != "" {
						firstUserGoal = strings.TrimSpace(g)
					}
				}
			case domain.CraftEntryAssistant:
				if txt, ok := payload["text"].(string); ok && strings.TrimSpace(txt) != "" {
					snippet := strings.TrimSpace(txt)
					if err := s.scanControlCanary(snippet); err != nil {
						writeBoundaryError(w, err)
						return
					}
					if len(snippet) > 240 {
						snippet = guidance.TruncateUTF8(snippet, 240) + "..."
					}
					recentProgress = append(recentProgress, snippet)
				}
			case domain.CraftEntryVerify:
				if passed, ok := payload["passed"].(bool); ok {
					if passed {
						verifyNote = "Latest verification passed."
					} else {
						verifyNote = "Latest verification failed and requires follow-up."
						openQuestions = append(openQuestions, "Resolve failing verification check before publishing.")
					}
				}
			case domain.CraftEntryReview:
				if !isControlMeta {
					if txt, ok := payload["summary"].(string); ok && strings.TrimSpace(txt) != "" {
						recentProgress = append(recentProgress, txt)
					}
				}
			case domain.CraftEntryToolCall, domain.CraftEntryToolResult, domain.CraftEntryContextEdit, domain.CraftEntryHookBlock, domain.CraftEntryCheckpoint:
				// Handled via touched files and checkpoints.
			}
		}
	case domain.SessionKindRun:
		firstUserGoal = strings.TrimSpace(target.run.Summary)
		if evs, eerr := s.store.ListEvents(r.Context(), sessionID, 0); eerr == nil {
			for _, ev := range evs {
				if ev.Type == "agent.message" && strings.TrimSpace(ev.Summary) != "" {
					recentProgress = append(recentProgress, strings.TrimSpace(ev.Summary))
				}
			}
		}
	}

	// Unresolved inline review comments become explicit open questions in the handoff draft.
	if comments, cerr := s.store.ListSessionReviewComments(r.Context(), sessionID); cerr == nil {
		for _, c := range comments {
			if c.ConsumedByEntryID != "" {
				continue
			}
			openQuestions = append(openQuestions, fmt.Sprintf("%s:%d — %s", c.FilePath, c.LineStart, strings.TrimSpace(c.Body)))
		}
	}

	goal := strings.TrimSpace(req.Goal)
	if goal == "" {
		goal = firstUserGoal
	}
	if goal == "" {
		goal = "Continue work from session " + sessionID
	}
	if err := s.scanControlCanary(goal); err != nil {
		writeBoundaryError(w, err)
		return
	}
	if len(goal) > maxHandoffGoalBytes {
		goal = guidance.TruncateUTF8(goal, maxHandoffGoalBytes)
	}

	summary := strings.TrimSpace(unified.Summary)
	if len(recentProgress) > 0 {
		last := recentProgress[len(recentProgress)-1]
		if verifyNote != "" {
			summary = last + " " + verifyNote
		} else {
			summary = last
		}
	} else if summary == "" {
		summary = fmt.Sprintf("Handoff draft synthesized from %s (%s/%s, status=%s).", sessionID, unified.Harness, unified.Model, unified.Status)
	}
	if err := s.scanControlCanary(summary); err != nil {
		writeBoundaryError(w, err)
		return
	}
	if len(summary) > maxHandoffSummaryBytes {
		summary = guidance.TruncateUTF8(summary, maxHandoffSummaryBytes)
	}

	recHarness := strings.TrimSpace(req.Harness)
	if recHarness == "" {
		recHarness = unified.Harness
		if unified.HarnessAlias != "" {
			recHarness = unified.HarnessAlias
		}
	}
	recModel := strings.TrimSpace(req.Model)
	if recModel == "" {
		recModel = unified.Model
	}
	effort := strings.TrimSpace(req.Effort)
	if effort == "" {
		effort = unified.Effort
	}

	pinned := append([]string(nil), unified.PinnedSkills...)
	if len(req.PinnedSkills) > 0 {
		pinned = append([]string(nil), req.PinnedSkills...)
	}

	draft := HandoffDraft{
		SourceSessionID:    sessionID,
		Goal:               goal,
		Summary:            summary,
		TouchedFiles:       touchedFiles,
		OpenQuestions:      openQuestions,
		PinnedSkills:       pinned,
		RecommendedHarness: recHarness,
		RecommendedModel:   recModel,
		Effort:             effort,
	}
	draft.DraftMarkdown = renderHandoffDraftMarkdown(draft, recentProgress)

	// Scrub deterministic draft BEFORE invoking any optional external LLM synthesizer so
	// stored secrets or runtime canaries can NEVER leak outbound to the synthesizer!
	cleanDraft, err := s.scrubHandoffDraft(draft)
	if err != nil {
		writeBoundaryError(w, err)
		return
	}

	if s.cfg.HandoffSynthesizer != nil {
		if err := s.scanControlCanary(unified.Repo); err != nil {
			writeBoundaryError(w, err)
			return
		}
		if err := s.checkStringsBackstop(unified.Repo); err != nil {
			writeBoundaryError(w, err)
			return
		}
		synth, serr := s.cfg.HandoffSynthesizer(r.Context(), HandoffDraftSynthesisInput{
			SessionID:          sessionID,
			RepoRoot:           unified.Repo,
			DeterministicDraft: cleanDraft,
		})
		if serr != nil {
			if errors.Is(serr, security.ErrCanaryLeak) || errors.Is(serr, security.ErrSecretDetected) {
				writeBoundaryError(w, serr)
				return
			}
		} else if strings.TrimSpace(synth.Goal) != "" && strings.TrimSpace(synth.DraftMarkdown) != "" {
			synth.SourceSessionID = sessionID
			cleanDraft, err = s.scrubHandoffDraft(synth)
			if err != nil {
				writeBoundaryError(w, err)
				return
			}
		}
	}

	if !s.checkJSONPayloadBackstop(w, cleanDraft) {
		return
	}
	s.recordAudit(sessionID, auditActorForRequest(r), "control.sessions.handoff.draft", "allow", cleanDraft.RecommendedHarness)
	writeControlJSON(w, http.StatusOK, cleanDraft)
}

func renderHandoffDraftMarkdown(d HandoffDraft, progress []string) string {
	var b strings.Builder
	b.WriteString("## Goal\n")
	b.WriteString(d.Goal)
	b.WriteString("\n\n## Summary\n")
	b.WriteString(d.Summary)
	if len(progress) > 0 {
		b.WriteString("\n\n## Recent Progress\n")
		start := 0
		if len(progress) > 5 {
			start = len(progress) - 5
		}
		for _, item := range progress[start:] {
			b.WriteString("- " + strings.ReplaceAll(item, "\n", " ") + "\n")
		}
	}
	b.WriteString("\n## Touched Files\n")
	if len(d.TouchedFiles) == 0 {
		b.WriteString("- (none recorded)\n")
	} else {
		for _, f := range d.TouchedFiles {
			b.WriteString("- `" + f + "`\n")
		}
	}
	b.WriteString("\n## Open Questions\n")
	if len(d.OpenQuestions) == 0 {
		b.WriteString("- None.\n")
	} else {
		for _, q := range d.OpenQuestions {
			b.WriteString("- " + strings.ReplaceAll(q, "\n", " ") + "\n")
		}
	}
	if len(d.PinnedSkills) > 0 {
		b.WriteString("\n## Pinned Skills\n")
		for _, sk := range d.PinnedSkills {
			b.WriteString("- " + sk + "\n")
		}
	}
	return strings.TrimSpace(b.String())
}

func (s *Server) handleSessionHandoffLaunch(w http.ResponseWriter, r *http.Request) {
	sessionID := strings.TrimSpace(r.PathValue("id"))
	target, found, err := s.lookupSessionTarget(r.Context(), sessionID)
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	if !found {
		writeControlError(w, http.StatusNotFound, "not_found", "session not found")
		return
	}

	var req struct {
		Goal          string    `json:"goal"`
		Summary       string    `json:"summary,omitempty"`
		DraftMarkdown string    `json:"draft_markdown"`
		Harness       string    `json:"harness,omitempty"`
		Model         string    `json:"model,omitempty"`
		Effort        string    `json:"effort,omitempty"`
		TrustMode     string    `json:"trust_mode,omitempty"`
		PinnedSkills  *[]string `json:"pinned_skills,omitempty"`
		TouchedFiles  []string  `json:"touched_files,omitempty"`
		OpenQuestions []string  `json:"open_questions,omitempty"`
	}
	if err := readJSONBody(w, r, &req); err != nil {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "malformed handoff launch request")
		return
	}

	goal := strings.TrimSpace(req.Goal)
	draftMD := strings.TrimSpace(req.DraftMarkdown)
	if goal == "" || len(goal) > maxHandoffGoalBytes || strings.ContainsRune(goal, '\x00') {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "handoff launch requires non-empty goal within size limit")
		return
	}
	if draftMD == "" || len(draftMD) > maxHandoffDraftMarkdownBytes || strings.ContainsRune(draftMD, '\x00') {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "handoff launch requires non-empty draft_markdown within size limit")
		return
	}
	if len(req.Summary) > maxHandoffSummaryBytes || strings.ContainsRune(req.Summary, '\x00') {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "handoff launch summary exceeds size limit or contains NUL")
		return
	}
	if len(req.TouchedFiles) > maxHandoffTouchedFiles {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "handoff launch touched_files exceeds maximum count")
		return
	}
	if len(req.OpenQuestions) > maxHandoffQuestions {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "handoff launch open_questions exceeds maximum count")
		return
	}

	if err := s.scanControlCanary(goal, req.Summary, draftMD, req.Harness, req.Model, req.Effort, req.TrustMode); err != nil {
		writeBoundaryError(w, err)
		return
	}
	if err := s.checkStringsBackstop(goal, req.Summary, draftMD, req.Harness, req.Model, req.Effort, req.TrustMode); err != nil {
		writeBoundaryError(w, err)
		return
	}

	effort, err := domain.ParseEffortLevel(req.Effort)
	if err != nil {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "invalid handoff effort level")
		return
	}

	var validatedFiles []string
	for _, rawF := range req.TouchedFiles {
		if err := s.scanControlCanary(rawF); err != nil {
			writeBoundaryError(w, err)
			return
		}
		if err := s.backstop.Check([]byte(rawF)); err != nil {
			writeBoundaryError(w, err)
			return
		}
		safe, perr := domain.NewSafeRelPath(strings.TrimSpace(rawF))
		if perr != nil {
			writeControlError(w, http.StatusBadRequest, "invalid_input", "handoff touched_files must contain safe repo-relative paths")
			return
		}
		validatedFiles = append(validatedFiles, safe.String())
	}

	for _, q := range req.OpenQuestions {
		if len(q) > maxHandoffOpenQuestionBytes || strings.ContainsRune(q, '\x00') {
			writeControlError(w, http.StatusBadRequest, "invalid_input", "handoff launch open_questions entry is invalid")
			return
		}
		if err := s.scanControlCanary(q); err != nil {
			writeBoundaryError(w, err)
			return
		}
		if err := s.backstop.Check([]byte(q)); err != nil {
			writeBoundaryError(w, err)
			return
		}
	}

	var pinnedSkills []string
	if req.PinnedSkills != nil {
		if len(*req.PinnedSkills) > 32 {
			writeControlError(w, http.StatusBadRequest, "invalid_input", "pinned_skills exceeds maximum count")
			return
		}
		for _, sk := range *req.PinnedSkills {
			if err := s.scanControlCanary(sk); err != nil {
				writeBoundaryError(w, err)
				return
			}
			if err := s.backstop.Check([]byte(sk)); err != nil {
				writeBoundaryError(w, err)
				return
			}
			trimmed := strings.TrimSpace(sk)
			if trimmed == "" || len(trimmed) > 64 || security.HasASCIIControlBytes(trimmed) {
				writeControlError(w, http.StatusBadRequest, "invalid_input", "invalid pinned_skills identifier")
				return
			}
			pinnedSkills = append(pinnedSkills, trimmed)
		}
	} else if triage, tfound, terr := s.store.GetSessionTriage(r.Context(), sessionID); terr == nil && tfound {
		pinnedSkills = append([]string(nil), triage.PinnedSkills...)
	}

	rawHarness := strings.ToLower(strings.TrimSpace(req.Harness))
	newHarness := ""
	newHarnessAlias := ""
	if rawHarness != "" {
		normH, alias, okH := normalizeSelectableHarness(rawHarness)
		if !okH {
			writeControlError(w, http.StatusBadRequest, "invalid_input", "invalid target harness for handoff launch")
			return
		}
		newHarness = normH
		newHarnessAlias = alias
	}

	now := s.now().UTC()
	actor := auditActorForRequest(r)
	childID, err := randomHexID("craft-")
	if err != nil {
		writeBoundaryError(w, err)
		return
	}

	var child domain.CraftSession
	switch target.kind {
	case domain.SessionKindCraft:
		src := *target.craft
		if newHarness == "" {
			newHarness = src.Harness
		}
		trustMode := src.Mode
		if strings.TrimSpace(req.TrustMode) != "" {
			tm, terr := domain.ParseCraftTrustMode(req.TrustMode)
			if terr != nil {
				writeControlError(w, http.StatusBadRequest, "invalid_input", "invalid handoff trust_mode")
				return
			}
			trustMode = tm
		}
		newModel := strings.TrimSpace(req.Model)
		if newModel == "" && newHarness == src.Harness {
			newModel = src.Model
		}
		child = domain.CraftSession{
			ID:              childID,
			RepoRoot:        src.RepoRoot,
			BaseCommit:      src.BaseCommit,
			Mode:            trustMode,
			Harness:         newHarness,
			Model:           newModel,
			BillingSource:   trustMode.DefaultBillingSource(),
			Status:          domain.CraftStatusActive,
			SourceSessionID: src.ID,
			SourceEntryID:   src.HeadEntryID,
			CreatedAt:       now,
			UpdatedAt:       now,
		}
	case domain.SessionKindRun:
		src := *target.run
		if newHarness == "" {
			newHarness = "native"
		}
		trustMode := domain.CraftTrustModeNativeLocal
		if strings.TrimSpace(req.TrustMode) != "" {
			tm, terr := domain.ParseCraftTrustMode(req.TrustMode)
			if terr != nil {
				writeControlError(w, http.StatusBadRequest, "invalid_input", "invalid handoff trust_mode")
				return
			}
			trustMode = tm
		}
		baseCommit := "HEAD"
		if snap, sfound, serr := s.store.GetSnapshot(r.Context(), src.ID); serr == nil && sfound && snap.BaseCommit != "" {
			baseCommit = snap.BaseCommit
		}
		child = domain.CraftSession{
			ID:              childID,
			RepoRoot:        src.Repo,
			BaseCommit:      baseCommit,
			Mode:            trustMode,
			Harness:         newHarness,
			Model:           strings.TrimSpace(req.Model),
			BillingSource:   trustMode.DefaultBillingSource(),
			Status:          domain.CraftStatusActive,
			SourceSessionID: src.ID,
			CreatedAt:       now,
			UpdatedAt:       now,
		}
	}

	entryID, err := randomHexID("ce-")
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	summary := strings.TrimSpace(req.Summary)
	if summary == "" {
		summary = goal
	}
	hoPayload := map[string]any{
		"parent_session_id": sessionID,
		"source_session":    sessionID,
		"goal":              goal,
		"summary":           summary,
		"draft_markdown":    draftMD,
		"text":              draftMD,
		"harness":           child.Harness,
		"model":             child.Model,
		"author":            actor,
	}
	if effort != "" {
		hoPayload["effort"] = effort
	}
	if newHarnessAlias != "" {
		hoPayload["harness_alias"] = newHarnessAlias
	}
	if len(pinnedSkills) > 0 {
		hoPayload["pinned_skills"] = pinnedSkills
	}
	if len(validatedFiles) > 0 {
		hoPayload["touched_files"] = validatedFiles
	}
	if len(req.OpenQuestions) > 0 {
		hoPayload["open_questions"] = req.OpenQuestions
	}
	payloadRaw, merr := json.Marshal(hoPayload)
	if merr != nil {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "cannot encode handoff entry")
		return
	}
	// Scan all inherited parent fields, pinned skills, and serialized entry payload for
	// runtime canaries BEFORE persisting the child session so a canary abort leaves zero
	// orphaned rows in SQLite.
	if err := s.scanControlCanary(child.RepoRoot, child.BaseCommit, child.Model, actor, string(payloadRaw)); err != nil {
		writeBoundaryError(w, err)
		return
	}
	if err := s.scanControlCanary(pinnedSkills...); err != nil {
		writeBoundaryError(w, err)
		return
	}
	storedChild, storedEntries, err := s.store.CreateCraftSessionWithEntriesAtomic(
		r.Context(),
		child,
		[]domain.CraftEntry{{
			ID:          entryID,
			SessionID:   child.ID,
			Kind:        domain.CraftEntryHandoff,
			PayloadJSON: string(payloadRaw),
			CreatedAt:   now,
		}},
		pinnedSkills,
		validatedFiles,
		child.BaseCommit,
	)
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	child = storedChild
	appended := storedEntries[0]

	unified, err := s.assembleUnifiedSession(r.Context(), sessionTarget{kind: domain.SessionKindCraft, craft: &child})
	if err != nil {
		writeBoundaryError(w, err)
		return
	}

	respPayload := map[string]any{
		"session_id":        child.ID,
		"parent_session_id": sessionID,
		"handoff_entry_id":  appended.ID,
		"summary":           summary,
		"session":           unified,
	}
	if !s.checkJSONPayloadBackstop(w, respPayload) {
		return
	}

	s.sseHub.publishSession(child.ID, appended.Seq, craftEntryToEvent(appended))
	s.notifySSE(sessionID)
	s.notifySSE(child.ID)
	s.publishSessionUpdated(child.ID, "handoff.launch")
	s.recordAudit(child.ID, actor, "control.sessions.handoff.launch", "allow", sessionID)

	writeControlJSON(w, http.StatusCreated, respPayload)
}

func (s *Server) handleSessionGuidance(w http.ResponseWriter, r *http.Request) {
	sessionID := strings.TrimSpace(r.PathValue("id"))
	target, found, err := s.lookupSessionTarget(r.Context(), sessionID)
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	if !found {
		writeControlError(w, http.StatusNotFound, "not_found", "session not found")
		return
	}

	var repoRoot string
	switch target.kind {
	case domain.SessionKindCraft:
		repoRoot = target.craft.RepoRoot
	case domain.SessionKindRun:
		repoRoot = target.run.Repo
	}

	var pinnedSkills []string
	if triage, tfound, terr := s.store.GetSessionTriage(r.Context(), sessionID); terr == nil && tfound {
		pinnedSkills = append([]string(nil), triage.PinnedSkills...)
	}
	touchedFiles := s.collectSessionTouchedFiles(r.Context(), target, sessionID)

	resp := map[string]any{
		"session_id":            sessionID,
		"repo_root":             repoRoot,
		"repo_accessible":       false,
		"pinned_skills":         pinnedSkills,
		"touched_files":         touchedFiles,
		"guidance_docs":         []guidance.GuidanceDoc{},
		"available_skills":      []guidance.SkillDoc{},
		"active_skills":         []guidance.SkillDoc{},
		"checks":                []guidance.CheckDoc{},
		"matched_checks":        []guidance.CheckDoc{},
		"effective_mcp_servers": guidance.FilterAllowedMCPServers(s.cfg.AllowedMCPServers, nil),
		"total_bytes":           0,
	}

	if info, statErr := os.Stat(repoRoot); statErr == nil && info.IsDir() {
		bundle, gerr := guidance.Load(guidance.LoadOptions{
			RepoRoot:      repoRoot,
			TouchedPaths:  touchedFiles,
			PinnedSkills:  pinnedSkills,
			UserSkillsDir: s.cfg.UserSkillsDir,
			Backstop:      s.backstop,
			Canary:        s.cfg.Canary,
		})
		if gerr != nil {
			writeBoundaryError(w, gerr)
			return
		}
		resp["repo_accessible"] = true
		resp["guidance_docs"] = bundle.Docs
		resp["available_skills"] = bundle.AvailableSkills
		resp["active_skills"] = bundle.ActiveSkills
		resp["checks"] = bundle.Checks
		resp["matched_checks"] = bundle.MatchedChecks
		resp["effective_mcp_servers"] = guidance.FilterBundleMCPServers(s.cfg.AllowedMCPServers, bundle)
		if len(bundle.Warnings) > 0 {
			resp["warnings"] = bundle.Warnings
		}
		if bundle.MCPFailClosed {
			resp["mcp_fail_closed"] = true
		}
		resp["total_bytes"] = bundle.TotalBytes
		resp["redacted"] = bundle.Redacted
	}

	if !s.checkJSONPayloadBackstop(w, resp) {
		return
	}
	writeControlJSON(w, http.StatusOK, resp)
}
