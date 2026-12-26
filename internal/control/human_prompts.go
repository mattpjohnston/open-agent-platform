package control

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

func (s *Server) wave2Store() (store.Wave2Store, bool) {
	if s == nil || s.store == nil {
		return nil, false
	}
	w2, ok := s.store.(store.Wave2Store)
	return w2, ok
}

func (s *Server) listPendingHumanPromptCounts(ctx context.Context) map[string]int {
	w2, ok := s.wave2Store()
	if !ok {
		return map[string]int{}
	}
	counts, err := w2.ListPendingHumanPromptCounts(ctx)
	if err != nil || counts == nil {
		return map[string]int{}
	}
	return counts
}

func (s *Server) countPendingHumanPromptsForSession(ctx context.Context, sessionID string) int {
	w2, ok := s.wave2Store()
	if !ok {
		return 0
	}
	list, err := w2.ListHumanPrompts(ctx, sessionID)
	if err != nil {
		return 0
	}
	n := 0
	for _, p := range list {
		if p.Status == domain.HumanPromptStatusPending {
			n++
		}
	}
	return n
}

func (s *Server) handleListSessionPrompts(w http.ResponseWriter, r *http.Request) {
	sessionID := strings.TrimSpace(r.PathValue("id"))
	if _, found, err := s.lookupSessionTarget(r.Context(), sessionID); err != nil {
		writeBoundaryError(w, err)
		return
	} else if !found {
		writeControlError(w, http.StatusNotFound, "not_found", "session not found")
		return
	}
	w2, ok := s.wave2Store()
	if !ok {
		writeControlJSON(w, http.StatusOK, map[string]any{"prompts": []domain.HumanPromptRequest{}})
		return
	}
	prompts, err := w2.ListHumanPrompts(r.Context(), sessionID)
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	if prompts == nil {
		prompts = []domain.HumanPromptRequest{}
	}
	resp := map[string]any{"prompts": prompts}
	if !s.checkJSONPayloadBackstop(w, resp) {
		return
	}
	writeControlJSON(w, http.StatusOK, resp)
}

func (s *Server) handleCreateSessionPrompt(w http.ResponseWriter, r *http.Request) {
	sessionID := strings.TrimSpace(r.PathValue("id"))
	if _, found, err := s.lookupSessionTarget(r.Context(), sessionID); err != nil {
		writeBoundaryError(w, err)
		return
	} else if !found {
		writeControlError(w, http.StatusNotFound, "not_found", "session not found")
		return
	}
	w2, ok := s.wave2Store()
	if !ok {
		writeControlError(w, http.StatusNotImplemented, "unsupported", "human prompt persistence unavailable")
		return
	}

	var req struct {
		ID          string                     `json:"id,omitempty"`
		Kind        string                     `json:"kind"`
		Title       string                     `json:"title"`
		Description string                     `json:"description,omitempty"`
		Source      string                     `json:"source,omitempty"`
		MultiSelect bool                       `json:"multi_select,omitempty"`
		AllowOther  bool                       `json:"allow_other,omitempty"`
		Options     []domain.HumanPromptOption `json:"options,omitempty"`
		Fields      []domain.HumanPromptField  `json:"fields,omitempty"`
	}
	if err := readJSONBody(w, r, &req); err != nil {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "malformed human prompt request")
		return
	}

	promptID := strings.TrimSpace(req.ID)
	if promptID == "" {
		var idErr error
		promptID, idErr = randomHexID("hp-")
		if idErr != nil {
			writeBoundaryError(w, idErr)
			return
		}
	}
	kind := domain.HumanPromptKind(strings.ToLower(strings.TrimSpace(req.Kind)))
	if kind == "" {
		if len(req.Fields) > 0 {
			kind = domain.HumanPromptKindForm
		} else {
			kind = domain.HumanPromptKindChoice
		}
	}

	prompt := domain.HumanPromptRequest{
		ID:          promptID,
		SessionID:   sessionID,
		Kind:        kind,
		Title:       strings.TrimSpace(req.Title),
		Description: strings.TrimSpace(req.Description),
		Source:      strings.TrimSpace(req.Source),
		MultiSelect: req.MultiSelect,
		AllowOther:  req.AllowOther,
		Options:     req.Options,
		Fields:      req.Fields,
		Status:      domain.HumanPromptStatusPending,
		CreatedAt:   s.now().UTC(),
	}
	if err := prompt.Validate(); err != nil {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "invalid human prompt schema")
		return
	}
	if err := w2.CreateHumanPrompt(r.Context(), prompt); err != nil {
		writeBoundaryError(w, err)
		return
	}

	actor := auditActorForRequest(r)
	s.notifySSE(sessionID)
	s.publishSessionUpdated(sessionID, "human_prompt")
	s.recordAudit(sessionID, actor, "control.sessions.prompt.create", "allow", prompt.ID)
	writeControlJSON(w, http.StatusCreated, prompt)
}

func (s *Server) handleRespondSessionPrompt(w http.ResponseWriter, r *http.Request) {
	sessionID := strings.TrimSpace(r.PathValue("id"))
	promptID := strings.TrimSpace(r.PathValue("pid"))
	if _, found, err := s.lookupSessionTarget(r.Context(), sessionID); err != nil {
		writeBoundaryError(w, err)
		return
	} else if !found {
		writeControlError(w, http.StatusNotFound, "not_found", "session not found")
		return
	}
	w2, ok := s.wave2Store()
	if !ok {
		writeControlError(w, http.StatusNotImplemented, "unsupported", "human prompt persistence unavailable")
		return
	}

	existing, found, err := w2.GetHumanPrompt(r.Context(), sessionID, promptID)
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	if !found {
		writeControlError(w, http.StatusNotFound, "not_found", "human prompt not found")
		return
	}
	if existing.Status != domain.HumanPromptStatusPending {
		writeControlError(w, http.StatusConflict, "invalid_state", "human prompt already resolved")
		return
	}

	var req struct {
		Action    string            `json:"action,omitempty"` // respond (default) | cancel
		Selected  []string          `json:"selected,omitempty"`
		OtherText string            `json:"other_text,omitempty"`
		Values    map[string]string `json:"values,omitempty"`
	}
	if err := readJSONBody(w, r, &req); err != nil {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "malformed human prompt response")
		return
	}

	actor := auditActorForRequest(r)
	now := s.now().UTC()
	status := domain.HumanPromptStatusResolved
	responseJSON := ""

	if strings.EqualFold(strings.TrimSpace(req.Action), "cancel") {
		status = domain.HumanPromptStatusCancelled
		responseJSON = `{"cancelled":true}`
	} else {
		ans := domain.HumanPromptAnswer{
			Selected:  req.Selected,
			OtherText: strings.TrimSpace(req.OtherText),
			Values:    req.Values,
		}
		if err := existing.ValidateAnswer(ans); err != nil {
			writeControlError(w, http.StatusBadRequest, "invalid_input", "human prompt response violates prompt schema")
			return
		}
		rawAns, merr := json.Marshal(ans)
		if merr != nil {
			writeControlError(w, http.StatusBadRequest, "invalid_input", "cannot encode human prompt answer")
			return
		}
		if err := s.backstop.Check(rawAns); err != nil {
			writeBoundaryError(w, err)
			return
		}
		responseJSON = string(rawAns)
	}

	resolved, found, err := w2.ResolveHumanPrompt(r.Context(), sessionID, promptID, status, responseJSON, actor, now)
	if err != nil {
		if errors.Is(err, security.ErrGateBlocked) {
			writeControlError(w, http.StatusConflict, "invalid_state", "human prompt already resolved")
			return
		}
		writeBoundaryError(w, err)
		return
	}
	if !found {
		writeControlError(w, http.StatusNotFound, "not_found", "human prompt not found")
		return
	}

	s.notifySSE(sessionID)
	s.publishServerRequestResolved(sessionID, "human_prompt", resolved.ID, string(resolved.Status), actor)
	s.recordAudit(sessionID, actor, "control.sessions.prompt.respond", "allow", resolved.ID)
	writeControlJSON(w, http.StatusOK, resolved)
}
