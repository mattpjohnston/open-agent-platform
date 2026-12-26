package control

import (
	"fmt"
	"net/http"
	"strings"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

// SandboxedPrototypeCSP is the strict zero-egress Content-Security-Policy enforced on
// sandboxed HTML UI prototype documents (paired with HTTP `sandbox allow-scripts; frame-ancestors 'self'`
// and <iframe sandbox="allow-scripts"> without allow-same-origin).
const SandboxedPrototypeCSP = "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src data:; connect-src 'none'; form-action 'none'; base-uri 'none'"

// SandboxedPrototypeHTTPCSP is the full HTTP response CSP header enforcing opaque-origin
// sandboxing even if a prototype preview URL is opened directly in a top-level browser tab.
const SandboxedPrototypeHTTPCSP = "sandbox allow-scripts; frame-ancestors 'self'; " + SandboxedPrototypeCSP

const prototypeAuthCookieName = "oap_proto_sess"

func (s *Server) publishArtifactUpdated(sessionID, artifactID string, revision int64, reason string) {
	if s == nil || s.sseHub == nil {
		return
	}
	hasGlobal := s.sseHub.hasGlobalSubscribers()
	hasSess := s.sseHub.hasSessionSubscribers(sessionID)
	if !hasGlobal && !hasSess {
		return
	}
	payload := map[string]any{
		"type":        "artifact/updated",
		"session_id":  sessionID,
		"artifact_id": artifactID,
		"revision":    revision,
		"reason":      reason,
		"updated_at":  s.now().UTC().Format("2006-01-02T15:04:05.999999999Z"),
	}
	if hasSess {
		s.sseHub.publishSession(sessionID, 0, payload)
	}
	if hasGlobal {
		s.sseHub.publishGlobal(payload)
	}
}

func (s *Server) handleListSessionArtifacts(w http.ResponseWriter, r *http.Request) {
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
		writeControlJSON(w, http.StatusOK, map[string]any{"artifacts": []domain.SessionArtifact{}})
		return
	}
	list, err := w2.ListSessionArtifacts(r.Context(), sessionID)
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	if list == nil {
		list = []domain.SessionArtifact{}
	}
	resp := map[string]any{"artifacts": list}
	if !s.checkJSONPayloadBackstop(w, resp) {
		return
	}
	writeControlJSON(w, http.StatusOK, resp)
}

func (s *Server) handleCreateSessionArtifact(w http.ResponseWriter, r *http.Request) {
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
		writeControlError(w, http.StatusNotImplemented, "unsupported", "artifact persistence unavailable")
		return
	}

	var req struct {
		ID      string `json:"id,omitempty"`
		Title   string `json:"title"`
		Kind    string `json:"kind,omitempty"`
		Content string `json:"content"`
	}
	if err := readJSONBody(w, r, &req); err != nil {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "malformed artifact create request")
		return
	}
	kind, err := domain.ParseArtifactKind(req.Kind)
	if err != nil {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "artifact kind must be markdown, html_prototype, or mermaid")
		return
	}
	artID := strings.TrimSpace(req.ID)
	if artID == "" {
		var idErr error
		artID, idErr = randomHexID("art-")
		if idErr != nil {
			writeBoundaryError(w, idErr)
			return
		}
	}
	actor := auditActorForRequest(r)
	now := s.now().UTC()
	art := domain.SessionArtifact{
		ID:        artID,
		SessionID: sessionID,
		Title:     strings.TrimSpace(req.Title),
		Kind:      kind,
		Content:   req.Content,
		Revision:  1,
		UpdatedBy: actor,
		CreatedAt: now,
		UpdatedAt: now,
	}
	if err := art.Validate(); err != nil {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "invalid artifact payload")
		return
	}
	if err := w2.CreateSessionArtifact(r.Context(), art); err != nil {
		writeBoundaryError(w, err)
		return
	}

	s.notifySSE(sessionID)
	s.publishArtifactUpdated(sessionID, art.ID, art.Revision, "created")
	s.recordAudit(sessionID, actor, "control.sessions.artifact.create", "allow", art.ID)
	writeControlJSON(w, http.StatusCreated, art)
}

func (s *Server) handleGetSessionArtifact(w http.ResponseWriter, r *http.Request) {
	sessionID := strings.TrimSpace(r.PathValue("id"))
	artID := strings.TrimSpace(r.PathValue("aid"))
	if _, found, err := s.lookupSessionTarget(r.Context(), sessionID); err != nil {
		writeBoundaryError(w, err)
		return
	} else if !found {
		writeControlError(w, http.StatusNotFound, "not_found", "session not found")
		return
	}
	w2, ok := s.wave2Store()
	if !ok {
		writeControlError(w, http.StatusNotFound, "not_found", "artifact not found")
		return
	}
	art, found, err := w2.GetSessionArtifact(r.Context(), sessionID, artID)
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	if !found {
		writeControlError(w, http.StatusNotFound, "not_found", "artifact not found")
		return
	}
	comments, err := w2.ListArtifactComments(r.Context(), sessionID, artID)
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	if comments == nil {
		comments = []domain.ArtifactComment{}
	}
	resp := map[string]any{
		"artifact": art,
		"comments": comments,
	}
	if !s.checkJSONPayloadBackstop(w, resp) {
		return
	}
	writeControlJSON(w, http.StatusOK, resp)
}

func (s *Server) handleUpdateSessionArtifact(w http.ResponseWriter, r *http.Request) {
	sessionID := strings.TrimSpace(r.PathValue("id"))
	artID := strings.TrimSpace(r.PathValue("aid"))
	if _, found, err := s.lookupSessionTarget(r.Context(), sessionID); err != nil {
		writeBoundaryError(w, err)
		return
	} else if !found {
		writeControlError(w, http.StatusNotFound, "not_found", "session not found")
		return
	}
	w2, ok := s.wave2Store()
	if !ok {
		writeControlError(w, http.StatusNotImplemented, "unsupported", "artifact persistence unavailable")
		return
	}

	var req struct {
		Title            string `json:"title,omitempty"`
		Content          string `json:"content"`
		ExpectedRevision int64  `json:"expected_revision"`
	}
	if err := readJSONBody(w, r, &req); err != nil {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "malformed artifact update request")
		return
	}
	if req.ExpectedRevision < 1 {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "expected_revision must be >= 1")
		return
	}

	actor := auditActorForRequest(r)
	updated, conflict, found, err := w2.UpdateSessionArtifactCAS(
		r.Context(),
		sessionID,
		artID,
		req.Title,
		req.Content,
		actor,
		req.ExpectedRevision,
		s.now().UTC(),
	)
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	if !found {
		writeControlError(w, http.StatusNotFound, "not_found", "artifact not found")
		return
	}
	if conflict != nil {
		payload := map[string]any{
			"error":             "revision_conflict",
			"artifact_id":       conflict.ArtifactID,
			"expected_revision": conflict.ExpectedRevision,
			"server_revision":   conflict.ServerRevision,
			"server_content":    conflict.ServerContent,
			"base_content":      conflict.BaseContent,
			"merged_content":    conflict.MergedContent,
			"has_conflict":      conflict.HasConflict,
			"conflict_blocks":   conflict.ConflictBlocks,
		}
		if !s.checkJSONPayloadBackstop(w, payload) {
			return
		}
		writeControlJSON(w, http.StatusConflict, payload)
		return
	}

	s.notifySSE(sessionID)
	s.publishArtifactUpdated(sessionID, updated.ID, updated.Revision, "updated")
	s.recordAudit(sessionID, actor, "control.sessions.artifact.update", "allow", updated.ID)
	writeControlJSON(w, http.StatusOK, updated)
}

func (s *Server) handleListArtifactComments(w http.ResponseWriter, r *http.Request) {
	sessionID := strings.TrimSpace(r.PathValue("id"))
	artID := strings.TrimSpace(r.PathValue("aid"))
	if _, found, err := s.lookupSessionTarget(r.Context(), sessionID); err != nil {
		writeBoundaryError(w, err)
		return
	} else if !found {
		writeControlError(w, http.StatusNotFound, "not_found", "session not found")
		return
	}
	w2, ok := s.wave2Store()
	if !ok {
		writeControlJSON(w, http.StatusOK, map[string]any{"comments": []domain.ArtifactComment{}})
		return
	}
	if _, found, err := w2.GetSessionArtifact(r.Context(), sessionID, artID); err != nil {
		writeBoundaryError(w, err)
		return
	} else if !found {
		writeControlError(w, http.StatusNotFound, "not_found", "artifact not found")
		return
	}
	comments, err := w2.ListArtifactComments(r.Context(), sessionID, artID)
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	if comments == nil {
		comments = []domain.ArtifactComment{}
	}
	resp := map[string]any{"comments": comments}
	if !s.checkJSONPayloadBackstop(w, resp) {
		return
	}
	writeControlJSON(w, http.StatusOK, resp)
}

func (s *Server) handleCreateArtifactComment(w http.ResponseWriter, r *http.Request) {
	sessionID := strings.TrimSpace(r.PathValue("id"))
	artID := strings.TrimSpace(r.PathValue("aid"))
	if _, found, err := s.lookupSessionTarget(r.Context(), sessionID); err != nil {
		writeBoundaryError(w, err)
		return
	} else if !found {
		writeControlError(w, http.StatusNotFound, "not_found", "session not found")
		return
	}
	w2, ok := s.wave2Store()
	if !ok {
		writeControlError(w, http.StatusNotImplemented, "unsupported", "artifact persistence unavailable")
		return
	}
	art, found, err := w2.GetSessionArtifact(r.Context(), sessionID, artID)
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	if !found {
		writeControlError(w, http.StatusNotFound, "not_found", "artifact not found")
		return
	}

	var req struct {
		StartLine int    `json:"start_line"`
		EndLine   int    `json:"end_line"`
		Quote     string `json:"quote,omitempty"`
		Body      string `json:"body"`
	}
	if err := readJSONBody(w, r, &req); err != nil {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "malformed artifact comment request")
		return
	}
	cid, err := randomHexID("ac-")
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	actor := auditActorForRequest(r)
	endLine := req.EndLine
	if endLine == 0 {
		endLine = req.StartLine
	}
	comment := domain.ArtifactComment{
		ID:         cid,
		ArtifactID: artID,
		SessionID:  sessionID,
		StartLine:  req.StartLine,
		EndLine:    endLine,
		Quote:      strings.TrimSpace(req.Quote),
		Body:       strings.TrimSpace(req.Body),
		Author:     actor,
		Resolved:   false,
		CreatedAt:  s.now().UTC(),
	}
	if err := comment.Validate(); err != nil {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "invalid artifact comment")
		return
	}
	if err := w2.CreateArtifactComment(r.Context(), comment); err != nil {
		writeBoundaryError(w, err)
		return
	}

	s.notifySSE(sessionID)
	s.publishArtifactUpdated(sessionID, art.ID, art.Revision, "comment")
	s.recordAudit(sessionID, actor, "control.sessions.artifact.comment", "allow", comment.ID)
	writeControlJSON(w, http.StatusCreated, comment)
}

// handleArtifactPreviewSession mints a short-lived path-scoped HttpOnly SameSite=Strict cookie
// for loading an html_prototype artifact inside a strictly sandboxed <iframe sandbox="allow-scripts">.
func (s *Server) handleArtifactPreviewSession(w http.ResponseWriter, r *http.Request) {
	sessionID := strings.TrimSpace(r.PathValue("id"))
	artID := strings.TrimSpace(r.PathValue("aid"))
	if _, found, err := s.lookupSessionTarget(r.Context(), sessionID); err != nil {
		writeBoundaryError(w, err)
		return
	} else if !found {
		writeControlError(w, http.StatusNotFound, "not_found", "session not found")
		return
	}
	w2, ok := s.wave2Store()
	if !ok {
		writeControlError(w, http.StatusNotFound, "not_found", "artifact not found")
		return
	}
	art, found, err := w2.GetSessionArtifact(r.Context(), sessionID, artID)
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	if !found || art.Kind != domain.ArtifactKindHTMLPrototype {
		writeControlError(w, http.StatusNotFound, "not_found", "html prototype artifact not found")
		return
	}
	principal, authMethod, _, _ := s.authenticateRequest(r, false)
	role := effectivePrincipalRole(principal, authMethod)
	subject := auditActorForRequest(r)
	tok, err := s.portalAuth.mint("prototype", sessionID, artID, role, subject, s.now().UTC())
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	previewPath := fmt.Sprintf("/api/v1/sessions/%s/artifacts/%s/preview", sessionID, artID)
	cookie := &http.Cookie{ //nolint:gosec // HttpOnly and SameSite=Strict enforced; Secure enabled on TLS/HTTPS and false only on local HTTP loopback (2026-12-24)
		Name:     prototypeAuthCookieName,
		Value:    tok,
		Path:     previewPath,
		MaxAge:   int(defaultScopedIframeAuthTTL.Seconds()),
		HttpOnly: true,
		Secure:   s.cookieSecure(r),
		SameSite: http.SameSiteStrictMode,
	}
	http.SetCookie(w, cookie)
	w.Header().Set("Cache-Control", "no-store")
	writeControlJSON(w, http.StatusOK, map[string]any{
		"preview_url": previewPath,
		"csp":         SandboxedPrototypeCSP,
	})
}

// handleArtifactPreview serves an html_prototype artifact strictly behind authentication and
// enforces zero-egress CSP headers + injected meta CSP so <iframe sandbox="allow-scripts">
// executes inline prototype scripts in an opaque origin with zero network or parent-origin access.
func (s *Server) handleArtifactPreview(w http.ResponseWriter, r *http.Request) {
	sessionID := strings.TrimSpace(r.PathValue("id"))
	artID := strings.TrimSpace(r.PathValue("aid"))
	if _, _, statusCode, ok := s.authenticateScopedIframeRequest(r, "prototype", sessionID, artID, prototypeAuthCookieName); !ok {
		if statusCode == http.StatusForbidden {
			writeControlError(w, http.StatusForbidden, "csrf_denied", "cross-site prototype preview request rejected")
			return
		}
		writeControlError(w, http.StatusUnauthorized, "unauthorized", "invalid or missing control token")
		return
	}
	w2, ok := s.wave2Store()
	if !ok {
		writeControlError(w, http.StatusNotFound, "not_found", "artifact not found")
		return
	}
	art, found, err := w2.GetSessionArtifact(r.Context(), sessionID, artID)
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	if !found || art.Kind != domain.ArtifactKindHTMLPrototype {
		writeControlError(w, http.StatusNotFound, "not_found", "html prototype artifact not found")
		return
	}
	if err := s.backstop.Check([]byte(art.Content)); err != nil {
		writeBoundaryError(w, err)
		return
	}

	doc := buildSandboxedPrototypeDocument(art.Content)
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", SandboxedPrototypeHTTPCSP)
	w.Header().Set("X-Frame-Options", "SAMEORIGIN")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(doc)) //nolint:gosec // serves strictly sandboxed CSP-locked HTML prototype inside opaque origin (2026-12-24)
}

func indexOpenTagASCIIFold(raw, lowerTag string) int {
	n := len(lowerTag)
	if n == 0 || len(raw) < n+1 {
		return -1
	}
	offset := 0
	for offset <= len(raw)-n-1 {
		rel := indexASCIIFold(raw[offset:], lowerTag)
		if rel < 0 {
			return -1
		}
		idx := offset + rel
		nextPos := idx + n
		if nextPos < len(raw) {
			c := raw[nextPos]
			if c == '>' || c == '/' || c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' {
				return idx
			}
		}
		offset = idx + 1
	}
	return -1
}

func buildSandboxedPrototypeDocument(rawHTML string) string {
	metaTag := `<meta http-equiv="Content-Security-Policy" content="` + SandboxedPrototypeCSP + `">`
	if headIdx := indexOpenTagASCIIFold(rawHTML, "<head"); headIdx >= 0 {
		if closeRel := strings.IndexByte(rawHTML[headIdx:], '>'); closeRel >= 0 {
			pos := headIdx + closeRel + 1
			return rawHTML[:pos] + metaTag + rawHTML[pos:]
		}
	}
	if htmlIdx := indexOpenTagASCIIFold(rawHTML, "<html"); htmlIdx >= 0 {
		if closeRel := strings.IndexByte(rawHTML[htmlIdx:], '>'); closeRel >= 0 {
			pos := htmlIdx + closeRel + 1
			return rawHTML[:pos] + "<head>" + metaTag + "</head>" + rawHTML[pos:]
		}
	}
	return "<!doctype html><html><head><meta charset=\"utf-8\">" + metaTag + "</head><body>" + rawHTML + "</body></html>"
}

// Ensure store.ArtifactConflictPayload stays wired cleanly.
var _ *store.ArtifactConflictPayload
