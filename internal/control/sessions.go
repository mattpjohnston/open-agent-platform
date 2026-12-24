package control

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/routing"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

const (
	defaultEphemeralSecretTTL = 15 * time.Minute
	maxEphemeralSecrets       = 256
	maxEphemeralSecretBytes   = 16 << 10
)

type ephemeralSecretEntry struct {
	keyName   string
	value     []byte
	expiresAt time.Time
}

// ephemeralSecretSink holds host-bound operator-provided secrets strictly in process memory
// with bounded capacity, TTL expiry, and explicit byte zeroization. Secrets placed here are
// never written to SQLite, transcripts, events, audit logs, or HTTP responses.
type ephemeralSecretSink struct {
	mu      sync.Mutex
	ttl     time.Duration
	maxSize int
	entries map[string]ephemeralSecretEntry
}

func newEphemeralSecretSink(ttl time.Duration, maxSize int) *ephemeralSecretSink {
	if ttl <= 0 {
		ttl = defaultEphemeralSecretTTL
	}
	if maxSize <= 0 {
		maxSize = maxEphemeralSecrets
	}
	return &ephemeralSecretSink{
		ttl:     ttl,
		maxSize: maxSize,
		entries: make(map[string]ephemeralSecretEntry),
	}
}

func ephemeralSecretKey(sessionID, secretID string) string {
	return sessionID + "\x00" + secretID
}

func zeroizeBytes(b []byte) {
	clear(b)
}

func (es *ephemeralSecretSink) pruneExpiredLocked(now time.Time) {
	for k, e := range es.entries {
		if !e.expiresAt.After(now) {
			zeroizeBytes(e.value)
			delete(es.entries, k)
		}
	}
}

func (es *ephemeralSecretSink) put(sessionID, secretID, keyName string, rawValue []byte, now time.Time) {
	if es == nil {
		return
	}
	es.mu.Lock()
	defer es.mu.Unlock()
	es.pruneExpiredLocked(now)

	k := ephemeralSecretKey(sessionID, secretID)
	if old, ok := es.entries[k]; ok {
		zeroizeBytes(old.value)
		delete(es.entries, k)
	}
	// Evict oldest entry when capacity is reached so memory stays strictly bounded.
	if len(es.entries) >= es.maxSize {
		var oldestKey string
		var oldestExp time.Time
		for ek, ev := range es.entries {
			if oldestKey == "" || ev.expiresAt.Before(oldestExp) {
				oldestKey = ek
				oldestExp = ev.expiresAt
			}
		}
		if oldestKey != "" {
			zeroizeBytes(es.entries[oldestKey].value)
			delete(es.entries, oldestKey)
		}
	}

	copied := make([]byte, len(rawValue))
	copy(copied, rawValue)
	es.entries[k] = ephemeralSecretEntry{
		keyName:   keyName,
		value:     copied,
		expiresAt: now.Add(es.ttl),
	}
}

func (es *ephemeralSecretSink) has(sessionID, secretID string, now time.Time) bool {
	if es == nil {
		return false
	}
	es.mu.Lock()
	defer es.mu.Unlock()
	es.pruneExpiredLocked(now)
	_, ok := es.entries[ephemeralSecretKey(sessionID, secretID)]
	return ok
}

func (es *ephemeralSecretSink) consume(sessionID, secretID string, now time.Time) (string, []byte, bool) {
	if es == nil {
		return "", nil, false
	}
	es.mu.Lock()
	defer es.mu.Unlock()
	es.pruneExpiredLocked(now)
	k := ephemeralSecretKey(sessionID, secretID)
	entry, ok := es.entries[k]
	if !ok {
		return "", nil, false
	}
	out := make([]byte, len(entry.value))
	copy(out, entry.value)
	zeroizeBytes(entry.value)
	delete(es.entries, k)
	return entry.keyName, out, true
}

func (es *ephemeralSecretSink) close() {
	if es == nil {
		return
	}
	es.mu.Lock()
	defer es.mu.Unlock()
	for k, e := range es.entries {
		zeroizeBytes(e.value)
		delete(es.entries, k)
	}
}

type sessionTarget struct {
	kind  domain.SessionKind
	craft *domain.CraftSession
	run   *domain.Run
}

func (s *Server) lookupSessionTarget(ctx context.Context, sessionID string) (sessionTarget, bool, error) {
	if _, err := domain.NewCraftSessionID(sessionID); err != nil {
		return sessionTarget{}, false, security.InvalidInputError("invalid session id")
	}
	cs, found, err := s.store.GetCraftSession(ctx, sessionID)
	if err != nil {
		return sessionTarget{}, false, err
	}
	if found {
		cp := cs
		return sessionTarget{kind: domain.SessionKindCraft, craft: &cp}, true, nil
	}
	run, rfound, rerr := s.store.GetRun(ctx, sessionID)
	if rerr != nil {
		return sessionTarget{}, false, rerr
	}
	if rfound {
		rp := run
		return sessionTarget{kind: domain.SessionKindRun, run: &rp}, true, nil
	}
	return sessionTarget{}, false, nil
}

func (s *Server) buildUnifiedSessionFromCraft(
	cs domain.CraftSession,
	triage domain.SessionTriageState,
	pendingApprovals, pendingSecrets, pendingGates, turnCount int,
	summary string,
) domain.UnifiedSession {
	provider := ""
	if cs.RoutingDecision != nil {
		provider = cs.RoutingDecision.Selected.Provider
	}
	branch := ""
	if cs.BaseCommit != "" {
		branch = cs.BaseCommit
		if len(branch) > 12 {
			branch = branch[:12]
		}
	}
	bucket := domain.DeriveTriageBucket(triage.ManualBucket, string(cs.Status), pendingApprovals, pendingSecrets, pendingGates)
	return domain.UnifiedSession{
		ID:                cs.ID,
		Kind:              domain.SessionKindCraft,
		TriageBucket:      bucket,
		ManualTriage:      triage.ManualBucket,
		Status:            string(cs.Status),
		Mode:              domain.RunModeCraft,
		TrustMode:         cs.Mode,
		BillingSource:     cs.BillingSource,
		Repo:              cs.RepoRoot,
		Branch:            branch,
		WorktreePath:      cs.WorktreePath,
		Harness:           cs.Harness,
		Model:             cs.Model,
		Provider:          provider,
		RoutingDecision:   cs.RoutingDecision,
		Summary:           summary,
		PinnedSkills:      append([]string(nil), triage.PinnedSkills...),
		PendingApprovals:  pendingApprovals,
		PendingSecrets:    pendingSecrets,
		PendingGates:      pendingGates,
		TurnCount:         turnCount,
		BaroReportSummary: triage.BaroReport,
		SourceSessionID:   cs.SourceSessionID,
		HeadEntryID:       cs.HeadEntryID,
		CreatedAt:         cs.CreatedAt,
		UpdatedAt:         cs.UpdatedAt,
	}
}

func (s *Server) buildUnifiedSessionFromRun(
	run domain.Run,
	triage domain.SessionTriageState,
	pendingApprovals, pendingSecrets, pendingGates, turnCount int,
) domain.UnifiedSession {
	trustMode := domain.CraftTrustModeVaultSandbox
	billing := trustMode.DefaultBillingSource()
	model := ""
	provider := ""
	if run.Usage != nil {
		model = run.Usage.LastModel
		if len(run.Usage.Providers) > 0 {
			provider = run.Usage.Providers[0]
		}
	}
	if run.RoutingDecision != nil {
		if run.RoutingDecision.Selected.TrustMode.Valid() {
			trustMode = run.RoutingDecision.Selected.TrustMode
		}
		if run.RoutingDecision.Selected.BillingSource != "" {
			billing = run.RoutingDecision.Selected.BillingSource
		}
		if run.RoutingDecision.Selected.Model != "" {
			model = run.RoutingDecision.Selected.Model
		}
		if run.RoutingDecision.Selected.Provider != "" {
			provider = run.RoutingDecision.Selected.Provider
		}
	}
	branch := ""
	if run.Labels != nil {
		branch = run.Labels["branch"]
	}
	bucket := domain.DeriveTriageBucket(triage.ManualBucket, string(run.Status), pendingApprovals, pendingSecrets, pendingGates)
	return domain.UnifiedSession{
		ID:                run.ID,
		Kind:              domain.SessionKindRun,
		TriageBucket:      bucket,
		ManualTriage:      triage.ManualBucket,
		Status:            string(run.Status),
		Mode:              run.Mode,
		TrustMode:         trustMode,
		BillingSource:     billing,
		Repo:              run.Repo,
		Branch:            branch,
		Harness:           run.Harness,
		Model:             model,
		Provider:          provider,
		RoutingDecision:   run.RoutingDecision,
		Summary:           run.Summary,
		PinnedSkills:      append([]string(nil), triage.PinnedSkills...),
		PendingApprovals:  pendingApprovals,
		PendingSecrets:    pendingSecrets,
		PendingGates:      pendingGates,
		TurnCount:         turnCount,
		Usage:             run.Usage,
		BaroReportSummary: triage.BaroReport,
		SourceSessionID:   run.ParentRunID,
		CreatedAt:         run.CreatedAt,
		UpdatedAt:         run.UpdatedAt,
	}
}

func summarizeCraftEntries(entries []domain.CraftEntry) (turnCount int, summary string) {
	for _, e := range entries {
		if e.Kind == domain.CraftEntryUser {
			turnCount++
		}
		var payload map[string]any
		if err := json.Unmarshal([]byte(e.PayloadJSON), &payload); err == nil {
			for _, key := range []string{"text", "summary", "content"} {
				if v, ok := payload[key].(string); ok && strings.TrimSpace(v) != "" {
					summary = strings.TrimSpace(v)
					if len(summary) > 160 {
						summary = summary[:160]
					}
					break
				}
			}
		}
	}
	return turnCount, summary
}

func (s *Server) assembleUnifiedSession(ctx context.Context, target sessionTarget) (domain.UnifiedSession, error) {
	id := ""
	switch target.kind {
	case domain.SessionKindCraft:
		id = target.craft.ID
	case domain.SessionKindRun:
		id = target.run.ID
	}
	triage, _, err := s.store.GetSessionTriage(ctx, id)
	if err != nil {
		return domain.UnifiedSession{}, err
	}
	perms, err := s.store.ListToolPermissions(ctx, id)
	if err != nil {
		return domain.UnifiedSession{}, err
	}
	pendingApprovals := 0
	for _, p := range perms {
		if p.Decision == domain.ToolPermissionPending {
			pendingApprovals++
		}
	}
	secrets, err := s.store.ListSecretPrompts(ctx, id)
	if err != nil {
		return domain.UnifiedSession{}, err
	}
	pendingSecrets := 0
	for _, sp := range secrets {
		if sp.Status == domain.SecretPromptPending {
			pendingSecrets++
		}
	}
	gates, err := s.store.ListGates(ctx, store.GateFilter{RunID: id, Decision: domain.GateDecisionPending})
	if err != nil {
		return domain.UnifiedSession{}, err
	}
	pendingGates := len(gates)

	switch target.kind {
	case domain.SessionKindCraft:
		entries, eerr := s.store.ListCraftEntries(ctx, id)
		if eerr != nil {
			return domain.UnifiedSession{}, eerr
		}
		turns, summary := summarizeCraftEntries(entries)
		return s.buildUnifiedSessionFromCraft(*target.craft, triage, pendingApprovals, pendingSecrets, pendingGates, turns, summary), nil
	case domain.SessionKindRun:
		steers, serr := s.store.ListSteer(ctx, id, 0)
		if serr != nil {
			return domain.UnifiedSession{}, serr
		}
		return s.buildUnifiedSessionFromRun(*target.run, triage, pendingApprovals, pendingSecrets, pendingGates, 1+len(steers)), nil
	default:
		return domain.UnifiedSession{}, security.InvalidInputError("unsupported session kind")
	}
}

func (s *Server) handleListSessions(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	bucketFilter := strings.TrimSpace(q.Get("bucket"))
	if bucketFilter != "" && !domain.TriageBucket(bucketFilter).Valid() {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "invalid triage bucket filter")
		return
	}
	searchQuery := strings.ToLower(strings.TrimSpace(q.Get("q")))

	crafts, err := s.store.ListCraftSessions(r.Context(), 200)
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	runs, err := s.store.ListRuns(r.Context(), 200)
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	triages, err := s.store.ListSessionTriages(r.Context())
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	allPerms, err := s.store.ListToolPermissions(r.Context(), "")
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	pendingPermsBySess := make(map[string]int)
	for _, p := range allPerms {
		if p.Decision == domain.ToolPermissionPending {
			pendingPermsBySess[p.SessionID]++
		}
	}
	allSecrets, err := s.store.ListSecretPrompts(r.Context(), "")
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	pendingSecretsBySess := make(map[string]int)
	for _, sp := range allSecrets {
		if sp.Status == domain.SecretPromptPending {
			pendingSecretsBySess[sp.SessionID]++
		}
	}
	pendingGatesList, err := s.store.ListGates(r.Context(), store.GateFilter{Decision: domain.GateDecisionPending})
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	pendingGatesBySess := make(map[string]int)
	for _, g := range pendingGatesList {
		pendingGatesBySess[g.RunID]++
	}

	seenID := make(map[string]bool, len(crafts))
	all := make([]domain.UnifiedSession, 0, len(crafts)+len(runs))
	for _, cs := range crafts {
		seenID[cs.ID] = true
		entries, _ := s.store.ListCraftEntries(r.Context(), cs.ID)
		turns, summary := summarizeCraftEntries(entries)
		all = append(all, s.buildUnifiedSessionFromCraft(
			cs,
			triages[cs.ID],
			pendingPermsBySess[cs.ID],
			pendingSecretsBySess[cs.ID],
			pendingGatesBySess[cs.ID],
			turns,
			summary,
		))
	}
	for _, run := range runs {
		if seenID[run.ID] {
			continue
		}
		all = append(all, s.buildUnifiedSessionFromRun(
			run,
			triages[run.ID],
			pendingPermsBySess[run.ID],
			pendingSecretsBySess[run.ID],
			pendingGatesBySess[run.ID],
			1,
		))
	}

	sort.Slice(all, func(i, j int) bool {
		if !all[i].UpdatedAt.Equal(all[j].UpdatedAt) {
			return all[i].UpdatedAt.After(all[j].UpdatedAt)
		}
		return all[i].ID > all[j].ID
	})

	counts := map[string]int{
		string(domain.TriageNeedsApproval): 0,
		string(domain.TriageWorking):       0,
		string(domain.TriageVerified):      0,
		string(domain.TriageSnoozed):       0,
		string(domain.TriageArchived):      0,
	}
	filtered := make([]domain.UnifiedSession, 0, len(all))
	for _, sess := range all {
		counts[string(sess.TriageBucket)]++
		if bucketFilter != "" && string(sess.TriageBucket) != bucketFilter {
			continue
		}
		if searchQuery != "" {
			hay := strings.ToLower(sess.ID + " " + sess.Repo + " " + sess.Harness + " " + sess.Model + " " + sess.Summary + " " + strings.Join(sess.PinnedSkills, " "))
			if !strings.Contains(hay, searchQuery) {
				continue
			}
		}
		filtered = append(filtered, sess)
	}

	if !s.checkJSONPayloadBackstop(w, filtered) {
		return
	}
	writeControlJSON(w, http.StatusOK, map[string]any{
		"sessions": filtered,
		"counts":   counts,
	})
}

func (s *Server) handleCreateSession(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Kind            string   `json:"kind,omitempty"`
		Repo            string   `json:"repo"`
		Branch          string   `json:"branch,omitempty"`
		BaseCommit      string   `json:"base_commit,omitempty"`
		Prompt          string   `json:"prompt,omitempty"`
		Harness         string   `json:"harness,omitempty"`
		Model           string   `json:"model,omitempty"`
		Role            string   `json:"role,omitempty"`
		TrustMode       string   `json:"trust_mode,omitempty"`
		WorktreeIsolate bool     `json:"worktree_isolate,omitempty"`
		PinnedSkills    []string `json:"pinned_skills,omitempty"`
		Mode            string   `json:"mode,omitempty"`
		Command         []string `json:"command,omitempty"`
	}
	if err := readJSONBody(w, r, &req); err != nil {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "malformed create session request")
		return
	}
	repo := strings.TrimSpace(req.Repo)
	if repo == "" {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "session repo must not be empty")
		return
	}
	if err := s.checkStringsBackstop(repo, req.Branch, req.BaseCommit, req.Prompt, req.Harness, req.Model, req.Role); err != nil {
		writeBoundaryError(w, err)
		return
	}
	for _, sk := range req.PinnedSkills {
		if err := s.backstop.Check([]byte(sk)); err != nil {
			writeBoundaryError(w, err)
			return
		}
	}

	kind := domain.SessionKindCraft
	if strings.EqualFold(strings.TrimSpace(req.Kind), string(domain.SessionKindRun)) {
		kind = domain.SessionKindRun
	}
	now := s.now().UTC()
	actor := auditActorForRequest(r)

	if kind == domain.SessionKindRun {
		mode := domain.RunModeCraft
		if strings.EqualFold(strings.TrimSpace(req.Mode), string(domain.RunModeChore)) {
			mode = domain.RunModeChore
		}
		cmd := req.Command
		if len(cmd) == 0 {
			cmd = []string{"sh", "-c", "true"}
		}
		harnessName := strings.TrimSpace(req.Harness)
		if harnessName == "" {
			harnessName = "exec"
		}
		_, runs, err := s.fanOutWithRouting(r.Context(), FanOutRequest{
			Repos:   []string{repo},
			Mode:    mode,
			Harness: harnessName,
			Role:    strings.TrimSpace(req.Role),
			Command: cmd,
			Prompt:  req.Prompt,
		})
		if err != nil {
			writeBoundaryError(w, err)
			return
		}
		if len(req.PinnedSkills) > 0 {
			_ = s.store.UpsertSessionTriage(r.Context(), domain.SessionTriageState{
				SessionID:    runs[0].ID,
				PinnedSkills: req.PinnedSkills,
				UpdatedAt:    now,
			})
		}
		s.tryDispatch()
		unified, err := s.assembleUnifiedSession(r.Context(), sessionTarget{kind: domain.SessionKindRun, run: &runs[0]})
		if err != nil {
			writeBoundaryError(w, err)
			return
		}
		s.recordAudit(runs[0].ID, actor, "control.sessions.create", "allow", "run")
		writeControlJSON(w, http.StatusCreated, unified)
		return
	}

	trustMode, err := domain.ParseCraftTrustMode(req.TrustMode)
	if err != nil {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "invalid trust_mode")
		return
	}
	harnessName := strings.ToLower(strings.TrimSpace(req.Harness))
	modelName := strings.TrimSpace(req.Model)
	billing := trustMode.DefaultBillingSource()
	var routingDec *domain.RoutingDecision

	if role := strings.TrimSpace(req.Role); role != "" {
		paceSnap := s.readCachedPace(r.Context(), false)
		dec, rerr := s.router.Resolve(r.Context(), routing.ResolveRequest{
			Role:          role,
			Mode:          domain.RunModeCraft,
			TrustMode:     trustMode,
			ManualHarness: harnessName,
			PaceSnapshot:  &paceSnap,
		})
		if rerr != nil {
			writeBoundaryError(w, rerr)
			return
		}
		decCopy := dec
		routingDec = &decCopy
		if harnessName == "" {
			harnessName = dec.Selected.Harness
		}
		if modelName == "" {
			modelName = dec.Selected.Model
		}
		if dec.Selected.BillingSource != "" {
			billing = dec.Selected.BillingSource
		}
	}
	if harnessName == "" {
		harnessName = "native"
	}
	if !domain.ValidCraftHarnessName(harnessName) {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "invalid craft harness")
		return
	}

	sessionID, err := randomHexID("craft-")
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	baseCommit := strings.TrimSpace(req.BaseCommit)
	if baseCommit == "" {
		baseCommit = strings.TrimSpace(req.Branch)
	}
	if baseCommit == "" {
		baseCommit = "HEAD"
	}
	worktreePath := ""
	if req.WorktreeIsolate {
		worktreePath = ".oap-worktrees/" + sessionID
	}

	cs := domain.CraftSession{
		ID:              sessionID,
		RepoRoot:        repo,
		BaseCommit:      baseCommit,
		Mode:            trustMode,
		Harness:         harnessName,
		Model:           modelName,
		BillingSource:   billing,
		Status:          domain.CraftStatusActive,
		WorktreePath:    worktreePath,
		RoutingDecision: routingDec,
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	if err := s.store.CreateCraftSession(r.Context(), cs); err != nil {
		writeBoundaryError(w, err)
		return
	}

	if prompt := strings.TrimSpace(req.Prompt); prompt != "" {
		entryID, idErr := randomHexID("ce-")
		if idErr != nil {
			writeBoundaryError(w, idErr)
			return
		}
		payloadRaw, _ := json.Marshal(map[string]any{
			"text":     prompt,
			"author":   actor,
			"delivery": "initial",
		})
		appended, aerr := s.store.AppendCraftEntry(r.Context(), domain.CraftEntry{
			ID:          entryID,
			SessionID:   sessionID,
			Kind:        domain.CraftEntryUser,
			PayloadJSON: string(payloadRaw),
			CreatedAt:   now,
		})
		if aerr != nil {
			writeBoundaryError(w, aerr)
			return
		}
		cs.HeadEntryID = appended.ID
	}

	if len(req.PinnedSkills) > 0 {
		if err := s.store.UpsertSessionTriage(r.Context(), domain.SessionTriageState{
			SessionID:    sessionID,
			PinnedSkills: req.PinnedSkills,
			UpdatedAt:    now,
		}); err != nil {
			writeBoundaryError(w, err)
			return
		}
	}

	unified, err := s.assembleUnifiedSession(r.Context(), sessionTarget{kind: domain.SessionKindCraft, craft: &cs})
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	s.notifySSE(sessionID)
	s.recordAudit(sessionID, actor, "control.sessions.create", "allow", string(trustMode))
	writeControlJSON(w, http.StatusCreated, unified)
}

func (s *Server) handleGetSession(w http.ResponseWriter, r *http.Request) {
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
	unified, err := s.assembleUnifiedSession(r.Context(), target)
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	comments, err := s.store.ListSessionReviewComments(r.Context(), sessionID)
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	if comments == nil {
		comments = []domain.SessionReviewComment{}
	}
	perms, err := s.store.ListToolPermissions(r.Context(), sessionID)
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	if perms == nil {
		perms = []domain.ToolPermissionRequest{}
	}
	secrets, err := s.store.ListSecretPrompts(r.Context(), sessionID)
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	if secrets == nil {
		secrets = []domain.SecretPromptRequest{}
	}
	gates, err := s.store.ListGates(r.Context(), store.GateFilter{RunID: sessionID})
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	if gates == nil {
		gates = []domain.Gate{}
	}
	pubs, err := s.store.ListPublications(r.Context(), sessionID)
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	pubs = scrubPublicationsForAPI(pubs)

	entries := []domain.CraftEntry{}
	checkpoints := []domain.CraftCheckpoint{}
	if target.kind == domain.SessionKindCraft {
		if ce, cerr := s.store.ListCraftEntries(r.Context(), sessionID); cerr == nil && ce != nil {
			entries = ce
		}
		if cps, cperr := s.store.ListCraftCheckpoints(r.Context(), sessionID); cperr == nil && cps != nil {
			checkpoints = cps
		}
	}

	ephemeralActive := 0
	now := s.now().UTC()
	for _, sp := range secrets {
		if sp.Status == domain.SecretPromptProvided && s.ephemeralSecrets.has(sessionID, sp.ID, now) {
			ephemeralActive++
		}
	}

	resp := map[string]any{
		"session":                   unified,
		"entries":                   entries,
		"checkpoints":               checkpoints,
		"comments":                  comments,
		"permissions":               perms,
		"secret_prompts":            secrets,
		"gates":                     gates,
		"publications":              pubs,
		"ephemeral_secrets_present": ephemeralActive,
	}
	if !s.checkJSONPayloadBackstop(w, resp) {
		return
	}
	writeControlJSON(w, http.StatusOK, resp)
}

func craftEntryToEvent(e domain.CraftEntry) domain.Event {
	var payload map[string]any
	_ = json.Unmarshal([]byte(e.PayloadJSON), &payload)
	summary := ""
	meta := map[string]string{
		"entry_id": e.ID,
		"kind":     string(e.Kind),
	}
	if e.ParentID != "" {
		meta["parent_id"] = e.ParentID
	}
	if payload != nil {
		for _, k := range []string{"text", "summary", "content", "output"} {
			if s, ok := payload[k].(string); ok && s != "" {
				if summary == "" {
					summary = s
				}
				if k == "output" {
					meta["output"] = s
				}
			}
		}
		for _, k := range []string{"tool_name", "status", "delivery", "author", "target_harness", "target_model"} {
			if s, ok := payload[k].(string); ok && s != "" {
				meta[k] = s
			}
		}
	}
	if summary == "" {
		summary = string(e.Kind)
	}
	return domain.Event{
		ID:        e.ID,
		RunID:     e.SessionID,
		Seq:       e.Seq,
		Type:      string(e.Kind),
		Timestamp: e.CreatedAt,
		Summary:   summary,
		Metadata:  meta,
	}
}

func (s *Server) handleSessionEvents(w http.ResponseWriter, r *http.Request) {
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
	if target.kind == domain.SessionKindRun {
		s.handleRunEvents(w, r)
		return
	}

	var afterSeq int64
	if raw := strings.TrimSpace(r.URL.Query().Get("after_seq")); raw != "" {
		parsed, perr := strconv.ParseInt(raw, 10, 64)
		if perr != nil || parsed < 0 {
			writeControlError(w, http.StatusBadRequest, "invalid_input", "invalid after_seq parameter")
			return
		}
		afterSeq = parsed
	} else if lastID := strings.TrimSpace(r.Header.Get("Last-Event-ID")); lastID != "" {
		if parsed, perr := strconv.ParseInt(lastID, 10, 64); perr == nil && parsed > 0 {
			afterSeq = parsed
		}
	}

	listCraftEvents := func(minSeq int64) ([]domain.Event, error) {
		entries, lerr := s.store.ListCraftEntries(r.Context(), sessionID)
		if lerr != nil {
			return nil, lerr
		}
		out := make([]domain.Event, 0, len(entries))
		for _, e := range entries {
			if e.Seq > minSeq {
				out = append(out, craftEntryToEvent(e))
			}
		}
		return out, nil
	}

	wantsStream := r.URL.Query().Get("stream") == "1" || strings.Contains(strings.ToLower(r.Header.Get("Accept")), "text/event-stream")
	if !wantsStream {
		events, lerr := listCraftEvents(afterSeq)
		if lerr != nil {
			writeBoundaryError(w, lerr)
			return
		}
		var latestSeq int64
		if len(events) > 0 {
			latestSeq = events[len(events)-1].Seq
		}
		w.Header().Set("X-OAP-Latest-Seq", strconv.FormatInt(latestSeq, 10))
		writeControlJSON(w, http.StatusOK, events)
		return
	}

	flusher, ok := w.(http.Flusher)
	if !ok {
		writeControlError(w, http.StatusInternalServerError, "streaming_unsupported", "response writer does not support streaming")
		return
	}
	wakeCh := s.subscribeSSEWake(sessionID)
	defer s.unsubscribeSSEWake(sessionID, wakeCh)

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)

	lastSent := afterSeq
	writeBatch := func() bool {
		events, lerr := listCraftEvents(lastSent)
		if lerr != nil {
			return false
		}
		for _, ev := range events {
			raw, merr := json.Marshal(ev)
			if merr != nil {
				return false
			}
			if _, werr := io.WriteString(w, "id: "+strconv.FormatInt(ev.Seq, 10)+"\nevent: oap-event\ndata: "+string(raw)+"\n\n"); werr != nil {
				return false
			}
			lastSent = ev.Seq
		}
		flusher.Flush()
		return true
	}

	if !writeBatch() {
		return
	}

	for {
		select {
		case <-r.Context().Done():
			return
		case <-s.baseCtx.Done():
			return
		case <-wakeCh:
			if !writeBatch() {
				return
			}
		}
	}
}

func (s *Server) handleSessionDiff(w http.ResponseWriter, r *http.Request) {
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

	scope, err := domain.ParseDiffScope(r.URL.Query().Get("scope"))
	if err != nil {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "invalid diff scope")
		return
	}

	var (
		fullPatch     string
		baselinePatch string
		uncommitted   string
		baseCommit    string
		verifyStatus  string
		driftPaths    = make(map[string]bool)
	)

	switch target.kind {
	case domain.SessionKindCraft:
		baseCommit = target.craft.BaseCommit
		cps, cerr := s.store.ListCraftCheckpoints(r.Context(), sessionID)
		if cerr != nil {
			writeBoundaryError(w, cerr)
			return
		}
		if len(cps) > 0 {
			fullPatch = string(cps[0].Patch)
			uncommitted = string(cps[0].Patch)
			verifyStatus = string(cps[0].VerifyStatus)
			if cps[0].BaseCommit != "" {
				baseCommit = cps[0].BaseCommit
			}
		}
		if len(cps) > 1 {
			baselinePatch = string(cps[1].Patch)
		}
		// Any checkpoint flagged with stagnation_fp == "uncommitted" provides an explicit working-tree slice.
		for _, cp := range cps {
			if cp.StagnationFP == "uncommitted" {
				uncommitted = string(cp.Patch)
				break
			}
		}
	case domain.SessionKindRun:
		if target.run.Status == domain.RunStatusBlocked {
			writeControlError(w, http.StatusForbidden, "path_denied", "diff blocked by host security guard")
			return
		}
		if rawDiff, dfound, derr := s.store.GetDiff(r.Context(), sessionID); derr != nil {
			writeBoundaryError(w, derr)
			return
		} else if dfound {
			fullPatch = string(rawDiff)
			uncommitted = fullPatch
		}
		if snap, sfound, serr := s.store.GetSnapshot(r.Context(), sessionID); serr == nil && sfound {
			baseCommit = snap.BaseCommit
		}
		if target.run.Labels != nil {
			if rawDrift := strings.TrimSpace(target.run.Labels["base_drift_files"]); rawDrift != "" {
				for _, p := range strings.Split(rawDrift, ",") {
					if trimmed := strings.TrimSpace(p); trimmed != "" {
						driftPaths[trimmed] = true
					}
				}
			}
		}
		verifyStatus = string(target.run.Status)
	}

	var (
		selectedPatch string
		excludedDrift []string
	)
	switch scope {
	case domain.DiffScopeTurn:
		selectedPatch, excludedDrift = domain.FilterTurnOnlyPatch(fullPatch, baselinePatch, driftPaths)
	case domain.DiffScopeUncommitted:
		selectedPatch = uncommitted
	case domain.DiffScopeBranch:
		selectedPatch = fullPatch
	}

	if strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("format")), "raw") {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, selectedPatch)
		return
	}

	guide := domain.BuildReviewGuide(selectedPatch)
	if guide == nil {
		guide = []domain.ReviewGuideItem{}
	}
	if excludedDrift == nil {
		excludedDrift = []string{}
	}
	writeControlJSON(w, http.StatusOK, map[string]any{
		"session_id":                sessionID,
		"scope":                     string(scope),
		"base_commit":               baseCommit,
		"verify_status":             verifyStatus,
		"patch":                     selectedPatch,
		"excluded_base_drift_files": excludedDrift,
		"review_guide":              guide,
	})
}

func (s *Server) handleSessionTurn(w http.ResponseWriter, r *http.Request) {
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
		Delivery         string   `json:"delivery,omitempty"`
		Content          string   `json:"content"`
		AttachCommentIDs []string `json:"attach_comment_ids,omitempty"`
		Kind             string   `json:"kind,omitempty"`
		ToolName         string   `json:"tool_name,omitempty"`
		Status           string   `json:"status,omitempty"`
		Output           string   `json:"output,omitempty"`
		Checkpoint       *struct {
			BaseCommit   string `json:"base_commit,omitempty"`
			Patch        string `json:"patch"`
			VerifyStatus string `json:"verify_status,omitempty"`
			StagnationFP string `json:"stagnation_fp,omitempty"`
		} `json:"checkpoint,omitempty"`
	}
	if err := readJSONBody(w, r, &req); err != nil {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "malformed turn request")
		return
	}
	delivery := strings.ToLower(strings.TrimSpace(req.Delivery))
	if delivery == "" {
		delivery = "steer"
	}
	if delivery != "steer" && delivery != "queue" {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "delivery must be steer or queue")
		return
	}
	content := strings.TrimSpace(req.Content)
	if content == "" && req.Checkpoint == nil {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "turn content must not be empty")
		return
	}
	if err := s.checkStringsBackstop(content, req.ToolName, req.Status, req.Output); err != nil {
		writeBoundaryError(w, err)
		return
	}
	if req.Checkpoint != nil {
		if err := s.checkStringsBackstop(req.Checkpoint.BaseCommit, req.Checkpoint.Patch, req.Checkpoint.StagnationFP); err != nil {
			writeBoundaryError(w, err)
			return
		}
	}

	now := s.now().UTC()
	actor := auditActorForRequest(r)

	// Validate all attached review comments BEFORE writing anything so rejected turns never
	// persist partial state and every consumed comment's full text is delivered in the turn/steer.
	var attachedComments []domain.SessionReviewComment
	if len(req.AttachCommentIDs) > 0 {
		existingComments, cerr := s.store.ListSessionReviewComments(r.Context(), sessionID)
		if cerr != nil {
			writeBoundaryError(w, cerr)
			return
		}
		byID := make(map[string]domain.SessionReviewComment, len(existingComments))
		for _, c := range existingComments {
			byID[c.ID] = c
		}
		seenAttach := make(map[string]bool, len(req.AttachCommentIDs))
		for _, cid := range req.AttachCommentIDs {
			trimmedCID := strings.TrimSpace(cid)
			if trimmedCID == "" || seenAttach[trimmedCID] {
				writeControlError(w, http.StatusBadRequest, "invalid_input", "duplicate or empty attach_comment_ids entry")
				return
			}
			seenAttach[trimmedCID] = true
			foundComment, ok := byID[trimmedCID]
			if !ok {
				writeControlError(w, http.StatusBadRequest, "invalid_input", "attached review comment not found")
				return
			}
			if foundComment.ConsumedByEntryID != "" {
				writeControlError(w, http.StatusConflict, "invalid_state", "attached review comment already consumed")
				return
			}
			attachedComments = append(attachedComments, foundComment)
		}
	}

	renderedContent := formatContentWithReviewComments(content, attachedComments)
	if err := s.backstop.Check([]byte(renderedContent)); err != nil {
		writeBoundaryError(w, err)
		return
	}

	switch target.kind {
	case domain.SessionKindCraft:
		kind := domain.CraftEntryUser
		if rawKind := strings.TrimSpace(req.Kind); rawKind != "" {
			parsed := domain.CraftEntryKind(rawKind)
			if !parsed.Valid() || parsed == domain.CraftEntryContextEdit {
				writeControlError(w, http.StatusBadRequest, "invalid_input", "invalid craft entry kind")
				return
			}
			kind = parsed
		}

		entryID, idErr := randomHexID("ce-")
		if idErr != nil {
			writeBoundaryError(w, idErr)
			return
		}

		var cpPtr *domain.CraftCheckpoint
		if req.Checkpoint != nil {
			cpID, cpErr := randomHexID("cp-")
			if cpErr != nil {
				writeBoundaryError(w, cpErr)
				return
			}
			patchBytes := []byte(req.Checkpoint.Patch)
			sum := sha256.Sum256(patchBytes)
			baseCommit := strings.TrimSpace(req.Checkpoint.BaseCommit)
			if baseCommit == "" {
				baseCommit = target.craft.BaseCommit
			}
			// Fail closed: omitted verify_status defaults strictly to pending, never passed.
			vStatus := domain.CraftVerifyPending
			if rawVS := strings.TrimSpace(req.Checkpoint.VerifyStatus); rawVS != "" {
				vs := domain.CraftVerifyStatus(rawVS)
				if !vs.Valid() {
					writeControlError(w, http.StatusBadRequest, "invalid_input", "invalid checkpoint verify_status")
					return
				}
				vStatus = vs
			}
			cp := domain.CraftCheckpoint{
				ID:           cpID,
				SessionID:    sessionID,
				EntryID:      entryID,
				BaseCommit:   baseCommit,
				DiffSHA256:   hex.EncodeToString(sum[:]),
				DiffBytes:    len(patchBytes),
				Patch:        patchBytes,
				VerifyStatus: vStatus,
				StagnationFP: strings.TrimSpace(req.Checkpoint.StagnationFP),
				CreatedAt:    now,
			}
			if verr := cp.Validate(); verr != nil {
				writeControlError(w, http.StatusBadRequest, "invalid_input", "invalid checkpoint payload")
				return
			}
			cpPtr = &cp
		}

		payload := map[string]any{
			"text":     renderedContent,
			"author":   actor,
			"delivery": delivery,
		}
		if req.ToolName != "" {
			payload["tool_name"] = req.ToolName
		}
		if req.Status != "" {
			payload["status"] = req.Status
		}
		if req.Output != "" {
			payload["output"] = req.Output
		}
		if len(attachedComments) > 0 {
			payload["attached_comment_ids"] = req.AttachCommentIDs
			payload["attached_comments"] = attachedComments
		}
		payloadRaw, _ := json.Marshal(payload)

		entry, aerr := s.store.AppendCraftTurnAtomic(r.Context(), domain.CraftEntry{
			ID:          entryID,
			SessionID:   sessionID,
			Kind:        kind,
			PayloadJSON: string(payloadRaw),
			CreatedAt:   now,
		}, req.AttachCommentIDs, cpPtr)
		if aerr != nil {
			writeBoundaryError(w, aerr)
			return
		}
		s.notifySSE(sessionID)
		s.recordAudit(sessionID, actor, "control.sessions.turn", "allow", delivery)
		writeControlJSON(w, http.StatusCreated, map[string]any{
			"entry":                entry,
			"delivery":             delivery,
			"consumed_comment_ids": req.AttachCommentIDs,
		})
	case domain.SessionKindRun:
		msg, auditDetail, errStatus, errCode, errMsg, boundaryErr := s.appendAndPumpRunSteer(
			r.Context(),
			sessionID,
			actor,
			renderedContent,
			map[string]string{"delivery": delivery},
		)
		if boundaryErr != nil {
			writeBoundaryError(w, boundaryErr)
			return
		}
		if errStatus != 0 {
			writeControlError(w, errStatus, errCode, errMsg)
			return
		}
		if len(req.AttachCommentIDs) > 0 {
			if cerr := s.store.MarkSessionReviewCommentsConsumed(r.Context(), sessionID, req.AttachCommentIDs, msg.ID); cerr != nil {
				writeBoundaryError(w, cerr)
				return
			}
		}
		s.recordAudit(sessionID, actor, "control.sessions.turn", "allow", auditDetail)
		writeControlJSON(w, http.StatusCreated, map[string]any{
			"steer":                msg,
			"delivery":             delivery,
			"consumed_comment_ids": req.AttachCommentIDs,
		})
	}
}

func formatContentWithReviewComments(content string, comments []domain.SessionReviewComment) string {
	if len(comments) == 0 {
		return content
	}
	var b strings.Builder
	if content != "" {
		b.WriteString(content)
		b.WriteString("\n\n")
	}
	b.WriteString("Attached review comments:")
	for _, c := range comments {
		b.WriteString("\n- ")
		b.WriteString(c.FilePath)
		b.WriteString(":")
		b.WriteString(strconv.Itoa(c.LineStart))
		if c.LineEnd > c.LineStart {
			b.WriteString("-")
			b.WriteString(strconv.Itoa(c.LineEnd))
		}
		if c.HunkHeader != "" {
			b.WriteString(" ")
			b.WriteString(c.HunkHeader)
		}
		b.WriteString(": ")
		b.WriteString(c.Body)
	}
	return b.String()
}

func (s *Server) handleSessionTriage(w http.ResponseWriter, r *http.Request) {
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
		Bucket       *string   `json:"bucket,omitempty"`
		PinnedSkills *[]string `json:"pinned_skills,omitempty"`
	}
	if err := readJSONBody(w, r, &req); err != nil {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "malformed triage update request")
		return
	}

	var manualBucket *domain.TriageBucket
	if req.Bucket != nil {
		parsed, perr := domain.ParseManualTriageBucket(*req.Bucket)
		if perr != nil {
			writeControlError(w, http.StatusBadRequest, "invalid_input", "triage bucket must be auto, snoozed, or archived")
			return
		}
		manualBucket = &parsed
	}
	if _, err := s.store.UpdateSessionTriageFields(r.Context(), sessionID, manualBucket, req.PinnedSkills, s.now().UTC()); err != nil {
		writeBoundaryError(w, err)
		return
	}
	unified, err := s.assembleUnifiedSession(r.Context(), target)
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	s.notifySSE(sessionID)
	s.recordAudit(sessionID, auditActorForRequest(r), "control.sessions.triage", "allow", string(unified.TriageBucket))
	writeControlJSON(w, http.StatusOK, unified)
}

func (s *Server) handleCreateSessionComment(w http.ResponseWriter, r *http.Request) {
	sessionID := strings.TrimSpace(r.PathValue("id"))
	if _, found, err := s.lookupSessionTarget(r.Context(), sessionID); err != nil {
		writeBoundaryError(w, err)
		return
	} else if !found {
		writeControlError(w, http.StatusNotFound, "not_found", "session not found")
		return
	}

	var req struct {
		DiffScope  string `json:"diff_scope,omitempty"`
		FilePath   string `json:"file_path"`
		LineStart  int    `json:"line_start"`
		LineEnd    int    `json:"line_end"`
		HunkHeader string `json:"hunk_header,omitempty"`
		Body       string `json:"body"`
	}
	if err := readJSONBody(w, r, &req); err != nil {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "malformed review comment request")
		return
	}
	scope, err := domain.ParseDiffScope(req.DiffScope)
	if err != nil {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "invalid diff_scope")
		return
	}
	lineEnd := req.LineEnd
	if lineEnd == 0 {
		lineEnd = req.LineStart
	}
	commentID, err := randomHexID("rc-")
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	comment := domain.SessionReviewComment{
		ID:         commentID,
		SessionID:  sessionID,
		DiffScope:  scope,
		FilePath:   strings.TrimSpace(req.FilePath),
		LineStart:  req.LineStart,
		LineEnd:    lineEnd,
		HunkHeader: strings.TrimSpace(req.HunkHeader),
		Body:       strings.TrimSpace(req.Body),
		CreatedAt:  s.now().UTC(),
	}
	if err := s.store.CreateSessionReviewComment(r.Context(), comment); err != nil {
		writeBoundaryError(w, err)
		return
	}
	s.notifySSE(sessionID)
	s.recordAudit(sessionID, auditActorForRequest(r), "control.sessions.comment.create", "allow", comment.ID)
	writeControlJSON(w, http.StatusCreated, comment)
}

func (s *Server) handleDeleteSessionComment(w http.ResponseWriter, r *http.Request) {
	sessionID := strings.TrimSpace(r.PathValue("id"))
	commentID := strings.TrimSpace(r.PathValue("cid"))
	deleted, err := s.store.DeleteSessionReviewComment(r.Context(), sessionID, commentID)
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	if !deleted {
		writeControlError(w, http.StatusNotFound, "not_found", "review comment not found")
		return
	}
	s.notifySSE(sessionID)
	s.recordAudit(sessionID, auditActorForRequest(r), "control.sessions.comment.delete", "allow", commentID)
	writeControlJSON(w, http.StatusOK, map[string]any{"deleted": commentID})
}

func (s *Server) handleCreateSessionPermission(w http.ResponseWriter, r *http.Request) {
	sessionID := strings.TrimSpace(r.PathValue("id"))
	if _, found, err := s.lookupSessionTarget(r.Context(), sessionID); err != nil {
		writeBoundaryError(w, err)
		return
	} else if !found {
		writeControlError(w, http.StatusNotFound, "not_found", "session not found")
		return
	}
	var req struct {
		ToolName          string `json:"tool_name"`
		Summary           string `json:"summary"`
		ArgumentsRedacted string `json:"arguments_redacted,omitempty"`
	}
	if err := readJSONBody(w, r, &req); err != nil {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "malformed tool permission request")
		return
	}
	permID, err := randomHexID("perm-")
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	rec := domain.ToolPermissionRequest{
		ID:                permID,
		SessionID:         sessionID,
		ToolName:          strings.TrimSpace(req.ToolName),
		Summary:           strings.TrimSpace(req.Summary),
		ArgumentsRedacted: req.ArgumentsRedacted,
		Decision:          domain.ToolPermissionPending,
		CreatedAt:         s.now().UTC(),
	}
	if err := s.store.CreateToolPermission(r.Context(), rec); err != nil {
		writeBoundaryError(w, err)
		return
	}
	s.notifySSE(sessionID)
	s.recordAudit(sessionID, auditActorForRequest(r), "control.sessions.permission.create", "allow", rec.ID)
	writeControlJSON(w, http.StatusCreated, rec)
}

func (s *Server) handleApproveSessionPermission(w http.ResponseWriter, r *http.Request) {
	s.handleResolveSessionPermission(w, r, domain.ToolPermissionApproved)
}

func (s *Server) handleRejectSessionPermission(w http.ResponseWriter, r *http.Request) {
	s.handleResolveSessionPermission(w, r, domain.ToolPermissionRejected)
}

func (s *Server) handleResolveSessionPermission(w http.ResponseWriter, r *http.Request, decision domain.ToolPermissionDecision) {
	sessionID := strings.TrimSpace(r.PathValue("id"))
	permID := strings.TrimSpace(r.PathValue("pid"))
	actor := auditActorForRequest(r)
	now := s.now().UTC()

	resolved, found, err := s.store.ResolveToolPermission(r.Context(), sessionID, permID, decision, actor, now)
	if err != nil {
		if errors.Is(err, security.ErrGateBlocked) {
			writeControlError(w, http.StatusConflict, "invalid_state", "tool permission already resolved")
			return
		}
		writeBoundaryError(w, err)
		return
	}
	if !found {
		writeControlError(w, http.StatusNotFound, "not_found", "tool permission not found")
		return
	}

	if target, tfound, terr := s.lookupSessionTarget(r.Context(), sessionID); terr == nil && tfound && target.kind == domain.SessionKindCraft {
		if entryID, idErr := randomHexID("ce-"); idErr == nil {
			payloadRaw, _ := json.Marshal(map[string]any{
				"text":      "Tool permission " + string(decision) + ": " + resolved.ToolName + " (" + resolved.Summary + ")",
				"tool_name": resolved.ToolName,
				"status":    string(decision),
				"author":    actor,
			})
			_, _ = s.store.AppendCraftEntry(r.Context(), domain.CraftEntry{
				ID:          entryID,
				SessionID:   sessionID,
				Kind:        domain.CraftEntryReview,
				PayloadJSON: string(payloadRaw),
				CreatedAt:   now,
			})
		}
	}

	s.notifySSE(sessionID)
	s.recordAudit(sessionID, actor, "control.sessions.permission."+string(decision), "allow", permID)
	writeControlJSON(w, http.StatusOK, resolved)
}

func (s *Server) handleCreateSessionSecretPrompt(w http.ResponseWriter, r *http.Request) {
	sessionID := strings.TrimSpace(r.PathValue("id"))
	if _, found, err := s.lookupSessionTarget(r.Context(), sessionID); err != nil {
		writeBoundaryError(w, err)
		return
	} else if !found {
		writeControlError(w, http.StatusNotFound, "not_found", "session not found")
		return
	}
	var req struct {
		KeyName string `json:"key_name"`
		Purpose string `json:"purpose"`
	}
	if err := readJSONBody(w, r, &req); err != nil {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "malformed secret prompt request")
		return
	}
	secretID, err := randomHexID("sec-")
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	rec := domain.SecretPromptRequest{
		ID:        secretID,
		SessionID: sessionID,
		KeyName:   strings.TrimSpace(req.KeyName),
		Purpose:   strings.TrimSpace(req.Purpose),
		Status:    domain.SecretPromptPending,
		CreatedAt: s.now().UTC(),
	}
	if err := s.store.CreateSecretPrompt(r.Context(), rec); err != nil {
		writeBoundaryError(w, err)
		return
	}
	s.notifySSE(sessionID)
	s.recordAudit(sessionID, auditActorForRequest(r), "control.sessions.secret.create", "allow", rec.ID)
	writeControlJSON(w, http.StatusCreated, rec)
}

func (s *Server) handleResolveSessionSecret(w http.ResponseWriter, r *http.Request) {
	sessionID := strings.TrimSpace(r.PathValue("id"))
	secretID := strings.TrimSpace(r.PathValue("sid"))
	if _, found, err := s.lookupSessionTarget(r.Context(), sessionID); err != nil {
		writeBoundaryError(w, err)
		return
	} else if !found {
		writeControlError(w, http.StatusNotFound, "not_found", "session not found")
		return
	}

	var req struct {
		Value  string `json:"value"`
		Action string `json:"action,omitempty"`
	}
	if err := readJSONBody(w, r, &req); err != nil {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "malformed secret resolution payload")
		return
	}
	actor := auditActorForRequest(r)
	now := s.now().UTC()

	if strings.EqualFold(strings.TrimSpace(req.Action), "cancel") {
		resolved, found, err := s.store.ResolveSecretPrompt(r.Context(), sessionID, secretID, domain.SecretPromptCancelled, now)
		if err != nil {
			if errors.Is(err, security.ErrGateBlocked) {
				writeControlError(w, http.StatusConflict, "invalid_state", "secret prompt already resolved")
				return
			}
			writeBoundaryError(w, err)
			return
		}
		if !found {
			writeControlError(w, http.StatusNotFound, "not_found", "secret prompt not found")
			return
		}
		s.notifySSE(sessionID)
		s.recordAudit(sessionID, actor, "control.sessions.secret.cancel", "allow", secretID)
		writeControlJSON(w, http.StatusOK, map[string]any{
			"id":                   resolved.ID,
			"status":               string(resolved.Status),
			"stored_in_transcript": false,
		})
		return
	}

	if req.Value == "" || len(req.Value) > maxEphemeralSecretBytes {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "secret value must be non-empty and within host size bounds")
		return
	}

	resolved, found, err := s.store.ResolveSecretPrompt(r.Context(), sessionID, secretID, domain.SecretPromptProvided, now)
	if err != nil {
		if errors.Is(err, security.ErrGateBlocked) {
			writeControlError(w, http.StatusConflict, "invalid_state", "secret prompt already resolved")
			return
		}
		writeBoundaryError(w, err)
		return
	}
	if !found {
		writeControlError(w, http.StatusNotFound, "not_found", "secret prompt not found")
		return
	}

	// Deliver strictly to the bounded, zeroized in-memory host sink — NEVER SQLite, craft_entries,
	// events, audit logs, or HTTP response bodies.
	rawSecret := []byte(req.Value)
	s.ephemeralSecrets.put(sessionID, resolved.ID, resolved.KeyName, rawSecret, now)
	zeroizeBytes(rawSecret)
	if s.cfg.SecretConsumer != nil {
		if kName, consumedVal, ok := s.ephemeralSecrets.consume(sessionID, resolved.ID, now); ok {
			s.cfg.SecretConsumer(sessionID, resolved.ID, kName, consumedVal)
			zeroizeBytes(consumedVal)
		}
	}

	s.notifySSE(sessionID)
	s.recordAudit(sessionID, actor, "control.sessions.secret.provide", "allow", resolved.ID)
	writeControlJSON(w, http.StatusOK, map[string]any{
		"id":                   resolved.ID,
		"status":               string(resolved.Status),
		"stored_in_transcript": false,
	})
}

func (s *Server) handleSessionHandoff(w http.ResponseWriter, r *http.Request) {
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
		Harness   string `json:"harness"`
		Model     string `json:"model,omitempty"`
		TrustMode string `json:"trust_mode,omitempty"`
		Summary   string `json:"summary,omitempty"`
	}
	if err := readJSONBody(w, r, &req); err != nil {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "malformed handoff request")
		return
	}
	if err := s.checkStringsBackstop(req.Harness, req.Model, req.TrustMode, req.Summary); err != nil {
		writeBoundaryError(w, err)
		return
	}

	newHarness := strings.ToLower(strings.TrimSpace(req.Harness))
	if newHarness != "" && !domain.ValidCraftHarnessName(newHarness) {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "invalid target harness for handoff")
		return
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
		if cerr := s.store.CreateCraftSession(r.Context(), child); cerr != nil {
			writeBoundaryError(w, cerr)
			return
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
		if cerr := s.store.CreateCraftSession(r.Context(), child); cerr != nil {
			writeBoundaryError(w, cerr)
			return
		}
	}

	handoffSummary := strings.TrimSpace(req.Summary)
	if handoffSummary == "" {
		handoffSummary = "Curated /handoff from " + sessionID + " to " + child.Harness
		if child.Model != "" {
			handoffSummary += " (" + child.Model + ")"
		}
	}
	entryID, err := randomHexID("ce-")
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	payloadRaw, _ := json.Marshal(map[string]any{
		"text":           handoffSummary,
		"source_session": sessionID,
		"target_harness": child.Harness,
		"target_model":   child.Model,
		"author":         actor,
	})
	appended, err := s.store.AppendCraftEntry(r.Context(), domain.CraftEntry{
		ID:          entryID,
		SessionID:   child.ID,
		Kind:        domain.CraftEntryHandoff,
		PayloadJSON: string(payloadRaw),
		CreatedAt:   now,
	})
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	child.HeadEntryID = appended.ID

	unified, err := s.assembleUnifiedSession(r.Context(), sessionTarget{kind: domain.SessionKindCraft, craft: &child})
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	s.notifySSE(sessionID)
	s.notifySSE(child.ID)
	s.recordAudit(child.ID, actor, "control.sessions.handoff", "allow", sessionID)
	writeControlJSON(w, http.StatusCreated, unified)
}

func (s *Server) handleSessionPublish(w http.ResponseWriter, r *http.Request) {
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
		BaseBranch string `json:"base_branch,omitempty"`
		HeadBranch string `json:"head_branch,omitempty"`
		Title      string `json:"title,omitempty"`
		Draft      bool   `json:"draft,omitempty"`
		Publisher  string `json:"publisher,omitempty"`
	}
	if err := readJSONBody(w, r, &req); err != nil && !errors.Is(err, io.EOF) {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "malformed publish request")
		return
	}
	if err := s.checkStringsBackstop(req.BaseBranch, req.HeadBranch, req.Title, req.Publisher); err != nil {
		writeBoundaryError(w, err)
		return
	}

	now := s.now().UTC()
	actor := auditActorForRequest(r)
	baseBranch := strings.TrimSpace(req.BaseBranch)
	if baseBranch == "" {
		baseBranch = "main"
	}
	headBranch := strings.TrimSpace(req.HeadBranch)
	if headBranch == "" {
		headBranch = "oap/" + sessionID
	}
	publisher := strings.TrimSpace(req.Publisher)
	if publisher == "" {
		publisher = "git-local"
	}

	var (
		repo       string
		baseCommit = "HEAD"
		patchBytes []byte
		mode       = domain.RunModeCraft
	)
	switch target.kind {
	case domain.SessionKindCraft:
		repo = target.craft.RepoRoot
		if target.craft.BaseCommit != "" {
			baseCommit = target.craft.BaseCommit
		}
		cps, cerr := s.store.ListCraftCheckpoints(r.Context(), sessionID)
		if cerr != nil {
			writeBoundaryError(w, cerr)
			return
		}
		if len(cps) == 0 || len(bytes.TrimSpace(cps[0].Patch)) == 0 {
			writeControlError(w, http.StatusConflict, "invalid_state", "session has no verified diff captured to publish")
			return
		}
		if cps[0].VerifyStatus != domain.CraftVerifyPassed {
			writeControlError(w, http.StatusConflict, "invalid_state", "only verified checkpoints with verify_status=passed may be published")
			return
		}
		if cps[0].BaseCommit != "" {
			baseCommit = cps[0].BaseCommit
		}
		patchBytes = cps[0].Patch
	case domain.SessionKindRun:
		if target.run.Status != domain.RunStatusSucceeded {
			writeControlError(w, http.StatusConflict, "invalid_state", "only succeeded runs may be published")
			return
		}
		repo = target.run.Repo
		mode = target.run.Mode
		rawDiff, dfound, derr := s.store.GetDiff(r.Context(), sessionID)
		if derr != nil {
			writeBoundaryError(w, derr)
			return
		}
		if dfound {
			patchBytes = rawDiff
		}
		if len(bytes.TrimSpace(patchBytes)) == 0 {
			writeControlError(w, http.StatusConflict, "invalid_state", "session has no verified diff captured to publish")
			return
		}
		snap, sfound, serr := s.store.GetSnapshot(r.Context(), sessionID)
		if serr != nil {
			writeBoundaryError(w, serr)
			return
		}
		if sfound && snap.BaseCommit != "" {
			baseCommit = snap.BaseCommit
		}
	}

	patchSum := sha256.Sum256(patchBytes)
	patchSHA := hex.EncodeToString(patchSum[:])

	pubID, err := randomHexID("pub-")
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	title := strings.TrimSpace(req.Title)
	if title == "" {
		title = "Publish " + sessionID
	}
	canonicalTarget := strings.TrimSpace(repo)
	if canonicalTarget == "" {
		canonicalTarget = "local/" + sessionID
	}
	policyStr := domain.CanonicalPublishPolicyString(mode, nil, nil, nil, nil, nil)
	policySum := sha256.Sum256([]byte(policyStr))
	policyDigest := hex.EncodeToString(policySum[:])

	intent := domain.PublishIntent{
		RunID:           sessionID,
		Action:          domain.GateActionPublish,
		PatchSHA256:     patchSHA,
		BaseCommit:      baseCommit,
		Publisher:       publisher,
		CanonicalTarget: canonicalTarget,
		HeadBranch:      headBranch,
		BaseBranch:      baseBranch,
		Title:           title,
		Draft:           req.Draft,
		PolicyDigest:    policyDigest,
	}
	if ierr := intent.Validate(); ierr != nil {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "invalid publish intent metadata")
		return
	}
	intentSum := sha256.Sum256([]byte(intent.CanonicalString()))
	intentDigest := hex.EncodeToString(intentSum[:])

	// Refuse to overwrite a run diff still referenced by an active non-terminal publication.
	if target.kind == domain.SessionKindCraft {
		existingPubs, perr := s.store.ListPublications(r.Context(), sessionID)
		if perr != nil {
			writeBoundaryError(w, perr)
			return
		}
		for _, ep := range existingPubs {
			if ep.State != domain.PublicationStatePublished && ep.State != domain.PublicationStateFailed && ep.PatchSHA256 != patchSHA {
				writeControlError(w, http.StatusConflict, "invalid_state", "cannot replace diff referenced by an active publication")
				return
			}
		}
		_, exists, rerr := s.store.GetRun(r.Context(), sessionID)
		if rerr != nil {
			writeBoundaryError(w, rerr)
			return
		}
		if !exists {
			if cerr := s.store.CreateRun(r.Context(), domain.Run{
				ID:        sessionID,
				Mode:      domain.RunModeCraft,
				Status:    domain.RunStatusSucceeded,
				Repo:      repo,
				Harness:   target.craft.Harness,
				Summary:   "Published from verified Craft session " + sessionID,
				CreatedAt: target.craft.CreatedAt,
				UpdatedAt: now,
			}); cerr != nil {
				writeBoundaryError(w, cerr)
				return
			}
		}
		if derr := s.store.SaveDiff(r.Context(), sessionID, patchBytes); derr != nil {
			writeBoundaryError(w, derr)
			return
		}
	}

	pub := domain.Publication{
		ID:              pubID,
		RunID:           sessionID,
		IntentDigest:    intentDigest,
		State:           domain.PublicationStatePrepared,
		Mode:            mode,
		PolicyDigest:    policyDigest,
		CanonicalTarget: canonicalTarget,
		Publisher:       publisher,
		Repo:            repo,
		HeadBranch:      headBranch,
		BaseBranch:      baseBranch,
		BaseCommit:      baseCommit,
		PatchSHA256:     patchSHA,
		Title:           title,
		Draft:           req.Draft,
		Verified:        true,
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	stored, created, err := s.store.RecordPublicationReceipt(r.Context(), pub)
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	stored.ReservationID = ""
	stored.RecordsDir = ""
	stored.RedactUnsafeReceiptTargets()

	s.notifySSE(sessionID)
	s.recordAudit(sessionID, actor, "control.sessions.publish", "allow", stored.ID)
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	writeControlJSON(w, status, stored)
}

func (s *Server) handleAttachSessionBaro(w http.ResponseWriter, r *http.Request) {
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

	r.Body = http.MaxBytesReader(w, r.Body, maxControlBodyBytes)
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "cannot read baro attachment body")
		return
	}
	if err := s.backstop.Check(raw); err != nil {
		writeBoundaryError(w, err)
		return
	}
	var report domain.BaroIncidentSummary
	if err := json.Unmarshal(raw, &report); err != nil {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "malformed baro incident report JSON")
		return
	}
	if err := report.Validate(); err != nil {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "invalid baro.incident_report.v1 payload")
		return
	}

	if _, err := s.store.UpdateSessionBaroReport(r.Context(), sessionID, report, s.now().UTC()); err != nil {
		writeBoundaryError(w, err)
		return
	}

	unified, err := s.assembleUnifiedSession(r.Context(), target)
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	s.notifySSE(sessionID)
	s.recordAudit(sessionID, auditActorForRequest(r), "control.sessions.baro.attach", "allow", report.IncidentID)
	writeControlJSON(w, http.StatusOK, unified)
}

func (s *Server) handleListPushSubscriptions(w http.ResponseWriter, r *http.Request) {
	subs, err := s.store.ListPushSubscriptions(r.Context())
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	type sanitizedPushSub struct {
		ID           string    `json:"id"`
		EndpointHash string    `json:"endpoint_hash"`
		CreatedAt    time.Time `json:"created_at"`
	}
	out := make([]sanitizedPushSub, 0, len(subs))
	for _, sub := range subs {
		out = append(out, sanitizedPushSub{
			ID:           sub.ID,
			EndpointHash: sub.EndpointHash,
			CreatedAt:    sub.CreatedAt,
		})
	}
	writeControlJSON(w, http.StatusOK, map[string]any{
		"count":         len(out),
		"subscriptions": out,
	})
}

func (s *Server) handleSubscribePush(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Endpoint string `json:"endpoint"`
		Keys     struct {
			P256DH string `json:"p256dh"`
			Auth   string `json:"auth"`
		} `json:"keys"`
		P256DH string `json:"p256dh,omitempty"`
		Auth   string `json:"auth,omitempty"`
	}
	if err := readJSONBody(w, r, &req); err != nil {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "malformed push subscription payload")
		return
	}
	p256dh := strings.TrimSpace(req.Keys.P256DH)
	if p256dh == "" {
		p256dh = strings.TrimSpace(req.P256DH)
	}
	authKey := strings.TrimSpace(req.Keys.Auth)
	if authKey == "" {
		authKey = strings.TrimSpace(req.Auth)
	}
	endpoint := strings.TrimSpace(req.Endpoint)
	sum := sha256.Sum256([]byte(endpoint))
	endpointHash := hex.EncodeToString(sum[:])

	subID, err := randomHexID("push-")
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	rec := domain.PushSubscriptionRecord{
		ID:           subID,
		EndpointHash: endpointHash,
		Endpoint:     endpoint,
		P256DH:       p256dh,
		Auth:         authKey,
		CreatedAt:    s.now().UTC(),
	}
	if err := s.store.UpsertPushSubscription(r.Context(), rec); err != nil {
		writeBoundaryError(w, err)
		return
	}
	s.recordAudit("", auditActorForRequest(r), "control.push.subscribe", "allow", endpointHash[:12])
	writeControlJSON(w, http.StatusCreated, map[string]any{
		"id":            rec.ID,
		"endpoint_hash": rec.EndpointHash,
		"subscribed":    true,
	})
}

func (s *Server) handleUnsubscribePush(w http.ResponseWriter, r *http.Request) {
	endpointHash := strings.TrimSpace(r.URL.Query().Get("endpoint_hash"))
	if endpointHash == "" {
		var req struct {
			EndpointHash string `json:"endpoint_hash,omitempty"`
			Endpoint     string `json:"endpoint,omitempty"`
		}
		if err := readJSONBody(w, r, &req); err != nil && !errors.Is(err, io.EOF) {
			writeControlError(w, http.StatusBadRequest, "invalid_input", "malformed push unsubscribe payload")
			return
		}
		endpointHash = strings.TrimSpace(req.EndpointHash)
		if endpointHash == "" && strings.TrimSpace(req.Endpoint) != "" {
			sum := sha256.Sum256([]byte(strings.TrimSpace(req.Endpoint)))
			endpointHash = hex.EncodeToString(sum[:])
		}
	}
	deleted, err := s.store.DeletePushSubscriptionByHash(r.Context(), endpointHash)
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	s.recordAudit("", auditActorForRequest(r), "control.push.unsubscribe", "allow", endpointHash[:min(12, len(endpointHash))])
	writeControlJSON(w, http.StatusOK, map[string]any{
		"endpoint_hash": endpointHash,
		"deleted":       deleted,
	})
}

func (s *Server) checkStringsBackstop(values ...string) error {
	if s.backstop == nil {
		return nil
	}
	for _, v := range values {
		if v == "" {
			continue
		}
		if err := s.backstop.Check([]byte(v)); err != nil {
			return err
		}
	}
	return nil
}
