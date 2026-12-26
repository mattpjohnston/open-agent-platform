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
	"os"
	"os/exec"
	"path/filepath"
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
	craftEngineHeartbeatTTL   = 45 * time.Second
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

type craftEntriesSummary struct {
	turnCount               int
	summary                 string
	interactionMode         domain.InteractionMode
	effort                  string
	harness                 string
	harnessAlias            string
	modelSet                bool
	model                   string
	snoozeUntil             string
	snoozedAt               time.Time
	lastNonControlUpdatedAt time.Time
	updatedAt               time.Time
	queuedTurns             []domain.QueuedTurnSummary
}

type runControlMetaSummary struct {
	interactionMode domain.InteractionMode
	hasMode         bool
	effort          string
	hasEffort       bool
	harness         string
	harnessAlias    string
	hasHarness      bool
	snoozeUntil     string
	snoozedAt       time.Time
	hasSnooze       bool
}

func summarizeRunControlEvents(events []domain.Event) runControlMetaSummary {
	var out runControlMetaSummary
	for _, ev := range events {
		if ev.Metadata == nil || ev.Metadata["control_meta"] != "true" {
			continue
		}
		if rawMode, ok := ev.Metadata["oap_interaction_mode"]; ok {
			if parsed, err := domain.ParseInteractionMode(rawMode); err == nil {
				out.interactionMode = parsed
				out.hasMode = true
			}
		}
		if rawEff, ok := ev.Metadata["oap_effort"]; ok {
			if parsed, err := domain.ParseEffortLevel(rawEff); err == nil {
				out.effort = parsed
				out.hasEffort = true
			}
		}
		if rawH, ok := ev.Metadata["oap_harness"]; ok && strings.TrimSpace(rawH) != "" {
			out.harness = strings.TrimSpace(rawH)
			out.harnessAlias = strings.TrimSpace(ev.Metadata["oap_harness_alias"])
			out.hasHarness = true
		}
		if rawSU, ok := ev.Metadata["oap_snooze_until"]; ok {
			out.snoozeUntil = strings.TrimSpace(rawSU)
			out.hasSnooze = true
			if out.snoozeUntil != "" {
				out.snoozedAt = ev.Timestamp
			} else {
				out.snoozedAt = time.Time{}
			}
		}
	}
	return out
}

func (s *Server) appendRunControlMetaEvent(ctx context.Context, runID, summary string, meta map[string]string) error {
	s.steerMu.Lock()
	s.beginRunEventWrite(runID)
	defer func() {
		done := s.endRunEventWrite(runID)
		s.steerMu.Unlock()
		if done {
			s.notifySSE(runID)
		}
	}()
	evMeta := make(map[string]string, len(meta)+1)
	evMeta["control_meta"] = "true"
	for k, v := range meta {
		evMeta[k] = v
	}
	return s.appendSequentialEventLocked(ctx, domain.Event{
		RunID:     runID,
		Type:      "review",
		Timestamp: s.now().UTC(),
		Summary:   summary,
		Metadata:  evMeta,
	})
}

func normalizeSelectableHarness(raw string) (craftHarness, harnessAlias string, ok bool) {
	norm := strings.ToLower(strings.TrimSpace(raw))
	switch norm {
	case "":
		return "native", "", true
	case "agy":
		return "acp", "agy", true
	case "opencode":
		return "acp", "opencode", true
	default:
		if domain.ValidCraftHarnessName(norm) {
			return norm, "", true
		}
		return "", "", false
	}
}

func (s *Server) sessionNeedsAttentionForSnooze(
	ctx context.Context,
	sessionID string,
	kind domain.SessionKind,
	status string,
	exitCode int,
	activityUpdatedAt time.Time,
	snoozedAt time.Time,
) bool {
	norm := strings.ToLower(strings.TrimSpace(status))
	isFailureStatus := exitCode != 0 || norm == string(domain.CraftStatusFailed) || norm == string(domain.CraftStatusBlocked) || norm == string(domain.CraftStatusStagnant) || norm == string(domain.RunStatusFailed) || norm == string(domain.RunStatusBlocked)
	if snoozedAt.IsZero() {
		if isFailureStatus {
			return true
		}
		switch kind {
		case domain.SessionKindCraft:
			if cps, err := s.store.ListCraftCheckpoints(ctx, sessionID); err == nil {
				for _, cp := range cps {
					if cp.DiffBytes > 0 || strings.EqualFold(strings.TrimSpace(string(cp.VerifyStatus)), "failed") {
						return true
					}
				}
			}
		case domain.SessionKindRun:
			if patch, ok, err := s.store.GetDiff(ctx, sessionID); err == nil && ok && len(bytes.TrimSpace(patch)) > 0 {
				return true
			}
		}
		return false
	}
	if isFailureStatus && activityUpdatedAt.After(snoozedAt) {
		return true
	}
	switch kind {
	case domain.SessionKindCraft:
		if cps, err := s.store.ListCraftCheckpoints(ctx, sessionID); err == nil {
			for _, cp := range cps {
				if cp.CreatedAt.After(snoozedAt) && (cp.DiffBytes > 0 || strings.EqualFold(strings.TrimSpace(string(cp.VerifyStatus)), "failed")) {
					return true
				}
			}
		}
	case domain.SessionKindRun:
		if w2, ok := s.wave2Store(); ok {
			if nonEmpty, diffUpdatedAt, found, err := w2.GetDiffMeta(ctx, sessionID); err == nil && found && nonEmpty && diffUpdatedAt.After(snoozedAt) {
				return true
			}
		}
	}
	return false
}

func resolveEffectiveManualTriage(
	manual domain.TriageBucket,
	snoozeUntil string,
	pendingApprovals, pendingSecrets, pendingGates int,
	now time.Time,
	smartWake ...bool,
) (domain.TriageBucket, string) {
	if manual != domain.TriageSnoozed {
		return manual, ""
	}
	trimmed := strings.TrimSpace(snoozeUntil)
	if trimmed == "" {
		return manual, ""
	}
	if pendingApprovals > 0 || pendingSecrets > 0 || pendingGates > 0 {
		return "", ""
	}
	if strings.EqualFold(trimmed, "until_needed") {
		for _, w := range smartWake {
			if w {
				return "", ""
			}
		}
		return manual, "until_needed"
	}
	if deadline, err := time.Parse(time.RFC3339, trimmed); err == nil {
		if !deadline.After(now) {
			return "", ""
		}
		return manual, deadline.UTC().Format(time.RFC3339)
	}
	return manual, trimmed
}

func (s *Server) buildUnifiedSessionFromCraft(
	cs domain.CraftSession,
	triage domain.SessionTriageState,
	pendingApprovals, pendingSecrets, pendingGates int,
	meta craftEntriesSummary,
) domain.UnifiedSession {
	provider := ""
	if cs.RoutingDecision != nil {
		provider = cs.RoutingDecision.Selected.Provider
	}
	if provider == "" && meta.harnessAlias != "" {
		provider = meta.harnessAlias
	}
	branch := ""
	if cs.BaseCommit != "" {
		branch = cs.BaseCommit
		if len(branch) > 12 {
			branch = branch[:12]
		}
	}
	snoozedAt := meta.snoozedAt
	if snoozedAt.IsZero() {
		snoozedAt = triage.UpdatedAt
	}
	activityAt := cs.UpdatedAt
	if meta.lastNonControlUpdatedAt.After(activityAt) {
		activityAt = meta.lastNonControlUpdatedAt
	}
	smartWake := triage.ManualBucket == domain.TriageSnoozed && strings.EqualFold(strings.TrimSpace(meta.snoozeUntil), "until_needed") &&
		s.sessionNeedsAttentionForSnooze(s.baseCtx, cs.ID, domain.SessionKindCraft, string(cs.Status), 0, activityAt, snoozedAt)
	effectiveManual, activeSnoozeUntil := resolveEffectiveManualTriage(
		triage.ManualBucket,
		meta.snoozeUntil,
		pendingApprovals,
		pendingSecrets,
		pendingGates,
		s.now().UTC(),
		smartWake,
	)
	bucket := domain.DeriveTriageBucket(effectiveManual, string(cs.Status), pendingApprovals, pendingSecrets, pendingGates)
	mode := meta.interactionMode
	if !mode.Valid() {
		mode = domain.InteractionModeBuild
	}
	effectiveHarness := cs.Harness
	if meta.harness != "" {
		effectiveHarness = meta.harness
	}
	effectiveModel := cs.Model
	if meta.modelSet {
		effectiveModel = meta.model
	}
	effectiveUpdatedAt := cs.UpdatedAt
	if meta.updatedAt.After(effectiveUpdatedAt) {
		effectiveUpdatedAt = meta.updatedAt
	}
	return domain.UnifiedSession{
		ID:                cs.ID,
		Kind:              domain.SessionKindCraft,
		TriageBucket:      bucket,
		ManualTriage:      effectiveManual,
		SnoozeUntil:       activeSnoozeUntil,
		Status:            string(cs.Status),
		Mode:              domain.RunModeCraft,
		InteractionMode:   mode,
		Effort:            meta.effort,
		TrustMode:         cs.Mode,
		BillingSource:     cs.BillingSource,
		Repo:              cs.RepoRoot,
		Branch:            branch,
		WorktreePath:      cs.WorktreePath,
		Harness:           effectiveHarness,
		HarnessAlias:      meta.harnessAlias,
		Model:             effectiveModel,
		Provider:          provider,
		RoutingDecision:   cs.RoutingDecision,
		Summary:           meta.summary,
		PinnedSkills:      append([]string(nil), triage.PinnedSkills...),
		QueuedTurns:       meta.queuedTurns,
		PendingApprovals:  pendingApprovals,
		PendingSecrets:    pendingSecrets,
		PendingGates:      pendingGates,
		TurnCount:         meta.turnCount,
		BaroReportSummary: triage.BaroReport,
		SourceSessionID:   cs.SourceSessionID,
		HeadEntryID:       cs.HeadEntryID,
		CreatedAt:         cs.CreatedAt,
		UpdatedAt:         effectiveUpdatedAt,
	}
}

func (s *Server) buildUnifiedSessionFromRun(
	run domain.Run,
	triage domain.SessionTriageState,
	pendingApprovals, pendingSecrets, pendingGates, turnCount int,
	ctrlMeta runControlMetaSummary,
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
	interactionMode := domain.InteractionModeBuild
	effort := ""
	harness := run.Harness
	harnessAlias := ""
	snoozeUntil := ""
	if run.Labels != nil {
		branch = run.Labels["branch"]
		if parsed, err := domain.ParseInteractionMode(run.Labels["oap_interaction_mode"]); err == nil {
			interactionMode = parsed
		}
		effort = run.Labels["oap_effort"]
		harnessAlias = run.Labels["oap_harness_alias"]
		snoozeUntil = run.Labels["oap_snooze_until"]
	}
	if ctrlMeta.hasMode {
		interactionMode = ctrlMeta.interactionMode
	}
	if ctrlMeta.hasEffort {
		effort = ctrlMeta.effort
	}
	if ctrlMeta.hasHarness {
		harness = ctrlMeta.harness
		harnessAlias = ctrlMeta.harnessAlias
	}
	if ctrlMeta.hasSnooze {
		snoozeUntil = ctrlMeta.snoozeUntil
	}
	snoozedAt := ctrlMeta.snoozedAt
	if snoozedAt.IsZero() {
		snoozedAt = triage.UpdatedAt
	}
	smartWake := triage.ManualBucket == domain.TriageSnoozed && strings.EqualFold(strings.TrimSpace(snoozeUntil), "until_needed") &&
		s.sessionNeedsAttentionForSnooze(s.baseCtx, run.ID, domain.SessionKindRun, string(run.Status), run.ExitCode, run.UpdatedAt, snoozedAt)
	effectiveManual, activeSnoozeUntil := resolveEffectiveManualTriage(
		triage.ManualBucket,
		snoozeUntil,
		pendingApprovals,
		pendingSecrets,
		pendingGates,
		s.now().UTC(),
		smartWake,
	)
	bucket := domain.DeriveTriageBucket(effectiveManual, string(run.Status), pendingApprovals, pendingSecrets, pendingGates)
	return domain.UnifiedSession{
		ID:                run.ID,
		Kind:              domain.SessionKindRun,
		TriageBucket:      bucket,
		ManualTriage:      effectiveManual,
		SnoozeUntil:       activeSnoozeUntil,
		Status:            string(run.Status),
		Mode:              run.Mode,
		InteractionMode:   interactionMode,
		Effort:            effort,
		TrustMode:         trustMode,
		BillingSource:     billing,
		Repo:              run.Repo,
		Branch:            branch,
		Harness:           harness,
		HarnessAlias:      harnessAlias,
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

func summarizeCraftEntries(entries []domain.CraftEntry) craftEntriesSummary {
	out := craftEntriesSummary{
		interactionMode: domain.InteractionModeBuild,
	}
	var queuedOrder []string
	queuedByID := make(map[string]domain.QueuedTurnSummary)

	for _, e := range entries {
		if e.Kind == domain.CraftEntryUser {
			out.turnCount++
		}
		var payload map[string]any
		if err := json.Unmarshal([]byte(e.PayloadJSON), &payload); err != nil || payload == nil {
			continue
		}
		if e.CreatedAt.After(out.updatedAt) {
			out.updatedAt = e.CreatedAt
		}
		isControlMeta, _ := payload["control_meta"].(bool)
		delivery, _ := payload["delivery"].(string)
		isAllowedControlEntry := (isControlMeta && e.Kind == domain.CraftEntryReview) ||
			(e.Kind == domain.CraftEntryUser && delivery == "initial") ||
			e.Kind == domain.CraftEntryHandoff
		if isAllowedControlEntry {
			if rawMode, ok := payload["interaction_mode"].(string); ok {
				if parsed, perr := domain.ParseInteractionMode(rawMode); perr == nil {
					out.interactionMode = parsed
				}
			}
			if rawEff, ok := payload["effort"].(string); ok {
				if parsed, perr := domain.ParseEffortLevel(rawEff); perr == nil {
					out.effort = parsed
				}
			}
			if rawHarness, ok := payload["harness"].(string); ok && strings.TrimSpace(rawHarness) != "" {
				out.harness = strings.TrimSpace(rawHarness)
			}
			if rawAlias, ok := payload["harness_alias"].(string); ok {
				out.harnessAlias = strings.TrimSpace(rawAlias)
			}
			if rawModel, ok := payload["model"].(string); ok {
				out.model = strings.TrimSpace(rawModel)
				out.modelSet = true
			}
			if rawSnooze, ok := payload["snooze_until"].(string); ok {
				out.snoozeUntil = strings.TrimSpace(rawSnooze)
				if out.snoozeUntil != "" {
					out.snoozedAt = e.CreatedAt
				} else {
					out.snoozedAt = time.Time{}
				}
			}
		}
		if delivery == "queue" && e.Kind == domain.CraftEntryUser {
			txt, _ := payload["text"].(string)
			queuedByID[e.ID] = domain.QueuedTurnSummary{
				ID:        e.ID,
				Content:   strings.TrimSpace(txt),
				CreatedAt: e.CreatedAt,
			}
			queuedOrder = append(queuedOrder, e.ID)
		}
		if qAction, _ := payload["queue_action"].(string); qAction != "" {
			targetID, _ := payload["target_entry_id"].(string)
			switch qAction {
			case "steer", "cancel":
				delete(queuedByID, targetID)
			case "edit":
				if cur, exists := queuedByID[targetID]; exists {
					if nextText, _ := payload["text"].(string); strings.TrimSpace(nextText) != "" {
						cur.Content = strings.TrimSpace(nextText)
						queuedByID[targetID] = cur
					}
				}
			}
		}
		if !isControlMeta {
			if e.CreatedAt.After(out.lastNonControlUpdatedAt) {
				out.lastNonControlUpdatedAt = e.CreatedAt
			}
			for _, key := range []string{"text", "summary", "content"} {
				if v, ok := payload[key].(string); ok && strings.TrimSpace(v) != "" {
					sum := strings.TrimSpace(v)
					if len(sum) > 160 {
						sum = sum[:160]
					}
					out.summary = sum
					break
				}
			}
		}
	}

	for _, id := range queuedOrder {
		if q, ok := queuedByID[id]; ok {
			out.queuedTurns = append(out.queuedTurns, q)
		}
	}
	return out
}

// computeStreamTriageCounts computes global SSE stream attention counts efficiently without
// scanning run event logs, counting "working" strictly from runs with an active worker lease
// or Craft sessions with a fresh live engine heartbeat (never idle persisted Craft sessions).
func (s *Server) computeStreamTriageCounts(ctx context.Context) (map[string]int, error) {
	crafts, err := s.store.ListCraftSessions(ctx, 200)
	if err != nil {
		return nil, err
	}
	runs, err := s.store.ListRuns(ctx, 200)
	if err != nil {
		return nil, err
	}
	triages, err := s.store.ListSessionTriages(ctx)
	if err != nil {
		return nil, err
	}
	allPerms, err := s.store.ListToolPermissions(ctx, "")
	if err != nil {
		return nil, err
	}
	pendingPermsBySess := make(map[string]int)
	for _, p := range allPerms {
		if p.Decision == domain.ToolPermissionPending {
			pendingPermsBySess[p.SessionID]++
		}
	}
	allSecrets, err := s.store.ListSecretPrompts(ctx, "")
	if err != nil {
		return nil, err
	}
	pendingSecretsBySess := make(map[string]int)
	for _, sp := range allSecrets {
		if sp.Status == domain.SecretPromptPending {
			pendingSecretsBySess[sp.SessionID]++
		}
	}
	pendingGatesList, err := s.store.ListGates(ctx, store.GateFilter{Decision: domain.GateDecisionPending})
	if err != nil {
		return nil, err
	}
	pendingGatesBySess := make(map[string]int)
	for _, g := range pendingGatesList {
		pendingGatesBySess[g.RunID]++
	}

	now := s.now().UTC()
	activeCraftEngines, err := s.store.ListActiveCraftEngineSessions(ctx, now.Add(-craftEngineHeartbeatTTL))
	if err != nil {
		activeCraftEngines = map[string]bool{}
	}
	activeLeasedRuns, err := s.store.ListActiveLeasedRunIDs(ctx, now)
	if err != nil {
		activeLeasedRuns = map[string]bool{}
	}

	counts := map[string]int{
		string(domain.TriageNeedsApproval): 0,
		string(domain.TriageWorking):       0,
		string(domain.TriageVerified):      0,
		string(domain.TriageSnoozed):       0,
		string(domain.TriageArchived):      0,
	}

	pendingPromptsBySess := s.listPendingHumanPromptCounts(ctx)
	seenID := make(map[string]bool, len(crafts))
	for _, cs := range crafts {
		seenID[cs.ID] = true
		triage := triages[cs.ID]
		snoozeUntil := ""
		var craftMeta craftEntriesSummary
		if triage.ManualBucket == domain.TriageSnoozed {
			entries, _ := s.store.ListCraftEntries(ctx, cs.ID)
			craftMeta = summarizeCraftEntries(entries)
			snoozeUntil = craftMeta.snoozeUntil
		}
		snoozedAt := craftMeta.snoozedAt
		if snoozedAt.IsZero() {
			snoozedAt = triage.UpdatedAt
		}
		activityAt := cs.UpdatedAt
		if craftMeta.lastNonControlUpdatedAt.After(activityAt) {
			activityAt = craftMeta.lastNonControlUpdatedAt
		}
		pendingApps := pendingPermsBySess[cs.ID] + pendingPromptsBySess[cs.ID]
		smartWake := triage.ManualBucket == domain.TriageSnoozed && strings.EqualFold(strings.TrimSpace(snoozeUntil), "until_needed") &&
			s.sessionNeedsAttentionForSnooze(ctx, cs.ID, domain.SessionKindCraft, string(cs.Status), 0, activityAt, snoozedAt)
		effectiveManual, _ := resolveEffectiveManualTriage(
			triage.ManualBucket,
			snoozeUntil,
			pendingApps,
			pendingSecretsBySess[cs.ID],
			pendingGatesBySess[cs.ID],
			now,
			smartWake,
		)
		bucket := domain.DeriveTriageBucket(effectiveManual, string(cs.Status), pendingApps, pendingSecretsBySess[cs.ID], pendingGatesBySess[cs.ID])
		if bucket == domain.TriageWorking {
			if activeCraftEngines[cs.ID] {
				counts[string(domain.TriageWorking)]++
			}
			continue
		}
		counts[string(bucket)]++
	}

	snoozedRunIDs := make([]string, 0)
	for _, run := range runs {
		if seenID[run.ID] {
			continue
		}
		if triages[run.ID].ManualBucket == domain.TriageSnoozed {
			snoozedRunIDs = append(snoozedRunIDs, run.ID)
		}
	}
	snoozedMetaByRun, _ := s.store.ListRunControlMetaEvents(ctx, snoozedRunIDs)

	for _, run := range runs {
		if seenID[run.ID] {
			continue
		}
		triage := triages[run.ID]
		snoozeUntil := ""
		var snoozedAt time.Time
		if run.Labels != nil {
			snoozeUntil = run.Labels["oap_snooze_until"]
		}
		if evs := snoozedMetaByRun[run.ID]; len(evs) > 0 {
			if cm := summarizeRunControlEvents(evs); cm.hasSnooze {
				snoozeUntil = cm.snoozeUntil
				snoozedAt = cm.snoozedAt
			}
		}
		if snoozedAt.IsZero() {
			snoozedAt = triage.UpdatedAt
		}
		pendingApps := pendingPermsBySess[run.ID] + pendingPromptsBySess[run.ID]
		smartWake := triage.ManualBucket == domain.TriageSnoozed && strings.EqualFold(strings.TrimSpace(snoozeUntil), "until_needed") &&
			s.sessionNeedsAttentionForSnooze(ctx, run.ID, domain.SessionKindRun, string(run.Status), run.ExitCode, run.UpdatedAt, snoozedAt)
		effectiveManual, _ := resolveEffectiveManualTriage(
			triage.ManualBucket,
			snoozeUntil,
			pendingApps,
			pendingSecretsBySess[run.ID],
			pendingGatesBySess[run.ID],
			now,
			smartWake,
		)
		bucket := domain.DeriveTriageBucket(effectiveManual, string(run.Status), pendingApps, pendingSecretsBySess[run.ID], pendingGatesBySess[run.ID])
		if bucket == domain.TriageWorking {
			if activeLeasedRuns[run.ID] {
				counts[string(domain.TriageWorking)]++
			}
			continue
		}
		counts[string(bucket)]++
	}
	return counts, nil
}

func (s *Server) listAllUnifiedSessions(ctx context.Context) ([]domain.UnifiedSession, map[string]int, error) {
	crafts, err := s.store.ListCraftSessions(ctx, 200)
	if err != nil {
		return nil, nil, err
	}
	runs, err := s.store.ListRuns(ctx, 200)
	if err != nil {
		return nil, nil, err
	}
	triages, err := s.store.ListSessionTriages(ctx)
	if err != nil {
		return nil, nil, err
	}
	allPerms, err := s.store.ListToolPermissions(ctx, "")
	if err != nil {
		return nil, nil, err
	}
	pendingPermsBySess := make(map[string]int)
	for _, p := range allPerms {
		if p.Decision == domain.ToolPermissionPending {
			pendingPermsBySess[p.SessionID]++
		}
	}
	allSecrets, err := s.store.ListSecretPrompts(ctx, "")
	if err != nil {
		return nil, nil, err
	}
	pendingSecretsBySess := make(map[string]int)
	for _, sp := range allSecrets {
		if sp.Status == domain.SecretPromptPending {
			pendingSecretsBySess[sp.SessionID]++
		}
	}
	pendingGatesList, err := s.store.ListGates(ctx, store.GateFilter{Decision: domain.GateDecisionPending})
	if err != nil {
		return nil, nil, err
	}
	pendingGatesBySess := make(map[string]int)
	for _, g := range pendingGatesList {
		pendingGatesBySess[g.RunID]++
	}

	pendingPromptsBySess := s.listPendingHumanPromptCounts(ctx)
	seenID := make(map[string]bool, len(crafts))
	all := make([]domain.UnifiedSession, 0, len(crafts)+len(runs))
	for _, cs := range crafts {
		seenID[cs.ID] = true
		entries, _ := s.store.ListCraftEntries(ctx, cs.ID)
		meta := summarizeCraftEntries(entries)
		all = append(all, s.buildUnifiedSessionFromCraft(
			cs,
			triages[cs.ID],
			pendingPermsBySess[cs.ID]+pendingPromptsBySess[cs.ID],
			pendingSecretsBySess[cs.ID],
			pendingGatesBySess[cs.ID],
			meta,
		))
	}

	runIDs := make([]string, 0, len(runs))
	for _, run := range runs {
		if !seenID[run.ID] {
			runIDs = append(runIDs, run.ID)
		}
	}
	controlMetaByRun, err := s.store.ListRunControlMetaEvents(ctx, runIDs)
	if err != nil {
		return nil, nil, err
	}

	for _, run := range runs {
		if seenID[run.ID] {
			continue
		}
		all = append(all, s.buildUnifiedSessionFromRun(
			run,
			triages[run.ID],
			pendingPermsBySess[run.ID]+pendingPromptsBySess[run.ID],
			pendingSecretsBySess[run.ID],
			pendingGatesBySess[run.ID],
			1,
			summarizeRunControlEvents(controlMetaByRun[run.ID]),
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
	for _, sess := range all {
		counts[string(sess.TriageBucket)]++
	}
	return all, counts, nil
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
	pendingApprovals += s.countPendingHumanPromptsForSession(ctx, id)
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
		meta := summarizeCraftEntries(entries)
		return s.buildUnifiedSessionFromCraft(*target.craft, triage, pendingApprovals, pendingSecrets, pendingGates, meta), nil
	case domain.SessionKindRun:
		steers, serr := s.store.ListSteer(ctx, id, 0)
		if serr != nil {
			return domain.UnifiedSession{}, serr
		}
		metaByRun, eerr := s.store.ListRunControlMetaEvents(ctx, []string{id})
		if eerr != nil {
			return domain.UnifiedSession{}, eerr
		}
		return s.buildUnifiedSessionFromRun(
			*target.run,
			triage,
			pendingApprovals,
			pendingSecrets,
			pendingGates,
			1+len(steers),
			summarizeRunControlEvents(metaByRun[id]),
		), nil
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

	all, counts, err := s.listAllUnifiedSessions(r.Context())
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	filtered := make([]domain.UnifiedSession, 0, len(all))
	for _, sess := range all {
		if bucketFilter != "" && string(sess.TriageBucket) != bucketFilter {
			continue
		}
		if searchQuery != "" {
			hay := strings.ToLower(sess.ID + " " + sess.Repo + " " + sess.Harness + " " + sess.HarnessAlias + " " + sess.Model + " " + sess.Summary + " " + strings.Join(sess.PinnedSkills, " "))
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
		Effort          string   `json:"effort,omitempty"`
		InteractionMode string   `json:"interaction_mode,omitempty"`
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
	if err := s.checkStringsBackstop(repo, req.Branch, req.BaseCommit, req.Prompt, req.Harness, req.Model, req.Effort, req.InteractionMode, req.Role); err != nil {
		writeBoundaryError(w, err)
		return
	}
	for _, sk := range req.PinnedSkills {
		if err := s.backstop.Check([]byte(sk)); err != nil {
			writeBoundaryError(w, err)
			return
		}
	}

	interactionMode, err := domain.ParseInteractionMode(req.InteractionMode)
	if err != nil {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "invalid interaction_mode")
		return
	}
	effort, err := domain.ParseEffortLevel(req.Effort)
	if err != nil {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "invalid effort level")
		return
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
		s.publishSessionUpdated(runs[0].ID, "created")
		s.recordAudit(runs[0].ID, actor, "control.sessions.create", "allow", "run")
		writeControlJSON(w, http.StatusCreated, unified)
		return
	}

	trustMode, err := domain.ParseCraftTrustMode(req.TrustMode)
	if err != nil {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "invalid trust_mode")
		return
	}
	rawHarness := strings.ToLower(strings.TrimSpace(req.Harness))
	harnessName, harnessAlias, okHarness := normalizeSelectableHarness(rawHarness)
	if !okHarness {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "invalid craft harness")
		return
	}
	modelName := strings.TrimSpace(req.Model)
	billing := trustMode.DefaultBillingSource()
	var routingDec *domain.RoutingDecision

	if role := strings.TrimSpace(req.Role); role != "" {
		paceSnap := s.readCachedPace(r.Context(), false)
		manualHarness := ""
		if rawHarness != "" {
			manualHarness = harnessName
		}
		dec, rerr := s.router.Resolve(r.Context(), routing.ResolveRequest{
			Role:          role,
			Mode:          domain.RunModeCraft,
			TrustMode:     trustMode,
			ManualHarness: manualHarness,
			PaceSnapshot:  &paceSnap,
		})
		if rerr != nil {
			writeBoundaryError(w, rerr)
			return
		}
		decCopy := dec
		routingDec = &decCopy
		if rawHarness == "" {
			harnessName = dec.Selected.Harness
		}
		if modelName == "" {
			modelName = dec.Selected.Model
		}
		if dec.Selected.BillingSource != "" {
			billing = dec.Selected.BillingSource
		}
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
		initPayload := map[string]any{
			"text":             prompt,
			"author":           actor,
			"delivery":         "initial",
			"interaction_mode": string(interactionMode),
		}
		if effort != "" {
			initPayload["effort"] = effort
		}
		if harnessAlias != "" {
			initPayload["harness_alias"] = harnessAlias
		}
		payloadRaw, _ := json.Marshal(initPayload)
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
	} else if interactionMode != domain.InteractionModeBuild || effort != "" || harnessAlias != "" {
		entryID, idErr := randomHexID("ce-")
		if idErr == nil {
			metaPayload := map[string]any{
				"control_meta":     true,
				"interaction_mode": string(interactionMode),
				"text":             "Session initialized",
				"author":           actor,
			}
			if effort != "" {
				metaPayload["effort"] = effort
			}
			if harnessAlias != "" {
				metaPayload["harness_alias"] = harnessAlias
			}
			payloadRaw, _ := json.Marshal(metaPayload)
			if appended, aerr := s.store.AppendCraftEntry(r.Context(), domain.CraftEntry{
				ID:          entryID,
				SessionID:   sessionID,
				Kind:        domain.CraftEntryReview,
				PayloadJSON: string(payloadRaw),
				CreatedAt:   now,
			}); aerr == nil {
				cs.HeadEntryID = appended.ID
			}
		}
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
	s.publishSessionUpdated(sessionID, "created")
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

	humanPrompts := []domain.HumanPromptRequest{}
	artifacts := []domain.SessionArtifact{}
	if w2, ok := s.wave2Store(); ok {
		if hp, herr := w2.ListHumanPrompts(r.Context(), sessionID); herr == nil && hp != nil {
			humanPrompts = hp
		}
		if arts, aerr := w2.ListSessionArtifacts(r.Context(), sessionID); aerr == nil && arts != nil {
			artifacts = arts
		}
	}

	resp := map[string]any{
		"session":                   unified,
		"entries":                   entries,
		"checkpoints":               checkpoints,
		"comments":                  comments,
		"permissions":               perms,
		"secret_prompts":            secrets,
		"human_prompts":             humanPrompts,
		"artifacts":                 artifacts,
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
	sub, okSub := s.sseHub.subscribeSession(sessionID)
	if !okSub {
		writeControlError(w, http.StatusServiceUnavailable, "server_shutting_down", "control server shutting down")
		return
	}
	defer s.sseHub.unsubscribeSession(sessionID, sub)

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no")
	w.WriteHeader(http.StatusOK)

	lastSent := afterSeq
	writeBatch := func() bool {
		events, lerr := listCraftEvents(lastSent)
		if lerr != nil {
			return false
		}
		for _, ev := range events {
			frame, merr := formatSSEFrame(ev.Seq, ev)
			if merr != nil {
				return false
			}
			if _, werr := io.WriteString(w, frame); werr != nil {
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

	keepalive := time.NewTicker(s.sseHub.keepaliveInterval)
	defer keepalive.Stop()

	for {
		select {
		case <-r.Context().Done():
			return
		case <-s.baseCtx.Done():
			return
		case <-sub.done:
			return
		case frame := <-sub.ch:
			if frame.seq > 0 && frame.seq <= lastSent {
				continue
			}
			// Guard against sequence gaps caused by concurrent appends or non-hub entries
			// (such as triage updates): catch up sequentially from SQLite so no seq is skipped.
			if frame.seq > 0 && frame.seq > lastSent+1 {
				if !writeBatch() {
					return
				}
				continue
			}
			if _, werr := io.WriteString(w, frame.raw); werr != nil {
				return
			}
			if frame.seq > lastSent {
				lastSent = frame.seq
			}
			flusher.Flush()
		case <-wakeCh:
			if !writeBatch() {
				return
			}
		case <-keepalive.C:
			if _, werr := io.WriteString(w, ": keepalive\n\n"); werr != nil {
				return
			}
			flusher.Flush()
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
	conflictResolved := make(map[string]bool)
	// Never execute host `git` against session WorktreePath/RepoRoot from GET /diff: compute
	// diffs strictly from host-owned patches and metadata persisted in SQLite.
	if target.kind == domain.SessionKindRun && target.run.Labels != nil {
		if rawResolved := strings.TrimSpace(target.run.Labels["conflict_resolved_files"]); rawResolved != "" {
			for _, p := range strings.Split(rawResolved, ",") {
				if trimmed := strings.TrimSpace(p); trimmed != "" {
					conflictResolved[trimmed] = true
				}
			}
		}
	}
	switch scope {
	case domain.DiffScopeTurn:
		if len(conflictResolved) > 0 {
			selectedPatch, excludedDrift = domain.FilterTurnOnlyPatchWithConflicts(fullPatch, baselinePatch, driftPaths, conflictResolved)
		} else {
			selectedPatch, excludedDrift = domain.FilterTurnOnlyPatch(fullPatch, baselinePatch, driftPaths)
		}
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
		s.sseHub.publishSession(sessionID, entry.Seq, craftEntryToEvent(entry))
		s.notifySSE(sessionID)
		s.publishSessionUpdated(sessionID, "turn")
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
		s.publishSessionUpdated(sessionID, "turn")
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
		SnoozeUntil  *string   `json:"snooze_until,omitempty"`
		SnoozeMode   *string   `json:"snooze_mode,omitempty"`
	}
	if err := readJSONBody(w, r, &req); err != nil {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "malformed triage update request")
		return
	}
	if req.SnoozeMode != nil {
		modeVal := strings.ToLower(strings.TrimSpace(*req.SnoozeMode))
		switch modeVal {
		case "until_needed":
			snz := string(domain.TriageSnoozed)
			su := "until_needed"
			req.Bucket = &snz
			req.SnoozeUntil = &su
		case "", "auto":
			auto := "auto"
			empty := ""
			req.Bucket = &auto
			req.SnoozeUntil = &empty
		default:
			writeControlError(w, http.StatusBadRequest, "invalid_input", "snooze_mode must be until_needed or auto")
			return
		}
	}
	if req.SnoozeUntil != nil {
		rawSU := strings.TrimSpace(*req.SnoozeUntil)
		if err := s.checkStringsBackstop(rawSU); err != nil {
			writeBoundaryError(w, err)
			return
		}
		if rawSU != "" && !strings.EqualFold(rawSU, "until_needed") {
			if _, perr := time.Parse(time.RFC3339, rawSU); perr != nil {
				writeControlError(w, http.StatusBadRequest, "invalid_input", "snooze_until must be RFC3339 timestamp or until_needed")
				return
			}
		}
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
	now := s.now().UTC()
	if _, err := s.store.UpdateSessionTriageFields(r.Context(), sessionID, manualBucket, req.PinnedSkills, now); err != nil {
		writeBoundaryError(w, err)
		return
	}
	if req.SnoozeUntil != nil || (manualBucket != nil && *manualBucket != domain.TriageSnoozed) {
		suVal := ""
		if req.SnoozeUntil != nil {
			suVal = strings.TrimSpace(*req.SnoozeUntil)
		}
		switch target.kind {
		case domain.SessionKindCraft:
			entryID, idErr := randomHexID("ce-")
			if idErr != nil {
				writeBoundaryError(w, idErr)
				return
			}
			payloadRaw, _ := json.Marshal(map[string]any{
				"control_meta": true,
				"snooze_until": suVal,
				"text":         "Updated triage snooze schedule",
				"author":       auditActorForRequest(r),
			})
			appended, aerr := s.store.AppendCraftEntry(r.Context(), domain.CraftEntry{
				ID:          entryID,
				SessionID:   sessionID,
				Kind:        domain.CraftEntryReview,
				PayloadJSON: string(payloadRaw),
				CreatedAt:   now,
			})
			if aerr != nil {
				writeBoundaryError(w, aerr)
				return
			}
			s.sseHub.publishSession(sessionID, appended.Seq, craftEntryToEvent(appended))
		case domain.SessionKindRun:
			// Persist snooze_until via append-only run control event so terminal runs
			// (failed/blocked/succeeded) and active runs never fail UpdateRun or clobber telemetry.
			if aerr := s.appendRunControlMetaEvent(r.Context(), sessionID, "Updated triage snooze schedule", map[string]string{
				"oap_snooze_until": suVal,
			}); aerr != nil {
				writeBoundaryError(w, aerr)
				return
			}
		}
	}
	unified, err := s.assembleUnifiedSession(r.Context(), target)
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	s.notifySSE(sessionID)
	s.publishSessionUpdated(sessionID, "triage")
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
	s.publishSessionUpdated(sessionID, "comment.created")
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
	s.publishSessionUpdated(sessionID, "comment.deleted")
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
	s.publishSessionUpdated(sessionID, "permission.created")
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
			if appended, aerr := s.store.AppendCraftEntry(r.Context(), domain.CraftEntry{
				ID:          entryID,
				SessionID:   sessionID,
				Kind:        domain.CraftEntryReview,
				PayloadJSON: string(payloadRaw),
				CreatedAt:   now,
			}); aerr == nil {
				s.sseHub.publishSession(sessionID, appended.Seq, craftEntryToEvent(appended))
			}
		}
	}

	s.notifySSE(sessionID)
	s.publishServerRequestResolved(sessionID, "permission", permID, string(decision), actor)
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
	s.publishSessionUpdated(sessionID, "secret.created")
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
		s.publishServerRequestResolved(sessionID, "secret", secretID, string(resolved.Status), actor)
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
	s.publishServerRequestResolved(sessionID, "secret", resolved.ID, string(resolved.Status), actor)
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
		Harness      string    `json:"harness"`
		Model        string    `json:"model,omitempty"`
		TrustMode    string    `json:"trust_mode,omitempty"`
		Summary      string    `json:"summary,omitempty"`
		Goal         string    `json:"goal,omitempty"`
		PinnedSkills *[]string `json:"pinned_skills,omitempty"`
	}
	if err := readJSONBody(w, r, &req); err != nil {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "malformed handoff request")
		return
	}
	if err := s.scanControlCanary(req.Harness, req.Model, req.TrustMode, req.Summary, req.Goal); err != nil {
		writeBoundaryError(w, err)
		return
	}
	if err := s.checkStringsBackstop(req.Harness, req.Model, req.TrustMode, req.Summary, req.Goal); err != nil {
		writeBoundaryError(w, err)
		return
	}
	if req.PinnedSkills != nil {
		for _, sk := range *req.PinnedSkills {
			if err := s.scanControlCanary(sk); err != nil {
				writeBoundaryError(w, err)
				return
			}
			if err := s.checkStringsBackstop(sk); err != nil {
				writeBoundaryError(w, err)
				return
			}
		}
		if len(*req.PinnedSkills) > 0 {
			triageCheck := domain.SessionTriageState{
				SessionID:    sessionID,
				PinnedSkills: *req.PinnedSkills,
			}
			if err := triageCheck.Validate(); err != nil {
				writeControlError(w, http.StatusBadRequest, "invalid_input", err.Error())
				return
			}
		}
	}

	rawNewHarness := strings.ToLower(strings.TrimSpace(req.Harness))
	newHarness := ""
	newHarnessAlias := ""
	if rawNewHarness != "" {
		normH, alias, okH := normalizeSelectableHarness(rawNewHarness)
		if !okH {
			writeControlError(w, http.StatusBadRequest, "invalid_input", "invalid target harness for handoff")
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
	hoPayload := map[string]any{
		"text":           handoffSummary,
		"source_session": sessionID,
		"target_harness": child.Harness,
		"target_model":   child.Model,
		"author":         actor,
	}
	if newHarnessAlias != "" {
		hoPayload["harness_alias"] = newHarnessAlias
	}
	if goal := strings.TrimSpace(req.Goal); goal != "" {
		hoPayload["goal"] = goal
	}
	if req.PinnedSkills != nil {
		skillsCopy := append([]string(nil), *req.PinnedSkills...)
		if _, terr := s.store.UpdateSessionTriageFields(r.Context(), child.ID, nil, &skillsCopy, now); terr != nil {
			writeBoundaryError(w, terr)
			return
		}
	}
	payloadRaw, _ := json.Marshal(hoPayload)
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
	s.publishSessionUpdated(child.ID, "handoff")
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
	s.publishSessionUpdated(sessionID, "published")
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
	s.publishSessionUpdated(sessionID, "baro.attached")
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

func (s *Server) handleSessionConfig(w http.ResponseWriter, r *http.Request) {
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
		InteractionMode *string `json:"interaction_mode,omitempty"`
		Harness         *string `json:"harness,omitempty"`
		Model           *string `json:"model,omitempty"`
		Effort          *string `json:"effort,omitempty"`
		TrustMode       *string `json:"trust_mode,omitempty"`
	}
	if err := readJSONBody(w, r, &req); err != nil {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "malformed session config request")
		return
	}

	var toCheck []string
	if req.InteractionMode != nil {
		toCheck = append(toCheck, *req.InteractionMode)
	}
	if req.Harness != nil {
		toCheck = append(toCheck, *req.Harness)
	}
	if req.Model != nil {
		toCheck = append(toCheck, *req.Model)
	}
	if req.Effort != nil {
		toCheck = append(toCheck, *req.Effort)
	}
	if req.TrustMode != nil {
		toCheck = append(toCheck, *req.TrustMode)
	}
	if err := s.checkStringsBackstop(toCheck...); err != nil {
		writeBoundaryError(w, err)
		return
	}

	var nextMode *domain.InteractionMode
	if req.InteractionMode != nil {
		parsed, perr := domain.ParseInteractionMode(*req.InteractionMode)
		if perr != nil {
			writeControlError(w, http.StatusBadRequest, "invalid_input", "interaction_mode must be build or plan")
			return
		}
		nextMode = &parsed
	}
	var nextEffort *string
	if req.Effort != nil {
		parsed, perr := domain.ParseEffortLevel(*req.Effort)
		if perr != nil {
			writeControlError(w, http.StatusBadRequest, "invalid_input", "effort must be low, medium, high, or xhigh")
			return
		}
		nextEffort = &parsed
	}

	var (
		nextHarness      string
		nextHarnessAlias string
		hasHarness       bool
	)
	if req.Harness != nil {
		normH, alias, okH := normalizeSelectableHarness(*req.Harness)
		if !okH {
			writeControlError(w, http.StatusBadRequest, "invalid_input", "invalid harness name")
			return
		}
		nextHarness = normH
		nextHarnessAlias = alias
		hasHarness = true
	}

	var nextTrust *domain.CraftTrustMode
	if req.TrustMode != nil {
		tm, terr := domain.ParseCraftTrustMode(*req.TrustMode)
		if terr != nil {
			writeControlError(w, http.StatusBadRequest, "invalid_input", "invalid trust_mode")
			return
		}
		nextTrust = &tm
	}

	now := s.now().UTC()
	actor := auditActorForRequest(r)

	switch target.kind {
	case domain.SessionKindCraft:
		cs := *target.craft
		if nextTrust != nil && *nextTrust != cs.Mode {
			writeControlError(w, http.StatusConflict, "handoff_required", "switching trust_mode requires /handoff so credentials and sandbox boundaries remain isolated")
			return
		}
		// Compute effective current harness/model from append-only config log so we never
		// call full-row UpdateCraftSession (which could rewind head_entry_id on concurrent turns).
		existingEntries, eerr := s.store.ListCraftEntries(r.Context(), sessionID)
		if eerr != nil {
			writeBoundaryError(w, eerr)
			return
		}
		curMeta := summarizeCraftEntries(existingEntries)
		curHarness := cs.Harness
		if curMeta.harness != "" {
			curHarness = curMeta.harness
		}
		curModel := cs.Model
		if curMeta.modelSet {
			curModel = curMeta.model
		}

		modelChanged := false
		if hasHarness {
			if curHarness != nextHarness || curMeta.harnessAlias != nextHarnessAlias {
				modelChanged = true
			}
		}
		trimmedModel := ""
		if req.Model != nil {
			trimmedModel = strings.TrimSpace(*req.Model)
			// Validate candidate model string against domain CraftSession rules before appending.
			candidate := cs
			candidate.Model = trimmedModel
			if hasHarness {
				candidate.Harness = nextHarness
			}
			if verr := candidate.Validate(); verr != nil {
				writeBoundaryError(w, verr)
				return
			}
			if curModel != trimmedModel {
				modelChanged = true
			}
		}

		var parts []string
		payload := map[string]any{
			"control_meta": true,
			"author":       actor,
		}
		if nextMode != nil {
			payload["interaction_mode"] = string(*nextMode)
			if *nextMode == domain.InteractionModePlan {
				parts = append(parts, "Switched mode to Plan (read-only planning)")
			} else {
				parts = append(parts, "Switched mode to Build (edits enabled)")
			}
		}
		if hasHarness {
			payload["harness"] = nextHarness
			payload["harness_alias"] = nextHarnessAlias
			labelH := nextHarness
			if nextHarnessAlias != "" {
				labelH = nextHarnessAlias
			}
			parts = append(parts, "Harness: "+labelH)
		}
		if req.Model != nil {
			payload["model"] = trimmedModel
			if trimmedModel != "" {
				parts = append(parts, "Model: "+trimmedModel)
			}
		}
		if nextEffort != nil {
			payload["effort"] = *nextEffort
			if *nextEffort != "" {
				parts = append(parts, "Effort: "+*nextEffort)
			} else {
				parts = append(parts, "Effort: default")
			}
		}
		if modelChanged {
			parts = append(parts, "(prompt cache will refresh on next turn)")
		}
		if len(parts) == 0 {
			parts = append(parts, "Updated session configuration")
		}
		payload["text"] = strings.Join(parts, " · ")
		payloadRaw, _ := json.Marshal(payload)

		entryID, idErr := randomHexID("ce-")
		if idErr != nil {
			writeBoundaryError(w, idErr)
			return
		}
		appended, aerr := s.store.AppendCraftEntry(r.Context(), domain.CraftEntry{
			ID:          entryID,
			SessionID:   sessionID,
			Kind:        domain.CraftEntryReview,
			PayloadJSON: string(payloadRaw),
			CreatedAt:   now,
		})
		if aerr != nil {
			writeBoundaryError(w, aerr)
			return
		}
		s.sseHub.publishSession(sessionID, appended.Seq, craftEntryToEvent(appended))
	case domain.SessionKindRun:
		if target.run.Status.IsTerminal() {
			writeControlError(w, http.StatusConflict, "terminal_session", "cannot reconfigure a terminal run session; use /handoff to start a new session")
			return
		}
		if nextTrust != nil {
			writeControlError(w, http.StatusConflict, "handoff_required", "switching trust_mode on a run session requires /handoff")
			return
		}
		if req.Model != nil {
			writeControlError(w, http.StatusBadRequest, "invalid_input", "changing model in-place is supported on craft sessions; use /handoff for run sessions")
			return
		}
		meta := make(map[string]string)
		if nextMode != nil {
			meta["oap_interaction_mode"] = string(*nextMode)
		}
		if nextEffort != nil {
			meta["oap_effort"] = *nextEffort
		}
		if hasHarness {
			meta["oap_harness"] = nextHarness
			meta["oap_harness_alias"] = nextHarnessAlias
		}
		if aerr := s.appendRunControlMetaEvent(r.Context(), sessionID, "Updated run session configuration", meta); aerr != nil {
			writeBoundaryError(w, aerr)
			return
		}
	}

	unified, err := s.assembleUnifiedSession(r.Context(), target)
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	s.notifySSE(sessionID)
	s.publishSessionUpdated(sessionID, "config")
	s.recordAudit(sessionID, actor, "control.sessions.config", "allow", string(unified.InteractionMode))
	writeControlJSON(w, http.StatusOK, unified)
}

func (s *Server) handleSessionInterrupt(w http.ResponseWriter, r *http.Request) {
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

	now := s.now().UTC()
	actor := auditActorForRequest(r)

	switch target.kind {
	case domain.SessionKindCraft:
		live, liveErr := s.store.IsCraftEngineActive(r.Context(), sessionID, now.Add(-craftEngineHeartbeatTTL))
		if liveErr != nil {
			writeBoundaryError(w, liveErr)
			return
		}
		if !live {
			s.recordAudit(sessionID, actor, "control.sessions.interrupt", "deny", "session_not_running")
			writeControlError(w, http.StatusConflict, "session_not_running", "no live craft engine is currently running this session")
			return
		}
		reqID, reqErr := randomHexID("int-")
		if reqErr != nil {
			writeBoundaryError(w, reqErr)
			return
		}
		entryID, idErr := randomHexID("ce-")
		if idErr != nil {
			writeBoundaryError(w, idErr)
			return
		}
		requestedAt := now.Format(time.RFC3339Nano)
		payloadRaw, _ := json.Marshal(map[string]any{
			"control_meta":      true,
			"interrupt_request": true,
			"request_id":        reqID,
			"requested_at":      requestedAt,
			"text":              "Interrupt requested by operator (Esc Esc)",
			"status":            "interrupt_requested",
			"author":            actor,
		})
		appended, aerr := s.store.AppendCraftEntry(r.Context(), domain.CraftEntry{
			ID:          entryID,
			SessionID:   sessionID,
			Kind:        domain.CraftEntryReview,
			PayloadJSON: string(payloadRaw),
			CreatedAt:   now,
		})
		if aerr != nil {
			writeBoundaryError(w, aerr)
			return
		}
		s.sseHub.publishSession(sessionID, appended.Seq, craftEntryToEvent(appended))
		s.notifySSE(sessionID)
		s.publishSessionUpdated(sessionID, "interrupt_requested")
		s.recordAudit(sessionID, actor, "control.sessions.interrupt", "allow", reqID)
		writeControlJSON(w, http.StatusAccepted, map[string]any{
			"session_id":   sessionID,
			"request_id":   reqID,
			"requested_at": requestedAt,
			"status":       "interrupt_requested",
			"entry":        appended,
		})
	case domain.SessionKindRun:
		s.beginRunFinalization(sessionID)
		cancelled, activeWorkerID, activeLeaseID, run, foundRun, cerr := s.store.CancelRunIfUnleased(r.Context(), sessionID, "interrupted by operator (Esc Esc)", now)
		if cerr == nil && foundRun && (cancelled || run.Status.IsTerminal()) {
			_ = s.queue.Cancel(sessionID)
			s.pruneEventSeq(sessionID)
		}
		s.endRunFinalization(sessionID)
		if cerr != nil {
			writeBoundaryError(w, cerr)
			return
		}
		if !foundRun {
			writeControlError(w, http.StatusNotFound, "not_found", "session not found")
			return
		}
		statusLabel := "interrupted"
		if !cancelled && !run.Status.IsTerminal() {
			statusLabel = "interrupt_requested"
			s.mu.Lock()
			wc := s.workers[activeWorkerID]
			s.mu.Unlock()
			if wc != nil && activeLeaseID != "" {
				_ = wc.send(r.Context(), WSMessage{Type: wsMsgJobCancel, RunID: sessionID, LeaseID: activeLeaseID})
			}
		}
		s.notifySSE(sessionID)
		s.publishSessionUpdated(sessionID, "interrupted")
		s.recordAudit(sessionID, actor, "control.sessions.interrupt", "allow", statusLabel)
		writeControlJSON(w, http.StatusOK, map[string]any{
			"session_id": sessionID,
			"status":     statusLabel,
			"run_status": run.Status,
		})
	}
}

func (s *Server) handleSessionQueueAction(w http.ResponseWriter, r *http.Request) {
	sessionID := strings.TrimSpace(r.PathValue("id"))
	queueID := strings.TrimSpace(r.PathValue("qid"))
	target, found, err := s.lookupSessionTarget(r.Context(), sessionID)
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	if !found {
		writeControlError(w, http.StatusNotFound, "not_found", "session not found")
		return
	}
	if target.kind != domain.SessionKindCraft {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "queued turn editing is supported on craft sessions")
		return
	}

	var req struct {
		Action  string `json:"action"`
		Content string `json:"content,omitempty"`
	}
	if err := readJSONBody(w, r, &req); err != nil {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "malformed queue action request")
		return
	}
	action := strings.ToLower(strings.TrimSpace(req.Action))
	if action != "steer" && action != "edit" && action != "cancel" {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "queue action must be steer, edit, or cancel")
		return
	}
	content := strings.TrimSpace(req.Content)
	if action == "edit" && content == "" {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "edited queued content must not be empty")
		return
	}
	if err := s.checkStringsBackstop(content); err != nil {
		writeBoundaryError(w, err)
		return
	}

	entries, err := s.store.ListCraftEntries(r.Context(), sessionID)
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	meta := summarizeCraftEntries(entries)
	var matched *domain.QueuedTurnSummary
	for i := range meta.queuedTurns {
		if meta.queuedTurns[i].ID == queueID {
			matched = &meta.queuedTurns[i]
			break
		}
	}
	if matched == nil {
		writeControlError(w, http.StatusNotFound, "not_found", "queued turn not found")
		return
	}

	now := s.now().UTC()
	actor := auditActorForRequest(r)
	entryID, idErr := randomHexID("ce-")
	if idErr != nil {
		writeBoundaryError(w, idErr)
		return
	}

	kind := domain.CraftEntryReview
	payload := map[string]any{
		"queue_action":    action,
		"target_entry_id": queueID,
		"author":          actor,
	}
	switch action {
	case "steer":
		kind = domain.CraftEntryUser
		payload["delivery"] = "steer"
		if content != "" {
			payload["text"] = content
		} else {
			payload["text"] = matched.Content
		}
	case "edit":
		payload["control_meta"] = true
		payload["text"] = content
	case "cancel":
		payload["control_meta"] = true
		payload["text"] = "Cancelled queued follow-up " + queueID
	}
	payloadRaw, _ := json.Marshal(payload)

	appended, aerr := s.store.AppendCraftEntry(r.Context(), domain.CraftEntry{
		ID:          entryID,
		SessionID:   sessionID,
		Kind:        kind,
		PayloadJSON: string(payloadRaw),
		CreatedAt:   now,
	})
	if aerr != nil {
		writeBoundaryError(w, aerr)
		return
	}
	s.sseHub.publishSession(sessionID, appended.Seq, craftEntryToEvent(appended))
	s.notifySSE(sessionID)
	s.publishSessionUpdated(sessionID, "queue."+action)

	unified, err := s.assembleUnifiedSession(r.Context(), target)
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	s.recordAudit(sessionID, actor, "control.sessions.queue."+action, "allow", queueID)
	writeControlJSON(w, http.StatusOK, unified)
}

func isValidGitRef(ref string) bool {
	if len(ref) == 0 || len(ref) > 128 {
		return false
	}
	if ref[0] == '-' || ref[0] == '.' || ref[0] == '/' || ref[len(ref)-1] == '.' || ref[len(ref)-1] == '/' {
		return false
	}
	if strings.Contains(ref, "..") || strings.Contains(ref, "//") || strings.Contains(ref, "@{") {
		return false
	}
	for i := 0; i < len(ref); i++ {
		c := ref[i]
		ok := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' || c == '/'
		if !ok {
			return false
		}
	}
	return true
}

// resolveHostOwnedRestackWorktree strictly validates that a Craft session targets a dedicated,
// host-owned linked git worktree created under <repoRoot>/.git/worktrees/<name>. It refuses
// primary checkouts (never falls back to RepoRoot), standalone/sandbox `.git` directories,
// symlinks escaping the host repo, and worktree-local config files.
func resolveHostOwnedRestackWorktree(worktreePath, repoRoot string) (wtDir, repoConfigPath, errCode, errMsg string) {
	wtRaw := strings.TrimSpace(worktreePath)
	rrRaw := strings.TrimSpace(repoRoot)
	if wtRaw == "" {
		return "", "", "worktree_required", "restack requires a dedicated isolated linked git worktree; primary checkouts are never rewritten"
	}
	if rrRaw == "" || !filepath.IsAbs(rrRaw) {
		return "", "", "worktree_required", "restack requires an absolute host repository path with a linked git worktree"
	}
	cleanRepo := filepath.Clean(rrRaw)
	realRepo, err := filepath.EvalSymlinks(cleanRepo)
	if err != nil {
		return "", "", "worktree_required", "host repository path does not exist or cannot be resolved"
	}
	repoInfo, err := os.Stat(realRepo)
	if err != nil || !repoInfo.IsDir() {
		return "", "", "worktree_required", "host repository path is not a directory"
	}

	var candidateWT string
	if filepath.IsAbs(wtRaw) {
		candidateWT = filepath.Clean(wtRaw)
	} else {
		joined := filepath.Clean(filepath.Join(cleanRepo, wtRaw))
		rel, rerr := filepath.Rel(cleanRepo, joined)
		if rerr != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) || filepath.IsAbs(rel) {
			return "", "", "worktree_required", "isolated worktree path escapes repository root"
		}
		candidateWT = joined
	}

	realWT, err := filepath.EvalSymlinks(candidateWT)
	if err != nil {
		return "", "", "worktree_required", "isolated linked git worktree does not exist on disk"
	}
	wtInfo, err := os.Stat(realWT)
	if err != nil || !wtInfo.IsDir() {
		return "", "", "worktree_required", "isolated linked git worktree is not a directory"
	}
	if realWT == realRepo {
		return "", "", "primary_checkout_blocked", "refusing to restack the primary repository checkout; use a dedicated linked git worktree"
	}

	// Linked git worktrees always store a regular `.git` file (`gitdir: <path>`); primary
	// checkouts and sandbox snapshot WorkDirs have a `.git` directory and are rejected fail-closed.
	wtDotGit := filepath.Join(realWT, ".git")
	dotGitInfo, err := os.Lstat(wtDotGit)
	if err != nil || dotGitInfo.Mode()&os.ModeSymlink != 0 || !dotGitInfo.Mode().IsRegular() {
		return "", "", "worktree_required", "restack requires a linked git worktree (.git file), not a primary checkout or standalone sandbox workdir"
	}
	if dotGitInfo.Size() <= 0 || dotGitInfo.Size() > 4096 {
		return "", "", "worktree_required", "invalid linked git worktree metadata file"
	}
	rawDotGit, err := os.ReadFile(wtDotGit) //nolint:gosec // validated regular .git pointer file inside checked worktree (2026-12-24)
	if err != nil {
		return "", "", "worktree_required", "cannot read linked git worktree metadata file"
	}
	line := strings.TrimSpace(string(rawDotGit))
	gitDirRef, ok := strings.CutPrefix(line, "gitdir:")
	if !ok {
		return "", "", "worktree_required", "malformed linked git worktree pointer"
	}
	gitDirRef = strings.TrimSpace(gitDirRef)
	if gitDirRef == "" || strings.ContainsAny(gitDirRef, "\r\n\x00") {
		return "", "", "worktree_required", "invalid linked git worktree gitdir target"
	}
	if !filepath.IsAbs(gitDirRef) {
		gitDirRef = filepath.Clean(filepath.Join(realWT, gitDirRef))
	} else {
		gitDirRef = filepath.Clean(gitDirRef)
	}

	// Verify the host repo's `.git/worktrees` directory owns the target worktree gitdir.
	repoGitDir := filepath.Join(realRepo, ".git")
	repoGitInfo, err := os.Lstat(repoGitDir)
	if err != nil || repoGitInfo.Mode()&os.ModeSymlink != 0 || !repoGitInfo.IsDir() {
		return "", "", "worktree_required", "host repository does not own a primary .git directory"
	}
	worktreesBase := filepath.Join(repoGitDir, "worktrees")
	wtBaseInfo, err := os.Lstat(worktreesBase)
	if err != nil || wtBaseInfo.Mode()&os.ModeSymlink != 0 || !wtBaseInfo.IsDir() {
		return "", "", "worktree_required", "host repository has no valid linked worktrees metadata directory"
	}
	realWorktreesBase, err := filepath.EvalSymlinks(worktreesBase)
	if err != nil {
		return "", "", "worktree_required", "host repository has no linked worktrees metadata"
	}
	realTargetGitDir, err := filepath.EvalSymlinks(gitDirRef)
	if err != nil {
		return "", "", "worktree_required", "linked worktree gitdir cannot be resolved"
	}
	relTarget, err := filepath.Rel(realWorktreesBase, realTargetGitDir)
	if err != nil || relTarget == "" || relTarget == "." || relTarget == ".." ||
		strings.Contains(relTarget, string(filepath.Separator)) || filepath.IsAbs(relTarget) {
		return "", "", "sandbox_worktree_untrusted", "worktree gitdir is not owned by the host repository"
	}
	targetRoot, rootErr := os.OpenRoot(realTargetGitDir)
	if rootErr != nil {
		return "", "", "sandbox_worktree_untrusted", "cannot open host-owned linked worktree metadata directory"
	}
	defer func() { _ = targetRoot.Close() }()
	// Reject worktree-local git config overrides that could inject filters or hooks.
	if _, cfgErr := targetRoot.Lstat("config.worktree"); !errors.Is(cfgErr, os.ErrNotExist) {
		return "", "", "sandbox_worktree_untrusted", "refusing to restack worktree with custom config.worktree overrides"
	}
	if _, cfgErr := targetRoot.Lstat("config"); !errors.Is(cfgErr, os.ErrNotExist) {
		return "", "", "sandbox_worktree_untrusted", "refusing to restack worktree with per-worktree config file"
	}
	// Require commondir to exist as a regular non-symlink file resolving strictly to repoGitDir.
	commonInfo, commonStatErr := targetRoot.Lstat("commondir")
	if commonStatErr != nil || commonInfo.Mode()&os.ModeSymlink != 0 || !commonInfo.Mode().IsRegular() || commonInfo.Size() <= 0 || commonInfo.Size() > 4096 {
		return "", "", "sandbox_worktree_untrusted", "linked worktree metadata is missing valid regular commondir file"
	}
	commonRaw, commonReadErr := targetRoot.ReadFile("commondir")
	if commonReadErr != nil {
		return "", "", "sandbox_worktree_untrusted", "cannot read linked worktree commondir pointer"
	}
	commonRef := strings.TrimSpace(string(commonRaw))
	if commonRef == "" || strings.ContainsAny(commonRef, "\r\n\x00") {
		return "", "", "sandbox_worktree_untrusted", "invalid linked worktree commondir pointer"
	}
	if !filepath.IsAbs(commonRef) {
		commonRef = filepath.Clean(filepath.Join(realTargetGitDir, commonRef))
	} else {
		commonRef = filepath.Clean(commonRef)
	}
	realCommonDir, commonEvalErr := filepath.EvalSymlinks(commonRef)
	if commonEvalErr != nil || realCommonDir != repoGitDir {
		return "", "", "sandbox_worktree_untrusted", "linked worktree commondir does not resolve to host repository .git directory"
	}
	// Confirm reciprocal host-owned gitdir back-pointer matches this exact worktree `.git` file.
	backPtrRaw, err := targetRoot.ReadFile("gitdir")
	if err != nil {
		return "", "", "sandbox_worktree_untrusted", "linked worktree metadata is missing reciprocal gitdir pointer"
	}
	backPtr := strings.TrimSpace(string(backPtrRaw))
	if !filepath.IsAbs(backPtr) {
		backPtr = filepath.Clean(filepath.Join(realTargetGitDir, backPtr))
	}
	realBackPtr, err := filepath.EvalSymlinks(backPtr)
	if err != nil || realBackPtr != wtDotGit {
		return "", "", "sandbox_worktree_untrusted", "linked worktree gitdir back-pointer does not match worktree path"
	}

	repoCfgPath := filepath.Join(repoGitDir, "config")
	repoCfgInfo, repoCfgErr := os.Lstat(repoCfgPath)
	if repoCfgErr != nil || repoCfgInfo.Mode()&os.ModeSymlink != 0 || !repoCfgInfo.Mode().IsRegular() {
		return "", "", "sandbox_worktree_untrusted", "host repository .git/config must be a regular non-symlink file"
	}

	return realWT, repoCfgPath, "", ""
}

const maxHardenedGitConfigBytes = 512 * 1024

func stripGitConfigComment(line string) string {
	inQuotes := false
	escaped := false
	for i := 0; i < len(line); i++ {
		b := line[i]
		if inQuotes {
			if escaped {
				escaped = false
				continue
			}
			if b == '\\' {
				escaped = true
				continue
			}
			if b == '"' {
				inQuotes = false
			}
			continue
		}
		if b == '"' {
			inQuotes = true
			continue
		}
		if b == '#' || b == ';' {
			return line[:i]
		}
	}
	return line
}

func findGitConfigHeaderEnd(line string) int {
	inQuotes := false
	escaped := false
	for i := 1; i < len(line); i++ {
		b := line[i]
		if inQuotes {
			if escaped {
				escaped = false
				continue
			}
			if b == '\\' {
				escaped = true
				continue
			}
			if b == '"' {
				inQuotes = false
			}
			continue
		}
		if b == '"' {
			inQuotes = true
			continue
		}
		if b == ']' {
			return i
		}
	}
	return -1
}

func parseGitConfigSectionHeader(header string) (section, subsection string, hasSub, ok bool) {
	trimmed := strings.Trim(header, " \t\r")
	if trimmed == "" {
		return "", "", false, false
	}
	idx := 0
	for idx < len(trimmed) {
		c := trimmed[idx]
		if c == ' ' || c == '\t' || c == '\r' || c == '.' {
			break
		}
		if (c < 'a' || c > 'z') && (c < 'A' || c > 'Z') && (c < '0' || c > '9') && c != '-' {
			return "", "", false, false
		}
		idx++
	}
	if idx == 0 {
		return "", "", false, false
	}
	section = strings.ToLower(trimmed[:idx])
	rest := trimmed[idx:]
	if rest == "" {
		return section, "", false, true
	}
	if rest[0] == '.' {
		sub := strings.ToLower(strings.Trim(rest[1:], " \t\r"))
		if sub == "" || strings.ContainsAny(sub, " \t\"\r\n\x00") {
			return "", "", false, false
		}
		return section, sub, true, true
	}
	subTrim := strings.TrimLeft(rest, " \t\r")
	if subTrim == "" {
		return section, "", false, true
	}
	if len(subTrim) < 2 || subTrim[0] != '"' {
		return "", "", false, false
	}
	var b strings.Builder
	escaped := false
	closed := false
	endIdx := 0
	for i := 1; i < len(subTrim); i++ {
		ch := subTrim[i]
		if escaped {
			b.WriteByte(ch)
			escaped = false
			continue
		}
		if ch == '\\' {
			escaped = true
			continue
		}
		if ch == '"' {
			closed = true
			endIdx = i + 1
			break
		}
		b.WriteByte(ch)
	}
	if !closed || strings.Trim(subTrim[endIdx:], " \t\r") != "" {
		return "", "", false, false
	}
	return section, b.String(), true, true
}

// collectHardenedGitConfigOverrides strictly validates a host git config file in pure Go
// (never invoking git), fails closed on symlinks, oversized files (>512 KiB), malformed headers,
// or include/includeIf directives, and returns `-c key=` overrides neutralizing every configured
// filter clean/smudge/process driver and remote uploadpack/receivepack command before host git runs.
func collectHardenedGitConfigOverrides(configPath string) (overrides []string, errCode, errMsg string) {
	overrides = []string{
		"-c", "core.fsmonitor=false",
		"-c", "core.hooksPath=/dev/null",
		"-c", "core.sshCommand=false",
		"-c", "credential.helper=",
		"-c", "extensions.worktreeConfig=false",
		"-c", "protocol.ext.allow=never",
		"-c", "protocol.file.allow=never",
		"-c", "diff.external=",
		"-c", "diff.ignoreSubmodules=all",
		"-c", "status.submoduleSummary=false",
		"-c", "gc.auto=0",
		"-c", "uploadpack.packObjectsHook=",
		"-c", "core.pager=cat",
		"-c", "core.quotePath=false",
		"-c", "status.showUntrackedFiles=all",
		"-c", "log.showSignature=false",
		"-c", "commit.gpgSign=false",
		"-c", "gpg.program=false",
		"-c", "gpg.openpgp.program=false",
		"-c", "gpg.x509.program=false",
		"-c", "gpg.ssh.program=false",
	}
	cleanCfgPath := strings.TrimSpace(configPath)
	if cleanCfgPath == "" {
		return nil, "git_config_missing", "refusing to restack without validated host .git/config"
	}
	cfgRoot, rootErr := os.OpenRoot(filepath.Dir(cleanCfgPath))
	if rootErr != nil {
		return nil, "git_config_unreadable", "cannot open host repository .git directory"
	}
	defer func() { _ = cfgRoot.Close() }()
	cfgBase := filepath.Base(cleanCfgPath)
	info, statErr := cfgRoot.Lstat(cfgBase)
	if statErr != nil || info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular() {
		return nil, "git_config_symlink", "host repository .git/config must be a regular non-symlink file"
	}
	if info.Size() > maxHardenedGitConfigBytes {
		return nil, "git_config_too_large", "refusing to restack repository whose .git/config exceeds 512 KiB"
	}
	f, openErr := cfgRoot.Open(cfgBase)
	if openErr != nil {
		return nil, "git_config_unreadable", "cannot open host repository .git/config"
	}
	defer func() { _ = f.Close() }()
	raw, readErr := io.ReadAll(io.LimitReader(f, maxHardenedGitConfigBytes+1))
	if readErr != nil {
		return nil, "git_config_unreadable", "cannot read host repository .git/config"
	}
	if len(raw) > maxHardenedGitConfigBytes {
		return nil, "git_config_too_large", "refusing to restack repository whose .git/config exceeds 512 KiB"
	}
	raw = bytes.TrimPrefix(raw, []byte{0xef, 0xbb, 0xbf})

	seenFilter := make(map[string]bool)
	seenRemote := make(map[string]bool)
	for _, rawLine := range strings.Split(string(raw), "\n") {
		line := strings.TrimSuffix(rawLine, "\r")
		line = strings.Trim(stripGitConfigComment(line), " \t\r")
		for strings.HasPrefix(line, "[") {
			closeIdx := findGitConfigHeaderEnd(line)
			if closeIdx < 0 {
				return nil, "git_config_malformed", "refusing to restack repository with malformed .git/config section header"
			}
			header := line[1:closeIdx]
			section, sub, hasSub, ok := parseGitConfigSectionHeader(header)
			if !ok {
				return nil, "git_config_malformed", "refusing to restack repository with unparseable .git/config section header"
			}
			switch section {
			case "include", "includeif":
				return nil, "git_config_include_blocked", "refusing to restack repository whose .git/config contains include or includeIf directives"
			case "filter":
				if !hasSub || sub == "" || strings.ContainsAny(sub, "=\r\n\x00") {
					return nil, "git_config_filter_unneutralizable", "refusing to restack repository with unneutralizable filter section in .git/config"
				}
				if !seenFilter[sub] {
					seenFilter[sub] = true
					overrides = append(overrides,
						"-c", "filter."+sub+".clean=",
						"-c", "filter."+sub+".smudge=",
						"-c", "filter."+sub+".process=",
						"-c", "filter."+sub+".required=false",
					)
				}
			case "remote":
				if !hasSub || sub == "" || strings.ContainsAny(sub, "=\r\n\x00") {
					return nil, "git_config_remote_unneutralizable", "refusing to restack repository with unneutralizable remote section in .git/config"
				}
				if !seenRemote[sub] {
					seenRemote[sub] = true
					overrides = append(overrides,
						"-c", "remote."+sub+".uploadpack=",
						"-c", "remote."+sub+".receivepack=",
					)
				}
			}
			line = strings.Trim(line[closeIdx+1:], " \t\r")
		}
	}
	return overrides, "", ""
}

func runGitCommandWithEnv(ctx context.Context, dir string, gitOverrides, extraEnv []string, args ...string) (string, error) {
	cmdCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	fullArgs := make([]string, 0, len(gitOverrides)+2+len(args))
	fullArgs = append(fullArgs, gitOverrides...)
	fullArgs = append(fullArgs, "-C", dir)
	fullArgs = append(fullArgs, args...)
	cmd := exec.CommandContext(cmdCtx, "git", fullArgs...) //nolint:gosec // explicit isolated git invocation on verified host-owned linked worktree (2026-12-24)
	env := []string{
		"PATH=" + os.Getenv("PATH"),
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_TERMINAL_PROMPT=0",
		"LC_ALL=C",
	}
	env = append(env, extraEnv...)
	cmd.Env = env
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return strings.TrimSpace(stderr.String()), err
	}
	return strings.TrimSpace(stdout.String()), nil
}

func runGitCommand(ctx context.Context, dir string, gitOverrides []string, args ...string) (string, error) {
	return runGitCommandWithEnv(ctx, dir, gitOverrides, nil, args...)
}

func headCommitIdentityEnv(ctx context.Context, gitDir string, gitOverrides []string) []string {
	authorName := "OAP Operator"
	authorEmail := "oap@localhost"
	committerName := "OAP Operator"
	committerEmail := "oap@localhost"
	raw, err := runGitCommand(ctx, gitDir, gitOverrides, "log", "-1", "--no-show-signature", "--format=%an%n%ae%n%cn%n%ce", "HEAD")
	if err == nil {
		lines := strings.Split(raw, "\n")
		if len(lines) >= 4 {
			if v := strings.TrimSpace(lines[0]); v != "" {
				authorName = v
			}
			if v := strings.TrimSpace(lines[1]); v != "" {
				authorEmail = v
			}
			if v := strings.TrimSpace(lines[2]); v != "" {
				committerName = v
			}
			if v := strings.TrimSpace(lines[3]); v != "" {
				committerEmail = v
			}
		}
	}
	return []string{
		"GIT_AUTHOR_NAME=" + authorName,
		"GIT_AUTHOR_EMAIL=" + authorEmail,
		"GIT_COMMITTER_NAME=" + committerName,
		"GIT_COMMITTER_EMAIL=" + committerEmail,
	}
}

func (s *Server) handleSessionRestack(w http.ResponseWriter, r *http.Request) {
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
		BaseCommit string `json:"base_commit,omitempty"`
		Message    string `json:"message,omitempty"`
	}
	if err := readJSONBody(w, r, &req); err != nil && !errors.Is(err, io.EOF) {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "malformed restack request")
		return
	}
	if err := s.checkStringsBackstop(req.BaseCommit, req.Message); err != nil {
		writeBoundaryError(w, err)
		return
	}
	explicitBase := strings.TrimSpace(req.BaseCommit)
	if explicitBase != "" && !isValidGitRef(explicitBase) {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "invalid base_commit git ref")
		return
	}

	actor := auditActorForRequest(r)

	// Refuse restack on ALL run sessions (never rewrite the user's primary checkout).
	if target.kind == domain.SessionKindRun {
		s.recordAudit(sessionID, actor, "control.sessions.restack", "deny", "run_session_blocked")
		writeControlError(w, http.StatusConflict, "restack_not_supported", "restack is only supported for craft sessions with a dedicated linked git worktree")
		return
	}
	// Refuse restack on vault_sandbox sessions (never execute host git against sandbox-writable dirs).
	if target.craft.Mode == domain.CraftTrustModeVaultSandbox {
		s.recordAudit(sessionID, actor, "control.sessions.restack", "deny", "vault_sandbox_blocked")
		writeControlError(w, http.StatusConflict, "sandbox_worktree_untrusted", "refusing to run host git restack against a vault_sandbox session worktree")
		return
	}

	baseCommit := explicitBase
	if baseCommit == "" {
		baseCommit = strings.TrimSpace(target.craft.BaseCommit)
	}

	gitDir, repoConfigPath, wtErrCode, wtErrMsg := resolveHostOwnedRestackWorktree(target.craft.WorktreePath, target.craft.RepoRoot)
	if wtErrCode != "" {
		s.recordAudit(sessionID, actor, "control.sessions.restack", "deny", wtErrCode)
		writeControlError(w, http.StatusConflict, wtErrCode, wtErrMsg)
		return
	}
	gitOverrides, cfgErrCode, cfgErrMsg := collectHardenedGitConfigOverrides(repoConfigPath)
	if cfgErrCode != "" {
		s.recordAudit(sessionID, actor, "control.sessions.restack", "deny", cfgErrCode)
		writeControlError(w, http.StatusConflict, "restack_blocked", cfgErrMsg)
		return
	}

	dirty, err := runGitCommand(r.Context(), gitDir, gitOverrides, "status", "--porcelain", "--untracked-files=all", "--ignore-submodules=all")
	if err != nil {
		writeControlError(w, http.StatusConflict, "invalid_state", "unable to inspect git worktree status")
		return
	}
	if dirty != "" {
		writeControlError(w, http.StatusConflict, "dirty_worktree", "commit or stash uncommitted changes before restacking")
		return
	}

	beforeHead, err := runGitCommand(r.Context(), gitDir, gitOverrides, "rev-parse", "HEAD")
	if err != nil {
		res := domain.RestackResult{
			SessionID:    sessionID,
			Status:       "no_multi_commit_history",
			TreeVerified: true,
			Message:      "Worktree has no committed history to restack.",
		}
		writeControlJSON(w, http.StatusOK, res)
		return
	}
	beforeTree, err := runGitCommand(r.Context(), gitDir, gitOverrides, "rev-parse", "HEAD^{tree}")
	if err != nil {
		writeControlError(w, http.StatusConflict, "invalid_state", "unable to hash HEAD tree before restack")
		return
	}

	// Never fall back to the repository's root commit (--max-parents=0): require an explicit,
	// concrete ancestor base_commit so already-pushed branch history can never be squashed.
	baseRef := baseCommit
	if baseRef == "" || strings.EqualFold(baseRef, "HEAD") || !isValidGitRef(baseRef) || baseRef == beforeHead {
		res := domain.RestackResult{
			SessionID:    sessionID,
			Status:       "no_multi_commit_history",
			TreeVerified: true,
			BeforeTree:   beforeTree,
			AfterTree:    beforeTree,
			Message:      "Session has no concrete ancestor base_commit ahead of which to restack.",
		}
		s.recordAudit(sessionID, actor, "control.sessions.restack", "allow", res.Status)
		writeControlJSON(w, http.StatusOK, res)
		return
	}

	baseSHA, err := runGitCommand(r.Context(), gitDir, gitOverrides, "rev-parse", "--verify", baseRef+"^{commit}")
	if err != nil || baseSHA == "" || baseSHA == beforeHead {
		res := domain.RestackResult{
			SessionID:    sessionID,
			Status:       "no_multi_commit_history",
			TreeVerified: true,
			BeforeTree:   beforeTree,
			AfterTree:    beforeTree,
			Message:      "Base commit is not a distinct valid commit; skipping restack.",
		}
		s.recordAudit(sessionID, actor, "control.sessions.restack", "allow", res.Status)
		writeControlJSON(w, http.StatusOK, res)
		return
	}

	// Strictly verify direct ancestry (`--is-ancestor`) rather than walking back to an arbitrary LCA.
	if _, ancErr := runGitCommand(r.Context(), gitDir, gitOverrides, "merge-base", "--is-ancestor", "--", baseSHA, "HEAD"); ancErr != nil {
		res := domain.RestackResult{
			SessionID:    sessionID,
			Status:       "no_multi_commit_history",
			TreeVerified: true,
			BeforeTree:   beforeTree,
			AfterTree:    beforeTree,
			Message:      "Base commit is not an ancestor of HEAD; skipping restack.",
		}
		s.recordAudit(sessionID, actor, "control.sessions.restack", "allow", res.Status)
		writeControlJSON(w, http.StatusOK, res)
		return
	}

	// Refuse to flatten merge commits so merged upstream parents are never silently collapsed.
	mergeCountRaw, mergeErr := runGitCommand(r.Context(), gitDir, gitOverrides, "rev-list", "--merges", "--count", baseSHA+"..HEAD")
	mergeCount, _ := strconv.Atoi(strings.TrimSpace(mergeCountRaw))
	if mergeErr != nil || mergeCount > 0 {
		writeControlError(w, http.StatusConflict, "restack_blocked", "cannot restack across merge commits; rebase onto base first")
		return
	}

	countRaw, err := runGitCommand(r.Context(), gitDir, gitOverrides, "rev-list", "--count", baseSHA+"..HEAD")
	commitsBefore, _ := strconv.Atoi(strings.TrimSpace(countRaw))
	if err != nil || commitsBefore < 2 {
		res := domain.RestackResult{
			SessionID:     sessionID,
			Status:        "no_multi_commit_history",
			TreeVerified:  true,
			BeforeTree:    beforeTree,
			AfterTree:     beforeTree,
			CommitsBefore: commitsBefore,
			CommitsAfter:  commitsBefore,
			Message:       "Worktree has fewer than 2 commits ahead of base; already stacked cleanly.",
		}
		s.recordAudit(sessionID, actor, "control.sessions.restack", "allow", res.Status)
		writeControlJSON(w, http.StatusOK, res)
		return
	}

	// Refuse to rewrite commits already reachable from the upstream tracking branch (@{u})
	// or any remote tracking ref so already-pushed history is never rewritten.
	if upstreamSHA, upErr := runGitCommand(r.Context(), gitDir, gitOverrides, "rev-parse", "--verify", "--quiet", "@{u}^{commit}"); upErr == nil && upstreamSHA != "" {
		unpushedRaw, unpErr := runGitCommand(r.Context(), gitDir, gitOverrides, "rev-list", "--count", "HEAD", "--not", baseSHA, upstreamSHA)
		unpushedCount, _ := strconv.Atoi(strings.TrimSpace(unpushedRaw))
		if unpErr != nil || unpushedCount < commitsBefore {
			s.recordAudit(sessionID, actor, "control.sessions.restack", "deny", "already_pushed_upstream")
			writeControlError(w, http.StatusConflict, "restack_blocked", "cannot restack commits already reachable from the upstream tracking branch")
			return
		}
	}
	unpushedRemRaw, remErr := runGitCommand(r.Context(), gitDir, gitOverrides, "rev-list", "--count", "HEAD", "--not", baseSHA, "--remotes")
	if remErr != nil {
		s.recordAudit(sessionID, actor, "control.sessions.restack", "deny", "remote_check_failed")
		writeControlError(w, http.StatusConflict, "restack_blocked", "unable to verify whether commits were pushed to a remote branch")
		return
	}
	unpushedRemCount, parseRemErr := strconv.Atoi(strings.TrimSpace(unpushedRemRaw))
	if parseRemErr != nil {
		s.recordAudit(sessionID, actor, "control.sessions.restack", "deny", "remote_check_failed")
		writeControlError(w, http.StatusConflict, "restack_blocked", "unable to parse remote commit reachability count")
		return
	}
	if unpushedRemCount < commitsBefore {
		s.recordAudit(sessionID, actor, "control.sessions.restack", "deny", "already_pushed_remote")
		writeControlError(w, http.StatusConflict, "restack_blocked", "cannot restack commits already pushed to a remote branch")
		return
	}

	commitMsg := strings.TrimSpace(req.Message)
	if commitMsg == "" {
		commitMsg = "restack(" + sessionID + "): consolidate " + strconv.Itoa(commitsBefore) + " commits"
	}

	// Build restacked commit on the exact verified beforeTree with isolated author/committer
	// identity, then atomically CAS-update HEAD via update-ref without touching the working tree.
	idEnv := headCommitIdentityEnv(r.Context(), gitDir, gitOverrides)
	newCommit, err := runGitCommandWithEnv(r.Context(), gitDir, gitOverrides, idEnv, "commit-tree", beforeTree, "-p", baseSHA, "-m", commitMsg)
	if err != nil || newCommit == "" {
		writeControlError(w, http.StatusConflict, "restack_failed", "failed to build restacked commit")
		return
	}
	if _, err := runGitCommand(r.Context(), gitDir, gitOverrides, "update-ref", "-m", "oap: host-verified restack", "HEAD", newCommit, beforeHead); err != nil {
		writeControlError(w, http.StatusConflict, "restack_conflict", "HEAD moved concurrently during restack; no refs were modified")
		return
	}
	afterTree, err := runGitCommand(r.Context(), gitDir, gitOverrides, "rev-parse", "HEAD^{tree}")
	if err != nil || afterTree != beforeTree {
		_, _ = runGitCommand(r.Context(), gitDir, gitOverrides, "update-ref", "-m", "oap: restack rollback", "HEAD", beforeHead, newCommit)
		writeControlError(w, http.StatusConflict, "tree_mismatch", "host tree equality check failed; rolled back restack")
		return
	}
	afterStatus, stErr := runGitCommand(r.Context(), gitDir, gitOverrides, "status", "--porcelain", "--untracked-files=all", "--ignore-submodules=all")
	if stErr != nil || afterStatus != "" {
		_, _ = runGitCommand(r.Context(), gitDir, gitOverrides, "update-ref", "-m", "oap: restack rollback", "HEAD", beforeHead, newCommit)
		writeControlError(w, http.StatusConflict, "tree_mismatch", "worktree changed during restack; rolled back restack")
		return
	}

	now := s.now().UTC()
	if target.kind == domain.SessionKindCraft {
		if entryID, idErr := randomHexID("ce-"); idErr == nil {
			payloadRaw, _ := json.Marshal(map[string]any{
				"text":           "Host-verified restack consolidated " + strconv.Itoa(commitsBefore) + " commits into 1 clean commit (tree " + afterTree[:min(12, len(afterTree))] + ")",
				"status":         "passed",
				"restack":        true,
				"tree_sha":       afterTree,
				"commits_before": commitsBefore,
				"commits_after":  1,
				"author":         actor,
			})
			if appended, aerr := s.store.AppendCraftEntry(r.Context(), domain.CraftEntry{
				ID:          entryID,
				SessionID:   sessionID,
				Kind:        domain.CraftEntryCheckpoint,
				PayloadJSON: string(payloadRaw),
				CreatedAt:   now,
			}); aerr == nil {
				s.sseHub.publishSession(sessionID, appended.Seq, craftEntryToEvent(appended))
			}
		}
	}

	res := domain.RestackResult{
		SessionID:     sessionID,
		Status:        "restacked",
		TreeVerified:  true,
		BeforeTree:    beforeTree,
		AfterTree:     afterTree,
		CommitsBefore: commitsBefore,
		CommitsAfter:  1,
		Message:       "Restacked " + strconv.Itoa(commitsBefore) + " commits into 1 commit with verified byte-equal tree.",
	}
	s.notifySSE(sessionID)
	s.publishSessionUpdated(sessionID, "restack")
	s.recordAudit(sessionID, actor, "control.sessions.restack", "allow", afterTree[:min(12, len(afterTree))])
	writeControlJSON(w, http.StatusOK, res)
}

func isHexCommitSHA(s string) bool {
	if len(s) < 7 || len(s) > 64 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return true
}

func (s *Server) handleSessionFanOut(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Repo            string   `json:"repo"`
		Branch          string   `json:"branch,omitempty"`
		BaseCommit      string   `json:"base_commit,omitempty"`
		Prompt          string   `json:"prompt"`
		InteractionMode string   `json:"interaction_mode,omitempty"`
		TrustMode       string   `json:"trust_mode,omitempty"`
		WorktreeIsolate bool     `json:"worktree_isolate,omitempty"`
		PinnedSkills    []string `json:"pinned_skills,omitempty"`
		SourceSessionID string   `json:"source_session_id,omitempty"`
		Arms            []struct {
			Harness string `json:"harness"`
			Model   string `json:"model,omitempty"`
			Effort  string `json:"effort,omitempty"`
		} `json:"arms"`
	}
	if err := readJSONBody(w, r, &req); err != nil {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "malformed fanout request")
		return
	}
	repo := strings.TrimSpace(req.Repo)
	prompt := strings.TrimSpace(req.Prompt)
	if repo == "" || prompt == "" {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "fanout requires non-empty repo and prompt")
		return
	}
	if len(req.Arms) < 2 || len(req.Arms) > 8 {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "fanout requires between 2 and 8 arms")
		return
	}
	if err := s.checkStringsBackstop(repo, req.Branch, req.BaseCommit, prompt, req.InteractionMode, req.TrustMode, req.SourceSessionID); err != nil {
		writeBoundaryError(w, err)
		return
	}
	for _, sk := range req.PinnedSkills {
		if err := s.backstop.Check([]byte(sk)); err != nil {
			writeBoundaryError(w, err)
			return
		}
	}

	interactionMode, err := domain.ParseInteractionMode(req.InteractionMode)
	if err != nil {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "invalid interaction_mode")
		return
	}
	trustMode, err := domain.ParseCraftTrustMode(req.TrustMode)
	if err != nil {
		writeControlError(w, http.StatusBadRequest, "invalid_input", "invalid trust_mode")
		return
	}

	type parsedArm struct {
		harness      string
		harnessAlias string
		display      string
		model        string
		effort       string
	}
	arms := make([]parsedArm, 0, len(req.Arms))
	for _, a := range req.Arms {
		if err := s.checkStringsBackstop(a.Harness, a.Model, a.Effort); err != nil {
			writeBoundaryError(w, err)
			return
		}
		h, alias, okH := normalizeSelectableHarness(a.Harness)
		if !okH {
			writeControlError(w, http.StatusBadRequest, "invalid_input", "invalid harness in fanout arms")
			return
		}
		eff, eerr := domain.ParseEffortLevel(a.Effort)
		if eerr != nil {
			writeControlError(w, http.StatusBadRequest, "invalid_input", "invalid effort in fanout arms")
			return
		}
		disp := h
		if alias != "" {
			disp = alias
		}
		arms = append(arms, parsedArm{
			harness:      h,
			harnessAlias: alias,
			display:      disp,
			model:        strings.TrimSpace(a.Model),
			effort:       eff,
		})
	}

	now := s.now().UTC()
	actor := auditActorForRequest(r)
	fanoutID, err := randomHexID("fanout-")
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	benchID, err := randomHexID("bench-")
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

	// Pre-build and pre-validate all sessions, triage records, and benchmark report before
	// persisting any row so malformed arms never leave orphaned partial fan-out sessions.
	type preparedArm struct {
		cs      domain.CraftSession
		entry   domain.CraftEntry
		triage  *domain.SessionTriageState
		variant domain.BenchVariantResult
	}
	prepared := make([]preparedArm, 0, len(arms))
	variants := make([]domain.BenchVariantResult, 0, len(arms))
	for idx, arm := range arms {
		sid, idErr := randomHexID("craft-")
		if idErr != nil {
			writeBoundaryError(w, idErr)
			return
		}
		wtPath := ""
		if req.WorktreeIsolate {
			wtPath = ".oap-worktrees/" + sid
		}
		cs := domain.CraftSession{
			ID:              sid,
			RepoRoot:        repo,
			BaseCommit:      baseCommit,
			Mode:            trustMode,
			Harness:         arm.harness,
			Model:           arm.model,
			BillingSource:   trustMode.DefaultBillingSource(),
			Status:          domain.CraftStatusActive,
			WorktreePath:    wtPath,
			SourceSessionID: strings.TrimSpace(req.SourceSessionID),
			CreatedAt:       now,
			UpdatedAt:       now,
		}
		if verr := cs.Validate(); verr != nil {
			writeBoundaryError(w, verr)
			return
		}

		entryID, eErr := randomHexID("ce-")
		if eErr != nil {
			writeBoundaryError(w, eErr)
			return
		}
		entryPayload := map[string]any{
			"text":             prompt,
			"author":           actor,
			"delivery":         "initial",
			"interaction_mode": string(interactionMode),
			"fanout_id":        fanoutID,
			"benchmark_id":     benchID,
		}
		if arm.effort != "" {
			entryPayload["effort"] = arm.effort
		}
		if arm.harnessAlias != "" {
			entryPayload["harness_alias"] = arm.harnessAlias
		}
		payloadRaw, _ := json.Marshal(entryPayload)
		entry := domain.CraftEntry{
			ID:          entryID,
			SessionID:   sid,
			Kind:        domain.CraftEntryUser,
			PayloadJSON: string(payloadRaw),
			CreatedAt:   now,
		}

		var triageState *domain.SessionTriageState
		if len(req.PinnedSkills) > 0 {
			ts := domain.SessionTriageState{
				SessionID:    sid,
				PinnedSkills: req.PinnedSkills,
				UpdatedAt:    now,
			}
			if verr := ts.Validate(); verr != nil {
				writeBoundaryError(w, verr)
				return
			}
			triageState = &ts
		}

		variantName := "arm-" + strconv.Itoa(idx+1) + "-" + arm.display
		v := domain.BenchVariantResult{
			Variant:  variantName,
			RunID:    sid,
			Harness:  arm.display,
			Provider: arm.harnessAlias,
			Model:    arm.model,
			Status:   domain.RunStatusRunning,
			Verdict:  domain.VerdictAmbiguous,
			Summary:  "Fan-out comparison arm (" + arm.display + ")",
		}
		variants = append(variants, v)
		prepared = append(prepared, preparedArm{cs: cs, entry: entry, triage: triageState, variant: v})
	}

	benchBaseCommit := baseCommit
	if !isHexCommitSHA(benchBaseCommit) {
		benchBaseCommit = "0000000"
	}
	sourceID := prepared[0].cs.ID
	if strings.TrimSpace(req.SourceSessionID) != "" {
		sourceID = strings.TrimSpace(req.SourceSessionID)
	}
	report := domain.BenchReport{
		ID:             benchID,
		SourceRunID:    sourceID,
		Repo:           repo,
		BaseCommit:     benchBaseCommit,
		CreatedAt:      now,
		Variants:       variants,
		OverallVerdict: domain.VerdictAmbiguous,
		Summary:        "Multi-harness fan-out comparison across " + strconv.Itoa(len(arms)) + " arms (" + fanoutID + ")",
	}
	if verr := report.Validate(); verr != nil {
		writeBoundaryError(w, verr)
		return
	}

	createdSessions := make([]domain.UnifiedSession, 0, len(prepared))
	for _, p := range prepared {
		cs := p.cs
		if err := s.store.CreateCraftSession(r.Context(), cs); err != nil {
			writeBoundaryError(w, err)
			return
		}
		appended, aerr := s.store.AppendCraftEntry(r.Context(), p.entry)
		if aerr != nil {
			writeBoundaryError(w, aerr)
			return
		}
		cs.HeadEntryID = appended.ID

		if p.triage != nil {
			if terr := s.store.UpsertSessionTriage(r.Context(), *p.triage); terr != nil {
				writeBoundaryError(w, terr)
				return
			}
		}

		unified, uerr := s.assembleUnifiedSession(r.Context(), sessionTarget{kind: domain.SessionKindCraft, craft: &cs})
		if uerr != nil {
			writeBoundaryError(w, uerr)
			return
		}
		createdSessions = append(createdSessions, unified)
	}

	if err := s.store.SaveBenchReport(r.Context(), report); err != nil {
		writeBoundaryError(w, err)
		return
	}

	for _, cs := range createdSessions {
		s.notifySSE(cs.ID)
	}
	s.publishSessionUpdated(sourceID, "fanout")
	s.recordAudit(sourceID, actor, "control.sessions.fanout", "allow", benchID)
	writeControlJSON(w, http.StatusCreated, map[string]any{
		"fanout_id":    fanoutID,
		"benchmark_id": benchID,
		"benchmark":    report,
		"sessions":     createdSessions,
	})
}
