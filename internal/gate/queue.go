package gate

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"strings"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

// EnqueueRequest specifies parameters to queue a typed human-attention gate.
type EnqueueRequest struct {
	ID                   string
	RunID                string
	Kind                 domain.GateKind
	Assignee             string
	Channel              string
	Reason               string
	Metadata             map[string]string
	Mode                 domain.RunMode
	PacingBudget         *domain.PacingBudget
	ExcludeReservationID string
	ExcludeIntentDigest  string
}

// Queue manages typed human-attention gates backed by a persistent Store.
type Queue struct {
	st       store.Store
	backstop *security.SecretBackstop
	now      func() time.Time
}

// NewQueue constructs a Queue with optional SecretBackstop and injectable clock.
func NewQueue(st store.Store, backstop *security.SecretBackstop, nowFn func() time.Time) *Queue {
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}
	if nowFn == nil {
		nowFn = func() time.Time { return time.Now().UTC() }
	}
	return &Queue{
		st:       st,
		backstop: backstop,
		now:      nowFn,
	}
}

// Enqueue creates a pending typed gate after checking Craft/Chore pacing rules and secrets.
func (q *Queue) Enqueue(ctx context.Context, req EnqueueRequest) (domain.Gate, error) {
	if q == nil || q.st == nil {
		return domain.Gate{}, security.InvalidInputError("gate queue store is not initialized")
	}
	if req.Mode != "" && !req.Mode.Valid() {
		return domain.Gate{}, security.InvalidInputError("invalid run mode for gate enqueue")
	}

	now := q.now().UTC()
	gateID := strings.TrimSpace(req.ID)
	if gateID == "" {
		generated, err := generateGateID()
		if err != nil {
			return domain.Gate{}, err
		}
		gateID = generated
	}

	g := domain.Gate{
		ID:        gateID,
		RunID:     req.RunID,
		Kind:      req.Kind,
		Decision:  domain.GateDecisionPending,
		Assignee:  strings.TrimSpace(req.Assignee),
		Channel:   strings.TrimSpace(req.Channel),
		Reason:    req.Reason,
		Metadata:  req.Metadata,
		CreatedAt: now,
	}
	if err := g.Validate(); err != nil {
		return domain.Gate{}, security.InvalidInputError("invalid gate request")
	}
	if err := q.checkGateTextSecrets(g); err != nil {
		return domain.Gate{}, err
	}
	if err := security.CheckInvariant(!g.Decision.IsTerminal(), "newly enqueued gate must start pending"); err != nil {
		return domain.Gate{}, err
	}
	var exclude *store.GateReservationExclusion
	exResID := strings.TrimSpace(req.ExcludeReservationID)
	exIntent := strings.TrimSpace(req.ExcludeIntentDigest)
	if exResID != "" && exIntent != "" {
		exclude = &store.GateReservationExclusion{
			ReservationID: exResID,
			IntentDigest:  exIntent,
		}
	}
	return q.st.CreateGateIfCapacity(ctx, g, req.Mode, req.PacingBudget, now, exclude)
}

// Approve atomically marks a pending gate approved and resumes any paused spawned child job.
func (q *Queue) Approve(ctx context.Context, gateID, actor, note string) (domain.Gate, error) {
	if q == nil || q.st == nil {
		return domain.Gate{}, security.InvalidInputError("gate queue store is not initialized")
	}
	g, _, err := q.st.ResolveGateAndResumeSpawn(ctx, gateID, domain.GateDecisionApproved, actor, note, q.now().UTC())
	return g, err
}

// Reject atomically marks a pending gate rejected and cancels any paused spawned child job.
func (q *Queue) Reject(ctx context.Context, gateID, actor, note string) (domain.Gate, error) {
	if q == nil || q.st == nil {
		return domain.Gate{}, security.InvalidInputError("gate queue store is not initialized")
	}
	g, _, err := q.st.ResolveGateAndResumeSpawn(ctx, gateID, domain.GateDecisionRejected, actor, note, q.now().UTC())
	return g, err
}

// List returns filtered gates ordered newest-first.
func (q *Queue) List(ctx context.Context, filter store.GateFilter) ([]domain.Gate, error) {
	if q == nil || q.st == nil {
		return nil, security.InvalidInputError("gate queue store is not initialized")
	}
	return q.st.ListGates(ctx, filter)
}

// Stats aggregates gate counts and meat_proxy infrastructure gap ratios.
func (q *Queue) Stats(ctx context.Context, runID string) (domain.GateStats, error) {
	if q == nil || q.st == nil {
		return domain.GateStats{}, security.InvalidInputError("gate queue store is not initialized")
	}
	return q.st.GetGateStats(ctx, runID)
}

func (q *Queue) checkGateTextSecrets(g domain.Gate) error {
	for _, field := range []string{g.ID, g.RunID, g.Assignee, g.Channel, g.Reason} {
		if field == "" {
			continue
		}
		if err := q.backstop.Check([]byte(field)); err != nil {
			return err
		}
	}
	for k, v := range g.Metadata {
		if err := q.backstop.Check([]byte(k)); err != nil {
			return err
		}
		if err := q.backstop.Check([]byte(v)); err != nil {
			return err
		}
	}
	return nil
}

func generateGateID() (string, error) {
	buf := make([]byte, 6)
	if _, err := rand.Read(buf); err != nil {
		return "", security.InvalidInputError("cannot generate gate identifier")
	}
	return "gate-" + hex.EncodeToString(buf), nil
}
