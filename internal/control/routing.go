package control

import (
	"context"
	"net/http"
	"strings"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/harness"
	"github.com/mattpjohnston/open-agent-platform/internal/routing"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

const (
	defaultControlPaceCacheTTL = 5 * time.Second
	paceRefreshTimeout         = 5 * time.Second
)

func defaultControlAvailability(_ context.Context, choice domain.RoleChoice) bool {
	_, ok := harness.DefaultRegistry().Get(strings.ToLower(strings.TrimSpace(choice.Harness)))
	return ok
}

func (s *Server) readCachedPace(ctx context.Context, forceFresh bool) domain.PaceAllowanceSnapshot {
	now := s.now()
	ttl := s.paceCacheTTL
	if !forceFresh && ttl > 0 {
		s.paceCacheMu.Lock()
		if s.paceCacheValid && now.Sub(s.paceCacheAt) >= 0 && now.Sub(s.paceCacheAt) < ttl {
			snap := s.paceCacheSnap
			s.paceCacheMu.Unlock()
			return snap
		}
		s.paceCacheMu.Unlock()
	}

	// If the caller already cancelled its request context, fail fast without polluting the shared cache.
	if ctx.Err() != nil {
		return domain.PaceAllowanceSnapshot{
			CheckedAt: now,
			MaxAgeSec: int(s.router.PolicySnapshot().EffectivePaceMaxAge() / time.Second),
			Reason:    "context_cancelled",
			Providers: make(map[string]domain.PaceProviderReading),
		}
	}

	// Probe Pace under a bounded timeout derived from the server's lifecycle context so an
	// unprivileged Viewer cancelling its HTTP request mid-probe cannot poison the shared cache.
	readCtx, cancel := context.WithTimeout(s.baseCtx, paceRefreshTimeout)
	defer cancel()

	snap := s.router.ReadPace(readCtx)
	fetchedAt := s.now()
	if ttl > 0 && readCtx.Err() == nil && s.baseCtx.Err() == nil {
		s.paceCacheMu.Lock()
		if !s.paceCacheValid || !fetchedAt.Before(s.paceCacheAt) {
			s.paceCacheSnap = snap
			s.paceCacheAt = fetchedAt
			s.paceCacheValid = true
		}
		s.paceCacheMu.Unlock()
	}
	return snap
}

func (s *Server) handleRoutingStatus(w http.ResponseWriter, r *http.Request) {
	forceFresh := r.URL.Query().Get("fresh") == "1" || strings.EqualFold(r.URL.Query().Get("fresh"), "true")
	paceSnap := s.readCachedPace(r.Context(), forceFresh)
	claims, err := s.store.ListActiveRoutingClaims(r.Context(), s.now())
	if err != nil {
		writeBoundaryError(w, err)
		return
	}
	if claims == nil {
		claims = []domain.RoutingClaim{}
	}
	writeControlJSON(w, http.StatusOK, map[string]any{
		"checked_at":    s.now(),
		"policy":        s.router.PolicySnapshot(),
		"pace":          paceSnap,
		"active_claims": claims,
	})
}

func (s *Server) handleSystemStatus(w http.ResponseWriter, r *http.Request) {
	status := s.companions.Inspect(r.Context())
	writeControlJSON(w, http.StatusOK, status)
}

func (s *Server) fanOutWithRouting(ctx context.Context, req FanOutRequest) (string, []domain.Run, error) {
	role := strings.TrimSpace(req.Role)
	if role == "" {
		if strings.TrimSpace(req.ExcludeFamily) != "" {
			return "", nil, security.InvalidInputError("exclude_family requires role")
		}
		return FanOutRepos(ctx, s.store, s.queue, s.backstop, req, s.now())
	}

	manualHarness := strings.TrimSpace(req.Harness)
	now := s.now()
	batchID, runs, jobs, records, err := prepareFanOutBatch(s.backstop, req, now)
	if err != nil {
		return "", nil, err
	}

	acquiredClaims := make([]string, 0, len(runs))
	releaseAll := func() {
		for _, cid := range acquiredClaims {
			_ = s.router.ReleaseClaim(context.Background(), cid)
		}
	}

	var excludedFamily domain.ModelFamily
	if req.ExcludeFamily != "" {
		parsedExcl, perr := domain.ParseModelFamily(req.ExcludeFamily)
		if perr != nil {
			return "", nil, security.InvalidInputError("invalid exclude_family value")
		}
		excludedFamily = parsedExcl
	}

	paceSnap := s.readCachedPace(ctx, false)
	for i := range runs {
		dec, rerr := s.router.Resolve(ctx, routing.ResolveRequest{
			Role:          role,
			Mode:          runs[i].Mode,
			TrustMode:     domain.CraftTrustModeVaultSandbox,
			RunID:         runs[i].ID,
			ExcludeFamily: excludedFamily,
			ManualHarness: manualHarness,
			PaceSnapshot:  &paceSnap,
		})
		if rerr != nil {
			releaseAll()
			return "", nil, rerr
		}
		if dec.ClaimID != "" {
			acquiredClaims = append(acquiredClaims, dec.ClaimID)
		}
		if s.cfg.RoutingAvailability == nil {
			if _, ok := harness.DefaultRegistry().Get(dec.Selected.Harness); !ok {
				releaseAll()
				return "", nil, security.InvalidInputError("routed harness adapter is not supported by control workers")
			}
		}
		decCopy := dec
		runs[i].RoutingDecision = &decCopy
		runs[i].Harness = dec.Selected.Harness
		jobs[i].Harness = dec.Selected.Harness
		records[i].Harness = dec.Selected.Harness
	}

	if err := s.store.CreateQueuedRuns(ctx, runs, records); err != nil {
		releaseAll()
		return "", nil, err
	}
	for _, job := range jobs {
		if err := s.queue.Enqueue(job); err != nil {
			releaseAll()
			return "", nil, err
		}
	}
	return batchID, runs, nil
}
