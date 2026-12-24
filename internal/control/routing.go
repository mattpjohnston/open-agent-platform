package control

import (
	"context"
	"net/http"
	"os/exec"
	"sort"
	"strings"
	"sync"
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

type paceFlight struct {
	done chan struct{}
	snap domain.PaceAllowanceSnapshot
}

type companionStatusFlight struct {
	done   chan struct{}
	status domain.SystemCompanionStatus
}

type companionStatusCache struct {
	mu       sync.Mutex
	status   domain.SystemCompanionStatus
	cachedAt time.Time
	valid    bool
	inFlight *companionStatusFlight
}

func defaultControlAvailability(_ context.Context, choice domain.RoleChoice) bool {
	_, ok := harness.DefaultRegistry().Get(strings.ToLower(strings.TrimSpace(choice.Harness)))
	return ok
}

func (s *Server) readCachedPace(ctx context.Context, forceFresh bool) domain.PaceAllowanceSnapshot {
	now := s.now()
	ttl := s.paceCacheTTL
	cancelledSnap := func() domain.PaceAllowanceSnapshot {
		return domain.PaceAllowanceSnapshot{
			CheckedAt: s.now(),
			MaxAgeSec: int(s.router.PolicySnapshot().EffectivePaceMaxAge() / time.Second),
			Reason:    "context_cancelled",
			Providers: make(map[string]domain.PaceProviderReading),
		}
	}

	// If the caller already cancelled its request context, fail fast without polluting the shared cache.
	if ctx.Err() != nil {
		return cancelledSnap()
	}

	s.paceCacheMu.Lock()
	if !forceFresh && ttl > 0 && s.paceCacheValid && now.Sub(s.paceCacheAt) >= 0 && now.Sub(s.paceCacheAt) < ttl {
		snap := s.paceCacheSnap
		s.paceCacheMu.Unlock()
		return snap
	}
	// Always coalesce onto an active live probe even when forceFresh is requested so
	// concurrent viewers cannot spawn a subprocess storm via ?fresh=1.
	if s.paceInFlight != nil {
		flight := s.paceInFlight
		s.paceCacheMu.Unlock()
		select {
		case <-flight.done:
			return flight.snap
		case <-ctx.Done():
			return cancelledSnap()
		}
	}
	flight := &paceFlight{done: make(chan struct{})}
	s.paceInFlight = flight
	s.paceCacheMu.Unlock()

	startedAt := s.now()
	var snap domain.PaceAllowanceSnapshot
	var cacheOK bool
	defer func() {
		flight.snap = snap
		s.paceCacheMu.Lock()
		if cacheOK && ttl > 0 && s.baseCtx.Err() == nil {
			if !s.paceCacheValid || !startedAt.Before(s.paceCacheAt) {
				s.paceCacheSnap = snap
				s.paceCacheAt = startedAt
				s.paceCacheValid = true
			}
		}
		if s.paceInFlight == flight {
			s.paceInFlight = nil
		}
		close(flight.done)
		s.paceCacheMu.Unlock()
	}()

	// Probe Pace under a bounded timeout derived from the server's lifecycle context so an
	// unprivileged Viewer cancelling its HTTP request mid-probe cannot poison the shared cache.
	readCtx, cancel := context.WithTimeout(s.baseCtx, paceRefreshTimeout)
	defer cancel()

	snap = s.router.ReadPace(readCtx)
	cacheOK = readCtx.Err() == nil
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

type routingHarnessOption struct {
	ID            string                      `json:"id"`
	Label         string                      `json:"label"`
	Adapter       string                      `json:"adapter"`
	Available     bool                        `json:"available"`
	Models        []string                    `json:"models"`
	DefaultModel  string                      `json:"default_model"`
	Efforts       []string                    `json:"efforts"`
	DefaultEffort string                      `json:"default_effort"`
	TrustModes    []domain.CraftTrustMode     `json:"trust_modes"`
	BillingSource string                      `json:"billing_source"`
	PaceProvider  string                      `json:"pace_provider_id,omitempty"`
	Pace          *domain.PaceProviderReading `json:"pace,omitempty"`
}

type routingTrustModeOption struct {
	ID            domain.CraftTrustMode `json:"id"`
	Label         string                `json:"label"`
	BillingSource string                `json:"billing_source"`
}

func matchPaceReadingForHarness(snap domain.PaceAllowanceSnapshot, hints ...string) *domain.PaceProviderReading {
	if !snap.Available || len(snap.Providers) == 0 {
		return nil
	}
	for _, hint := range hints {
		norm := strings.ToLower(strings.TrimSpace(hint))
		if norm == "" {
			continue
		}
		if r, ok := snap.Providers[norm]; ok {
			cp := r
			return &cp
		}
		for k, r := range snap.Providers {
			kl := strings.ToLower(k)
			dl := strings.ToLower(r.DisplayName)
			sc := strings.ToLower(r.ShortCode)
			if strings.Contains(kl, norm) || strings.Contains(dl, norm) || strings.Contains(sc, norm) {
				cp := r
				return &cp
			}
		}
	}
	return nil
}

func appendUniqueString(list []string, val string) []string {
	trimmed := strings.TrimSpace(val)
	if trimmed == "" {
		return list
	}
	for _, existing := range list {
		if existing == trimmed {
			return list
		}
	}
	return append(list, trimmed)
}

func lookPathAvailable(bins ...string) bool {
	for _, b := range bins {
		if _, err := exec.LookPath(b); err == nil {
			return true
		}
	}
	return false
}

func (s *Server) handleRoutingOptions(w http.ResponseWriter, r *http.Request) {
	forceFresh := r.URL.Query().Get("fresh") == "1" || strings.EqualFold(r.URL.Query().Get("fresh"), "true")
	paceSnap := s.readCachedPace(r.Context(), forceFresh)
	policy := s.router.PolicySnapshot()

	effortsFull := []string{"low", "medium", "high", "xhigh"}
	effortsStd := []string{"low", "medium", "high"}
	bothTrust := []domain.CraftTrustMode{domain.CraftTrustModeNativeLocal, domain.CraftTrustModeVaultSandbox}

	catalog := []struct {
		opt       routingHarnessOption
		bins      []string
		paceHints []string
	}{
		{
			opt: routingHarnessOption{
				ID:            "agy",
				Label:         "Antigravity (agy)",
				Adapter:       "acp",
				Models:        []string{"gemini-4-neon", "gemini-4-helium", "claude-opus-4-6"},
				DefaultModel:  "gemini-4-neon",
				Efforts:       effortsFull,
				DefaultEffort: "high",
				TrustModes:    bothTrust,
				BillingSource: "local_auth",
				PaceProvider:  "antigravity",
			},
			bins:      []string{"agy"},
			paceHints: []string{"antigravity", "agy", "gemini", "google"},
		},
		{
			opt: routingHarnessOption{
				ID:            "claude",
				Label:         "Claude Code",
				Adapter:       "claude",
				Models:        []string{"claude-opus-4-6", "claude-sonnet-4-6", "claude-haiku-4-5"},
				DefaultModel:  "claude-sonnet-4-6",
				Efforts:       effortsFull,
				DefaultEffort: "high",
				TrustModes:    bothTrust,
				BillingSource: "local_auth",
				PaceProvider:  "claude_pro",
			},
			bins:      []string{"claude"},
			paceHints: []string{"claude_pro", "claude", "anthropic"},
		},
		{
			opt: routingHarnessOption{
				ID:            "codex",
				Label:         "Codex CLI",
				Adapter:       "codex",
				Models:        []string{"gpt-5.4-codex", "gpt-5-codex", "o3"},
				DefaultModel:  "gpt-5-codex",
				Efforts:       effortsFull,
				DefaultEffort: "high",
				TrustModes:    bothTrust,
				BillingSource: "local_auth",
				PaceProvider:  "chatgpt_pro",
			},
			bins:      []string{"codex"},
			paceHints: []string{"chatgpt_pro", "codex", "openai"},
		},
		{
			opt: routingHarnessOption{
				ID:            "pi",
				Label:         "Pi",
				Adapter:       "pi",
				Models:        []string{"claude-sonnet-4-6", "gpt-5-codex", "gemini-4-neon"},
				DefaultModel:  "claude-sonnet-4-6",
				Efforts:       effortsStd,
				DefaultEffort: "medium",
				TrustModes:    bothTrust,
				BillingSource: "local_auth",
			},
			bins:      []string{"pi"},
			paceHints: []string{"claude_pro", "claude"},
		},
		{
			opt: routingHarnessOption{
				ID:            "opencode",
				Label:         "OpenCode",
				Adapter:       "acp",
				Models:        []string{"claude-sonnet-4-6", "gpt-5-codex", "gemini-4-neon"},
				DefaultModel:  "claude-sonnet-4-6",
				Efforts:       effortsFull,
				DefaultEffort: "medium",
				TrustModes:    bothTrust,
				BillingSource: "local_auth",
			},
			bins:      []string{"opencode"},
			paceHints: []string{"opencode", "claude_pro", "openai"},
		},
		{
			opt: routingHarnessOption{
				ID:            "acp",
				Label:         "ACP (Generic)",
				Adapter:       "acp",
				Models:        []string{"acp-default"},
				DefaultModel:  "acp-default",
				Efforts:       effortsStd,
				DefaultEffort: "medium",
				TrustModes:    bothTrust,
				BillingSource: "local_auth",
			},
			bins:      []string{"opencode", "agy", "copilot", "freehand"},
			paceHints: []string{"copilot", "claude_pro"},
		},
		{
			opt: routingHarnessOption{
				ID:            "native",
				Label:         "OAP Native",
				Adapter:       "native",
				Available:     true,
				Models:        []string{"claude-sonnet-4-6", "gpt-5-codex", "gemini-4-neon"},
				DefaultModel:  "claude-sonnet-4-6",
				Efforts:       effortsFull,
				DefaultEffort: "high",
				TrustModes:    bothTrust,
				BillingSource: "vault_proxy",
			},
			bins:      nil,
			paceHints: []string{"claude_pro", "openai", "gemini"},
		},
	}

	// Merge any policy-configured models and pace provider IDs into matching harnesses.
	roleNames := make([]string, 0, len(policy.Roles))
	for roleName, roleCfg := range policy.Roles {
		roleNames = append(roleNames, roleName)
		for _, ch := range roleCfg.Choices {
			for idx := range catalog {
				if catalog[idx].opt.ID == ch.Harness || catalog[idx].opt.Adapter == ch.Harness {
					catalog[idx].opt.Models = appendUniqueString(catalog[idx].opt.Models, ch.Model)
					if ch.PaceProviderID != "" {
						catalog[idx].paceHints = appendUniqueString(catalog[idx].paceHints, ch.PaceProviderID)
					}
				}
			}
		}
	}
	sort.Strings(roleNames)

	harnesses := make([]routingHarnessOption, 0, len(catalog))
	for _, entry := range catalog {
		opt := entry.opt
		if !opt.Available && len(entry.bins) > 0 {
			opt.Available = lookPathAvailable(entry.bins...)
		}
		if reading := matchPaceReadingForHarness(paceSnap, entry.paceHints...); reading != nil {
			opt.Pace = reading
			if reading.ProviderID != "" {
				opt.PaceProvider = reading.ProviderID
			}
		}
		harnesses = append(harnesses, opt)
	}

	trustModes := []routingTrustModeOption{
		{
			ID:            domain.CraftTrustModeNativeLocal,
			Label:         domain.CraftTrustModeNativeLocal.HeaderLabel(),
			BillingSource: domain.CraftTrustModeNativeLocal.DefaultBillingSource(),
		},
		{
			ID:            domain.CraftTrustModeVaultSandbox,
			Label:         domain.CraftTrustModeVaultSandbox.HeaderLabel(),
			BillingSource: domain.CraftTrustModeVaultSandbox.DefaultBillingSource(),
		},
	}

	writeControlJSON(w, http.StatusOK, map[string]any{
		"checked_at":                 s.now(),
		"effort_levels":              effortsFull,
		"trust_modes":                trustModes,
		"harnesses":                  harnesses,
		"roles":                      roleNames,
		"pace":                       paceSnap,
		"cache_invalidation_warning": "Switching harness or model mid-thread invalidates the provider prompt cache on the next turn.",
	})
}

func (s *Server) readCachedSystemStatus(ctx context.Context, forceFresh bool) domain.SystemCompanionStatus {
	if ctx.Err() != nil {
		return domain.SystemCompanionStatus{CheckedAt: s.now()}
	}
	now := s.now()
	ttl := s.paceCacheTTL
	cache := &s.sysStatusCache

	cache.mu.Lock()
	if !forceFresh && ttl > 0 && cache.valid && now.Sub(cache.cachedAt) >= 0 && now.Sub(cache.cachedAt) < ttl {
		st := cache.status
		cache.mu.Unlock()
		return st
	}
	if cache.inFlight != nil {
		flight := cache.inFlight
		cache.mu.Unlock()
		select {
		case <-flight.done:
			return flight.status
		case <-ctx.Done():
			return domain.SystemCompanionStatus{CheckedAt: s.now()}
		}
	}
	flight := &companionStatusFlight{done: make(chan struct{})}
	cache.inFlight = flight
	cache.mu.Unlock()

	startedAt := s.now()
	var st domain.SystemCompanionStatus
	var cacheOK bool
	defer func() {
		flight.status = st
		cache.mu.Lock()
		if cacheOK && ttl > 0 && s.baseCtx.Err() == nil {
			if !cache.valid || !startedAt.Before(cache.cachedAt) {
				cache.status = st
				cache.cachedAt = startedAt
				cache.valid = true
			}
		}
		if cache.inFlight == flight {
			cache.inFlight = nil
		}
		close(flight.done)
		cache.mu.Unlock()
	}()

	readCtx, cancel := context.WithTimeout(s.baseCtx, paceRefreshTimeout)
	defer cancel()
	st = s.companions.Inspect(readCtx)
	cacheOK = readCtx.Err() == nil
	return st
}

func (s *Server) handleSystemStatus(w http.ResponseWriter, r *http.Request) {
	forceFresh := r.URL.Query().Get("fresh") == "1" || strings.EqualFold(r.URL.Query().Get("fresh"), "true")
	status := s.readCachedSystemStatus(r.Context(), forceFresh)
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
