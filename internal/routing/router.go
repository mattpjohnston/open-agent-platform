package routing

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"math"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

// AvailabilityChecker reports whether a candidate RoleChoice can currently run on this host/target.
type AvailabilityChecker func(ctx context.Context, choice domain.RoleChoice) bool

// ResolveRequest configures one ordered role-routing decision.
type ResolveRequest struct {
	Role           string
	Mode           domain.RunMode
	TrustMode      domain.CraftTrustMode
	RunID          string
	ExcludeFamily  domain.ModelFamily
	ManualChoiceID string
	ManualHarness  string
	ManualModel    string
	ManualProvider string
	DryRun         bool
	PaceSnapshot   *domain.PaceAllowanceSnapshot
}

// Router resolves ordered role choices with Pace read-only allowance awareness, cross-family
// review enforcement, Craft Mode uncapped guarantees, and atomic SQLite concurrent claims.
type Router struct {
	Policy      domain.RoleRoutingPolicy
	Store       store.Store
	Pace        *PaceReader
	IsAvailable AvailabilityChecker
	Now         func() time.Time
}

func normalizePolicyWithDefaults(policy domain.RoleRoutingPolicy) domain.RoleRoutingPolicy {
	if policy.IsEmpty() {
		return domain.DefaultRoleRoutingPolicy()
	}
	out := policy.Clone()
	if len(out.Roles) == 0 {
		out.Roles = domain.DefaultRoleRoutingPolicy().Roles
	}
	return out
}

// NewRouter validates policy (inheriting default roles when omitted) and constructs a Router.
func NewRouter(
	policy domain.RoleRoutingPolicy,
	st store.Store,
	pace *PaceReader,
	avail AvailabilityChecker,
) (*Router, error) {
	policy = normalizePolicyWithDefaults(policy)
	if err := policy.Validate(); err != nil {
		return nil, security.InvalidInputError("invalid routing policy")
	}
	if pace == nil {
		pace = NewPaceReader(policy.EffectivePaceMaxAge(), nil)
	}
	if avail == nil {
		avail = NewAvailabilityChecker(nil, nil)
	}
	return &Router{
		Policy:      policy.Clone(),
		Store:       st,
		Pace:        pace,
		IsAvailable: avail,
	}, nil
}

// NewAvailabilityChecker constructs a default AvailabilityChecker honoring configured vault
// providers (for Mode B / native) and optional harness detection hooks (falling back to PATH).
func NewAvailabilityChecker(configuredProviders map[string]bool, harnessCheck func(context.Context, string) bool) AvailabilityChecker {
	return func(ctx context.Context, choice domain.RoleChoice) bool {
		h := strings.ToLower(strings.TrimSpace(choice.Harness))
		if harnessCheck != nil && !harnessCheck(ctx, h) {
			return false
		}
		switch h {
		case "claude":
			if harnessCheck != nil {
				return true
			}
			_, err := exec.LookPath("claude")
			return err == nil
		case "codex":
			if harnessCheck != nil {
				return true
			}
			_, err := exec.LookPath("codex")
			return err == nil
		case "pi":
			if harnessCheck != nil {
				return true
			}
			_, err := exec.LookPath("pi")
			return err == nil
		case "agy":
			if harnessCheck != nil {
				return true
			}
			_, err := exec.LookPath("agy")
			return err == nil
		case "opencode":
			if harnessCheck != nil {
				return true
			}
			_, err := exec.LookPath("opencode")
			return err == nil
		case "acp":
			if harnessCheck != nil {
				return true
			}
			for _, bin := range []string{"opencode", "copilot", "agy", "freehand"} {
				if _, err := exec.LookPath(bin); err == nil {
					return true
				}
			}
			return false
		case "native":
			return isProviderConfigured(choice.Provider, configuredProviders)
		case "exec":
			return true
		default:
			return false
		}
	}
}

func isProviderConfigured(provider string, configured map[string]bool) bool {
	p := strings.ToLower(strings.TrimSpace(provider))
	if p == "" {
		if len(configured) > 0 {
			return true
		}
		return os.Getenv("ANTHROPIC_API_KEY") != "" ||
			os.Getenv("OPENAI_API_KEY") != "" ||
			os.Getenv("GEMINI_API_KEY") != "" ||
			os.Getenv("OPENAI_COMPAT_BASE_URL") != ""
	}
	if configured != nil {
		return configured[p]
	}
	switch p {
	case "anthropic":
		return os.Getenv("ANTHROPIC_API_KEY") != ""
	case "openai":
		return os.Getenv("OPENAI_API_KEY") != ""
	case "gemini":
		return os.Getenv("GEMINI_API_KEY") != ""
	case "openai-compat":
		return strings.TrimSpace(os.Getenv("OPENAI_COMPAT_BASE_URL")) != ""
	default:
		return false
	}
}

func (r *Router) now() time.Time {
	if r != nil && r.Now != nil {
		return r.Now().UTC()
	}
	return time.Now().UTC()
}

// PolicySnapshot returns a defensive clone of the Router's active policy.
func (r *Router) PolicySnapshot() domain.RoleRoutingPolicy {
	if r == nil {
		return domain.DefaultRoleRoutingPolicy()
	}
	return normalizePolicyWithDefaults(r.Policy)
}

// ReadPace reads a fresh read-only Pace allowance snapshot using the Router's configured PaceReader.
func (r *Router) ReadPace(ctx context.Context) domain.PaceAllowanceSnapshot {
	if r == nil || r.Pace == nil {
		return domain.PaceAllowanceSnapshot{
			CheckedAt: r.now(),
			MaxAgeSec: domain.DefaultPaceMaxAgeSec,
			Reason:    "pace_unavailable",
			Providers: make(map[string]domain.PaceProviderReading),
		}
	}
	return r.Pace.Read(ctx)
}

// ReleaseClaim releases a previously acquired routing claim (no-op when claimID is empty).
func (r *Router) ReleaseClaim(ctx context.Context, claimID string) error {
	if r == nil || r.Store == nil || strings.TrimSpace(claimID) == "" {
		return nil
	}
	return r.Store.ReleaseRoutingClaim(ctx, claimID)
}

// Resolve selects an eligible RoleChoice for req, recording every skipped choice and acquiring
// an atomic concurrent allowance claim when Store is configured and DryRun is false.
// Craft Mode inference is never capped by Chore allowance exhaustion or concurrent claim limits.
func (r *Router) Resolve(ctx context.Context, req ResolveRequest) (domain.RoutingDecision, error) {
	if r == nil {
		return domain.RoutingDecision{}, security.InvalidInputError("router is not initialized")
	}
	policy := r.PolicySnapshot()
	if err := policy.Validate(); err != nil {
		return domain.RoutingDecision{}, security.InvalidInputError("invalid routing policy")
	}

	mode := req.Mode
	if mode == "" {
		mode = domain.RunModeCraft
	}
	if !mode.Valid() {
		return domain.RoutingDecision{}, security.InvalidInputError("invalid routing run mode")
	}
	if req.TrustMode != "" && !req.TrustMode.Valid() {
		return domain.RoutingDecision{}, security.InvalidInputError("invalid routing trust mode")
	}

	roleName, err := domain.NewRoleName(req.Role)
	if err != nil {
		return domain.RoutingDecision{}, security.InvalidInputError("invalid routing role name")
	}
	roleCfg, ok := policy.Roles[roleName.String()]
	if !ok {
		return domain.RoutingDecision{}, security.InvalidInputError("unknown routing role")
	}

	var excludedFamily domain.ModelFamily
	if string(req.ExcludeFamily) != "" {
		parsedExcl, perr := domain.ParseModelFamily(string(req.ExcludeFamily))
		if perr != nil {
			return domain.RoutingDecision{}, security.InvalidInputError("invalid exclude_family value")
		}
		excludedFamily = parsedExcl
	}
	now := r.now()
	var paceSnap domain.PaceAllowanceSnapshot
	if req.PaceSnapshot != nil {
		paceSnap = *req.PaceSnapshot
	} else {
		paceSnap = r.ReadPace(ctx)
	}

	if hasManualOverride(req) {
		return r.resolveManualOverride(ctx, roleName.String(), mode, roleCfg, req, excludedFamily, paceSnap, now)
	}

	var dryRunCounts map[string]int
	if req.DryRun && r.Store != nil {
		activeClaims, cerr := r.Store.ListActiveRoutingClaims(ctx, now)
		if cerr != nil {
			return domain.RoutingDecision{}, cerr
		}
		dryRunCounts = make(map[string]int, len(activeClaims))
		for _, c := range activeClaims {
			dryRunCounts[c.ProviderKey]++
		}
	}

	type fallbackCandidate struct {
		choice         domain.RoleChoice
		paceStatus     domain.PaceAllowanceStatus
		paceObservedAt *time.Time
	}

	var (
		skipped       []domain.SkippedChoice
		fallbacks     []fallbackCandidate
		claimTTL      = policy.EffectiveClaimTTL()
		hadAllowance  bool
		hadHardFilter bool
	)

	for _, choice := range roleCfg.Choices {
		candFamily := choice.EffectiveModelFamily()

		if !choice.CompatibleWithTrustMode(req.TrustMode) {
			hadHardFilter = true
			skipped = append(skipped, makeSkipped(choice, candFamily, domain.SkipReasonTrustModeMismatch))
			continue
		}
		if r.IsAvailable != nil && !r.IsAvailable(ctx, choice) {
			hadHardFilter = true
			skipped = append(skipped, makeSkipped(choice, candFamily, domain.SkipReasonHarnessUnavailable))
			continue
		}
		if violatesCrossFamily(roleCfg.RequireDifferentFamily, excludedFamily, candFamily) {
			hadHardFilter = true
			skipped = append(skipped, makeSkipped(choice, candFamily, domain.SkipReasonSameModelFamily))
			continue
		}

		paceStatus, paceObs, reading := evaluateChoicePace(choice, paceSnap)
		fallbacks = append(fallbacks, fallbackCandidate{
			choice:         choice,
			paceStatus:     paceStatus,
			paceObservedAt: paceObs,
		})

		if paceStatus == domain.PaceStatusExhausted {
			hadAllowance = true
			skipped = append(skipped, makeSkipped(choice, candFamily, domain.SkipReasonPaceExhausted))
			continue
		}
		if paceStatus == domain.PaceStatusHealthy && roleCfg.MinHeadroom > 0 && reading.MinHeadroom != nil && *reading.MinHeadroom < roleCfg.MinHeadroom {
			hadAllowance = true
			skipped = append(skipped, makeSkipped(choice, candFamily, domain.SkipReasonPaceHeadroomLow))
			continue
		}

		maxActive := effectiveMaxConcurrentClaims(choice, roleCfg, reading)
		providerKey := routingProviderKey(choice)
		claimID := ""

		if r.Store != nil {
			if req.DryRun {
				if dryRunCounts[providerKey] >= maxActive {
					hadAllowance = true
					skipped = append(skipped, makeSkipped(choice, candFamily, domain.SkipReasonAllowanceClaimed))
					continue
				}
			} else {
				cid, gerr := newRoutingClaimID()
				if gerr != nil {
					return domain.RoutingDecision{}, gerr
				}
				claim := domain.RoutingClaim{
					ClaimID:     cid,
					ProviderKey: providerKey,
					RunID:       req.RunID,
					Role:        roleName.String(),
					CreatedAt:   now,
					ExpiresAt:   now.Add(claimTTL),
				}
				acquired, _, aerr := r.Store.AcquireRoutingClaim(ctx, claim, maxActive, now)
				if aerr != nil {
					return domain.RoutingDecision{}, aerr
				}
				if !acquired {
					hadAllowance = true
					skipped = append(skipped, makeSkipped(choice, candFamily, domain.SkipReasonAllowanceClaimed))
					continue
				}
				claimID = cid
			}
		}

		choiceOut := choice
		choiceOut.Harness = strings.ToLower(strings.TrimSpace(choiceOut.Harness))
		choiceOut.ModelFamily = candFamily
		return domain.RoutingDecision{
			Role:           roleName.String(),
			Mode:           mode,
			Selected:       choiceOut,
			Skipped:        skipped,
			ExcludedFamily: excludedFamily,
			PaceStatus:     paceStatus,
			PaceObservedAt: paceObs,
			ClaimID:        claimID,
			DecidedAt:      now,
		}, nil
	}

	// Craft Mode inference is NEVER capped by allowance exhaustion or claim caps:
	// fall back to the first hard-eligible choice (still respecting trust mode, availability,
	// and cross-family policy) and record the explicit bypass note.
	if mode == domain.RunModeCraft && len(fallbacks) > 0 {
		fb := fallbacks[0]
		choiceOut := fb.choice
		choiceOut.Harness = strings.ToLower(strings.TrimSpace(choiceOut.Harness))
		choiceOut.ModelFamily = choiceOut.EffectiveModelFamily()
		return domain.RoutingDecision{
			Role:           roleName.String(),
			Mode:           mode,
			Selected:       choiceOut,
			Skipped:        skipped,
			ExcludedFamily: excludedFamily,
			PaceStatus:     fb.paceStatus,
			PaceObservedAt: fb.paceObservedAt,
			Note:           domain.CraftAllowanceBypassNote,
			DecidedAt:      now,
		}, nil
	}

	emptyDecision := domain.RoutingDecision{
		Role:           roleName.String(),
		Mode:           mode,
		Skipped:        skipped,
		ExcludedFamily: excludedFamily,
		PaceStatus:     domain.PaceStatusUnknown,
		DecidedAt:      now,
	}
	if mode == domain.RunModeChore && hadAllowance {
		return emptyDecision, security.GateBlockedError("no chore routing choice with available allowance")
	}
	if hadHardFilter {
		return emptyDecision, security.InvalidInputError("no eligible routing choice matched role constraints")
	}
	return emptyDecision, security.InvalidInputError("no routing choice available for role")
}

func hasManualOverride(req ResolveRequest) bool {
	return strings.TrimSpace(req.ManualChoiceID) != "" ||
		strings.TrimSpace(req.ManualHarness) != "" ||
		strings.TrimSpace(req.ManualModel) != "" ||
		strings.TrimSpace(req.ManualProvider) != ""
}

func (r *Router) selectManualOverrideBase(
	ctx context.Context,
	roleCfg domain.RoleConfig,
	req ResolveRequest,
	excludedFamily domain.ModelFamily,
) (domain.RoleChoice, bool) {
	targetFamily := domain.InferModelFamily("", req.ManualProvider, req.ManualModel)
	targetProvider := strings.ToLower(strings.TrimSpace(req.ManualProvider))
	hasTargetFamily := targetFamily != "" && targetFamily != domain.ModelFamilyUnknown

	var (
		bestScore  int
		bestChoice domain.RoleChoice
		found      bool
	)
	for _, ch := range roleCfg.Choices {
		if !ch.CompatibleWithTrustMode(req.TrustMode) {
			continue
		}
		chHarness := strings.ToLower(strings.TrimSpace(ch.Harness))
		chProv := strings.ToLower(strings.TrimSpace(ch.Provider))
		probe := ch
		if targetProvider != "" && chHarness == "native" {
			probe.Provider = targetProvider
		}
		avail := r.IsAvailable == nil || r.IsAvailable(ctx, probe)
		famMatches := !hasTargetFamily || ch.EffectiveModelFamily() == targetFamily

		score := 1 // Fallback: first trust-mode-compatible choice.
		if targetProvider != "" {
			switch {
			case chProv == targetProvider && famMatches && avail:
				score = 7 // Exact configured provider + family match AND available.
			case chProv == targetProvider && famMatches:
				score = 6 // Exact configured provider + family match.
			case chHarness == "native" && avail:
				score = 5 // Mode B native harness supporting --provider (e.g. openai-compat, ollama) AND available.
			case hasTargetFamily && ch.EffectiveModelFamily() == targetFamily && chProv == "" && chHarness != "exec" && avail:
				score = 4 // Mode A vendor CLI matching provider's family AND available.
			case (hasTargetFamily && ch.EffectiveModelFamily() == targetFamily && chProv == "" && chHarness != "exec") || chHarness == "native":
				score = 3 // Vendor CLI or native harness fallback for --provider.
			}
		} else {
			switch {
			case hasTargetFamily && ch.EffectiveModelFamily() == targetFamily && avail:
				score = 5 // Family-matched choice AND available.
			case hasTargetFamily && ch.EffectiveModelFamily() == targetFamily:
				score = 4 // Family-matched choice.
			case !hasTargetFamily && avail && !violatesCrossFamily(roleCfg.RequireDifferentFamily, excludedFamily, ch.EffectiveModelFamily()):
				score = 2 // Available non-excluded choice when target family is unknown.
			}
		}
		if !found || score > bestScore {
			bestScore = score
			bestChoice = ch
			found = true
			if bestScore == 7 {
				break
			}
		}
	}
	return bestChoice, found
}

func (r *Router) resolveManualOverride(
	ctx context.Context,
	roleName string,
	mode domain.RunMode,
	roleCfg domain.RoleConfig,
	req ResolveRequest,
	excludedFamily domain.ModelFamily,
	paceSnap domain.PaceAllowanceSnapshot,
	now time.Time,
) (domain.RoutingDecision, error) {
	var selected domain.RoleChoice
	if cid := strings.TrimSpace(req.ManualChoiceID); cid != "" {
		found := false
		for _, ch := range roleCfg.Choices {
			if ch.ID == cid {
				selected = ch
				found = true
				break
			}
		}
		if !found {
			return domain.RoutingDecision{}, security.InvalidInputError("unknown routing choice id")
		}
		if h := strings.TrimSpace(req.ManualHarness); h != "" {
			selected.Harness = strings.ToLower(h)
			selected.ModelFamily = ""
		}
		if m := strings.TrimSpace(req.ManualModel); m != "" {
			selected.Model = m
			selected.ModelFamily = ""
		}
		if p := strings.TrimSpace(req.ManualProvider); p != "" {
			selected.Provider = p
			selected.ModelFamily = ""
		}
	} else {
		harnessName := strings.TrimSpace(req.ManualHarness)
		providerName := strings.TrimSpace(req.ManualProvider)
		paceProviderID := ""
		if harnessName == "" {
			base, ok := r.selectManualOverrideBase(ctx, roleCfg, req, excludedFamily)
			if !ok {
				return domain.RoutingDecision{}, security.InvalidInputError("manual routing override violates trust mode")
			}
			harnessName = strings.ToLower(strings.TrimSpace(base.Harness))
			targetFamily := domain.InferModelFamily("", req.ManualProvider, req.ManualModel)
			familyAligned := targetFamily == "" || targetFamily == domain.ModelFamilyUnknown || base.EffectiveModelFamily() == targetFamily
			providerAligned := providerName == "" || strings.EqualFold(strings.TrimSpace(base.Provider), providerName)
			if providerName == "" && familyAligned {
				providerName = base.Provider
			}
			if harnessName != "native" && strings.TrimSpace(base.Provider) == "" {
				// Non-native CLI harnesses ignore --provider; avoid stamping an ignored provider onto them.
				providerName = ""
			}
			if familyAligned && (providerAligned || (harnessName != "native" && strings.TrimSpace(base.Provider) == "")) {
				paceProviderID = base.PaceProviderID
			}
		}
		selected = domain.RoleChoice{
			ID:             "manual-override",
			Harness:        harnessName,
			Model:          strings.TrimSpace(req.ManualModel),
			Provider:       providerName,
			PaceProviderID: paceProviderID,
			TrustMode:      req.TrustMode,
		}
		if selected.TrustMode != "" {
			selected.BillingSource = selected.TrustMode.DefaultBillingSource()
		}
	}

	if err := selected.Validate(); err != nil {
		return domain.RoutingDecision{}, security.InvalidInputError("invalid manual routing override")
	}
	selected.Harness = strings.ToLower(strings.TrimSpace(selected.Harness))
	if !selected.CompatibleWithTrustMode(req.TrustMode) {
		return domain.RoutingDecision{}, security.InvalidInputError("manual routing override violates trust mode")
	}

	candFamily := selected.EffectiveModelFamily()
	if violatesCrossFamily(roleCfg.RequireDifferentFamily, excludedFamily, candFamily) {
		return domain.RoutingDecision{}, security.InvalidInputError("manual routing override violates cross-family review policy")
	}
	selected.ModelFamily = candFamily

	paceStatus, paceObs, _ := evaluateChoicePace(selected, paceSnap)
	return domain.RoutingDecision{
		Role:           roleName,
		Mode:           mode,
		Selected:       selected,
		ManualOverride: true,
		ExcludedFamily: excludedFamily,
		PaceStatus:     paceStatus,
		PaceObservedAt: paceObs,
		DecidedAt:      now,
	}, nil
}

func violatesCrossFamily(requireDifferent bool, excludedFamily, candidateFamily domain.ModelFamily) bool {
	if excludedFamily == "" {
		return false
	}
	if requireDifferent && excludedFamily == domain.ModelFamilyUnknown {
		return true
	}
	if candidateFamily == excludedFamily {
		return true
	}
	if requireDifferent && (candidateFamily == "" || candidateFamily == domain.ModelFamilyUnknown) {
		return true
	}
	return false
}

func evaluateChoicePace(choice domain.RoleChoice, snap domain.PaceAllowanceSnapshot) (domain.PaceAllowanceStatus, *time.Time, domain.PaceProviderReading) {
	paceID := strings.TrimSpace(choice.PaceProviderID)
	if paceID == "" {
		return domain.PaceStatusNotApplicable, nil, domain.PaceProviderReading{Status: domain.PaceStatusNotApplicable}
	}
	if !snap.Available {
		return domain.PaceStatusUnknown, nil, domain.PaceProviderReading{
			ProviderID: paceID,
			Status:     domain.PaceStatusUnknown,
			Reason:     snap.Reason,
		}
	}
	reading, ok := snap.Providers[paceID]
	if !ok {
		return domain.PaceStatusUnknown, nil, domain.PaceProviderReading{
			ProviderID: paceID,
			Status:     domain.PaceStatusUnknown,
			Reason:     "provider_not_reported",
		}
	}
	return reading.Status, reading.ObservedAt, reading
}

func effectiveMaxConcurrentClaims(choice domain.RoleChoice, roleCfg domain.RoleConfig, reading domain.PaceProviderReading) int {
	baseCap := choice.MaxConcurrentClaims
	if baseCap <= 0 {
		baseCap = 1
	}
	if reading.Status != domain.PaceStatusHealthy {
		return baseCap
	}
	headroomSlots := baseCap
	if reading.MinRemaining != nil && *reading.MinRemaining < 0.25 {
		headroomSlots = 1
	} else if roleCfg.MinHeadroom > 0 && reading.MinHeadroom != nil {
		derived := int(math.Floor(*reading.MinHeadroom / roleCfg.MinHeadroom))
		if derived < 1 {
			derived = 1
		}
		if derived < headroomSlots {
			headroomSlots = derived
		}
	}
	if headroomSlots < baseCap {
		return headroomSlots
	}
	return baseCap
}

func routingProviderKey(choice domain.RoleChoice) string {
	if pid := strings.TrimSpace(choice.PaceProviderID); pid != "" {
		return "pace:" + pid
	}
	if prov := strings.TrimSpace(choice.Provider); prov != "" {
		return "provider:" + strings.ToLower(prov)
	}
	return "choice:" + choice.ID
}

func makeSkipped(choice domain.RoleChoice, fam domain.ModelFamily, reason string) domain.SkippedChoice {
	return domain.SkippedChoice{
		ChoiceID:       choice.ID,
		Harness:        strings.ToLower(strings.TrimSpace(choice.Harness)),
		Model:          choice.Model,
		ModelFamily:    fam,
		PaceProviderID: choice.PaceProviderID,
		Reason:         reason,
	}
}

func newRoutingClaimID() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", security.InvalidInputError("cannot generate routing claim id")
	}
	return "rclaim-" + hex.EncodeToString(b[:]), nil
}
