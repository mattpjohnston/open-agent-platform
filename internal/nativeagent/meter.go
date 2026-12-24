package nativeagent

import (
	"context"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/proxy"
)

const minKeepaliveExpectedSavingsUSD = 0.05

// CacheKeepaliveDecision reports the break-even economic decision for a cache keepalive ping.
type CacheKeepaliveDecision struct {
	ShouldWarm      bool
	RefreshCostUSD  float64
	ExpectedSavings float64
	Reason          string
}

// EvaluateCacheKeepalive decides whether warming cachedTokens on model is economically
// net-positive (Pi/FreeHand break-even model: refresh cost < write-minus-read savings
// and expected savings >= $0.05, accounting for cumulative pings already spent).
func EvaluateCacheKeepalive(
	model string,
	cachedTokens int64,
	cumulativeSpentUSD float64,
	continuationProb float64,
	overrides ...map[string]ModelCapabilities,
) CacheKeepaliveDecision {
	if cachedTokens <= 0 {
		return CacheKeepaliveDecision{ShouldWarm: false, Reason: "no_cached_tokens"}
	}
	if continuationProb <= 0 {
		continuationProb = 1.0
	}
	caps := LookupModelCapabilities(model, overrides...)
	writeRate := caps.CacheWriteInputPer1M
	readRate := caps.CachedInputPer1M
	if writeRate <= readRate {
		return CacheKeepaliveDecision{ShouldWarm: false, Reason: "no_write_premium"}
	}
	refreshCost := (float64(cachedTokens) * readRate) / 1_000_000.0
	writeMinusRead := (float64(cachedTokens) * (writeRate - readRate)) / 1_000_000.0
	if cumulativeSpentUSD+refreshCost >= writeMinusRead {
		return CacheKeepaliveDecision{
			ShouldWarm:      false,
			RefreshCostUSD:  refreshCost,
			ExpectedSavings: writeMinusRead - (cumulativeSpentUSD + refreshCost),
			Reason:          "breakeven_exceeded",
		}
	}
	expectedSavings := continuationProb*writeMinusRead - refreshCost
	if expectedSavings < minKeepaliveExpectedSavingsUSD {
		return CacheKeepaliveDecision{
			ShouldWarm:      false,
			RefreshCostUSD:  refreshCost,
			ExpectedSavings: expectedSavings,
			Reason:          "below_min_savings",
		}
	}
	return CacheKeepaliveDecision{
		ShouldWarm:      true,
		RefreshCostUSD:  refreshCost,
		ExpectedSavings: expectedSavings,
		Reason:          "economically_positive",
	}
}

// MeterState tracks live per-turn context, prompt-cache, cost, diff, and verify telemetry.
type MeterState struct {
	mu                   sync.Mutex
	turn                 int
	contextTokens        int64
	contextWindow        int64
	lastCachedTokens     int64
	lastCacheWriteTokens int64
	lastInputTokens      int64
	totalCostUSD         float64
	startedAt            time.Time
	diffAdded            int
	diffDeleted          int
	verifyStatus         string
	prevCachedReadTok    int64
	pricing              *proxy.PricingEstimator
	modelOverrides       map[string]ModelCapabilities
	emitEvent            func(domain.Event)
	sessionID            string
	lastActivity         time.Time
	keepaliveStop        context.CancelFunc
	keepaliveWG          sync.WaitGroup
}

// NewMeterState initializes live per-turn telemetry and cache observability tracking.
func NewMeterState(sessionID string, contextWindow int, pricing *proxy.PricingEstimator, emit func(domain.Event)) *MeterState {
	if contextWindow <= 0 {
		contextWindow = defaultFrontierContextWindow
	}
	now := time.Now().UTC()
	return &MeterState{
		sessionID:     sessionID,
		contextWindow: int64(contextWindow),
		startedAt:     now,
		lastActivity:  now,
		verifyStatus:  "pending",
		pricing:       pricing,
		emitEvent:     emit,
	}
}

func (m *MeterState) setModelOverrides(ov map[string]ModelCapabilities) {
	m.mu.Lock()
	m.modelOverrides = ov
	m.mu.Unlock()
}

func (m *MeterState) setContextWindow(contextWindow int) {
	if m == nil || contextWindow <= 0 {
		return
	}
	m.mu.Lock()
	m.contextWindow = int64(contextWindow)
	m.mu.Unlock()
}

// InvalidateContextTokens clears cached provider input-token count immediately after
// compaction or context_edit so FormatLine reflects the newly projected context size.
func (m *MeterState) InvalidateContextTokens() {
	if m == nil {
		return
	}
	m.mu.Lock()
	m.contextTokens = 0
	m.mu.Unlock()
}

// LastCachedTokens returns the most recently observed cached prefix token count
// (cache read + cache write tokens), strictly excluding uncached input tokens.
func (m *MeterState) LastCachedTokens() int64 {
	if m == nil {
		return 0
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lastCachedTokens + m.lastCacheWriteTokens
}

// RecordProviderUsage updates cost, context fill, and cache hit ratio and emits a
// structured cache_miss event if prompt-cache hit ratio drops abruptly mid-session.
func (m *MeterState) RecordProviderUsage(provider, model string, u ProviderUsage) float64 {
	m.mu.Lock()
	m.turn++
	m.lastActivity = time.Now().UTC()
	if u.InputTokens > 0 {
		m.contextTokens = u.InputTokens
		m.lastInputTokens = u.InputTokens
	}
	m.lastCachedTokens = u.CachedInputTokens
	m.lastCacheWriteTokens = u.CacheWriteInputTokens

	var usd float64
	if m.pricing != nil {
		est, _ := m.pricing.Estimate(provider, proxy.Usage{
			InputTokens:           u.InputTokens,
			CachedInputTokens:     u.CachedInputTokens,
			CacheWriteInputTokens: u.CacheWriteInputTokens,
			OutputTokens:          u.OutputTokens,
			Model:                 model,
		})
		usd = est
	} else {
		usd = estimateCatalogCostUSD(LookupModelCapabilities(model, m.modelOverrides), u)
	}
	m.totalCostUSD += usd

	prevCached := m.prevCachedReadTok
	curCached := u.CachedInputTokens
	turnNum := m.turn
	m.prevCachedReadTok = curCached
	emit := m.emitEvent
	sid := m.sessionID
	m.mu.Unlock()

	if prevCached >= 256 && curCached < prevCached/2 && emit != nil {
		emit(domain.Event{
			RunID:     sid,
			Type:      "cache_miss",
			Timestamp: time.Now().UTC(),
			Summary:   fmt.Sprintf("prompt cache hit dropped from %d to %d tokens on turn %d", prevCached, curCached, turnNum),
			Metadata: map[string]string{
				"turn":         fmt.Sprintf("%d", turnNum),
				"prev_cached":  fmt.Sprintf("%d", prevCached),
				"cur_cached":   fmt.Sprintf("%d", curCached),
				"input_tokens": fmt.Sprintf("%d", u.InputTokens),
				"provider":     provider,
				"model":        model,
			},
		})
	}
	return usd
}

// EmitReasoningDrop records a structured reasoning_drop observability event when a model
// switch strips foreign encrypted reasoning items.
func (m *MeterState) EmitReasoningDrop(fromProvider, toProvider, toModel string, dropped int) {
	if dropped <= 0 || m == nil || m.emitEvent == nil {
		return
	}
	m.emitEvent(domain.Event{
		RunID:     m.sessionID,
		Type:      "reasoning_drop",
		Timestamp: time.Now().UTC(),
		Summary:   fmt.Sprintf("stripped %d incompatible foreign reasoning block(s) for %s/%s", dropped, toProvider, toModel),
		Metadata: map[string]string{
			"dropped_blocks": fmt.Sprintf("%d", dropped),
			"from_provider":  fromProvider,
			"to_provider":    toProvider,
			"to_model":       toModel,
		},
	})
}

// EmitCompactionCost records a structured compaction_cost event when assisted or emergency
// overflow compaction compacts older history.
func (m *MeterState) EmitCompactionCost(res CompactionResult) {
	if !res.Applied || m == nil || m.emitEvent == nil {
		return
	}
	trigger := res.Trigger
	if trigger == "" {
		trigger = "threshold"
	}
	m.emitEvent(domain.Event{
		RunID:     m.sessionID,
		Type:      "compaction_cost",
		Timestamp: time.Now().UTC(),
		Summary:   fmt.Sprintf("compacted %d entries (%d -> %d est tokens, trigger=%s)", res.CompactedEntries, res.TokensBefore, res.TokensAfter, trigger),
		Metadata: map[string]string{
			"compacted_entries": fmt.Sprintf("%d", res.CompactedEntries),
			"tokens_before":     fmt.Sprintf("%d", res.TokensBefore),
			"tokens_after":      fmt.Sprintf("%d", res.TokensAfter),
			"trigger":           trigger,
		},
	})
}

// UpdateDiffStat sets the latest diff +A/-D line counts shown in the live meter.
func (m *MeterState) UpdateDiffStat(added, deleted int) {
	m.mu.Lock()
	m.diffAdded = max(added, 0)
	m.diffDeleted = max(deleted, 0)
	m.mu.Unlock()
}

// UpdateVerifyStatus sets the latest offline verification status shown in the live meter.
func (m *MeterState) UpdateVerifyStatus(status string) {
	trimmed := strings.TrimSpace(status)
	if trimmed == "" {
		return
	}
	m.mu.Lock()
	m.verifyStatus = trimmed
	m.mu.Unlock()
}

// FormatLine renders the single-line resource meter appended once per turn:
// [oap] turn N | ctx X/Y (Z% cached) | $cost | elapsed | diff +A/-D | verify: <status>
func (m *MeterState) FormatLine(fallbackCtxTokens int) string {
	m.mu.Lock()
	turn := m.turn
	ctxTok := m.contextTokens
	if ctxTok == 0 && fallbackCtxTokens > 0 {
		ctxTok = int64(fallbackCtxTokens)
	}
	ctxWin := m.contextWindow
	cachedPct := 0
	if m.lastInputTokens > 0 && m.lastCachedTokens > 0 {
		cachedPct = int((m.lastCachedTokens * 100) / m.lastInputTokens)
		if cachedPct > 100 {
			cachedPct = 100
		}
	}
	costUSD := m.totalCostUSD
	elapsed := time.Since(m.startedAt)
	if elapsed < 0 {
		elapsed = 0
	}
	added := m.diffAdded
	deleted := m.diffDeleted
	verify := m.verifyStatus
	m.mu.Unlock()

	return fmt.Sprintf("[oap] turn %d | ctx %d/%d (%d%% cached) | $%.4f | %s | diff +%d/-%d | verify: %s",
		turn, ctxTok, ctxWin, cachedPct, costUSD, formatShortDuration(elapsed), added, deleted, verify)
}

func formatShortDuration(d time.Duration) string {
	if d < time.Second {
		return fmt.Sprintf("%dms", d.Milliseconds())
	}
	if d < time.Minute {
		return fmt.Sprintf("%.1fs", d.Seconds())
	}
	mins := int(d / time.Minute)
	secs := int((d % time.Minute) / time.Second)
	return fmt.Sprintf("%dm%02ds", mins, secs)
}

// DiffStatFromPatch counts added and deleted lines in a unified diff patch without calling git.
func DiffStatFromPatch(patch []byte) (added, deleted int) {
	if len(patch) == 0 {
		return 0, 0
	}
	for _, ln := range strings.Split(string(patch), "\n") {
		if strings.HasPrefix(ln, "+++ ") || strings.HasPrefix(ln, "--- ") {
			continue
		}
		if strings.HasPrefix(ln, "+") {
			added++
		} else if strings.HasPrefix(ln, "-") {
			deleted++
		}
	}
	return added, deleted
}

// StartIdleKeepalive runs an optional bounded idle cache-warming hook when interval > 0.
func (m *MeterState) StartIdleKeepalive(interval time.Duration, hook func(context.Context) error) {
	if m == nil || interval <= 0 || hook == nil {
		return
	}
	ctx, cancel := context.WithCancel(context.Background())
	m.mu.Lock()
	if m.keepaliveStop != nil {
		m.keepaliveStop()
	}
	m.keepaliveStop = cancel
	m.mu.Unlock()

	m.keepaliveWG.Add(1)
	go func() {
		defer m.keepaliveWG.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				m.mu.Lock()
				idleFor := time.Since(m.lastActivity)
				m.mu.Unlock()
				if idleFor >= interval {
					_ = hook(ctx)
					m.mu.Lock()
					m.lastActivity = time.Now().UTC()
					m.mu.Unlock()
				}
			}
		}
	}()
}

// StopIdleKeepalive terminates any active idle cache-warming goroutine cleanly.
func (m *MeterState) StopIdleKeepalive() {
	if m == nil {
		return
	}
	m.mu.Lock()
	cancel := m.keepaliveStop
	m.keepaliveStop = nil
	m.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	m.keepaliveWG.Wait()
}
