package nativeagent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"sync"
	"time"
)

const defaultCacheFanoutWarmTTL = 270 * time.Second // 4m30s (< Anthropic 5m ephemeral cache TTL)

type fanoutEntry struct {
	leaderActive bool
	warmUntil    time.Time
	ready        chan struct{}
}

// PromptCacheFanout coordinates single-flight prompt-cache head writes across concurrent
// sessions, subagents, or benchmark arms sharing the same (provider, model, baseURL, static prefix).
// The first caller becomes the leader and warms the upstream cache; siblings wait until the
// leader observes its first upstream response chunk, then fan out concurrently against the warm cache.
type PromptCacheFanout struct {
	mu      sync.Mutex
	warmTTL time.Duration
	nowFn   func() time.Time
	entries map[string]*fanoutEntry
}

// NewPromptCacheFanout constructs a host-level single-flight prompt-cache fanout coordinator.
func NewPromptCacheFanout(warmTTL time.Duration) *PromptCacheFanout {
	if warmTTL <= 0 {
		warmTTL = defaultCacheFanoutWarmTTL
	}
	return &PromptCacheFanout{
		warmTTL: warmTTL,
		nowFn:   time.Now,
		entries: make(map[string]*fanoutEntry),
	}
}

var (
	defaultFanoutOnce sync.Once
	defaultFanoutInst *PromptCacheFanout
)

// DefaultPromptCacheFanout returns the shared process-wide PromptCacheFanout coordinator.
func DefaultPromptCacheFanout() *PromptCacheFanout {
	defaultFanoutOnce.Do(func() {
		defaultFanoutInst = NewPromptCacheFanout(defaultCacheFanoutWarmTTL)
	})
	return defaultFanoutInst
}

// BuildCacheFanoutKey hashes the static prefix components that determine upstream cache identity.
func BuildCacheFanoutKey(provider, model, baseURL, systemPrompt, reasoningEffort string, tools []ToolDef) string {
	h := sha256.New()
	_, _ = h.Write([]byte(strings.ToLower(strings.TrimSpace(provider))))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(strings.ToLower(strings.TrimSpace(model))))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(strings.TrimRight(strings.TrimSpace(baseURL), "/")))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(systemPrompt))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(strings.ToLower(strings.TrimSpace(reasoningEffort))))
	for _, td := range tools {
		_, _ = h.Write([]byte{0})
		_, _ = h.Write([]byte(td.Name))
	}
	return hex.EncodeToString(h.Sum(nil))
}

// CacheFanoutLease tracks whether the caller holds leader warming responsibility for key.
type CacheFanoutLease struct {
	coord    *PromptCacheFanout
	key      string
	entry    *fanoutEntry
	isLeader bool
	settled  bool
	mu       sync.Mutex
}

// IsLeader reports whether this caller is responsible for performing the initial cache-warming write.
func (l *CacheFanoutLease) IsLeader() bool {
	if l == nil {
		return false
	}
	return l.isLeader
}

// MarkWarmed marks the key warm and releases all waiting siblings immediately.
func (l *CacheFanoutLease) MarkWarmed() {
	if l == nil || !l.isLeader || l.coord == nil {
		return
	}
	l.mu.Lock()
	if l.settled {
		l.mu.Unlock()
		return
	}
	l.settled = true
	l.mu.Unlock()

	l.coord.mu.Lock()
	if l.coord.entries[l.key] == l.entry {
		l.entry.leaderActive = false
		l.entry.warmUntil = l.coord.nowFn().Add(l.coord.warmTTL)
		close(l.entry.ready)
	}
	l.coord.mu.Unlock()
}

// ReleaseFailed releases leadership without marking the key warm so the next waiting sibling
// can take over the cache-warming head write cleanly.
func (l *CacheFanoutLease) ReleaseFailed() {
	if l == nil || !l.isLeader || l.coord == nil {
		return
	}
	l.mu.Lock()
	if l.settled {
		l.mu.Unlock()
		return
	}
	l.settled = true
	l.mu.Unlock()

	l.coord.mu.Lock()
	if l.coord.entries[l.key] == l.entry {
		l.entry.leaderActive = false
		delete(l.coord.entries, l.key)
		close(l.entry.ready)
	}
	l.coord.mu.Unlock()
}

// Acquire either grants immediate leadership for a cold key, returns an immediate warm lease,
// or waits until the active leader warms the cache (or fails and hands off leadership).
func (f *PromptCacheFanout) Acquire(ctx context.Context, key string) (*CacheFanoutLease, error) {
	if f == nil || strings.TrimSpace(key) == "" {
		return &CacheFanoutLease{}, nil
	}
	for {
		f.mu.Lock()
		now := f.nowFn()
		// Sweep expired non-active keys so long-lived server/worker processes stay bounded.
		if len(f.entries) > 64 {
			for k, ent := range f.entries {
				if k != key && !ent.leaderActive && !now.Before(ent.warmUntil) {
					delete(f.entries, k)
				}
			}
		}
		e, ok := f.entries[key]
		if ok && !e.leaderActive && now.Before(e.warmUntil) {
			f.mu.Unlock()
			return &CacheFanoutLease{coord: f, key: key, entry: e, isLeader: false}, nil
		}
		if !ok || (!e.leaderActive && !now.Before(e.warmUntil)) {
			ne := &fanoutEntry{
				leaderActive: true,
				ready:        make(chan struct{}),
			}
			f.entries[key] = ne
			f.mu.Unlock()
			return &CacheFanoutLease{coord: f, key: key, entry: ne, isLeader: true}, nil
		}
		waitCh := e.ready
		f.mu.Unlock()

		select {
		case <-waitCh:
			// Re-check whether leader warmed the key or failed (requiring a new leader election).
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
}
