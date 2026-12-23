// Package proxy implements the host-side credential-isolating UDS inference proxy,
// provider registry, declarative YAML providers, external auth-signer plugins,
// unattended chore circuit breakers, and the container-side oap shim.
package proxy

import (
	"context"
	"net/http"
	"regexp"
	"sort"
	"sync"

	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

var validProviderNameRe = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)

// Usage records token, model, and estimated spend metrics extracted from an upstream response.
// InputTokens is total input tokens (including any CachedInputTokens cache-read and
// CacheWriteInputTokens cache-creation subsets).
type Usage struct {
	InputTokens           int64
	CachedInputTokens     int64
	CacheWriteInputTokens int64
	OutputTokens          int64
	EstimatedUSD          float64
	Model                 string
}

// Provider defines a pluggable upstream model backend contract.
type Provider interface {
	Name() string
	AllowedPath(method, path string) bool
	Rewrite(ctx context.Context, req *http.Request) error
	ParseUsage(body []byte) (Usage, error)
}

type secretBearer interface {
	SecretValues() []string
}

type authHeaderProvider interface {
	AuthHeader() string
}

// Registry stores named inference providers safely for concurrent proxy lookups.
type Registry struct {
	mu        sync.RWMutex
	providers map[string]Provider
}

// NewRegistry creates an empty provider registry.
func NewRegistry() *Registry {
	return &Registry{
		providers: make(map[string]Provider),
	}
}

// Register validates and inserts p into the registry, rejecting duplicate or malformed names.
func (r *Registry) Register(p Provider) error {
	if r == nil || p == nil {
		return security.InvalidInputError("provider must not be nil")
	}
	name := p.Name()
	if !validProviderNameRe.MatchString(name) {
		return security.InvalidInputError("invalid provider name")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.providers[name]; exists {
		return security.InvalidInputError("duplicate provider name")
	}
	r.providers[name] = p
	return nil
}

// Get returns the named provider if registered.
func (r *Registry) Get(name string) (Provider, bool) {
	if r == nil {
		return nil, false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	p, ok := r.providers[name]
	return p, ok
}

// Names returns all registered provider names sorted alphabetically.
func (r *Registry) Names() []string {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	names := make([]string, 0, len(r.providers))
	for k := range r.providers {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}
