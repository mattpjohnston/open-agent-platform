package sandbox

import (
	"context"
	"io"
	"regexp"
	"sort"
	"strings"
	"sync"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

var validSandboxIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// SandboxSpec configures isolated workspace and compute setup for a single run.
type SandboxSpec struct {
	RunID            string
	RepoDir          string
	RepoConfig       domain.RepoConfig
	ProxySocketPath  string
	ShimBinaryPath   string
	PlaceholderToken string
	WorkRoot         string
	Backstop         *security.SecretBackstop
	Canary           *security.Canary
}

// PreparedEnv holds Phase-1 compute artifacts ready for offline Phase-2 Start.
type PreparedEnv struct {
	RunID            string
	Runner           string
	Image            string
	EphemeralImage   bool
	RepoDir          string
	WorkRoot         string
	ProxySocketPath  string
	ShimBinaryPath   string
	PlaceholderToken string
	SetupDir         string
	Backstop         *security.SecretBackstop
	Canary           *security.Canary
	Meta             map[string]string
}

// Instance tracks a live started sandbox session.
type Instance struct {
	RunID          string
	Runner         string
	ContainerID    string
	WorkDir        string
	StagedShimPath string
	Workspace      *Snapshot
	Prepared       *PreparedEnv
	Backstop       *security.SecretBackstop
	Canary         *security.Canary
	Meta           map[string]string
}

// ExecRequest specifies one command execution inside a started sandbox Instance.
type ExecRequest struct {
	Argv   []string
	Env    []string
	Dir    string
	Stdin  io.Reader
	Stdout io.Writer
	Stderr io.Writer
}

// Runner isolates build preparation, offline execution, diff extraction, and teardown
// across pluggable compute backends (docker, direct, command plugin).
type Runner interface {
	Name() string
	Prepare(ctx context.Context, spec SandboxSpec) (*PreparedEnv, error)
	Start(ctx context.Context, env *PreparedEnv) (*Instance, error)
	Exec(ctx context.Context, inst *Instance, req ExecRequest) (int, error)
	ExtractDiff(ctx context.Context, inst *Instance) ([]byte, error)
	Destroy(ctx context.Context, inst *Instance) error
}

// Registry stores named Runner implementations.
type Registry struct {
	mu      sync.RWMutex
	runners map[string]Runner
}

// NewRegistry constructs an empty Runner Registry.
func NewRegistry() *Registry {
	return &Registry{
		runners: make(map[string]Runner),
	}
}

// Register validates and adds r to the registry.
func (r *Registry) Register(runner Runner) error {
	if runner == nil {
		return security.InvalidInputError("cannot register nil sandbox runner")
	}
	name := strings.TrimSpace(runner.Name())
	if !validSandboxIDRe.MatchString(name) {
		return security.InvalidInputError("invalid sandbox runner name")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if _, exists := r.runners[name]; exists {
		return security.InvalidInputError("duplicate sandbox runner name")
	}
	r.runners[name] = runner
	return nil
}

// Get looks up a registered Runner by name.
func (r *Registry) Get(name string) (Runner, bool) {
	if r == nil {
		return nil, false
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	runner, ok := r.runners[name]
	return runner, ok
}

// Names returns registered Runner names in sorted order.
func (r *Registry) Names() []string {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]string, 0, len(r.runners))
	for k := range r.runners {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func validateSandboxID(id string) error {
	if !validSandboxIDRe.MatchString(id) || strings.Contains(id, "..") {
		return security.InvalidInputError("invalid sandbox run id")
	}
	return nil
}
