package sandbox

import (
	"context"
	"io"
	"strings"
	"sync"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

// SandboxSpec configures isolated workspace and compute setup for a single run.
type SandboxSpec struct {
	RunID            string
	RepoDir          string
	BaseRef          string
	RepoConfig       domain.RepoConfig
	ResourceCeilings domain.SandboxResourceCaps
	ProxySocketPath  string
	ShimBinaryPath   string
	PlaceholderToken string
	NoProxy          bool
	Patch            []byte
	StripGit         bool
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
	BaseRef          string
	WorkRoot         string
	ResourceCaps     domain.SandboxResourceCaps
	ProxySocketPath  string
	ShimBinaryPath   string
	PlaceholderToken string
	NoProxy          bool
	Patch            []byte
	StripGit         bool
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
	if _, err := domain.NewRunID(name); err != nil {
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

func validateSandboxID(id string) error {
	if _, err := domain.NewRunID(id); err != nil {
		return security.InvalidInputError("invalid sandbox run id")
	}
	return nil
}

func resolveEffectiveSandboxCaps(runnerCeilings, specCeilings domain.SandboxResourceCaps, repoCfg domain.RepoConfig) (domain.SandboxResourceCaps, error) {
	repoCaps, err := repoCfg.ResourceCaps()
	if err != nil {
		return domain.SandboxResourceCaps{}, security.InvalidInputError("invalid repo sandbox resource caps")
	}
	hostCeilings, err := domain.TightenSandboxResourceCaps(runnerCeilings, specCeilings)
	if err != nil {
		return domain.SandboxResourceCaps{}, security.InvalidInputError("invalid host sandbox resource ceilings")
	}
	effective, err := domain.TightenSandboxResourceCaps(hostCeilings, repoCaps)
	if err != nil {
		return domain.SandboxResourceCaps{}, security.InvalidInputError("invalid sandbox resource caps")
	}
	return effective, nil
}
