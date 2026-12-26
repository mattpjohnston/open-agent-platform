// Package craft implements persistent tree-structured multi-turn Craft sessions,
// zero-config repository detection, offline verify-and-repair loops, deterministic
// exit-2 lifecycle hooks, curated /handoff, and bounded cross-family review loops.
package craft

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/harness"
	"github.com/mattpjohnston/open-agent-platform/internal/nativeagent"
	"github.com/mattpjohnston/open-agent-platform/internal/proxy"
	"github.com/mattpjohnston/open-agent-platform/internal/sandbox"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

// RepoDetection captures zero-config repository discovery results for oap craft.
type RepoDetection struct {
	RepoRoot      string
	BaseCommit    string
	RepoConfig    domain.RepoConfig
	HasRepoConfig bool
	VerifyCommand string
}

func isolatedGitOutput(ctx context.Context, args ...string) (string, error) {
	full := append([]string{"-c", "core.fsmonitor=false"}, args...)
	cmd := exec.CommandContext(ctx, "git", full...) //nolint:gosec // isolated host git metadata read (2026-12-23)
	cmd.Env = []string{
		"PATH=" + os.Getenv("PATH"),
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_TERMINAL_PROMPT=0",
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		return "", err
	}
	return strings.TrimSpace(stdout.String()), nil
}

// DetectRepo locates the enclosing git repository root and HEAD commit from startDir,
// enforces the fail-closed .mcp.json ban, loads optional .oap.yaml (0 lines required),
// and auto-detects a default verify command when none is configured.
func DetectRepo(ctx context.Context, startDir string, backstop *security.SecretBackstop) (RepoDetection, error) {
	if strings.TrimSpace(startDir) == "" {
		startDir = "."
	}
	absStart, err := filepath.Abs(startDir)
	if err != nil {
		return RepoDetection{}, security.InvalidInputError("cannot resolve repository directory")
	}
	info, err := os.Stat(absStart)
	if err != nil || !info.IsDir() {
		return RepoDetection{}, security.InvalidInputError("repository directory does not exist")
	}

	repoRoot, err := isolatedGitOutput(ctx, "-C", absStart, "rev-parse", "--show-toplevel")
	if err != nil || repoRoot == "" {
		return RepoDetection{}, security.InvalidInputError("target directory is not inside a git repository")
	}
	baseCommit, err := isolatedGitOutput(ctx, "-C", repoRoot, "rev-parse", "--verify", "HEAD^{commit}")
	if err != nil || baseCommit == "" {
		return RepoDetection{}, security.InvalidInputError("git repository must have at least one commit")
	}
	if err := proxy.CheckRepoMCPBlocked(repoRoot); err != nil {
		return RepoDetection{}, err
	}
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}
	repoCfg, hasCfg, err := sandbox.LoadRepoConfig(repoRoot, backstop)
	if err != nil {
		return RepoDetection{}, err
	}
	verifyCmd := strings.TrimSpace(repoCfg.Verify)
	if verifyCmd == "" {
		verifyCmd = DetectDefaultVerifyCommand(repoRoot)
	}
	return RepoDetection{
		RepoRoot:      repoRoot,
		BaseCommit:    baseCommit,
		RepoConfig:    repoCfg,
		HasRepoConfig: hasCfg,
		VerifyCommand: verifyCmd,
	}, nil
}

// DetectDefaultVerifyCommand auto-detects a repository's standard fast verification command
// with zero required .oap.yaml configuration.
func DetectDefaultVerifyCommand(repoRoot string) string {
	isExecFile := func(rel string) bool {
		info, err := os.Lstat(filepath.Join(repoRoot, filepath.FromSlash(rel)))
		return err == nil && info.Mode().IsRegular() && info.Mode()&0o111 != 0
	}
	isRegFile := func(rel string) bool {
		info, err := os.Lstat(filepath.Join(repoRoot, filepath.FromSlash(rel)))
		return err == nil && info.Mode().IsRegular()
	}

	switch {
	case isExecFile("scripts/test-fast"):
		return "./scripts/test-fast"
	case isExecFile("scripts/check"):
		return "./scripts/check"
	case isRegFile("go.mod"):
		return "go test ./..."
	case isRegFile("Cargo.toml"):
		return "cargo test"
	case isRegFile("package.json"):
		return "pnpm test"
	case isRegFile("pyproject.toml"), isRegFile("pytest.ini"), isRegFile("setup.cfg"):
		return "pytest"
	default:
		return ""
	}
}

// DefaultRegistry returns a CraftRegistry pre-populated with Tier-1 BYO adapters
// plus the Go-native Host-Brain / Sandbox-Hands reference harness (--harness native).
func DefaultRegistry(st store.Store) *harness.CraftRegistry {
	return DefaultRegistryWithNativeConfig(st, nativeagent.Config{})
}

// DefaultRegistryWithNativeConfig returns a CraftRegistry configured with explicit native harness options.
func DefaultRegistryWithNativeConfig(st store.Store, nativeCfg nativeagent.Config) *harness.CraftRegistry {
	reg := harness.DefaultCraftRegistry()
	nativeCfg.Store = st
	_ = reg.Register(nativeagent.NewCraftHarness(nativeCfg))
	return reg
}

// ResolveHarness resolves an explicit harness name or "auto" via reg.AutoDetect.
func ResolveHarness(ctx context.Context, requested string, reg *harness.CraftRegistry) (harness.CraftHarness, error) {
	if reg == nil {
		reg = DefaultRegistry(nil)
	}
	name := strings.ToLower(strings.TrimSpace(requested))
	if name == "" || name == "auto" {
		h, _, ok := reg.AutoDetect(ctx)
		if !ok {
			return nil, security.InvalidInputError("no supported craft harness detected on host")
		}
		return h, nil
	}
	if !domain.ValidCraftHarnessName(name) {
		return nil, security.InvalidInputError("unsupported craft harness name")
	}
	h, ok := reg.Get(name)
	if !ok {
		return nil, security.InvalidInputError("craft harness is not registered")
	}
	return h, nil
}
