// Package sandbox implements isolated agent workspace snapshots, diff verification,
// and pluggable compute runners (docker two-phase, direct, and external command plugins).
package sandbox

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

const (
	repoConfigFileName = ".oap.yaml"
	maxRepoConfigBytes = 256 << 10
)

// LoadRepoConfig loads the optional .oap.yaml file from repoDir if present.
// Returning (zero, false, nil) when absent preserves zero-config Craft Mode ergonomics.
func LoadRepoConfig(repoDir string, backstop *security.SecretBackstop) (domain.RepoConfig, bool, error) {
	if strings.TrimSpace(repoDir) == "" {
		return domain.RepoConfig{}, false, security.InvalidInputError("repository path must not be empty")
	}
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}

	cfgPath := filepath.Join(repoDir, repoConfigFileName)
	if _, err := os.Lstat(cfgPath); err != nil {
		if os.IsNotExist(err) {
			return domain.RepoConfig{}, false, nil
		}
		return domain.RepoConfig{}, false, security.InvalidInputError("cannot inspect .oap.yaml")
	}

	if err := security.VerifyPathWithinRoot(repoDir, repoConfigFileName); err != nil {
		return domain.RepoConfig{}, false, err
	}

	f, err := os.Open(cfgPath) //nolint:gosec // verified within repoDir via VerifyPathWithinRoot (2026-12-09)
	if err != nil {
		return domain.RepoConfig{}, false, security.InvalidInputError("cannot open .oap.yaml")
	}
	defer func() { _ = f.Close() }()

	raw, err := io.ReadAll(io.LimitReader(f, maxRepoConfigBytes+1))
	if err != nil {
		return domain.RepoConfig{}, false, security.InvalidInputError("cannot read .oap.yaml")
	}
	cfg, err := ParseRepoConfig(raw, backstop)
	if err != nil {
		return domain.RepoConfig{}, false, err
	}
	return cfg, true, nil
}

// ParseRepoConfig validates raw .oap.yaml bytes with SecretBackstop and strict unknown-field rejection.
func ParseRepoConfig(raw []byte, backstop *security.SecretBackstop) (domain.RepoConfig, error) {
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}
	if len(raw) > maxRepoConfigBytes {
		return domain.RepoConfig{}, security.InvalidInputError(".oap.yaml exceeds size limit")
	}
	if err := backstop.Check(raw); err != nil {
		return domain.RepoConfig{}, err
	}
	var cfg domain.RepoConfig
	if len(bytes.TrimSpace(raw)) == 0 {
		return cfg, nil
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&cfg); err != nil && !errors.Is(err, io.EOF) {
		return domain.RepoConfig{}, security.InvalidInputError("invalid .oap.yaml syntax or unknown field")
	}
	if err := cfg.Validate(); err != nil {
		return domain.RepoConfig{}, security.InvalidInputError("invalid .oap.yaml configuration")
	}
	return cfg, nil
}
