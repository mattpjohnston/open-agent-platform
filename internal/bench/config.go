package bench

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

const maxVariantsFileBytes = 1 << 20

type variantsFileDoc struct {
	Variants []domain.BenchVariant `yaml:"variants" json:"variants"`
}

// LoadVariantsFile loads and strictly validates A/B replay variants from a host YAML or JSON file.
func LoadVariantsFile(path string, backstop *security.SecretBackstop) ([]domain.BenchVariant, error) {
	trimmed := strings.TrimSpace(path)
	if trimmed == "" {
		return nil, security.InvalidInputError("variants config path must not be empty")
	}
	absPath, err := filepath.Abs(trimmed)
	if err != nil {
		return nil, security.InvalidInputError("cannot resolve variants config path")
	}
	if err := security.VerifyPathWithinRoot(filepath.Dir(absPath), filepath.Base(absPath)); err != nil {
		return nil, err
	}
	f, err := os.Open(absPath) //nolint:gosec // symlink-verified host variants config file (2026-12-15)
	if err != nil {
		return nil, security.InvalidInputError("cannot open variants config file")
	}
	defer func() { _ = f.Close() }()

	raw, err := io.ReadAll(io.LimitReader(f, maxVariantsFileBytes+1))
	if err != nil {
		return nil, security.InvalidInputError("cannot read variants config file")
	}
	if len(raw) > maxVariantsFileBytes {
		return nil, security.InvalidInputError("variants config file exceeds size limit")
	}
	if backstop == nil {
		backstop = security.NewSecretBackstop()
	}
	if err := backstop.Check(raw); err != nil {
		return nil, err
	}

	var doc variantsFileDoc
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&doc); err != nil && !errors.Is(err, io.EOF) {
		return nil, security.InvalidInputError("invalid variants config syntax or unknown field")
	}
	if len(doc.Variants) == 0 {
		return nil, security.InvalidInputError("variants config must define at least one variant")
	}
	if err := validateVariants(doc.Variants, backstop); err != nil {
		return nil, err
	}
	return doc.Variants, nil
}

func validateVariants(variants []domain.BenchVariant, backstop *security.SecretBackstop) error {
	if len(variants) == 0 {
		return security.InvalidInputError("at least one bench variant is required")
	}
	seen := make(map[string]struct{}, len(variants))
	for _, v := range variants {
		if err := v.Validate(); err != nil {
			return security.InvalidInputError("invalid bench variant configuration")
		}
		if _, dup := seen[v.Name]; dup {
			return security.InvalidInputError("duplicate bench variant name")
		}
		seen[v.Name] = struct{}{}

		if backstop != nil {
			for _, field := range []string{v.Name, v.Harness, v.Profile, v.Provider, v.Model, v.ConfigPath, v.RepoPatch} {
				if field == "" {
					continue
				}
				if err := backstop.Check([]byte(field)); err != nil {
					return err
				}
			}
			for _, arg := range v.Command {
				if err := backstop.Check([]byte(arg)); err != nil {
					return err
				}
			}
			for k, val := range v.Env {
				if err := backstop.Check([]byte(k + "=" + val)); err != nil {
					return err
				}
			}
		}
	}
	return nil
}
