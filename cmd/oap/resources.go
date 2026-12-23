package main

import (
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

type resourceCeilingFlags struct {
	maxMemoryMB      int
	maxCPUs          float64
	maxVerifyTimeout time.Duration
}

func bindResourceCeilingFlags(cmd *cobra.Command, f *resourceCeilingFlags) {
	cmd.Flags().IntVar(&f.maxMemoryMB, "max-memory-mb", 0, "host ceiling for sandbox container memory in MB (monotonically composed with OAP_MAX_MEMORY_MB; 0 = unset)")
	cmd.Flags().Float64Var(&f.maxCPUs, "max-cpus", 0, "host ceiling for sandbox container CPUs (monotonically composed with OAP_MAX_CPUS; 0 = unset)")
	cmd.Flags().DurationVar(&f.maxVerifyTimeout, "max-verify-timeout", 0, "host ceiling for sandbox verify timeout (monotonically composed with OAP_MAX_VERIFY_TIMEOUT; 0 = unset)")
}

func hasAnyResourceCeilingFlags(cmd *cobra.Command) bool {
	if cmd == nil {
		return false
	}
	return cmd.Flags().Changed("max-memory-mb") ||
		cmd.Flags().Changed("max-cpus") ||
		cmd.Flags().Changed("max-verify-timeout")
}

// resolveResourceCeilings validates both host environment ceilings (OAP_MAX_*) and
// CLI flags (--max-*), composing them monotonically via TightenSandboxResourceCaps so
// CLI flags can tighten (never weaken or bypass) mandatory host environment ceilings.
func resolveResourceCeilings(_ *cobra.Command, f resourceCeilingFlags) (domain.SandboxResourceCaps, error) {
	flagCaps := domain.SandboxResourceCaps{
		MemoryMB:      f.maxMemoryMB,
		CPUs:          f.maxCPUs,
		VerifyTimeout: f.maxVerifyTimeout,
	}
	if err := flagCaps.Validate(); err != nil {
		return domain.SandboxResourceCaps{}, security.InvalidInputError("invalid sandbox resource ceiling flags")
	}

	var envCaps domain.SandboxResourceCaps
	if raw := strings.TrimSpace(os.Getenv("OAP_MAX_MEMORY_MB")); raw != "" {
		v, err := strconv.Atoi(raw)
		if err != nil {
			return domain.SandboxResourceCaps{}, security.InvalidInputError("OAP_MAX_MEMORY_MB must be an integer")
		}
		envCaps.MemoryMB = v
	}
	if raw := strings.TrimSpace(os.Getenv("OAP_MAX_CPUS")); raw != "" {
		v, err := strconv.ParseFloat(raw, 64)
		if err != nil {
			return domain.SandboxResourceCaps{}, security.InvalidInputError("OAP_MAX_CPUS must be a number")
		}
		envCaps.CPUs = v
	}
	if raw, ok := os.LookupEnv("OAP_MAX_VERIFY_TIMEOUT"); ok && strings.TrimSpace(raw) != "" {
		d, err := domain.ParseVerifyTimeout(raw)
		if err != nil {
			return domain.SandboxResourceCaps{}, security.InvalidInputError("OAP_MAX_VERIFY_TIMEOUT must be a valid positive duration")
		}
		envCaps.VerifyTimeout = d
	}

	effective, err := domain.TightenSandboxResourceCaps(envCaps, flagCaps)
	if err != nil {
		return domain.SandboxResourceCaps{}, security.InvalidInputError("invalid sandbox resource ceilings")
	}
	return effective, nil
}
