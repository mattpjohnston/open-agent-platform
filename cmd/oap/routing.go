package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/spf13/cobra"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/proxy"
	"github.com/mattpjohnston/open-agent-platform/internal/routing"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

type routingCheckOptions struct {
	role           string
	mode           string
	trustMode      string
	excludeFamily  string
	harnessName    string
	model          string
	choiceID       string
	configPath     string
	stateDir       string
	paceBin        string
	paceFixtureDir string
	paceNow        int64
}

type routingCheckRoleReport struct {
	Role     string                  `json:"role"`
	OK       bool                    `json:"ok"`
	Error    string                  `json:"error,omitempty"`
	Decision *domain.RoutingDecision `json:"decision,omitempty"`
}

type routingCheckOutput struct {
	PolicySource string                       `json:"policy_source"`
	Mode         domain.RunMode               `json:"mode"`
	TrustMode    domain.CraftTrustMode        `json:"trust_mode,omitempty"`
	Pace         domain.PaceAllowanceSnapshot `json:"pace"`
	ActiveClaims []domain.RoutingClaim        `json:"active_claims"`
	Decision     *domain.RoutingDecision      `json:"decision,omitempty"`
	Roles        []routingCheckRoleReport     `json:"roles"`
}

func loadRoutingPolicyForCLI(configPath string) (domain.RoleRoutingPolicy, map[string]bool, string, error) {
	cfgPath := strings.TrimSpace(configPath)
	if cfgPath == "" {
		return domain.DefaultRoleRoutingPolicy(), nil, "default", nil
	}
	cfg, err := proxy.LoadConfig(cfgPath)
	if err != nil {
		return domain.RoleRoutingPolicy{}, nil, "", err
	}
	var providers map[string]bool
	if len(cfg.Providers) > 0 {
		providers = make(map[string]bool, len(cfg.Providers))
		for name := range cfg.Providers {
			providers[strings.ToLower(strings.TrimSpace(name))] = true
		}
	}
	if cfg.Routing != nil && !cfg.Routing.IsEmpty() {
		pol := cfg.Routing.Clone()
		if len(pol.Roles) == 0 {
			pol.Roles = domain.DefaultRoleRoutingPolicy().Roles
		}
		return pol, providers, "config", nil
	}
	return domain.DefaultRoleRoutingPolicy(), providers, "default", nil
}

func newRoutingCmd(rootOpts *rootOptions) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "routing",
		Short: "Inspect role routing policy, Pace allowance readings, and selection outcomes",
	}
	cmd.AddCommand(newRoutingCheckCmd(rootOpts))
	return cmd
}

func newRoutingCheckCmd(rootOpts *rootOptions) *cobra.Command {
	var opts routingCheckOptions
	cmd := &cobra.Command{
		Use:   "check",
		Short: "Evaluate ordered role routing without launching a run or acquiring claims",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runRoutingCheckCmd(cmd, rootOpts, opts)
		},
	}

	cmd.Flags().StringVar(&opts.role, "role", "", "specific role to evaluate (default: all configured roles)")
	cmd.Flags().StringVar(&opts.mode, "mode", "craft", "execution mode to simulate (craft|chore)")
	cmd.Flags().StringVar(&opts.trustMode, "trust-mode", "", "optional trust mode filter (native-local|vault-sandbox)")
	cmd.Flags().StringVar(&opts.excludeFamily, "exclude-family", "", "optional model family to exclude (e.g. author family for cross-family review)")
	cmd.Flags().StringVar(&opts.harnessName, "harness", "", "optional manual harness override")
	cmd.Flags().StringVar(&opts.model, "model", "", "optional manual model override")
	cmd.Flags().StringVar(&opts.choiceID, "choice", "", "optional manual choice ID override")
	cmd.Flags().StringVar(&opts.configPath, "config", "", "path to host oap.yaml configuration")
	cmd.Flags().StringVar(&opts.stateDir, "state-dir", defaultStateDir(), "optional host SQLite state directory to inspect active claims read-only")
	cmd.Flags().StringVar(&opts.paceBin, "pace-bin", "pace", "optional pace binary name or path")
	cmd.Flags().StringVar(&opts.paceFixtureDir, "pace-fixture-dir", "", "optional synthetic Pace fixture directory for deterministic checks")
	cmd.Flags().Int64Var(&opts.paceNow, "pace-now", 0, "optional deterministic UNIX timestamp passed with --pace-fixture-dir")

	return cmd
}

func runRoutingCheckCmd(cmd *cobra.Command, rootOpts *rootOptions, opts routingCheckOptions) error {
	mode := domain.RunMode(strings.ToLower(strings.TrimSpace(opts.mode)))
	if !mode.Valid() {
		return security.InvalidInputError("routing check --mode must be craft or chore")
	}

	var trustMode domain.CraftTrustMode
	if strings.TrimSpace(opts.trustMode) != "" {
		parsed, err := domain.ParseCraftTrustMode(opts.trustMode)
		if err != nil {
			return security.InvalidInputError("routing check --trust-mode must be native-local or vault-sandbox")
		}
		trustMode = parsed
	}

	var excludedFamily domain.ModelFamily
	if opts.excludeFamily != "" {
		parsedExcl, perr := domain.ParseModelFamily(opts.excludeFamily)
		if perr != nil {
			return security.InvalidInputError("invalid --exclude-family value")
		}
		excludedFamily = parsedExcl
	}

	policy, configuredProviders, policySource, err := loadRoutingPolicyForCLI(opts.configPath)
	if err != nil {
		return err
	}

	backstop := security.NewSecretBackstop()
	paceReader := routing.NewPaceReader(policy.EffectivePaceMaxAge(), backstop)
	if strings.TrimSpace(opts.paceBin) != "" {
		paceReader.Binary = strings.TrimSpace(opts.paceBin)
	}
	if strings.TrimSpace(opts.paceFixtureDir) != "" {
		paceReader.FixtureDir = strings.TrimSpace(opts.paceFixtureDir)
		if cmd.Flags().Changed("pace-now") {
			ts := opts.paceNow
			paceReader.FixedNow = &ts
		}
	}

	var (
		st           store.Store
		activeClaims = []domain.RoutingClaim{}
	)
	if strings.TrimSpace(opts.stateDir) != "" {
		if absState, aerr := filepath.Abs(opts.stateDir); aerr == nil {
			if _, serr := os.Stat(filepath.Join(absState, "oap.db")); serr == nil {
				roStore, oerr := store.OpenSQLiteReadOnly(absState, backstop)
				if oerr == nil {
					defer func() { _ = roStore.Close() }()
					st = roStore
				}
			}
		}
	}

	avail := routing.NewAvailabilityChecker(configuredProviders, nil)
	router, err := routing.NewRouter(policy, st, paceReader, avail)
	if err != nil {
		return err
	}

	paceSnap := router.ReadPace(cmd.Context())
	if st != nil {
		if claims, cerr := st.ListActiveRoutingClaims(cmd.Context(), paceSnap.CheckedAt); cerr == nil && claims != nil {
			activeClaims = claims
		}
	}

	roleNames := make([]string, 0, len(policy.Roles))
	singleRole := strings.TrimSpace(opts.role)
	if singleRole != "" {
		rn, rerr := domain.NewRoleName(singleRole)
		if rerr != nil {
			return security.InvalidInputError("invalid routing role name")
		}
		roleNames = append(roleNames, rn.String())
	} else {
		for name := range policy.Roles {
			roleNames = append(roleNames, name)
		}
		sort.Strings(roleNames)
	}

	out := routingCheckOutput{
		PolicySource: policySource,
		Mode:         mode,
		TrustMode:    trustMode,
		Pace:         paceSnap,
		ActiveClaims: activeClaims,
		Roles:        make([]routingCheckRoleReport, 0, len(roleNames)),
	}

	var firstErr error
	for _, rname := range roleNames {
		dec, rerr := router.Resolve(cmd.Context(), routing.ResolveRequest{
			Role:           rname,
			Mode:           mode,
			TrustMode:      trustMode,
			ExcludeFamily:  excludedFamily,
			ManualChoiceID: opts.choiceID,
			ManualHarness:  opts.harnessName,
			ManualModel:    opts.model,
			DryRun:         true,
			PaceSnapshot:   &paceSnap,
		})
		decCopy := dec
		rep := routingCheckRoleReport{
			Role: rname,
			OK:   rerr == nil,
		}
		if rerr != nil {
			rep.Error = rerr.Error()
			if len(decCopy.Skipped) > 0 {
				rep.Decision = &decCopy
			}
			if firstErr == nil {
				firstErr = rerr
			}
		} else {
			rep.Decision = &decCopy
			if singleRole != "" {
				out.Decision = &decCopy
			}
		}
		out.Roles = append(out.Roles, rep)
	}

	if rootOpts.jsonOutput {
		if werr := writeJSON(cmd.OutOrStdout(), out); werr != nil {
			return werr
		}
		if singleRole != "" && firstErr != nil {
			return exitError{code: 1}
		}
		return nil
	}

	paceState := "unavailable"
	if paceSnap.Available {
		paceState = fmt.Sprintf("available (%d providers)", len(paceSnap.Providers))
	} else if paceSnap.Reason != "" {
		paceState = paceSnap.Reason
	}
	_, _ = fmt.Fprintf(cmd.OutOrStdout(), "routing check (policy=%s mode=%s pace=%s active_claims=%d)\n",
		policySource, mode, paceState, len(activeClaims))
	for _, rep := range out.Roles {
		if rep.OK && rep.Decision != nil {
			sel := rep.Decision.Selected
			notePart := ""
			if rep.Decision.Note != "" {
				notePart = " note=" + rep.Decision.Note
			}
			if rep.Decision.ManualOverride {
				notePart += " manual_override=true"
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  %-10s selected=%s harness=%s family=%s pace=%s%s\n",
				rep.Role, sel.ID, sel.Harness, sel.EffectiveModelFamily(), rep.Decision.PaceStatus, notePart)
		} else {
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  %-10s error=%s\n", rep.Role, rep.Error)
		}
		if rep.Decision != nil {
			for _, sk := range rep.Decision.Skipped {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "             skipped=%s (%s/%s): %s\n",
					sk.ChoiceID, sk.Harness, sk.ModelFamily, sk.Reason)
			}
		}
	}
	if singleRole != "" && firstErr != nil {
		return exitError{code: 1, err: firstErr}
	}
	return nil
}

func buildRunRouterForCLI(
	configPath string,
	st store.Store,
	backstop *security.SecretBackstop,
	harnessExists func(context.Context, string) bool,
) (*routing.Router, error) {
	policy, configuredProviders, _, err := loadRoutingPolicyForCLI(configPath)
	if err != nil {
		return nil, err
	}
	paceReader := routing.NewPaceReader(policy.EffectivePaceMaxAge(), backstop)
	avail := routing.NewAvailabilityChecker(configuredProviders, harnessExists)
	return routing.NewRouter(policy, st, paceReader, avail)
}
