package main

import (
	"context"
	"fmt"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/spf13/cobra"

	"github.com/mattpjohnston/open-agent-platform/internal/craft"
	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/nativeagent"
	"github.com/mattpjohnston/open-agent-platform/internal/proxy"
	"github.com/mattpjohnston/open-agent-platform/internal/routing"
	"github.com/mattpjohnston/open-agent-platform/internal/sandbox"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

type craftCommonOptions struct {
	stateDir         string
	mode             string
	role             string
	reviewRole       string
	harnessName      string
	profile          string
	provider         string
	harnessCmd       []string
	model            string
	verifyCmd        string
	noVerify         bool
	maxRepairTurns   int
	reviewHarness    string
	reviewCmd        []string
	reviewModel      string
	repoDir          string
	runnerName       string
	configPath       string
	placeholderToken string
	enableTasks      bool
	preToolHooks     []string
	postVerifyHooks  []string
	prePublishHooks  []string
}

func newCraftCmd(rootOpts *rootOptions) *cobra.Command {
	var opts craftCommonOptions
	cmd := &cobra.Command{
		Use:   "craft <goal>",
		Short: "Run a persistent tree-structured Craft session with offline verify-and-repair",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runCraftStartCmd(cmd, rootOpts, opts, args[0])
		},
	}

	bindCraftRunFlags(cmd, &opts)
	bindCraftStartFlags(cmd, &opts)

	cmd.AddCommand(
		newCraftStartCmd(rootOpts),
		newCraftListCmd(rootOpts),
		newCraftShowCmd(rootOpts),
		newCraftResumeCmd(rootOpts),
		newCraftForkCmd(rootOpts),
		newCraftRewindCmd(rootOpts),
		newCraftHandoffCmd(rootOpts),
		newCraftImportCmd(rootOpts),
	)
	return cmd
}

func newCraftStartCmd(rootOpts *rootOptions) *cobra.Command {
	var opts craftCommonOptions
	cmd := &cobra.Command{
		Use:   "start <goal>",
		Short: "Start a new persistent tree-structured Craft session with optional role routing",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runCraftStartCmd(cmd, rootOpts, opts, args[0])
		},
	}
	bindCraftRunFlags(cmd, &opts)
	bindCraftStartFlags(cmd, &opts)
	return cmd
}

func bindCraftStartFlags(cmd *cobra.Command, opts *craftCommonOptions) {
	cmd.Flags().StringVar(&opts.repoDir, "repo", ".", "target git repository path")
	cmd.Flags().StringVar(&opts.mode, "mode", "native-local", "trust mode (native-local|vault-sandbox)")
	cmd.Flags().StringVar(&opts.role, "role", "", "optional role routing key for the author session (e.g. author, planner)")
	cmd.Flags().StringVar(&opts.reviewRole, "review-role", "", "optional role routing key for cross-family read-only review (e.g. reviewer)")
}

func bindCraftRunFlags(cmd *cobra.Command, opts *craftCommonOptions) {
	cmd.Flags().StringVar(&opts.stateDir, "state-dir", defaultStateDir(), "host SQLite and craft artifact directory")
	cmd.Flags().StringVar(&opts.harnessName, "harness", "auto", "craft harness adapter (auto|native|claude|codex|pi|agy|opencode|acp|exec)")
	cmd.Flags().StringVar(&opts.profile, "profile", "auto", "native harness capability profile (auto|frontier|assisted)")
	cmd.Flags().StringVar(&opts.provider, "provider", "", "optional provider override for --harness native (anthropic|openai|gemini|openai-compat)")
	cmd.Flags().StringArrayVar(&opts.harnessCmd, "harness-cmd", nil, "explicit harness binary/args override")
	cmd.Flags().StringVar(&opts.model, "model", "", "optional model override")
	cmd.Flags().StringVar(&opts.verifyCmd, "verify", "", "explicit offline verification command (defaults to auto-detect)")
	cmd.Flags().BoolVar(&opts.noVerify, "no-verify", false, "skip offline verification for this turn")
	cmd.Flags().IntVar(&opts.maxRepairTurns, "max-repair-turns", 3, "maximum automatic repair turns on novel verify failures")
	cmd.Flags().StringVar(&opts.reviewHarness, "review-harness", "", "optional cross-family read-only reviewer harness")
	cmd.Flags().StringArrayVar(&opts.reviewCmd, "review-cmd", nil, "optional explicit reviewer command override")
	cmd.Flags().StringVar(&opts.reviewModel, "review-model", "", "optional reviewer model override")
	cmd.Flags().StringVar(&opts.runnerName, "runner", "direct", "offline verify and Mode B sandbox runner (direct|docker)")
	cmd.Flags().StringVar(&opts.configPath, "config", "", "path to host oap.yaml proxy config (used in vault-sandbox mode)")
	cmd.Flags().StringVar(&opts.placeholderToken, "placeholder-token", proxy.DefaultPlaceholderToken, "vault-sandbox placeholder token")
	cmd.Flags().BoolVar(&opts.enableTasks, "enable-tasks", false, "enable bounded host-managed task subagents for --harness native")
	cmd.Flags().StringArrayVar(&opts.preToolHooks, "hook-pre-tool", nil, "deterministic PreToolUse shell hook command (exit 2 hard-blocks)")
	cmd.Flags().StringArrayVar(&opts.postVerifyHooks, "hook-post-verify", nil, "deterministic PostVerify shell hook command (exit 2 hard-blocks)")
	cmd.Flags().StringArrayVar(&opts.prePublishHooks, "hook-pre-publish", nil, "deterministic PrePublish shell hook command (exit 2 hard-blocks)")
}

func buildCraftHookConfig(opts craftCommonOptions) craft.HookConfig {
	toSpecs := func(prefix string, raw []string) []craft.HookSpec {
		if len(raw) == 0 {
			return nil
		}
		specs := make([]craft.HookSpec, 0, len(raw))
		for i, c := range raw {
			trimmed := strings.TrimSpace(c)
			if trimmed == "" {
				continue
			}
			specs = append(specs, craft.HookSpec{
				Name:    fmt.Sprintf("%s-%d", prefix, i+1),
				Command: []string{"sh", "-c", trimmed},
			})
		}
		return specs
	}
	return craft.HookConfig{
		PreToolUse: toSpecs("pre-tool", opts.preToolHooks),
		PostVerify: toSpecs("post-verify", opts.postVerifyHooks),
		PrePublish: toSpecs("pre-publish", opts.prePublishHooks),
	}
}

func startCraftVaultProxy(
	ctx context.Context,
	stateDir, configPath, placeholderToken string,
	runner sandbox.Runner,
	backstop *security.SecretBackstop,
	canary *security.Canary,
	st store.Store,
	sessionID string,
) (sockPath string, mcpProxy *proxy.MCPProxy, mcpNames []string, mcpUnenforceable bool, cleanup func(), err error) {
	breaker, err := proxy.NewBreaker(domain.RunModeCraft, proxy.BreakerConfig{})
	if err != nil {
		return "", nil, nil, false, nil, err
	}
	auditPath := filepath.Join(stateDir, "craft", "vault-proxy-audit.jsonl")
	sp, mp, mn, unenforceable, stopFn, err := startRunProxy(
		ctx,
		runOptions{
			configPath:       configPath,
			placeholderToken: placeholderToken,
			choreMode:        false,
		},
		resolvedRunSetup{
			runner:  runner,
			breaker: breaker,
		},
		auditPath,
		backstop,
		canary,
		newMCPPromptBroker(st),
		stateDir,
		sessionID,
	)
	if err != nil {
		return "", nil, nil, false, nil, err
	}
	return sp, mp, mn, unenforceable, func() { _ = stopFn() }, nil
}

func resolveCraftRunners(runnerName string) (sandbox.Runner, string, error) {
	name := strings.ToLower(strings.TrimSpace(runnerName))
	if name == "" {
		name = "direct"
	}
	if name != "direct" && name != "docker" {
		return nil, "", security.InvalidInputError("craft --runner must be direct or docker")
	}
	return resolveSandboxRunner(name, nil, domain.SandboxResourceCaps{})
}

func runCraftStartCmd(cmd *cobra.Command, rootOpts *rootOptions, opts craftCommonOptions, goal string) error {
	mode, err := domain.ParseCraftTrustMode(opts.mode)
	if err != nil {
		return security.InvalidInputError("craft --mode must be native-local or vault-sandbox")
	}
	profile, err := domain.ParseNativeProfile(opts.profile)
	if err != nil {
		return security.InvalidInputError("craft --profile must be auto, frontier, or assisted")
	}
	backstop := security.NewSecretBackstop()
	canary, err := security.GenerateCanary()
	if err != nil {
		return err
	}
	absState, err := filepath.Abs(opts.stateDir)
	if err != nil {
		return security.InvalidInputError("cannot resolve state directory")
	}
	st, err := store.OpenSQLite(absState, backstop)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()

	runner, shimBin, err := resolveCraftRunners(opts.runnerName)
	if err != nil {
		return err
	}

	sigCtx, stopSig := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
	defer stopSig()

	sessionID, err := craft.NewSessionID()
	if err != nil {
		return err
	}
	var (
		proxySock        string
		mcpProxy         *proxy.MCPProxy
		mcpNames         []string
		mcpUnenforceable bool
		stopProxy        func()
		sandboxRun       sandbox.Runner
	)
	if mode == domain.CraftTrustModeVaultSandbox {
		sandboxRun = runner
		proxySock, mcpProxy, mcpNames, mcpUnenforceable, stopProxy, err = startCraftVaultProxy(sigCtx, absState, opts.configPath, opts.placeholderToken, runner, backstop, canary, st, sessionID)
		if err != nil {
			return err
		}
		defer stopProxy()
	}

	if !rootOpts.jsonOutput {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s (billing: %s)\n", mode.HeaderLabel(), mode.DefaultBillingSource())
	}

	craftReg := craft.DefaultRegistryWithNativeConfig(st, nativeagent.Config{EnableTaskSubagents: opts.enableTasks})
	var roleRouter *routing.Router
	if strings.TrimSpace(opts.role) != "" || strings.TrimSpace(opts.reviewRole) != "" {
		policy, configuredProviders, _, perr := loadRoutingPolicyForCLI(opts.configPath)
		if perr != nil {
			return perr
		}
		paceReader := routing.NewPaceReader(policy.EffectivePaceMaxAge(), backstop)
		avail := routing.NewAvailabilityChecker(configuredProviders, func(cctx context.Context, name string) bool {
			h, ok := craftReg.Get(name)
			if !ok {
				return false
			}
			info, derr := h.Detect(cctx)
			return derr == nil && info.Available
		})
		roleRouter, err = routing.NewRouter(policy, st, paceReader, avail)
		if err != nil {
			return err
		}
	}

	eng := &craft.Engine{
		Store:             st,
		Harnesses:         craftReg,
		Router:            roleRouter,
		VerifyRunner:      runner,
		SandboxRunner:     sandboxRun,
		StateDir:          absState,
		Backstop:          backstop,
		Canary:            canary,
		AllowedMCPServers: mcpNames,
		MCPProxy:          mcpProxy,
		MCPUnenforceable:  mcpUnenforceable,
		Hooks:             buildCraftHookConfig(opts),
		EventSink: func(ev domain.Event) {
			if !rootOpts.jsonOutput && (ev.Type == "agent.message" || ev.Type == "guidance.warning" || ev.Type == "security.redacted" || ev.Type == "security.blocked" || ev.Type == "permission.resolved") {
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "[%s] %s\n", ev.Type, ev.Summary)
			}
		},
	}

	out, runErr := eng.Start(sigCtx, craft.StartRequest{
		SessionID:      sessionID,
		RepoDir:        opts.repoDir,
		Goal:           goal,
		Mode:           mode,
		Role:           opts.role,
		ReviewRole:     opts.reviewRole,
		HarnessName:    opts.harnessName,
		Profile:        profile,
		Provider:       opts.provider,
		ConfigPath:     opts.configPath,
		HarnessCommand: opts.harnessCmd,
		Model:          opts.model,
		VerifyCommand:  opts.verifyCmd,
		SkipVerify:     opts.noVerify,
		MaxRepairTurns: opts.maxRepairTurns,
		ReviewHarness:  opts.reviewHarness,
		ReviewCommand:  opts.reviewCmd,
		ReviewModel:    opts.reviewModel,
		ProxySocket:    proxySock,
		ShimBinary:     shimBin,
		Placeholder:    opts.placeholderToken,
	})
	out, runErr = applyCraftPrePublishHooks(sigCtx, eng, opts, out, runErr)
	return renderCraftRunOutcome(cmd, rootOpts, out, runErr)
}

func applyCraftPrePublishHooks(ctx context.Context, eng *craft.Engine, opts craftCommonOptions, out craft.RunOutcome, runErr error) (craft.RunOutcome, error) {
	if runErr != nil || len(opts.prePublishHooks) == 0 || out.Session.Status != domain.CraftStatusCompleted {
		return out, runErr
	}
	res, err := eng.RunPrePublish(ctx, out.Session.ID)
	if err != nil {
		out.Session.Status = domain.CraftStatusBlocked
		return out, err
	}
	if !res.Allowed {
		out.HookBlocked = true
		out.HookReason = res.Reason
		out.Session.Status = domain.CraftStatusBlocked
		return out, security.GateBlockedError("craft session blocked by PrePublish hook")
	}
	return out, nil
}

func renderCraftRunOutcome(cmd *cobra.Command, rootOpts *rootOptions, out craft.RunOutcome, runErr error) error {
	if rootOpts.jsonOutput {
		if werr := writeJSON(cmd.OutOrStdout(), out); werr != nil {
			return werr
		}
		if runErr != nil {
			return exitError{code: 1}
		}
		if out.Session.Status == domain.CraftStatusBlocked || out.Session.Status == domain.CraftStatusFailed {
			return exitError{code: 1}
		}
		return nil
	}

	if out.Session.ID != "" {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "session=%s status=%s harness=%s turns=%d repairs=%d verify=%s diff_bytes=%d\n",
			out.Session.ID, out.Session.Status, out.Session.Harness, out.TurnsExecuted, out.RepairTurns, out.VerifyStatus, out.DiffBytes)
		if out.StagnationFP != "" {
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "stagnation_fp=%s\n", out.StagnationFP)
		}
		if out.HookBlocked {
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "hook_blocked=true reason=%s\n", out.HookReason)
		}
		if out.Review != nil {
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "review harness=%s rounds=%d clean=%t findings=%d\n",
				out.Review.Harness, out.Review.Rounds, out.Review.Clean, len(out.Review.Findings))
		}
		for _, chk := range out.CheckResults {
			switch {
			case chk.Skipped:
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "check name=%s severity=%s status=NOT RUN reason=%s\n",
					chk.CheckName, chk.Severity, chk.SkipReason)
			case chk.Error != "":
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "check name=%s severity=%s status=ERROR error=%s\n",
					chk.CheckName, chk.Severity, chk.Error)
			case chk.Clean:
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "check name=%s severity=%s status=CLEAN\n",
					chk.CheckName, chk.Severity)
			default:
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "check name=%s severity=%s status=FINDINGS count=%d\n",
					chk.CheckName, chk.Severity, len(chk.Findings))
			}
		}
	}
	if runErr != nil {
		return exitError{code: 1, err: runErr}
	}
	return nil
}

func newCraftListCmd(rootOpts *rootOptions) *cobra.Command {
	var (
		stateDir string
		limit    int
	)
	cmd := &cobra.Command{
		Use:   "list",
		Short: "List persisted Craft sessions",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			absState, err := filepath.Abs(stateDir)
			if err != nil {
				return security.InvalidInputError("cannot resolve state directory")
			}
			st, err := store.OpenSQLite(absState, nil)
			if err != nil {
				return err
			}
			defer func() { _ = st.Close() }()

			sessions, err := st.ListCraftSessions(cmd.Context(), limit)
			if err != nil {
				return err
			}
			if rootOpts.jsonOutput {
				return writeJSON(cmd.OutOrStdout(), sessions)
			}
			for _, s := range sessions {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s\t%s\t%s\t%s\t%s\thead=%s\n",
					s.ID, s.Status, s.Mode, s.Harness, s.BillingSource, s.HeadEntryID)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&stateDir, "state-dir", defaultStateDir(), "host SQLite state directory")
	cmd.Flags().IntVar(&limit, "limit", 50, "maximum sessions to display")
	return cmd
}

type craftShowOutput struct {
	Session     domain.CraftSession      `json:"session"`
	TrustHeader string                   `json:"trust_header"`
	Entries     []domain.CraftEntry      `json:"entries"`
	RawEntries  []domain.CraftEntry      `json:"raw_entries,omitempty"`
	Checkpoints []domain.CraftCheckpoint `json:"checkpoints,omitempty"`
}

func newCraftShowCmd(rootOpts *rootOptions) *cobra.Command {
	var (
		stateDir string
		rawFlag  bool
	)
	cmd := &cobra.Command{
		Use:   "show <id>",
		Short: "Inspect a Craft session tree, projected branch entries, and checkpoints",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			absState, err := filepath.Abs(stateDir)
			if err != nil {
				return security.InvalidInputError("cannot resolve state directory")
			}
			st, err := store.OpenSQLite(absState, nil)
			if err != nil {
				return err
			}
			defer func() { _ = st.Close() }()

			sess, found, err := st.GetCraftSession(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			if !found {
				return security.InvalidInputError("craft session not found")
			}
			branch, err := st.GetCraftBranch(cmd.Context(), sess.ID, sess.HeadEntryID)
			if err != nil {
				return err
			}
			var rawEntries []domain.CraftEntry
			if rawFlag {
				rawEntries, err = st.ListCraftEntries(cmd.Context(), sess.ID)
				if err != nil {
					return err
				}
			}
			cps, err := st.ListCraftCheckpoints(cmd.Context(), sess.ID)
			if err != nil {
				return err
			}

			out := craftShowOutput{
				Session:     sess,
				TrustHeader: sess.Mode.HeaderLabel(),
				Entries:     branch,
				RawEntries:  rawEntries,
				Checkpoints: cps,
			}
			if rootOpts.jsonOutput {
				return writeJSON(cmd.OutOrStdout(), out)
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s (billing: %s)\n", out.TrustHeader, sess.BillingSource)
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "session=%s status=%s harness=%s model=%s head=%s\n",
				sess.ID, sess.Status, sess.Harness, sess.Model, sess.HeadEntryID)
			entriesToPrint := branch
			if rawFlag {
				entriesToPrint = rawEntries
			}
			for _, e := range entriesToPrint {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  #%d %s (%s) parent=%s\n", e.Seq, e.ID, e.Kind, e.ParentID)
			}
			for _, cp := range cps {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "  checkpoint %s verify=%s diff=%d sha=%s\n",
					cp.ID, cp.VerifyStatus, cp.DiffBytes, cp.DiffSHA256)
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&stateDir, "state-dir", defaultStateDir(), "host SQLite state directory")
	cmd.Flags().BoolVar(&rawFlag, "raw", false, "include raw immutable entries alongside branch projection")
	return cmd
}

func newCraftResumeCmd(rootOpts *rootOptions) *cobra.Command {
	var opts craftCommonOptions
	cmd := &cobra.Command{
		Use:   "resume <id> <prompt>",
		Short: "Resume a persisted Craft session with a follow-up prompt",
		Args:  cobra.ExactArgs(2),
		RunE: func(cmd *cobra.Command, args []string) error {
			backstop := security.NewSecretBackstop()
			canary, err := security.GenerateCanary()
			if err != nil {
				return err
			}
			absState, err := filepath.Abs(opts.stateDir)
			if err != nil {
				return security.InvalidInputError("cannot resolve state directory")
			}
			st, err := store.OpenSQLite(absState, backstop)
			if err != nil {
				return err
			}
			defer func() { _ = st.Close() }()

			existing, found, err := st.GetCraftSession(cmd.Context(), args[0])
			if err != nil {
				return err
			}
			if !found {
				return security.InvalidInputError("craft session not found")
			}

			runner, shimBin, err := resolveCraftRunners(opts.runnerName)
			if err != nil {
				return err
			}

			sigCtx, stopSig := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
			defer stopSig()

			var (
				proxySock        string
				mcpProxy         *proxy.MCPProxy
				mcpNames         []string
				mcpUnenforceable bool
				stopProxy        func()
				sandboxRun       sandbox.Runner
			)
			if existing.Mode == domain.CraftTrustModeVaultSandbox {
				sandboxRun = runner
				proxySock, mcpProxy, mcpNames, mcpUnenforceable, stopProxy, err = startCraftVaultProxy(sigCtx, absState, opts.configPath, opts.placeholderToken, runner, backstop, canary, st, existing.ID)
				if err != nil {
					return err
				}
				defer stopProxy()
			}

			if !rootOpts.jsonOutput {
				_, _ = fmt.Fprintf(cmd.OutOrStdout(), "%s (billing: %s)\n", existing.Mode.HeaderLabel(), existing.BillingSource)
			}

			profile, err := domain.ParseNativeProfile(opts.profile)
			if err != nil {
				return security.InvalidInputError("craft --profile must be auto, frontier, or assisted")
			}

			harnessName := opts.harnessName
			if !cmd.Flags().Changed("harness") {
				harnessName = ""
			}
			eng := &craft.Engine{
				Store:             st,
				Harnesses:         craft.DefaultRegistryWithNativeConfig(st, nativeagent.Config{EnableTaskSubagents: opts.enableTasks}),
				VerifyRunner:      runner,
				SandboxRunner:     sandboxRun,
				StateDir:          absState,
				Backstop:          backstop,
				Canary:            canary,
				AllowedMCPServers: mcpNames,
				MCPProxy:          mcpProxy,
				MCPUnenforceable:  mcpUnenforceable,
				Hooks:             buildCraftHookConfig(opts),
				EventSink: func(ev domain.Event) {
					if !rootOpts.jsonOutput && (ev.Type == "agent.message" || ev.Type == "guidance.warning" || ev.Type == "security.redacted" || ev.Type == "security.blocked" || ev.Type == "permission.resolved") {
						_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "[%s] %s\n", ev.Type, ev.Summary)
					}
				},
			}
			out, runErr := eng.Resume(sigCtx, craft.ResumeRequest{
				SessionID:      args[0],
				Prompt:         args[1],
				HarnessName:    harnessName,
				Profile:        profile,
				Provider:       opts.provider,
				ConfigPath:     opts.configPath,
				HarnessCommand: opts.harnessCmd,
				Model:          opts.model,
				VerifyCommand:  opts.verifyCmd,
				SkipVerify:     opts.noVerify,
				MaxRepairTurns: opts.maxRepairTurns,
				ReviewHarness:  opts.reviewHarness,
				ReviewCommand:  opts.reviewCmd,
				ReviewModel:    opts.reviewModel,
				ProxySocket:    proxySock,
				ShimBinary:     shimBin,
				Placeholder:    opts.placeholderToken,
			})
			out, runErr = applyCraftPrePublishHooks(sigCtx, eng, opts, out, runErr)
			return renderCraftRunOutcome(cmd, rootOpts, out, runErr)
		},
	}
	bindCraftRunFlags(cmd, &opts)
	return cmd
}

func newCraftForkCmd(rootOpts *rootOptions) *cobra.Command {
	var (
		stateDir string
		atEntry  string
	)
	cmd := &cobra.Command{
		Use:   "fork <id>",
		Short: "Non-destructively fork a Craft session from an entry ID",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(atEntry) == "" {
				return security.InvalidInputError("craft fork requires --at <entry-id>")
			}
			absState, err := filepath.Abs(stateDir)
			if err != nil {
				return security.InvalidInputError("cannot resolve state directory")
			}
			st, err := store.OpenSQLite(absState, nil)
			if err != nil {
				return err
			}
			defer func() { _ = st.Close() }()

			eng := &craft.Engine{Store: st, StateDir: absState}
			forked, err := eng.Fork(cmd.Context(), args[0], atEntry)
			if err != nil {
				return err
			}
			if rootOpts.jsonOutput {
				return writeJSON(cmd.OutOrStdout(), forked)
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "forked %s at %s -> %s\n", args[0], atEntry, forked.ID)
			return nil
		},
	}
	cmd.Flags().StringVar(&stateDir, "state-dir", defaultStateDir(), "host SQLite state directory")
	cmd.Flags().StringVar(&atEntry, "at", "", "entry ID to branch from")
	return cmd
}

func newCraftRewindCmd(rootOpts *rootOptions) *cobra.Command {
	var (
		stateDir string
		toEntry  string
	)
	cmd := &cobra.Command{
		Use:   "rewind <id>",
		Short: "Rewind a Craft session head_entry_id without deleting history",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(toEntry) == "" {
				return security.InvalidInputError("craft rewind requires --to <entry-id>")
			}
			absState, err := filepath.Abs(stateDir)
			if err != nil {
				return security.InvalidInputError("cannot resolve state directory")
			}
			st, err := store.OpenSQLite(absState, nil)
			if err != nil {
				return err
			}
			defer func() { _ = st.Close() }()

			eng := &craft.Engine{Store: st, StateDir: absState}
			rewound, err := eng.Rewind(cmd.Context(), args[0], toEntry)
			if err != nil {
				return err
			}
			if rootOpts.jsonOutput {
				return writeJSON(cmd.OutOrStdout(), rewound)
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "rewound %s -> head=%s\n", rewound.ID, rewound.HeadEntryID)
			return nil
		},
	}
	cmd.Flags().StringVar(&stateDir, "state-dir", defaultStateDir(), "host SQLite state directory")
	cmd.Flags().StringVar(&toEntry, "to", "", "entry ID to rewind head_entry_id to")
	return cmd
}

func newCraftHandoffCmd(rootOpts *rootOptions) *cobra.Command {
	var (
		stateDir      string
		goal          string
		targetHarness string
		targetModel   string
		targetMode    string
	)
	cmd := &cobra.Command{
		Use:   "handoff <id>",
		Short: "Distill a Craft session's verified diff and state into a clean fresh session",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if strings.TrimSpace(goal) == "" {
				return security.InvalidInputError("craft handoff requires --goal")
			}
			var parsedMode domain.CraftTrustMode
			if strings.TrimSpace(targetMode) != "" {
				var merr error
				parsedMode, merr = domain.ParseCraftTrustMode(targetMode)
				if merr != nil {
					return security.InvalidInputError("craft handoff --mode must be native-local or vault-sandbox")
				}
			}
			absState, err := filepath.Abs(stateDir)
			if err != nil {
				return security.InvalidInputError("cannot resolve state directory")
			}
			st, err := store.OpenSQLite(absState, nil)
			if err != nil {
				return err
			}
			defer func() { _ = st.Close() }()

			eng := &craft.Engine{Store: st, StateDir: absState}
			out, err := eng.Handoff(cmd.Context(), craft.HandoffRequest{
				SourceSessionID: args[0],
				Goal:            goal,
				TargetHarness:   targetHarness,
				TargetModel:     targetModel,
				TargetMode:      parsedMode,
			})
			if err != nil {
				return err
			}
			if rootOpts.jsonOutput {
				return writeJSON(cmd.OutOrStdout(), out)
			}
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "handoff %s -> %s (harness=%s, mode=%s, files=%d, diff_bytes=%d, verify=%s)\n",
				out.SourceSessionID, out.Session.ID, out.Session.Harness, out.Session.Mode, len(out.ChangedFiles), out.DiffBytes, out.VerifyStatus)
			return nil
		},
	}
	cmd.Flags().StringVar(&stateDir, "state-dir", defaultStateDir(), "host SQLite state directory")
	cmd.Flags().StringVar(&goal, "goal", "", "next goal for the fresh curated handoff session")
	cmd.Flags().StringVar(&targetHarness, "harness", "", "optional target harness override (native|claude|codex|pi|agy|opencode|acp|exec)")
	cmd.Flags().StringVar(&targetModel, "model", "", "optional target model override")
	cmd.Flags().StringVar(&targetMode, "mode", "", "optional target trust mode override (native-local|vault-sandbox)")
	return cmd
}
