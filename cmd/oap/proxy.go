package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/proxy"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

type proxyOptions struct {
	sockPath              string
	upstreamSock          string
	configPath            string
	auditLogPath          string
	stateDir              string
	sessionID             string
	choreMode             bool
	maxDuration           time.Duration
	maxRequests           int
	maxSpendUSD           float64
	responseHeaderTimeout time.Duration
	placeholderToken      string
	canaryEnv             string
	usageOutPath          string
	providerKinds         map[string]string
}

type storeMCPPromptBroker struct {
	store store.Wave2Store
}

func (b *storeMCPPromptBroker) SubmitPrompt(ctx context.Context, prompt domain.HumanPromptRequest) error {
	if b == nil || b.store == nil {
		return security.InvalidInputError("human prompt broker store is unavailable")
	}
	return b.store.CreateHumanPrompt(ctx, prompt)
}

func (b *storeMCPPromptBroker) AwaitResolution(ctx context.Context, sessionID, promptID string) (domain.HumanPromptRequest, error) {
	if b == nil || b.store == nil {
		return domain.HumanPromptRequest{}, security.InvalidInputError("human prompt broker store is unavailable")
	}
	ticker := time.NewTicker(50 * time.Millisecond)
	defer ticker.Stop()
	for {
		p, found, err := b.store.GetHumanPrompt(ctx, sessionID, promptID)
		if err != nil {
			return domain.HumanPromptRequest{}, err
		}
		if !found {
			return domain.HumanPromptRequest{}, security.InvalidInputError("human prompt not found")
		}
		if p.Status != domain.HumanPromptStatusPending {
			return p, nil
		}
		select {
		case <-ctx.Done():
			return domain.HumanPromptRequest{}, ctx.Err()
		case <-ticker.C:
		}
	}
}

func (b *storeMCPPromptBroker) CancelPrompt(ctx context.Context, sessionID, promptID, reason string) error {
	if b == nil || b.store == nil {
		return security.InvalidInputError("human prompt broker store is unavailable")
	}
	payload, _ := json.Marshal(map[string]any{
		"cancelled": true,
		"reason":    strings.TrimSpace(reason),
	})
	_, _, err := b.store.ResolveHumanPrompt(ctx, sessionID, promptID, domain.HumanPromptStatusCancelled, string(payload), "system:timeout", time.Now().UTC())
	if errors.Is(err, security.ErrGateBlocked) {
		return nil
	}
	return err
}

func newMCPPromptBroker(st store.Store) proxy.MCPHumanPromptBroker {
	if st == nil {
		return nil
	}
	w2, ok := st.(store.Wave2Store)
	if !ok {
		return nil
	}
	return &storeMCPPromptBroker{store: w2}
}

type proxyStartupInfo struct {
	Socket     string            `json:"socket"`
	Mode       domain.RunMode    `json:"mode"`
	Providers  []string          `json:"providers"`
	MCPServers []string          `json:"mcp_servers,omitempty"`
	SELinux    proxy.SELinuxInfo `json:"selinux"`
}

func newProxyCmd(rootOpts *rootOptions) *cobra.Command {
	var opts proxyOptions
	cmd := &cobra.Command{
		Use:   "proxy",
		Short: "Run the host Unix domain socket inference proxy",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runProxyCmd(cmd, rootOpts, opts)
		},
	}

	defaultSock := defaultProxySocketPath()
	cmd.Flags().StringVar(&opts.sockPath, "sock", defaultSock, "host Unix domain socket path")
	cmd.Flags().StringVar(&opts.upstreamSock, "upstream-sock", "", "optional upstream Unix domain socket to forward validated traffic to")
	cmd.Flags().StringVar(&opts.configPath, "config", "", "path to oap.yaml provider configuration")
	cmd.Flags().StringVar(&opts.auditLogPath, "audit-log", "", "optional append-only JSONL audit log path")
	cmd.Flags().StringVar(&opts.stateDir, "state-dir", "", "optional host SQLite state directory for persisted MCP human prompts")
	cmd.Flags().StringVar(&opts.sessionID, "session-id", "", "optional session or run id bound to persisted MCP human prompts")
	cmd.Flags().BoolVar(&opts.choreMode, "chore-mode", false, "enable unattended chore-mode circuit breakers")
	cmd.Flags().DurationVar(&opts.maxDuration, "max-duration", 0, "chore-mode wall duration limit")
	cmd.Flags().IntVar(&opts.maxRequests, "max-requests", 0, "chore-mode request count limit")
	cmd.Flags().Float64Var(&opts.maxSpendUSD, "max-spend-usd", 0, "chore-mode estimated USD spend cap")
	cmd.Flags().DurationVar(&opts.responseHeaderTimeout, "response-header-timeout", 0, "optional upstream response header timeout (0 = unlimited)")
	cmd.Flags().StringVar(&opts.placeholderToken, "placeholder-token", proxy.DefaultPlaceholderToken, "container placeholder bearer/key token")
	cmd.Flags().StringVar(&opts.canaryEnv, "canary-env", "", "optional host env var holding per-run canary token for MCP egress inspection")
	cmd.Flags().StringVar(&opts.usageOutPath, "usage-out", "", "optional host file path to write JSON inference usage summary on shutdown")
	cmd.Flags().StringToStringVar(&opts.providerKinds, "provider-kinds", nil, "optional credential-free provider parser mapping (name=anthropic|gemini|openai) when forwarding via --upstream-sock")

	return cmd
}

func runProxyCmd(cmd *cobra.Command, rootOpts *rootOptions, opts proxyOptions) error {
	mode := domain.RunModeCraft
	if opts.choreMode {
		mode = domain.RunModeChore
	}

	breaker, err := proxy.NewBreaker(mode, proxy.BreakerConfig{
		MaxDuration: opts.maxDuration,
		MaxRequests: opts.maxRequests,
		MaxSpendUSD: opts.maxSpendUSD,
	})
	if err != nil {
		return err
	}

	var auditLog *security.AuditLog
	backstop := security.NewSecretBackstop()
	if opts.auditLogPath != "" {
		var aerr error
		auditLog, aerr = security.OpenAuditLog(opts.auditLogPath, backstop)
		if aerr != nil {
			return aerr
		}
	}

	var canary *security.Canary
	if envName := strings.TrimSpace(opts.canaryEnv); envName != "" {
		var cerr error
		canary, cerr = security.CanaryFromToken(os.Getenv(envName))
		if cerr != nil {
			return cerr
		}
	}

	upstreamSock := strings.TrimSpace(opts.upstreamSock)
	var (
		reg              *proxy.Registry
		mcpProxy         *proxy.MCPProxy
		mcpNames         []string
		pricingEstimator *proxy.PricingEstimator
	)
	var promptBroker proxy.MCPHumanPromptBroker
	if strings.TrimSpace(opts.stateDir) != "" && upstreamSock == "" {
		st, serr := store.OpenSQLite(strings.TrimSpace(opts.stateDir), backstop)
		if serr != nil {
			return serr
		}
		defer func() { _ = st.Close() }()
		promptBroker = newMCPPromptBroker(st)
	}

	if upstreamSock != "" {
		pricingEstimator, err = loadForwardingPricingEstimator(strings.TrimSpace(opts.configPath))
		if err != nil {
			return err
		}
	} else {
		reg, mcpProxy, mcpNames, pricingEstimator, err = buildProxyComponents(opts.configPath, opts.placeholderToken, auditLog, backstop, canary, promptBroker, opts.sessionID)
		if err != nil {
			return err
		}
	}

	var providerNames []string
	if reg != nil {
		providerNames = reg.Names()
	}

	srv, err := proxy.NewServer(proxy.ServerConfig{
		SocketPath:            opts.sockPath,
		UpstreamSocketPath:    upstreamSock,
		ProviderKinds:         opts.providerKinds,
		Registry:              reg,
		PlaceholderToken:      opts.placeholderToken,
		Breaker:               breaker,
		PricingEstimator:      pricingEstimator,
		AuditLog:              auditLog,
		Backstop:              backstop,
		Canary:                canary,
		ResponseHeaderTimeout: opts.responseHeaderTimeout,
		MCP:                   mcpProxy,
	})
	if err != nil {
		return err
	}

	wait, err := srv.ListenAndServeInBackground()
	if err != nil {
		return err
	}

	info := proxyStartupInfo{
		Socket:     srv.Addr(),
		Mode:       mode,
		Providers:  providerNames,
		MCPServers: mcpNames,
		SELinux:    proxy.InspectSELinux(),
	}
	if rootOpts.jsonOutput {
		if err := writeJSON(cmd.OutOrStdout(), info); err != nil {
			_ = srv.Shutdown(context.Background())
			return err
		}
	} else {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "oap proxy listening on %s (mode=%s, providers=%v)\n", info.Socket, info.Mode, info.Providers)
	}

	sigCtx, stop := signal.NotifyContext(cmd.Context(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	serveErrCh := make(chan error, 1)
	go func() {
		serveErrCh <- wait()
	}()

	writeUsage := func() {
		if strings.TrimSpace(opts.usageOutPath) != "" {
			_ = proxy.WriteUsageSummaryFile(opts.usageOutPath, srv.Usage(), backstop)
		}
	}

	select {
	case <-sigCtx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		err := <-serveErrCh
		writeUsage()
		return err
	case err := <-serveErrCh:
		writeUsage()
		return err
	}
}

func loadForwardingPricingEstimator(configPath string) (*proxy.PricingEstimator, error) {
	if configPath == "" {
		return nil, nil
	}
	cfg, err := proxy.LoadConfig(configPath)
	if err != nil {
		return nil, err
	}
	if len(cfg.Providers) > 0 || len(cfg.MCPServers) > 0 {
		return nil, security.InvalidInputError("forwarding proxy socket cannot combine with providers or mcp_servers in --config")
	}
	return proxy.BuildPricingEstimator(cfg)
}

func buildProxyComponents(configPath, placeholderToken string, auditLog *security.AuditLog, backstop *security.SecretBackstop, canary *security.Canary, promptBroker proxy.MCPHumanPromptBroker, sessionID string) (*proxy.Registry, *proxy.MCPProxy, []string, *proxy.PricingEstimator, error) {
	if configPath == "" {
		reg, err := proxy.BuildDefaultRegistry(os.Getenv)
		return reg, nil, nil, nil, err
	}
	cfg, err := proxy.LoadConfig(configPath)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	pricingEstimator, err := proxy.BuildPricingEstimator(cfg)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	reg, err := proxy.BuildRegistryForConfig(cfg, os.Getenv)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	mcpSpecs, err := proxy.BuildMCPSpecs(cfg)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	if len(mcpSpecs) == 0 {
		return reg, nil, nil, pricingEstimator, nil
	}
	toolPolicy, err := proxy.BuildMCPToolPolicy(cfg)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	mcpNames := make([]string, 0, len(mcpSpecs))
	for _, sp := range mcpSpecs {
		mcpNames = append(mcpNames, sp.Name)
	}
	mcpProxy, err := proxy.NewMCPProxy(proxy.MCPProxyConfig{
		Servers:          mcpSpecs,
		PlaceholderToken: placeholderToken,
		AuditLog:         auditLog,
		Backstop:         backstop,
		Canary:           canary,
		ToolPolicy:       toolPolicy,
		SessionID:        sessionID,
		PromptBroker:     promptBroker,
	})
	if err != nil {
		return nil, nil, nil, nil, err
	}
	return reg, mcpProxy, mcpNames, pricingEstimator, nil
}
