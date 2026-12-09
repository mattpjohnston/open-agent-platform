package main

import (
	"context"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/proxy"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
)

type proxyOptions struct {
	sockPath              string
	configPath            string
	auditLogPath          string
	choreMode             bool
	maxDuration           time.Duration
	maxRequests           int
	maxSpendUSD           float64
	responseHeaderTimeout time.Duration
	placeholderToken      string
}

type proxyStartupInfo struct {
	Socket    string            `json:"socket"`
	Mode      domain.RunMode    `json:"mode"`
	Providers []string          `json:"providers"`
	SELinux   proxy.SELinuxInfo `json:"selinux"`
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
	cmd.Flags().StringVar(&opts.configPath, "config", "", "path to oap.yaml provider configuration")
	cmd.Flags().StringVar(&opts.auditLogPath, "audit-log", "", "optional append-only JSONL audit log path")
	cmd.Flags().BoolVar(&opts.choreMode, "chore-mode", false, "enable unattended chore-mode circuit breakers")
	cmd.Flags().DurationVar(&opts.maxDuration, "max-duration", 0, "chore-mode wall duration limit")
	cmd.Flags().IntVar(&opts.maxRequests, "max-requests", 0, "chore-mode request count limit")
	cmd.Flags().Float64Var(&opts.maxSpendUSD, "max-spend-usd", 0, "chore-mode estimated USD spend cap")
	cmd.Flags().DurationVar(&opts.responseHeaderTimeout, "response-header-timeout", 0, "optional upstream response header timeout (0 = unlimited)")
	cmd.Flags().StringVar(&opts.placeholderToken, "placeholder-token", proxy.DefaultPlaceholderToken, "container placeholder bearer/key token")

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

	var reg *proxy.Registry
	if opts.configPath != "" {
		cfg, loadErr := proxy.LoadConfig(opts.configPath)
		if loadErr != nil {
			return loadErr
		}
		reg, err = proxy.BuildRegistry(cfg)
		if err != nil {
			return err
		}
	} else {
		reg, err = proxy.BuildDefaultRegistry(os.Getenv)
		if err != nil {
			return err
		}
	}

	var auditLog *security.AuditLog
	backstop := security.NewSecretBackstop()
	if opts.auditLogPath != "" {
		auditLog, err = security.OpenAuditLog(opts.auditLogPath, backstop)
		if err != nil {
			return err
		}
	}

	srv, err := proxy.NewServer(proxy.ServerConfig{
		SocketPath:            opts.sockPath,
		Registry:              reg,
		PlaceholderToken:      opts.placeholderToken,
		Breaker:               breaker,
		AuditLog:              auditLog,
		Backstop:              backstop,
		ResponseHeaderTimeout: opts.responseHeaderTimeout,
	})
	if err != nil {
		return err
	}

	wait, err := srv.ListenAndServeInBackground()
	if err != nil {
		return err
	}

	info := proxyStartupInfo{
		Socket:    srv.Addr(),
		Mode:      mode,
		Providers: reg.Names(),
		SELinux:   proxy.InspectSELinux(),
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

	select {
	case <-sigCtx.Done():
		shutCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutCtx)
		return <-serveErrCh
	case err := <-serveErrCh:
		return err
	}
}
