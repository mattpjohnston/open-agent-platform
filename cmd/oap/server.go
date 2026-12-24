package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/mattpjohnston/open-agent-platform/internal/auth"
	"github.com/mattpjohnston/open-agent-platform/internal/control"
	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/pairclient"
	"github.com/mattpjohnston/open-agent-platform/internal/proxy"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
	"github.com/mattpjohnston/open-agent-platform/internal/telemetry"
)

type serverOptions struct {
	listenAddr             string
	stateDir               string
	configPath             string
	authTokenEnv           string
	metricsTokenEnv        string
	oidcIssuer             string
	oidcAudience           string
	oidcJWKSURL            string
	oidcAllowedGroups      []string
	oidcAllowedSubjects    []string
	oidcViewerGroups       []string
	oidcViewerSubjects     []string
	oidcAllowAny           bool
	oidcClientID           string
	oidcClientSecretEnv    string
	oidcRedirectURL        string
	oidcSessionSecretEnv   string
	oidcSessionTTL         time.Duration
	otlpEndpoint           string
	workerAuthTokenEnv     string
	workerTokenEnvs        []string
	workerLabels           []string
	githubSecretEnv        string
	githubWebhookConfig    string
	genericSecretEnv       string
	maxSpawnDepth          int
	maxSpawnChildren       int
	spawnRequireApproval   bool
	tickInterval           time.Duration
	workerHeartbeatTimeout time.Duration
	workerLeaseGrace       time.Duration
	auditLogPath           string
	enablePairing          bool
	pairSock               string
	pairPolicyPath         string
	pairRelayURL           string
	pairRelayTokenEnv      string
	pairRelayCACertDER     string
	pairRelayOnly          bool
	allowLocalShutdown     bool
}

func newServerCmd(rootOpts *rootOptions) *cobra.Command {
	var opts serverOptions
	cmd := &cobra.Command{
		Use:   "server",
		Short: "Start the self-hosted oap control plane server and UI",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runServerCmd(cmd, rootOpts, opts)
		},
	}

	cmd.Flags().StringVar(&opts.listenAddr, "listen", "127.0.0.1:8080", "HTTP listen address")
	cmd.Flags().StringVar(&opts.stateDir, "state-dir", defaultStateDir(), "host SQLite and artifact directory")
	cmd.Flags().StringVar(&opts.configPath, "config", "", "optional path to host oap.yaml configuration (routing policy)")
	cmd.Flags().StringVar(&opts.authTokenEnv, "auth-token-env", "", "host env var holding operator control API bearer token")
	cmd.Flags().StringVar(&opts.metricsTokenEnv, "metrics-token-env", "", "optional host env var holding read-only Prometheus /metrics scrape bearer token")
	cmd.Flags().StringVar(&opts.oidcIssuer, "oidc-issuer", "", "optional OpenID Connect issuer URL for bearer JWT operator auth (defaults to OAP_OIDC_ISSUER)")
	cmd.Flags().StringVar(&opts.oidcAudience, "oidc-audience", "", "required OIDC audience claim when --oidc-issuer is enabled (defaults to OAP_OIDC_AUDIENCE)")
	cmd.Flags().StringVar(&opts.oidcJWKSURL, "oidc-jwks-url", "", "optional explicit OIDC JWKS URL overriding discovery (defaults to OAP_OIDC_JWKS_URL)")
	cmd.Flags().StringSliceVar(&opts.oidcAllowedGroups, "oidc-allowed-group", nil, "allowed OIDC groups claim value (repeatable)")
	cmd.Flags().StringSliceVar(&opts.oidcAllowedSubjects, "oidc-allowed-subject", nil, "allowed OIDC subject claim value (repeatable)")
	cmd.Flags().StringSliceVar(&opts.oidcViewerGroups, "oidc-viewer-group", nil, "read-only viewer OIDC groups claim value (repeatable)")
	cmd.Flags().StringSliceVar(&opts.oidcViewerSubjects, "oidc-viewer-subject", nil, "read-only viewer OIDC subject claim value (repeatable)")
	cmd.Flags().BoolVar(&opts.oidcAllowAny, "oidc-allow-any-authenticated", false, "allow any verified token matching issuer and audience without group/subject restrictions")
	cmd.Flags().StringVar(&opts.oidcClientID, "oidc-client-id", "", "optional OIDC client ID enabling browser PKCE UI login (defaults to OAP_OIDC_CLIENT_ID)")
	cmd.Flags().StringVar(&opts.oidcClientSecretEnv, "oidc-client-secret-env", "", "optional host env var holding OIDC client secret for browser login")
	cmd.Flags().StringVar(&opts.oidcRedirectURL, "oidc-redirect-url", "", "optional OIDC callback redirect URL (defaults to OAP_OIDC_REDIRECT_URL or loopback /auth/callback)")
	cmd.Flags().StringVar(&opts.oidcSessionSecretEnv, "oidc-session-secret-env", "", "optional host env var holding >=32-byte secret sealing OIDC browser cookies")
	cmd.Flags().DurationVar(&opts.oidcSessionTTL, "oidc-session-ttl", 8*time.Hour, "browser OIDC session cookie lifetime (max 24h)")
	cmd.Flags().StringVar(&opts.otlpEndpoint, "otlp-endpoint", "", "optional OpenTelemetry OTLP/HTTP trace endpoint (defaults to OAP_OTLP_ENDPOINT)")
	cmd.Flags().StringVar(&opts.workerAuthTokenEnv, "worker-auth-token-env", "", "optional shared worker WebSocket bearer token env var")
	cmd.Flags().StringSliceVar(&opts.workerTokenEnvs, "worker-token-env", nil, "per-worker WebSocket token mapping in workerID=ENV_VAR format")
	cmd.Flags().StringArrayVar(&opts.workerLabels, "worker-label", nil, "trusted server-enforced worker capability label in workerID=key=value format")
	cmd.Flags().StringVar(&opts.githubSecretEnv, "github-webhook-secret-env", "", "optional host env var holding GitHub webhook HMAC secret")
	cmd.Flags().StringVar(&opts.githubWebhookConfig, "github-webhook-config", "", "optional path to declarative YAML GitHub/Forge webhook routing policy")
	cmd.Flags().StringVar(&opts.genericSecretEnv, "generic-webhook-secret-env", "", "optional host env var holding generic webhook HMAC secret")
	cmd.Flags().IntVar(&opts.maxSpawnDepth, "max-spawn-depth", 2, "maximum parent/child spawn nesting depth")
	cmd.Flags().IntVar(&opts.maxSpawnChildren, "max-spawn-children", 4, "maximum child runs per parent run")
	cmd.Flags().BoolVar(&opts.spawnRequireApproval, "spawn-require-approval", true, "require human Gate approval before running spawned child runs")
	cmd.Flags().DurationVar(&opts.tickInterval, "tick-interval", 30*time.Second, "cron scheduler evaluation interval")
	cmd.Flags().DurationVar(&opts.workerHeartbeatTimeout, "worker-heartbeat-timeout", 35*time.Second, "worker liveness timeout before evicting stalled workers (>=30s)")
	cmd.Flags().DurationVar(&opts.workerLeaseGrace, "worker-lease-grace", 2*time.Minute, "grace period preserving active worker leases across transient disconnects and restarts")
	cmd.Flags().StringVar(&opts.auditLogPath, "audit-log", "", "optional append-only JSONL audit log path")
	cmd.Flags().BoolVar(&opts.enablePairing, "enable-pairing", false, "enable process-isolated post-quantum pairing bridge via oap-net-pair")
	cmd.Flags().StringVar(&opts.pairSock, "pair-sock", "", "optional oap-net-pair local UDS socket path (defaults to <state-dir>/pair/helper.sock)")
	cmd.Flags().StringVar(&opts.pairPolicyPath, "pair-policy", pairclient.DefaultPolicyPath(), "optional OS-protected device-policy.jsonc path")
	cmd.Flags().StringVar(&opts.pairRelayURL, "pair-relay-url", "", "optional blind relay URL passed to oap-net-pair")
	cmd.Flags().StringVar(&opts.pairRelayTokenEnv, "pair-relay-token-env", "", "optional env var holding rat_v1 relay authorization token for oap-net-pair")
	cmd.Flags().StringVar(&opts.pairRelayCACertDER, "pair-relay-ca-cert", "", "optional DER-encoded CA root cert for self-hosted/local pair-relay")
	cmd.Flags().BoolVar(&opts.pairRelayOnly, "pair-relay-only", false, "force 100% of pairing QUIC packets through --pair-relay-url")
	cmd.Flags().BoolVar(&opts.allowLocalShutdown, "allow-local-shutdown", false, "enable authenticated loopback-only POST /api/v1/system/shutdown for local desktop daemon management")

	return cmd
}

func isLoopbackListenSpec(addr string) bool {
	host, _, err := net.SplitHostPort(strings.TrimSpace(addr))
	if err != nil {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func runServerCmd(cmd *cobra.Command, rootOpts *rootOptions, opts serverOptions) error {
	authToken, err := readOptionalEnvToken(opts.authTokenEnv)
	if err != nil {
		return err
	}
	metricsToken, err := readOptionalEnvToken(opts.metricsTokenEnv)
	if err != nil {
		return err
	}
	oidcIssuer := strings.TrimSpace(opts.oidcIssuer)
	if oidcIssuer == "" {
		oidcIssuer = strings.TrimSpace(os.Getenv("OAP_OIDC_ISSUER"))
	}
	oidcAudience := strings.TrimSpace(opts.oidcAudience)
	if oidcAudience == "" {
		oidcAudience = strings.TrimSpace(os.Getenv("OAP_OIDC_AUDIENCE"))
	}
	oidcJWKSURL := strings.TrimSpace(opts.oidcJWKSURL)
	if oidcJWKSURL == "" {
		oidcJWKSURL = strings.TrimSpace(os.Getenv("OAP_OIDC_JWKS_URL"))
	}

	oidcClientID := strings.TrimSpace(opts.oidcClientID)
	if oidcClientID == "" {
		oidcClientID = strings.TrimSpace(os.Getenv("OAP_OIDC_CLIENT_ID"))
	}
	oidcRedirectURL := strings.TrimSpace(opts.oidcRedirectURL)
	if oidcRedirectURL == "" {
		oidcRedirectURL = strings.TrimSpace(os.Getenv("OAP_OIDC_REDIRECT_URL"))
	}
	if oidcClientID != "" && oidcIssuer == "" {
		return security.InvalidInputError("server --oidc-client-id requires --oidc-issuer")
	}
	if oidcClientID != "" && !isLoopbackListenSpec(opts.listenAddr) {
		if oidcRedirectURL == "" || !strings.HasPrefix(strings.ToLower(oidcRedirectURL), "https://") {
			return security.InvalidInputError("non-loopback browser OIDC login requires https --oidc-redirect-url")
		}
	}
	oidcClientSecret, err := readOptionalEnvToken(opts.oidcClientSecretEnv)
	if err != nil {
		return err
	}
	oidcSessionSecret, err := readOptionalEnvToken(opts.oidcSessionSecretEnv)
	if err != nil {
		return err
	}
	if strings.TrimSpace(metricsToken) != "" && strings.TrimSpace(oidcSessionSecret) != "" &&
		strings.TrimSpace(metricsToken) == strings.TrimSpace(oidcSessionSecret) {
		return security.InvalidInputError("metrics token must differ from oidc session secret")
	}
	if strings.TrimSpace(metricsToken) != "" && strings.TrimSpace(oidcClientSecret) != "" &&
		strings.TrimSpace(metricsToken) == strings.TrimSpace(oidcClientSecret) {
		return security.InvalidInputError("metrics token must differ from oidc client secret")
	}

	if opts.allowLocalShutdown && !isLoopbackListenSpec(opts.listenAddr) {
		return security.AuthDeniedError("server --allow-local-shutdown is only permitted on loopback listeners")
	}
	if !isLoopbackListenSpec(opts.listenAddr) && strings.TrimSpace(authToken) == "" && oidcIssuer == "" {
		return security.AuthDeniedError("non-loopback server listen requires --auth-token-env or --oidc-issuer")
	}

	var (
		concreteVerifier *auth.OIDCVerifier
		oidcVerifier     control.TokenVerifier
	)
	if oidcIssuer != "" {
		v, verr := auth.NewOIDCVerifier(auth.OIDCConfig{
			IssuerURL:             oidcIssuer,
			Audience:              oidcAudience,
			JWKSURL:               oidcJWKSURL,
			AllowedGroups:         opts.oidcAllowedGroups,
			AllowedSubjects:       opts.oidcAllowedSubjects,
			ViewerGroups:          opts.oidcViewerGroups,
			ViewerSubjects:        opts.oidcViewerSubjects,
			AllowAnyAuthenticated: opts.oidcAllowAny,
		})
		if verr != nil {
			return verr
		}
		concreteVerifier = v
		oidcVerifier = v
	}
	if opts.workerHeartbeatTimeout < 30*time.Second {
		return security.InvalidInputError("server --worker-heartbeat-timeout must be at least 30s")
	}
	if opts.workerLeaseGrace < 0 {
		return security.InvalidInputError("server --worker-lease-grace must be non-negative")
	}

	workerAuthToken, err := readOptionalEnvToken(opts.workerAuthTokenEnv)
	if err != nil {
		return err
	}
	workerEnvPairs, err := parseWorkerTokenEnvs(opts.workerTokenEnvs)
	if err != nil {
		return err
	}
	var workerTokens map[string]string
	if len(workerEnvPairs) > 0 {
		workerTokens = make(map[string]string, len(workerEnvPairs))
		seenTokens := make(map[string]struct{}, len(workerEnvPairs))
		for workerID, envName := range workerEnvPairs {
			tok, terr := readOptionalEnvToken(envName)
			if terr != nil || strings.TrimSpace(tok) == "" {
				return security.AuthDeniedError("worker token env var is unset")
			}
			if _, dup := seenTokens[tok]; dup {
				return security.InvalidInputError("worker tokens must be distinct per worker id")
			}
			seenTokens[tok] = struct{}{}
			workerTokens[workerID] = tok
		}
	}
	if !isLoopbackListenSpec(opts.listenAddr) && strings.TrimSpace(workerAuthToken) == "" && len(workerTokens) == 0 {
		return security.AuthDeniedError("non-loopback server listen requires --worker-auth-token-env or --worker-token-env")
	}

	workerLabels, err := parseWorkerLabels(opts.workerLabels)
	if err != nil {
		return err
	}

	backstop := security.NewSecretBackstop()
	otlpEndpoint := strings.TrimSpace(opts.otlpEndpoint)
	if otlpEndpoint == "" {
		otlpEndpoint = strings.TrimSpace(os.Getenv("OAP_OTLP_ENDPOINT"))
	}
	var otlpExp *telemetry.OTLPExporter
	if otlpEndpoint != "" {
		otlpExp, err = telemetry.NewOTLPExporter(telemetry.OTLPConfig{
			Endpoint:    otlpEndpoint,
			ServiceName: "oap-server",
			Backstop:    backstop,
		})
		if err != nil {
			return err
		}
		defer func() {
			shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
			defer cancel()
			_ = otlpExp.Shutdown(shutCtx)
			if dropped := otlpExp.DropCount(); dropped > 0 {
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "[telemetry] dropped %d OTLP spans\n", dropped)
			}
		}()
	}

	st, err := store.OpenSQLite(opts.stateDir, backstop)
	if err != nil {
		return err
	}
	defer func() { _ = st.Close() }()

	ghSecret, err := readOptionalEnvToken(opts.githubSecretEnv)
	if err != nil {
		return err
	}
	var ghWebhookPolicy *domain.WebhookRoutingPolicy
	if cmd.Flags().Changed("github-webhook-config") || strings.TrimSpace(opts.githubWebhookConfig) != "" {
		if strings.TrimSpace(opts.githubWebhookConfig) == "" {
			return security.InvalidInputError("server --github-webhook-config must not be empty")
		}
		if strings.TrimSpace(ghSecret) == "" {
			return security.InvalidInputError("server --github-webhook-config requires --github-webhook-secret-env")
		}
		ghWebhookPolicy, err = control.LoadGitHubWebhookPolicy(opts.githubWebhookConfig, backstop)
		if err != nil {
			return err
		}
	}
	genSecret, err := readOptionalEnvToken(opts.genericSecretEnv)
	if err != nil {
		return err
	}

	var auditLog *security.AuditLog
	if opts.auditLogPath != "" {
		auditLog, err = security.OpenAuditLog(opts.auditLogPath, backstop)
		if err != nil {
			return err
		}
	}

	ln, err := (&net.ListenConfig{}).Listen(cmd.Context(), "tcp", opts.listenAddr)
	if err != nil {
		return security.InvalidInputError("cannot bind control server address")
	}

	var browserAuth control.BrowserAuthenticator
	if oidcClientID != "" {
		redirectTarget := oidcRedirectURL
		if redirectTarget == "" {
			redirectTarget = "http://" + ln.Addr().String() + "/auth/callback"
		}
		flow, ferr := auth.NewOIDCBrowserFlow(auth.OIDCBrowserConfig{
			IssuerURL:       oidcIssuer,
			ClientID:        oidcClientID,
			ClientSecret:    oidcClientSecret,
			RedirectURL:     redirectTarget,
			SessionTTL:      opts.oidcSessionTTL,
			SessionSecret:   []byte(oidcSessionSecret),
			Verifier:        concreteVerifier,
			RevocationStore: st,
		})
		if ferr != nil {
			_ = ln.Close()
			return ferr
		}
		browserAuth = flow
	}

	var routingPol *domain.RoleRoutingPolicy
	if cmd.Flags().Changed("config") || strings.TrimSpace(opts.configPath) != "" {
		if strings.TrimSpace(opts.configPath) == "" {
			return security.InvalidInputError("server --config must not be empty")
		}
		cfg, cerr := proxy.LoadConfig(opts.configPath)
		if cerr != nil {
			return cerr
		}
		if cfg.Routing != nil && !cfg.Routing.IsEmpty() {
			cloned := cfg.Routing.Clone()
			routingPol = &cloned
		}
	}

	spawnPol := domain.SpawnPolicy{
		MaxDepth:        opts.maxSpawnDepth,
		MaxChildren:     opts.maxSpawnChildren,
		RequireApproval: opts.spawnRequireApproval,
	}
	srv, err := control.NewServer(control.ServerConfig{
		Store:                  st,
		AuthToken:              authToken,
		MetricsAuthToken:       metricsToken,
		RoutingPolicy:          routingPol,
		OIDCVerifier:           oidcVerifier,
		BrowserAuth:            browserAuth,
		WorkerAuthToken:        workerAuthToken,
		WorkerTokens:           workerTokens,
		WorkerLabels:           workerLabels,
		GitHubWebhookSecret:    ghSecret,
		GitHubWebhookPolicy:    ghWebhookPolicy,
		GenericWebhookSecret:   genSecret,
		SpawnPolicy:            &spawnPol,
		Backstop:               backstop,
		AuditLog:               auditLog,
		Telemetry:              otlpExp,
		WorkerHeartbeatTimeout: opts.workerHeartbeatTimeout,
		WorkerLeaseGrace:       opts.workerLeaseGrace,
		AllowLocalShutdown:     opts.allowLocalShutdown,
	})
	if err != nil {
		_ = ln.Close()
		return err
	}

	sigCtx, stop := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	pairStateDir := defaultPairStateDir(opts.stateDir)
	pairSockPath := resolvePairSocketPath(opts.stateDir, opts.pairSock)
	pairPolicyPath := resolvePairPolicyPath(opts.pairPolicyPath)
	pairRelayTok, err := readOptionalEnvToken(opts.pairRelayTokenEnv)
	if err != nil {
		_ = ln.Close()
		return err
	}

	var (
		pairBridge     *control.PairBridge
		pairHelperMgr  *pairclient.HelperManager
		pairingEnabled bool
		pairingStatus  string
		pairEndpointID string
	)
	probeMgr := pairclient.NewHelperManager(pairclient.HelperConfig{
		SocketPath: pairSockPath,
		StateDir:   pairStateDir,
		PolicyPath: pairPolicyPath,
	})
	if opts.enablePairing || probeMgr.HasActivePeers() {
		pol, polErr := pairclient.LoadOptionalDevicePolicy(pairPolicyPath)
		if polErr != nil || !pol.RemotePairingEnabled {
			pairingStatus = "policy_disabled"
			_, _ = fmt.Fprintln(cmd.ErrOrStderr(), "[pairing] remote pairing disabled by device-policy.jsonc (fail-closed); local/OIDC modes unaffected")
		} else {
			bridgeDir := filepath.Join(pairStateDir, "bridge")
			bridgeDirCleanup := ""
			if len(filepath.Join(bridgeDir, "operator.sock")) > 96 {
				if shortDir, merr := os.MkdirTemp("", "oap-pb-*"); merr == nil {
					bridgeDir = shortDir
					bridgeDirCleanup = shortDir
				}
			}
			pb, pbErr := control.StartPairBridge(sigCtx, srv, control.PairBridgeConfig{
				BridgeDir:         bridgeDir,
				PolicyPath:        pairPolicyPath,
				EnableLoopbackTCP: true,
			})
			if pbErr != nil {
				if bridgeDirCleanup != "" {
					_ = os.RemoveAll(bridgeDirCleanup)
				}
				pairingStatus = "bridge_error"
				_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "[pairing] failed to start loopback bridge: %v\n", pbErr)
			} else {
				mgr := pairclient.NewHelperManager(pairclient.HelperConfig{
					SocketPath:     pairSockPath,
					StateDir:       pairStateDir,
					PolicyPath:     pairPolicyPath,
					RelayURL:       strings.TrimSpace(opts.pairRelayURL),
					RelayAuthToken: pairRelayTok,
					RelayCACertDER: strings.TrimSpace(opts.pairRelayCACertDER),
					RelayOnly:      opts.pairRelayOnly,
					KillWithParent: true,
					ErrorLog:       cmd.ErrOrStderr(),
					Services:       pb.ServiceRegistrations(),
				})
				_, eid, startErr := mgr.EnsureStarted(sigCtx)
				if startErr != nil {
					shutCtx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
					_ = pb.Shutdown(shutCtx)
					cancel()
					if bridgeDirCleanup != "" {
						_ = os.RemoveAll(bridgeDirCleanup)
					}
					switch {
					case errors.Is(startErr, pairclient.ErrNotSupported):
						pairingStatus = "not_supported"
						_, _ = fmt.Fprintln(cmd.ErrOrStderr(), "[pairing] oap-net-pair not installed (not_supported); continuing in local/OIDC mode")
					case errors.Is(startErr, pairclient.ErrPolicyDisabled):
						pairingStatus = "policy_disabled"
						_, _ = fmt.Fprintln(cmd.ErrOrStderr(), "[pairing] remote pairing disabled by device-policy.jsonc; continuing in local/OIDC mode")
					default:
						pairingStatus = "error"
						_, _ = fmt.Fprintf(cmd.ErrOrStderr(), "[pairing] oap-net-pair unavailable (%v); continuing in local/OIDC mode\n", startErr)
					}
				} else {
					pairBridge = pb
					pairHelperMgr = mgr
					pairingEnabled = true
					pairingStatus = "enabled"
					pairEndpointID = eid

					// Supervise the spawned oap-net-pair process so an unexpected crash/OOM is
					// logged and restarted with backoff against the still-live PairBridge ports.
					supCtx, supCancel := context.WithCancel(sigCtx)
					supDone := make(chan struct{})
					go supervisePairHelper(supCtx, supDone, pairHelperMgr, cmd.ErrOrStderr(), 500*time.Millisecond, 5*time.Second, 10*time.Second)

					defer func() {
						supCancel()
						<-supDone
						_ = pairHelperMgr.Close()
						shutCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
						defer cancel()
						_ = pairBridge.Shutdown(shutCtx)
						if bridgeDirCleanup != "" {
							_ = os.RemoveAll(bridgeDirCleanup)
						}
					}()
				}
			}
		}
	}

	if rootOpts.jsonOutput {
		startupOut := map[string]any{
			"listen":    ln.Addr().String(),
			"state_dir": opts.stateDir,
			"ui":        true,
		}
		if pairingStatus != "" {
			startupOut["pairing_enabled"] = pairingEnabled
			startupOut["pairing_status"] = pairingStatus
			if pairingEnabled {
				startupOut["pair_endpoint_id"] = pairEndpointID
				startupOut["pair_sock"] = pairSockPath
				startupOut["pair_bridge_worker_sock"] = pairBridge.SocketPath(control.PairScopeWorker)
			}
		}
		_ = writeJSON(cmd.OutOrStdout(), startupOut)
	} else {
		_, _ = fmt.Fprintf(cmd.OutOrStdout(), "oap server listening on http://%s\n", ln.Addr().String())
		if pairingEnabled {
			_, _ = fmt.Fprintf(cmd.OutOrStdout(), "oap pairing bridge ready (endpoint=%s, uds=%s)\n", pairEndpointID, pairSockPath)
		}
	}

	return srv.Start(sigCtx, ln, opts.tickInterval)
}

func supervisePairHelper(
	ctx context.Context,
	done chan<- struct{},
	mgr *pairclient.HelperManager,
	errOut io.Writer,
	initialBackoff, maxBackoff, stableResetWindow time.Duration,
) {
	defer close(done)
	backoff := initialBackoff
	lastStart := time.Now()
	lastAttemptSucceeded := true
	for {
		exitCh := mgr.WaitExit()
		if exitCh == nil {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-exitCh:
		}
		if ctx.Err() != nil {
			return
		}
		if lastAttemptSucceeded && time.Since(lastStart) >= stableResetWindow {
			backoff = initialBackoff
		}
		waitDur := backoff
		if errOut != nil {
			_, _ = fmt.Fprintf(errOut, "[pairing] oap-net-pair exited unexpectedly; restarting in %s\n", waitDur)
		}
		timer := time.NewTimer(waitDur)
		select {
		case <-ctx.Done():
			timer.Stop()
			return
		case <-timer.C:
		}
		backoff = min(backoff*2, maxBackoff)
		_, _, rerr := mgr.EnsureStarted(ctx)
		lastStart = time.Now()
		if rerr != nil {
			lastAttemptSucceeded = false
			if ctx.Err() != nil {
				return
			}
			if errOut != nil {
				_, _ = fmt.Fprintf(errOut, "[pairing] failed to restart oap-net-pair: %v\n", rerr)
			}
			continue
		}
		lastAttemptSucceeded = true
		if errOut != nil {
			_, _ = fmt.Fprintln(errOut, "[pairing] oap-net-pair restarted cleanly")
		}
	}
}
