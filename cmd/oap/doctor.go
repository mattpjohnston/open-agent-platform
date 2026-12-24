package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/spf13/cobra"

	"github.com/mattpjohnston/open-agent-platform/internal/craft"
	"github.com/mattpjohnston/open-agent-platform/internal/domain"
	"github.com/mattpjohnston/open-agent-platform/internal/harness"
	"github.com/mattpjohnston/open-agent-platform/internal/proxy"
	"github.com/mattpjohnston/open-agent-platform/internal/sandbox"
	"github.com/mattpjohnston/open-agent-platform/internal/security"
	"github.com/mattpjohnston/open-agent-platform/internal/store"
)

type doctorOptions struct {
	configPath      string
	repoDir         string
	stateDir        string
	proxySock       string
	serverURL       string
	tokenEnv        string
	metricsTokenEnv string
	requireDocker   bool
}

type doctorCheck struct {
	Name     string         `json:"name"`
	Status   string         `json:"status"`
	Detail   string         `json:"detail"`
	Hint     string         `json:"hint,omitempty"`
	Metadata map[string]any `json:"metadata,omitempty"`
}

type doctorReport struct {
	OK       bool          `json:"ok"`
	Platform string        `json:"platform"`
	Checks   []doctorCheck `json:"checks"`
}

func newDoctorCmd(rootOpts *rootOptions) *cobra.Command {
	var opts doctorOptions
	cmd := &cobra.Command{
		Use:   "doctor",
		Short: "Run read-only preflight diagnostics for Docker, SELinux, sockets, configs, and server health",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return runDoctorCmd(cmd, rootOpts, opts)
		},
	}
	cmd.Flags().StringVar(&opts.configPath, "config", "", "optional path to host oap.yaml proxy config to validate")
	cmd.Flags().StringVar(&opts.repoDir, "repo", "", "optional repository directory to check for .oap.yaml and banned .mcp.json")
	cmd.Flags().StringVar(&opts.stateDir, "state-dir", defaultStateDir(), "host SQLite and run artifact directory")
	cmd.Flags().StringVar(&opts.proxySock, "proxy-sock", "", "optional host proxy Unix domain socket path to validate")
	cmd.Flags().StringVar(&opts.serverURL, "server", "", "optional remote oap server URL to probe /api/v1/health, RBAC role, and /metrics")
	cmd.Flags().StringVar(&opts.tokenEnv, "token-env", "", "optional host env var holding control API bearer token for --server")
	cmd.Flags().StringVar(&opts.metricsTokenEnv, "metrics-token-env", "", "optional host env var holding dedicated Prometheus /metrics bearer token for --server")
	cmd.Flags().BoolVar(&opts.requireDocker, "require-docker", false, "treat missing or unreachable Docker daemon as a hard failure")
	return cmd
}

func runDoctorCmd(cmd *cobra.Command, rootOpts *rootOptions, opts doctorOptions) error {
	if strings.TrimSpace(opts.metricsTokenEnv) != "" && strings.TrimSpace(opts.serverURL) == "" {
		return security.InvalidInputError("doctor --metrics-token-env requires --server")
	}
	ctx := cmd.Context()
	backstop := security.NewSecretBackstop()

	checks := make([]doctorCheck, 0, 9)

	// 1. Docker daemon availability
	dockerCheck, dockerOK := checkDoctorDocker(ctx, opts.requireDocker)
	checks = append(checks, dockerCheck)

	// 2. SELinux enforcement & runcon/spc_t transition probe
	checks = append(checks, checkDoctorSELinux(ctx, dockerOK || opts.requireDocker))

	// 3. Unix socket sun_path budget & optional --proxy-sock reachability
	checks = append(checks, checkDoctorUnixSockets(ctx, opts.proxySock))

	// 4. State directory / existing SQLite health
	checks = append(checks, checkDoctorStateDir(ctx, opts.stateDir, backstop))

	// 5. Craft harness readiness table (native, claude, codex, pi, agy, opencode, acp, exec)
	checks = append(checks, checkDoctorHarnesses(ctx))

	// 5. Optional oap.yaml proxy configuration validation (value-free)
	if cfgPath := strings.TrimSpace(opts.configPath); cfgPath != "" {
		checks = append(checks, checkDoctorProxyConfig(cfgPath))
	}

	// 6. Optional repository .oap.yaml and banned .mcp.json check
	if repoDir := strings.TrimSpace(opts.repoDir); repoDir != "" {
		checks = append(checks, checkDoctorRepo(repoDir, backstop))
	}

	// 7. Optional remote oap server /api/v1/health, /api/v1/auth/me RBAC, and /metrics probes
	if serverURL := strings.TrimSpace(opts.serverURL); serverURL != "" {
		checks = append(checks, checkDoctorServer(ctx, serverURL, opts.tokenEnv, opts.metricsTokenEnv, backstop)...)
	}

	ok := true
	for _, c := range checks {
		if c.Status == "fail" {
			ok = false
			break
		}
	}
	report := doctorReport{
		OK:       ok,
		Platform: runtime.GOOS + "/" + runtime.GOARCH,
		Checks:   checks,
	}

	// Fail closed if any diagnostic detail accidentally contains secret material.
	if raw, err := json.Marshal(report); err == nil {
		if berr := backstop.Check(raw); berr != nil {
			return berr
		}
	}

	if rootOpts.jsonOutput {
		if err := writeJSON(cmd.OutOrStdout(), report); err != nil {
			return err
		}
	} else {
		tw := tabwriter.NewWriter(cmd.OutOrStdout(), 0, 2, 2, ' ', 0)
		_, _ = fmt.Fprintln(tw, "STATUS\tCHECK\tDETAIL")
		for _, c := range report.Checks {
			detail := c.Detail
			if c.Hint != "" {
				detail += " (hint: " + c.Hint + ")"
			}
			_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\n", strings.ToUpper(c.Status), c.Name, detail)
		}
		_ = tw.Flush()
		printDoctorHarnessTable(cmd.OutOrStdout(), report.Checks)
	}

	if !report.OK {
		return exitError{code: 1}
	}
	return nil
}

func checkDoctorHarnesses(ctx context.Context) doctorCheck {
	reg := craft.DefaultRegistry(nil)
	adapters := reg.List()
	infos := make([]harness.HarnessInfo, 0, len(adapters))
	available := make([]string, 0, len(adapters))
	missing := make([]string, 0, len(adapters))
	for _, adapter := range adapters {
		info, err := adapter.Detect(ctx)
		if err != nil {
			info = harness.HarnessInfo{Name: adapter.Name(), Available: false}
		}
		infos = append(infos, info)
		if info.Available {
			available = append(available, info.Name)
		} else {
			missing = append(missing, info.Name)
		}
	}
	detail := fmt.Sprintf("%d/%d harnesses ready (%s)", len(available), len(infos), strings.Join(available, ", "))
	hint := ""
	if len(missing) > 0 {
		hint = "optional BYO CLIs not installed on PATH: " + strings.Join(missing, ", ")
	}
	return doctorCheck{
		Name:   "harnesses",
		Status: "pass",
		Detail: detail,
		Hint:   hint,
		Metadata: map[string]any{
			"available": available,
			"missing":   missing,
			"harnesses": infos,
		},
	}
}

func printDoctorHarnessTable(out io.Writer, checks []doctorCheck) {
	for _, c := range checks {
		if c.Name != "harnesses" || c.Metadata == nil {
			continue
		}
		infos, ok := c.Metadata["harnesses"].([]harness.HarnessInfo)
		if !ok || len(infos) == 0 {
			return
		}
		_, _ = fmt.Fprintln(out)
		tw := tabwriter.NewWriter(out, 0, 2, 2, ' ', 0)
		_, _ = fmt.Fprintln(tw, "HARNESS\tSTATUS\tPROTOCOLS\tBINARY")
		for _, info := range infos {
			st := "missing"
			if info.Available {
				st = "ready"
			}
			bin := info.BinaryPath
			if bin == "" {
				bin = "-"
			}
			_, _ = fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", info.Name, st, strings.Join(info.Protocols, ","), bin)
		}
		_ = tw.Flush()
		return
	}
}

func checkDoctorDocker(ctx context.Context, required bool) (doctorCheck, bool) {
	failStatus := "warn"
	if required {
		failStatus = "fail"
	}
	if _, err := exec.LookPath("docker"); err != nil {
		return doctorCheck{
			Name:   "docker",
			Status: failStatus,
			Detail: "docker binary not found on PATH",
			Hint:   "install Docker for isolated container runs and Chore publish verification",
		}, false
	}
	probeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(probeCtx, "docker", "info", "--format", "{{.ServerVersion}}").Output()
	if err != nil {
		return doctorCheck{
			Name:   "docker",
			Status: failStatus,
			Detail: "docker daemon unreachable",
			Hint:   "start the Docker daemon or verify user permissions for /var/run/docker.sock",
		}, false
	}
	ver := strings.TrimSpace(string(out))
	if ver == "" {
		ver = "reachable"
	}
	return doctorCheck{
		Name:   "docker",
		Status: "pass",
		Detail: "docker daemon reachable (version " + ver + ")",
	}, true
}

func checkDoctorSELinux(ctx context.Context, dockerOK bool) doctorCheck {
	info := proxy.InspectSELinux()
	if !info.Supported {
		return doctorCheck{
			Name:   "selinux",
			Status: "pass",
			Detail: "SELinux not active on host",
		}
	}
	if !info.Enforcing {
		return doctorCheck{
			Name:   "selinux",
			Status: "pass",
			Detail: "SELinux permissive",
		}
	}
	if _, err := exec.LookPath("runcon"); err != nil {
		status := "warn"
		if dockerOK {
			status = "fail"
		}
		return doctorCheck{
			Name:   "selinux",
			Status: status,
			Detail: "SELinux enforcing but runcon is missing",
			Hint:   "install coreutils (runcon) so oap can launch its UDS proxy in spc_t for Docker containers",
		}
	}
	probeCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if err := exec.CommandContext(probeCtx, "runcon", "-t", "spc_t", "/bin/true").Run(); err != nil {
		status := "warn"
		if dockerOK {
			status = "fail"
		}
		return doctorCheck{
			Name:   "selinux",
			Status: status,
			Detail: "SELinux enforcing and runcon -t spc_t probe failed",
			Hint:   "ensure the host user domain can transition to spc_t for container UDS proxy sockets",
		}
	}
	return doctorCheck{
		Name:   "selinux",
		Status: "pass",
		Detail: "SELinux enforcing; runcon -t spc_t transition verified",
	}
}

func checkDoctorUnixSockets(ctx context.Context, proxySock string) doctorCheck {
	target := strings.TrimSpace(proxySock)
	if target != "" {
		if err := validateReachableUnixSocket(ctx, target); err != nil {
			return doctorCheck{
				Name:   "unix_socket",
				Status: "fail",
				Detail: err.Error(),
				Hint:   fmt.Sprintf("use a reachable Unix socket path <= %d bytes (e.g. /run/oap/proxy.sock or /tmp/oap.sock)", proxy.MaxUnixSocketPathLen),
			}
		}
		return doctorCheck{
			Name:   "unix_socket",
			Status: "pass",
			Detail: fmt.Sprintf("proxy socket reachable (%d/%d bytes)", len(target), proxy.MaxUnixSocketPathLen),
		}
	}
	defSock := defaultProxySocketPath()
	if len(defSock) > proxy.MaxUnixSocketPathLen {
		return doctorCheck{
			Name:   "unix_socket",
			Status: "fail",
			Detail: fmt.Sprintf("default proxy socket path length %d exceeds %d-byte limit", len(defSock), proxy.MaxUnixSocketPathLen),
			Hint:   "pass --sock with a shorter path (e.g. /tmp/oap-proxy.sock)",
		}
	}
	return doctorCheck{
		Name:   "unix_socket",
		Status: "pass",
		Detail: fmt.Sprintf("default socket path within limit (%d/%d bytes)", len(defSock), proxy.MaxUnixSocketPathLen),
	}
}

func checkDoctorStateDir(ctx context.Context, stateDir string, backstop *security.SecretBackstop) doctorCheck {
	absState, err := filepath.Abs(strings.TrimSpace(stateDir))
	if err != nil {
		return doctorCheck{
			Name:   "state_dir",
			Status: "fail",
			Detail: "cannot resolve --state-dir path",
		}
	}
	dbFile := filepath.Join(absState, "oap.db")
	dbInfo, lerr := os.Lstat(dbFile)
	if os.IsNotExist(lerr) {
		if runsInfo, rlerr := os.Lstat(filepath.Join(absState, "runs")); rlerr == nil && (runsInfo.Mode()&os.ModeSymlink != 0 || !runsInfo.IsDir()) {
			return doctorCheck{
				Name:   "state_dir",
				Status: "fail",
				Detail: "runs artifact directory must not be a symlink",
			}
		}
		return doctorCheck{
			Name:   "state_dir",
			Status: "pass",
			Detail: "state directory not yet initialized (will be created 0700 on first run)",
		}
	}
	if lerr != nil || dbInfo.Mode()&os.ModeSymlink != 0 || !dbInfo.Mode().IsRegular() {
		return doctorCheck{
			Name:   "state_dir",
			Status: "fail",
			Detail: "sqlite database path must be a regular file",
		}
	}
	st, err := store.OpenSQLiteReadOnly(absState, backstop)
	if err != nil {
		return doctorCheck{
			Name:   "state_dir",
			Status: "fail",
			Detail: err.Error(),
		}
	}
	defer func() { _ = st.Close() }()
	rep, err := st.DBStatus(ctx)
	if err != nil {
		return doctorCheck{
			Name:   "state_dir",
			Status: "fail",
			Detail: "sqlite status probe failed",
		}
	}
	if !rep.IntegrityOK {
		return doctorCheck{
			Name:   "state_dir",
			Status: "fail",
			Detail: "sqlite integrity check failed",
			Hint:   "restore from a verified `oap db backup` snapshot",
		}
	}
	if !rep.SchemaCompatible {
		hint := "run an initialized oap binary to migrate or verify state directory schema"
		switch rep.SchemaDetail {
		case "schema_version_newer_than_binary":
			hint = "upgrade oap to match or exceed the database schema version"
		case "schema_migration_required":
			hint = "take an `oap db backup` snapshot and run oap to migrate schema cleanly"
		case "uninitialized_or_empty_database", "missing_required_tables", "missing_required_columns":
			hint = "remove corrupt/empty oap.db or restore from a verified `oap db backup` snapshot"
		}
		return doctorCheck{
			Name:   "state_dir",
			Status: "fail",
			Detail: fmt.Sprintf("sqlite schema incompatible (v%d, expected v%d: %s)", rep.SchemaVersion, rep.ExpectedSchemaVersion, rep.SchemaDetail),
			Hint:   hint,
		}
	}
	return doctorCheck{
		Name:   "state_dir",
		Status: "pass",
		Detail: fmt.Sprintf("sqlite v%d (%s) integrity & schema OK (%d runs, %d pending gates)",
			rep.SchemaVersion, rep.JournalMode, rep.TableCounts["runs"], rep.PendingGates),
	}
}

func checkDoctorProxyConfig(cfgPath string) doctorCheck {
	cfg, err := proxy.LoadConfig(cfgPath)
	if err != nil {
		return doctorCheck{
			Name:   "proxy_config",
			Status: "fail",
			Detail: err.Error(),
		}
	}
	reg, err := proxy.BuildRegistryForConfig(cfg, os.Getenv)
	if err != nil {
		return doctorCheck{
			Name:   "proxy_config",
			Status: "fail",
			Detail: err.Error(),
			Hint:   "export required api_key_env variables on the host before starting oap proxy",
		}
	}
	mcpSpecs, err := proxy.BuildMCPSpecs(cfg)
	if err != nil {
		return doctorCheck{
			Name:   "proxy_config",
			Status: "fail",
			Detail: err.Error(),
		}
	}
	if _, err := proxy.BuildPricingEstimator(cfg); err != nil {
		return doctorCheck{
			Name:   "proxy_config",
			Status: "fail",
			Detail: err.Error(),
		}
	}
	pricingCount := 0
	if cfg.Pricing != nil {
		pricingCount = len(cfg.Pricing.Models)
	}
	return doctorCheck{
		Name:   "proxy_config",
		Status: "pass",
		Detail: fmt.Sprintf("oap.yaml valid (%d providers, %d mcp servers, %d model pricing rules)", len(reg.Names()), len(mcpSpecs), pricingCount),
	}
}

func checkDoctorRepo(repoDir string, backstop *security.SecretBackstop) doctorCheck {
	absRepo, err := filepath.Abs(repoDir)
	if err != nil {
		return doctorCheck{Name: "repo_config", Status: "fail", Detail: "cannot resolve --repo path"}
	}
	info, err := os.Stat(absRepo)
	if err != nil || !info.IsDir() {
		return doctorCheck{Name: "repo_config", Status: "fail", Detail: "--repo path is not an existing directory"}
	}
	if err := proxy.CheckRepoMCPBlocked(absRepo); err != nil {
		return doctorCheck{
			Name:   "repo_config",
			Status: "fail",
			Detail: err.Error(),
			Hint:   "remove repo .mcp.json and declare mediated mcp_servers in host oap.yaml instead",
		}
	}
	cfg, found, err := sandbox.LoadRepoConfig(absRepo, backstop)
	if err != nil {
		return doctorCheck{Name: "repo_config", Status: "fail", Detail: err.Error()}
	}
	if !found {
		return doctorCheck{
			Name:   "repo_config",
			Status: "pass",
			Detail: "repository clean (no .mcp.json; no .oap.yaml present)",
		}
	}
	return doctorCheck{
		Name:   "repo_config",
		Status: "pass",
		Detail: fmt.Sprintf(".oap.yaml valid (harness=%s, allowed_paths=%d, denied_paths=%d)",
			cfg.Harness, len(cfg.AllowedPaths), len(cfg.DeniedPaths)),
	}
}

func checkDoctorServer(ctx context.Context, serverURL, tokenEnv, metricsTokenEnv string, backstop *security.SecretBackstop) []doctorCheck {
	token, tokErr := readOptionalEnvToken(tokenEnv)
	if tokErr != nil {
		out := []doctorCheck{{
			Name:   "control_server",
			Status: "fail",
			Detail: tokErr.Error(),
			Hint:   "export the configured --token-env variable before running oap doctor --server",
		}}
		if strings.TrimSpace(metricsTokenEnv) != "" {
			out = append(out, checkDoctorMetrics(ctx, serverURL, "", metricsTokenEnv, backstop))
		}
		return out
	}

	healthCheck := checkDoctorServerHealth(ctx, serverURL, token)
	rbacCheck := checkDoctorServerRBAC(ctx, serverURL, token, backstop)
	metricsCheck := checkDoctorMetrics(ctx, serverURL, token, metricsTokenEnv, backstop)
	return []doctorCheck{healthCheck, rbacCheck, metricsCheck}
}

func checkDoctorServerHealth(ctx context.Context, serverURL, token string) doctorCheck {
	var health struct {
		Status          string `json:"status"`
		WorkersOnline   int    `json:"workers_online"`
		WorkersDraining int    `json:"workers_draining"`
		Queue           struct {
			CraftQueued int `json:"craft_queued"`
			ChoreQueued int `json:"chore_queued"`
		} `json:"queue"`
	}
	probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := doControlRequest(probeCtx, serverURL, token, http.MethodGet, "/api/v1/health", nil, &health); err != nil {
		return doctorCheck{
			Name:   "control_server",
			Status: "fail",
			Detail: err.Error(),
			Hint:   "verify oap server is reachable and --token-env matches server --auth-token-env",
		}
	}
	if !strings.EqualFold(strings.TrimSpace(health.Status), "ok") {
		return doctorCheck{
			Name:   "control_server",
			Status: "fail",
			Detail: "unexpected control server health status",
			Hint:   "verify --server points to a running oap server instance",
		}
	}
	return doctorCheck{
		Name:   "control_server",
		Status: "pass",
		Detail: fmt.Sprintf("server healthy (workers_online=%d, workers_draining=%d, craft_queued=%d, chore_queued=%d)",
			health.WorkersOnline, health.WorkersDraining, health.Queue.CraftQueued, health.Queue.ChoreQueued),
		Metadata: map[string]any{
			"status":           health.Status,
			"workers_online":   health.WorkersOnline,
			"workers_draining": health.WorkersDraining,
			"craft_queued":     health.Queue.CraftQueued,
			"chore_queued":     health.Queue.ChoreQueued,
		},
	}
}

func checkDoctorServerRBAC(ctx context.Context, serverURL, token string, backstop *security.SecretBackstop) doctorCheck {
	var me struct {
		Authenticated    bool     `json:"authenticated"`
		AuthMethod       string   `json:"auth_method"`
		OIDCLoginEnabled bool     `json:"oidc_login_enabled"`
		Subject          string   `json:"subject"`
		Groups           []string `json:"groups"`
		Role             string   `json:"role"`
	}
	probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if err := doControlRequest(probeCtx, serverURL, token, http.MethodGet, "/api/v1/auth/me", nil, &me); err != nil {
		return doctorCheck{
			Name:   "control_rbac",
			Status: "fail",
			Detail: err.Error(),
			Hint:   "verify oap server /api/v1/auth/me is reachable and TLS/auth settings are valid",
		}
	}
	if !me.Authenticated {
		status := "fail"
		detail := "authentication rejected by /api/v1/auth/me (auth_method=none)"
		if strings.TrimSpace(token) == "" {
			status = "warn"
			detail = "unauthenticated against /api/v1/auth/me (no --token-env provided)"
		}
		return doctorCheck{
			Name:   "control_rbac",
			Status: status,
			Detail: detail,
			Hint:   "pass --token-env pointing to a valid operator or viewer token",
			Metadata: map[string]any{
				"authenticated":      false,
				"auth_method":        me.AuthMethod,
				"oidc_login_enabled": me.OIDCLoginEnabled,
			},
		}
	}
	role := domain.PrincipalRole(strings.TrimSpace(me.Role))
	if !role.Valid() {
		return doctorCheck{
			Name:   "control_rbac",
			Status: "fail",
			Detail: "control server returned an unrecognized RBAC role",
			Hint:   "verify oap server version and OIDC/RBAC configuration",
		}
	}
	subject := strings.TrimSpace(me.Subject)
	if subject == "" {
		subject = "control"
	}
	authMethod := strings.TrimSpace(me.AuthMethod)
	if authMethod == "" {
		authMethod = "bearer"
	}
	if backstop != nil {
		if berr := backstop.Check([]byte(subject)); berr != nil {
			return doctorCheck{
				Name:   "control_rbac",
				Status: "fail",
				Detail: berr.Error(),
			}
		}
	}
	caps := []string{"read"}
	hint := "use an operator credential for mutating fleet operations"
	capSummary := "read-only; mutations forbidden"
	if role.CanMutate() {
		caps = []string{"read", "mutate"}
		hint = ""
		capSummary = "read, mutate"
	}
	return doctorCheck{
		Name:   "control_rbac",
		Status: "pass",
		Detail: fmt.Sprintf("authenticated as %s via %s; role=%s (capabilities: %s; oidc_login=%v)",
			subject, authMethod, role, capSummary, me.OIDCLoginEnabled),
		Hint: hint,
		Metadata: map[string]any{
			"authenticated":      true,
			"auth_method":        authMethod,
			"subject":            subject,
			"role":               string(role),
			"can_mutate":         role.CanMutate(),
			"capabilities":       caps,
			"oidc_login_enabled": me.OIDCLoginEnabled,
		},
	}
}

func checkDoctorMetrics(ctx context.Context, serverURL, apiToken, metricsTokenEnv string, backstop *security.SecretBackstop) doctorCheck {
	authSource := "none"
	tok := apiToken
	if strings.TrimSpace(metricsTokenEnv) != "" {
		mTok, err := readOptionalEnvToken(metricsTokenEnv)
		if err != nil {
			return doctorCheck{
				Name:   "control_metrics",
				Status: "fail",
				Detail: err.Error(),
				Hint:   "export the configured --metrics-token-env variable before running oap doctor --server",
			}
		}
		tok = mTok
		authSource = "metrics_token_env"
	} else if strings.TrimSpace(apiToken) != "" {
		authSource = "token_env"
	}

	base, err := parseControlServerURL(serverURL, tok)
	if err != nil {
		return doctorCheck{
			Name:   "control_metrics",
			Status: "fail",
			Detail: err.Error(),
			Hint:   "use https:// for non-loopback control servers when sending bearer tokens",
		}
	}

	probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(probeCtx, http.MethodGet, strings.TrimRight(base.String(), "/")+"/metrics", nil)
	if err != nil {
		return doctorCheck{Name: "control_metrics", Status: "fail", Detail: "cannot construct /metrics probe request"}
	}
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	client := &http.Client{
		Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Do(req) //nolint:gosec // user-configured control plane /metrics diagnostic URL (2026-12-23)
	if err != nil {
		return doctorCheck{
			Name:   "control_metrics",
			Status: "fail",
			Detail: "cannot connect to control server /metrics endpoint",
			Hint:   "verify oap server is reachable and serving GET /metrics",
		}
	}
	defer func() { _ = resp.Body.Close() }()

	const maxMetricsProbeBytes = 4 << 20
	body, rerr := io.ReadAll(io.LimitReader(resp.Body, maxMetricsProbeBytes+1))
	if rerr != nil {
		return doctorCheck{Name: "control_metrics", Status: "fail", Detail: "failed reading /metrics response body"}
	}
	if len(body) > maxMetricsProbeBytes {
		return doctorCheck{Name: "control_metrics", Status: "fail", Detail: "/metrics response exceeded diagnostic size bound"}
	}
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		status := "fail"
		detail := fmt.Sprintf("/metrics authentication denied (HTTP %d, auth=%s)", resp.StatusCode, authSource)
		if strings.TrimSpace(tok) == "" {
			status = "warn"
			detail = fmt.Sprintf("/metrics requires authentication (HTTP %d; no --token-env or --metrics-token-env provided)", resp.StatusCode)
		}
		return doctorCheck{
			Name:   "control_metrics",
			Status: status,
			Detail: detail,
			Hint:   "pass --metrics-token-env matching server --metrics-token-env or a valid --token-env credential",
			Metadata: map[string]any{
				"reachable":   false,
				"http_status": resp.StatusCode,
				"auth_source": authSource,
			},
		}
	}
	if resp.StatusCode != http.StatusOK {
		return doctorCheck{
			Name:   "control_metrics",
			Status: "fail",
			Detail: fmt.Sprintf("/metrics returned unexpected HTTP %d", resp.StatusCode),
			Hint:   "verify --server points to a running oap server with /metrics enabled",
			Metadata: map[string]any{
				"reachable":   false,
				"http_status": resp.StatusCode,
				"auth_source": authSource,
			},
		}
	}
	if backstop != nil {
		if berr := backstop.Check(body); berr != nil {
			return doctorCheck{
				Name:   "control_metrics",
				Status: "fail",
				Detail: berr.Error(),
			}
		}
	}
	ct := strings.ToLower(strings.TrimSpace(resp.Header.Get("Content-Type")))
	if !strings.HasPrefix(ct, "text/plain") {
		return doctorCheck{
			Name:   "control_metrics",
			Status: "fail",
			Detail: "unexpected /metrics Content-Type (expected Prometheus text/plain)",
			Hint:   "verify reverse proxy routes /metrics directly to oap server",
		}
	}
	hasOAPUp := false
	families := 0
	sc := bufio.NewScanner(bytes.NewReader(body))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "oap_up 1" {
			hasOAPUp = true
		}
		if strings.HasPrefix(line, "# TYPE ") {
			families++
		}
	}
	if !hasOAPUp {
		return doctorCheck{
			Name:   "control_metrics",
			Status: "fail",
			Detail: "/metrics payload missing required oap_up 1 indicator",
			Hint:   "verify --server points to an oap control server instance",
		}
	}
	return doctorCheck{
		Name:   "control_metrics",
		Status: "pass",
		Detail: fmt.Sprintf("/metrics reachable (oap_up=1, families=%d, auth=%s)", families, authSource),
		Metadata: map[string]any{
			"reachable":       true,
			"http_status":     http.StatusOK,
			"oap_up":          1,
			"metric_families": families,
			"auth_source":     authSource,
		},
	}
}
